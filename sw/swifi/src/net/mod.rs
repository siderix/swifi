// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Built-in Pure-Rust Router Networking Services (RFC 2131 DHCPv4 Server & Kernel NAT Backends).
//!
//! Single source of truth for kernel NAT masquerade & forwarding backend selection:
//! probes `nft` -> `iptables` -> `iptables-legacy` -> `/usr/sbin/iptables-legacy` in order so
//! stock PYNQ RFSoC 4x2 kernels (`# CONFIG_NF_TABLES is not set`, `CONFIG_IP_NF_IPTABLES_LEGACY=y`)
//! running Ubuntu 24.04 (`iptables` -> `iptables-nft`) fall back cleanly to `iptables-legacy`
//! with zero manual `update-alternatives` intervention.

pub mod dhcp;

use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NatBackend {
    Nft(&'static str),
    Iptables(&'static str),
}

impl NatBackend {
    pub const fn program(self) -> &'static str {
        match self {
            Self::Nft(p) | Self::Iptables(p) => p,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Nft(_) => "nftables (nft)",
            Self::Iptables(p) => p,
        }
    }
}

impl fmt::Display for NatBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Authoritative NAT backend probe order shared by runtime NAT setup and `swifi preflight`.
pub const NAT_BACKEND_CANDIDATES: [NatBackend; 4] = [
    NatBackend::Nft("nft"),
    NatBackend::Iptables("iptables"),
    NatBackend::Iptables("iptables-legacy"),
    NatBackend::Iptables("/usr/sbin/iptables-legacy"),
];

static ACTIVE_NAT_BACKEND: Mutex<Option<NatBackend>> = Mutex::new(None);

const CT_TCP_LIBERAL: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal";
/// The value `nf_conntrack_tcp_be_liberal` had before swifi set it; `Some` while set
/// (empty: it could not be set, nothing to restore).
static CT_TCP_LIBERAL_SAVED: Mutex<Option<String>> = Mutex::new(None);

/// Conntrack TCP window tracking is liberal exactly while MASQUERADE is installed and the PL
/// direct path is enabled: packets of a connection the PL carries bypass conntrack between its
/// first packets and its FIN, so conntrack would mark that FIN out of window (INVALID) and
/// forward it untranslated. The previous value comes back when either ends and on exit
/// (`direct_path = false`). Returns a log line when the setting changes.
pub fn sync_conntrack_tcp_liberal(direct_path: bool) -> Option<String> {
    let want = direct_path && active_nat_backend().is_some();
    let mut saved = CT_TCP_LIBERAL_SAVED.lock().ok()?;
    match (want, saved.as_deref()) {
        (true, None) => {
            let prev = std::fs::read_to_string(CT_TCP_LIBERAL).map(|v| v.trim().to_string());
            let res = prev.and_then(|p| std::fs::write(CT_TCP_LIBERAL, "1\n").map(|()| p));
            match res {
                Ok(p) => {
                    let m = format!("nf_conntrack_tcp_be_liberal = 1 while the direct path is on (was {p})");
                    *saved = Some(p);
                    Some(m)
                }
                Err(e) => {
                    *saved = Some(String::new());
                    Some(format!("warn: nf_conntrack_tcp_be_liberal not set ({e}): a carried connection's FIN may leave untranslated"))
                }
            }
        }
        (false, Some(p)) => {
            let m = if p.is_empty() {
                None
            } else {
                Some(match std::fs::write(CT_TCP_LIBERAL, format!("{p}\n")) {
                    Ok(()) => format!("nf_conntrack_tcp_be_liberal restored to {p}"),
                    Err(e) => format!("warn: nf_conntrack_tcp_be_liberal not restored to {p} ({e})"),
                })
            };
            *saved = None;
            m
        }
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct NatProbeFailure {
    pub attempts: Vec<(NatBackend, String)>,
    pub permission_denied: bool,
}

impl NatProbeFailure {
    pub fn summary(&self) -> String {
        self.attempts
            .iter()
            .map(|(b, err)| format!("{}: {}", b.program(), err))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn compact_stderr(bytes: &[u8], code: Option<i32>) -> String {
    let s = String::from_utf8_lossy(bytes);
    let line = s
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    if !line.is_empty() {
        line.to_string()
    } else if let Some(c) = code {
        format!("exit {c}")
    } else {
        "terminated by signal".into()
    }
}

fn run_checked(prog: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(compact_stderr(&out.stderr, out.status.code()))
    }
}

fn probe_single_backend(backend: NatBackend) -> Result<(), String> {
    match backend {
        NatBackend::Nft(bin) => run_checked(bin, &["list", "tables"]),
        NatBackend::Iptables(bin) => run_checked(bin, &["-t", "nat", "-L", "-n"]),
    }
}

/// Generic backend selector (testable with a deterministic stub probe).
pub fn select_nat_backend_with<F>(mut probe: F) -> Result<NatBackend, NatProbeFailure>
where
    F: FnMut(NatBackend) -> Result<(), String>,
{
    let mut attempts = Vec::with_capacity(NAT_BACKEND_CANDIDATES.len());
    let mut permission_denied = false;
    for backend in NAT_BACKEND_CANDIDATES {
        match probe(backend) {
            Ok(()) => return Ok(backend),
            Err(e) => {
                let low = e.to_ascii_lowercase();
                if low.contains("permission denied")
                    || low.contains("operation not permitted")
                    || low.contains("must be root")
                {
                    permission_denied = true;
                }
                attempts.push((backend, e));
            }
        }
    }
    Err(NatProbeFailure {
        attempts,
        permission_denied,
    })
}

/// Probe the running kernel in order (`nft` -> `iptables` -> `iptables-legacy` ->
/// `/usr/sbin/iptables-legacy`) and return the first kernel-compatible NAT backend.
pub fn probe_nat_backends() -> Result<NatBackend, NatProbeFailure> {
    select_nat_backend_with(probe_single_backend)
}

fn apply_nft_nat(bin: &str, tap_if: &str, lan_net: &str, wan_if: &str) -> Result<(), String> {
    let nft_script = format!(
        "add table ip swifi_nat\n\
         flush table ip swifi_nat\n\
         add chain ip swifi_nat postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
         add rule ip swifi_nat postrouting ip saddr {lan_net} oifname \"{wan_if}\" masquerade\n\
         add chain ip swifi_nat forward {{ type filter hook forward priority filter; policy accept; }}\n\
         add rule ip swifi_nat forward iifname \"{tap_if}\" oifname \"{wan_if}\" accept\n\
         add rule ip swifi_nat forward iifname \"{wan_if}\" oifname \"{tap_if}\" ct state established,related accept\n"
    );
    let mut child = Command::new(bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(nft_script.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(compact_stderr(&out.stderr, out.status.code()))
    }
}

fn ensure_iptables_rule(bin: &str, table: Option<&str>, rule_args: &[&str]) -> Result<(), String> {
    let mut check_args = Vec::with_capacity(rule_args.len() + 3);
    let mut add_args = Vec::with_capacity(rule_args.len() + 3);
    if let Some(t) = table {
        check_args.extend_from_slice(&["-t", t]);
        add_args.extend_from_slice(&["-t", t]);
    }
    check_args.push("-C");
    add_args.push("-A");
    check_args.extend_from_slice(rule_args);
    add_args.extend_from_slice(rule_args);
    if run_checked(bin, &check_args).is_ok() {
        return Ok(());
    }
    run_checked(bin, &add_args)
}

fn apply_iptables_nat(bin: &str, tap_if: &str, lan_net: &str, wan_if: &str) -> Result<(), String> {
    ensure_iptables_rule(
        bin,
        Some("nat"),
        &["POSTROUTING", "-s", lan_net, "-o", wan_if, "-j", "MASQUERADE"],
    )?;
    ensure_iptables_rule(
        bin,
        None,
        &["FORWARD", "-i", tap_if, "-o", wan_if, "-j", "ACCEPT"],
    )?;
    ensure_iptables_rule(
        bin,
        None,
        &[
            "FORWARD",
            "-i",
            wan_if,
            "-o",
            tap_if,
            "-m",
            "state",
            "--state",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ],
    )?;
    Ok(())
}

fn apply_backend_nat(
    backend: NatBackend,
    tap_if: &str,
    lan_net: &str,
    wan_if: &str,
) -> Result<(), String> {
    match backend {
        NatBackend::Nft(bin) => apply_nft_nat(bin, tap_if, lan_net, wan_if),
        NatBackend::Iptables(bin) => apply_iptables_nat(bin, tap_if, lan_net, wan_if),
    }
}

/// Apply NAT masquerade & forwarding rules trying backends in `NAT_BACKEND_CANDIDATES` order.
pub fn configure_nat_masquerade_with<F>(
    tap_if: &str,
    lan_net: &str,
    wan_if: &str,
    mut apply: F,
) -> Result<(NatBackend, String), String>
where
    F: FnMut(NatBackend) -> Result<(), String>,
{
    let mut errs = Vec::with_capacity(NAT_BACKEND_CANDIDATES.len());
    for backend in NAT_BACKEND_CANDIDATES {
        match apply(backend) {
            Ok(()) => {
                let note = format!("{backend} NAT active ({lan_net} -> {wan_if} via {tap_if})");
                return Ok((backend, note));
            }
            Err(e) => errs.push(format!("{}: {e}", backend.program())),
        }
    }
    Err(format!(
        "failed to configure NAT masquerade ({lan_net} -> {wan_if}) across nft/iptables/iptables-legacy ({})",
        errs.join("; ")
    ))
}

/// Configure kernel NAT masquerade + forwarding on the running host and record the active backend
/// so teardown uses the exact same backend.
pub fn configure_nat_masquerade(
    tap_if: &str,
    lan_net: &str,
    wan_if: &str,
) -> Result<(NatBackend, String), String> {
    let (backend, note) = configure_nat_masquerade_with(tap_if, lan_net, wan_if, |b| {
        apply_backend_nat(b, tap_if, lan_net, wan_if)
    })?;
    if let Ok(mut g) = ACTIVE_NAT_BACKEND.lock() {
        *g = Some(backend);
    }
    Ok((backend, note))
}

/// Return the NAT backend currently recorded as active (if `configure_nat_masquerade` succeeded).
pub fn active_nat_backend() -> Option<NatBackend> {
    ACTIVE_NAT_BACKEND.lock().ok().and_then(|g| *g)
}

/// Best-effort teardown using the exact backend that succeeded in `configure_nat_masquerade`.
pub fn teardown_nat_masquerade(tap_if: &str, lan_net: &str, wan_if: &str) {
    let Some(backend) = active_nat_backend() else {
        return;
    };
    match backend {
        NatBackend::Nft(bin) => {
            let _ = run_checked(bin, &["delete", "table", "ip", "swifi_nat"]);
        }
        NatBackend::Iptables(bin) => {
            let _ = run_checked(
                bin,
                &["-t", "nat", "-D", "POSTROUTING", "-s", lan_net, "-o", wan_if, "-j", "MASQUERADE"],
            );
            let _ = run_checked(
                bin,
                &["-D", "FORWARD", "-i", tap_if, "-o", wan_if, "-j", "ACCEPT"],
            );
            let _ = run_checked(
                bin,
                &[
                    "-D",
                    "FORWARD",
                    "-i",
                    wan_if,
                    "-o",
                    tap_if,
                    "-m",
                    "state",
                    "--state",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_backend_probe_order_falls_back_to_iptables_legacy_on_pynq_kernel() {
        // Case 1: nft works -> selects nft first without trying iptables
        let mut seen = Vec::new();
        let chosen = select_nat_backend_with(|b| {
            seen.push(b);
            Ok(())
        })
        .unwrap();
        assert_eq!(chosen, NatBackend::Nft("nft"));
        assert_eq!(seen, vec![NatBackend::Nft("nft")]);

        // Case 2: PYNQ kernel (# CONFIG_NF_TABLES is not set) + Ubuntu 24.04 iptables-nft ->
        // both `nft` and `iptables` fail with EINVAL; `iptables-legacy` succeeds!
        let mut seen2 = Vec::new();
        let chosen2 = select_nat_backend_with(|b| {
            seen2.push(b);
            match b {
                NatBackend::Nft("nft") => Err("netlink: Error: Invalid argument".into()),
                NatBackend::Iptables("iptables") => {
                    Err("iptables v1.8.10 (nf_tables): table `nat' is incompatible".into())
                }
                NatBackend::Iptables("iptables-legacy") => Ok(()),
                _ => unreachable!(),
            }
        })
        .unwrap();
        assert_eq!(chosen2, NatBackend::Iptables("iptables-legacy"));
        assert_eq!(
            seen2,
            vec![
                NatBackend::Nft("nft"),
                NatBackend::Iptables("iptables"),
                NatBackend::Iptables("iptables-legacy"),
            ]
        );

        // Case 3: iptables-legacy missing from $PATH -> falls back to explicit /usr/sbin/iptables-legacy
        let mut seen3 = Vec::new();
        let (chosen3, note3) =
            configure_nat_masquerade_with("tap0", "192.168.88.0/24", "wan100g", |b| {
                seen3.push(b);
                match b {
                    NatBackend::Iptables("/usr/sbin/iptables-legacy") => Ok(()),
                    _ => Err("No such file or directory".into()),
                }
            })
            .unwrap();
        assert_eq!(chosen3, NatBackend::Iptables("/usr/sbin/iptables-legacy"));
        assert_eq!(seen3, NAT_BACKEND_CANDIDATES);
        assert!(note3.contains("/usr/sbin/iptables-legacy") && note3.contains("wan100g"));

        // Case 4: all backends fail -> concise diagnostic lists every tried backend
        let err = configure_nat_masquerade_with("tap0", "192.168.88.0/24", "eth0", |_| {
            Err("Invalid argument".into())
        })
        .unwrap_err();
        assert!(err.contains("nft: Invalid argument"));
        assert!(err.contains("iptables: Invalid argument"));
        assert!(err.contains("iptables-legacy: Invalid argument"));
        assert!(err.contains("/usr/sbin/iptables-legacy: Invalid argument"));
    }
}
