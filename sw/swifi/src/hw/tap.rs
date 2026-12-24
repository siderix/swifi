// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Linux `/dev/net/tun` (optional virtio TCP segmentation) Interface, Native Router NAT/Forwarding
//! (`ip`, `nft` / `iptables` / `iptables-legacy` via `crate::net`, zero `dnsmasq`), and Netdev Telemetry.

use super::gso;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, IntoRawFd};
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{sync_channel, Receiver, SyncSender},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const TUNSETIFF: libc::c_ulong = 0x4004_54CA;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const IFF_NAPI: libc::c_short = 0x0010;
const TUN_F_CSUM: libc::c_ulong = 1;
const TUN_F_CSUM_TSO4_TSO6: libc::c_ulong = TUN_F_CSUM | 2 | 4;
pub(super) const WAN_FRAME: usize = 9216;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct TapDevice {
    pub name: String,
    fd: i32,
    vnet: bool,
}

impl TapDevice {
    pub fn open(name: &str) -> Result<Self, String> {
        Self::open_vnet(name, TUN_F_CSUM_TSO4_TSO6)
    }

    /// NAPI feeds Linux GRO on ingress. Leave TSO off on egress so Linux
    /// segments before the read into an aligned, single-frame DMA buffer.
    pub(super) fn open_wan(name: &str) -> Result<Self, String> {
        Self::open_vnet(name, TUN_F_CSUM)
    }

    fn open_vnet(name: &str, offloads: libc::c_ulong) -> Result<Self, String> {
        Self::attach(name, offloads).or_else(|e| {
            eprintln!("[swifi] {name} vnet unavailable ({e}), retrying plain TAP");
            Self::open_plain(name)
        })
    }

    pub(super) fn open_plain(name: &str) -> Result<Self, String> {
        Self::attach(name, 0)
    }

    fn attach(name: &str, offloads: libc::c_ulong) -> Result<Self, String> {
        let vnet = offloads != 0;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .map_err(|e| format!("open /dev/net/tun: {e}"))?;
        let mut ifr = IfReq {
            ifr_name: [0u8; 16],
            ifr_flags: IFF_TAP | IFF_NO_PI | match offloads {
                0 => 0,
                TUN_F_CSUM => IFF_VNET_HDR | IFF_NAPI,
                _ => IFF_VNET_HDR,
            },
            _pad: [0u8; 22],
        };
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(15);
        ifr.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
        if rc < 0 {
            return Err(format!(
                "ioctl(TUNSETIFF, {name}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if vnet {
            let size = gso::PREFIX as libc::c_int;
            let fd = f.as_raw_fd();
            if unsafe { libc::ioctl(fd, TUNSETVNETHDRSZ as _, &size) } < 0
                || unsafe { libc::ioctl(fd, TUNSETOFFLOAD as _, offloads) } < 0
            {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
        Ok(Self {
            vnet,
            name: name.to_string(),
            fd: f.into_raw_fd(),
        })
    }

    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    pub fn read_nonblock(&self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        self.read_result(n)
    }

    pub(super) fn read_wan(&self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        // One guard byte distinguishes an oversized/truncated read from a full frame.
        let buf = &mut buf[..WAN_FRAME + 1];
        let mut h = [0u8; gso::PREFIX];
        let prefix = if self.vnet { h.len() } else { 0 };
        let iov = [
            libc::iovec { iov_base: h.as_mut_ptr().cast(), iov_len: prefix },
            libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() },
        ];
        let Some(n) = self.read_result(unsafe { libc::readv(self.fd, iov.as_ptr(), 2) })? else {
            return Ok(None);
        };
        let n = n.saturating_sub(prefix);
        if !(14..=WAN_FRAME).contains(&n) || gso::complete_frame(&h, &mut buf[..n]).is_none() {
            return Err("invalid WAN TAP frame".into());
        }
        Ok(Some(n))
    }

    fn read_result(&self, n: isize) -> Result<Option<usize>, String> {
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EAGAIN)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                return Ok(None);
            }
            return Err(format!("tap read({}): {err}", self.name));
        }
        Ok(Some(n as usize))
    }

    pub fn write_nonblock(&self, frame: &[u8]) -> Result<usize, String> {
        let hdr = [0u8; gso::PREFIX];
        let iov = [
            libc::iovec {
                iov_base: hdr.as_ptr() as *mut _,
                iov_len: hdr.len(),
            },
            libc::iovec {
                iov_base: frame.as_ptr() as *mut _,
                iov_len: frame.len(),
            },
        ];
        let n = unsafe {
            if self.vnet {
                libc::writev(self.fd, iov.as_ptr(), 2)
            } else {
                libc::write(self.fd, frame.as_ptr().cast(), frame.len())
            }
        };
        if n < 0 {
            Err(format!(
                "tap write({}): {}",
                self.name,
                std::io::Error::last_os_error()
            ))
        } else {
            Ok((n as usize).saturating_sub(if self.vnet { gso::PREFIX } else { 0 }))
        }
    }
}

impl Drop for TapDevice {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

// !HEURISTIC!: cover a few DMA loop turns, bounding queued bytes and shutdown latency.
const BATCH: usize = 64;
const WAIT: Duration = Duration::from_millis(10);
use crate::mac::frame::MAX_ETH_FRAME as LAN_FRAME;

#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

pub struct TapWorkers {
    down: Receiver<Batch>,
    recycle: SyncSender<Batch>,
    up: SyncSender<Vec<u8>>,
    free: Receiver<Vec<u8>>,
    running: Arc<AtomicBool>,
    threads: [JoinHandle<()>; 2],
}

impl TapWorkers {
    pub fn start(tap: TapDevice) -> Self {
        // !HEURISTIC!: eight downlink batches and four RX drains of uplink capacity.
        const DOWN: usize = 8;
        const UP: usize = BATCH * 4;
        let (output, down) = sync_channel(DOWN);
        let (recycle, pool) = sync_channel(DOWN);
        for _ in 0..DOWN {
            recycle
                .send(Batch {
                    bytes: Vec::with_capacity(BATCH * LAN_FRAME),
                    ends: Vec::with_capacity(BATCH),
                })
                .unwrap();
        }
        let (up, input) = sync_channel::<Vec<u8>>(UP);
        let (release, free) = sync_channel(UP);
        for _ in 0..UP {
            release.send(Vec::with_capacity(4096)).unwrap();
        }
        let running = Arc::new(AtomicBool::new(true));
        let tap = Arc::new(tap);
        let (reader, active) = (tap.clone(), running.clone());
        let rx = thread::spawn(move || {
            let mut buf = vec![0; gso::MAX_FRAME + gso::PREFIX];
            let mut poll = libc::pollfd {
                fd: reader.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // The bounded pool applies backpressure before another TAP read.
            // Dropping recycle wakes a reader waiting on a saturated queue.
            while let Ok(mut batch) = pool.recv() {
                while active.load(Ordering::Relaxed) {
                    if unsafe { libc::poll(&mut poll, 1, WAIT.as_millis() as _) } <= 0 {
                        continue;
                    }
                    for _ in 0..BATCH {
                        let n = match reader.read_nonblock(&mut buf) {
                            Ok(Some(n)) if n != 0 => n,
                            Ok(None) => break,
                            _ => {
                                thread::sleep(WAIT);
                                break;
                            }
                        };
                        let jumbo = n > LAN_FRAME + gso::PREFIX;
                        // Keep a whole normal GSO read together for one MAC drain.
                        let flush = |b: &mut Batch| {
                            if output.send(std::mem::take(b)).is_err() {
                                return false;
                            }
                            let Ok(next) = pool.recv() else {
                                return false;
                            };
                            *b = next;
                            true
                        };
                        if jumbo && !batch.ends.is_empty() && !flush(&mut batch) {
                            return;
                        }
                        let _ = gso::segment(&mut buf[..n], reader.vnet, |frame| {
                            if !active.load(Ordering::Relaxed)
                                || !(14..=LAN_FRAME).contains(&frame.len())
                            {
                                return;
                            }
                            if batch.ends.len() == BATCH && !flush(&mut batch) {
                                return;
                            }
                            batch.bytes.extend_from_slice(frame);
                            batch.ends.push(batch.bytes.len());
                        });
                        if batch.ends.len() == BATCH || jumbo {
                            break;
                        }
                    }
                    if !batch.ends.is_empty() {
                        break;
                    }
                }
                if !active.load(Ordering::Relaxed) || output.send(batch).is_err() {
                    break;
                }
            }
        });
        let tx = thread::spawn(move || {
            while let Ok(frame) = input.recv() {
                let _ = tap.write_nonblock(&frame);
                if release.send(frame).is_err() {
                    break;
                }
            }
        });
        Self {
            down,
            recycle,
            up,
            free,
            running,
            threads: [rx, tx],
        }
    }

    pub fn enqueue(&self, frame: &[u8]) {
        // Only drop under uplink congestion. Never block the radio for Linux.
        if let Ok(mut buf) = self.free.try_recv() {
            buf.clear();
            buf.extend_from_slice(frame);
            let _ = self.up.try_send(buf);
        }
    }

    pub fn drain(&self, mut emit: impl FnMut(&[u8])) -> bool {
        let mut count = 0;
        while count < BATCH {
            let Ok(mut b) = self.down.try_recv() else {
                break;
            };
            let mut start = 0;
            for end in b.ends.drain(..) {
                emit(&b.bytes[start..end]);
                start = end;
                count += 1;
            }
            b.bytes.clear();
            let _ = self.recycle.try_send(b);
        }
        count != 0
    }

    pub fn stop(self) {
        self.running.store(false, Ordering::Relaxed);
        drop(self.recycle);
        drop(self.up);
        for t in self.threads {
            t.join().unwrap();
        }
    }
}

fn run_cmd(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Configure `tap0` (`lan_cidr`), optional `wan100g` (MTU 9000 + static IP/gateway or DHCP),
/// `/proc/sys/net/ipv4/ip_forward`, and NAT masquerade via `crate::net::configure_nat_masquerade`
/// (`nft` -> `iptables` -> `iptables-legacy` -> `/usr/sbin/iptables-legacy`). Propagates errors
/// loudly when the selected WAN interface, TAP, static address/route, or NAT setup fails, while
/// never touching the `eth0` management interface when `wan_port == "100g"`.
/// DHCPv4 on `tap0` is served natively by `swifi`'s built-in pure-Rust DHCPv4 server (`crate::net::dhcp`).
pub fn configure_router_network(
    tap_if: &str,
    lan_cidr: &str,
    wan_if: &str,
    wan_100g_iface: Option<&str>,
    wan_mode: &str,
    wan_ip: &str,
    wan_gateway: &str,
) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let lan_ip = lan_cidr.split('/').next().unwrap_or("192.168.88.1");
    let lan_net = {
        let parts: Vec<&str> = lan_ip.split('.').collect();
        if parts.len() == 4 {
            format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2])
        } else {
            "192.168.88.0/24".to_string()
        }
    };

    let _ = run_cmd("ip", &["addr", "flush", "dev", tap_if]);
    if run_cmd("ip", &["addr", "add", lan_cidr, "dev", tap_if])
        && run_cmd("ip", &["link", "set", tap_if, "up"])
    {
        notes.push(format!("{tap_if} configured at {lan_cidr}"));
    } else {
        return Err(format!(
            "failed to configure LAN TAP {tap_if} at {lan_cidr}"
        ));
    }

    let is_100g_wan = wan_100g_iface
        .map(|w| !w.is_empty() && w == wan_if)
        .unwrap_or(false);

    if let Some(w100) = wan_100g_iface {
        if !w100.is_empty() {
            // Brief wait if `wan100g` TAP is still initializing in the DMA worker thread
            let sys_p = format!("/sys/class/net/{w100}");
            for _ in 0..30 {
                if Path::new(&sys_p).exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if Path::new(&sys_p).exists() {
                if !run_cmd("ip", &["link", "set", w100, "mtu", "9000", "up"]) && is_100g_wan {
                    return Err(format!(
                        "failed to bring up 100GbE WAN interface {w100} (MTU 9000)"
                    ));
                }
                notes.push(format!("{w100} (100GbE QSFP28) MTU 9000 up"));
            } else if is_100g_wan {
                return Err(format!(
                    "selected 100GbE WAN interface '{w100}' did not appear in /sys/class/net"
                ));
            }
        }
    }

    if wan_if.is_empty() {
        return Err("active WAN interface is empty".into());
    }
    if !Path::new(&format!("/sys/class/net/{wan_if}")).exists() {
        return Err(format!("selected WAN interface '{wan_if}' does not exist"));
    }

    // Apply static IPv4 / gateway ONLY to the selected `wan_if`.
    // When `wan_port == "100g"`, `eth0` management address & local subnet route are never touched.
    if wan_mode.eq_ignore_ascii_case("static") && !wan_ip.trim().is_empty() {
        if !run_cmd("ip", &["link", "set", wan_if, "up"]) {
            return Err(format!("failed to bring up WAN interface {wan_if}"));
        }
        if !run_cmd("ip", &["addr", "replace", wan_ip.trim(), "dev", wan_if]) {
            return Err(format!(
                "failed to assign static IPv4 {} to {wan_if}",
                wan_ip.trim()
            ));
        }
        notes.push(format!("{wan_if} static IPv4 set to {}", wan_ip.trim()));
        if !wan_gateway.trim().is_empty() {
            // Use `route replace default` on `wan_if` so eth0's connected management subnet route stays intact!
            if !run_cmd(
                "ip",
                &[
                    "route",
                    "replace",
                    "default",
                    "via",
                    wan_gateway.trim(),
                    "dev",
                    wan_if,
                ],
            ) {
                return Err(format!(
                    "failed to configure default route via {} dev {wan_if}",
                    wan_gateway.trim()
                ));
            }
            notes.push(format!(
                "default route via {} dev {wan_if}",
                wan_gateway.trim()
            ));
        }
    } else if is_100g_wan && wan_mode.eq_ignore_ascii_case("dhcp") {
        let _ = run_cmd("ip", &["link", "set", wan_if, "up"]);
        if run_cmd("udhcpc", &["-n", "-q", "-i", wan_if]) || run_cmd("dhclient", &["-1", wan_if]) {
            notes.push(format!("{wan_if} DHCPv4 lease acquired"));
        } else {
            notes.push(format!(
                "info: {wan_if} link up (configure static wan_ip/wan_gateway if no upstream DHCP)"
            ));
        }
    }

    fs::write("/proc/sys/net/ipv4/ip_forward", "1\n")
        .map_err(|e| format!("failed to enable /proc/sys/net/ipv4/ip_forward: {e}"))?;
    notes.push("ipv4 forwarding enabled".into());

    // Single source of truth for NAT masquerade (`nft` -> `iptables` -> `iptables-legacy` -> `/usr/sbin/iptables-legacy`)
    let (_backend, nat_note) = crate::net::configure_nat_masquerade(tap_if, &lan_net, wan_if)?;
    notes.push(nat_note);
    Ok(notes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DhcpLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub expires_epoch: u64,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

/// Merge built-in Rust DHCPv4 leases, optional system lease files, and Linux `/proc/net/arp`.
pub fn read_dhcp_leases(builtin: &[DhcpLease]) -> Vec<DhcpLease> {
    let mut by_mac: BTreeMap<String, DhcpLease> = BTreeMap::new();
    for l in builtin {
        by_mac.insert(l.mac.to_ascii_lowercase(), l.clone());
    }
    for path in [
        "/tmp/dnsmasq_wifi8.leases",
        "/var/lib/misc/dnsmasq.leases",
        "/var/lib/dnsmasq/dnsmasq.leases",
    ] {
        if let Ok(txt) = fs::read_to_string(path) {
            for line in txt.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let mac = parts[1].to_ascii_lowercase();
                    by_mac.entry(mac.clone()).or_insert_with(|| DhcpLease {
                        mac,
                        ip: parts[2].to_string(),
                        hostname: if parts[3] == "*" {
                            String::new()
                        } else {
                            parts[3].to_string()
                        },
                        expires_epoch: parts[0].parse().unwrap_or(0),
                        source: "dnsmasq".into(),
                        interface: None,
                    });
                }
            }
        }
    }
    if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 6 && parts[3] != "00:00:00:00:00:00" {
                let mac = parts[3].to_ascii_lowercase();
                by_mac.entry(mac.clone()).or_insert_with(|| DhcpLease {
                    mac,
                    ip: parts[0].to_string(),
                    hostname: String::new(),
                    expires_epoch: 0,
                    source: "arp".into(),
                    interface: Some(parts[5].to_string()),
                });
            }
        }
    }
    by_mac.into_values().collect()
}

pub fn netdev_operstate(iface: &str) -> String {
    fs::read_to_string(format!("/sys/class/net/{iface}/operstate"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "absent".into())
}

pub fn netdev_ipv4(iface: &str) -> Option<String> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = parts.iter().position(|&p| p == "inet") {
            if let Some(cidr) = parts.get(pos + 1) {
                return Some((*cidr).to_string());
            }
        }
    }
    None
}

pub fn netdev_stats_bytes(iface: &str) -> (u64, u64) {
    let rx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/rx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let tx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/tx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    (rx, tx)
}

#[test]
fn tap_worker_framing_and_shutdown() {
    use std::os::unix::net::UnixDatagram;
    for vnet in [false, true] {
        let (tap, kernel) = UnixDatagram::pair().unwrap();
        tap.set_nonblocking(true).unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let worker = TapWorkers::start(TapDevice {
            name: "test".into(),
            fd: tap.into_raw_fd(),
            vnet,
        });
        let mut wire = vec![0; if vnet { gso::PREFIX } else { 0 }];
        let eth = [0x44; 1514];
        wire.extend_from_slice(&eth);
        kernel.send(&wire).unwrap();
        let b = worker.down.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(b.bytes, eth);
        worker.recycle.send(b).unwrap();
        worker.enqueue(&eth);
        let mut frame = [0; 1600];
        let n = kernel.recv(&mut frame).unwrap();
        assert_eq!(&frame[..n], &wire);
        kernel.set_nonblocking(true).unwrap();
        for _ in 0..1024 {
            let _ = kernel.send(&wire);
        }
        worker.stop();
    }
}

#[test]
fn wan_dma_vnet_framing_checksum_and_size_limits() {
    use std::os::unix::net::UnixDatagram;
    for vnet in [false, true] {
        let (fd, kernel) = UnixDatagram::pair().unwrap();
        fd.set_nonblocking(true).unwrap();
        let tap = TapDevice { name: "wan".into(), fd: fd.into_raw_fd(), vnet };
        let mut dma = [0x55; WAN_FRAME + 1];
        let mut wire = vec![0; if vnet { gso::PREFIX } else { 0 }];
        wire.extend_from_slice(&dma[..WAN_FRAME]);
        assert_eq!(tap.write_nonblock(&dma[..WAN_FRAME]).unwrap(), WAN_FRAME);
        let mut rx = vec![0; wire.len()];
        assert_eq!(kernel.recv(&mut rx).unwrap(), wire.len());
        assert_eq!(rx, wire);
        dma.fill(0);
        kernel.send(&wire).unwrap();
        assert_eq!(tap.read_wan(&mut dma).unwrap(), Some(WAN_FRAME));
        assert_eq!(&dma[..WAN_FRAME], &[0x55; WAN_FRAME]);
        wire.push(0);
        kernel.send(&wire).unwrap();
        assert!(tap.read_wan(&mut dma).is_err());
        if vnet {
            wire.resize(gso::PREFIX + 60, 0);
            wire.fill(0);
            wire[0] = 1;
            wire[6..8].copy_from_slice(&34u16.to_ne_bytes());
            wire[8..10].copy_from_slice(&16u16.to_ne_bytes());
            wire[gso::PREFIX + 51] = 1;
            kernel.send(&wire).unwrap();
            assert_eq!(tap.read_wan(&mut dma).unwrap(), Some(60));
            assert_eq!(&dma[50..52], &[0xff, 0xfe]);
            wire[1] = 1;
            kernel.send(&wire).unwrap();
            assert!(tap.read_wan(&mut dma).is_err());
        }
        assert_eq!(tap.read_wan(&mut dma).unwrap(), None);
    }
}
