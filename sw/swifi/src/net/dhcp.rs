// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Built-In Pure-Rust RFC 2131 DHCPv4 Server on `tap0` (Zero External Dependencies!).
//!
//! Eliminates `dnsmasq` / `dhcpd` requirements on stock PYNQ RFSoC 4x2 rootfs.
//! Handles `DISCOVER -> OFFER`, `REQUEST -> ACK/NAK`, `RELEASE`, and `INFORM`,
//! serving `network.dhcp_range`, subnet mask, router (`network.lan_ip`), and `network.dns_servers`,
//! and exposes live leases via `GET /api/v1/network/leases`.

use crate::abi::{fmt_mac, wall_time_secs};
use crate::hw::tap::DhcpLease;
use std::collections::HashMap;
use std::ffi::CString;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const OP_BOOTREQUEST: u8 = 1;
const OP_BOOTREPLY: u8 = 2;

const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_DECLINE: u8 = 4;
const MSG_ACK: u8 = 5;
const MSG_NAK: u8 = 6;
const MSG_RELEASE: u8 = 7;
const MSG_INFORM: u8 = 8;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_RENEWAL_T1: u8 = 58;
const OPT_REBIND_T2: u8 = 59;
const OPT_END: u8 = 255;

#[derive(Clone, Debug)]
pub struct DhcpPoolConfig {
    pub server_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    pub lease_secs: u32,
    pub dns_servers: Vec<Ipv4Addr>,
}

impl DhcpPoolConfig {
    pub fn from_router_network(
        lan_cidr: &str,
        dhcp_range: &str,
        dns_list: &[String],
    ) -> Result<Self, String> {
        let (ip_s, prefix_s) = lan_cidr.split_once('/').unwrap_or((lan_cidr, "24"));
        let server_ip: Ipv4Addr = ip_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid lan_ip '{lan_cidr}'"))?;
        let prefix: u32 = prefix_s.trim().parse().unwrap_or(24).min(30);
        let mask_u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let subnet_mask = Ipv4Addr::from(mask_u32);

        let parts: Vec<&str> = dhcp_range.split(',').map(|s| s.trim()).collect();
        if parts.len() < 2 {
            return Err(format!("invalid dhcp_range '{dhcp_range}'"));
        }
        let pool_start: Ipv4Addr = parts[0]
            .parse()
            .map_err(|_| format!("invalid dhcp_range start '{}'", parts[0]))?;
        let pool_end: Ipv4Addr = parts[1]
            .parse()
            .map_err(|_| format!("invalid dhcp_range end '{}'", parts[1]))?;
        if u32::from(pool_start) > u32::from(pool_end) {
            return Err("dhcp_range start > end".into());
        }
        let lease_secs = parts
            .get(2)
            .map(|s| parse_lease_duration(s))
            .unwrap_or(43200)
            .clamp(300, 604800);

        let mut dns_servers: Vec<Ipv4Addr> = dns_list
            .iter()
            .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
            .collect();
        if dns_servers.is_empty() {
            dns_servers.push(server_ip);
        }

        Ok(Self {
            server_ip,
            subnet_mask,
            pool_start,
            pool_end,
            lease_secs,
            dns_servers,
        })
    }
}

fn parse_lease_duration(s: &str) -> u32 {
    let t = s.trim().to_ascii_lowercase();
    if let Some(h) = t.strip_suffix('h') {
        h.parse::<u32>().unwrap_or(12).saturating_mul(3600)
    } else if let Some(m) = t.strip_suffix('m') {
        m.parse::<u32>().unwrap_or(60).saturating_mul(60)
    } else if let Some(d) = t.strip_suffix('d') {
        d.parse::<u32>().unwrap_or(1).saturating_mul(86400)
    } else {
        t.trim_end_matches('s').parse::<u32>().unwrap_or(43200)
    }
}

#[derive(Clone, Debug)]
struct LeaseEntry {
    ip: Ipv4Addr,
    hostname: String,
    expires_epoch: u64,
    committed: bool,
}

#[derive(Clone, Debug)]
pub struct DhcpState {
    pub cfg: DhcpPoolConfig,
    leases: HashMap<[u8; 6], LeaseEntry>,
    pub offers: u64,
    pub acks: u64,
    pub naks: u64,
}

impl DhcpState {
    pub fn new(cfg: DhcpPoolConfig) -> Self {
        Self {
            cfg,
            leases: HashMap::new(),
            offers: 0,
            acks: 0,
            naks: 0,
        }
    }

    pub fn update_config(&mut self, cfg: DhcpPoolConfig) {
        self.cfg = cfg;
    }

    pub fn snapshot_leases(&self, iface: &str) -> Vec<DhcpLease> {
        let now = wall_time_secs() as u64;
        let mut out = Vec::new();
        for (mac, ent) in &self.leases {
            if ent.committed && ent.expires_epoch >= now {
                out.push(DhcpLease {
                    mac: fmt_mac(mac),
                    ip: ent.ip.to_string(),
                    hostname: ent.hostname.clone(),
                    expires_epoch: ent.expires_epoch,
                    source: "swifi-dhcp".into(),
                    interface: Some(iface.to_string()),
                });
            }
        }
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        out
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        v >= u32::from(self.cfg.pool_start) && v <= u32::from(self.cfg.pool_end) && ip != self.cfg.server_ip
    }

    fn ip_held_by_other(&self, ip: Ipv4Addr, mac: &[u8; 6], now: u64) -> bool {
        self.leases
            .iter()
            .any(|(m, e)| m != mac && e.ip == ip && e.expires_epoch > now)
    }

    fn choose_ip(&self, mac: [u8; 6], requested: Option<Ipv4Addr>, now: u64) -> Option<Ipv4Addr> {
        if let Some(existing) = self.leases.get(&mac) {
            if self.in_pool(existing.ip) && !self.ip_held_by_other(existing.ip, &mac, now) {
                return Some(existing.ip);
            }
        }
        if let Some(req) = requested {
            if self.in_pool(req) && !self.ip_held_by_other(req, &mac, now) {
                return Some(req);
            }
        }
        let start = u32::from(self.cfg.pool_start);
        let end = u32::from(self.cfg.pool_end);
        for v in start..=end {
            let cand = Ipv4Addr::from(v);
            if cand != self.cfg.server_ip && !self.ip_held_by_other(cand, &mac, now) {
                return Some(cand);
            }
        }
        None
    }

    /// Process a raw RFC 2131 DHCPv4 UDP payload and return `(reply_bytes, broadcast_flag)`.
    pub fn handle_packet(&mut self, pkt: &[u8]) -> Option<(Vec<u8>, bool)> {
        if pkt.len() < 240 || pkt[0] != OP_BOOTREQUEST || pkt[1] != 1 || pkt[2] != 6 {
            return None;
        }
        if pkt[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }

        let xid = &pkt[4..8];
        let flags = u16::from_be_bytes([pkt[10], pkt[11]]);
        let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let giaddr = &pkt[24..28];
        let mut chaddr = [0u8; 6];
        chaddr.copy_from_slice(&pkt[28..34]);

        let mut msg_type = 0u8;
        let mut requested_ip: Option<Ipv4Addr> = None;
        let mut server_id: Option<Ipv4Addr> = None;
        let mut hostname = String::new();

        let mut i = 240usize;
        while i < pkt.len() {
            let opt = pkt[i];
            i += 1;
            if opt == 0 {
                continue;
            }
            if opt == OPT_END || i >= pkt.len() {
                break;
            }
            let len = pkt[i] as usize;
            i += 1;
            if i + len > pkt.len() {
                break;
            }
            let val = &pkt[i..i + len];
            i += len;
            match opt {
                OPT_MSG_TYPE if len == 1 => msg_type = val[0],
                OPT_REQUESTED_IP if len == 4 => {
                    requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_SERVER_ID if len == 4 => {
                    server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_HOSTNAME => {
                    hostname = String::from_utf8_lossy(val)
                        .chars()
                        .filter(|c| c.is_ascii_graphic() || *c == ' ')
                        .take(48)
                        .collect();
                }
                _ => {}
            }
        }

        if let Some(sid) = server_id {
            if sid != self.cfg.server_ip && msg_type != MSG_DISCOVER {
                return None;
            }
        }

        let now = wall_time_secs() as u64;
        let bcast = (flags & 0x8000) != 0 || ciaddr.is_unspecified();

        match msg_type {
            MSG_DISCOVER => {
                let yiaddr = self.choose_ip(chaddr, requested_ip, now)?;
                let prev_host = self
                    .leases
                    .get(&chaddr)
                    .map(|e| e.hostname.clone())
                    .unwrap_or_default();
                let hname = if !hostname.is_empty() { hostname } else { prev_host };
                // Short reservation (60 s) until REQUEST commits full lease
                self.leases.insert(
                    chaddr,
                    LeaseEntry {
                        ip: yiaddr,
                        hostname: hname,
                        expires_epoch: now + 60,
                        committed: false,
                    },
                );
                self.offers += 1;
                Some((
                    self.build_reply(MSG_OFFER, xid, flags, Ipv4Addr::UNSPECIFIED, yiaddr, giaddr, &chaddr, true),
                    true,
                ))
            }
            MSG_REQUEST => {
                let target = requested_ip
                    .or_else(|| if !ciaddr.is_unspecified() { Some(ciaddr) } else { None })
                    .or_else(|| self.leases.get(&chaddr).map(|e| e.ip));
                let Some(yiaddr) = target else {
                    self.naks += 1;
                    return Some((
                        self.build_reply(MSG_NAK, xid, flags, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, giaddr, &chaddr, false),
                        true,
                    ));
                };
                if !self.in_pool(yiaddr) || self.ip_held_by_other(yiaddr, &chaddr, now) {
                    self.naks += 1;
                    return Some((
                        self.build_reply(MSG_NAK, xid, flags, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, giaddr, &chaddr, false),
                        true,
                    ));
                }
                let prev_host = self
                    .leases
                    .get(&chaddr)
                    .map(|e| e.hostname.clone())
                    .unwrap_or_default();
                let hname = if !hostname.is_empty() { hostname } else { prev_host };
                self.leases.insert(
                    chaddr,
                    LeaseEntry {
                        ip: yiaddr,
                        hostname: hname,
                        expires_epoch: now + u64::from(self.cfg.lease_secs),
                        committed: true,
                    },
                );
                self.acks += 1;
                Some((
                    self.build_reply(MSG_ACK, xid, flags, ciaddr, yiaddr, giaddr, &chaddr, true),
                    bcast,
                ))
            }
            MSG_INFORM => {
                self.acks += 1;
                Some((
                    self.build_reply(MSG_ACK, xid, flags, ciaddr, Ipv4Addr::UNSPECIFIED, giaddr, &chaddr, false),
                    bcast,
                ))
            }
            MSG_RELEASE | MSG_DECLINE => {
                self.leases.remove(&chaddr);
                None
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_reply(
        &self,
        reply_type: u8,
        xid: &[u8],
        flags: u16,
        ciaddr: Ipv4Addr,
        yiaddr: Ipv4Addr,
        giaddr: &[u8],
        chaddr: &[u8; 6],
        include_lease_time: bool,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 240];
        out[0] = OP_BOOTREPLY;
        out[1] = 1; // Ethernet
        out[2] = 6; // MAC len
        out[4..8].copy_from_slice(xid);
        out[10..12].copy_from_slice(&flags.to_be_bytes());
        out[12..16].copy_from_slice(&ciaddr.octets());
        out[16..20].copy_from_slice(&yiaddr.octets());
        out[20..24].copy_from_slice(&self.cfg.server_ip.octets());
        out[24..28].copy_from_slice(giaddr);
        out[28..34].copy_from_slice(chaddr);
        out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        // Option 53: DHCP Message Type
        out.extend_from_slice(&[OPT_MSG_TYPE, 1, reply_type]);
        // Option 54: Server Identifier
        out.extend_from_slice(&[OPT_SERVER_ID, 4]);
        out.extend_from_slice(&self.cfg.server_ip.octets());

        if reply_type != MSG_NAK {
            if include_lease_time {
                out.extend_from_slice(&[OPT_LEASE_TIME, 4]);
                out.extend_from_slice(&self.cfg.lease_secs.to_be_bytes());
                out.extend_from_slice(&[OPT_RENEWAL_T1, 4]);
                out.extend_from_slice(&(self.cfg.lease_secs / 2).to_be_bytes());
                out.extend_from_slice(&[OPT_REBIND_T2, 4]);
                out.extend_from_slice(&((self.cfg.lease_secs * 7) / 8).to_be_bytes());
            }
            // Option 1: Subnet Mask
            out.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
            out.extend_from_slice(&self.cfg.subnet_mask.octets());
            // Option 3: Router / Default Gateway
            out.extend_from_slice(&[OPT_ROUTER, 4]);
            out.extend_from_slice(&self.cfg.server_ip.octets());
            // Option 6: DNS Servers
            let dns_len = (self.cfg.dns_servers.len().min(4) * 4) as u8;
            if dns_len > 0 {
                out.extend_from_slice(&[OPT_DNS, dns_len]);
                for dns in self.cfg.dns_servers.iter().take(4) {
                    out.extend_from_slice(&dns.octets());
                }
            }
        }
        out.push(OPT_END);
        // RFC 2131 / BOOTP clients often expect minimum 300-byte UDP payload
        if out.len() < 300 {
            out.resize(300, 0);
        }
        out
    }
}

pub struct DhcpServerHandle {
    pub iface: String,
    pub state: Arc<Mutex<DhcpState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DhcpServerHandle {
    pub fn start(iface: &str, cfg: DhcpPoolConfig) -> Result<Self, String> {
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67))
            .map_err(|e| format!("bind DHCPv4 UDP :67: {e}"))?;
        let _ = sock.set_broadcast(true);
        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));

        let raw_fd = sock.as_raw_fd();
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int) as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if let Ok(c_if) = CString::new(iface) {
                libc::setsockopt(
                    raw_fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    c_if.as_ptr() as *const libc::c_void,
                    (iface.len() + 1) as libc::socklen_t,
                );
            }
        }

        let state = Arc::new(Mutex::new(DhcpState::new(cfg)));
        let state_c = Arc::clone(&state);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let iface_name = iface.to_string();

        let thread = thread::Builder::new()
            .name(format!("swifi-dhcp-{iface}"))
            .spawn(move || {
                let mut buf = [0u8; 1500];
                let bcast_dst = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);
                while !stop_c.load(Ordering::Relaxed) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => {
                            let reply = {
                                let mut g = state_c.lock().unwrap();
                                g.handle_packet(&buf[..n])
                            };
                            if let Some((pkt, force_bcast)) = reply {
                                let dst = if !force_bcast && !src.ip().is_unspecified() {
                                    src
                                } else {
                                    std::net::SocketAddr::V4(bcast_dst)
                                };
                                let _ = sock.send_to(&pkt, dst);
                            }
                        }
                        Err(_) => continue,
                    }
                }
            })
            .map_err(|e| format!("spawn DHCPv4 thread: {e}"))?;

        Ok(Self {
            iface: iface_name,
            state,
            stop,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for DhcpServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Parse `/proc/net/udp` lines and return `(local_addr:port, inode)` for any socket bound to `port`.
/// Used by `swifi preflight` (`P1-3`) to detect conflicting DHCP servers (e.g. PYNQ's `isc-dhcp-server`
/// bound to `0.0.0.0:67`) without needing root or external `ss`/`lsof` tools.
pub fn parse_proc_net_udp_port_listeners(proc_net_udp: &str, port: u16) -> Vec<(String, u64)> {
    let mut found = Vec::new();
    for line in proc_net_udp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(p) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if p != port {
            continue;
        }
        let ip_str = u32::from_str_radix(ip_hex, 16)
            .map(|raw| Ipv4Addr::from(raw.to_le_bytes()).to_string())
            .unwrap_or_else(|_| ip_hex.to_string());
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        found.push((format!("{ip_str}:{p}"), inode));
    }
    found
}

/// Inspect `/proc/net/udp` (and `/proc/<pid>/fd` when readable) for existing UDP `:67` DHCPv4 listeners.
pub fn detect_dhcp_port67_conflicts() -> Vec<String> {
    let Ok(txt) = std::fs::read_to_string("/proc/net/udp") else {
        return Vec::new();
    };
    let listeners = parse_proc_net_udp_port_listeners(&txt, 67);
    if listeners.is_empty() {
        return Vec::new();
    }
    // Best-effort resolve socket inode -> process comm/pid (skip our own process if already running).
    let mut inode_to_proc: HashMap<u64, String> = HashMap::new();
    let my_pid = std::process::id();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for ent in entries.flatten() {
            let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let fd_dir = ent.path().join("fd");
            let Ok(fds) = std::fs::read_dir(&fd_dir) else {
                continue;
            };
            let comm = std::fs::read_to_string(ent.path().join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".into());
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path()) {
                    let s = link.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                        if let Ok(ino) = rest.parse::<u64>() {
                            if pid == my_pid {
                                inode_to_proc.insert(ino, format!("self(pid={pid})"));
                            } else {
                                inode_to_proc.insert(ino, format!("{comm}(pid={pid})"));
                            }
                        }
                    }
                }
            }
        }
    }
    listeners
        .into_iter()
        .filter_map(|(addr, ino)| match inode_to_proc.get(&ino) {
            Some(p) if p.starts_with("self(") => None,
            Some(p) => Some(format!("{addr} owned by {p}")),
            None => Some(format!("{addr} (inode {ino})")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_pkt(
        msg_type: u8,
        xid: [u8; 4],
        mac: [u8; 6],
        ciaddr: Ipv4Addr,
        req_ip: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
        hostname: Option<&str>,
    ) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = OP_BOOTREQUEST;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&xid);
        p[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
        p[12..16].copy_from_slice(&ciaddr.octets());
        p[28..34].copy_from_slice(&mac);
        p[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        p.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
        if let Some(ip) = req_ip {
            p.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
            p.extend_from_slice(&ip.octets());
        }
        if let Some(sid) = server_id {
            p.extend_from_slice(&[OPT_SERVER_ID, 4]);
            p.extend_from_slice(&sid.octets());
        }
        if let Some(h) = hostname {
            p.push(OPT_HOSTNAME);
            p.push(h.len() as u8);
            p.extend_from_slice(h.as_bytes());
        }
        p.push(OPT_END);
        p
    }

    fn extract_opt(pkt: &[u8], code: u8) -> Option<Vec<u8>> {
        let mut i = 240;
        while i < pkt.len() {
            let o = pkt[i];
            i += 1;
            if o == 0 { continue; }
            if o == OPT_END || i >= pkt.len() { break; }
            let l = pkt[i] as usize;
            i += 1;
            if i + l > pkt.len() { break; }
            if o == code { return Some(pkt[i..i + l].to_vec()); }
            i += l;
        }
        None
    }

    #[test]
    fn dhcpv4_full_discover_offer_request_ack_nak_release_inform() {
        let cfg = DhcpPoolConfig::from_router_network(
            "192.168.88.1/24",
            "192.168.88.50,192.168.88.150,12h",
            &["8.8.8.8".into(), "1.1.1.1".into()],
        )
        .unwrap();
        let mut st = DhcpState::new(cfg);
        let mac1 = [0x94, 0x8b, 0xc1, 0x42, 0x10, 0x01];
        let mac2 = [0xaa, 0x01, 0x31, 0xf3, 0x64, 0xfd];
        let xid = [0x12, 0x34, 0x56, 0x78];

        // 1. DISCOVER -> OFFER (192.168.88.50)
        let disc = make_client_pkt(MSG_DISCOVER, xid, mac1, Ipv4Addr::UNSPECIFIED, None, None, Some("OnePlus-13"));
        let (offer, bcast) = st.handle_packet(&disc).unwrap();
        assert!(bcast);
        assert_eq!(offer[0], OP_BOOTREPLY);
        assert_eq!(&offer[4..8], &xid);
        let offered = Ipv4Addr::new(offer[16], offer[17], offer[18], offer[19]);
        assert_eq!(offered, Ipv4Addr::new(192, 168, 88, 50));
        assert_eq!(extract_opt(&offer, OPT_MSG_TYPE).unwrap(), vec![MSG_OFFER]);
        assert_eq!(extract_opt(&offer, OPT_ROUTER).unwrap(), vec![192, 168, 88, 1]);
        assert_eq!(extract_opt(&offer, OPT_SUBNET_MASK).unwrap(), vec![255, 255, 255, 0]);
        assert_eq!(extract_opt(&offer, OPT_DNS).unwrap(), vec![8, 8, 8, 8, 1, 1, 1, 1]);

        // 2. REQUEST -> ACK commits lease
        let req = make_client_pkt(
            MSG_REQUEST,
            xid,
            mac1,
            Ipv4Addr::UNSPECIFIED,
            Some(offered),
            Some(Ipv4Addr::new(192, 168, 88, 1)),
            Some("OnePlus-13"),
        );
        let (ack, _) = st.handle_packet(&req).unwrap();
        assert_eq!(extract_opt(&ack, OPT_MSG_TYPE).unwrap(), vec![MSG_ACK]);
        let leases = st.snapshot_leases("tap0");
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip, "192.168.88.50");
        assert_eq!(leases[0].hostname, "OnePlus-13");

        // 3. Conflicting REQUEST from mac2 for 192.168.88.50 -> NAK
        let bad_req = make_client_pkt(MSG_REQUEST, [9, 9, 9, 9], mac2, Ipv4Addr::UNSPECIFIED, Some(offered), None, None);
        let (nak, _) = st.handle_packet(&bad_req).unwrap();
        assert_eq!(extract_opt(&nak, OPT_MSG_TYPE).unwrap(), vec![MSG_NAK]);

        // 4. INFORM -> ACK with options, no new lease
        let inf = make_client_pkt(MSG_INFORM, [7, 7, 7, 7], mac2, Ipv4Addr::new(192, 168, 88, 99), None, None, None);
        let (inf_ack, _) = st.handle_packet(&inf).unwrap();
        assert_eq!(extract_opt(&inf_ack, OPT_MSG_TYPE).unwrap(), vec![MSG_ACK]);
        assert_eq!(st.snapshot_leases("tap0").len(), 1);

        // 5. RELEASE clears lease
        let rel = make_client_pkt(MSG_RELEASE, xid, mac1, offered, None, Some(Ipv4Addr::new(192, 168, 88, 1)), None);
        assert!(st.handle_packet(&rel).is_none());
        assert!(st.snapshot_leases("tap0").is_empty());

        // 6. P1-3: `/proc/net/udp` UDP :67 (0x0043) conflict parser detects `0.0.0.0:67`
        let sample_proc = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   12: 00000000:0043 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 18422 2 0000000000000000 0\n\
   13: 0158A8C0:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 18999 2 0000000000000000 0\n";
        let hits = parse_proc_net_udp_port_listeners(sample_proc, 67);
        assert_eq!(hits, vec![("0.0.0.0:67".to_string(), 18422)]);
    }
}
