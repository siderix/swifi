// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! PL `wifi8_fastpath` control plane (PL `v11`): which connections the PL carries.
//!
//! - Linux netfilter stays the translation authority. The daemon moves both sides of it (station
//!   frames to and from the LAN TAP, `wan100g` frames to and from `wan_dma`), so it learns a
//!   connection by seeing one packet before and after Linux's translation: same protocol, remote
//!   address and port, length, and for TCP the same sequence and acknowledgement numbers (for UDP
//!   the IP identification), within [`FP_MATCH_WINDOW_NS`], with exactly one candidate mapping.
//!   No kernel connection list is read.
//! - A station's slot takes `TID 0` only while it carries at least one connection
//!   (`FP_OP_SET_STA`), and gives it back (`FP_OP_FLUSH_STA`) when its last connection ends
//!   (TCP FIN / RST seen in software, or 30 idle polls of the PL hit bitmap). While the PL owns
//!   `TID 0`, software frames for that station use `TID 6`; the flush reply returns `next_sn`.
//! - Every reason a learned connection is not carried has a counter in [`FpRefusals`].
//! - Gated by `PHY_CAP_FASTPATH_V11`.

use super::timing::{FP_AGG_WAIT_US_ABI_REV1, FP_BA_STALL_FORGET_NS, FP_BA_STALL_TIMEOUTS, FP_BA_STALL_HOLD_MAX_DOUBLINGS, FP_BA_STALL_HOLD_NS, FP_CONN_IDLE_NS, FP_MAINTENANCE_NS, FP_MATCH_WINDOW_NS, FP_PENDING_NS, FP_RATE_POLL_NS};
use crate::abi::{
    fmt_mac, fp_cmd_word0, parse_mac, FpSetFlowCmd, FpSetStaCmd, FpSetStaRateCmd, FpStatReply, Wifi8Ctrl,
    FP_MAX_AGG_MPDUS, FP_MAX_FLOWS, FP_MAX_STA_SLOTS, FP_OP_FLUSH_STA, FP_OP_QUERY_STAT, FP_OP_RESET_ALL, FP_OP_SET_LINK1,
};
use crate::hw::RadioHal;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

/// Dedicated SW QoS TID used for non-offloaded frames targeting a STA whose `TID 0` is
/// currently owned by PL `wifi8_fastpath` (eliminates any `TID 0` SN collision!).
pub const FP_SW_SIDE_TID: u8 = 6;

/// Idle polls of the PL hit bitmap before a connection leaves the PL.
const FP_IDLE_EVICT_POLLS: u8 = (FP_CONN_IDLE_NS / FP_MAINTENANCE_NS) as u8;
/// !HEURISTIC!: unmatched headers kept per side (oldest dropped first).
const FP_MATCH_CAP: usize = 512;

/// Transport fields of one IPv4 TCP / UDP packet: enough to recognize the same packet on both
/// sides of Linux's address translation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct L4Head {
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub sport: u16,
    pub dport: u16,
    /// TCP: sequence number; UDP: IP identification.
    pub a: u32,
    /// TCP: acknowledgement number; UDP: 0.
    pub b: u32,
    pub ip_len: u16,
    /// TCP flags (0 for UDP).
    pub tcp_flags: u8,
    /// The PL can carry it: no IPv4 options, no fragment, at most 1500 bytes.
    pub carryable: bool,
}

impl L4Head {
    pub fn parse(eth: &[u8]) -> Option<Self> {
        if eth.len() < 34 || eth[12..14] != [0x08, 0x00] || eth[14] >> 4 != 4 {
            return None;
        }
        let ip = &eth[14..];
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        let proto = ip[9];
        if !(proto == 6 || proto == 17) || ihl < 20 || ip.len() < ihl + if proto == 6 { 20 } else { 8 } {
            return None;
        }
        let ip_len = u16::from_be_bytes([ip[2], ip[3]]);
        let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x3FFF;
        let l4 = &ip[ihl..];
        let be32 = |o: usize| u32::from_be_bytes([l4[o], l4[o + 1], l4[o + 2], l4[o + 3]]);
        let (a, b, tcp_flags) = if proto == 6 {
            (be32(4), be32(8), l4[13])
        } else {
            (u32::from(u16::from_be_bytes([ip[4], ip[5]])), 0, 0)
        };
        Some(Self {
            proto,
            src: [ip[12], ip[13], ip[14], ip[15]],
            dst: [ip[16], ip[17], ip[18], ip[19]],
            sport: u16::from_be_bytes([l4[0], l4[1]]),
            dport: u16::from_be_bytes([l4[2], l4[3]]),
            a,
            b,
            ip_len,
            tcp_flags,
            carryable: ihl == 20 && frag == 0 && ip_len <= 1500,
        })
    }

    /// TCP SYN, FIN or RST: never carried by the PL, never learned from.
    pub fn tcp_ctl(&self) -> bool {
        self.tcp_flags & 0x07 != 0
    }

    /// `(to_wan, proto, remote address, remote port, a, b, length)`: unchanged by translation.
    fn key(&self, to_wan: bool) -> MatchKey {
        let (rip, rport) = if to_wan { (self.dst, self.dport) } else { (self.src, self.sport) };
        (to_wan, self.proto, rip, rport, self.a, self.b, self.ip_len)
    }

    /// The local side: `(address, port)` of the station (LAN) or of the router (WAN).
    fn local(&self, to_wan: bool) -> ([u8; 4], u16) {
        if to_wan { (self.src, self.sport) } else { (self.dst, self.dport) }
    }
}

type MatchKey = (bool, u8, [u8; 4], u16, u32, u32, u16);

/// One translated connection: the station side, the router's WAN side, the remote side.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct FpConn {
    pub proto: u8, // 6 = TCP, 17 = UDP
    pub lan_ip: [u8; 4],
    pub wan_ip: [u8; 4],
    pub rem_ip: [u8; 4],
    pub lan_port: u16,
    pub wan_port: u16,
    pub rem_port: u16,
}

/// Why connections of a carried station stay in software (each counts once per event).
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct FpRefusals {
    /// A packet to learn from, but the HAL has no view of the `wan100g` side.
    pub no_source: u64,
    /// The station left before its connection was installed.
    pub station_unknown: u64,
    /// The station may not be carried: its data is encrypted in software (no PL key slot).
    pub station_ineligible: u64,
    /// The translated local address is not the router's WAN address.
    pub wan_address_mismatch: u64,
    /// No free flow entry or no free station slot.
    pub table_full: u64,
    /// The remote is on the WAN subnet but is not the gateway (the PL has one next-hop MAC).
    pub next_hop_not_gateway: u64,
    /// A TCP / UDP packet the PL cannot carry (IPv4 options, fragment, over 1500 bytes).
    pub protocol: u64,
    /// More than one candidate mapping for one packet; the next packet decides.
    pub ambiguous: u64,
    /// The station's `TID 0` did not drain within [`FP_PENDING_NS`] to hand it to the PL.
    pub tid0_busy: u64,
}

/// Per-slot deltas since the first enabled reply. Punt counters are shared across slots.
#[derive(Clone, Debug, Default, serde::Serialize)]
struct FpTraffic {
    samples: u64,
    dl_new_mpdus: u64,
    dl_retry_marks: u64,
    dl_drops: u64,
    dl_ampdus: u64,
    dl_bytes: u64,
    dl_ba_timeouts: u64,
    dl_ba_rx: u64,
    ul_packets: u64,
    ul_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct FpStaEntry {
    pub sta_key: [u8; 6],
    pub slot_idx: u8,
    pub link_id: u8,
    pub tid: u8,
    pub q1024: bool,
    pub flushing: bool,
    /// Maintenance ticks seen while `flushing` (the reply is overdue from the second one on).
    pub flush_ticks: u8,
    /// The rate record the slot holds (templates, link metadata with the transmit power, aggregate limits):
    /// a rate update is sent whenever any of it changes.
    pub last_rate: FpSetStaRateCmd,
    link1: Option<[u32; 8]>,
    pub stats: FpStatReply,
    generation: u64,
    traffic: FpTraffic,
    /// Block Ack expiries since the last Block Ack progress, and when that progress was seen (`None` until
    /// the next enabled reply sets the base).
    pub(super) ba_timeouts: u64,
    ba_progress_ns: Option<u64>,
    /// A watchdog flush needs a new ADDBA at the returned sequence number.
    recover_ba: bool,
    /// Non-clearing rate queries not yet answered: their replies skip the idle accounting.
    pub rate_polls_out: u8,
    /// Previous MCS before an upward ARF probe on this slot; a probe-induced timeout burst
    /// steps back down cleanly without tripping BA-stall eviction.
    probe_from_mcs: Option<u8>,
}

impl FpStaEntry {
    #[inline]
    pub fn has_link1(&self) -> bool {
        self.link1.is_some()
    }

    #[inline]
    pub fn link1_is_dup(&self) -> bool {
        self.link1.is_some_and(|w| (w[0] & crate::phy_abi::abi::FP_LINK1_DUP) != 0)
    }
}

/// DL delivery of one armed slot between two stat replies, at the MCS the slot was set to.
#[derive(Clone, Copy, Debug)]
pub struct FpRateSample {
    pub sta_key: [u8; 6],
    pub link_id: u8,
    pub ctrl: Wifi8Ctrl,
    pub acked: usize,
    pub lost: usize,
    /// Block Ack timeouts and Block Acks, A-MPDUs and bytes sent in the same interval.
    pub timeouts: u32,
    pub ba_rx: u32,
    pub bursts: u32,
    pub bytes: u32,
}

/// Incremental offloaded traffic delta from one PL Data Plane stat poll.
#[derive(Clone, Copy, Debug, Default)]
pub struct FpTrafficDelta {
    pub sta_key: [u8; 6],
    pub link_id: u8,
    pub dl_pkts: u32,
    pub dl_bytes: u32,
    pub ul_pkts: u32,
    pub ul_bytes: u32,
}

/// Dual-link STR (non-DUP) per-poll telemetry from PL counters.
#[derive(Clone, Copy, Debug)]
pub struct FpDualSample {
    pub sta_key: [u8; 6],
    pub ba_links: u8,
    pub timeouts: u32,
    pub ba_rx: u32,
    pub acked: usize,
    pub lost: usize,
}

/// What one stat reply means for the station side.
#[derive(Clone, Copy, Debug, Default)]
pub struct FpStatOutcome {
    /// `FLUSH_STA` completed: the station and the SN to resume software `TID 0` from.
    pub flushed: Option<([u8; 6], u16)>,
    pub rate: Option<FpRateSample>,
    /// Dual-link STR (non-DUP) per-poll rate/silence telemetry.
    pub dual_silence: Option<FpDualSample>,
    pub traffic_delta: Option<FpTrafficDelta>,
    pub stalled: Option<[u8; 6]>,
    pub restart_ba: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct FpFlowEntry {
    pub flow_idx: u8,
    pub sta_slot: u8,
    pub conn: FpConn,
    pub idle_polls: u8,
    pub installed_ns: u64,
}

pub struct FastpathManager {
    pub config_enabled: bool,
    pub ba_stall_polls: u32,
    pub ba_stall_recoveries: u64,
    /// Per recovered station: `(recoveries in a row, last recovery ns)`; arming waits out the hold.
    ba_stall_hold: HashMap<[u8; 6], (u32, u64)>,
    pub cap_fastpath_v11: bool,
    pub cap_psdu_64k: bool,
    /// `FP_STAT_CAP_RX_VERIFIED` from the first stat reply (`None` before it): the fast path
    /// honors `FpSetStaCmd::protected`; without it no protected station is armed.
    pub cap_rx_verified: Option<bool>,
    /// `FP_STAT_CAP_PER_SLOT_COUNTERS` from the first stat reply (`None` before it): without
    /// it the counters are global and at most one station is armed.
    pub cap_per_slot_counters: Option<bool>,
    /// `FP_STAT_CAP_BA_WAIT_LONGEST` (`None` before the first reply: treated as absent).
    pub cap_ba_wait_longest: Option<bool>,
    /// `FP_STAT_CAP_LONG_AMPDU` (`None` before the first reply: treated as absent).
    pub cap_long_ampdu: Option<bool>,
    /// `FP_STAT_CAP_AMPDU_256` (`None` before the first reply).
    pub cap_ampdu_256: Option<bool>,
    /// `FP_STAT_CAP_MLO_DUP` (`None` before the first reply): PL supports UHR-DUP via `SET_LINK1`.
    pub cap_mlo_dup: Option<bool>,
    /// `FP_STAT_CAP_Q1024_ECN` (`None` before the first reply): PL supports 1,024-slot shared ring + ECN.
    pub cap_q1024_ecn: Option<bool>,
    /// ABI rev >= 3 hardware supports Link 1 (`SET_STA` `link_id=1` and `SET_LINK1`).
    pub cap_link1: bool,
    /// The fabric's own limit on a slot's aggregate (`FP_AGG_MAX_ABI_REV1` on ABI rev 1).
    pub agg_limit: Option<usize>,
    /// The slots' aggregation wait in us (`FP_AGG_WAIT_US`, or `FP_AGG_WAIT_US_ABI_REV1`).
    pub agg_wait_us: u8,
    pub wan_mac: [u8; 6],
    pub gw_mac: [u8; 6],
    pub wan_ipv4: [u8; 4],
    pub wan_prefix: u8,
    pub gw_ipv4: [u8; 4],
    pub sta_slots: [Option<FpStaEntry>; FP_MAX_STA_SLOTS],
    /// Never reused on a flush or radio reset during this daemon run.
    generation: u64,
    pub flows: [Option<FpFlowEntry>; FP_MAX_FLOWS],
    /// Learned connections waiting for their station's slot: `(conn, station, learned at)`.
    pub pending: Vec<(FpConn, [u8; 6], u64)>,
    lan_heads: VecDeque<(MatchKey, ([u8; 4], u16), [u8; 6], u64)>,
    wan_heads: VecDeque<(MatchKey, ([u8; 4], u16), u64)>,
    pub last_sync_ns: u64,
    pub last_rate_poll_ns: u64,
    pub flows_installed_total: u64,
    pub flows_evicted_total: u64,
    pub fin_rst_evicts: u64,
    pub idle_evicts: u64,
    pub refused: FpRefusals,
    /// Refusal reasons to log once each (taken by the access point's log).
    pub refusal_log: Vec<String>,
}

impl FastpathManager {
    pub fn new(config_enabled: bool, ba_stall_polls: u32) -> Self {
        Self {
            config_enabled,
            ba_stall_polls,
            ba_stall_recoveries: 0,
            ba_stall_hold: HashMap::new(),
            cap_fastpath_v11: false,
            cap_psdu_64k: false,
            cap_rx_verified: None,
            cap_per_slot_counters: None,
            cap_ba_wait_longest: None,
            cap_long_ampdu: None,
            cap_ampdu_256: None,
            cap_mlo_dup: None,
            cap_q1024_ecn: None,
            cap_link1: false,
            agg_limit: None,
            agg_wait_us: FP_AGG_WAIT_US_ABI_REV1,
            wan_mac: [0; 6],
            gw_mac: [0; 6],
            wan_ipv4: [0; 4],
            wan_prefix: 0,
            gw_ipv4: [0; 4],
            sta_slots: Default::default(),
            generation: 0,
            flows: [None; FP_MAX_FLOWS],
            pending: Vec::new(),
            lan_heads: VecDeque::new(),
            wan_heads: VecDeque::new(),
            last_sync_ns: 0,
            last_rate_poll_ns: 0,
            flows_installed_total: 0,
            flows_evicted_total: 0,
            fin_rst_evicts: 0,
            idle_evicts: 0,
            refused: FpRefusals::default(),
            refusal_log: Vec::new(),
        }
    }

    #[inline]
    pub fn active(&self) -> bool {
        self.config_enabled && self.cap_fastpath_v11
    }

    #[inline]
    pub fn wan_l2_ready(&self) -> bool {
        self.wan_mac != [0; 6]
            && self.gw_mac != [0; 6]
            && self.wan_ipv4 != [0; 4]
            && self.wan_prefix > 0
            && self.gw_ipv4 != [0; 4]
    }

    /// WAN side of the router: its MAC and address with prefix, the gateway's address and MAC.
    pub fn set_wan(&mut self, wan_mac: [u8; 6], wan_ipv4: [u8; 4], wan_prefix: u8, gw_mac: [u8; 6], gw_ipv4: [u8; 4]) {
        self.wan_mac = wan_mac;
        self.wan_ipv4 = wan_ipv4;
        self.wan_prefix = wan_prefix.min(32);
        self.gw_mac = gw_mac;
        self.gw_ipv4 = gw_ipv4;
    }

    pub fn sta_slot(&self, sta_key: &[u8; 6]) -> Option<u8> {
        self.sta_slots
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.as_ref().filter(|e| &e.sta_key == sta_key && !e.flushing).map(|_| i as u8))
    }

    pub fn is_sta_offloaded(&self, sta_key: &[u8; 6]) -> bool {
        self.sta_slot(sta_key).is_some()
    }

    /// `sta_key` holds a slot or may take one. Global counters (no `FP_STAT_CAP_PER_SLOT_COUNTERS`)
    /// cannot tell two stations' delivery apart, so then one station at a time.
    pub fn has_slot_for(&self, sta_key: &[u8; 6]) -> bool {
        let used = self.sta_slots.iter().filter(|s| s.is_some()).count();
        let cap = if self.cap_per_slot_counters == Some(true) { FP_MAX_STA_SLOTS } else { 1 };
        self.is_sta_slot_busy(sta_key) || used < cap
    }

    pub fn is_sta_slot_busy(&self, sta_key: &[u8; 6]) -> bool {
        self.sta_slots
            .iter()
            .any(|s| s.as_ref().map(|e| &e.sta_key == sta_key).unwrap_or(false))
    }

    fn refuse(&mut self, reason: &str, conn: Option<&FpConn>) {
        let r = &mut self.refused;
        let c = match reason {
            "no_source" => &mut r.no_source,
            "station_unknown" => &mut r.station_unknown,
            "station_ineligible" => &mut r.station_ineligible,
            "wan_address_mismatch" => &mut r.wan_address_mismatch,
            "table_full" => &mut r.table_full,
            "next_hop_not_gateway" => &mut r.next_hop_not_gateway,
            "protocol" => &mut r.protocol,
            "ambiguous" => &mut r.ambiguous,
            "tid0_busy" => &mut r.tid0_busy,
            _ => unreachable!("refusal reason {reason}"),
        };
        *c += 1;
        if *c == 1 || *c % 1000 == 0 {
            let what = conn.map_or(String::new(), |c| {
                format!(
                    " ({} {}:{} -> {}:{} as {}:{})",
                    if c.proto == 6 { "TCP" } else { "UDP" },
                    Ipv4Addr::from(c.lan_ip),
                    c.lan_port,
                    Ipv4Addr::from(c.rem_ip),
                    c.rem_port,
                    Ipv4Addr::from(c.wan_ip),
                    c.wan_port
                )
            });
            self.refusal_log.push(format!("connection stays in software: {reason}, {c} so far{what}"));
        }
    }

    /// Software saw a frame on the LAN side for `sta` (`to_wan`: from the station, before
    /// translation; else to the station, after it). TCP FIN / RST ends a carried connection;
    /// with `learn`, the frame is matched against the `wan100g` side to learn its connection.
    pub fn observe_lan(&mut self, hal: &mut dyn RadioHal, eth: &[u8], sta: [u8; 6], to_wan: bool, learn: bool, now: u64) {
        let Some(h) = L4Head::parse(eth) else { return };
        if h.tcp_flags & 0x05 != 0 {
            self.evict_matching(hal, &h, to_wan);
        }
        if !learn || h.tcp_ctl() {
            return;
        }
        if !h.carryable {
            self.refuse("protocol", None);
            return;
        }
        if !self.pull_wan_heads(hal, now) {
            self.refuse("no_source", None);
            return;
        }
        let key = h.key(to_wan);
        let local = h.local(to_wan);
        let mut cands: Vec<([u8; 4], u16)> = Vec::new();
        for (k, l, _) in &self.wan_heads {
            if *k == key && !cands.contains(l) {
                cands.push(*l);
            }
        }
        match cands.len() {
            0 => {
                if self.lan_heads.len() >= FP_MATCH_CAP {
                    self.lan_heads.pop_front();
                }
                self.lan_heads.push_back((key, local, sta, now));
            }
            1 => {
                self.wan_heads.retain(|(k, _, _)| *k != key);
                self.learned(key, local, cands[0], sta, now);
            }
            _ => self.refuse("ambiguous", None),
        }
    }

    /// Take the headers the `wan100g` bridge saw since the last call and match them against
    /// the LAN side. `false` when the HAL has no view of the WAN side.
    pub fn pull_wan_heads(&mut self, hal: &mut dyn RadioHal, now: u64) -> bool {
        let mut heads = Vec::new();
        if !hal.wan_heads(&mut heads) {
            return false;
        }
        while self.lan_heads.front().is_some_and(|e| now.saturating_sub(e.3) > FP_MATCH_WINDOW_NS) {
            self.lan_heads.pop_front();
        }
        while self.wan_heads.front().is_some_and(|e| now.saturating_sub(e.2) > FP_MATCH_WINDOW_NS) {
            self.wan_heads.pop_front();
        }
        for (to_wan, h) in heads {
            if h.tcp_ctl() || !h.carryable {
                continue;
            }
            let key = h.key(to_wan);
            let wan_local = h.local(to_wan);
            let mut cands: Vec<(([u8; 4], u16), [u8; 6])> = Vec::new();
            for (k, l, s, _) in &self.lan_heads {
                if *k == key && !cands.contains(&(*l, *s)) {
                    cands.push((*l, *s));
                }
            }
            match cands.len() {
                0 => {
                    if self.wan_heads.len() >= FP_MATCH_CAP {
                        self.wan_heads.pop_front();
                    }
                    self.wan_heads.push_back((key, wan_local, now));
                }
                1 => {
                    self.lan_heads.retain(|e| e.0 != key);
                    self.learned(key, cands[0].0, wan_local, cands[0].1, now);
                }
                _ => self.refuse("ambiguous", None),
            }
        }
        true
    }

    fn on_wan_subnet(&self, ip: [u8; 4]) -> bool {
        let mask = if self.wan_prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.wan_prefix)) };
        (u32::from_be_bytes(ip) ^ u32::from_be_bytes(self.wan_ipv4)) & mask == 0
    }

    fn learned(&mut self, key: MatchKey, lan: ([u8; 4], u16), wan: ([u8; 4], u16), sta: [u8; 6], now: u64) {
        let (_, proto, rem_ip, rem_port, ..) = key;
        let conn = FpConn { proto, lan_ip: lan.0, lan_port: lan.1, wan_ip: wan.0, wan_port: wan.1, rem_ip, rem_port };
        if self.flows.iter().flatten().any(|f| f.conn == conn) || self.pending.iter().any(|p| p.0 == conn) {
            return;
        }
        if conn.wan_ip != self.wan_ipv4 {
            self.refuse("wan_address_mismatch", Some(&conn));
        } else if self.on_wan_subnet(rem_ip) && rem_ip != self.gw_ipv4 {
            self.refuse("next_hop_not_gateway", Some(&conn));
        } else {
            self.pending.push((conn, sta, now));
        }
    }

    /// Stations with learned connections waiting for a slot.
    pub fn pending_stations(&self) -> Vec<[u8; 6]> {
        let mut v: Vec<[u8; 6]> = self.pending.iter().map(|p| p.1).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Drop `sta`'s waiting connections, counted as `reason`.
    pub fn refuse_pending(&mut self, sta: &[u8; 6], reason: &str) {
        let (gone, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending).into_iter().partition(|p| &p.1 == sta);
        self.pending = keep;
        for (c, ..) in gone {
            self.refuse(reason, Some(&c));
        }
    }

    /// True when `sta_key` has at least one TCP flow and NO actively hit or pending UDP flow
    /// (so `iperf3` UDP runs carrying an idle TCP control socket retain full uncapped UDP A-MPDU
    /// airtime, while TCP flows immediately regain the AQL cap once a prior UDP flow goes idle).
    pub fn slot_tcp_only(&self, sta_key: &[u8; 6]) -> bool {
        let mut has_tcp = false;
        let mut has_udp = false;
        if let Some(slot) = self.sta_slot(sta_key) {
            for f in self.flows.iter().flatten().filter(|f| f.sta_slot == slot) {
                has_tcp |= f.conn.proto == 6;
                has_udp |= f.conn.proto == 17 && f.idle_polls == 0;
            }
        }
        for (c, s, _) in &self.pending {
            if s == sta_key {
                has_tcp |= c.proto == 6;
                has_udp |= c.proto == 17;
            }
        }
        has_tcp && !has_udp
    }

    /// Install `sta`'s waiting connections into its slot; drops those that waited too long.
    /// Returns `true` if at least one connection was installed.
    pub fn install_pending(&mut self, hal: &mut dyn RadioHal, sta: &[u8; 6], now: u64) -> bool {
        let Some(slot) = self.sta_slot(sta) else {
            let (old, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending)
                .into_iter()
                .partition(|p| &p.1 == sta && now.saturating_sub(p.2) > FP_PENDING_NS);
            self.pending = keep;
            for (c, ..) in old {
                self.refuse("tid0_busy", Some(&c));
            }
            return false;
        };
        let (mine, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending).into_iter().partition(|p| &p.1 == sta);
        self.pending = keep;
        let mut installed = false;
        for (c, ..) in mine {
            if self.install_flow(hal, c, slot, now).is_some() {
                installed = true;
            } else {
                self.refuse("table_full", Some(&c));
            }
        }
        installed
    }

    /// Stations whose slot carries no connection any more (their `TID 0` goes back to software).
    pub fn idle_slots(&self) -> Vec<[u8; 6]> {
        self.sta_slots
            .iter()
            .flatten()
            .filter(|e| !e.flushing)
            .filter(|e| !self.flows.iter().flatten().any(|f| f.sta_slot == e.slot_idx))
            .filter(|e| !self.pending.iter().any(|p| p.1 == e.sta_key))
            .map(|e| e.sta_key)
            .collect()
    }

    pub fn forget_sta(&mut self, sta_key: &[u8; 6]) {
        self.pending.retain(|p| &p.1 != sta_key);
        self.lan_heads.retain(|e| &e.2 != sta_key);
        self.ba_stall_hold.remove(sta_key);
    }

    /// What is left of the hold after this station's last recovery (`FP_BA_STALL_HOLD_NS`).
    pub fn ba_stall_hold_left_ns(&self, sta: &[u8; 6], now_ns: u64) -> Option<u64> {
        let &(n, at) = self.ba_stall_hold.get(sta)?;
        let hold = FP_BA_STALL_HOLD_NS << (n.max(1) - 1).min(FP_BA_STALL_HOLD_MAX_DOUBLINGS);
        (at + hold).checked_sub(now_ns).filter(|&l| l > 0)
    }

    pub fn set_ba_stall_polls(&mut self, polls: u32) {
        if self.ba_stall_polls != polls {
            self.ba_stall_polls = polls;
            for e in self.sta_slots.iter_mut().flatten() {
                (e.ba_timeouts, e.ba_progress_ns) = (0, None);
            }
        }
    }

    pub fn reset_all(&mut self, hal: &mut dyn RadioHal) {
        if hal.has_hw_fastpath() {
            let _ = hal.send_fastpath_cmd(fp_cmd_word0(FP_OP_RESET_ALL, 0, false), &[]);
        }
        self.sta_slots = Default::default();
        self.flows = [None; FP_MAX_FLOWS];
        self.pending.clear();
    }

    /// Install a STA into one of PL `wifi8_fastpath`'s 2 STA slots (`FP_OP_SET_STA`).
    pub fn enable_sta(
        &mut self,
        hal: &mut dyn RadioHal,
        sta_key: [u8; 6],
        mut cmd: FpSetStaCmd,
    ) -> Result<u8, String> {
        if !self.active() || !hal.has_hw_fastpath() {
            return Err("fastpath v11 not active".into());
        }
        let slot_idx = if let Some(existing) = self
            .sta_slots
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.as_ref().filter(|e| e.sta_key == sta_key).map(|_| i as u8))
        {
            existing
        } else {
            if !self.has_slot_for(&sta_key) {
                return Err("no free PL Data Plane station slot".into());
            }
            self.sta_slots.iter().position(|s| s.is_none()).unwrap() as u8
        };
        // If another STA currently holds the shared 1,024-slot URAM ring, flush it cleanly
        // before arming a second STA so both slots re-arm in isolated 512-slot halves.
        if let Some((other_sta, other_flushing)) = self
            .sta_slots
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.as_ref().filter(|e| i != usize::from(slot_idx) && e.q1024).map(|e| (e.sta_key, e.flushing)))
        {
            if !other_flushing {
                self.flush_sta(hal, &other_sta);
            }
            return Err("reclaiming shared 1024-slot URAM ring for second STA".into());
        }
        let other_present = self.sta_slots.iter().enumerate().any(|(i, s)| i != usize::from(slot_idx) && s.is_some());
        cmd.sta_slot = slot_idx;
        cmd.enable = true;
        cmd.q1024 = cmd.q1024 && self.cap_q1024_ecn == Some(true) && !other_present;
        let (w0, words) = cmd.pack();
        hal.send_fastpath_cmd(w0, &words)?;
        self.sta_slots[slot_idx as usize] = Some(FpStaEntry {
            sta_key,
            slot_idx,
            link_id: cmd.link_id,
            tid: cmd.tid,
            q1024: cmd.q1024,
            flushing: false,
            flush_ticks: 0,
            last_rate: cmd.rate(),
            link1: None,
            stats: FpStatReply {
                sta_slot: slot_idx,
                sta_en: true,
                next_sn: cmd.ba_start_sn,
                win_start: cmd.ba_start_sn,
                ..Default::default()
            },
            generation: 0,
            traffic: FpTraffic::default(),
            ba_timeouts: 0,
            ba_progress_ns: None,
            recover_ba: false,
            rate_polls_out: 0,
            probe_from_mcs: None,
        });
        Ok(slot_idx)
    }

    /// SET_STA always starts in single-link mode. Track only successfully installed extensions.
    pub(super) fn set_link1(&mut self, hal: &mut dyn RadioHal, slot: u8, cmd: Option<FpSetStaCmd>, dup: bool) -> bool {
        let ent = self.sta_slots[usize::from(slot)].as_mut().unwrap();
        let was_dup = ent.link1.is_some_and(|w| (w[0] & crate::phy_abi::abi::FP_LINK1_DUP) != 0);
        let words = cmd.map(|c| c.link1_words(dup));
        if ent.link1 == words {
            return false;
        }
        // Leaving PL UHR-DUP while dual-link bursts are in flight can strand mixed
        // B0/LINK1 slot masks; flush cleanly so the STA re-arms in the new mode.
        if was_dup && !(dup && words.is_some()) {
            let sta = ent.sta_key;
            self.flush_sta(hal, &sta);
            return true;
        }
        let hdr = fp_cmd_word0(FP_OP_SET_LINK1, slot, false);
        if hal.send_fastpath_cmd(hdr, &words.unwrap_or_default()).is_err() {
            // Enabling can be retried on the next maintenance pass. A failed
            // disable must stop handing traffic to the disallowed link.
            if words.is_none() {
                let sta = ent.sta_key;
                self.flush_sta(hal, &sta);
            }
            return false;
        }
        ent.link1 = words;
        true
    }

    /// Push a live ARF rate update (`FP_OP_SET_STA_RATE`) without flushing the MPDU ring or resetting SN.
    pub fn maybe_update_sta_rate(
        &mut self,
        hal: &mut dyn RadioHal,
        sta_key: &[u8; 6],
        mut cmd: FpSetStaRateCmd,
    ) -> bool {
        let Some(slot_idx) = self.sta_slot(sta_key) else {
            return false;
        };
        let Some(ent) = self.sta_slots[slot_idx as usize].as_mut() else {
            return false;
        };
        cmd.sta_slot = slot_idx;
        if ent.last_rate == cmd {
            return false;
        }
        let (w0, words) = cmd.pack();
        if hal.send_fastpath_cmd(w0, &words).is_ok() {
            let old_mcs = ent.last_rate.ctrl().mcs();
            let new_mcs = cmd.ctrl().mcs();
            if new_mcs > old_mcs {
                ent.probe_from_mcs = Some(old_mcs);
            } else if ent.probe_from_mcs.is_some_and(|prev| new_mcs <= prev) {
                ent.probe_from_mcs = None;
                ent.ba_timeouts = 0;
                ent.ba_progress_ns = Some(self.last_rate_poll_ns);
                ent.recover_ba = false;
            }
            ent.last_rate = cmd;
            return true;
        }
        false
    }

    /// Commit BA-stall flush + exponential PS hold after ARF has been given a chance to revert
    /// an upward MCS probe. Returns `true` if the slot was actually flushed.
    pub fn commit_ba_stall_recovery(&mut self, hal: &mut dyn RadioHal, sta: [u8; 6]) -> bool {
        let still_stalled = self
            .sta_slot(&sta)
            .and_then(|i| self.sta_slots[usize::from(i)].as_mut())
            .is_some_and(|ent| {
                if ent.ba_timeouts >= FP_BA_STALL_TIMEOUTS && !ent.flushing {
                    ent.recover_ba = true;
                    true
                } else {
                    false
                }
            });
        if !still_stalled {
            return false;
        }
        self.flush_sta(hal, &sta);
        self.ba_stall_recoveries += 1;
        let now = self.last_rate_poll_ns;
        let h = self.ba_stall_hold.entry(sta).or_insert((0, now));
        if now.saturating_sub(h.1) > FP_BA_STALL_FORGET_NS {
            h.0 = 0;
        }
        *h = (h.0 + 1, now);
        true
    }

    /// Evict all flows for `sta_key` and issue `FP_OP_FLUSH_STA` so PL drains its ring and
    /// returns the authoritative `next_sn` via `ETH_DIR_FASTPATH_STAT(flushed=1)`.
    pub fn flush_sta(&mut self, hal: &mut dyn RadioHal, sta_key: &[u8; 6]) -> Option<u8> {
        let slot_idx = self
            .sta_slots
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.as_ref().filter(|e| &e.sta_key == sta_key).map(|_| i as u8))?;
        if self.sta_slots[slot_idx as usize].as_ref().is_some_and(|e| e.flushing) {
            return Some(slot_idx); // one FLUSH_STA per flush; `periodic_tick` repeats an unanswered one
        }
        self.evict_flows_for_slot(hal, slot_idx);
        if let Some(ent) = self.sta_slots[slot_idx as usize].as_mut() {
            ent.flushing = true;
        }
        if hal.has_hw_fastpath() {
            let _ = hal.send_fastpath_cmd(fp_cmd_word0(FP_OP_FLUSH_STA, slot_idx, false), &[]);
        } else {
            self.sta_slots[slot_idx as usize] = None;
        }
        Some(slot_idx)
    }

    pub fn flush_all_stas(&mut self, hal: &mut dyn RadioHal) {
        let keys: Vec<[u8; 6]> = self
            .sta_slots
            .iter()
            .filter_map(|s| s.as_ref().map(|e| e.sta_key))
            .collect();
        for k in keys {
            let _ = self.flush_sta(hal, &k);
        }
    }

    fn evict_flow_slot(&mut self, hal: &mut dyn RadioHal, idx: usize) {
        if let Some(f) = self.flows[idx].take() {
            if hal.has_hw_fastpath() {
                let (w0, words) = flow_cmd(&f.conn, f.flow_idx, f.sta_slot, false).pack();
                let _ = hal.send_fastpath_cmd(w0, &words);
            }
            self.flows_evicted_total += 1;
        }
    }

    fn evict_flows_for_slot(&mut self, hal: &mut dyn RadioHal, sta_slot: u8) {
        for idx in 0..FP_MAX_FLOWS {
            if self.flows[idx].map(|f| f.sta_slot == sta_slot).unwrap_or(false) {
                self.evict_flow_slot(hal, idx);
            }
        }
    }

    /// `FP_OP_SET_FLOW` into a free entry; when the table is full, evicts the stalest idle flow
    /// (`idle_polls >= 1`) so rapid back-to-back UDP/parallel-stream bursts do not stall on
    /// `table_full`. Returns `None` only if all slots are actively busy or the command fails.
    pub fn install_flow(&mut self, hal: &mut dyn RadioHal, conn: FpConn, sta_slot: u8, now_ns: u64) -> Option<u8> {
        if let Some(f) = self.flows.iter().flatten().find(|f| f.conn == conn && f.sta_slot == sta_slot) {
            return Some(f.flow_idx);
        }
        let free_idx = match self.flows.iter().position(|f| f.is_none()) {
            Some(i) => i as u8,
            None => {
                let victim = self
                    .flows
                    .iter()
                    .enumerate()
                    .filter_map(|(i, slot)| slot.as_ref().map(|f| (i, f)))
                    .filter(|(_, f)| f.idle_polls >= 1)
                    .max_by_key(|(_, f)| (f.idle_polls, now_ns.saturating_sub(f.installed_ns)))
                    .map(|(i, _)| i)?;
                self.evict_flow_slot(hal, victim);
                victim as u8
            }
        };
        let (w0, words) = flow_cmd(&conn, free_idx, sta_slot, true).pack();
        hal.send_fastpath_cmd(w0, &words).ok()?;
        self.flows[free_idx as usize] = Some(FpFlowEntry { flow_idx: free_idx, sta_slot, conn, idle_polls: 0, installed_ns: now_ns });
        self.flows_installed_total += 1;
        Some(free_idx)
    }

    /// TCP FIN / RST seen in software (the PL punts them): the connection leaves the PL.
    fn evict_matching(&mut self, hal: &mut dyn RadioHal, h: &L4Head, to_wan: bool) {
        for idx in 0..FP_MAX_FLOWS {
            let hit = self.flows[idx].is_some_and(|f| {
                let c = f.conn;
                c.proto == h.proto
                    && if to_wan {
                        c.lan_ip == h.src && c.lan_port == h.sport && c.rem_ip == h.dst && c.rem_port == h.dport
                    } else {
                        c.rem_ip == h.src && c.rem_port == h.sport && c.lan_ip == h.dst && c.lan_port == h.dport
                    }
            });
            if hit {
                self.evict_flow_slot(hal, idx);
                self.fin_rst_evicts += 1;
            }
        }
    }

    /// The most MPDUs a long A-MPDU of this fast path holds (the daemon's own maximum before the first reply).
    pub fn long_ampdu_mpdus(&self) -> usize {
        if self.cap_ampdu_256 == Some(false) { 128 } else { FP_MAX_AGG_MPDUS }
    }

    /// Process an incoming `ETH_DIR_FASTPATH_STAT = 6` reply from PL.
    /// When `stat.flushed == true`, clears the STA slot and returns `Some((sta_key, next_sn))`
    /// so `Wifi8AccessPoint` atomically re-anchors `qos_seq[(sta_key, 0)]`.
    pub fn on_stat_reply(
        &mut self,
        hal: &mut dyn RadioHal,
        stat: FpStatReply,
    ) -> FpStatOutcome {
        let mut out = FpStatOutcome::default();
        let slot = usize::from(stat.sta_slot);
        if slot >= FP_MAX_STA_SLOTS {
            return out;
        }
        self.cap_rx_verified = Some(stat.cap_rx_verified);
        self.cap_per_slot_counters = Some(stat.cap_per_slot_counters);
        self.cap_ba_wait_longest = Some(stat.cap_ba_wait_longest);
        self.cap_long_ampdu = Some(stat.cap_long_ampdu);
        self.cap_ampdu_256 = Some(stat.cap_ampdu_256);
        self.cap_mlo_dup = Some(stat.cap_mlo_dup);
        self.cap_q1024_ecn = Some(stat.cap_q1024_ecn);
        if stat.flushed {
            if !self.sta_slots[slot].as_ref().is_some_and(|e| e.flushing) {
                return out; // late reply to a repeated FLUSH_STA: the slot is free or reused
            }
            let ent = self.sta_slots[slot].take().unwrap();
            self.evict_flows_for_slot(hal, stat.sta_slot);
            out.flushed = Some((ent.sta_key, stat.next_sn & 0xFFF));
            out.restart_ba = ent.recover_ba;
            return out;
        }
        let mut rate_only = false;
        if let Some(ent) = self.sta_slots[slot].as_mut().filter(|e| !e.flushing) {
            let t = &mut ent.traffic;
            if !stat.sta_en {
                *t = FpTraffic::default();
            } else if t.samples == 0 {
                self.generation += 1;
                ent.generation = self.generation;
            }
            // SET_STA does not zero PL lifetime counters. Establish a real base before
            // extending wrapping 32-bit differences for both status and rate control.
            let prev = if t.samples == 0 { stat } else { ent.stats };
            t.samples += u64::from(stat.sta_en);
            let add = |total: &mut u64, new: u32, old: u32| {
                let delta = new.wrapping_sub(old);
                *total += u64::from(delta);
                delta
            };
            let fresh = add(&mut t.dl_new_mpdus, stat.dl_offload_pkts, prev.dl_offload_pkts);
            let lost = add(&mut t.dl_retry_marks, stat.dl_mpdu_retx_cnt, prev.dl_mpdu_retx_cnt) as usize;
            let drops = add(&mut t.dl_drops, stat.dl_drop_cnt, prev.dl_drop_cnt);
            let timeouts = add(&mut t.dl_ba_timeouts, stat.dl_ba_timeout_cnt, prev.dl_ba_timeout_cnt);
            let ba_rx = add(&mut t.dl_ba_rx, stat.dl_ba_rx_cnt, prev.dl_ba_rx_cnt);
            let bursts = add(&mut t.dl_ampdus, stat.dl_ampdu_tx_cnt, prev.dl_ampdu_tx_cnt);
            let bytes = add(&mut t.dl_bytes, stat.dl_offload_bytes, prev.dl_offload_bytes);
            let ul_pkts = add(&mut t.ul_packets, stat.ul_offload_pkts, prev.ul_offload_pkts);
            let ul_bytes = add(&mut t.ul_bytes, stat.ul_offload_bytes, prev.ul_offload_bytes);
            if fresh > 0 || bytes > 0 || ul_pkts > 0 || ul_bytes > 0 {
                out.traffic_delta = Some(FpTrafficDelta {
                    sta_key: ent.sta_key,
                    link_id: ent.link_id,
                    dl_pkts: fresh,
                    dl_bytes: bytes,
                    ul_pkts,
                    ul_bytes,
                });
            }
            // Aggregate retry totals cannot train either link's individual rate controller directly,
            // but per-link `ba_links`, forwarded PS BA counts, and aggregate MPDU retx/timeouts
            // track both links cleanly in non-DUP dual-link STR.
            if (timeouts > 0 || ba_rx > 0) && (!ent.has_link1() || !ent.link1_is_dup()) {
                // !HEURISTIC!: PL reports the outstanding SN span, not a BA popcount.
                // Credit its net retirement only on BA progress. Subtract both ingress
                // and retry-limit drops. Each retry mark is a lost attempt.
                let acked = (fresh as usize + usize::from(prev.outstanding()))
                    .saturating_sub(drops as usize + usize::from(stat.outstanding()));
                if ent.link1.is_none() {
                    out.rate = Some(FpRateSample {
                        sta_key: ent.sta_key, link_id: ent.link_id, ctrl: ent.last_rate.ctrl(), acked, lost,
                        timeouts, ba_rx, bursts, bytes,
                    });
                } else if stat.sta_en {
                    out.dual_silence = Some(FpDualSample {
                        sta_key: ent.sta_key, ba_links: stat.ba_links, timeouts, ba_rx, acked, lost,
                    });
                }
            }
            // Block Ack watchdog: expiries pile up while no Block Ack arrives. A reply without either keeps
            // the count; Block Ack progress, a disabled slot or the first reply restarts it. Both the rate
            // and maintenance queries sample the same two 32-bit counters.
            let now = self.last_rate_poll_ns;
            if ba_rx > 0 {
                ent.probe_from_mcs = None;
            }
            match ent.ba_progress_ns.filter(|_| stat.sta_en && ba_rx == 0) {
                Some(since) => {
                    ent.ba_timeouts += u64::from(timeouts);
                    if self.ba_stall_polls != 0
                        && ent.ba_timeouts >= FP_BA_STALL_TIMEOUTS
                        && now.saturating_sub(since) >= u64::from(self.ba_stall_polls) * FP_RATE_POLL_NS
                    {
                        out.stalled = Some(ent.sta_key);
                    }
                }
                None => (ent.ba_timeouts, ent.ba_progress_ns) = (0, stat.sta_en.then_some(now)),
            }
            ent.stats = stat;
            rate_only = ent.rate_polls_out > 0;
            ent.rate_polls_out = ent.rate_polls_out.saturating_sub(1);
        }
        if out.stalled.is_some() || rate_only {
            return out; // caller commits stall recovery only if ARF did not revert an upward probe
        }
        // Update per-flow hit/idle counters from PL's 64-bit hit bitmap and evict stale flows.
        for idx in 0..FP_MAX_FLOWS {
            let mut evict = false;
            if let Some(f) = self.flows[idx].as_mut() {
                if f.sta_slot == stat.sta_slot {
                    if ((stat.flow_hit_bitmap >> idx) & 1) != 0 {
                        f.idle_polls = 0;
                    } else {
                        f.idle_polls = f.idle_polls.saturating_add(1);
                        if f.idle_polls >= FP_IDLE_EVICT_POLLS {
                            evict = true;
                        }
                    }
                }
            }
            if evict {
                self.evict_flow_slot(hal, idx);
                self.idle_evicts += 1;
            }
        }
        out
    }

    /// Periodic maintenance tick (~1 Hz): repeats an unanswered `FLUSH_STA` (returns those STAs
    /// with their tick count), reads the WAN addresses on live router hardware and queries PL
    /// fastpath stats (clearing the hit bitmap).
    pub fn periodic_tick(
        &mut self,
        hal: &mut dyn RadioHal,
        now_ns: u64,
        wan_iface: &str,
        cfg_wan_ip: &str,
        cfg_wan_gw: &str,
        is_live_router: bool,
    ) -> Vec<([u8; 6], u8)> {
        let mut resent = Vec::new();
        if !hal.has_hw_fastpath() {
            return resent;
        }
        let maintenance = now_ns.saturating_sub(self.last_sync_ns) >= FP_MAINTENANCE_NS;
        if !maintenance && now_ns.saturating_sub(self.last_rate_poll_ns) < FP_RATE_POLL_NS {
            return resent;
        }
        for e in self.sta_slots.iter_mut().flatten().filter(|e| !e.flushing) {
            if !maintenance && hal.send_fastpath_cmd(fp_cmd_word0(FP_OP_QUERY_STAT, e.slot_idx, false), &[]).is_ok() {
                e.rate_polls_out = e.rate_polls_out.saturating_add(1);
            }
        }
        self.last_rate_poll_ns = now_ns;
        if !maintenance {
            return resent;
        }
        self.last_sync_ns = now_ns;
        for e in self.sta_slots.iter_mut().flatten() {
            e.rate_polls_out = 0; // an unanswered rate query is forgotten (replies take well under FP_RATE_POLL_NS)
        }
        for (slot, ent) in self.sta_slots.iter_mut().enumerate() {
            let Some(e) = ent.as_mut().filter(|e| e.flushing) else { continue };
            if e.flush_ticks > 0 {
                let _ = hal.send_fastpath_cmd(fp_cmd_word0(FP_OP_FLUSH_STA, slot as u8, false), &[]);
                resent.push((e.sta_key, e.flush_ticks));
            }
            e.flush_ticks = e.flush_ticks.saturating_add(1);
        }
        if !self.active() {
            return resent;
        }
        if is_live_router && !self.wan_l2_ready() {
            self.refresh_wan_l2_l3_from_linux(wan_iface, cfg_wan_ip, cfg_wan_gw);
        }
        for slot in 0..FP_MAX_STA_SLOTS {
            // Slot 0 is also asked once before any slot is armed, for `cap_rx_verified`.
            let probe = slot == 0 && self.cap_rx_verified.is_none();
            if probe || self.sta_slots[slot].as_ref().map(|e| !e.flushing).unwrap_or(false) {
                let _ = hal.send_fastpath_cmd(
                    fp_cmd_word0(FP_OP_QUERY_STAT, slot as u8, true),
                    &[],
                );
            }
        }
        resent
    }

    pub fn refresh_wan_l2_l3_from_linux(
        &mut self,
        wan_iface: &str,
        cfg_wan_ip: &str,
        cfg_wan_gw: &str,
    ) {
        if let Ok(mac_s) = fs::read_to_string(format!("/sys/class/net/{wan_iface}/address")) {
            if let Ok(m) = parse_mac(mac_s.trim()) {
                self.wan_mac = m;
            }
        }
        if let Some((ip, prefix)) = parse_cidr_ipv4(cfg_wan_ip).or_else(|| read_iface_ipv4_linux(wan_iface)) {
            self.wan_ipv4 = ip;
            self.wan_prefix = prefix;
        }
        let gw_ip = cfg_wan_gw.trim().parse::<Ipv4Addr>().ok().map(|a| a.octets()).or_else(|| {
            fs::read_to_string("/proc/net/route")
                .ok()
                .and_then(|s| parse_proc_net_route_gw(&s, wan_iface))
        });
        if let Some(gip) = gw_ip {
            self.gw_ipv4 = gip;
            if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
                if let Some(gm) = parse_proc_net_arp(&arp, wan_iface, gip) {
                    self.gw_mac = gm;
                }
            }
        }
    }

    pub fn status_json(&self) -> serde_json::Value {
        let mut slots = Vec::new();
        let mut dl_pkts = 0u64;
        let mut dl_bytes = 0u64;
        let mut ul_pkts = 0u64;
        let mut ul_bytes = 0u64;
        let mut dl_ampdus = 0u64;
        for s in self.sta_slots.iter().flatten() {
            dl_pkts += u64::from(s.stats.dl_offload_pkts);
            dl_bytes += u64::from(s.stats.dl_offload_bytes);
            ul_pkts += u64::from(s.stats.ul_offload_pkts);
            ul_bytes += u64::from(s.stats.ul_offload_bytes);
            dl_ampdus += u64::from(s.stats.dl_ampdu_tx_cnt);
            slots.push(serde_json::json!({
                "slot": s.slot_idx,
                "sta_mac": fmt_mac(&s.sta_key),
                "link_id": s.link_id,
                "link1_en": s.link1.is_some(),
                "q1024": s.q1024,
                "tid": s.tid,
                "flushing": s.flushing,
                "mcs": s.last_rate.ctrl().mcs(),
                "bw": s.last_rate.ctrl().bw(),
                "gi_idx": s.last_rate.ctrl().gi_idx(),
                "max_agg_bytes": s.last_rate.max_agg_bytes,
                "stats": s.stats,
                "generation": s.generation,
                "traffic": (s.traffic.samples > 0 && !s.flushing).then_some(&s.traffic),
            }));
        }
        let active_flows = self.flows.iter().filter(|f| f.is_some()).count();
        serde_json::json!({
            "enabled": self.active(),
            "config_enabled": self.config_enabled,
            "supported": self.cap_fastpath_v11,
            "psdu_64k": self.cap_psdu_64k,
            "q1024_ecn": self.cap_q1024_ecn == Some(true),
            "wan_ready": self.wan_l2_ready(),
            "active_sta_slots": slots.len(),
            "max_sta_slots": FP_MAX_STA_SLOTS,
            "active_flows": active_flows,
            "max_flows": FP_MAX_FLOWS,
            "dl_offload_pkts": dl_pkts,
            "dl_offload_bytes": dl_bytes,
            "ul_offload_pkts": ul_pkts,
            "ul_offload_bytes": ul_bytes,
            "dl_ampdu_tx_cnt": dl_ampdus,
            "flows_installed_total": self.flows_installed_total,
            "flows_pending": self.pending.len(),
            "not_installed": self.refused,
            "flows_evicted_total": self.flows_evicted_total,
            "fin_rst_evicts": self.fin_rst_evicts,
            "idle_evicts": self.idle_evicts,
            "ba_stall_recoveries": self.ba_stall_recoveries,
            "slots": slots,
        })
    }
}

/// `a.b.c.d/n` -> (address, n); an address without a prefix gives `None` (the interface knows it).
fn parse_cidr_ipv4(s: &str) -> Option<([u8; 4], u8)> {
    let (ip, prefix) = s.trim().split_once('/')?;
    Some((ip.parse::<Ipv4Addr>().ok()?.octets(), prefix.parse::<u8>().ok().filter(|p| (1..=32).contains(p))?))
}

fn read_iface_ipv4_linux(iface: &str) -> Option<([u8; 4], u8)> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).split_whitespace().find_map(parse_cidr_ipv4)
}

/// Parse default IPv4 gateway for `iface` from `/proc/net/route`.
pub fn parse_proc_net_route_gw(content: &str, iface: &str) -> Option<[u8; 4]> {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == iface && cols[1] == "00000000" {
            if let Ok(gw_le) = u32::from_str_radix(cols[2], 16) {
                if gw_le != 0 {
                    return Some(gw_le.to_le_bytes());
                }
            }
        }
    }
    None
}

/// Parse neighbor MAC for `target_ip` on `iface` from `/proc/net/arp`.
pub fn parse_proc_net_arp(content: &str, iface: &str, target_ip: [u8; 4]) -> Option<[u8; 6]> {
    let target_s = Ipv4Addr::from(target_ip).to_string();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 && cols[0] == target_s && cols[5] == iface {
            if let Ok(mac) = parse_mac(cols[3]) {
                if mac != [0; 6] {
                    return Some(mac);
                }
            }
        }
    }
    None
}

fn flow_cmd(c: &FpConn, flow_idx: u8, sta_slot: u8, valid: bool) -> FpSetFlowCmd {
    FpSetFlowCmd {
        flow_idx,
        proto: c.proto,
        sta_slot,
        valid,
        lan_ip: c.lan_ip,
        wan_ip: c.wan_ip,
        rem_ip: c.rem_ip,
        lan_port: c.lan_port,
        wan_port: c.wan_port,
        rem_port: c.rem_port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cidr_route_and_arp() {
        assert_eq!(parse_cidr_ipv4("10.100.0.2/24"), Some(([10, 100, 0, 2], 24)));
        assert_eq!(parse_cidr_ipv4("10.100.0.2"), None);
        // Route & ARP parsing
        let route = "Iface\tDestination\tGateway\tFlags\nwan100g\t00000000\t0100640A\t0003\n";
        assert_eq!(parse_proc_net_route_gw(route, "wan100g"), Some([10, 100, 0, 1]));
        let arp = "IP address HW type Flags HW address Mask Device\n10.100.0.1 0x1 0x2 aa:bb:cc:dd:ee:ff * wan100g\n";
        assert_eq!(
            parse_proc_net_arp(arp, "wan100g", [10, 100, 0, 1]),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
    }
}
