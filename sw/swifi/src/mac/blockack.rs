// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Per-(STA, TID) 64-Frame IEEE 802.11 BlockAck Sliding TX & RX Windows,
//! Dual-Band STR MLO Pipelined Multi-Burst A-MPDU Scheduler, Per-Link Burst-Accurate ARF,
//! and Automatic EHT -> Non-HT Fallback.

use crate::abi::{
    eht_mcs_params, eht_n_dbps, eht_ppdu_duration_us, max_eht_psdu_bytes_for_duration, MAX_EHT_PPDU_US, MAX_PL_PSDU_BYTES_64K,
};
use crate::mac::frame::{append_ieee_fcs, build_ampdu_psdu};
use super::timing::RX_REORDER_RELEASE_NS;
use std::collections::{HashMap, HashSet, VecDeque};

// !HEURISTIC!: Per-burst BA wait margin covers hardware DMA queue + CSMA/CA backoff deferral
// (0..5 ms observed under contention) without triggering spurious BARs, while keeping recovery
// responsive when a BA is genuinely lost.
pub const BA_MARGIN_CSMA_NS: u64 = 8_000_000;
pub const BA_MARGIN_NO_CSMA_NS: u64 = 2_000_000;
pub const BAR_TIMEOUT_CSMA_NS: u64 = 8_000_000;
pub const BAR_TIMEOUT_NO_CSMA_NS: u64 = 2_000_000;
// !HEURISTIC!: Per-burst extra queue spacing when multiple bursts are pipelined into HW DMA.
const PIPELINE_SLOT_CSMA_NS: u64 = 1_500_000;
const PIPELINE_SLOT_NO_CSMA_NS: u64 = 250_000;

#[derive(Clone, Debug)]
pub struct InFlightEntry {
    pub mpdu_no_fcs: Vec<u8>,
    pub retries_left: u8,
    pub needs_retx: bool,
    pub first_attempt_pending: bool,
    pub last_tx_link: u8,
}

#[derive(Clone, Debug)]
pub struct InFlightBurst {
    pub sns: Vec<u16>,
    pub tx_mcs: u8,
    pub tx_bw: u8,
    pub is_small_cap: bool,
    pub is_smpdu: bool,
    pub air_us: u64,
    pub sent_ns: u64,
    pub est_end_ns: u64,
    pub deadline_ns: u64,
    pub bar_sent: bool,
    pub bar_ssn_sent: Option<u16>,
    pub bar_deadline_ns: u64,
    /// SNs within this burst already resolved by an ACK/BA/timeout so duplicate or delayed BAs
    /// never double-credit or double-charge any SN.
    pub resolved: HashSet<u16>,
}

#[derive(Clone, Debug)]
pub struct PreparedAmpdu {
    pub psdu: Vec<u8>,
    pub sent_sns: Vec<u16>,
    pub n_retx: usize,
    pub fresh_count: usize,
    pub tx_mcs: u8,
    pub tx_bw: u8,
    pub is_small_cap: bool,
    pub is_smpdu: bool,
    pub air_us: u64,
}

// !HEURISTIC!: window, margins and cooldowns of rate control, chosen against the bench pattern of
// 12-17 (partial BAs with 13-28 % MPDU retries at every MCS, v11d-sw2 handoff logs/03).
/// A rate decision closes after this many MPDUs sent at one MCS...
pub const ARF_WINDOW_MPDUS: u32 = 32;
/// ...or this many lost, so a rate the station cannot decode is left after about one burst.
pub const ARF_WINDOW_LOST: u32 = 6;
/// Weight of the newest window in the delivery average of an MCS.
pub const ARF_EWMA: f32 = 0.5;
/// A move needs this much more expected goodput than staying.
pub const ARF_HYSTERESIS: f32 = 0.10;
/// Delivery gained one MCS lower, assumed while the lower MCS has no fresh measurement.
pub const ARF_LOWER_MCS_GAIN: f32 = 0.15;
/// Probe cooldown of an MCS in decision windows: the first probe after the minimum, doubled by
/// each failed probe, halved by each held one.
pub const ARF_PROBE_COOLDOWN_MIN: u16 = 2;
pub const ARF_PROBE_COOLDOWN_MAX: u16 = 1024;
/// A delivery measurement older than this many windows is not used.
pub const ARF_STALE_WINDOWS: u32 = 64;
/// Bursts with neither a BA nor a BAR answer before a never-acknowledged link falls back to Non-HT.
pub const ARF_NONHT_FALLBACK_BURSTS: u32 = 8;

// !HEURISTIC!: give a stalled link a second at the basic rate before retrying EHT.
pub(super) const NONHT_COOLDOWN_NS: u64 = 1_000_000_000;

#[derive(Clone, Debug)]
pub struct BurstArfSample {
    pub tx_mcs: u8,
    pub tx_bw: u8,
    pub is_small_cap: bool,
    pub acked: usize,
    pub lost: usize,
    pub from_ba: bool,
    pub bar_recovered_clean: bool,
}

#[derive(Clone, Debug, Default)]
pub struct BaAckOutcome {
    pub acked: usize,
    pub retx_marked: usize,
    pub dropped: usize,
    /// SNs retired by BAR/window advancement without proof of delivery (`P0-6`: NEVER counted as `acked`!).
    pub retired: usize,
    /// Non-None when a retry-exhausted SN was abandoned and `win_start` advanced past it (`P0-4`):
    /// caller should immediately transmit `BAR(ssn)` so the peer's RX reorder window flushes cleanly!
    pub advance_bar_ssn: Option<u16>,
    /// True when the BA actually progressed or resolved at least one in-flight SN / burst.
    pub relevant: bool,
    pub resolved_bursts: Vec<BurstArfSample>,
}

#[derive(Clone, Debug, Default)]
pub struct TimeoutOutcome {
    pub send_bar: bool,
    pub bar_ssn: u16,
    pub retx_marked: usize,
    pub dropped: usize,
    pub advance_bar_ssn: Option<u16>,
    pub resolved_bursts: Vec<BurstArfSample>,
}

#[derive(Clone, Debug, Default)]
pub struct LinkBaState {
    pub inflight_bursts: VecDeque<InFlightBurst>,
    /// Earliest timestamp when this link's PL TX FIFO is expected to finish airing its last
    /// committed burst (prevents fast-link BAs in `MloPolicy::Dup` from flooding a slower link).
    pub phy_busy_until_ns: u64,
    /// SNs of the most recent `MloPolicy::Dup` burst committed on this link so a late BA arriving
    /// after the faster partner link already ACKed those SNs still refreshes link liveness.
    pub dup_last_sns: Vec<u16>,
    pub mcs: Option<u8>,
    /// MPDUs sent and lost at `mcs` in the open decision window (answered bursts only).
    pub win_sent: u32,
    pub win_lost: u32,
    /// Block Ack timeouts and Block Acks in the open window, and the latest burst air time and Block
    /// Ack wait (us) they were reported with (`note_timeouts`; the direct path only).
    pub win_to: u32,
    pub win_ba: u32,
    pub burst_us: f32,
    pub wait_us: f32,
    /// Decision windows closed so far, and the window at which `mcs` was entered.
    pub windows: u32,
    pub entered_at: u32,
    /// `mcs` was entered by an up-probe that has not closed a window yet.
    pub probing: bool,
    /// Per MCS: delivery ratio, timeout share and the window they were measured in.
    pub delivery: [Option<(f32, f32, u32)>; 16],
    /// Per-MCS probe cooldown in decision windows; doubles on each failed probe.
    pub mcs_backoff: [u16; 16],
    silent_bursts: u32,
    pub ever_acked: bool,
    pub nonht_fallback: bool,
    pub eht0_fails: u32,
    unanswered_mcs: Option<u8>,
}

impl LinkBaState {
    fn clear_window(&mut self) {
        self.silent_bursts = 0;
        (self.win_sent, self.win_lost, self.win_to, self.win_ba) = (0, 0, 0, 0);
    }

    fn step_down(&mut self, cur: u8) {
        if std::mem::take(&mut self.probing) {
            let delay = &mut self.mcs_backoff[usize::from(cur).min(15)];
            *delay = delay.saturating_mul(2).clamp(ARF_PROBE_COOLDOWN_MIN, ARF_PROBE_COOLDOWN_MAX);
        }
        self.mcs = (0..cur).rev().find(|&m| eht_mcs_params(m).is_some());
        self.entered_at = self.windows;
    }

    pub(super) fn reset_silence(&mut self) {
        self.silent_bursts = 0;
    }

    /// Revert an active dual-link upward probe on timeout spike (doubles `mcs_backoff`).
    pub(super) fn revert_dual_probe(&mut self, cur: u8) -> bool {
        if self.probing && cur > 0 {
            self.clear_window();
            self.windows += 1;
            self.step_down(cur);
            true
        } else {
            false
        }
    }

    /// Record one clean dual-link PL poll (`ba_links == 3`, low timeout share). Confirms any
    /// active probe; when `allow_probe` is true, steps up by 1 MCS once `mcs_backoff` elapses.
    pub(super) fn note_dual_healthy(&mut self, cur: u8, max_mcs: u8, allow_probe: bool) -> bool {
        self.silent_bursts = 0;
        self.windows += 1;
        let slot = usize::from(cur).min(15);
        if std::mem::take(&mut self.probing) {
            self.mcs_backoff[slot] /= 2;
        }
        if allow_probe && cur < max_mcs && eht_mcs_params(cur + 1).is_some() {
            let up = usize::from(cur + 1).min(15);
            let cooldown = u32::from(self.mcs_backoff[up].max(ARF_PROBE_COOLDOWN_MIN));
            if self.windows.saturating_sub(self.entered_at) >= cooldown {
                self.mcs = Some(cur + 1);
                self.entered_at = self.windows;
                self.probing = true;
                return true;
            }
        }
        false
    }

    pub(super) fn note_silence(&mut self, cur: u8, bursts: u32) {
        // !HEURISTIC!: tolerate two lost control exchanges. Three unanswered
        // bursts close the window as a failed rate, even after earlier success.
        self.silent_bursts = self.silent_bursts.saturating_add(bursts);
        if self.silent_bursts < 3 || cur == 0 {
            return;
        }
        self.clear_window();
        self.windows += 1;
        self.delivery[usize::from(cur).min(15)] = Some((0.0, 1.0, self.windows));
        self.step_down(cur);
    }

    pub fn awaiting_ba(&self) -> bool {
        !self.inflight_bursts.is_empty()
    }

    pub fn any_bar_sent(&self) -> bool {
        self.inflight_bursts.iter().any(|b| b.bar_sent)
    }

    pub fn is_single_smpdu(&self) -> Option<u16> {
        if self.inflight_bursts.len() == 1 {
            let b = self.inflight_bursts.front()?;
            if b.is_smpdu && b.sns.len() == 1 {
                return Some(b.sns[0]);
            }
        }
        None
    }

    pub fn active_sns(&self) -> HashSet<u16> {
        let mut s = HashSet::new();
        for b in &self.inflight_bursts {
            for &sn in &b.sns {
                if !b.resolved.contains(&sn) {
                    s.insert(sn);
                }
            }
        }
        s
    }
}

pub struct BlockAckTxWindow {
    pub sta: [u8; 6],
    pub tid: u8,
    /// The window the peer agreed to; software sends within the first 64 of it (`win_size`).
    pub agreed: u16,
    pub win_size: u16,
    pub win_start: u16,
    pub link_id: u8,
    pub ack_gate: bool,
    pub max_inflight_bursts: usize,
    /// Per-subframe AEAD expansion (`0` for SW/open, `16` for PL v11 CCMP-128, `24` for PL v11 GCMP-256)
    /// so post-encryption A-MPDUs strictly stay <= `MAX_PL_PSDU_BYTES` and <= `5.484 ms`!
    pub hw_crypto_overhead: usize,
    pub pending: VecDeque<(u16, Vec<u8>)>,
    pub in_flight: HashMap<u16, InFlightEntry>,
    pub last_dropped: Vec<Vec<u8>>,
    pub link_state: HashMap<u8, LinkBaState>,
    pub(super) stripe_credit: i32,
}

impl BlockAckTxWindow {
    pub fn new(
        sta: [u8; 6],
        tid: u8,
        win_size: u16,
        start_sn: u16,
        link_id: u8,
        ack_gate: bool,
        max_inflight_bursts: usize,
    ) -> Self {
        let mut link_state = HashMap::new();
        link_state.insert(link_id, LinkBaState::default());
        Self {
            sta,
            tid: tid & 0xF,
            agreed: win_size,
            win_size: win_size.clamp(1, 64),
            win_start: start_sn & 0xFFF,
            link_id,
            ack_gate,
            max_inflight_bursts: if ack_gate { 1 } else { max_inflight_bursts.clamp(1, 8) },
            hw_crypto_overhead: 0,
            pending: VecDeque::with_capacity(64),
            in_flight: HashMap::new(),
            last_dropped: Vec::new(),
            link_state,
            stripe_credit: 0,
        }
    }

    pub fn ls_mut(&mut self, link_id: u8) -> &mut LinkBaState {
        self.link_state.entry(link_id).or_default()
    }

    pub fn ls(&self, link_id: u8) -> Option<&LinkBaState> {
        self.link_state.get(&link_id)
    }

    /// Snapshot/restore learned per-link ARF state across an in-place ADDBA restart (e.g.,
    /// BA-stall recovery) so previously failed high MCS indices are not re-probed immediately.
    pub fn snapshot_arf(&self) -> Vec<(u8, LinkBaState)> {
        self.link_state
            .iter()
            .map(|(&lid, old)| {
                let mut s = LinkBaState::default();
                s.mcs = old.mcs;
                s.windows = old.windows;
                s.entered_at = old.entered_at;
                s.delivery = old.delivery;
                s.mcs_backoff = old.mcs_backoff;
                s.ever_acked = old.ever_acked;
                (lid, s)
            })
            .collect()
    }

    pub fn restore_arf(&mut self, saved: &[(u8, LinkBaState)]) {
        for (lid, old) in saved {
            let dst = self.ls_mut(*lid);
            dst.mcs = old.mcs;
            dst.windows = old.windows;
            dst.entered_at = old.entered_at;
            dst.delivery = old.delivery;
            dst.mcs_backoff = old.mcs_backoff;
            dst.ever_acked = old.ever_acked;
        }
    }

    pub fn get_mcs(&mut self, link_id: u8, max_mcs: u8) -> u8 {
        let ls = self.ls_mut(link_id);
        if ls.mcs.is_some_and(|m| m > max_mcs) {
            ls.mcs = Some(max_mcs);
            ls.entered_at = ls.windows;
            ls.probing = false;
            ls.clear_window();
        }
        *ls.mcs.get_or_insert(max_mcs)
    }

    pub fn peek_mcs(&self, link_id: u8, max_mcs: u8) -> u8 {
        self.ls(link_id)
            .and_then(|ls| ls.mcs)
            .unwrap_or(max_mcs)
            .min(max_mcs)
    }

    pub fn reset_nonht_fallback(&mut self, link_id: u8) {
        let ls = self.ls_mut(link_id);
        ls.nonht_fallback = false;
        ls.eht0_fails = 0;
        ls.clear_window();
        ls.probing = false;
        ls.delivery = [None; 16];
        ls.mcs_backoff = [0u16; 16];
    }

    /// True iff `sn` is actively in flight as an unresolved single-MPDU S-MPDU burst on `link_id`.
    /// Single source of truth for releasing `AckOwner::SingleMpdu` (prevents `P0-4` deadlock when
    /// a BA NACKs an S-MPDU to `needs_retx=true` while removing its burst from `inflight_bursts`!).
    /// True when both Link 0 and Link 1 are ready for a synchronized `MloPolicy::Dup` burst:
    /// requires pending/retx work, no unresolved bursts on either link, and `now_ns` past each
    /// link's estimated on-air completion (`phy_busy_until_ns`) so fast Link 0 BAs cannot flood
    /// Link 1's PL TX FIFO with stale SNs.
    pub fn dup_ready_on_both(&self, now_ns: u64) -> bool {
        if !(self.has_ready_work(0) && self.has_ready_work(1)) {
            return false;
        }
        [0u8, 1u8].iter().all(|&lid| {
            self.ls(lid)
                .is_none_or(|ls| ls.inflight_bursts.is_empty() && now_ns >= ls.phy_busy_until_ns)
        })
    }

    pub fn is_smpdu_inflight_on_link(&self, link_id: u8, sn: u16) -> bool {
        self.link_state
            .get(&link_id)
            .map(|ls| {
                ls.inflight_bursts
                    .iter()
                    .any(|b| b.is_smpdu && b.sns.contains(&sn) && !b.resolved.contains(&sn))
            })
            .unwrap_or(false)
    }

    /// Invariant self-heal (`P0-4`): if any `in_flight` SN has `needs_retx == false` yet is no
    /// longer tracked by any active `InFlightBurst` on any link, mark it `needs_retx = true` so
    /// the sliding window can never permanently stall on an orphaned entry.
    pub fn heal_orphaned_inflight(&mut self) -> usize {
        if self.in_flight.is_empty() {
            return 0;
        }
        let mut active: HashSet<u16> = HashSet::new();
        for ls in self.link_state.values() {
            active.extend(ls.active_sns());
        }
        let mut healed = 0usize;
        for (&sn, entry) in &mut self.in_flight {
            if !entry.needs_retx && !active.contains(&sn) {
                entry.needs_retx = true;
                healed += 1;
            }
        }
        healed
    }

    /// Block Ack timeouts against Block Acks from the status window that feeds `note_burst_outcome`, with
    /// the window's burst air time at the current MCS and the wait a timeout costs.
    pub fn note_timeouts(&mut self, link_id: u8, timeouts: u32, ba_rx: u32, burst_us: f32, wait_us: f32) {
        let ls = self.ls_mut(link_id);
        if ba_rx > 0 { ls.silent_bursts = 0; }
        (ls.win_to, ls.win_ba) = (ls.win_to.saturating_add(timeouts), ls.win_ba.saturating_add(ba_rx));
        if burst_us > 0.0 {
            (ls.burst_us, ls.wait_us) = (burst_us, wait_us);
        }
    }

    /// One decision per window at the rate actually sent. Returns true on Non-HT entry.
    pub fn note_burst_outcome(
        &mut self,
        link_id: u8,
        sample: &BurstArfSample,
        max_mcs: u8,
        allow_nonht_fallback: bool,
    ) -> bool {
        let total = sample.acked + sample.lost;
        if total == 0 {
            return false;
        }
        let cur = self.get_mcs(link_id, max_mcs);
        let ls = self.ls_mut(link_id);
        if sample.acked > 0 {
            ls.ever_acked = true;
            ls.nonht_fallback = false;
            ls.eht0_fails = 0;
        }
        if sample.is_small_cap {
            return false;
        }
        let silent = !sample.from_ba && sample.acked == 0;
        // Give each lower rate a chance before declaring a cold link Non-HT.
        if silent && !ls.ever_acked && allow_nonht_fallback {
            if ls.unanswered_mcs.replace(sample.tx_mcs) != Some(sample.tx_mcs) {
                ls.eht0_fails = 0;
            }
            ls.eht0_fails += 1;
            if ls.eht0_fails >= ARF_NONHT_FALLBACK_BURSTS && !ls.nonht_fallback {
                ls.nonht_fallback = true;
                ls.mcs = Some(0);
                return true;
            }
        }
        if sample.tx_mcs != cur {
            return false;
        }
        if silent {
            ls.note_silence(cur, 1);
            return false;
        }
        ls.silent_bursts = 0;
        // A clean BAR recovery lost no MPDU: only the BA was late.
        let lost = if sample.bar_recovered_clean { 0 } else { sample.lost };
        ls.win_sent += total as u32;
        ls.win_lost += lost as u32;
        if ls.win_sent < ARF_WINDOW_MPDUS && ls.win_lost < ARF_WINDOW_LOST {
            return false;
        }
        let d = 1.0 - ls.win_lost as f32 / ls.win_sent as f32;
        let p = ls.win_to as f32 / ls.win_to.saturating_add(ls.win_ba).max(1) as f32;
        ls.clear_window();
        ls.windows += 1;
        let w = ls.windows;
        let slot = usize::from(cur).min(15);
        let (d_cur, p_cur) = match ls.delivery[slot] {
            Some((pd, pp, _)) if d > 0.0 && ls.entered_at + 1 != w => {
                (ARF_EWMA * d + (1.0 - ARF_EWMA) * pd, ARF_EWMA * p + (1.0 - ARF_EWMA) * pp)
            }
            _ => (d, p),
        };
        ls.delivery[slot] = Some((d_cur, p_cur, w));
        let fresh = |ls: &LinkBaState, m: u8| {
            ls.delivery[usize::from(m).min(15)].filter(|&(_, _, at)| w - at <= ARF_STALE_WINDOWS).map(|(v, q, _)| (v, q))
        };
        // Expected goodput: PHY rate x delivery, and a burst that times out also costs its wait:
        // x t_burst / (t_burst + p_timeout x t_wait), t_burst scaled from the current MCS by PHY rate.
        // Adjacent rates share the link GI, so symbol duration cancels. Use the same
        // integer data bits per symbol as the coding plan, including at 160 MHz.
        let rate = |m| eht_n_dbps(sample.tx_bw, m).unwrap_or(0) as f32;
        let (tb_cur, t_wait, r_cur) = (ls.burst_us, ls.wait_us, rate(cur));
        let good = |m: u8, d: f32, p: f32| {
            let r = rate(m);
            let tb = tb_cur * r_cur / r.max(f32::MIN_POSITIVE);
            if p > 0.0 && tb > 0.0 { r * d * tb / (tb + p * t_wait) } else { r * d }
        };
        let g_cur = good(cur, d_cur, p_cur);
        // Down: the next lower MCS, measured, or estimated from this one.
        if cur > 0 {
            let (d_lower, p_lower) = fresh(ls, cur - 1).unwrap_or(((d_cur + ARF_LOWER_MCS_GAIN).min(1.0), p_cur));
            if d == 0.0 || good(cur - 1, d_lower, p_lower) > g_cur * (1.0 + ARF_HYSTERESIS) {
                ls.step_down(cur);
                return false;
            }
        }
        if std::mem::take(&mut ls.probing) {
            ls.mcs_backoff[slot] /= 2;
        }
        // Up: at once when the higher MCS has a better fresh measurement, else a probe after
        // its cooldown.
        if cur < max_mcs && rate(cur + 1) > 0.0 {
            let up = usize::from(cur + 1).min(15);
            let better = fresh(ls, cur + 1).is_some_and(|(d_up, p_up)| good(cur + 1, d_up, p_up) > g_cur * (1.0 + ARF_HYSTERESIS));
            let cooldown = u32::from(ls.mcs_backoff[up].max(ARF_PROBE_COOLDOWN_MIN));
            if better || w - ls.entered_at >= cooldown {
                (ls.mcs, ls.entered_at, ls.probing) = (Some(cur + 1), w, !better);
            }
        }
        false
    }

    pub fn has_ready_work(&self, link_id: u8) -> bool {
        if let Some(ls) = self.ls(link_id) {
            if self.ack_gate && ls.awaiting_ba() {
                return false;
            }
            if ls.inflight_bursts.len() >= self.max_inflight_bursts {
                return false;
            }
        }
        if self.in_flight.values().any(|e| e.needs_retx) {
            return true;
        }
        let Some(&(next_sn, _)) = self.pending.front() else {
            return false;
        };
        if self.in_flight.is_empty() {
            return true;
        }
        ((next_sn.wrapping_sub(self.win_start)) & 0xFFF) < self.win_size
    }

    /// True if there are buffered frames waiting to be transmitted (for TIM / PS wake).
    pub fn has_queued_data(&self) -> bool {
        !self.pending.is_empty() || !self.in_flight.is_empty()
    }

    /// Return the largest MPDU length (without FCS) eligible next, for pre-aggregation MCS checks.
    pub fn peek_next_mpdu_len(&self) -> Option<usize> {
        let ws = self.win_start;
        let retx = self
            .in_flight
            .iter()
            .filter(|(_, e)| e.needs_retx)
            .min_by_key(|(&sn, _)| sn.wrapping_sub(ws) & 0xFFF)
            .map(|(_, e)| e.mpdu_no_fcs.len());
        if retx.is_some() {
            return retx;
        }
        let &(next_sn, ref raw) = self.pending.front()?;
        if !self.in_flight.is_empty() && ((next_sn.wrapping_sub(self.win_start)) & 0xFFF) >= self.win_size {
            return None;
        }
        Some(raw.len())
    }

    /// Count how many MPDUs are ready (retx + in-window pending) to estimate whether this burst
    /// will aggregate multiple frames (for small-frame MCS cap decision before packing).
    pub fn ready_mpdu_count(&self) -> usize {
        let retx_n = self.in_flight.values().filter(|e| e.needs_retx).count();
        let mut fresh_n = 0usize;
        for &(sn, _) in &self.pending {
            if self.in_flight.is_empty() || ((sn.wrapping_sub(self.win_start)) & 0xFFF) < self.win_size {
                fresh_n += 1;
            } else {
                break;
            }
        }
        retx_n + fresh_n
    }

    /// Purely prepare the next A-MPDU / S-MPDU WITHOUT mutating `pending` or `in_flight`.
    /// Enforces BOTH hardware `MAX_PL_PSDU_BYTES` AND IEEE 802.11 `5.484 ms` max EHT PPDU duration
    /// for the already-selected `(tx_mcs, tx_bw, gi_idx)`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_next_ampdu(
        &self,
        max_ampdu_bytes: usize,
        tx_mcs: u8,
        tx_bw: u8,
        gi_idx: u8,
        is_small_cap: bool,
        a1_override: Option<[u8; 6]>,
        a2_override: Option<[u8; 6]>,
    ) -> Option<PreparedAmpdu> {
        let dur_cap = max_eht_psdu_bytes_for_duration(tx_bw, tx_mcs, gi_idx, MAX_EHT_PPDU_US);
        let hard_cap = MAX_PL_PSDU_BYTES_64K.min(dur_cap);
        let agg_cap = max_ampdu_bytes.min(hard_cap);
        if hard_cap < 24 {
            return None;
        }

        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut sent_sns: Vec<u16> = Vec::new();
        let mut n_retx = 0usize;
        let mut fresh_count = 0usize;
        let mut cur_len = 0usize;

        let stamp = |raw: &[u8], set_retry: bool| -> Vec<u8> {
            let mut rb = raw.to_vec();
            if set_retry && rb.len() >= 2 {
                rb[1] |= 0x08;
            }
            if let Some(a1) = a1_override {
                if rb.len() >= 16 {
                    rb[4..10].copy_from_slice(&a1);
                }
            }
            if let Some(a2) = a2_override {
                if rb.len() >= 16 {
                    rb[10..16].copy_from_slice(&a2);
                }
            }
            rb
        };

        // Budget post-encryption wire bytes when PL `v11` `wifi8_crypto` encrypts plaintext subframes
        // inline (CCMP +16 B / GCMP +24 B are multiples of 4, preserving 4-byte padding alignment).
        let sub_extra = self.hw_crypto_overhead;
        let can_fit = |batch: &[Vec<u8>], cur_enc_len: usize, raw_fcs_len: usize| -> (bool, usize) {
            let eff_len = raw_fcs_len + sub_extra;
            if batch.is_empty() {
                let cand = 4 + eff_len;
                // Always allow a single legal S-MPDU up to `hard_cap` even if `max_ampdu_bytes`
                // was tuned below MTU so we never silently drop or head-of-line-block a valid frame.
                (cand <= hard_cap, cand)
            } else {
                let prev_pad = (4 - ((batch.last().unwrap().len() + sub_extra) & 3)) & 3;
                let cand = cur_enc_len + prev_pad + 4 + eff_len;
                (cand <= agg_cap, cand)
            }
        };

        // Priority 1: selective retransmits in window order
        let ws = self.win_start;
        let mut retx_sns: Vec<u16> = self
            .in_flight
            .iter()
            .filter(|(_, e)| e.needs_retx)
            .map(|(&sn, _)| sn)
            .collect();
        retx_sns.sort_by_key(|&s| s.wrapping_sub(ws) & 0xFFF);

        for sn in retx_sns {
            let Some(entry) = self.in_flight.get(&sn) else {
                continue;
            };
            let mpdu_fcs = append_ieee_fcs(&stamp(&entry.mpdu_no_fcs, true));
            let (ok, cand) = can_fit(&batch, cur_len, mpdu_fcs.len());
            if !ok {
                if !batch.is_empty() {
                    break;
                }
                continue;
            }
            batch.push(mpdu_fcs);
            sent_sns.push(sn);
            cur_len = cand;
            n_retx += 1;
        }

        // Priority 2: fresh pending MPDUs inside 64-frame sliding window
        let eff_win_start = if self.in_flight.is_empty() {
            self.pending.front().map(|&(sn, _)| sn).unwrap_or(self.win_start)
        } else {
            self.win_start
        };
        for &(sn, ref raw) in &self.pending {
            if ((sn.wrapping_sub(eff_win_start)) & 0xFFF) >= self.win_size {
                break;
            }
            let mpdu_fcs = append_ieee_fcs(&stamp(raw, false));
            let (ok, cand) = can_fit(&batch, cur_len, mpdu_fcs.len());
            if !ok {
                break;
            }
            batch.push(mpdu_fcs);
            sent_sns.push(sn);
            cur_len = cand;
            fresh_count += 1;
        }

        if batch.is_empty() {
            return None;
        }
        let psdu = build_ampdu_psdu(&batch, false, hard_cap).ok()?;
        let enc_wire_len = psdu.len().saturating_add(sent_sns.len() * sub_extra);
        let air_us = (eht_ppdu_duration_us(enc_wire_len, tx_bw, tx_mcs, gi_idx).ceil() as u64) + 120;
        let is_smpdu = sent_sns.len() == 1;
        Some(PreparedAmpdu {
            psdu,
            sent_sns,
            n_retx,
            fresh_count,
            tx_mcs,
            tx_bw,
            is_small_cap,
            is_smpdu,
            air_us,
        })
    }

    /// Commit a `PreparedAmpdu` ONLY AFTER `hal.tx_frame()` succeeded.
    /// Captures post-TX timestamp and stacks per-burst deadlines behind prior queued bursts on `link_id`.
    pub fn commit_prepared_ampdu(
        &mut self,
        prep: &PreparedAmpdu,
        arq_retries: u8,
        link_id: u8,
        post_tx_ns: u64,
        csma_en: bool,
    ) {
        self.commit_prepared_multi(&[(link_id, prep, post_tx_ns)], arq_retries, csma_en);
    }

    /// Commit one or more identical-SN `PreparedAmpdu` copies (used for both single-link TX and
    /// `MloPolicy::Dup` simultaneous dual-link transmission!) ONLY AFTER `hal.tx_frame()` succeeded.
    /// Pops `pending -> in_flight` ONCE and registers an `InFlightBurst` on each link in `sent`.
    pub fn commit_prepared_multi(
        &mut self,
        sent: &[(u8, &PreparedAmpdu, u64)],
        arq_retries: u8,
        csma_en: bool,
    ) {
        let Some(&(first_lid, first_prep, _)) = sent.first() else {
            return;
        };
        // Clear `needs_retx` for retransmitted SNs ONCE
        for &sn in &first_prep.sent_sns[..first_prep.n_retx] {
            if let Some(entry) = self.in_flight.get_mut(&sn) {
                entry.needs_retx = false;
                entry.last_tx_link = first_lid;
            }
        }
        // Move fresh MPDUs from `pending` into `in_flight` ONCE
        for _ in 0..first_prep.fresh_count {
            if let Some((sn, mpdu_raw)) = self.pending.pop_front() {
                if self.in_flight.is_empty() {
                    self.win_start = sn;
                }
                self.in_flight.insert(
                    sn,
                    InFlightEntry {
                        mpdu_no_fcs: mpdu_raw,
                        retries_left: arq_retries,
                        needs_retx: false,
                        first_attempt_pending: true,
                        last_tx_link: first_lid,
                    },
                );
            }
        }

        let margin_ns = if csma_en { BA_MARGIN_CSMA_NS } else { BA_MARGIN_NO_CSMA_NS };
        let slot_ns = if csma_en { PIPELINE_SLOT_CSMA_NS } else { PIPELINE_SLOT_NO_CSMA_NS };
        for &(link_id, prep, post_tx_ns) in sent {
            let air_ns = prep.air_us.saturating_mul(1000);
            let ls = self.ls_mut(link_id);
            let (est_end_ns, deadline_ns) = if let Some(prev) = ls.inflight_bursts.back() {
                let start = prev.est_end_ns.max(post_tx_ns);
                let end = start.saturating_add(air_ns);
                let dl = prev
                    .deadline_ns
                    .saturating_add(air_ns)
                    .saturating_add(slot_ns)
                    .max(end.saturating_add(margin_ns));
                (end, dl)
            } else {
                let end = post_tx_ns.saturating_add(air_ns);
                (end, end.saturating_add(margin_ns))
            };

            ls.phy_busy_until_ns = ls.phy_busy_until_ns.max(est_end_ns);
            if sent.len() > 1 {
                ls.dup_last_sns = prep.sent_sns.clone();
            }
            ls.inflight_bursts.push_back(InFlightBurst {
                sns: prep.sent_sns.clone(),
                tx_mcs: prep.tx_mcs,
                tx_bw: prep.tx_bw,
                is_small_cap: prep.is_small_cap,
                is_smpdu: prep.is_smpdu,
                air_us: prep.air_us,
                sent_ns: post_tx_ns,
                est_end_ns,
                deadline_ns,
                bar_sent: false,
                bar_ssn_sent: None,
                bar_deadline_ns: 0,
                resolved: HashSet::new(),
            });
        }
    }

    /// Shift all active burst deadlines forward (e.g., across an ACS scan dwell pause).
    pub fn shift_deadlines(&mut self, delta_ns: u64) {
        for ls in self.link_state.values_mut() {
            if ls.phy_busy_until_ns != 0 {
                ls.phy_busy_until_ns = ls.phy_busy_until_ns.saturating_add(delta_ns);
            }
            for b in &mut ls.inflight_bursts {
                b.est_end_ns = b.est_end_ns.saturating_add(delta_ns);
                b.deadline_ns = b.deadline_ns.saturating_add(delta_ns);
                if b.bar_sent {
                    b.bar_deadline_ns = b.bar_deadline_ns.saturating_add(delta_ns);
                }
            }
        }
    }

    /// Cancel all in-flight bursts on a disabled link, marking unresolved SNs for immediate
    /// retransmission on another operational link without consuming retry budget.
    pub fn cancel_link(&mut self, link_id: u8) -> usize {
        let mut requeued = 0usize;
        let sns: Vec<u16> = self
            .link_state
            .get_mut(&link_id)
            .map(|ls| {
                ls.phy_busy_until_ns = 0;
                ls.dup_last_sns.clear();
                let mut v = Vec::new();
                for b in ls.inflight_bursts.drain(..) {
                    for sn in b.sns {
                        if !b.resolved.contains(&sn) {
                            v.push(sn);
                        }
                    }
                }
                v
            })
            .unwrap_or_default();
        for sn in sns {
            if let Some(entry) = self.in_flight.get_mut(&sn) {
                if !entry.needs_retx {
                    entry.needs_retx = true;
                    requeued += 1;
                }
            }
        }
        requeued
    }

    /// Complete a single S-MPDU that was acknowledged by an ordinary IEEE 802.11 ACK (`0x00D4`).
    pub fn on_single_ack(&mut self, link_id: u8, expected_sn: u16) -> BaAckOutcome {
        let mut out = BaAckOutcome::default();
        let sample = {
            let Some(ls) = self.link_state.get_mut(&link_id) else {
                return out;
            };
            let pos = ls
                .inflight_bursts
                .iter()
                .position(|b| b.is_smpdu && b.sns.len() == 1 && b.sns[0] == expected_sn);
            let Some(idx) = pos else {
                return out;
            };
            let b = ls.inflight_bursts.remove(idx).unwrap();
            let acked = usize::from(self.in_flight.remove(&expected_sn).is_some());
            if acked == 0 {
                return out;
            }
            out.acked = 1;
            out.relevant = true;
            BurstArfSample {
                tx_mcs: b.tx_mcs,
                tx_bw: b.tx_bw,
                is_small_cap: b.is_small_cap,
                acked: 1,
                lost: 0,
                from_ba: true,
                bar_recovered_clean: b.bar_sent,
            }
        };
        out.resolved_bursts.push(sample);
        let prev_ws = self.win_start;
        if !self.in_flight.is_empty() {
            self.win_start = *self
                .in_flight
                .keys()
                .min_by_key(|&&s| s.wrapping_sub(prev_ws) & 0xFFF)
                .unwrap();
        } else {
            self.win_start = (expected_sn + 1) & 0xFFF;
        }
        out
    }

    /// Apply 64-bit or 256-bit Compressed BlockAck bitmap (`bitmap_le`: 8 or 32 bytes).
    /// Strictly scopes loss attribution to bursts covered by this BA (per-burst `bar_sent`,
    /// never nuking later pipelined bursts, never double-crediting/double-charging duplicate BAs).
    pub fn on_block_ack(
        &mut self,
        ssn: u16,
        bitmap_le: &[u8],
        link_id: u8,
        now_ns: u64,
        csma_en: bool,
    ) -> BaAckOutcome {
        let mut out = BaAckOutcome::default();
        self.last_dropped.clear();
        let ssn = ssn & 0xFFF;

        // Guard against wildly stale/corrupt BAs far outside the active 64-frame window.
        let ssn_off = ssn.wrapping_sub(self.win_start) & 0xFFF;
        if ssn_off > 256 && ssn_off < (4096 - 256) {
            return out;
        }

        let bitmap_bits = (bitmap_le.len() * 8).min(256);
        let bit_at = |d: usize| -> bool {
            let byte_i = d >> 3;
            byte_i < bitmap_le.len() && ((bitmap_le[byte_i] >> (d & 7)) & 1) != 0
        };
        let mut highest_seen_d: i32 = -1;
        for d in (0..bitmap_bits).rev() {
            if bit_at(d) {
                highest_seen_d = d as i32;
                break;
            }
        }

        // Distinguish frame-anchored BAs (`bit_at(0) == true`, where `ssn` is the FIRST decoded SN,
        // NOT an IEEE reorder-window advancement past earlier SNs) from reorder-window BAs (`P0-6`).
        let frame_anchored = highest_seen_d >= 0 && bit_at(0);

        // Collect active unresolved SNs currently in flight on OTHER links (MLO striping protection).
        let mut other_active_sns: HashSet<u16> = HashSet::new();
        for (&olid, ost) in &self.link_state {
            if olid != link_id {
                other_active_sns.extend(ost.active_sns());
            }
        }

        // Causal FIFO burst coverage rule on a single radio link:
        // A BA generated in response to Burst `k` can positively ACK SNs in Burst `0..=k` (explicit
        // bitmap hit `bit_at(d)`, or genuine non-BAR-skipped reorder-window delivery `d >= 2048`
        // when `!frame_anchored`), and can ONLY attribute missing bits to bursts transmitted ON OR
        // BEFORE `max_pos_idx` (or bursts that explicitly sent a BAR).
        // It can NEVER penalize later in-flight bursts (`idx > max_pos_idx`), and NEVER manufactures
        // fake ACK credit for frame-anchored `d >= 2048`, BAR-skipped SNs, or other links (`P0-6`)!
        let bursts = self
            .link_state
            .get_mut(&link_id)
            .map(|ls| std::mem::take(&mut ls.inflight_bursts))
            .unwrap_or_default();
        let max_pos_idx: Option<usize> = bursts
            .iter()
            .enumerate()
            .filter(|(_, b)| {
                b.sns.iter().any(|&sn| {
                    if b.resolved.contains(&sn) {
                        return false;
                    }
                    let Some(entry) = self.in_flight.get(&sn) else {
                        return false;
                    };
                    let d = (sn.wrapping_sub(ssn) & 0xFFF) as usize;
                    if d < bitmap_bits && bit_at(d) {
                        return true;
                    }
                    if d >= 2048 && !frame_anchored {
                        let behind = (4096 - d) as u16;
                        let bar_skipped = b.bar_sent
                            && b.bar_ssn_sent
                                .map(|bs| (sn.wrapping_sub(bs) & 0xFFF) >= 2048)
                                .unwrap_or(false);
                        return !bar_skipped && !entry.needs_retx && behind <= self.win_size;
                    }
                    false
                })
            })
            .map(|(idx, _)| idx)
            .max();
        let mut remaining_bursts: VecDeque<InFlightBurst> = VecDeque::with_capacity(bursts.len());
        let prev_ws_snap = self.win_start;
        let mut max_dropped_sn: Option<u16> = None;
        let mut note_dropped_sn = |sn: u16| {
            let off = sn.wrapping_sub(prev_ws_snap) & 0xFFF;
            let cur_off = max_dropped_sn
                .map(|m| m.wrapping_sub(prev_ws_snap) & 0xFFF)
                .unwrap_or(0);
            if max_dropped_sn.is_none() || off >= cur_off {
                max_dropped_sn = Some(sn);
            }
        };

        for (idx, mut b) in bursts.into_iter().enumerate() {
            let bar_covers = b.bar_sent
                && b.sns.iter().any(|&sn| {
                    if b.resolved.contains(&sn) || !self.in_flight.contains_key(&sn) {
                        return false;
                    }
                    let d = (sn.wrapping_sub(ssn) & 0xFFF) as usize;
                    d >= 2048 || d < bitmap_bits
                });
            let covered = bar_covers || max_pos_idx.map(|m| idx <= m).unwrap_or(false);
            if !covered {
                remaining_bursts.push_back(b);
                continue;
            }

            let mut b_acked = 0usize;
            let mut b_lost = 0usize;
            for &sn in &b.sns {
                if b.resolved.contains(&sn) {
                    continue;
                }
                let Some(entry_needs_retx) = self.in_flight.get(&sn).map(|e| e.needs_retx) else {
                    b.resolved.insert(sn);
                    continue;
                };
                let d = (sn.wrapping_sub(ssn) & 0xFFF) as usize;
                if d < bitmap_bits && bit_at(d) {
                    // Explicit bitmap hit -> proven delivery!
                    self.in_flight.remove(&sn);
                    b.resolved.insert(sn);
                    out.acked += 1;
                    b_acked += 1;
                    out.relevant = true;
                } else if d >= 2048 {
                    let behind = (4096 - d) as u16;
                    let bar_skipped = b.bar_sent
                        && b.bar_ssn_sent
                            .map(|bs| (sn.wrapping_sub(bs) & 0xFFF) >= 2048)
                            .unwrap_or(false);
                    if frame_anchored {
                        // Frame-anchored BA (`bit_at(0)==1`, e.g., SSN=0, bmp=0x1 after SN 4095 lost):
                        // SN behind `ssn` was NOT acknowledged — mark for retransmission!
                        if !other_active_sns.contains(&sn) {
                            let mut drop_now = false;
                            if let Some(entry) = self.in_flight.get_mut(&sn) {
                                if !entry.needs_retx {
                                    entry.first_attempt_pending = false;
                                    if entry.retries_left > 0 {
                                        entry.retries_left -= 1;
                                        entry.needs_retx = true;
                                        out.retx_marked += 1;
                                    } else {
                                        drop_now = true;
                                    }
                                    b_lost += 1;
                                    out.relevant = true;
                                }
                            }
                            if drop_now {
                                if let Some(ent) = self.in_flight.remove(&sn) {
                                    self.last_dropped.push(ent.mpdu_no_fcs);
                                }
                                note_dropped_sn(sn);
                                out.dropped += 1;
                            }
                        }
                        b.resolved.insert(sn);
                    } else if bar_skipped || entry_needs_retx || behind > self.win_size {
                        // Separate window retirement from explicitly acknowledged delivery (`P0-6`):
                        // BAR-skipped, previously NACKed, or window-overflowed SNs are retired,
                        // NEVER credited as `acked` or positive ARF samples!
                        if let Some(ent) = self.in_flight.remove(&sn) {
                            self.last_dropped.push(ent.mpdu_no_fcs);
                        }
                        b.resolved.insert(sn);
                        out.retired += 1;
                        out.relevant = true;
                    } else {
                        // Genuine IEEE reorder-window contiguous delivery on `link_id`.
                        self.in_flight.remove(&sn);
                        b.resolved.insert(sn);
                        out.acked += 1;
                        b_acked += 1;
                        out.relevant = true;
                    }
                } else if d < bitmap_bits && !other_active_sns.contains(&sn) {
                    let mut drop_now = false;
                    if let Some(entry) = self.in_flight.get_mut(&sn) {
                        if !entry.needs_retx {
                            entry.first_attempt_pending = false;
                            if entry.retries_left > 0 {
                                entry.retries_left -= 1;
                                entry.needs_retx = true;
                                out.retx_marked += 1;
                            } else {
                                drop_now = true;
                            }
                            b_lost += 1;
                            out.relevant = true;
                        }
                    }
                    if drop_now {
                        if let Some(ent) = self.in_flight.remove(&sn) {
                            self.last_dropped.push(ent.mpdu_no_fcs);
                        }
                        note_dropped_sn(sn);
                        out.dropped += 1;
                    }
                    b.resolved.insert(sn);
                }
            }

            if b_acked > 0 || b_lost > 0 {
                out.resolved_bursts.push(BurstArfSample {
                    tx_mcs: b.tx_mcs,
                    tx_bw: b.tx_bw,
                    is_small_cap: b.is_small_cap,
                    acked: b_acked,
                    lost: b_lost,
                    from_ba: true,
                    bar_recovered_clean: b.bar_sent && b_lost == 0 && b_acked > 0,
                });
            }

            // Retain burst only if it still has unresolved in-flight SNs beyond this BA's bitmap.
            let still_open = b.sns.iter().any(|&sn| {
                !b.resolved.contains(&sn)
                    && self
                        .in_flight
                        .get(&sn)
                        .map(|e| !e.needs_retx)
                        .unwrap_or(false)
            });
            if still_open {
                remaining_bursts.push_back(b);
            }
        }

        // Remaining `in_flight` SNs outside covered bursts on `link_id` (`P0-6`):
        // - Explicit bitmap hits (`d < bitmap_bits && bit_at(d)`) are proven delivered (`out.acked += 1`).
        // - Unacknowledged SNs behind a non-frame-anchored `ssn` (`d >= 2048`) NEVER earn fake ACK
        //   credit here: previously-lost (`needs_retx`) or window-overflowed (`behind > win_size`)
        //   SNs are cleanly retired (`out.retired += 1`), while active SNs on another link remain
        //   for their own link's BA/BAR!
        let remaining_keys: Vec<u16> = self.in_flight.keys().copied().collect();
        for sn in remaining_keys {
            let d = (sn.wrapping_sub(ssn) & 0xFFF) as usize;
            if d < bitmap_bits && bit_at(d) {
                self.in_flight.remove(&sn);
                out.acked += 1;
                out.relevant = true;
            } else if d >= 2048 && !frame_anchored {
                let behind = (4096 - d) as u16;
                let needs_retx = self.in_flight.get(&sn).map(|e| e.needs_retx).unwrap_or(false);
                if needs_retx || behind > self.win_size {
                    if let Some(ent) = self.in_flight.remove(&sn) {
                        self.last_dropped.push(ent.mpdu_no_fcs);
                    }
                    out.retired += 1;
                    out.relevant = true;
                }
            }
        }

        // Advance `win_start` monotonically (anchored at previous `win_start`, never jumping past
        // an older unacknowledged SN like 4095 when a frame-anchored BA arrives at `ssn = 0`!).
        let prev_ws = self.win_start;
        if !self.in_flight.is_empty() {
            if out.relevant {
                self.win_start = *self
                    .in_flight
                    .keys()
                    .min_by_key(|&&s| s.wrapping_sub(prev_ws) & 0xFFF)
                    .unwrap();
            }
        } else if out.relevant {
            self.win_start = if highest_seen_d >= 0 {
                ((usize::from(ssn) + highest_seen_d as usize + 1) & 0xFFF) as u16
            } else {
                ssn
            };
        }
        // P0-4: If retry-exhausted SN(s) were abandoned, immediately request a BAR(win_start)
        // strictly past the dropped SN so the peer flushes its RX reorder buffer immediately!
        if out.dropped > 0 {
            let adv = if !self.in_flight.is_empty() {
                self.win_start
            } else if let Some(&(next_sn, _)) = self.pending.front() {
                next_sn
            } else if let Some(ds) = max_dropped_sn {
                let after_drop = (ds + 1) & 0xFFF;
                if (after_drop.wrapping_sub(self.win_start) & 0xFFF) < 2048 {
                    after_drop
                } else {
                    self.win_start
                }
            } else {
                self.win_start
            };
            self.win_start = adv;
            out.advance_bar_ssn = Some(self.win_start);
        }

        // Re-anchor remaining bursts' deadlines forward when the head burst completes at `now_ns`
        // so CSMA contention on an earlier burst never causes false timeouts on queued bursts.
        let margin_ns = if csma_en { BA_MARGIN_CSMA_NS } else { BA_MARGIN_NO_CSMA_NS };
        let slot_ns = if csma_en { PIPELINE_SLOT_CSMA_NS } else { PIPELINE_SLOT_NO_CSMA_NS };
        if out.relevant {
            let mut cursor = now_ns;
            let mut prev_dl = 0u64;
            for b in &mut remaining_bursts {
                let air_ns = b.air_us.saturating_mul(1000);
                cursor = cursor.max(b.sent_ns).saturating_add(air_ns);
                b.est_end_ns = b.est_end_ns.max(cursor);
                let min_dl = if prev_dl == 0 {
                    cursor.saturating_add(margin_ns)
                } else {
                    prev_dl
                        .saturating_add(air_ns)
                        .saturating_add(slot_ns)
                        .max(cursor.saturating_add(margin_ns))
                };
                b.deadline_ns = b.deadline_ns.max(min_dl);
                prev_dl = b.deadline_ns;
            }
        }

        if let Some(ls) = self.link_state.get_mut(&link_id) {
            if out.relevant {
                ls.phy_busy_until_ns = 0;
                ls.dup_last_sns.clear();
            } else if !ls.dup_last_sns.is_empty() {
                let dup_hit = ls.dup_last_sns.iter().any(|&sn| {
                    let d = (sn.wrapping_sub(ssn) & 0xFFF) as usize;
                    (d < bitmap_bits && bit_at(d))
                        || (d >= 2048 && !frame_anchored && (4096 - d) as u16 <= self.win_size)
                });
                if dup_hit {
                    out.relevant = true;
                    ls.phy_busy_until_ns = 0;
                    ls.dup_last_sns.clear();
                }
            }
            ls.inflight_bursts = remaining_bursts
                .into_iter()
                .filter(|b| {
                    b.sns.iter().any(|sn| {
                        !b.resolved.contains(sn)
                            && self
                                .in_flight
                                .get(sn)
                                .map(|e| !e.needs_retx)
                                .unwrap_or(false)
                    })
                })
                .collect();
        }

        // Prune bursts on OTHER links whose SNs were all positively ACKed by this BA.
        for (&olid, ols) in &mut self.link_state {
            if olid == link_id {
                continue;
            }
            ols.inflight_bursts.retain(|b| {
                b.sns.iter().any(|sn| {
                    !b.resolved.contains(sn)
                        && self
                            .in_flight
                            .get(sn)
                            .map(|e| !e.needs_retx)
                            .unwrap_or(false)
                })
            });
        }

        out
    }

    /// Handle missing BlockAck on `link_id` per-burst:
    /// 1) If an already-BAR'd burst passed `bar_deadline_ns`, recover ONLY that expired burst
    ///    (never nuking newer in-flight bursts!).
    /// 2) Else if the oldest un-BAR'd burst passed `deadline_ns`, mark ONLY expired burst(s)
    ///    as `bar_sent = true` and request a BAR.
    pub fn on_timeout(&mut self, now_ns: u64, link_id: u8, csma_en: bool) -> TimeoutOutcome {
        let mut out = TimeoutOutcome::default();
        self.last_dropped.clear();
        let Some(ls) = self.link_state.get(&link_id) else {
            return out;
        };
        if ls.inflight_bursts.is_empty() {
            return out;
        }
        let bar_timeout_ns = if csma_en {
            BAR_TIMEOUT_CSMA_NS
        } else {
            BAR_TIMEOUT_NO_CSMA_NS
        };

        // Pass 1: expire ONLY bursts that already sent a BAR and passed `bar_deadline_ns`.
        let any_bar_expired = ls
            .inflight_bursts
            .iter()
            .any(|b| b.bar_sent && now_ns >= b.bar_deadline_ns);
        if any_bar_expired {
            let bursts = std::mem::take(&mut self.link_state.get_mut(&link_id).unwrap().inflight_bursts);
            let mut keep = VecDeque::with_capacity(bursts.len());
            let prev_ws = self.win_start;
            let mut max_dropped_sn: Option<u16> = None;
            for mut b in bursts {
                if !(b.bar_sent && now_ns >= b.bar_deadline_ns) {
                    keep.push_back(b);
                    continue;
                }
                let mut b_lost = 0usize;
                for &sn in &b.sns {
                    if b.resolved.contains(&sn) {
                        continue;
                    }
                    let mut drop_now = false;
                    if let Some(entry) = self.in_flight.get_mut(&sn) {
                        if !entry.needs_retx {
                            entry.first_attempt_pending = false;
                            if entry.retries_left > 0 {
                                entry.retries_left -= 1;
                                entry.needs_retx = true;
                                out.retx_marked += 1;
                            } else {
                                drop_now = true;
                            }
                            b_lost += 1;
                        }
                    }
                    if drop_now {
                        if let Some(ent) = self.in_flight.remove(&sn) {
                            self.last_dropped.push(ent.mpdu_no_fcs);
                        }
                        let off = sn.wrapping_sub(prev_ws) & 0xFFF;
                        let cur_off = max_dropped_sn
                            .map(|m| m.wrapping_sub(prev_ws) & 0xFFF)
                            .unwrap_or(0);
                        if max_dropped_sn.is_none() || off >= cur_off {
                            max_dropped_sn = Some(sn);
                        }
                        out.dropped += 1;
                    }
                    b.resolved.insert(sn);
                }
                if b_lost > 0 {
                    out.resolved_bursts.push(BurstArfSample {
                        tx_mcs: b.tx_mcs,
                        tx_bw: b.tx_bw,
                        is_small_cap: b.is_small_cap,
                        acked: 0,
                        lost: b_lost,
                        from_ba: false,
                        bar_recovered_clean: false,
                    });
                }
            }
            if !self.in_flight.is_empty() {
                self.win_start = *self
                    .in_flight
                    .keys()
                    .min_by_key(|&&s| s.wrapping_sub(prev_ws) & 0xFFF)
                    .unwrap();
            } else if let Some(&(next_sn, _)) = self.pending.front() {
                self.win_start = next_sn;
            } else if let Some(ds) = max_dropped_sn {
                self.win_start = (ds + 1) & 0xFFF;
            }
            if out.dropped > 0 {
                out.advance_bar_ssn = Some(self.win_start);
            }
            self.link_state.get_mut(&link_id).unwrap().inflight_bursts = keep;
            return out;
        }

        // Pass 2: if the oldest un-BAR'd burst passed `deadline_ns`, send BAR for expired burst(s) only.
        let ws = self.win_start;
        let ls_mut = self.link_state.get_mut(&link_id).unwrap();
        let mut trigger_ssn: Option<u16> = None;
        for b in &mut ls_mut.inflight_bursts {
            if !b.bar_sent && now_ns >= b.deadline_ns {
                if trigger_ssn.is_none() {
                    trigger_ssn = b
                        .sns
                        .iter()
                        .copied()
                        .filter(|sn| self.in_flight.contains_key(sn))
                        .min_by_key(|&s| s.wrapping_sub(ws) & 0xFFF)
                        .or(Some(ws));
                }
                b.bar_sent = true;
                b.bar_ssn_sent = trigger_ssn;
                b.bar_deadline_ns = now_ns.saturating_add(bar_timeout_ns);
            }
        }
        if let Some(ssn) = trigger_ssn {
            out.send_bar = true;
            out.bar_ssn = ssn;
        }
        out
    }
}

/// Sequence numbers remembered for duplicate detection while frames are delivered at once.
const RX_RECENT_SNS: usize = 128;

/// Per-(STA, TID) 64-entry IEEE 802.11 §10.24.7.4 UL Receive BlockAck Reorder & Duplicate-Filter Window.
#[derive(Clone, Debug)]
pub struct BlockAckRxWindow {
    pub win_size: u16,
    pub win_start: u16,
    pub initialized: bool,
    pub reorder_buf: HashMap<u16, Vec<u8>>,
    pub dup_drops: u64,
    pub delivered: u64,
    /// Recently delivered sequence numbers (duplicate detection without reordering).
    recent: VecDeque<u16>,
    /// `(win_start, since)`: the hole at `win_start` blocks held frames since `since`.
    hole: Option<(u16, u64)>,
}

impl BlockAckRxWindow {
    pub fn new(win_size: u16, start_sn: u16) -> Self {
        Self {
            win_size: win_size.clamp(1, 64),
            win_start: start_sn & 0xFFF,
            initialized: true,
            reorder_buf: HashMap::new(),
            dup_drops: 0,
            delivered: 0,
            recent: VecDeque::new(),
            hole: None,
        }
    }

    fn note_delivered(&mut self, sn: u16) {
        if self.recent.len() == RX_RECENT_SNS {
            self.recent.pop_front();
        }
        self.recent.push_back(sn);
        self.delivered += 1;
    }

    /// Deliver at once, dropping only duplicates: used while the PL carries part of this TID,
    /// whose sequence numbers never reach software. Frames held from before go first, in order.
    pub fn pass_mpdu(&mut self, sn: u16, payload: Vec<u8>) -> Vec<Vec<u8>> {
        let sn = sn & 0xFFF;
        let mut out = Vec::new();
        if let Some(last) = self.reorder_buf.keys().copied().max_by_key(|&s| s.wrapping_sub(self.win_start) & 0xFFF) {
            self.flush_before((last + 1) & 0xFFF, &mut out);
            self.win_start = (last + 1) & 0xFFF;
        }
        self.initialized = true;
        if self.recent.contains(&sn) {
            self.dup_drops += 1;
            return out;
        }
        if sn.wrapping_sub(self.win_start) & 0xFFF < 2048 {
            self.win_start = (sn + 1) & 0xFFF;
        }
        self.note_delivered(sn);
        out.push(payload);
        out
    }

    /// Frames held behind a hole for [`RX_REORDER_RELEASE_NS`] are delivered without it.
    pub fn release_expired(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.reorder_buf.is_empty() {
            self.hole = None;
            return out;
        }
        match self.hole {
            Some((ws, since)) if ws == self.win_start => {
                if now.saturating_sub(since) < RX_REORDER_RELEASE_NS {
                    return out;
                }
                let ws = self.win_start;
                if let Some(next) = self.reorder_buf.keys().copied().min_by_key(|&s| s.wrapping_sub(ws) & 0xFFF) {
                    self.win_start = next;
                    self.drain_contiguous(&mut out);
                }
                self.hole = (!self.reorder_buf.is_empty()).then_some((self.win_start, now));
            }
            _ => self.hole = Some((self.win_start, now)),
        }
        out
    }

    /// PL consumed unseen UL sequence numbers while it owned this station; re-anchor `win_start`
    /// on the next PS-received MPDU or BAR (keeping `recent` to drop immediate cutover duplicates).
    pub fn resync_after_pl_handoff(&mut self) {
        self.initialized = false;
        self.hole = None;
    }

    /// Receive an uplink MPDU with 12-bit `sn`. Returns ordered payload frames ready for upper layer.
    pub fn receive_mpdu(&mut self, sn: u16, payload: Vec<u8>) -> Vec<Vec<u8>> {
        let sn = sn & 0xFFF;
        if !self.initialized {
            if self.recent.contains(&sn) {
                self.dup_drops += 1;
                return Vec::new();
            }
            self.win_start = sn;
            self.initialized = true;
        }
        let d = sn.wrapping_sub(self.win_start) & 0xFFF;
        // Strictly behind win_start -> duplicate
        if d >= 2048 {
            self.dup_drops += 1;
            return Vec::new();
        }
        let mut out = Vec::new();
        if d < self.win_size {
            if self.reorder_buf.contains_key(&sn) {
                self.dup_drops += 1;
                return out;
            }
            self.reorder_buf.insert(sn, payload);
        } else {
            // Shift window forward so `sn` becomes the upper edge `new_start + win_size - 1`.
            let new_start = sn.wrapping_add(1).wrapping_sub(self.win_size) & 0xFFF;
            self.flush_before(new_start, &mut out);
            self.win_start = new_start;
            self.reorder_buf.insert(sn, payload);
        }
        self.drain_contiguous(&mut out);
        out
    }

    /// Process a received BlockAckReq (BAR) starting at `bar_ssn`.
    /// Returns `(flushed_frames, ba_ssn, ba_bitmap_u64)`.
    pub fn on_bar(&mut self, bar_ssn: u16) -> (Vec<Vec<u8>>, u16, u64) {
        let bar_ssn = bar_ssn & 0xFFF;
        if !self.initialized {
            self.win_start = bar_ssn;
            self.initialized = true;
        }
        let mut out = Vec::new();
        let d = bar_ssn.wrapping_sub(self.win_start) & 0xFFF;
        if d > 0 && d < 2048 {
            self.flush_before(bar_ssn, &mut out);
            self.win_start = bar_ssn;
            self.drain_contiguous(&mut out);
        }
        let (ssn, bmp) = self.current_ba_state();
        (out, ssn, bmp)
    }

    pub fn current_ba_state(&self) -> (u16, u64) {
        let mut bitmap = 0u64;
        for &sn in self.reorder_buf.keys() {
            let off = sn.wrapping_sub(self.win_start) & 0xFFF;
            if off < 64 {
                bitmap |= 1u64 << off;
            }
        }
        (self.win_start, bitmap)
    }

    fn flush_before(&mut self, target_sn: u16, out: &mut Vec<Vec<u8>>) {
        let ws = self.win_start;
        let span = target_sn.wrapping_sub(ws) & 0xFFF;
        let mut to_flush: Vec<u16> = self
            .reorder_buf
            .keys()
            .copied()
            .filter(|&sn| (sn.wrapping_sub(ws) & 0xFFF) < span)
            .collect();
        to_flush.sort_by_key(|&sn| sn.wrapping_sub(ws) & 0xFFF);
        for sn in to_flush {
            if let Some(f) = self.reorder_buf.remove(&sn) {
                self.note_delivered(sn);
                out.push(f);
            }
        }
    }

    fn drain_contiguous(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(f) = self.reorder_buf.remove(&self.win_start) {
            self.note_delivered(self.win_start);
            self.win_start = (self.win_start + 1) & 0xFFF;
            out.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::BW_80MHZ;

    #[test]
    fn nonht_entry_and_eht_recovery() {
        let mut w = BlockAckTxWindow::new([2; 6], 0, 64, 0, 0, false, 4);
        let mut s = BurstArfSample { tx_mcs: 7, tx_bw: BW_80MHZ, is_small_cap: false,
            acked: 0, lost: 2, from_ba: false, bar_recovered_clean: false };
        for i in 1..=ARF_NONHT_FALLBACK_BURSTS {
            assert_eq!(w.note_burst_outcome(0, &s, 7, true), i == ARF_NONHT_FALLBACK_BURSTS);
        }
        assert!(w.ls(0).unwrap().nonht_fallback);
        s.tx_mcs = w.get_mcs(0, 7);
        assert_eq!(s.tx_mcs, 0);
        s.from_ba = true;
        s.acked = 1;
        w.note_burst_outcome(0, &s, 7, true);
        let ls = w.ls(0).unwrap();
        assert!(!ls.nonht_fallback && ls.ever_acked);
        assert_eq!(ls.eht0_fails, 0);
    }

    #[test]
    fn cold_high_rates_reach_decodable_eht_before_nonht_fallback() {
        for from_ba in [false, true] {
            let mut w = BlockAckTxWindow::new([2; 6], 0, 64, 0, 0, false, 4);
            for _ in 0..18 {
                let mcs = w.get_mcs(0, 13);
                if mcs == 7 { break; }
                let s = BurstArfSample { tx_mcs: mcs, tx_bw: crate::abi::BW_160MHZ,
                    is_small_cap: false, acked: 0, lost: 8, from_ba, bar_recovered_clean: false };
                assert!(!w.note_burst_outcome(0, &s, 13, true));
            }
            assert_eq!(w.get_mcs(0, 13), 7);
        }
    }

    #[test]
    fn silent_high_rates_step_down_and_failed_probes_back_off() {
        let mut w = BlockAckTxWindow::new([2; 6], 0, 64, 0, 0, false, 4);
        let mut s = BurstArfSample { tx_mcs: 13, tx_bw: crate::abi::BW_160MHZ, is_small_cap: false,
            acked: 1, lost: 0, from_ba: true, bar_recovered_clean: false };
        w.note_burst_outcome(0, &s, 13, true);
        for m in (8..=13).rev() {
            (s.tx_mcs, s.acked, s.lost, s.from_ba) = (m, 0, 32, false);
            for _ in 0..3 {
                assert!(!w.note_burst_outcome(0, &s, 13, true));
            }
            assert_eq!(w.get_mcs(0, 13), m - 1);
        }
        for attempt in 0..2 {
            (s.tx_mcs, s.acked, s.lost, s.from_ba) = (7, 32, 0, true);
            for _ in 0..ARF_PROBE_COOLDOWN_MIN {
                w.note_burst_outcome(0, &s, 13, true);
            }
            assert_eq!(w.get_mcs(0, 13), 8);
            (s.tx_mcs, s.acked, s.lost, s.from_ba) = (8, 0, 32, false);
            for _ in 0..3 {
                w.note_burst_outcome(0, &s, 13, true);
            }
            assert_eq!(w.get_mcs(0, 13), 7);
            assert_eq!(w.ls(0).unwrap().mcs_backoff[8], ARF_PROBE_COOLDOWN_MIN << attempt);
        }
    }

    /// The station of the 12-17 bench (v11d-sw2 handoff logs/03): partial BAs of about 9 MPDUs
    /// with 13 to 28 % of the MPDUs lost at every MCS it decodes, nearly all lost above. Returns
    /// the MCS after `bursts` bursts and the share of bursts sent at `best`.
    fn replay_partial_ba_station(max_mcs: u8, best: u8, bursts: u32) -> (u8, f32) {
        let mut win = BlockAckTxWindow::new([2, 0, 0, 0, 0, 1], 0, 64, 0, 0, false, 4);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f32 / (1u64 << 53) as f32
        };
        let mut at_best = 0;
        for _ in 0..bursts {
            let mcs = win.get_mcs(0, max_mcs);
            at_best += u32::from(mcs == best);
            let loss = if mcs <= best { 0.13 + 0.15 * rnd() } else { 0.9 };
            let lost = (0..9).filter(|_| rnd() < loss).count();
            let s = BurstArfSample {
                tx_mcs: mcs,
                tx_bw: BW_80MHZ,
                is_small_cap: false,
                acked: 9 - lost,
                lost,
                from_ba: true,
                bar_recovered_clean: false,
            };
            win.note_burst_outcome(0, &s, max_mcs, false);
        }
        (win.peek_mcs(0, max_mcs), at_best as f32 / bursts as f32)
    }

    #[test]
    fn partial_block_acks_hold_the_highest_mcs_the_delivery_supports() {
        // 80 MHz, max_eht_mcs 8, the phone decodes up to MCS 7 (bench: ended at MCS 0).
        let (end, share) = replay_partial_ba_station(8, 7, 20_000);
        assert_eq!(end, 7);
        assert!(share > 0.9, "share of bursts at MCS 7: {share}");
        // A station that decodes only up to MCS 3 is followed down to MCS 3 and held there.
        let (end, share) = replay_partial_ba_station(8, 3, 20_000);
        assert_eq!(end, 3);
        assert!(share > 0.9, "share of bursts at MCS 3: {share}");
    }

    /// The 2e r2 hand-off: 80 MHz MCS 8 with 27 % of its bursts timing out (1.9 ms each) against MCS 7
    /// with 2 %, similar MPDU delivery. `p_to` None: no timing reported (the processor path).
    fn replay_timeouts(p_to: Option<[f32; 2]>, bursts: u32) -> (u8, f32) {
        let mut win = BlockAckTxWindow::new([3; 6], 0, 64, 0, 0, false, 4);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f32 / (1u64 << 53) as f32
        };
        let mut at7 = 0;
        for _ in 0..bursts {
            let m = win.get_mcs(0, 8);
            at7 += u32::from(m == 7);
            let loss = if m == 8 { 0.10 } else { 0.12 };
            let lost = (0..9).filter(|_| rnd() < loss).count();
            if let Some(p) = p_to {
                let to = rnd() < if m == 8 { p[0] } else { p[1] };
                let rate = |m| eht_n_dbps(BW_80MHZ, m).unwrap() as f32;
                win.note_timeouts(0, u32::from(to), u32::from(!to), 320.0 * rate(8) / rate(m), 1900.0);
            }
            let s = BurstArfSample { tx_mcs: m, tx_bw: BW_80MHZ, is_small_cap: false, acked: 9 - lost, lost, from_ba: true, bar_recovered_clean: false };
            win.note_burst_outcome(0, &s, 8, false);
        }
        (win.peek_mcs(0, 8), at7 as f32 / bursts as f32)
    }

    #[test]
    fn a_timed_out_burst_costs_its_wait_in_the_rate_choice() {
        let (end, share) = replay_timeouts(Some([0.27, 0.02]), 20_000);
        assert!(end == 7 && share > 0.8, "MCS {end}, share at MCS 7 {share}");
        // Without timeouts the choice is exactly today's: MCS 8 on delivery alone.
        let today = replay_timeouts(None, 20_000);
        assert_eq!(today.0, 8);
        assert_eq!(replay_timeouts(Some([0.0, 0.0]), 20_000), today);
    }

    #[test]
    fn lost_control_answers_do_not_lower_the_data_rate() {
        let mut w = BlockAckTxWindow::new([1; 6], 0, 64, 0, 0, false, 4);
        let mut seed = 12345u64;
        let mut rnd = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as f64 / (1u64 << 31) as f64
        };
        let data_loss = |m: u8| if m >= 9 { 0.6 } else if m == 8 { 0.14 } else { 0.05 };
        let mut at7 = 0;
        for _ in 0..20_000 {
            let m = w.get_mcs(0, 9);
            at7 += usize::from(m >= 7);
            let ctrl_lost = rnd() < 0.10;
            let lost = if ctrl_lost { 11 } else { (0..11).filter(|_| rnd() < data_loss(m)).count() };
            let s = BurstArfSample { tx_mcs: m, tx_bw: BW_80MHZ, is_small_cap: false, acked: 11 - lost, lost, from_ba: !ctrl_lost, bar_recovered_clean: false };
            w.note_burst_outcome(0, &s, 9, false);
        }
        // MCS 8 (86 % delivery) and MCS 7 (95 %) are within the hysteresis of each other.
        // Old expectation (until sw2): exactly MCS 7. Relaxed with the delivery-ratio rule that the
        // v11d-sw2 bench asked for (handoff logs/03 lines 7-32).
        assert!(w.peek_mcs(0, 9) >= 7);
        assert!(at7 > 19_000, "{at7} of 20000 bursts at MCS 7 or 8");
    }

    #[test]
    fn reorder_hole_released_after_release_time_and_pass_through_drops_duplicates() {
        use crate::mac::timing::TCP_RTO_MIN_NS;
        let mut w = BlockAckRxWindow::new(64, 10);
        assert_eq!(w.receive_mpdu(10, vec![10]), vec![vec![10]]);
        assert!(w.receive_mpdu(12, vec![12]).is_empty());
        assert!(w.receive_mpdu(13, vec![13]).is_empty());
        let t0 = 5_000_000_000;
        assert!(w.release_expired(t0).is_empty(), "the hole at 11 starts its timer");
        assert!(w.release_expired(t0 + RX_REORDER_RELEASE_NS - 1).is_empty());
        assert_eq!(w.release_expired(t0 + RX_REORDER_RELEASE_NS), vec![vec![12], vec![13]]);
        assert!(RX_REORDER_RELEASE_NS < TCP_RTO_MIN_NS);
        assert!(w.receive_mpdu(11, vec![11]).is_empty(), "late 11 is behind the window: dropped");
        // Pass-through: held frames go first, then the new one; a repeat is a duplicate.
        assert!(w.receive_mpdu(16, vec![16]).is_empty());
        assert_eq!(w.pass_mpdu(18, vec![18]), vec![vec![16], vec![18]]);
        assert!(w.pass_mpdu(16, vec![16]).is_empty(), "duplicate");
        assert_eq!(w.pass_mpdu(17, vec![17]), vec![vec![17]], "a number the PL skipped past arrives late: delivered");
        assert!(w.pass_mpdu(17, vec![17]).is_empty(), "duplicate");
        // PL handoff with an unseen >=2048 SN jump must re-anchor rather than drop all subsequent UL frames.
        w.resync_after_pl_handoff();
        assert!(w.receive_mpdu(17, vec![17]).is_empty(), "immediate cutover duplicate still dropped");
        assert_eq!(w.receive_mpdu(2400, vec![240]), vec![vec![240]], "unseen PL SN gap re-anchors cleanly");
        assert_eq!(w.receive_mpdu(2401, vec![241]), vec![vec![241]]);
    }

    #[test]
    fn pipelined_multiburst_blockack_per_burst_bar_and_arf_stability() {
        let sta = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x01];
        let mut win = BlockAckTxWindow::new(sta, 0, 64, 0, 0, false, 4);
        for sn in 0..8u16 {
            win.pending.push_back((sn, vec![0x88u8; 64]));
        }
        // Burst 1: SNs 0, 1; Burst 2: SNs 2, 3
        let p1 = win.prepare_next_ampdu(200, 7, BW_80MHZ, 0, false, None, None).unwrap();
        assert_eq!(p1.sent_sns, vec![0, 1]);
        win.commit_prepared_ampdu(&p1, 4, 0, 1_000_000, true);

        let p2 = win.prepare_next_ampdu(200, 7, BW_80MHZ, 0, false, None, None).unwrap();
        assert_eq!(p2.sent_sns, vec![2, 3]);
        win.commit_prepared_ampdu(&p2, 4, 0, 1_100_000, true);

        // Expire ONLY Burst 1 (send BAR for Burst 1 while Burst 2 is still fresh!)
        let dl1 = win.ls(0).unwrap().inflight_bursts[0].deadline_ns;
        let dl2 = win.ls(0).unwrap().inflight_bursts[1].deadline_ns;
        assert!(dl2 > dl1);
        let to1 = win.on_timeout(dl1, 0, true);
        assert!(to1.send_bar);
        assert_eq!(to1.bar_ssn, 0);
        assert!(win.ls(0).unwrap().inflight_bursts[0].bar_sent);
        assert!(!win.ls(0).unwrap().inflight_bursts[1].bar_sent);

        // BA ACKs Burst 1 (bitmap=0x03 at ssn=0): Burst 2 MUST stay untouched in flight!
        let out = win.on_block_ack(0, &0x03u64.to_le_bytes(), 0, dl1 + 200_000, true);
        assert_eq!((out.acked, out.retx_marked, out.dropped), (2, 0, 0));
        assert!(out.relevant);
        assert_eq!(out.resolved_bursts.len(), 1);
        assert!(out.resolved_bursts[0].bar_recovered_clean);
        assert_eq!(win.in_flight.len(), 2);
        assert!(win.in_flight.contains_key(&2) && win.in_flight.contains_key(&3));

        // Clean BAR recovery does NOT drop MCS 7!
        for s in &out.resolved_bursts {
            assert!(!win.note_burst_outcome(0, s, 7, false));
        }
        assert_eq!(win.get_mcs(0, 7), 7);

        // Duplicate BA for Burst 1 is a strict no-op (zero false loss, zero double-credit!)
        let dup = win.on_block_ack(0, &0x03u64.to_le_bytes(), 0, dl1 + 300_000, true);
        assert!(!dup.relevant);
        assert_eq!((dup.acked, dup.retx_marked, dup.dropped), (0, 0, 0));
        assert_eq!(win.in_flight.len(), 2);
    }

    #[test]
    fn ul_rx_ba_reorder_dedup_and_wraparound() {
        let mut rx = BlockAckRxWindow::new(64, 4094);
        assert!(rx.receive_mpdu(4095, vec![2]).is_empty());
        assert!(rx.receive_mpdu(1, vec![4]).is_empty());
        assert!(rx.receive_mpdu(4095, vec![2]).is_empty()); // duplicate inside window
        assert_eq!(rx.dup_drops, 1);
        let d1 = rx.receive_mpdu(4094, vec![1]);
        assert_eq!(d1, vec![vec![1], vec![2]]);
        assert_eq!(rx.win_start, 0);
        assert!(rx.receive_mpdu(4095, vec![2]).is_empty()); // duplicate behind win_start
        assert_eq!(rx.dup_drops, 2);
        let d2 = rx.receive_mpdu(0, vec![3]);
        assert_eq!(d2, vec![vec![3], vec![4]]);
        assert_eq!(rx.win_start, 2);
        // Out-of-order + BAR flush
        assert!(rx.receive_mpdu(5, vec![6]).is_empty());
        let (flushed, ssn, bmp) = rx.on_bar(4);
        assert!(flushed.is_empty());
        assert_eq!(ssn, 4);
        assert_eq!(bmp, 1u64 << 1); // SN 5 present at offset 1
    }
}
