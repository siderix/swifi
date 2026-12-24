// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Single-Source Dual-Band Auto Channel Selection (ACS) & Passive Interference Monitor.
//!
//! Zero RTL changes required: uses existing `v9c` PL hardware telemetry
//! (`mlo_status.subch_busy`, `Wifi8MloMeta.subch_busy[7:0]`, decoded OBSS RX Beacons/ProbeResp/Data
//! with per-packet `word1[31:26]` RSSI, HT/HE/EHT Operation IEs, and neighbor BSS Colors).
//!
//! Supports:
//! - Boot-time dual-band lockstep sweep via persistent `RfdcSweepSession` (`< 2 ms`/hop)
//! - On-demand `POST /api/v1/acs/scan` (async background worker, `409 Conflict` if already scanning)
//! - Passive 1 Hz health monitoring + dynamic idle/interference re-evaluation with anti-flapping
//!   hysteresis and IEEE 802.11 §11.8.8 CSA countdown when clients are connected.

use crate::abi::{
    acs_5g_scan_blocks, acs_candidates_2g, channel_freq_mhz, fmt_mac, is_dfs_channel_5g,
    resolve_5g_channel_plan, wall_time_secs, Acs5gScanBlock, Wifi8MloMeta,
};
use crate::mac::frame::{
    EID_EXTENSION, EID_HT_OPERATION, EID_VHT_OPERATION, EXT_EHT_OPERATION, EXT_HE_OPERATION,
};
use crate::mac::Wifi8AccessPoint;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};

/// Default per-step passive dwell duration in milliseconds (~50 CCA samples at 5 ms spacing).
// !HEURISTIC!: 250 ms covers >= 2 standard 102.4 ms beacon intervals so neighbor APs are reliably heard.
pub const DEFAULT_ACS_DWELL_MS: u64 = 250;
/// Polling interval for PL `mlo_status.subch_busy` during each dwell.
pub const ACS_CCA_POLL_MS: u64 = 5;
/// Default IEEE 802.11 §11.8.8 CSA beacon countdown length (~512 ms at 102.4 ms BI).
pub const DEFAULT_CSA_BEACON_COUNT: u8 = 5;

// !HEURISTIC!: Dynamic ACS trigger & anti-flapping thresholds.
pub const ACS_IDLE_PERIODIC_SECS: f64 = 6.0 * 3600.0;
pub const ACS_IDLE_CCA_PCT_THRESH: f64 = 45.0;
pub const ACS_IDLE_CCA_HOLD_SECS: f64 = 30.0;
pub const ACS_ACTIVE_CCA_PCT_THRESH: f64 = 70.0;
pub const ACS_ACTIVE_RETRY_FAIL_PCT_THRESH: f64 = 35.0;
pub const ACS_ACTIVE_HOLD_SECS: f64 = 60.0;
pub const ACS_ACTIVE_COOLDOWN_SECS: f64 = 10.0 * 60.0;
pub const ACS_HYSTERESIS_RATIO: f64 = 0.70;
pub const ACS_HYSTERESIS_MIN_DELTA: f64 = 5.0;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObssNeighbor {
    pub bssid: String,
    pub ssid: String,
    pub channel: u8,
    pub bw_mhz: u16,
    pub bss_color: Option<u8>,
    pub max_rssi_dbm: Option<i32>,
    pub frames: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcsCandidateMetric {
    pub channel: u8,
    pub center_channel: u8,
    pub freq_mhz: u16,
    pub bw_mhz: u16,
    pub dfs: bool,
    pub cca_busy_pct: f64,
    pub subch_busy_pct: f64,
    pub obss_ap_count: usize,
    pub max_rssi_dbm: Option<i32>,
    pub mean_rssi_dbm: Option<f64>,
    pub obss_frames: u64,
    pub bss_colors: Vec<u8>,
    pub adj_overlap_penalty: f64,
    pub score: f64,
    pub selected: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcsBandReport {
    pub band: String,
    pub bw_mhz: u16,
    pub auto_channel: bool,
    pub allow_dfs: bool,
    pub previous_channel: u8,
    pub selected_channel: u8,
    pub switched: bool,
    pub switch_deferred_csa: bool,
    pub reason: String,
    pub previous_score: Option<f64>,
    pub selected_score: Option<f64>,
    pub candidates: Vec<AcsCandidateMetric>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcsScanReport {
    pub scan_id: u64,
    pub timestamp: f64,
    pub duration_ms: u64,
    pub trigger: String,
    pub applied: bool,
    pub bss_color_before: u8,
    pub bss_color_after: u8,
    pub bss_color_changed: bool,
    pub link0: Option<AcsBandReport>,
    pub link1: Option<AcsBandReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CsaLinkStatus {
    pub active: bool,
    pub link_id: u8,
    pub from_channel: u8,
    pub to_channel: u8,
    pub to_bw_mhz: u16,
    pub remaining_beacons: u8,
    pub total_beacons: u8,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthSample {
    pub ts: f64,
    pub cca_busy_l0_pct: f64,
    pub cca_busy_l1_pct: f64,
    pub obss_frames_l0: u64,
    pub obss_frames_l1: u64,
    pub tx_retry_fail_rate_pct: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AcsHealthSummary {
    pub samples: usize,
    pub avg_cca_l0_pct: f64,
    pub avg_cca_l1_pct: f64,
    pub avg_tx_retry_fail_pct: f64,
    pub last_scan_ts: f64,
    pub last_switch_ts: f64,
}

#[derive(Clone, Debug)]
pub struct AcsHealthMonitor {
    samples: VecDeque<HealthSample>,
    pub mod_interf_since: Option<f64>,
    pub high_interf_since: Option<f64>,
    pub last_scan_ts: f64,
    pub last_switch_ts: f64,
}

impl Default for AcsHealthMonitor {
    fn default() -> Self {
        let now = wall_time_secs();
        Self {
            samples: VecDeque::with_capacity(32),
            mod_interf_since: None,
            high_interf_since: None,
            last_scan_ts: now,
            last_switch_ts: 0.0,
        }
    }
}

impl AcsHealthMonitor {
    pub fn record_sample(&mut self, sample: HealthSample) {
        if self.samples.len() >= 30 {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn summary(&self) -> AcsHealthSummary {
        let n = self.samples.len();
        if n == 0 {
            return AcsHealthSummary {
                samples: 0,
                avg_cca_l0_pct: 0.0,
                avg_cca_l1_pct: 0.0,
                avg_tx_retry_fail_pct: 0.0,
                last_scan_ts: self.last_scan_ts,
                last_switch_ts: self.last_switch_ts,
            };
        }
        let f = n as f64;
        let r1 = |v: f64| (v * 10.0).round() / 10.0;
        AcsHealthSummary {
            samples: n,
            avg_cca_l0_pct: r1(self.samples.iter().map(|s| s.cca_busy_l0_pct).sum::<f64>() / f),
            avg_cca_l1_pct: r1(self.samples.iter().map(|s| s.cca_busy_l1_pct).sum::<f64>() / f),
            avg_tx_retry_fail_pct: r1(
                self.samples.iter().map(|s| s.tx_retry_fail_rate_pct).sum::<f64>() / f,
            ),
            last_scan_ts: self.last_scan_ts,
            last_switch_ts: self.last_switch_ts,
        }
    }

    /// Evaluate whether a passive dynamic ACS rescan should be triggered (`0 ms` airtime cost).
    /// Returns `Some((trigger_reason, band))` when thresholds & cooldowns are satisfied.
    // !HEURISTIC!: Balances idle periodic hygiene (6 h or CCA > 45% for 30 s) against
    // active-client protection (CCA > 70% or TX retry fail > 35% sustained >= 60 s + 10 min cooldown).
    pub fn evaluate_dynamic_trigger(
        &mut self,
        now_s: f64,
        stations_count: usize,
        auto_l0: bool,
        auto_l1: bool,
    ) -> Option<(&'static str, &'static str)> {
        if !auto_l0 && !auto_l1 {
            self.mod_interf_since = None;
            self.high_interf_since = None;
            return None;
        }
        let band = match (auto_l0, auto_l1) {
            (true, true) => "both",
            (true, false) => "5g",
            _ => "2g",
        };
        let sum = self.summary();
        let worst_cca = match (auto_l0, auto_l1) {
            (true, true) => sum.avg_cca_l0_pct.max(sum.avg_cca_l1_pct),
            (true, false) => sum.avg_cca_l0_pct,
            _ => sum.avg_cca_l1_pct,
        };

        if stations_count == 0 {
            self.high_interf_since = None;
            if worst_cca > ACS_IDLE_CCA_PCT_THRESH && sum.samples >= 10 {
                let since = *self.mod_interf_since.get_or_insert(now_s);
                if now_s - since >= ACS_IDLE_CCA_HOLD_SECS
                    && (now_s - self.last_scan_ts) >= ACS_ACTIVE_COOLDOWN_SECS
                {
                    self.mod_interf_since = None;
                    return Some(("dynamic_idle_cca", band));
                }
            } else {
                self.mod_interf_since = None;
            }
            if now_s - self.last_scan_ts >= ACS_IDLE_PERIODIC_SECS {
                return Some(("dynamic_idle_periodic", band));
            }
            return None;
        }

        // Active clients connected: require sustained severe interference + >= 10 min cooldown
        self.mod_interf_since = None;
        let severe = worst_cca > ACS_ACTIVE_CCA_PCT_THRESH
            || sum.avg_tx_retry_fail_pct > ACS_ACTIVE_RETRY_FAIL_PCT_THRESH;
        if severe && sum.samples >= 15 {
            let since = *self.high_interf_since.get_or_insert(now_s);
            let since_last_switch = if self.last_switch_ts > 0.0 {
                now_s - self.last_switch_ts
            } else {
                f64::INFINITY
            };
            if (now_s - since) >= ACS_ACTIVE_HOLD_SECS
                && since_last_switch >= ACS_ACTIVE_COOLDOWN_SECS
                && (now_s - self.last_scan_ts) >= ACS_ACTIVE_COOLDOWN_SECS
            {
                self.high_interf_since = None;
                return Some(("dynamic_interference", band));
            }
        } else {
            self.high_interf_since = None;
        }
        None
    }
}

/// Decoded OBSS frame fields extracted from a received 802.11 MPDU (without FCS).
#[derive(Clone, Debug)]
pub struct ParsedObssFrame {
    pub bssid: [u8; 6],
    pub is_beacon_or_probe: bool,
    pub ssid: String,
    pub channel: u8,
    pub bw_mhz: u16,
    pub bss_color: Option<u8>,
    pub rssi_dbm: Option<i32>,
}

/// Parse an overheard 802.11 MPDU (FCS stripped) for OBSS neighbor discovery & BSS Color detection.
/// Returns `None` if the frame belongs to our own BSSID(s) or is malformed.
pub fn parse_obss_rx_frame(
    mpdu: &[u8],
    own_bssid0: &[u8; 6],
    own_bssid1: &[u8; 6],
    rssi_dbm: Option<i32>,
    rx_mlo_bss_color: u8,
    fallback_ch: u8,
) -> Option<ParsedObssFrame> {
    if mpdu.len() < 16 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let ftype = (fc >> 2) & 0x3;
    let fsub = (fc >> 4) & 0xF;
    let mut a2 = [0u8; 6];
    a2.copy_from_slice(&mpdu[10..16]);
    if a2 == *own_bssid0 || a2 == *own_bssid1 {
        return None;
    }
    let mut bssid = a2;
    if mpdu.len() >= 22 {
        bssid.copy_from_slice(&mpdu[16..22]);
        if bssid == *own_bssid0 || bssid == *own_bssid1 {
            return None;
        }
    }

    let mut ssid = String::new();
    let mut ch = fallback_ch;
    let mut bw_mhz = 20u16;
    let mut bss_color = if rx_mlo_bss_color != 0 {
        Some(rx_mlo_bss_color & 0x3F)
    } else {
        None
    };

    let is_beacon_or_probe = ftype == 0 && (fsub == 8 || fsub == 5);
    if is_beacon_or_probe && mpdu.len() > 36 {
        let mut pos = 36usize;
        while pos + 2 <= mpdu.len() {
            let eid = mpdu[pos];
            let elen = mpdu[pos + 1] as usize;
            if pos + 2 + elen > mpdu.len() {
                break;
            }
            let body = &mpdu[pos + 2..pos + 2 + elen];
            match eid {
                0 => {
                    ssid = String::from_utf8_lossy(body)
                        .trim_matches('\0')
                        .trim()
                        .to_string();
                }
                3 if !body.is_empty() && (1..=14).contains(&body[0]) => {
                    ch = body[0];
                }
                EID_HT_OPERATION if body.len() >= 2 => {
                    if body[0] > 0 {
                        ch = body[0];
                    }
                    if (body[1] & 0x03) != 0 && bw_mhz < 40 {
                        bw_mhz = 40;
                    }
                }
                EID_VHT_OPERATION if !body.is_empty() => {
                    if body[0] == 1 && bw_mhz < 80 {
                        bw_mhz = 80;
                    } else if body[0] >= 2 && bw_mhz < 160 {
                        bw_mhz = 160;
                    }
                }
                EID_EXTENSION if !body.is_empty() => match body[0] {
                    EXT_HE_OPERATION if body.len() >= 5 => {
                        let color_info = body[4];
                        let disabled = (color_info & 0x80) != 0;
                        let col = color_info & 0x3F;
                        if !disabled && col != 0 {
                            bss_color = Some(col);
                        }
                    }
                    EXT_EHT_OPERATION if body.len() >= 7 => {
                        let eht_bw = match body[6] & 0x7 {
                            1 => 40,
                            2 => 80,
                            3 => 160,
                            4 => 320,
                            _ => 20,
                        };
                        if eht_bw > bw_mhz {
                            bw_mhz = eht_bw;
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
            pos += 2 + elen;
        }
    }

    Some(ParsedObssFrame {
        bssid,
        is_beacon_or_probe,
        ssid,
        channel: ch,
        bw_mhz,
        bss_color,
        rssi_dbm,
    })
}

/// Active dwell-step collector populated during a single `(l0_block, l1_ch)` RFDC hop.
#[derive(Clone, Debug)]
pub struct DwellAccumulator {
    pub l0_block: Option<Acs5gScanBlock>,
    pub l1_ch: Option<u8>,
    pub dwell_ms: u64,
    pub cca_samples_l0: u32,
    pub cca_subch_hits_l0: [u32; 8],
    pub cca_any_hits_l0: u32,
    pub rx_subch_samples_l0: u32,
    pub rx_subch_hits_l0: [u32; 8],
    pub cca_samples_l1: u32,
    pub cca_hits_l1: u32,
    pub obss_l0_neighbors: HashMap<[u8; 6], ObssNeighbor>,
    pub obss_l0_frames: u64,
    pub obss_l0_rssi_sum: i64,
    pub obss_l0_rssi_cnt: u64,
    pub obss_l1_neighbors: HashMap<[u8; 6], ObssNeighbor>,
    pub obss_l1_frames: u64,
    pub obss_l1_rssi_sum: i64,
    pub obss_l1_rssi_cnt: u64,
}

impl DwellAccumulator {
    pub fn new(l0_block: Option<Acs5gScanBlock>, l1_ch: Option<u8>, dwell_ms: u64) -> Self {
        Self {
            l0_block,
            l1_ch,
            dwell_ms: dwell_ms.max(10),
            cca_samples_l0: 0,
            cca_subch_hits_l0: [0; 8],
            cca_any_hits_l0: 0,
            rx_subch_samples_l0: 0,
            rx_subch_hits_l0: [0; 8],
            cca_samples_l1: 0,
            cca_hits_l1: 0,
            obss_l0_neighbors: HashMap::new(),
            obss_l0_frames: 0,
            obss_l0_rssi_sum: 0,
            obss_l0_rssi_cnt: 0,
            obss_l1_neighbors: HashMap::new(),
            obss_l1_frames: 0,
            obss_l1_rssi_sum: 0,
            obss_l1_rssi_cnt: 0,
        }
    }

    pub fn record_cca_sample(&mut self, busy_l0: u8, busy_l1: u8) {
        if self.l0_block.is_some() {
            self.cca_samples_l0 += 1;
            if busy_l0 != 0 {
                self.cca_any_hits_l0 += 1;
                for i in 0..8 {
                    if ((busy_l0 >> i) & 1) != 0 {
                        self.cca_subch_hits_l0[i] += 1;
                    }
                }
            }
        }
        if self.l1_ch.is_some() {
            self.cca_samples_l1 += 1;
            if busy_l1 != 0 {
                self.cca_hits_l1 += 1;
            }
        }
    }

    pub fn record_rx(
        &mut self,
        link_id: u8,
        mpdu_no_fcs: &[u8],
        mlo_meta: u32,
        word1: u32,
        own_bssid0: &[u8; 6],
        own_bssid1: &[u8; 6],
    ) {
        let meta = Wifi8MloMeta(mlo_meta);
        let rssi_dbm = Wifi8AccessPoint::decode_rx_word1_rssi_dbm(word1);
        if link_id == 0 {
            if let Some(ref blk) = self.l0_block {
                let sb = meta.subch_busy();
                if mlo_meta != 0 {
                    self.rx_subch_samples_l0 += 1;
                    for i in 0..8 {
                        if ((sb >> i) & 1) != 0 {
                            self.rx_subch_hits_l0[i] += 1;
                        }
                    }
                }
                let fallback = blk.primaries.first().copied().unwrap_or(blk.rfdc_center_ch);
                if let Some(obss) = parse_obss_rx_frame(
                    mpdu_no_fcs,
                    own_bssid0,
                    own_bssid1,
                    rssi_dbm,
                    meta.bss_color(),
                    fallback,
                ) {
                    self.obss_l0_frames += 1;
                    if let Some(r) = obss.rssi_dbm {
                        self.obss_l0_rssi_sum += i64::from(r);
                        self.obss_l0_rssi_cnt += 1;
                    }
                    if obss.is_beacon_or_probe {
                        merge_neighbor(&mut self.obss_l0_neighbors, obss);
                    }
                }
            }
        } else if let Some(ch1) = self.l1_ch {
            if let Some(obss) = parse_obss_rx_frame(
                mpdu_no_fcs,
                own_bssid0,
                own_bssid1,
                rssi_dbm,
                meta.bss_color(),
                ch1,
            ) {
                self.obss_l1_frames += 1;
                if let Some(r) = obss.rssi_dbm {
                    self.obss_l1_rssi_sum += i64::from(r);
                    self.obss_l1_rssi_cnt += 1;
                }
                if obss.is_beacon_or_probe {
                    merge_neighbor(&mut self.obss_l1_neighbors, obss);
                }
            }
        }
    }

    /// Finalize per-primary-channel 5 GHz metrics from this dwell block.
    pub fn finalize_5g(&self, current_ch: u8) -> Vec<AcsCandidateMetric> {
        let Some(ref blk) = self.l0_block else {
            return Vec::new();
        };
        let dwell_s = (self.dwell_ms as f64 / 1000.0).max(0.01);
        let r1 = |v: f64| (v * 10.0).round() / 10.0;
        let mmio_den = self.cca_samples_l0.max(1) as f64;
        let rx_den = self.rx_subch_samples_l0.max(1) as f64;

        // Compute per-subchannel busy % combining direct MMIO polls and RX 8-bit `mlo_meta` snapshots.
        let mut sc_pct = [0.0f64; 8];
        for i in 0..8 {
            let mmio_p = 100.0 * f64::from(self.cca_subch_hits_l0[i]) / mmio_den;
            let rx_p = if self.rx_subch_samples_l0 > 0 {
                100.0 * f64::from(self.rx_subch_hits_l0[i]) / rx_den
            } else {
                0.0
            };
            sc_pct[i] = mmio_p.max(rx_p);
        }

        // Active subchannel indices covered by this RFDC block
        let block_indices: Vec<usize> = match blk.bw_mhz {
            160 => (0..8).collect(),
            80 => (2..6).collect(),
            40 => vec![3, 4],
            _ => vec![3, 4],
        };
        let block_avg_cca = if blk.bw_mhz == 20 {
            (100.0 * f64::from(self.cca_any_hits_l0) / mmio_den).max(sc_pct[3].max(sc_pct[4]))
        } else {
            let sum: f64 = block_indices.iter().map(|&idx| sc_pct[idx]).sum();
            sum / (block_indices.len() as f64)
        };

        let mut out = Vec::with_capacity(blk.primaries.len());
        for &ch in &blk.primaries {
            let subch_idx = if blk.bw_mhz == 20 {
                3usize
            } else {
                let tz = (5 * (i32::from(ch) - i32::from(blk.rfdc_center_ch)) + 70) / 20;
                tz.clamp(0, 7) as usize
            };
            let subch_busy_pct = if blk.bw_mhz == 20 {
                block_avg_cca
            } else {
                sc_pct[subch_idx]
            };

            let mut co_aps = 0usize;
            let mut co_power_pen = 0.0f64;
            let mut sec_power_pen = 0.0f64;
            let mut max_rssi: Option<i32> = None;
            let mut rssi_vals: Vec<i32> = Vec::new();
            let mut colors = BTreeSet::new();

            for nb in self.obss_l0_neighbors.values() {
                if let Some(c) = nb.bss_color {
                    if c != 0 {
                        colors.insert(c);
                    }
                }
                let rssi = nb.max_rssi_dbm.unwrap_or(-82);
                let ap_w = ap_power_weight(rssi);
                if nb.channel == ch {
                    co_aps += 1;
                    co_power_pen += ap_w;
                    max_rssi = Some(max_rssi.map_or(rssi, |m| m.max(rssi)));
                    rssi_vals.push(rssi);
                } else {
                    // Neighbor on a secondary 20 MHz subchannel within the same wideband block
                    sec_power_pen += ap_w * 0.45;
                    max_rssi = Some(max_rssi.map_or(rssi, |m| m.max(rssi)));
                    rssi_vals.push(rssi);
                }
            }
            // Count unique APs in the block (co-channel + secondary)
            let obss_ap_count = self.obss_l0_neighbors.len().max(co_aps);
            let mean_rssi_dbm = if !rssi_vals.is_empty() {
                Some(r1(rssi_vals.iter().map(|&r| f64::from(r)).sum::<f64>()
                    / (rssi_vals.len() as f64)))
            } else if self.obss_l0_rssi_cnt > 0 {
                Some(r1(self.obss_l0_rssi_sum as f64 / self.obss_l0_rssi_cnt as f64))
            } else {
                None
            };
            let dfs = is_dfs_channel_5g(ch);
            let fps = self.obss_l0_frames as f64 / dwell_s;
            let score = score_5g_candidate(
                subch_busy_pct,
                block_avg_cca,
                co_power_pen,
                sec_power_pen,
                fps,
                dfs,
                ch == current_ch,
            );
            out.push(AcsCandidateMetric {
                channel: ch,
                center_channel: blk.rfdc_center_ch,
                freq_mhz: channel_freq_mhz(ch, false),
                bw_mhz: blk.bw_mhz,
                dfs,
                cca_busy_pct: r1(block_avg_cca),
                subch_busy_pct: r1(subch_busy_pct),
                obss_ap_count,
                max_rssi_dbm: max_rssi,
                mean_rssi_dbm,
                obss_frames: self.obss_l0_frames,
                bss_colors: colors.into_iter().collect(),
                adj_overlap_penalty: r1(sec_power_pen),
                score: r1(score),
                selected: false,
            });
        }
        out
    }

    /// Finalize 2.4 GHz candidate channel metric (including adjacent-channel overlap `1 <= |d| <= 3`).
    pub fn finalize_2g(&self, current_ch: u8) -> Option<AcsCandidateMetric> {
        let cand = self.l1_ch?;
        let dwell_s = (self.dwell_ms as f64 / 1000.0).max(0.01);
        let r1 = |v: f64| (v * 10.0).round() / 10.0;
        let cca_busy_pct = if self.cca_samples_l1 > 0 {
            100.0 * f64::from(self.cca_hits_l1) / f64::from(self.cca_samples_l1)
        } else {
            0.0
        };

        let mut co_aps = 0usize;
        let mut co_power_pen = 0.0f64;
        let mut adj_overlap_pen = 0.0f64;
        let mut max_rssi: Option<i32> = None;
        let mut rssi_vals = Vec::new();
        let mut colors = BTreeSet::new();

        for nb in self.obss_l1_neighbors.values() {
            if let Some(c) = nb.bss_color {
                if c != 0 {
                    colors.insert(c);
                }
            }
            let rssi = nb.max_rssi_dbm.unwrap_or(-80);
            let dist = (i16::from(nb.channel) - i16::from(cand)).abs();
            let ap_w = ap_power_weight(rssi);
            if dist == 0 {
                co_aps += 1;
                co_power_pen += ap_w;
                max_rssi = Some(max_rssi.map_or(rssi, |m| m.max(rssi)));
                rssi_vals.push(rssi);
            } else if (1..=3).contains(&dist) {
                // !HEURISTIC!: 2.4 GHz overlapping channels (5 MHz spacing, 22 MHz mask):
                // partial overlap degrades SINR worse than clean co-channel CSMA; penalize by (4 - dist).
                let overlap_factor = match dist {
                    1 => 1.15,
                    2 => 0.80,
                    _ => 0.45,
                };
                adj_overlap_pen += ap_w * overlap_factor;
                max_rssi = Some(max_rssi.map_or(rssi, |m| m.max(rssi)));
                rssi_vals.push(rssi);
            }
        }
        let mean_rssi_dbm = if !rssi_vals.is_empty() {
            Some(r1(rssi_vals.iter().map(|&r| f64::from(r)).sum::<f64>()
                / (rssi_vals.len() as f64)))
        } else if self.obss_l1_rssi_cnt > 0 {
            Some(r1(self.obss_l1_rssi_sum as f64 / self.obss_l1_rssi_cnt as f64))
        } else {
            None
        };
        let fps = self.obss_l1_frames as f64 / dwell_s;
        let score = score_2g_candidate(
            cca_busy_pct,
            co_power_pen,
            adj_overlap_pen,
            fps,
            cand == current_ch,
        );
        Some(AcsCandidateMetric {
            channel: cand,
            center_channel: cand,
            freq_mhz: channel_freq_mhz(cand, true),
            bw_mhz: 20,
            dfs: false,
            cca_busy_pct: r1(cca_busy_pct),
            subch_busy_pct: r1(cca_busy_pct),
            obss_ap_count: co_aps.max(self.obss_l1_neighbors.len()),
            max_rssi_dbm: max_rssi,
            mean_rssi_dbm,
            obss_frames: self.obss_l1_frames,
            bss_colors: colors.into_iter().collect(),
            adj_overlap_penalty: r1(adj_overlap_pen),
            score: r1(score),
            selected: false,
        })
    }
}

fn merge_neighbor(map: &mut HashMap<[u8; 6], ObssNeighbor>, obss: ParsedObssFrame) {
    let entry = map.entry(obss.bssid).or_insert_with(|| ObssNeighbor {
        bssid: fmt_mac(&obss.bssid),
        ssid: obss.ssid.clone(),
        channel: obss.channel,
        bw_mhz: obss.bw_mhz,
        bss_color: obss.bss_color,
        max_rssi_dbm: obss.rssi_dbm,
        frames: 0,
    });
    entry.frames += 1;
    if entry.ssid.is_empty() && !obss.ssid.is_empty() {
        entry.ssid = obss.ssid;
    }
    if obss.bw_mhz > entry.bw_mhz {
        entry.bw_mhz = obss.bw_mhz;
    }
    if entry.bss_color.is_none() {
        entry.bss_color = obss.bss_color;
    }
    if let Some(r) = obss.rssi_dbm {
        entry.max_rssi_dbm = Some(entry.max_rssi_dbm.map_or(r, |prev| prev.max(r)));
    }
}

// !HEURISTIC!: Power-weighted OBSS AP penalty: strong nearby APs (-45 dBm -> ~42.5) weigh much
// heavier than distant weak APs (-88 dBm -> ~14.5) because strong OBSS triggers CCA/PD deferrals.
#[inline]
pub fn ap_power_weight(rssi_dbm: i32) -> f64 {
    10.0 + f64::from((rssi_dbm + 95).clamp(0, 65)) * 0.65
}

// !HEURISTIC!: 5 GHz composite channel cost (lower is better):
// combines primary 20 MHz subchannel CCA busy (1.0x), wide-block average CCA (0.35x),
// co-primary OBSS AP power weight, secondary-subchannel OBSS penalty, OBSS frame rate
// (0.25x fps, capped at 40), slight DFS tie-breaker (+2.0), and stability bias (-1.5) for current ch.
pub fn score_5g_candidate(
    subch_busy_pct: f64,
    block_busy_pct: f64,
    co_power_pen: f64,
    sec_power_pen: f64,
    obss_fps: f64,
    is_dfs: bool,
    is_current: bool,
) -> f64 {
    let raw = subch_busy_pct * 1.0
        + block_busy_pct * 0.35
        + co_power_pen
        + sec_power_pen
        + (obss_fps * 0.25).min(40.0)
        + if is_dfs { 2.0 } else { 0.0 }
        - if is_current { 1.5 } else { 0.0 };
    raw.max(0.0)
}

// !HEURISTIC!: 2.4 GHz composite channel cost (lower is better):
// combines CCA busy (1.0x), co-channel OBSS power weight, adjacent-channel overlap penalty
// (1 <= |ch - cand| <= 3), OBSS frame rate (0.30x fps, capped at 45), and stability bias (-1.5).
pub fn score_2g_candidate(
    cca_busy_pct: f64,
    co_power_pen: f64,
    adj_overlap_pen: f64,
    obss_fps: f64,
    is_current: bool,
) -> f64 {
    let raw = cca_busy_pct * 1.0
        + co_power_pen
        + adj_overlap_pen
        + (obss_fps * 0.30).min(45.0)
        - if is_current { 1.5 } else { 0.0 };
    raw.max(0.0)
}

/// Hysteresis anti-flapping gate:
/// - Dynamic background rescan requires `best_score < 0.70 * cur_score` AND `cur_score - best_score >= 5.0`.
/// - Boot or manual `apply: true` switches whenever `best_ch != cur_ch` and `best_score < cur_score`.
// !HEURISTIC!: 30% relative cost improvement + 5.0 absolute floor prevents ping-pong channel flapping.
pub fn should_switch_channel(
    cur_ch: u8,
    best_ch: u8,
    cur_score: Option<f64>,
    best_score: f64,
    dynamic_rescan: bool,
) -> (bool, String) {
    if best_ch == cur_ch {
        return (false, format!("Current Ch {cur_ch} is already optimal (score {best_score:.1})"));
    }
    let Some(cs) = cur_score else {
        return (true, format!("Selected Ch {best_ch} (score {best_score:.1})"));
    };
    if dynamic_rescan {
        if best_score < cs * ACS_HYSTERESIS_RATIO && (cs - best_score) >= ACS_HYSTERESIS_MIN_DELTA {
            (
                true,
                format!(
                    "Dynamic ACS switch Ch {cur_ch} ({cs:.1}) -> Ch {best_ch} ({best_score:.1}, {:.0}% cleaner)",
                    100.0 * (1.0 - best_score / cs.max(0.1))
                ),
            )
        } else {
            (
                false,
                format!(
                    "Retained Ch {cur_ch} ({cs:.1}) vs Ch {best_ch} ({best_score:.1}) — hysteresis guard"
                ),
            )
        }
    } else if best_score + 0.01 < cs {
        (
            true,
            format!("Selected cleanest Ch {best_ch} (score {best_score:.1} vs Ch {cur_ch} {cs:.1})"),
        )
    } else {
        (
            false,
            format!("Retained Ch {cur_ch} (score {cs:.1})"),
        )
    }
}

/// Auto BSS Color collision avoidance: keep `current_color` (`1..=63`) unless a neighbor AP on the
/// winning 5 GHz channel uses it; if collided, pick the first unused color in `1..=63`.
pub fn pick_free_bss_color(current_color: u8, neighbor_colors: &[u8]) -> u8 {
    let cur = current_color.clamp(1, 63);
    if !neighbor_colors.contains(&cur) {
        return cur;
    }
    for offset in 1..63u8 {
        let cand = ((cur - 1 + offset) % 63) + 1;
        if !neighbor_colors.contains(&cand) {
            return cand;
        }
    }
    cur
}

/// Build the lockstep dual-band scan plan `(Option<Acs5gScanBlock>, Option<u8>)`.
pub fn build_scan_steps(
    scan_5g: bool,
    bw_mhz: u16,
    allow_dfs: bool,
    scan_2g: bool,
) -> Vec<(Option<Acs5gScanBlock>, Option<u8>)> {
    let blocks_5g = if scan_5g {
        acs_5g_scan_blocks(bw_mhz, allow_dfs)
    } else {
        Vec::new()
    };
    let cands_2g: Vec<u8> = if scan_2g {
        acs_candidates_2g().to_vec()
    } else {
        Vec::new()
    };
    let n = blocks_5g.len().max(cands_2g.len());
    let mut steps = Vec::with_capacity(n);
    for i in 0..n {
        steps.push((blocks_5g.get(i).cloned(), cands_2g.get(i).copied()));
    }
    steps
}

/// Build a finalized `AcsBandReport` from collected candidate metrics.
#[allow(clippy::too_many_arguments)]
pub fn finalize_band_report(
    band: &str,
    bw_mhz: u16,
    auto_channel: bool,
    allow_dfs: bool,
    cur_ch: u8,
    mut candidates: Vec<AcsCandidateMetric>,
    apply: bool,
    dynamic_rescan: bool,
    defer_csa: bool,
) -> AcsBandReport {
    candidates.sort_by_key(|c| c.channel);
    let cur_score = candidates.iter().find(|c| c.channel == cur_ch).map(|c| c.score);
    let best = candidates
        .iter()
        .min_by(|a, b| {
            a.score
                .partial_cmp(&b.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.channel.cmp(&b.channel))
        })
        .cloned();

    let (selected_ch, selected_score, switched, reason) = if let Some(b) = best {
        let (want_sw, rsn) = should_switch_channel(cur_ch, b.channel, cur_score, b.score, dynamic_rescan);
        if apply && want_sw {
            (b.channel, Some(b.score), true, rsn)
        } else if !apply {
            (
                cur_ch,
                cur_score,
                false,
                format!("Scan-only: best Ch {} (score {:.1}); active Ch {cur_ch} retained", b.channel, b.score),
            )
        } else {
            (cur_ch, cur_score.or(Some(b.score)), false, rsn)
        }
    } else {
        (cur_ch, None, false, "No candidate channels scanned".into())
    };

    for c in &mut candidates {
        c.selected = c.channel == selected_ch;
    }

    AcsBandReport {
        band: band.to_string(),
        bw_mhz,
        auto_channel,
        allow_dfs,
        previous_channel: cur_ch,
        selected_channel: selected_ch,
        switched,
        switch_deferred_csa: switched && defer_csa,
        reason,
        previous_score: cur_score,
        selected_score,
        candidates,
    }
}

/// Top-level ACS runtime state embedded in `Wifi8AccessPoint`.
#[derive(Clone, Debug, Default)]
pub struct AcsState {
    pub scanning: bool,
    pub active_step: Option<DwellAccumulator>,
    pub last_report: Option<AcsScanReport>,
    pub scan_seq: u64,
    pub health: AcsHealthMonitor,
}

impl AcsState {
    /// Seed a realistic initial scan report for `swifi demo` so the ACS dashboard panel
    /// displays live spectrum intelligence immediately before the first manual scan.
    pub fn seed_demo_report(&mut self, cur_l0: u8, bw_mhz: u16, cur_l1: u8, bss_color: u8) {
        let now = wall_time_secs();
        let make5 = |ch: u8, busy: f64, aps: usize, rssi: Option<i32>, frames: u64, cols: Vec<u8>, sel: bool| {
            let plan = resolve_5g_channel_plan(ch, bw_mhz).unwrap();
            let co_pen = aps as f64 * ap_power_weight(rssi.unwrap_or(-82));
            let score = (score_5g_candidate(busy, busy * 0.85, co_pen, 0.0, frames as f64 * 4.0, is_dfs_channel_5g(ch), ch == cur_l0) * 10.0).round() / 10.0;
            AcsCandidateMetric {
                channel: ch,
                center_channel: plan.rfdc_center_ch,
                freq_mhz: channel_freq_mhz(ch, false),
                bw_mhz,
                dfs: is_dfs_channel_5g(ch),
                cca_busy_pct: busy,
                subch_busy_pct: busy,
                obss_ap_count: aps,
                max_rssi_dbm: rssi,
                mean_rssi_dbm: rssi.map(f64::from),
                obss_frames: frames,
                bss_colors: cols,
                adj_overlap_penalty: 0.0,
                score,
                selected: sel,
            }
        };
        let cands5 = vec![
            make5(36, 48.0, 2, Some(-54), 18, vec![21, 33], cur_l0 == 36),
            make5(40, 42.0, 1, Some(-62), 12, vec![21], cur_l0 == 40),
            make5(44, 38.0, 1, Some(-61), 10, vec![33], cur_l0 == 44),
            make5(48, 34.0, 1, Some(-66), 8, vec![33], cur_l0 == 48),
            make5(149, 12.0, 1, Some(-84), 2, vec![13], cur_l0 == 149),
            make5(153, 6.0, 0, None, 1, vec![], cur_l0 == 153),
            make5(157, 4.0, 0, None, 0, vec![], cur_l0 == 157),
            make5(161, 4.0, 0, None, 0, vec![], cur_l0 == 161),
        ];
        let cands2 = vec![
            AcsCandidateMetric {
                channel: 1, center_channel: 1, freq_mhz: 2412, bw_mhz: 20, dfs: false,
                cca_busy_pct: 18.0, subch_busy_pct: 18.0, obss_ap_count: 1,
                max_rssi_dbm: Some(-69), mean_rssi_dbm: Some(-69.0), obss_frames: 4,
                bss_colors: vec![11], adj_overlap_penalty: 0.0, score: 45.2, selected: cur_l1 == 1,
            },
            AcsCandidateMetric {
                channel: 6, center_channel: 6, freq_mhz: 2437, bw_mhz: 20, dfs: false,
                cca_busy_pct: 64.0, subch_busy_pct: 64.0, obss_ap_count: 2,
                max_rssi_dbm: Some(-52), mean_rssi_dbm: Some(-55.0), obss_frames: 15,
                bss_colors: vec![7, 9], adj_overlap_penalty: 39.2, score: 151.8, selected: cur_l1 == 6,
            },
            AcsCandidateMetric {
                channel: 11, center_channel: 11, freq_mhz: 2462, bw_mhz: 20, dfs: false,
                cca_busy_pct: 6.0, subch_busy_pct: 6.0, obss_ap_count: 0,
                max_rssi_dbm: None, mean_rssi_dbm: None, obss_frames: 0,
                bss_colors: vec![], adj_overlap_penalty: 0.0, score: 6.0, selected: cur_l1 == 11,
            },
        ];
        self.scan_seq = 1;
        self.health.last_scan_ts = now;
        self.last_report = Some(AcsScanReport {
            scan_id: 1,
            timestamp: now,
            duration_ms: 520,
            trigger: "demo_seed".into(),
            applied: false,
            bss_color_before: bss_color,
            bss_color_after: bss_color,
            bss_color_changed: false,
            link0: Some(AcsBandReport {
                band: "5g".into(),
                bw_mhz,
                auto_channel: true,
                allow_dfs: false,
                previous_channel: cur_l0,
                selected_channel: cur_l0,
                switched: false,
                switch_deferred_csa: false,
                reason: "Demo spectrum baseline (click Scan & Optimize to run live ACS)".into(),
                previous_score: cands5.iter().find(|c| c.channel == cur_l0).map(|c| c.score),
                selected_score: cands5.iter().find(|c| c.channel == cur_l0).map(|c| c.score),
                candidates: cands5,
            }),
            link1: Some(AcsBandReport {
                band: "2g4".into(),
                bw_mhz: 20,
                auto_channel: true,
                allow_dfs: false,
                previous_channel: cur_l1,
                selected_channel: cur_l1,
                switched: false,
                switch_deferred_csa: false,
                reason: "Demo spectrum baseline (click Scan & Optimize to run live ACS)".into(),
                previous_score: cands2.iter().find(|c| c.channel == cur_l1).map(|c| c.score),
                selected_score: cands2.iter().find(|c| c.channel == cur_l1).map(|c| c.score),
                candidates: cands2,
            }),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{acs_candidates_5g, acs_candidates_2g};
    use crate::hw::{build_mock_obss_beacon_psdu, MockObssAp};

    #[test]
    fn acs_candidate_lists_and_blocks_cover_all_bws_and_dfs() {
        assert_eq!(acs_candidates_2g(), &[1, 6, 11]);
        assert_eq!(
            acs_candidates_5g(20, false),
            vec![36, 40, 44, 48, 149, 153, 157, 161, 165]
        );
        assert_eq!(
            acs_candidates_5g(80, false),
            vec![36, 40, 44, 48, 149, 153, 157, 161]
        );
        assert_eq!(acs_candidates_5g(160, false), vec![36]);
        assert_eq!(acs_candidates_5g(160, true), vec![36, 100]);

        // Every non-DFS and DFS candidate resolves cleanly through resolve_5g_channel_plan
        for bw in [20u16, 40, 80, 160] {
            for dfs in [false, true] {
                let cands = acs_candidates_5g(bw, dfs);
                assert!(!cands.is_empty());
                for ch in cands {
                    assert!(
                        resolve_5g_channel_plan(ch, bw).is_ok(),
                        "invalid candidate ch={ch} bw={bw} dfs={dfs}"
                    );
                    if !dfs && bw != 160 {
                        assert!(!is_dfs_channel_5g(ch), "DFS ch {ch} leaked into non-DFS list!");
                    }
                }
            }
        }
        // 80 MHz non-DFS groups into just 2 RFDC center blocks (42 & 155)
        let blocks = acs_5g_scan_blocks(80, false);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].rfdc_center_ch, 42);
        assert_eq!(blocks[0].primaries, vec![36, 40, 44, 48]);
        assert_eq!(blocks[1].rfdc_center_ch, 155);
        assert_eq!(blocks[1].primaries, vec![149, 153, 157, 161]);
    }

    #[test]
    fn acs_scoring_adjacent_penalty_bss_color_and_hysteresis() {
        let own0 = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
        let own1 = [0x02, 0x53, 0x44, 0x58, 0x01, 0x09];

        // 1. 2.4 GHz: Ch 6 has strong adjacent-channel Ch 5 AP -> adj_overlap_penalty > 0, Ch 11 wins!
        let mut acc6 = DwellAccumulator::new(None, Some(6), 250);
        for _ in 0..20 {
            acc6.record_cca_sample(0, 1);
        }
        let adj_ap = MockObssAp {
            bssid: [0xAA, 0x11, 0x22, 0x33, 0x44, 0x55],
            ssid: "Adjacent-Ch5".into(),
            channel: 5,
            bw_mhz: 20,
            bss_color: 19,
            rssi_dbm: -55,
            frames_per_tune: 1,
        };
        let psdu = build_mock_obss_beacon_psdu(&adj_ap, true, 1);
        let mpdu = &psdu[..psdu.len() - 4];
        let w1 = (psdu.len() as u32) | (1 << 20) | (((-55 + 100) as u32) << 26);
        acc6.record_rx(1, mpdu, 0, w1, &own0, &own1);
        let m6 = acc6.finalize_2g(6).unwrap();
        assert!(m6.adj_overlap_penalty > 20.0, "expected adjacent penalty on Ch 6, got {}", m6.adj_overlap_penalty);

        let mut acc11 = DwellAccumulator::new(None, Some(11), 250);
        for _ in 0..20 {
            acc11.record_cca_sample(0, 0);
        }
        let m11 = acc11.finalize_2g(6).unwrap();
        assert!(m11.score < m6.score);

        // 2. BSS Color collision avoidance
        assert_eq!(pick_free_bss_color(13, &[7, 21]), 13);
        assert_eq!(pick_free_bss_color(13, &[13, 14, 15]), 16);

        // 3. Hysteresis anti-flapping guard (< 0.70 * cur_score AND delta >= 5.0)
        let (sw_small, _) = should_switch_channel(36, 157, Some(50.0), 40.0, true);
        assert!(!sw_small, "dynamic rescan must NOT flap on small 20% improvement");
        let (sw_big, _) = should_switch_channel(36, 157, Some(80.0), 20.0, true);
        assert!(sw_big, "dynamic rescan MUST switch on >30% cleaner channel");
        let (sw_low_noise, _) = should_switch_channel(36, 157, Some(6.0), 2.0, true);
        assert!(!sw_low_noise, "dynamic rescan must NOT flap when absolute delta < 5.0");
        let (sw_boot, _) = should_switch_channel(36, 157, Some(50.0), 40.0, false);
        assert!(sw_boot, "boot/manual scan switches to strictly cleaner channel");

        // 4. Passive health monitor dynamic triggers & cooldown gates
        let mut hm = AcsHealthMonitor::default();
        hm.last_scan_ts = 0.0;
        for i in 0..15 {
            hm.record_sample(HealthSample {
                ts: 1000.0 + i as f64,
                cca_busy_l0_pct: 52.0,
                cca_busy_l1_pct: 10.0,
                obss_frames_l0: 4,
                obss_frames_l1: 1,
                tx_retry_fail_rate_pct: 2.0,
            });
        }
        assert!(hm.evaluate_dynamic_trigger(1015.0, 0, true, true).is_none()); // starts 30s hold
        assert_eq!(
            hm.evaluate_dynamic_trigger(1046.0, 0, true, true),
            Some(("dynamic_idle_cca", "both"))
        );

        let mut hm2 = AcsHealthMonitor::default();
        hm2.last_scan_ts = 0.0;
        for i in 0..20 {
            hm2.record_sample(HealthSample {
                ts: 2000.0 + i as f64,
                cca_busy_l0_pct: 78.0,
                cca_busy_l1_pct: 12.0,
                obss_frames_l0: 12,
                obss_frames_l1: 1,
                tx_retry_fail_rate_pct: 40.0,
            });
        }
        assert!(hm2.evaluate_dynamic_trigger(2020.0, 2, true, false).is_none()); // starts 60s hold
        assert!(hm2.evaluate_dynamic_trigger(2060.0, 2, true, false).is_none()); // only 40s elapsed
        assert_eq!(
            hm2.evaluate_dynamic_trigger(2081.0, 2, true, false),
            Some(("dynamic_interference", "5g"))
        );
    }
}
