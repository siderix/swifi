// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Unified Siderix Dual-Band STR MLO Wi-Fi 7/8 (`IEEE 802.11be` / `P802.11bn`)
//! Access Point MLD Engine (`Wifi8AccessPoint`).

pub mod acs;
pub mod blockack;
pub mod fastpath;
pub mod frame;
pub mod ht_cap;
pub mod security;
pub mod timing;

use crate::abi::*;
use crate::config::{
    HwCryptoOffload, MloConfig, NetworkConfig, RadioLinkConfig, RadiosConfig, RouterConfig, SecurityConfig,
    NOMINAL_PAD_ACCEPTED_US, NOMINAL_PAD_DEFAULT_US, REDACTED_SECRET,
};
use crate::hw::{synthesize_demo_csi_frame, HwCtrlPatch, RadioHal, RfdcLinkPatch, TxParams};
pub use crate::isac::{AsyncIsacWorker, CsiCaptureState, CsiIsacHub};
use crate::mac::acs::{
    AcsState, CsaLinkStatus, DEFAULT_CSA_BEACON_COUNT,
};
use crate::mac::blockack::{BlockAckRxWindow, BlockAckTxWindow, BurstArfSample, PreparedAmpdu};
use crate::mac::timing::{FP_AGG_MAX_ABI_REV1, FP_AGG_WAIT_US, FP_AGG_WAIT_US_ABI_REV1, FP_BA_EXCHANGE_TAIL_US, FP_BA_WAIT_FIELD_MAX_US, MAX_INFLIGHT_BURSTS_LIMIT, PHY_STATUS_POLL_NS, TX_PATH_LOG_NS};
use crate::mac::fastpath::{FastpathManager, FP_SW_SIDE_TID};
use crate::mac::frame::*;
use crate::mac::security::{
    is_eapol_mpdu, resolve_security, rsn_caps_from_ies, SecurityManager, SecuritySettings,
    AUTH_ALG_OPEN, AUTH_ALG_SAE, RSN_CAP_MFPC, STATUS_SAE_HASH_TO_ELEMENT, STATUS_SUCCESS,
    STATUS_UNSPECIFIED,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// A PL key slot. `releasing_since` is set once nothing new relies on it (station gone or
/// hardware encryption off) and moved to the station's fast-path flush reply; the slot is cleared
/// `KEY_SLOT_DRAIN_NS` later (at once on `PHY_CAP_CRYPTO_PN_SN`, where a frame that still
/// arrives without its slot is blocked, not sent in plain text). A new install for the same
/// owner cancels the release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwKeySlot {
    pub owner: [u8; 6],
    pub releasing_since: Option<u64>,
}

// !HEURISTIC!: 50 ms lets frames already handed to the PL in plain text (fast-path 2 KiB FIFO,
// modem input queue) pass the crypto stage before their slot is cleared: several PPDUs of the
// maximum duration (5.484 ms each). Not an ordering point in the PL.
const KEY_SLOT_DRAIN_NS: u64 = 50_000_000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ApStats {
    pub beacons: u64,
    pub probes: u64,
    pub auths: u64,
    pub assocs: u64,
    pub rx_data: u64,
    pub rx_eht_uhr: u64,
    pub rx_link0: u64,
    pub rx_link1: u64,
    pub tx_data: u64,
    pub tx_unicast_orig: u64,
    pub tx_unicast_acked: u64,
    pub tx_unicast_dropped: u64,
    pub tx_dma_err: u64,
    pub tx_ampdu: u64,
    /// Accepted software BA submissions, counting each transmitted link copy.
    #[serde(default)]
    pub tx_ba_ppdus: u64,
    #[serde(default)]
    pub tx_ba_new_mpdus: u64,
    #[serde(default)]
    pub tx_ba_retx_mpdus: u64,
    pub rx_bad_fcs: u64,
    pub eapol_tx: u64,
    pub eapol_rx: u64,
    pub rx_mic_fail: u64,
    pub rx_replay: u64,
    pub rx_unauth_drop: u64,
    pub rx_radio_keyed_encrypted: u64,
    pub sw_dup_drop: u64,
    /// Uplink reorder buffers that released frames past a missing sequence number on timeout.
    pub rx_reorder_releases: u64,
    pub ps_buffered: u64,
    pub dl_ack_rx: u64,
    pub tx_retry: u64,
    pub tx_retry_fail: u64,
    pub addba_rx: u64,
    pub addba_accepted: u64,
    pub addba_tx: u64,
    pub ba_tx_sessions: u64,
    pub ba_rx: u64,
    pub ba_acked_mpdus: u64,
    pub bar_tx: u64,
    pub tx_bytes_l0: u64,
    pub tx_bytes_l1: u64,
    pub rx_bytes_l0: u64,
    pub rx_bytes_l1: u64,
    pub tx_packets_l0: u64,
    pub tx_packets_l1: u64,
    pub rx_packets_l0: u64,
    pub rx_packets_l1: u64,
    pub ldpc_pass: u64,
    pub ldpc_fail: u64,
    pub hw_ack_tx: u64,
    pub acl_reject: u64,
    pub csi_rx: u64,
    pub injected_tx: u64,
    /// Frame headers the radio refused (seen only with `mlo.diag_keep_abort`), by "L<link> <format> <reason>".
    pub rx_refused: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub ts: f64,
    pub level: String,
    pub category: String,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct StaMeta {
    pub connected_ns: u64,
    pub last_l0_tx_ns: Option<u64>,
    pub last_l1_tx_ns: Option<u64>,
    pub last_rx_ns: u64,
    pub phy_mode: String,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_retries: u64,
    pub tx_drops: u64,
    pub rssi_dbm: BTreeMap<String, i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaOverride {
    pub pin_link: serde_json::Value, // "auto" | 0 | 1
    pub force_mcs: Option<u8>,
    pub force_nonht: bool,
}

impl Default for StaOverride {
    fn default() -> Self {
        Self {
            pin_link: serde_json::json!("auto"),
            force_mcs: None,
            force_nonht: false,
        }
    }
}

impl StaOverride {
    pub fn pinned_link(&self) -> Option<u8> {
        self.pin_link
            .as_u64()
            .filter(|&v| v <= 1)
            .map(|v| v as u8)
            .or_else(|| match self.pin_link.as_str() {
                Some("0") => Some(0),
                Some("1") => Some(1),
                _ => None,
            })
    }
}

#[derive(Clone, Debug)]
pub struct NonHtArfState {
    pub rate_idx: u8,
    pub ok_streak: u32,
    pub fail_streak: u32,
    pub probe_pending: bool,
}

#[derive(Clone, Debug)]
pub struct BaRxSession {
    pub win_size: u16,
    pub start_sn: u16,
    pub link_id: u8,
    pub rx_win: BlockAckRxWindow,
}

#[derive(Clone, Debug)]
struct ArqPending {
    payload: Vec<u8>,
    rate_idx: u8,
    meta: u32,
    extra: usize,
    retries_left: u8,
    deadline_ns: u64,
    fmt: u8,
    bw: u8,
    gi_idx: u8,
    sta_id: Option<u16>,
    sta_arf: Option<[u8; 6]>,
    arf_track: bool,
    was_retried: bool,
}

#[derive(Clone, Debug)]
enum AckOwner {
    Ordinary(ArqPending),
    SingleMpdu { sta: [u8; 6], tid: u8, sn: u16 },
}

#[derive(Clone, Debug)]
struct QueuedOrdinaryFrame {
    mpdu: Vec<u8>,
    rate_idx: u8,
    meta: u32,
    extra: usize,
    fmt: u8,
    bw: u8,
    gi_idx: u8,
    sta_id: Option<u16>,
    sta_key: Option<[u8; 6]>,
    arf_track: bool,
}

#[derive(Clone, Debug)]
struct EapolPending {
    body: Vec<u8>,
    link_id: u8,
    retries_left: u8,
    next_tx_ns: u64,
}

#[derive(Clone, Debug)]
struct AddbaPending {
    dialog: u8,
    start_sn: u16,
    link_id: u8,
    retries_left: u8,
    next_tx_ns: u64,
    saved_arf: Vec<(u8, crate::mac::blockack::LinkBaState)>,
}

#[derive(Clone, Debug)]
struct PsBufferedFrame {
    mpdu: Vec<u8>,
    rate_idx: u8,
    meta: u32,
    extra: usize,
    link_id: u8,
}

#[derive(Clone, Debug)]
pub struct ObssColorInfo {
    pub bss_color: u8,
    pub frames: u64,
    pub links: HashSet<u8>,
    pub last_seen: f64,
}

/// ABI rev >= 2 radio status accumulated from `phy_status2/3` polls.
#[derive(Clone, Debug, Default)]
pub struct Phy2Stats {
    last: (u32, u32),
    /// Per link: packets whose pilot tracker hit its rate bound.
    pub track_bound: [u64; 2],
    /// Link 0 TXOPs narrowed at the grant: to 20, 40, 80 MHz, punctured.
    pub narrowed: [u64; 4],
    /// Per link: receive blocks with dropped samples (saturates at 15; non-zero is an alarm).
    pub drop_blocks: [u8; 2],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubchCcaSample {
    pub ts: f64,
    pub link_id: u8,
    pub subch_busy: u8,
    pub bss_color: u8,
}

#[derive(Clone, Debug)]
pub struct PendingCsaSwitch {
    pub link_id: u8,
    pub from_channel: u8,
    pub to_channel: u8,
    pub to_bw_mhz: u16,
    pub plan_5g: Option<(ChannelPlan5g, u16, u8)>,
    pub plan_l1: Option<Link1Plan>,
    pub rfdc_patch: RfdcLinkPatch,
    pub remaining_beacons: u8,
    pub total_beacons: u8,
    pub reason: String,
    pub ready_to_hop: bool,
    pub bss_color_after: Option<u8>,
}

impl PendingCsaSwitch {
    pub fn to_status(&self) -> CsaLinkStatus {
        CsaLinkStatus {
            active: true,
            link_id: self.link_id,
            from_channel: self.from_channel,
            to_channel: self.to_channel,
            to_bw_mhz: self.to_bw_mhz,
            remaining_beacons: self.remaining_beacons,
            total_beacons: self.total_beacons,
            reason: self.reason.clone(),
        }
    }
}

pub struct ConfigPatchResult {
    pub response: serde_json::Value,
    pub pending_rfdc_l0: Option<RfdcLinkPatch>,
    pub pending_rfdc_l1: Option<RfdcLinkPatch>,
    pub pending_commit_l0: Option<(ChannelPlan5g, u16, u8)>,
    pub pending_commit_l1: Option<Link1Plan>,
    pub csa_armed: bool,
    pub network_changed: bool,
}

/// What `FP_OP_SET_STA` and `FP_OP_SET_STA_RATE` allow one fast-path A-MPDU.
struct FpAggLimits {
    bytes: u32,
    /// After a refusal at a narrowed width (0: `bytes`).
    narrow_bytes: u16,
    mpdus: u16,
    ba_wait_field: u8,
}

pub struct Wifi8AccessPoint {
    pub ap_mld_mac: [u8; 6],
    pub bssid: [u8; 6],
    pub link1_bssid: [u8; 6],
    pub ssid: Vec<u8>,
    pub hidden_ssid: bool,
    pub band: String,
    pub dual_band: bool,
    pub link_enabled: [bool; 2],
    pub auto_channel: [bool; 2],
    pub allow_dfs: bool,
    pub beacon_loop_active: bool,
    pub primary_ch: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
    pub rfdc_center_ch: u8,
    pub primary_subch_mask: u8,
    pub wide_subband_mask: u8,
    pub link1_channel: u8,
    pub link1_band: RadioBand,
    pub link1_bw_mhz: u16,
    pub link1_center_ch: u8,
    link1_primary_mask: u8,
    pub bw_mhz: u16,
    pub bw_code: u8,
    pub mlo_policy: MloPolicy,
    /// Configured QMC gain policy (`None` = automatic per-BW: `1.0` @ 80 MHz, `1.75` @ 160 MHz).
    pub tx_qmc_gain_cfg: [Option<f64>; 2],
    /// Configured per-link SIFS override (`0.0` = hardware per-link calibrated default).
    pub sifs_us_cfg: [f64; 2],
    pub subband_mask: u8,
    pub tx_backoff_db: u8,
    pub npca_en: bool,
    pub obss_pd_en: bool,
    pub ll_preempt: bool,
    pub bss_color: u8,
    pub data_rate_idx: u8,
    pub nonht_arf_enabled: bool,
    pub tx_format: String,
    pub tx_mcs: u8,
    pub tx_mcs_l1: Option<u8>,
    /// What the radio has established per link, width and MCS (the operating-set file beside the
    /// bitstream, `hw::bitstream`); open rows are neither advertised nor selected. `None` only
    /// without a radio (simulation).
    pub op_set: Option<OperatingSet>,
    /// Nominal Packet Padding advertised per link (us).
    pub nominal_pad_us: [u8; 2],
    pub max_ampdu_bytes: usize,
    rx_max_ampdu_bytes: usize,
    pub wmm_be_aifsn: Option<u8>,
    wmm_change_count: u8,
    pub beacon_interval_ms: f64,
    pub eht_sta_id_en: bool,
    pub eht_nonht_auto_fallback: bool,
    pub active_link_window_ms: u32,
    pub dsss_1m_rx_enabled: bool,
    pub csma_en: bool,
    pub csma_cw_exp: u8,
    pub csi_en: bool,
    pub hw_dedup: bool,
    pub sw_dedup: bool,
    pub arq_retries: u8,
    pub block_ack: bool,
    pub decline_rx_addba: bool,
    pub ack_gate_ba: bool,
    pub max_inflight_bursts: usize,
    pub hw_crypto: bool,
    /// Configured `security.hw_crypto_offload`; `hw_crypto` is its value on the loaded bitstream.
    pub hw_crypto_mode: HwCryptoOffload,
    pub hw_crypto_cap: bool,
    pub hw_crypto_v11: bool,
    /// PL advertises `PHY_CAP_CRYPTO_PN_SN` (fail closed, PN from the sequence number).
    pub hw_crypto_pn_sn: bool,
    last_crypto: CryptoStatusDecoded,
    pub crypto_totals: CryptoStatusDecoded<u64>,
    /// The bitstream's crypto capabilities that are absent (`sync_hw_capabilities`).
    pub hw_crypto_missing: Vec<&'static str>,
    /// `PHY_CAP_RX_VERIFIED`: the radio marks every MPDU it decrypted (and only those).
    pub rx_verified: bool,
    pub hw_crypto_slots: [Option<HwKeySlot>; CRYPTO_V11_MAX_STA_SLOTS],
    pub hw_gtk_slots: [Option<HwKeySlot>; 2],
    pub fastpath: FastpathManager,
    pub dsss_rates: bool,
    pub include_erp: bool,
    pub include_prereq_ies: bool,
    pub mac_acl_mode: String,
    pub mac_acl_list: HashSet<[u8; 6]>,
    pub network_config: NetworkConfig,

    pub start_instant: Instant,
    pub start_wall_time: f64,
    /// Optional deterministic monotonic clock (nanoseconds) for closed-loop simulation tests.
    pub virtual_clock_ns: Option<u64>,
    seq: u16,
    next_aid: u16,
    addba_dialog: u8,

    pub stations: HashMap<[u8; 6], u16>,
    /// Negotiated EHT downlink GI index by station. Absent for non-EHT peers.
    pub sta_eht_gi: HashMap<[u8; 6], u8>,
    /// Each station's advertised A-MPDU length limit in bytes (`frame::sta_max_ampdu_bytes`).
    pub sta_max_ampdu: HashMap<[u8; 6], usize>,
    pub sta_nonht_links: HashSet<([u8; 6], u8)>,
    // Survives BA teardown. A deadline arms recovery, None awaits an EHT ACK.
    eht_retry: HashMap<([u8; 6], u8), Option<u64>>,
    pub sta_link_last_rx_ns: HashMap<([u8; 6], u8), u64>,
    pub sta_link_auth_rx: HashMap<([u8; 6], u8), u64>,
    pub sta_link_tx_fail_streak: HashMap<([u8; 6], u8), u32>,
    pub sta_eht_ever_acked: HashSet<([u8; 6], u8)>,
    pub sta_eht_arq_fails: HashMap<([u8; 6], u8), u32>,
    pub sta_nonht_arf: HashMap<([u8; 6], u8), NonHtArfState>,
    pub sta_meta: HashMap<[u8; 6], StaMeta>,
    pub sta_overrides: HashMap<[u8; 6], StaOverride>,
    pub station_links: HashMap<[u8; 6], HashSet<u8>>,
    pub station_last_link: HashMap<[u8; 6], u8>,
    pub link_mac_to_sta: HashMap<[u8; 6], [u8; 6]>,
    pub sta_link_macs: HashMap<[u8; 6], HashMap<u8, [u8; 6]>>,
    sta_last_seq: HashMap<([u8; 6], i8), u16>,
    qos_seq: HashMap<([u8; 6], u8), u16>,
    pub ps_sleeping_links: HashMap<([u8; 6], u8), u64>,
    ps_queues: HashMap<[u8; 6], VecDeque<PsBufferedFrame>>,

    pub ba_rx_sessions: HashMap<([u8; 6], u8), BaRxSession>,
    pub ba_tx_window: HashMap<([u8; 6], u8), BlockAckTxWindow>,
    /// Per-poll `(ba_frames, acked_mpdus)` observed on PS from PL-forwarded TID-0 Compressed BAs,
    /// drained once per PL stat poll for per-link dual-STR rate attribution.
    pl_ba_obs: HashMap<([u8; 6], u8), (u32, u32)>,
    /// Pre-probe `(to_permille, retx_permille, link_bas)` baseline for an active dual-link STR
    /// upward probe so a probe-induced timeout or MPDU-retx jump reverts immediately.
    dual_probe_base: HashMap<[u8; 6], (u32, u32, u32)>,
    ack_owner: [Option<AckOwner>; 2],
    ordinary_tx_q: [VecDeque<QueuedOrdinaryFrame>; 2],
    addba_pending: HashMap<([u8; 6], u8), AddbaPending>,
    addba_backoff_until_ns: HashMap<([u8; 6], u8), u64>,
    eapol_pending: HashMap<[u8; 6], EapolPending>,

    pub sec: SecurityManager,
    pub stats: ApStats,
    pub log_ring: VecDeque<LogEntry>,
    log_seq: u64,

    // Research PHY Telemetry & Asynchronous Real-Time CSI / ISAC Hub
    pub csi_total_rx: u64,
    pub csi_hub: Arc<Mutex<CsiIsacHub>>,
    isac_worker: Option<AsyncIsacWorker>,
    isac_steer_pending: Arc<AtomicBool>,
    isac_sounding_active: Arc<AtomicBool>,
    pub ldpc_iter_hist: [[u64; 17]; 2],
    pub rx_matrix: BTreeMap<(u8, u8, u8, i16), RxCell>, // (lid, fmt, bw, mcs)
    pub subch_cca_counts: [[u64; 8]; 2],
    pub subch_cca_total: [u64; 2],
    pub subch_cca_history: VecDeque<SubchCcaSample>,
    /// ABI rev >= 2 radio status (`None` before the first poll or on an older radio); it is then
    /// also Link 0's subchannel busy source, all eight subchannels.
    pub phy2: Option<Phy2Stats>,
    last_radio_poll_ns: u64,
    /// `rx_carrier_cfg` last written (ABI rev >= 2) and the carriers it encodes (MHz per link).
    rx_carrier_cfg: Option<(u32, [u16; 2])>,
    /// The record path's status as last seen: `(slow + resets, resets, logged_at_ns)`.
    tx_path_seen: (u64, u64, u64),
    pub obss_colors: HashMap<u8, ObssColorInfo>,
    pub obss_rx_frames: [u64; 2],
    pub pending_csa: [Option<PendingCsaSwitch>; 2],
    pub acs: AcsState,
}

impl Wifi8AccessPoint {
    pub fn from_config(
        cfg: &RouterConfig,
        ap_mld_mac: [u8; 6],
        hw_crypto_cap: bool,
    ) -> Result<Self, String> {
        cfg.validate()?;
        let l0 = &cfg.radios.link0;
        let l1 = &cfg.radios.link1;
        let plan = resolve_5g_channel_plan(l0.channel, l0.bw_mhz)?;
        let plan1 = cfg.radios.link1_plan()?;
        let mut hub = CsiIsacHub::new(plan.rfdc_center_ch, plan1.center_ch);
        hub.isac.link1_band = plan1.band;
        let bssid = affiliated_link_mac(ap_mld_mac, 0);
        let link1_bssid = affiliated_link_mac(ap_mld_mac, 1);
        let mut link_macs = HashMap::new();
        link_macs.insert(0, bssid);
        link_macs.insert(1, link1_bssid);

        let dual_band = l0.enabled && l1.enabled;
        let sec = SecurityManager::new(
            &cfg.security.mode,
            l0.ssid.as_bytes(),
            ap_mld_mac,
            link_macs,
            &cfg.security.passphrase,
            dual_band,
            Some(&cfg.security.pmf),
        )?;
        let mut acl = HashSet::new();
        for m in &cfg.security.mac_acl_list {
            if let Ok(b) = parse_mac(m) {
                acl.insert(b);
            }
        }
        let mlo_policy = MloPolicy::parse(&cfg.mlo.mlo_mode).unwrap_or(MloPolicy::Steer);
        let bw_code = bw_mhz_to_code(l0.bw_mhz).unwrap_or(BW_80MHZ);
        let data_rate_idx = rate_mbps_to_idx(l0.nonht_rate_mbps).unwrap_or(4);

        Ok(Self {
            ap_mld_mac,
            bssid,
            link1_bssid,
            ssid: l0.ssid.as_bytes().to_vec(),
            hidden_ssid: l0.hidden_ssid,
            band: "5g".into(),
            dual_band,
            link_enabled: [l0.enabled, l1.enabled],
            auto_channel: [l0.auto_channel, plan1.band == RadioBand::Ghz2 && l1.auto_channel],
            allow_dfs: l0.allow_dfs,
            beacon_loop_active: false,
            primary_ch: plan.primary_ch,
            ccfs0: plan.ccfs0,
            ccfs1: plan.ccfs1,
            rfdc_center_ch: plan.rfdc_center_ch,
            primary_subch_mask: plan.primary_subch_mask,
            wide_subband_mask: plan.wide_subband_mask,
            link1_channel: plan1.primary_ch,
            link1_band: plan1.band,
            link1_bw_mhz: plan1.bw_mhz,
            link1_center_ch: plan1.center_ch,
            link1_primary_mask: plan1.primary_mask,
            bw_mhz: l0.bw_mhz,
            bw_code,
            mlo_policy,
            tx_qmc_gain_cfg: [l0.tx_qmc_gain, l1.tx_qmc_gain],
            sifs_us_cfg: [l0.sifs_us.unwrap_or(0.0), l1.sifs_us.unwrap_or(0.0)],
            subband_mask: plan.wide_subband_mask,
            tx_backoff_db: cfg.mlo.tx_pwr_backoff_db & 0xF,
            // Disabled by default until autonomous NPCA subband relocation is verified OTA
            // so TX never relocates outside the configured BSS.
            npca_en: false,
            obss_pd_en: cfg.mlo.obss_pd_en,
            ll_preempt: cfg.mlo.ll_preempt,
            bss_color: cfg.mlo.bss_color & 0x3F,
            data_rate_idx,
            nonht_arf_enabled: l0.nonht_arf_enabled,
            tx_format: "eht".into(),
            tx_mcs: l0.max_eht_mcs,
            tx_mcs_l1: Some(l1.max_eht_mcs),
            op_set: None,
            nominal_pad_us: [
                l0.nominal_packet_padding_us.unwrap_or(NOMINAL_PAD_DEFAULT_US[0]),
                l1.nominal_packet_padding_us.unwrap_or(NOMINAL_PAD_DEFAULT_US[1]),
            ],
            rx_max_ampdu_bytes: cfg.mlo.rx_max_ampdu_bytes,
            wmm_be_aifsn: cfg.mlo.wmm_be_aifsn,
            wmm_change_count: 0,
            max_ampdu_bytes: cfg.mlo.max_ampdu_bytes.clamp(128, FP_MAX_AMPDU_BYTES),
            beacon_interval_ms: l0.beacon_interval_ms,
            eht_sta_id_en: cfg.mlo.eht_sta_id_en,
            eht_nonht_auto_fallback: cfg.mlo.eht_nonht_auto_fallback,
            active_link_window_ms: cfg.mlo.active_link_window_ms.max(20),
            dsss_1m_rx_enabled: plan1.band == RadioBand::Ghz2 && l1.dsss_1m_rx_enabled.unwrap_or(true),
            csma_en: cfg.mlo.csma_en,
            csma_cw_exp: cfg.mlo.csma_cw_exp.min(7),
            csi_en: cfg.mlo.csi_en,
            hw_dedup: cfg.mlo.hw_dedup,
            sw_dedup: true,
            arq_retries: 3,
            block_ack: true,
            decline_rx_addba: cfg.mlo.decline_rx_addba,
            ack_gate_ba: cfg.mlo.ack_gate_ba,
            max_inflight_bursts: if cfg.mlo.ack_gate_ba { 1 } else { cfg.mlo.max_inflight_bursts.clamp(1, MAX_INFLIGHT_BURSTS_LIMIT) },
            hw_crypto: cfg.security.hw_crypto_offload.resolve(hw_crypto_cap, false),
            hw_crypto_mode: cfg.security.hw_crypto_offload,
            hw_crypto_cap,
            hw_crypto_v11: false,
            hw_crypto_pn_sn: false,
            last_crypto: CryptoStatusDecoded::default(),
            crypto_totals: CryptoStatusDecoded::default(),
            hw_crypto_missing: Vec::new(),
            rx_verified: false,
            hw_crypto_slots: [None; CRYPTO_V11_MAX_STA_SLOTS],
            hw_gtk_slots: [None; 2],
            fastpath: FastpathManager::new(cfg.mlo.hw_fastpath_offload, cfg.mlo.ba_stall_polls),
            dsss_rates: false,
            include_erp: true,
            include_prereq_ies: true,
            mac_acl_mode: cfg.security.mac_acl_mode.clone(),
            mac_acl_list: acl,
            network_config: cfg.network.clone(),

            start_instant: Instant::now(),
            start_wall_time: wall_time_secs(),
            virtual_clock_ns: None,
            seq: 0,
            next_aid: 1,
            addba_dialog: 1,

            stations: HashMap::new(),
            sta_eht_gi: HashMap::new(),
            sta_max_ampdu: HashMap::new(),
            sta_nonht_links: HashSet::new(),
            eht_retry: HashMap::new(),
            sta_link_last_rx_ns: HashMap::new(),
            sta_link_auth_rx: HashMap::new(),
            sta_link_tx_fail_streak: HashMap::new(),
            sta_eht_ever_acked: HashSet::new(),
            sta_eht_arq_fails: HashMap::new(),
            sta_nonht_arf: HashMap::new(),
            sta_meta: HashMap::new(),
            sta_overrides: HashMap::new(),
            station_links: HashMap::new(),
            station_last_link: HashMap::new(),
            link_mac_to_sta: HashMap::new(),
            sta_link_macs: HashMap::new(),
            sta_last_seq: HashMap::new(),
            qos_seq: HashMap::new(),
            ps_sleeping_links: HashMap::new(),
            ps_queues: HashMap::new(),

            ba_rx_sessions: HashMap::new(),
            ba_tx_window: HashMap::new(),
            pl_ba_obs: HashMap::new(),
            dual_probe_base: HashMap::new(),
            ack_owner: [None, None],
            ordinary_tx_q: [VecDeque::new(), VecDeque::new()],
            addba_pending: HashMap::new(),
            addba_backoff_until_ns: HashMap::new(),
            eapol_pending: HashMap::new(),

            sec,
            stats: ApStats::default(),
            log_ring: VecDeque::with_capacity(500),
            log_seq: 0,

            csi_total_rx: 0,
            csi_hub: Arc::new(Mutex::new(hub)),
            isac_worker: None,
            isac_steer_pending: Arc::new(AtomicBool::new(false)),
            isac_sounding_active: Arc::new(AtomicBool::new(false)),
            ldpc_iter_hist: [[0; 17]; 2],
            rx_matrix: BTreeMap::new(),
            subch_cca_counts: [[0; 8]; 2],
            subch_cca_total: [0; 2],
            subch_cca_history: VecDeque::with_capacity(120),
            phy2: None,
            last_radio_poll_ns: 0,
            rx_carrier_cfg: None,
            tx_path_seen: (0, 0, 0),
            obss_colors: HashMap::new(),
            obss_rx_frames: [0; 2],
            pending_csa: [None, None],
            acs: AcsState::default(),
        })
    }

    pub fn now_ns(&self) -> u64 {
        self.virtual_clock_ns
            .unwrap_or_else(|| self.start_instant.elapsed().as_nanos() as u64)
    }

    #[inline]
    pub fn mlo_mode_name(&self) -> &'static str {
        self.mlo_policy.as_str()
    }

    #[inline]
    pub fn mlo_hw_mode(&self) -> u8 {
        self.mlo_policy.to_hw_code()
    }

    #[inline]
    pub fn is_link_operational(&self, link_id: u8) -> bool {
        match link_id {
            0 => self.link_enabled[0],
            1 => self.link_enabled[1],
            _ => false,
        }
    }

    #[inline]
    pub fn is_sta_link_sleeping(&self, sta_key: [u8; 6], link_id: u8) -> bool {
        self.ps_sleeping_links.contains_key(&(sta_key, link_id))
    }

    pub fn is_sta_any_link_sleeping(&self, sta_key: [u8; 6]) -> bool {
        self.ps_sleeping_links.contains_key(&(sta_key, 0)) || self.ps_sleeping_links.contains_key(&(sta_key, 1))
    }

    pub fn is_sta_all_links_sleeping(&self, sta_key: [u8; 6]) -> bool {
        let Some(links) = self.station_links.get(&sta_key) else {
            return false;
        };
        let mut any_op = false;
        for &l in links {
            if self.is_link_operational(l) {
                any_op = true;
                if !self.ps_sleeping_links.contains_key(&(sta_key, l)) {
                    return false;
                }
            }
        }
        any_op
    }

    pub fn effective_qmc_gain_l0(&self) -> f64 {
        resolve_qmc_gain_l0(self.tx_qmc_gain_cfg[0], self.bw_mhz)
    }

    pub fn log(&mut self, level: &str, category: &str, message: impl Into<String>) {
        self.log_seq += 1;
        if self.log_ring.len() >= 500 {
            self.log_ring.pop_front();
        }
        self.log_ring.push_back(LogEntry {
            seq: self.log_seq,
            ts: (wall_time_secs() * 1000.0).round() / 1000.0,
            level: level.to_ascii_uppercase(),
            category: category.to_string(),
            message: message.into(),
        });
    }

    pub fn link_bssid(&self, link_id: u8) -> [u8; 6] {
        if link_id == 1 { self.link1_bssid } else { self.bssid }
    }

    pub fn is_own_bssid(&self, mac: &[u8; 6]) -> bool {
        (self.link_enabled[0] && *mac == self.bssid)
            || (self.link_enabled[1] && *mac == self.link1_bssid)
    }

    pub fn is_mac_allowed(&self, mac: &[u8; 6]) -> bool {
        match self.mac_acl_mode.as_str() {
            "allow" => self.mac_acl_list.contains(mac),
            "deny" => !self.mac_acl_list.contains(mac),
            _ => true,
        }
    }

    fn next_seq_ctrl(&mut self) -> u16 {
        let sc = (self.seq & 0xFFF) << 4;
        self.seq = (self.seq + 1) & 0xFFF;
        sc
    }

    fn next_qos_seq(&mut self, sta: [u8; 6], tid: u8) -> u16 {
        let e = self.qos_seq.entry((sta, tid & 0xF)).or_insert(0);
        let sn = *e & 0xFFF;
        *e = (sn + 1) & 0xFFF;
        sn
    }

    fn ensure_sta_meta(&mut self, sta_key: [u8; 6], phy_mode: Option<&str>) -> &mut StaMeta {
        let now = self.now_ns();
        let entry = self.sta_meta.entry(sta_key).or_insert_with(|| StaMeta {
            last_l0_tx_ns: None,
            last_l1_tx_ns: None,
            connected_ns: now,
            last_rx_ns: now,
            phy_mode: phy_mode.unwrap_or("Non-HT").to_string(),
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_retries: 0,
            tx_drops: 0,
            rssi_dbm: BTreeMap::new(),
        });
        entry.last_rx_ns = now;
        if let Some(pm) = phy_mode {
            entry.phy_mode = pm.to_string();
        }
        entry
    }

    pub fn get_nonht_rate_idx(&self, sta_key: [u8; 6], link_id: u8) -> u8 {
        if !self.nonht_arf_enabled {
            return self.data_rate_idx;
        }
        self.sta_nonht_arf
            .get(&(sta_key, link_id))
            .map(|s| s.rate_idx.min(7))
            .unwrap_or(self.data_rate_idx)
    }

    pub fn note_nonht_outcome(
        &mut self,
        sta_key: [u8; 6],
        link_id: u8,
        acked: bool,
        retried: bool,
        exhausted: bool,
    ) -> u8 {
        if !self.nonht_arf_enabled {
            return self.data_rate_idx;
        }
        let init_rate = self.data_rate_idx;
        let st = self.sta_nonht_arf.entry((sta_key, link_id)).or_insert(NonHtArfState {
            rate_idx: init_rate,
            ok_streak: 0,
            fail_streak: 0,
            probe_pending: false,
        });
        let mut cur = st.rate_idx;
        if acked {
            st.fail_streak = 0;
            if !retried {
                st.probe_pending = false;
                st.ok_streak += 1;
                if st.ok_streak >= 10 && cur < 7 {
                    cur += 1;
                    st.ok_streak = 0;
                    st.probe_pending = true;
                }
            } else {
                st.ok_streak = 0;
                st.probe_pending = false;
            }
        } else {
            st.ok_streak = 0;
            if exhausted {
                cur = if cur >= 3 { cur - 2 } else { cur.saturating_sub(1) };
                st.fail_streak = 0;
                st.probe_pending = false;
            } else if st.probe_pending {
                cur = cur.saturating_sub(1);
                st.probe_pending = false;
                st.fail_streak = 0;
            } else {
                st.fail_streak += 1;
                if st.fail_streak >= 2 {
                    cur = cur.saturating_sub(1);
                    st.fail_streak = 0;
                }
            }
        }
        st.rate_idx = cur.min(7);
        st.rate_idx
    }

    fn primary_subband(&self, link_id: u8) -> u8 {
        if link_id == 1 { self.link1_primary_mask } else { self.primary_subch_mask }
    }

    fn data_subband(&self, link_id: u8) -> u8 {
        if link_id == 1 { 0xf } else { self.subband_mask }
    }

    pub fn mgmt_meta(&self, link_id: u8, ll_preempt: bool) -> u32 {
        Wifi8MloMeta::pack(
            if link_id == 1 { MLO_MODE_LINK1 } else { MLO_MODE_LINK0 },
            ll_preempt,
            if ll_preempt { self.obss_pd_en } else { false },
            self.primary_subband(link_id),
            0,
            link_id,
            false,
            self.bss_color,
            !self.hw_dedup,
            self.csma_en,
            self.csi_en,
            self.csma_cw_exp,
            false,
        )
        .0
    }

    pub fn link_data_meta(&self, link_id: u8, subband_mask: Option<u8>) -> u32 {
        Wifi8MloMeta::pack(
            if link_id == 1 { MLO_MODE_LINK1 } else { MLO_MODE_LINK0 },
            self.ll_preempt,
            self.obss_pd_en,
            subband_mask.unwrap_or_else(|| self.data_subband(link_id)),
            self.tx_backoff_db,
            link_id,
            self.npca_en,
            self.bss_color,
            !self.hw_dedup,
            self.csma_en,
            self.csi_en,
            self.csma_cw_exp,
            false,
        )
        .0
    }

    fn tx(&mut self, hal: &mut dyn RadioHal, payload: &[u8], mut params: TxParams) -> Result<(), String> {
        let link_id = ((params.mlo_meta >> 12) & 0x3) as usize;
        if link_id < 2 && !self.link_enabled[link_id] {
            return Err(format!("link {link_id} is disabled"));
        }
        if !self.eht_sta_id_en || !(params.fmt == FMT_EHT_MU || params.fmt == FMT_UHR_MU) {
            params.sta_id = None;
        }
        match hal.tx_frame(payload, &params) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.stats.tx_dma_err += 1;
                Err(e)
            }
        }
    }

    fn air_us(mpdu_len: usize, rate_idx: u8, fmt: u8, bw: u8, gi_idx: u8) -> u64 {
        if fmt != FMT_NON_HT {
            return (eht_ppdu_duration_us(mpdu_len, bw, rate_idx, gi_idx) + 72.0).round() as u64;
        }
        let mbps = RATE_IDX_TO_MBPS[(rate_idx as usize).min(7)] as f64;
        100 + ((((mpdu_len + 4) * 8) as f64 * 1.05) / mbps) as u64
    }

    fn link_band(&self, lid: u8) -> RadioBand {
        if lid == 1 { self.link1_band } else { RadioBand::Ghz5 }
    }

    fn link_channels(&self, lid: u8) -> (u8, u8, u8) {
        if lid == 1 { (self.link1_channel, self.link1_center_ch, 0) } else { (self.primary_ch, self.ccfs0, self.ccfs1) }
    }

    fn append_link_ies(&self, ies: &mut Vec<u8>, lid: u8) {
        if self.include_prereq_ies {
            let (ch, ccfs0, ccfs1) = self.link_channels(lid);
            ies.extend_from_slice(&build_prereq_ies(self.link_band(lid), ch, self.link_bw_mhz(lid), ccfs0, ccfs1,
                self.bss_color, true, self.advertised_pad_us(lid), self.ht_ampdu_exp()));
        }
        if let Some(aifsn) = self.wmm_be_aifsn {
            ies.extend_from_slice(&build_wmm_parameter_ie(aifsn, self.wmm_change_count));
        }
    }

    fn append_eht_ies(&self, ies: &mut Vec<u8>, lid: u8, include_uhr: bool) {
        let (_, ccfs0, ccfs1) = self.link_channels(lid);
        let mask = self.data_subband(lid);
        ies.extend_from_slice(&build_eht_caps_ie(self.link_bw_mhz(lid), self.max_mcs(lid, false), self.advertised_pad_us(lid)));
        ies.extend_from_slice(&build_eht_operation_ie(self.link_bw_code(lid), ccfs0, ccfs1, mask));
        if include_uhr {
            ies.extend_from_slice(&build_uhr_caps_ie(mask, self.tx_backoff_db, self.bss_color, self.npca_en, self.obss_pd_en));
        }
    }

    fn common_ies(&self, include_tim: bool, link_id: u8, include_per_sta: bool, for_beacon: bool) -> Vec<u8> {
        let is_2g4 = self.link_band(link_id) == RadioBand::Ghz2;
        let ch = self.link_channels(link_id).0;
        let (rates, ext_rates): (&[u8], &[u8]) = if self.dsss_rates && is_2g4 {
            (&DSSS_SUPPORTED_RATES, &DSSS_EXTENDED_RATES)
        } else {
            (&DEFAULT_SUPPORTED_RATES, &[])
        };
        let mut ies = Vec::new();
        ies.extend_from_slice(&ie(0, if for_beacon && self.hidden_ssid { &[] } else { &self.ssid }));
        ies.extend_from_slice(&ie(1, rates));
        if is_2g4 {
            ies.extend_from_slice(&ie(3, &[ch]));
        }
        if include_tim {
            let mut aids = Vec::new();
            for (sta, q) in &self.ps_queues {
                if q.iter().any(|f| f.link_id == link_id || !self.dual_band) {
                    if let Some(&aid) = self.stations.get(sta) {
                        aids.push(aid);
                    }
                }
            }
            for (&(sta, _tid), win) in &self.ba_tx_window {
                if win.has_queued_data()
                    && (self.is_sta_link_sleeping(sta, link_id) || self.is_sta_all_links_sleeping(sta))
                    && self
                        .station_links
                        .get(&sta)
                        .map(|s| s.contains(&link_id))
                        .unwrap_or(false)
                {
                    if let Some(&aid) = self.stations.get(&sta) {
                        aids.push(aid);
                    }
                }
            }
            for qf in &self.ordinary_tx_q[(link_id as usize).min(1)] {
                if let Some(sta) = qf.sta_key {
                    if self.is_sta_link_sleeping(sta, link_id) {
                        if let Some(&aid) = self.stations.get(&sta) {
                            aids.push(aid);
                        }
                    }
                }
            }
            // Wake any sleeping link of a dual-link MLO STA while active DL traffic is flowing
            // (in PL data plane or post-flush SW fallback on the partner link) so Link 0 cannot
            // stay deadlocked in PM=1 while SW traffic drains on Link 1.
            if matches!(self.mlo_policy, MloPolicy::Stripe | MloPolicy::Steer | MloPolicy::Dup) {
                // !HEURISTIC!: 2 s active-DL TIM window keeps waking a sleeping MLO link while
                // traffic flows, returning to TIM=0 once idle so battery power-save is preserved.
                const MLO_ACTIVE_DL_TIM_NS: u64 = 2_000_000_000;
                let now_ns = self.now_ns();
                for (&sta, &aid) in &self.stations {
                    if self.has_both_links(&sta) && self.is_sta_link_sleeping(sta, link_id) {
                        let active_pl = self.fastpath.sta_slot(&sta).is_some_and(|s| {
                            self.fastpath.sta_slots[usize::from(s)].as_ref().is_some_and(|e| !e.flushing)
                                && self.fastpath.flows.iter().flatten().any(|f| f.sta_slot == s)
                        });
                        let recent_dl = self.sta_meta.get(&sta).is_some_and(|m| {
                            m.last_l0_tx_ns.max(m.last_l1_tx_ns)
                                .is_some_and(|t| now_ns.saturating_sub(t) < MLO_ACTIVE_DL_TIM_NS)
                        });
                        if active_pl || recent_dl {
                            aids.push(aid);
                        }
                    }
                }
            }
            for ent in self.fastpath.sta_slots.iter().flatten().filter(|e| !e.flushing) {
                if !self.fastpath.flows.iter().flatten().any(|f| f.sta_slot == ent.slot_idx) {
                    continue;
                }
                // In non-DUP dual-link STR PL, wake either link via its own Beacon TIM whenever it
                // enters autonomous Doze (zero BAs in the latest 100 ms poll).
                let str_silent_wake = ent.has_link1()
                    && !ent.link1_is_dup()
                    && (ent.stats.ba_links & (1 << link_id)) == 0;
                let primary_sleep_wake = ent.link_id == link_id
                    && self.is_sta_link_sleeping(ent.sta_key, link_id);
                let wake_l0 = link_id == 0 && (primary_sleep_wake || str_silent_wake);
                // In PL UHR-DUP, wake an autonomous-Doze Link 1 via TIM once sustained zero-BA
                // timeouts reach `FP_BA_STALL_TIMEOUTS` (real Link 0 fade, ~400 ms ahead of
                // BA-stall flush), never on transient OBSS timeouts during healthy 0 dB traffic.
                let dup_fade_wake = self.mlo_policy == MloPolicy::Dup
                    && ent.ba_timeouts >= timing::FP_BA_STALL_TIMEOUTS;
                let wake_l1 = link_id == 1
                    && (primary_sleep_wake
                        || (matches!(self.mlo_policy, MloPolicy::Stripe | MloPolicy::Dup | MloPolicy::Steer)
                            && self.has_both_links(&ent.sta_key)
                            && (dup_fade_wake || str_silent_wake)));
                if wake_l0 || wake_l1 {
                    if let Some(&aid) = self.stations.get(&ent.sta_key) {
                        aids.push(aid);
                    }
                }
            }
            aids.sort_unstable();
            aids.dedup();
            ies.extend_from_slice(&build_tim_ie(&aids));
        }
        if !is_2g4 {
            let n_ch = (self.link_bw_mhz(link_id) / 20) as u8;
            ies.extend_from_slice(&ie(7, &[b'U', b'S', b' ', ch, n_ch, 20]));
        } else {
            ies.extend_from_slice(&ie(7, &[b'U', b'S', b' ', 1, 11, 20]));
            if self.include_erp {
                ies.extend_from_slice(&ie(EID_ERP, &[0]));
            }
        }
        if !ext_rates.is_empty() {
            ies.extend_from_slice(&ie(EID_EXT_RATES, ext_rates));
        }
        if self.sec.enabled() {
            ies.extend_from_slice(&self.sec.rsn_ie);
            ies.extend_from_slice(&self.sec.rsnx_ie);
        }
        self.append_link_ies(&mut ies, link_id);
        if self.dual_band {
            let partner_id = if link_id == 0 { 1 } else { 0 };
            let partner_ch = self.link_channels(partner_id).0;
            ies.extend_from_slice(&build_rnr_ie(link_id, self.link_bssid(partner_id), partner_ch, self.link_band(partner_id), &self.ssid));
            let partner_ies = if include_per_sta {
                self.build_partner_profile_ies(partner_id)
            } else {
                Vec::new()
            };
            let bi_tu = beacon_interval_ms_to_tu(self.beacon_interval_ms);
            ies.extend_from_slice(&build_basic_ml_ie(
                self.ap_mld_mac, link_id, self.dual_band, include_per_sta, false, false,
                self.sec.capability_info(0x0401), bi_tu, self.link_bssid(partner_id), &partner_ies,
            ));
            ies.extend_from_slice(&build_tid_to_link_ie(self.mlo_mode_name(), self.dual_band));
        }
        self.append_eht_ies(&mut ies, link_id, true);
        if for_beacon {
            if let Some(ref csa) = self.pending_csa[(link_id as usize).min(1)] {
                if csa.remaining_beacons > 0 {
                    // IEEE 802.11 §11.8.8 Channel Switch Announcement IE (ID 37, mode=1 quiet TX)
                    ies.extend_from_slice(&build_csa_ie(1, csa.to_channel, csa.remaining_beacons));
                    if csa.to_bw_mhz >= 40 {
                        if let Some((plan, nbw, _)) = csa.plan_5g {
                            ies.extend_from_slice(&build_wide_bw_cs_ie(nbw, plan.ccfs0, plan.ccfs1));
                        } else if let Some(plan) = csa.plan_l1 {
                            ies.extend_from_slice(&build_wide_bw_cs_ie(plan.bw_mhz, plan.center_ch, 0));
                        }
                    }
                }
            }
        }
        ies
    }

    fn build_partner_profile_ies(&self, partner_id: u8) -> Vec<u8> {
        let mut p = ie(1, &DEFAULT_SUPPORTED_RATES);
        self.append_link_ies(&mut p, partner_id);
        self.append_eht_ies(&mut p, partner_id, false);
        p
    }

    pub fn build_beacon(&mut self, link_id: u8) -> Vec<u8> {
        let bssid = self.link_bssid(link_id);
        let sc = self.next_seq_ctrl();
        let tsf_us = self.now_ns() / 1000;
        let bi = beacon_interval_ms_to_tu(self.beacon_interval_ms);
        let cap = self.sec.capability_info(0x0401);
        let mut out = build_mgmt_hdr(0x0080, 0, &BROADCAST_MAC, &bssid, &bssid, sc).to_vec();
        out.extend_from_slice(&tsf_us.to_le_bytes());
        out.extend_from_slice(&bi.to_le_bytes());
        out.extend_from_slice(&cap.to_le_bytes());
        out.extend_from_slice(&self.common_ies(true, link_id, false, true));
        out
    }

    pub fn build_probe_resp(&mut self, sta_mac: [u8; 6], link_id: u8) -> Vec<u8> {
        let bssid = self.link_bssid(link_id);
        let sc = self.next_seq_ctrl();
        let tsf_us = self.now_ns() / 1000;
        let bi = beacon_interval_ms_to_tu(self.beacon_interval_ms);
        let cap = self.sec.capability_info(0x0401);
        let mut out = build_mgmt_hdr(0x0050, 314, &sta_mac, &bssid, &bssid, sc).to_vec();
        out.extend_from_slice(&tsf_us.to_le_bytes());
        out.extend_from_slice(&bi.to_le_bytes());
        out.extend_from_slice(&cap.to_le_bytes());
        out.extend_from_slice(&self.common_ies(false, link_id, true, false));
        out
    }

    pub fn build_auth_resp(&mut self, sta_mac: [u8; 6], link_id: u8, alg: u16, seq: u16, status: u16, extra: &[u8]) -> Vec<u8> {
        let bssid = self.link_bssid(link_id);
        let sc = self.next_seq_ctrl();
        let mut out = build_mgmt_hdr(0x00B0, 314, &sta_mac, &bssid, &bssid, sc).to_vec();
        out.extend_from_slice(&alg.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(extra);
        out
    }

    pub fn build_assoc_resp(&mut self, sta_mac: [u8; 6], reassoc: bool, link_id: u8, status: u16) -> Vec<u8> {
        let aid = if status == STATUS_SUCCESS {
            if let Some(&existing) = self.stations.get(&sta_mac) {
                existing
            } else {
                let a = self.next_aid;
                self.next_aid = (self.next_aid % 2000) + 1;
                self.stations.insert(sta_mac, a);
                a
            }
        } else {
            0
        };
        let bssid = self.link_bssid(link_id);
        let sc = self.next_seq_ctrl();
        let fc = if reassoc { 0x0030 } else { 0x0010 };
        let mut out = build_mgmt_hdr(fc, 314, &sta_mac, &bssid, &bssid, sc).to_vec();
        out.extend_from_slice(&self.sec.capability_info(0x0401).to_le_bytes());
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(&(if aid > 0 { 0xC000 | aid } else { 0 }).to_le_bytes());
        out.extend_from_slice(&ie(1, &DEFAULT_SUPPORTED_RATES));
        if self.sec.enabled() {
            out.extend_from_slice(&self.sec.rsn_ie);
            out.extend_from_slice(&self.sec.rsnx_ie);
        }
        self.append_link_ies(&mut out, link_id);
        if self.dual_band {
            let partner_id = if link_id == 0 { 1 } else { 0 };
            let partner_ies = self.build_partner_profile_ies(partner_id);
            let bi_tu = beacon_interval_ms_to_tu(self.beacon_interval_ms);
            out.extend_from_slice(&build_basic_ml_ie(
                self.ap_mld_mac, link_id, true, true, true, false,
                self.sec.capability_info(0x0401), bi_tu, self.link_bssid(partner_id), &partner_ies,
            ));
            out.extend_from_slice(&build_tid_to_link_ie(self.mlo_mode_name(), true));
        }
        self.append_eht_ies(&mut out, link_id, true);
        out
    }

    pub fn send_beacon(&mut self, hal: &mut dyn RadioHal, link_id: u8) {
        let lid = if link_id == 1 { 1 } else { 0 };
        if self.acs.scanning || !self.link_enabled[lid as usize] {
            return;
        }
        let frame = self.build_beacon(lid);
        let meta = self.mgmt_meta(lid, false);
        if self.tx(hal, &frame, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() }).is_err() {
            return;
        }
        self.stats.beacons += 1;
        // Decrement active IEEE 802.11 §11.8.8 CSA countdown after transmitting each CSA beacon
        let mut ready_msg: Option<String> = None;
        if let Some(ref mut csa) = self.pending_csa[lid as usize] {
            if csa.remaining_beacons > 0 {
                csa.remaining_beacons -= 1;
                if csa.remaining_beacons == 0 {
                    csa.ready_to_hop = true;
                    ready_msg = Some(format!(
                        "CSA countdown complete on Link {lid}: hopping Ch {} -> Ch {} ({} MHz)",
                        csa.from_channel, csa.to_channel, csa.to_bw_mhz
                    ));
                }
            }
        }
        if let Some(msg) = ready_msg {
            self.log("INFO", "acs", msg);
        }
    }

    pub fn arm_csa_switch_5g(
        &mut self,
        plan: ChannelPlan5g,
        nbw: u16,
        bwc: u8,
        rfdc_patch: RfdcLinkPatch,
        reason: String,
        bss_color_after: Option<u8>,
    ) {
        let from_ch = self.primary_ch;
        self.pending_csa[0] = Some(PendingCsaSwitch {
            link_id: 0,
            from_channel: from_ch,
            to_channel: plan.primary_ch,
            to_bw_mhz: nbw,
            plan_5g: Some((plan, nbw, bwc)),
            plan_l1: None,
            rfdc_patch,
            remaining_beacons: DEFAULT_CSA_BEACON_COUNT,
            total_beacons: DEFAULT_CSA_BEACON_COUNT,
            reason: reason.clone(),
            ready_to_hop: false,
            bss_color_after,
        });
        self.log(
            "INFO",
            "acs",
            format!(
                "Armed 5 GHz CSA ({DEFAULT_CSA_BEACON_COUNT} beacons): Ch {from_ch} -> Ch {} ({nbw} MHz, {reason})",
                plan.primary_ch
            ),
        );
    }

    pub fn arm_csa_switch_2g(&mut self, new_ch: u8, rfdc_patch: RfdcLinkPatch, reason: String) {
        let plan = Link1Plan::resolve(RadioBand::Ghz2, new_ch, 20).unwrap();
        self.arm_csa_link1(plan, rfdc_patch, reason);
    }

    fn arm_csa_link1(&mut self, plan: Link1Plan, rfdc_patch: RfdcLinkPatch, reason: String) {
        let from_ch = self.link1_channel;
        let new_ch = plan.primary_ch;
        self.pending_csa[1] = Some(PendingCsaSwitch {
            link_id: 1,
            from_channel: from_ch,
            to_channel: new_ch,
            to_bw_mhz: plan.bw_mhz,
            plan_5g: None,
            plan_l1: Some(plan),
            rfdc_patch,
            remaining_beacons: DEFAULT_CSA_BEACON_COUNT,
            total_beacons: DEFAULT_CSA_BEACON_COUNT,
            reason: reason.clone(),
            ready_to_hop: false,
            bss_color_after: None,
        });
        self.log(
            "INFO",
            "acs",
            format!(
                "Armed Link 1 CSA ({DEFAULT_CSA_BEACON_COUNT} beacons): Ch {from_ch} -> Ch {new_ch} ({reason})"
            ),
        );
    }

    pub fn take_ready_csa_hops(&mut self) -> (Option<PendingCsaSwitch>, Option<PendingCsaSwitch>) {
        let h0 = if self.pending_csa[0].as_ref().map(|c| c.ready_to_hop).unwrap_or(false) {
            self.pending_csa[0].take()
        } else {
            None
        };
        let h1 = if self.pending_csa[1].as_ref().map(|c| c.ready_to_hop).unwrap_or(false) {
            self.pending_csa[1].take()
        } else {
            None
        };
        (h0, h1)
    }

    pub fn csa_status_list(&self) -> Vec<CsaLinkStatus> {
        self.pending_csa
            .iter()
            .filter_map(|c| c.as_ref().map(PendingCsaSwitch::to_status))
            .collect()
    }

    pub fn get_acs_json(&self) -> serde_json::Value {
        serde_json::json!({
            "scanning": self.acs.scanning,
            "auto_channel": {
                "link0": self.auto_channel[0],
                "link1": self.auto_channel[1],
            },
            "allow_dfs": self.allow_dfs,
            "active": {
                "link0_channel": self.primary_ch,
                "link0_center_channel": self.rfdc_center_ch,
                "link0_bw_mhz": self.bw_mhz,
                "link1_channel": self.link1_channel,
                "link1_band": self.link1_band,
                "link1_bw_mhz": self.link1_bw_mhz,
                "link1_center_channel": self.link1_center_ch,
                "bss_color": self.bss_color,
            },
            "csa": self.csa_status_list(),
            "health": self.acs.health.summary(),
            "last_report": self.acs.last_report,
        })
    }

    fn sync_sec_stats(&mut self) {
        self.stats.rx_mic_fail = self.sec.stats.mic_fail;
        self.stats.rx_replay = self.sec.stats.replay_drop;
        self.stats.rx_unauth_drop = self.sec.stats.unauth_drop;
        self.stats.rx_radio_keyed_encrypted = self.sec.stats.radio_keyed_encrypted;
    }

    /// Auto-detect PL `v11` capabilities (`PHY_CAP_CRYPTO_V11`, `PHY_CAP_FASTPATH_V11`,
    /// `PHY_CAP_PSDU_64K`) from the HAL once attached (safe no-op on `v10d` bitstreams).
    pub fn sync_hw_capabilities(&mut self, hal: &dyn RadioHal) {
        // Without the radio's mark nothing it decrypted can be told from a plaintext frame from
        // the air, so the engine runs only on a radio that marks.
        self.rx_verified = hal.has_rx_verified();
        // A mark the busy bit can set admits plaintext as verified: the engine stays off without
        // the radio's word that it cannot (Build 2d and older), whatever the configuration says.
        let mark_trusted = hal.has_rx_mark_ignores_busy();
        self.hw_crypto_cap = hal.has_hw_crypto() && self.rx_verified && mark_trusted;
        self.hw_crypto_v11 = hal.has_hw_crypto_v11();
        self.hw_crypto_pn_sn = hal.has_crypto_pn_sn();
        self.hw_crypto = self.hw_crypto_mode.resolve(self.hw_crypto_cap, self.hw_crypto_pn_sn);
        self.fastpath.cap_fastpath_v11 = hal.has_hw_fastpath();
        let caps = [(hal.has_hw_crypto(), "crypto engine"), (self.rx_verified, "receive mark (rx_verified)"), (mark_trusted, "receive mark ignores the busy bit (phy_status bit 15)"), (self.hw_crypto_v11, "key slots (crypto_v11)"), (self.hw_crypto_pn_sn, "packet numbers (crypto_pn_sn)"), (self.fastpath.cap_fastpath_v11, "direct path")];
        self.hw_crypto_missing = caps.iter().filter(|c| !c.0).map(|c| c.1).collect();
        if !mark_trusted && self.hw_crypto_mode != HwCryptoOffload::Off {
            self.log("WARN", "crypto", format!(
                "hardware crypto stays off (security.hw_crypto_offload is {}): the radio does not report phy_status bit 15, so its receive mark may come from the busy bit",
                serde_json::json!(self.hw_crypto_mode)
            ));
        }
        if let Some(why) = self.wpa3_wan_through_processor() {
            self.log("WARN", "crypto", format!("protected (WPA2/WPA3) data on the 100GbE port goes through the processor: {why}"));
        }
        self.fastpath.agg_limit = hal.phy_abi_rev().filter(|&r| r < 2).map(|_| FP_AGG_MAX_ABI_REV1);
        self.fastpath.agg_wait_us = if hal.phy_abi_rev().is_some_and(|r| r >= 2) { FP_AGG_WAIT_US } else { FP_AGG_WAIT_US_ABI_REV1 };
        self.fastpath.cap_link1 = hal.phy_abi_rev().is_some_and(|r| r >= 3);
        if let Some(lim) = self.fastpath.agg_limit.filter(|&l| self.max_ampdu_bytes > l && self.fastpath.config_enabled) {
            self.log("WARN", "fastpath", format!("max_ampdu_bytes {}: fast-path slots on this radio (ABI rev 1) are held at {lim} B; larger aggregates stalled its transmit path", self.max_ampdu_bytes));
        }
        self.fastpath.cap_psdu_64k = hal.has_psdu_64k();
        self.max_ampdu_bytes = self.max_ampdu_bytes.min(self.max_agg_l0());
    }

    /// The longest Link 0 PSDU software sends.
    #[inline]
    pub fn max_pl_psdu_l0(&self) -> usize {
        self.op_set_tx_cap(if self.fastpath.cap_psdu_64k { MAX_PL_PSDU_BYTES_64K } else { MAX_PL_PSDU_BYTES })
    }

    /// The longest Link 0 A-MPDU of any path: the fast path's until its reply says it takes no long ones.
    fn max_agg_l0(&self) -> usize {
        if self.fastpath.cap_psdu_64k && self.fastpath.config_enabled && self.fastpath.cap_long_ampdu != Some(false) {
            self.op_set_tx_cap(self.fastpath.long_ampdu_mpdus() * (FP_MAX_AMPDU_BYTES / FP_MAX_AGG_MPDUS))
        } else {
            self.max_pl_psdu_l0()
        }
    }

    fn op_set_tx_cap(&self, pl: usize) -> usize {
        self.op_set.as_ref().map_or(pl, |t| pl.min(t.limits.tx_max_ampdu_bytes).min(t.limits.tx_max_psdu_bytes))
    }

    /// The station's advertised A-MPDU length limit; none recorded (no association seen) leaves the radio's limits.
    fn sta_ampdu_cap(&self, sta: &[u8; 6]) -> usize {
        self.sta_max_ampdu.get(sta).copied().unwrap_or(usize::MAX)
    }

    /// The operating set's Link 0 aggregate bound at `mcs` against the radio's narrowing.
    fn narrowing_agg_cap(&self, link_id: u8, mcs: u8) -> usize {
        self.op_set.as_ref().map_or(usize::MAX, |t| t.narrowing_agg_cap(link_id, mcs))
    }

    /// HT length is 2^(13 + exponent) - 1 (exponent 0..=3 -> 8,191..65,535 B).
    /// Without a verified table use the minimum.
    fn ht_ampdu_exp(&self) -> u8 {
        let verified = self.op_set.as_ref().map_or(8191, |t| t.limits.rx_max_ampdu_bytes);
        let limit = self.rx_max_ampdu_bytes.min(verified);
        (0..=3).rev().find(|&e| (1usize << (13 + e)) - 1 <= limit).unwrap()
    }

    pub fn advertised_rx_max_ampdu_bytes(&self) -> usize {
        (1usize << (13 + self.ht_ampdu_exp())) - 1
    }

    #[inline]
    pub fn max_pl_psdu_for_link(&self, link_id: u8) -> usize {
        if link_id == 0 {
            self.max_pl_psdu_l0()
        } else {
            MAX_PL_PSDU_BYTES
        }
    }

    #[inline]
    pub fn sta_hw_crypto_slot(&self, sta_key: &[u8; 6]) -> Option<u8> {
        self.hw_crypto_slots
            .iter()
            .position(|s| *s == Some(HwKeySlot { owner: *sta_key, releasing_since: None }))
            .map(|i| i as u8)
    }

    fn alloc_hw_crypto_slot(&mut self, sta_key: [u8; 6]) -> Option<u8> {
        let i = self
            .hw_crypto_slots
            .iter()
            .position(|s| s.is_some_and(|k| k.owner == sta_key))
            .or_else(|| self.hw_crypto_slots.iter().position(Option::is_none))?;
        self.hw_crypto_slots[i] = Some(HwKeySlot { owner: sta_key, releasing_since: None });
        Some(i as u8)
    }

    /// Start the release of every active slot that `owner` matches (A4 rule).
    fn release_key_slots(&mut self, owner: impl Fn(&[u8; 6]) -> bool) {
        let now = self.now_ns();
        for k in self.hw_crypto_slots.iter_mut().chain(self.hw_gtk_slots.iter_mut()).flatten() {
            if owner(&k.owner) && k.releasing_since.is_none() {
                k.releasing_since = Some(now);
            }
        }
        self.refresh_ba_hw_crypto_overhead();
    }

    /// Clear each releasing slot `KEY_SLOT_DRAIN_NS` after its last user stopped (software
    /// release or fast-path flush reply, whichever is later).
    fn clear_drained_key_slots(&mut self, hal: &mut dyn RadioHal) {
        let now = self.now_ns();
        for (is_gtk, idx) in (0..CRYPTO_V11_MAX_STA_SLOTS).map(|i| (false, i)).chain([(true, 0), (true, 1)]) {
            let slot = if is_gtk { self.hw_gtk_slots[idx] } else { self.hw_crypto_slots[idx] };
            let Some(HwKeySlot { owner, releasing_since: Some(t) }) = slot else { continue };
            let drain = if self.hw_crypto_pn_sn { 0 } else { KEY_SLOT_DRAIN_NS };
            if self.fastpath.is_sta_slot_busy(&owner) || now < t + drain {
                continue;
            }
            let clr = CryptoKeyCmdV11 {
                cipher_id: CRYPTO_MODE_BYPASS,
                slot_idx: idx as u8,
                is_gtk,
                clear_slot: !is_gtk,
                ..Default::default()
            };
            let _ = hal.install_crypto_key_v11(&clr, &[]);
            if is_gtk { self.hw_gtk_slots[idx] = None } else { self.hw_crypto_slots[idx] = None }
        }
    }

    fn refresh_ba_hw_crypto_overhead(&mut self) {
        let oh = self.sec.overhead_bytes;
        let offload: Vec<[u8; 6]> = (self.sec.enabled() && self.hw_crypto && self.hw_crypto_v11)
            .then(|| self.hw_crypto_slots.iter().flatten().filter(|k| k.releasing_since.is_none()).map(|k| k.owner).collect())
            .unwrap_or_default();
        for (&(sta, _tid), win) in &mut self.ba_tx_window {
            win.hw_crypto_overhead = if offload.contains(&sta) { oh } else { 0 };
        }
    }

    fn install_v11_gtks(&mut self, hal: &mut dyn RadioHal) {
        if !self.sec.enabled() || !self.hw_crypto || !self.hw_crypto_v11 {
            return;
        }
        for lid in [0u8, 1u8] {
            if let Some(gtk) = self.sec.gtk.get(&lid).cloned() {
                let cid = if gtk.len() == 32 {
                    CRYPTO_MODE_GCMP256
                } else {
                    CRYPTO_MODE_CCMP128
                };
                let pn = *self.sec.gtk_pn.get(&lid).unwrap_or(&0);
                let cmd = CryptoKeyCmdV11 {
                    cipher_id: cid,
                    key_id: self.sec.gtk_id,
                    reset_pn: true,
                    rx_strip_fcs: true,
                    has_ext: false,
                    is_gtk: true,
                    pmf_en: false,
                    ampdu_en: false,
                    slot_idx: lid,
                    clear_slot: false,
                    tx_pn: pn,
                    ..Default::default()
                };
                if hal.install_crypto_key_v11(&cmd, &gtk).is_ok() {
                    self.hw_gtk_slots[lid as usize] = Some(HwKeySlot { owner: BROADCAST_MAC, releasing_since: None });
                }
            }
        }
    }

    fn install_v11_sta_slot(&mut self, hal: &mut dyn RadioHal, sta_key: [u8; 6]) -> Option<u8> {
        let (tk, key_id, tx_pn, is_mlo, sta_mld_mac) = {
            let st = self.sec.stas.get(&sta_key)?;
            if !st.authorized || (st.tk.len() != 16 && st.tk.len() != 32) {
                return None;
            }
            (st.tk.clone(), st.key_id, st.tx_pn, st.is_mlo, st.sta_mld_mac)
        };
        let slot_idx = self.alloc_hw_crypto_slot(sta_key)?;
        let cid = if tk.len() == 32 {
            CRYPTO_MODE_GCMP256
        } else {
            CRYPTO_MODE_CCMP128
        };
        let peer_l0 = self
            .sta_link_macs
            .get(&sta_key)
            .and_then(|m| m.get(&0))
            .copied()
            .unwrap_or(sta_key);
        let peer_l1 = self
            .sta_link_macs
            .get(&sta_key)
            .and_then(|m| m.get(&1))
            .copied()
            .unwrap_or([0; 6]);
        let cmd = CryptoKeyCmdV11 {
            cipher_id: cid,
            key_id,
            reset_pn: true, // a fresh key from the 4-way handshake: its numbers start here
            rx_strip_fcs: true,
            has_ext: true,
            is_gtk: false,
            // Keep rare PMF management frames encrypted in SW (Protected=1 passes through PL untouched)
            // so commercial STA `mgmt_use_link_aad` auto-detection works for both iPhone & OnePlus 13.
            pmf_en: false,
            ampdu_en: true,
            slot_idx,
            clear_slot: false,
            protected_net: None,
            tx_pn,
            peer_link0_mac: peer_l0,
            peer_mld_mac: if is_mlo { sta_mld_mac } else { [0; 6] },
            ap_mld_mac: if is_mlo { self.ap_mld_mac } else { [0; 6] },
            peer_link1_mac: peer_l1,
        };
        if hal.install_crypto_key_v11(&cmd, &tk).is_ok() {
            self.refresh_ba_hw_crypto_overhead();
            Some(slot_idx)
        } else {
            self.hw_crypto_slots[slot_idx as usize] = None;
            None
        }
    }

    /// Single-source eligibility gate for PL `f_crypto` (`v11` slots only).
    fn sta_hw_crypto_active(&self, da_key: &[u8; 6], is_mcast: bool, link_id: u8) -> bool {
        if !self.hw_crypto || !self.hw_crypto_v11 {
            return false;
        }
        if is_mcast {
            return self.hw_gtk_slots[(link_id as usize).min(1)].is_some_and(|g| g.releasing_since.is_none());
        }
        self.sta_hw_crypto_slot(da_key).is_some()
    }

    /// Start-up only (nothing relies on a slot yet): clear every PL key slot and number, then
    /// install the group keys. Running changes never reinstall a live key (see `apply_config_patch`).
    pub fn init_hw_crypto(&mut self, hal: &mut dyn RadioHal) {
        self.hw_crypto_v11 = hal.has_hw_crypto_v11();
        self.hw_crypto_slots = [None; CRYPTO_V11_MAX_STA_SLOTS];
        self.hw_gtk_slots = [None; 2];
        if hal.has_hw_crypto() {
            let _ = hal.install_crypto_key(CRYPTO_MODE_BYPASS, 0, &[], 0, true, false);
        }
        self.refresh_hw_network_crypto(hal);
    }

    /// Network-wide PL crypto state: the protection bit (fail closed in a protected network,
    /// also when software encrypts), and fresh group keys when the PL encrypts, otherwise a
    /// release of its group slots.
    fn refresh_hw_network_crypto(&mut self, hal: &mut dyn RadioHal) {
        if self.hw_crypto_pn_sn {
            let net = CryptoKeyCmdV11 { cipher_id: CRYPTO_MODE_BYPASS, protected_net: Some(self.sec.enabled()), ..Default::default() };
            let _ = hal.install_crypto_key_v11(&net, &[]);
        }
        if self.sec.enabled() && self.hw_crypto && self.hw_crypto_v11 {
            self.install_v11_gtks(hal);
        } else {
            self.release_key_slots(|o| *o == BROADCAST_MAC);
        }
        self.refresh_ba_hw_crypto_overhead();
    }

    /// Install the key of a station that just finished its 4-way handshake (PL v11 only; a key
    /// that starts in software stays there for its whole life).
    pub fn flush_pending_hw_key(&mut self, hal: &mut dyn RadioHal) {
        self.hw_crypto_v11 = hal.has_hw_crypto_v11();
        let Some(k) = self.sec.pending_hw_key.take() else { return };
        if !self.hw_crypto || !self.hw_crypto_v11 {
            return;
        }
        if self.hw_gtk_slots[0].is_none_or(|g| g.releasing_since.is_some()) {
            self.install_v11_gtks(hal);
        }
        if self.install_v11_sta_slot(hal, k.sta_mac).is_none() {
            self.log(
                "WARN",
                "sec",
                format!(
                    "All {} PL v11 f_crypto STA slots occupied; STA {} using accelerated SW AEAD",
                    CRYPTO_V11_MAX_STA_SLOTS,
                    fmt_mac(&k.sta_mac),
                ),
            );
        }
    }

    /// The one rule for the PL fast path: it may carry `sta_key` only with the 100GbE port as WAN
    /// (its only Ethernet side) and when the modem encrypts the STA's data frames (or the network
    /// is open), since the PL emits plain QoS Data and relies on the modem key slot.
    /// Why protected stations' 100GbE data goes through the processor; `None` when it does not
    /// (open network, another WAN port, or the engine and direct path both on).
    pub fn wpa3_wan_through_processor(&self) -> Option<String> {
        if !self.sec.enabled() || self.network_config.wan_port != "100g" {
            return None;
        }
        if !self.hw_crypto_missing.is_empty() {
            return Some(format!("the bitstream lacks {}", self.hw_crypto_missing.join(", ")));
        }
        if !self.hw_crypto {
            return Some(format!("security.hw_crypto_offload is {}", serde_json::json!(self.hw_crypto_mode)));
        }
        if !self.fastpath.config_enabled {
            return Some("mlo.hw_fastpath_offload is off".into());
        }
        (self.fastpath.cap_rx_verified == Some(false)).then(|| "the direct path reports no receive mark".into())
    }

    pub fn hw_crypto_json(&self) -> serde_json::Value {
        serde_json::json!({
            "engine_on": self.hw_crypto && self.hw_crypto_v11,
            "mode": self.hw_crypto_mode,
            "missing_capabilities": self.hw_crypto_missing,
            "protected_100g_through_processor": self.wpa3_wan_through_processor(),
        })
    }

    /// Connections are learned while the direct path is on with the 100GbE port as WAN; whether
    /// a station may be carried is decided (and counted) when its connection is installed.
    pub fn fastpath_learns(&self) -> bool {
        self.fastpath.active() && self.network_config.wan_port == "100g"
    }

    fn has_both_links(&self, sta: &[u8; 6]) -> bool {
        self.dual_band && self.sta_link_macs.get(sta).is_some_and(|m| m.contains_key(&0) && m.contains_key(&1))
    }

    /// Single-source primary link (`0` or `1`) on which PL `wifi8_fastpath` may carry `sta_key`
    /// (ignoring transient power-save sleep), or `None` if ineligible.
    fn fastpath_primary_link(&self, sta_key: &[u8; 6]) -> Option<u8> {
        if self.network_config.wan_port != "100g" {
            return None;
        }
        let l1_hw = self.fastpath.cap_link1 || self.fastpath.cap_mlo_dup == Some(true);
        let sta_has = |lid: u8| {
            (lid == 0 || l1_hw)
                && self.is_link_operational(lid)
                && self.station_links.get(sta_key).is_none_or(|s| s.is_empty() || s.contains(&lid))
        };
        let pin = self.sta_overrides.get(sta_key).and_then(StaOverride::pinned_link);
        let lid = if let Some(p) = pin {
            sta_has(p).then_some(p)?
        } else {
            match self.mlo_policy {
                MloPolicy::Link0 => sta_has(0).then_some(0)?,
                MloPolicy::Link1 => sta_has(1).then_some(1)?,
                MloPolicy::Steer | MloPolicy::Stripe => {
                    if sta_has(0) { 0 } else if sta_has(1) { 1 } else { return None; }
                }
                MloPolicy::Dup => {
                    if self.fastpath.cap_mlo_dup != Some(true) {
                        return None;
                    }
                    if sta_has(0) { 0 } else if sta_has(1) { 1 } else { return None; }
                }
            }
        };
        let crypto_ok = !self.sec.enabled()
            || (self.fastpath.cap_rx_verified == Some(true)
                && self.sta_hw_crypto_active(sta_key, false, lid));
        crypto_ok.then_some(lid)
    }

    fn fastpath_may_carry(&self, sta_key: &[u8; 6]) -> bool {
        self.fastpath_primary_link(sta_key)
            .is_some_and(|lid| !self.is_sta_link_sleeping(*sta_key, lid))
    }

    /// Keep an already-offloaded PL slot armed across brief transient PM=1 micro-sleeps
    /// while Beacon TIM wakes the sleeping link(s), avoiding destructive `FLUSH_STA` ring discard.
    /// Flushes immediately if the station's primary PL link changed (e.g. Link0 <-> Link1 switch).
    fn fastpath_keep_armed(&self, sta_key: &[u8; 6], now_ns: u64) -> bool {
        let Some(lid) = self.fastpath_primary_link(sta_key) else {
            return false;
        };
        let slot_opt = self.fastpath.sta_slot(sta_key);
        if let Some(ent) = slot_opt.and_then(|s| self.fastpath.sta_slots[usize::from(s)].as_ref()) {
            if ent.link_id != lid {
                return false;
            }
        }
        if !self.is_sta_link_sleeping(*sta_key, lid) {
            return true;
        }
        // !HEURISTIC!: 500 ms (~5 beacons) covers transient MLO Link-0 naps while Link 1 stays
        // awake; 250 ms (~2.5 beacons) absorbs brief PM=1 micro-sleeps on active flows while
        // Beacon TIM wakes the handset.
        const DUAL_LINK_L0_PS_GRACE_NS: u64 = 500_000_000;
        const ACTIVE_FLOW_PS_GRACE_NS: u64 = 250_000_000;
        let dual_active = lid == 0 && slot_opt.is_some_and(|s| {
            self.fastpath.sta_slots[usize::from(s)]
                .as_ref()
                .is_some_and(|e| e.has_link1())
        });
        let has_flows = slot_opt.is_some_and(|s| {
            self.fastpath.flows.iter().flatten().any(|f| f.sta_slot == s)
        });
        let sleep_ns = self
            .ps_sleeping_links
            .get(&(*sta_key, lid))
            .copied()
            .filter(|&t0| t0 > 0)
            .map(|t0| now_ns.saturating_sub(t0));
        if dual_active
            && !self.is_sta_link_sleeping(*sta_key, 1)
            && sleep_ns.is_some_and(|dt| dt < DUAL_LINK_L0_PS_GRACE_NS)
        {
            return true;
        }
        has_flows
            && sleep_ns.is_some_and(|dt| dt < ACTIVE_FLOW_PS_GRACE_NS)
            && (!dual_active
                || !self.is_sta_link_sleeping(*sta_key, 1)
                || self
                    .ps_sleeping_links
                    .get(&(*sta_key, 1))
                    .is_some_and(|&t1| t1 > 0 && now_ns.saturating_sub(t1) < ACTIVE_FLOW_PS_GRACE_NS))
    }

    /// Only a station otherwise ready for SET_STA may request a drain of software TID 0.
    fn fastpath_candidate(&self, hal: &dyn RadioHal, sta: [u8; 6]) -> Option<&BlockAckTxWindow> {
        // PL sends within a window of 64 or 256 and cannot enforce a smaller negotiated one.
        let win = self.ba_tx_window.get(&(sta, 0))?;
        (win.win_size >= 64
            && self.fastpath.active()
            && hal.has_hw_fastpath()
            && !self.fastpath.is_sta_slot_busy(&sta)
            && self.fastpath.has_slot_for(&sta)
            && self.fastpath.wan_l2_ready()
            && self.stations.contains_key(&sta)
            && self.fastpath_may_carry(&sta)
            && self.fastpath.ba_stall_hold_left_ns(&sta, self.now_ns()).is_none()).then_some(win)
    }

    /// Ordinary QoS frames may predate the BA agreement. Finish their ACKs too.
    fn draining_for_pl(&self, win: &BlockAckTxWindow) -> bool {
        win.has_queued_data()
            || self.ack_owner.iter().any(|a| matches!(a, Some(AckOwner::Ordinary(p)) if p.sta_arf == Some(win.sta) && p.fmt != FMT_NON_HT))
            || self.ordinary_tx_q.iter().flatten().any(|q| q.sta_key == Some(win.sta) && q.fmt != FMT_NON_HT)
    }

    /// Leave the next batch in the bounded TAP pool while the MAC catches up.
    /// RF RX, ACKs, timers and other queued transmissions continue on every turn.
    pub fn tap_batch_ready(&self, hal: &dyn RadioHal) -> bool {
        // !HEURISTIC!: the previous 128-frame FIFO limit is now a high-water mark.
        self.ordinary_tx_q.iter().enumerate().all(|(lid, q)| q.len() < 128 || self.next_ordinary(lid).is_none())
            && !self.fastpath.pending.iter().any(|&(_, sta, _)| {
                self.fastpath_candidate(hal, sta).is_some_and(|w| self.draining_for_pl(w))
            })
    }

    /// Effective EHT GI index for `sta_key`: on ABI rev >= 3 bitstreams, upgrade peers that omit
    /// optional 4x+0.8 us GI (bit 35) to mandatory IEEE 802.11be 2x EHT-LTF + 0.8 us GI (`gi_idx = 3`).
    fn effective_eht_gi(&self, hal: &dyn RadioHal, sta_key: &[u8; 6]) -> Option<u8> {
        let gi = *self.sta_eht_gi.get(sta_key)?;
        if gi == 1 && hal.phy_abi_rev().is_some_and(|r| r >= 3) { Some(3) } else { Some(gi) }
    }

    pub fn try_enable_fastpath_sta(&mut self, hal: &mut dyn RadioHal, sta_key: [u8; 6]) -> Option<u8> {
        if self.draining_for_pl(self.fastpath_candidate(hal, sta_key)?) {
            return None;
        }
        let lid = self.fastpath_primary_link(&sta_key)?;
        let cmd = self.fastpath_template(hal, sta_key, lid)?;
        let slot = self.fastpath.enable_sta(hal, sta_key, cmd).ok()?;
        let dual = lid == 0 && self.sync_fastpath_link1(hal, sta_key, slot);
        if dual {
            if let Some(l0_cmd) = self.fastpath_template(hal, sta_key, 0) {
                let _ = self.fastpath.maybe_update_sta_rate(hal, &sta_key, l0_cmd.rate());
            }
        }
        let eff_max = self.fastpath.sta_slots[usize::from(slot)]
            .as_ref()
            .map_or(cmd.max_agg_bytes, |e| e.last_rate.max_agg_bytes);
        let tag = if dual { "STR" } else if lid == 1 { "L1" } else { "L0" };
        self.log("INFO", "fastpath", format!(
            "Enabled PL Data Plane slot {slot} for {} ({tag} TID0 SSN={} MCS{} max={} B)",
            fmt_mac(&sta_key), cmd.ba_start_sn, cmd.rate().ctrl().mcs(), eff_max
        ));
        Some(slot)
    }

    /// Initial installation and live updates use the same link-specific rate and addresses.
    fn fastpath_template(&mut self, hal: &dyn RadioHal, sta_key: [u8; 6], lid: u8) -> Option<FpSetStaCmd> {
        let cap = self.max_mcs(lid, true);
        let forced = self.resolved_force_mcs(&sta_key, lid);
        let win = self.ba_tx_window.get_mut(&(sta_key, 0))?;
        let mcs = forced.unwrap_or_else(|| win.get_mcs(lid, cap));
        let bw = self.link_bw_code(lid);
        let fmt = self.wide_tx_fmt();
        let pl_cap = self.max_pl_psdu_for_link(lid).min(self.max_pl_psdu_l0());
        let aid = self.stations.get(&sta_key).copied();
        let tmpl = Wifi8Ctrl::try_pack_cap(
            1536,
            fmt,
            mcs,
            self.effective_eht_gi(hal, &sta_key)?,
            fmt == FMT_UHR_MU,
            self.bss_color,
            true,
            false,
            0x5D,
            0,
            bw,
            false,
            0,
            aid,
            pl_cap,
        )
        .ok()?;
        let limits = self.fastpath_agg_limits(&sta_key, lid, bw, mcs, tmpl.gi_idx());
        let ba_win_256 = self.fastpath.cap_long_ampdu == Some(true) && self.ba_tx_window.get(&(sta_key, 0)).is_some_and(|w| w.agreed >= 256);
        let ba_start_sn = *self.qos_seq.get(&(sta_key, 0)).unwrap_or(&0) & 0xFFF;
        let sta_link_mac = self
            .sta_link_macs
            .get(&sta_key)
            .and_then(|m| m.get(&lid))
            .copied()
            .unwrap_or(sta_key);
        let cmd = FpSetStaCmd {
            sta_slot: 0,
            enable: true,
            reset_sn: true,
            link_id: lid,
            tid: 0,
            ba_start_sn,
            // Asymmetric 4:1 dual-band UHR-DUP (80 + 20 MHz): give the faster Link 0 15-retry
            // headroom so a muted Link 0 cannot exhaust retries and drop queued MPDUs while the
            // slower Link 1 is still finishing the preceding 20 MHz A-MPDU burst on air.
            max_retries: if self.mlo_policy == MloPolicy::Dup { 15 } else { 7 },
            max_agg_mpdus: limits.mpdus,
            max_agg_bytes: limits.bytes,
            narrow_agg_bytes: limits.narrow_bytes,
            ba_win_256,
            agg_wait_us: self.fastpath.agg_wait_us,
            ba_timeout_us_div16: limits.ba_wait_field,
            tx_word0_tmpl: tmpl.word0,
            tx_word1_tmpl: tmpl.word1,
            mlo_meta_tmpl: self.link_data_meta(lid, None),
            sta_link_mac,
            ap_link_mac: self.link_bssid(lid),
            wan_mac: self.fastpath.wan_mac,
            gw_mac: self.fastpath.gw_mac,
            ap_wan_ipv4: self.fastpath.wan_ipv4,
            dur_id: 60,
            bar_rate_idx: 4,
            protected: self.sec.enabled(),
            q1024: self.fastpath.cap_q1024_ecn == Some(true) && self.stations.len() <= 1,
        };
        Some(cmd)
    }

    fn sync_fastpath_link1(&mut self, hal: &mut dyn RadioHal, sta: [u8; 6], slot: u8) -> bool {
        if !hal.phy_abi_rev().is_some_and(|rev| rev >= 3) {
            return false;
        }
        let now = self.now_ns();
        let dup_pl = self.mlo_policy == MloPolicy::Dup && self.fastpath.cap_mlo_dup == Some(true);
        // !HEURISTIC!: 500 ms (~5 beacons) Link-1 PM=1 grace mirrors `DUAL_LINK_L0_PS_GRACE_NS`
        // so brief handset Link-1 micro-sleeps do not yank `SET_LINK1` off/on and thrash Link 0
        // `max_agg_bytes` while Link-1 Beacon TIM wakes the handset.
        const DUAL_LINK_L1_PS_GRACE_NS: u64 = 500_000_000;
        let already_l1 = self.fastpath.sta_slots[usize::from(slot)]
            .as_ref()
            .is_some_and(|e| e.has_link1());
        let l1_awake_or_grace = !self.is_sta_link_sleeping(sta, 1)
            || (already_l1
                && self.ps_sleeping_links.get(&(sta, 1)).is_some_and(|&t1| {
                    t1 > 0 && now.saturating_sub(t1) < DUAL_LINK_L1_PS_GRACE_NS
                }));
        let eligible = self.has_both_links(&sta) && self.is_link_operational(1)
            && !self.eht_retry.contains_key(&(sta, 1))
            && self.sta_overrides.get(&sta).and_then(StaOverride::pinned_link).is_none()
            && l1_awake_or_grace && !self.sta_nonht_links.contains(&(sta, 1))
            && (self.mlo_policy == MloPolicy::Stripe
                || dup_pl
                || (self.mlo_policy == MloPolicy::Steer && self.is_link_dl_eligible(sta, 1, now, !already_l1)));
        let cmd = if eligible { self.fastpath_template(hal, sta, 1) } else { None };
        self.fastpath.set_link1(hal, slot, cmd, dup_pl)
    }

    /// PPDU airtime limit and SET_STA wait field. A zero field on newer
    /// radios covers the longest legal exchange.
    fn fastpath_ba_wait(&self) -> (f64, u8) {
        if self.fastpath.cap_ba_wait_longest == Some(true) {
            (MAX_EHT_PPDU_US, 0)
        } else {
            (FP_BA_WAIT_FIELD_MAX_US - FP_BA_EXCHANGE_TAIL_US, 255)
        }
    }

    /// In dual-link non-DUP STR, bound Link 0's PSDU bytes to at most `L0_PSDU_FIFO_DEPTH` (64 KiB)
    /// so `head` always clears `mlo_tx_dispatch` without PHY-rate HoL blocking of Link 1, and below
    /// 64 KiB match `(l0_fifo + b0_matched) / 2` to Link 1's burst airtime so pipelined `next` never
    /// stalls Link 1 either.
    fn fastpath_str_non_hol_psdu(&self, sta_key: &[u8; 6], bw: u8, mcs: u8, gi_idx: u8, radio: usize) -> usize {
        let l1_bw = self.link_bw_code(1);
        let l1_cap = self.max_mcs(1, true);
        let l1_mcs = self
            .resolved_force_mcs(sta_key, 1)
            .or_else(|| self.ba_tx_window.get(&(*sta_key, 0)).map(|w| w.peek_mcs(1, l1_cap)))
            .unwrap_or(l1_cap);
        let l1_psdu = self
            .max_pl_psdu_for_link(1)
            .min(self.max_ampdu_bytes)
            .min(self.sta_ampdu_cap(sta_key));
        let t1_us = eht_ppdu_duration_us(l1_psdu, l1_bw, l1_mcs, gi_idx);
        let l0_fifo = self.max_pl_psdu_l0();
        let b0_matched = max_eht_psdu_bytes_within(bw, mcs, gi_idx, t1_us, radio);
        let cap = if b0_matched <= l0_fifo {
            (l0_fifo + b0_matched) / 2
        } else {
            l0_fifo
        };
        cap.max(FP_MIN_AGG_BYTES)
    }

    /// True when Link 0 should size its PL A-MPDU for non-HoL dual-link STR alongside Link 1.
    fn fastpath_is_dual_str_l0(&self, sta_key: &[u8; 6]) -> bool {
        if self.mlo_policy == MloPolicy::Dup {
            return false;
        }
        if let Some(slot) = self.fastpath.sta_slot(sta_key) {
            return self.fastpath.sta_slots[usize::from(slot)]
                .as_ref()
                .is_some_and(|e| e.has_link1() && !e.link1_is_dup());
        }
        self.mlo_policy == MloPolicy::Stripe
            && self.has_both_links(sta_key)
            && self.is_link_operational(1)
            && !self.eht_retry.contains_key(&(*sta_key, 1))
            && self.sta_overrides.get(sta_key).and_then(StaOverride::pinned_link).is_none()
            && !self.is_sta_link_sleeping(*sta_key, 1)
            && !self.sta_nonht_links.contains(&(*sta_key, 1))
    }

    /// The armed slot's aggregate limits on `lid`, in the cleartext bytes the aggregator counts. With
    /// `FP_STAT_CAP_LONG_AMPDU` Link 0's narrowing bound applies only to a PPDU the radio refused at a narrowed width.
    fn fastpath_agg_limits(&self, sta_key: &[u8; 6], lid: u8, bw: u8, mcs: u8, gi_idx: u8) -> FpAggLimits {
        let (mut ppdu_us, ba_wait_field) = self.fastpath_ba_wait();
        let cap_long = self.fastpath.cap_long_ampdu == Some(true);
        // Longer than 65,532 bytes takes a descriptor with a STA-ID, and Link 1 holds a whole PSDU before it sends.
        let long = lid == 0 && cap_long && self.stations.contains_key(sta_key);
        let dual_str = long && self.fastpath_is_dual_str_l0(sta_key);
        // !HEURISTIC!: AQL-style 3.0 ms PPDU cap on single-link TCP flows keeps ACK clocking and
        // burst pipelining responsive (~78 KiB @ 80 MHz MCS 4, shrinking collision blast radius)
        // while preserving full 395 KiB / 256-MPDU bursts at 160 MHz high MCS and UDP-only traffic.
        const FP_SINGLE_LINK_TCP_PPDU_US: f64 = 3_000.0;
        if long && !dual_str && self.fastpath.slot_tcp_only(sta_key) {
            ppdu_us = ppdu_us.min(FP_SINGLE_LINK_TCP_PPDU_US);
        }
        let narrow = self.narrowing_agg_cap(lid, mcs);
        let (pl_cap, radio) = if long {
            (self.max_agg_l0(), crate::phy_abi::stream::MAX_TX_PSDU_BYTES)
        } else {
            let cap = self.max_pl_psdu_for_link(lid).min(self.max_pl_psdu_l0());
            (cap, cap.min(narrow).min(self.max_ampdu_bytes))
        };
        let mut on_air = max_eht_psdu_bytes_within(bw, mcs, gi_idx, ppdu_us, radio)
            .min(self.fastpath.agg_limit.unwrap_or(usize::MAX))
            .min(self.sta_ampdu_cap(sta_key));
        if dual_str {
            on_air = on_air.min(self.fastpath_str_non_hol_psdu(sta_key, bw, mcs, gi_idx, radio));
        }
        let mpdus = match (long, cap_long) {
            // !HEURISTIC!: MPDUs average 512 bytes or more, so a short PPDU's bytes are not all set aside for cipher.
            (true, _) => (on_air / 512).clamp(1, self.fastpath.long_ampdu_mpdus()),
            // Link 1 shares the station's count.
            (false, true) => self.fastpath.long_ampdu_mpdus(),
            (false, false) => 42,
        };
        // The radio adds an IV and MIC to each protected MPDU.
        let cipher = if self.sec.enabled() { mpdus * self.sec.overhead_bytes } else { 0 };
        let bytes = on_air.saturating_sub(cipher).min(self.max_ampdu_bytes).clamp(FP_MIN_AGG_BYTES, pl_cap);
        FpAggLimits {
            bytes: bytes as u32,
            narrow_bytes: if long && narrow < bytes + cipher {
                narrow.saturating_sub(cipher).clamp(FP_MIN_AGG_BYTES, usize::from(u16::MAX)) as u16
            } else {
                0
            },
            mpdus: mpdus as u16,
            ba_wait_field,
        }
    }

    /// Push live ARF MCS/BW/aggregate-size updates to PL `wifi8_fastpath` via `FP_OP_SET_STA_RATE`.
    pub fn sync_fastpath_sta_rate(&mut self, hal: &mut dyn RadioHal, sta_key: [u8; 6]) -> bool {
        let Some(slot) = self.fastpath.sta_slot(&sta_key) else { return false };
        if !hal.has_hw_fastpath() { return false; }
        let Some(lid) = self.fastpath.sta_slots[usize::from(slot)].as_ref().map(|e| e.link_id) else {
            return false;
        };
        let l1_changed = lid == 0 && self.sync_fastpath_link1(hal, sta_key, slot);
        if self.fastpath.sta_slot(&sta_key).is_none() {
            return l1_changed;
        }
        let Some(cmd) = self.fastpath_template(hal, sta_key, lid) else { return l1_changed };
        let rate = cmd.rate();
        let changed = self.fastpath.maybe_update_sta_rate(hal, &sta_key, rate);
        if changed {
            self.log("INFO", "fastpath", format!("PL fast path rate for {} (L{lid}): MCS{} max={} B", fmt_mac(&sta_key), rate.ctrl().mcs(), rate.max_agg_bytes));
        }
        l1_changed || changed
    }

    /// Process an incoming `ETH_DIR_FASTPATH_STAT = 6` reply from PL (`flushed = 1` re-anchors SW `TID 0` SN!).
    pub fn on_fastpath_stat(&mut self, hal: &mut dyn RadioHal, stat: FpStatReply) {
        let out = self.fastpath.on_stat_reply(hal, stat);
        if let Some(d) = out.traffic_delta {
            if d.link_id == 0 {
                self.stats.tx_packets_l0 += u64::from(d.dl_pkts);
                self.stats.tx_bytes_l0 += u64::from(d.dl_bytes);
                self.stats.rx_packets_l0 += u64::from(d.ul_pkts);
                self.stats.rx_bytes_l0 += u64::from(d.ul_bytes);
            } else {
                self.stats.tx_packets_l1 += u64::from(d.dl_pkts);
                self.stats.tx_bytes_l1 += u64::from(d.dl_bytes);
                self.stats.rx_packets_l1 += u64::from(d.ul_pkts);
                self.stats.rx_bytes_l1 += u64::from(d.ul_bytes);
            }
            let now_ns = self.now_ns();
            if let Some(meta) = self.sta_meta.get_mut(&d.sta_key) {
                meta.tx_packets += u64::from(d.dl_pkts);
                meta.tx_bytes += u64::from(d.dl_bytes);
                meta.rx_packets += u64::from(d.ul_pkts);
                meta.rx_bytes += u64::from(d.ul_bytes);
                meta.last_rx_ns = now_ns;
                if d.dl_pkts > 0 {
                    if d.link_id == 0 {
                        meta.last_l0_tx_ns = Some(now_ns);
                    } else {
                        meta.last_l1_tx_ns = Some(now_ns);
                    }
                }
            }
        }
        // PL owns these SNs, so only its matching BAs can refresh Steer liveness (and prove the link is awake).
        let stat_now_ns = self.now_ns();
        if let Some(ent) = self.fastpath.sta_slots.get(usize::from(stat.sta_slot)).and_then(Option::as_ref) {
            let sta_key = ent.sta_key;
            let active = stat.sta_en && !stat.flushed && !ent.flushing;
            for lid in 0..2 {
                if active && stat.ba_links & (1 << lid) != 0 {
                    self.sta_link_last_rx_ns.insert((sta_key, lid), stat_now_ns);
                    *self.sta_link_auth_rx.entry((sta_key, lid)).or_insert(0) += 1;
                    self.sta_link_tx_fail_streak.insert((sta_key, lid), 0);
                    // Only clear a sleep mark when it predates the prior poll interval (or is
                    // unstamped) so a BA from before PM=1 cannot erase a fresh sleep transition.
                    if self.ps_sleeping_links.get(&(sta_key, lid)).is_some_and(|&t0| {
                        t0 == 0 || stat_now_ns.saturating_sub(t0) >= timing::FP_RATE_POLL_NS
                    }) {
                        self.ps_sleeping_links.remove(&(sta_key, lid));
                    }
                }
            }
        }
        if let Some(ds) = out.dual_silence {
            let (sta_key, ba_links, timeouts, ba_rx, acked, lost) =
                (ds.sta_key, ds.ba_links, ds.timeouts, ds.ba_rx, ds.acked, ds.lost);
            let obs = [
                self.pl_ba_obs.remove(&(sta_key, 0)).unwrap_or((0, 0)),
                self.pl_ba_obs.remove(&(sta_key, 1)).unwrap_or((0, 0)),
            ];
            let has_obs = obs[0].0 > 0 || obs[1].0 > 0;
            // Dual-link STR rate maintenance using per-link `ba_links`, forwarded PS BA counts,
            // aggregate MPDU retx ratio, and timeout share:
            // - Revert any active upward probe on link silence, timeout spike, or high MPDU retx.
            // - Step down either awake link on 3 consecutive 100 ms polls (`300 ms`) of silence
            //   while the partner link delivers BAs, or on sustained severe timeouts / MPDU retx.
            // - On clean `ba_links == 3` polls with low retx, probe at most one link up at a time
            //   so probe attribution stays unambiguous.
            let caps = [self.max_mcs(0, true), self.max_mcs(1, true)];
            let unforced = [
                self.resolved_force_mcs(&sta_key, 0).is_none(),
                self.resolved_force_mcs(&sta_key, 1).is_none(),
            ];
            let awake = [
                !self.is_sta_link_sleeping(sta_key, 0),
                !self.is_sta_link_sleeping(sta_key, 1),
            ];
            let mut changed = false;
            if let Some(win) = self.ba_tx_window.get_mut(&(sta_key, 0)) {
                // !HEURISTIC!: `timeouts`/`ba_rx` and `lost` are summed across both links, while
                // `obs` carries per-link forwarded Compressed BlockAck `(frames, acked_mpdus)` counts
                // (immune to ingress UDP ring drops). Compare upward probes against the pre-probe
                // baseline so Link 1 climbs cleanly to its true NLOS ceiling (e.g., MCS 9) yet
                // immediately reverts over-rate probes (MCS 10..13) when timeouts or retx jump.
                let ba_acked = (obs[0].1 as usize).saturating_add(obs[1].1 as usize);
                let eff_acked = ba_acked.max(acked);
                let total_mpdus = eff_acked.saturating_add(lost);
                let to_permille = if ba_rx > 0 {
                    (u64::from(timeouts).saturating_mul(1000) / u64::from(ba_rx)).min(10_000) as u32
                } else {
                    10_000
                };
                let retx_permille = if total_mpdus > 0 {
                    ((lost as u64).saturating_mul(1000) / (total_mpdus as u64)).min(1000) as u32
                } else {
                    0
                };
                let severe_retx = lost >= 32 && retx_permille >= 500;
                let clean_retx_l0 = retx_permille <= 333;
                let high_to_l0 = timeouts >= 3 && to_permille >= 500;
                let severe_to = timeouts >= 6 && to_permille >= 1000;
                let probe_base = self.dual_probe_base.get(&sta_key).copied();
                let mut reverted = false;
                for lid in 0..2u8 {
                    let i = usize::from(lid);
                    if !unforced[i] {
                        continue;
                    }
                    let cur = win.get_mcs(lid, caps[i]);
                    let regressed = probe_base.is_some_and(|(b_to, b_retx, b_bas)| {
                        if lid == 1 && has_obs && b_bas >= 6 {
                            // !HEURISTIC!: judge Link 1 upward probes by Link 1's own forwarded BA
                            // delivery so Link 0's +/-150 permille NLOS variance cannot falsely
                            // revert healthy Link 1 probes and trap Link 1 at low MCS.
                            obs[1].0.saturating_mul(2) < b_bas
                                || (obs[1].0 < b_bas && timeouts >= 6 && to_permille > b_to.saturating_add(250))
                        } else {
                            (timeouts >= 4 && to_permille > b_to.saturating_add(120))
                                || (lost >= 16 && retx_permille > b_retx.saturating_add(100))
                                || (has_obs && b_bas >= 6 && obs[i].0.saturating_mul(2) < b_bas)
                        }
                    });
                    let bad = (ba_links & (1 << lid)) == 0
                        || regressed
                        || (lid == 0 && (high_to_l0 || severe_retx));
                    if win.ls(lid).is_some_and(|ls| ls.probing)
                        && bad
                        && win.ls_mut(lid).revert_dual_probe(cur)
                    {
                        self.dual_probe_base.remove(&sta_key);
                        changed = true;
                        reverted = true;
                    }
                }
                if !reverted {
                    let clean_l0 = ba_links == 3
                        && ba_rx >= 10
                        && clean_retx_l0
                        && to_permille <= 333;
                    // !HEURISTIC!: do not gate Link 1 upward probing on Link 0's NLOS retx floor;
                    // require active Link 1 BA delivery (`obs[1].0 >= 8`) and rely on `dual_probe_base`
                    // regression detection to revert over-rate Link 1 probes immediately.
                    let clean_l1 = ba_links == 3
                        && ba_rx >= 10
                        && (!has_obs || obs[1].0 >= 8);
                    if clean_l0 || clean_l1 {
                        // !HEURISTIC!: confirm active probes and probe at most one link upward per poll.
                        let any_probing = (0..2u8).any(|l| win.ls(l).is_some_and(|ls| ls.probing));
                        let mut probed = any_probing;
                        for lid in 0..2u8 {
                            let i = usize::from(lid);
                            if !(if lid == 0 { clean_l0 } else { clean_l1 }) {
                                continue;
                            }
                            let cur = win.get_mcs(lid, caps[i]);
                            let was_probing = win.ls(lid).is_some_and(|ls| ls.probing);
                            let allow = !probed && unforced[i] && awake[i];
                            if win.ls_mut(lid).note_dual_healthy(cur, caps[i], allow) {
                                self.dual_probe_base.insert(sta_key, (to_permille, retx_permille, obs[i].0));
                                changed = true;
                                probed = true;
                            } else if was_probing {
                                self.dual_probe_base.remove(&sta_key);
                            }
                        }
                    } else if ba_links == 3 && (severe_to || severe_retx) {
                        // !HEURISTIC!: across asymmetric 80+20 MHz links, raw `obs[1].0 < obs[0].0`
                        // is normal even at 0% Link 1 loss; only blame Link 1 when it is nearly silent
                        // (`<= 2` BAs vs `>= 10` on Link 0), never on Link 0's NLOS retx floor.
                        let l0_starved = has_obs && obs[0].0 <= 2 && obs[1].0 >= 10;
                        let l1_starved = has_obs && obs[1].0 <= 2 && obs[0].0 >= 10;
                        let target = if l0_starved {
                            (unforced[0] && awake[0] && win.get_mcs(0, caps[0]) > 0).then_some(0u8)
                        } else if l1_starved {
                            (unforced[1] && awake[1] && win.get_mcs(1, caps[1]) > 0).then_some(1u8)
                        } else if severe_to
                            && (!has_obs || obs[0].0 < 10)
                            && unforced[0]
                            && awake[0]
                            && win.get_mcs(0, caps[0]) > 0
                        {
                            Some(0u8)
                        } else {
                            None
                        };
                        if let Some(lid) = target {
                            let i = usize::from(lid);
                            let cur = win.get_mcs(lid, caps[i]);
                            win.ls_mut(lid).note_silence(cur, 1);
                            if win.peek_mcs(lid, caps[i]) != cur {
                                changed = true;
                            }
                        }
                    } else if ba_links == 0 && ba_rx == 0 && timeouts > 0 {
                        // Cold-start or dual-link fade where neither link delivers a BA: accumulate
                        // timeouts immediately in `note_silence` (mirroring single-link `out.rate`,
                        // including slow-start TCP polls with 1-2 timeouts) instead of stalling at
                        // undecodable MCS until the BA-stall watchdog trips.
                        for lid in 0..2u8 {
                            let i = usize::from(lid);
                            if unforced[i] && awake[i] {
                                let cur = win.get_mcs(lid, caps[i]);
                                win.ls_mut(lid).note_silence(cur, timeouts);
                                if win.peek_mcs(lid, caps[i]) != cur {
                                    changed = true;
                                }
                            }
                        }
                    } else {
                        for lid in 0..2u8 {
                            let i = usize::from(lid);
                            let peer_mask = 1u8 << (1 - lid);
                            if (ba_links & (1 << lid)) != 0 {
                                win.ls_mut(lid).reset_silence();
                            } else if (ba_links & peer_mask) != 0
                                && unforced[i]
                                && awake[i]
                                && timeouts >= 3
                                && u64::from(timeouts) * 4 >= u64::from(ba_rx)
                            {
                                // !HEURISTIC!: 3 consecutive 100 ms polls (300 ms > 102.4 ms Beacon TIM)
                                // with >=3 timeouts and >=20% timeout share while the partner link gets BAs
                                // and this awake link gets none indicates an undecodable MCS on `lid`.
                                let cur = win.get_mcs(lid, caps[i]);
                                win.ls_mut(lid).note_silence(cur, 1);
                                if win.peek_mcs(lid, caps[i]) != cur {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if changed {
                self.sync_fastpath_sta_rate(hal, sta_key);
            }
        }
        if let Some(s) = out.rate {
            self.pl_ba_obs.remove(&(s.sta_key, 0));
            self.pl_ba_obs.remove(&(s.sta_key, 1));
            self.dual_probe_base.remove(&s.sta_key);
            // The armed slot's delivery feeds the station's rate controller for its primary link (TID 0).
            // Run ARF before BA-stall eviction so a failed upward MCS probe steps back down in-place.
            let lid = s.link_id;
            let cap = self.max_mcs(lid, true);
            let (bw, mcs) = (s.ctrl.bw(), s.ctrl.mcs());
            let (_, field) = self.fastpath_ba_wait();
            // !HEURISTIC!: ABI rev 2 (`field == 0`) arms a 535.8 us post-TX-completion tail wait in PL (`src/fastpath.rs`,
            // `BA_TAIL_CC`), not the longest wait before it. Charging that one over-penalized post-TX BA timeouts by ~11x in ARF.
            const FP_BA_COMPLETION_TAIL_US: f64 = 536.0;
            let wait_us = if field == 0 { FP_BA_COMPLETION_TAIL_US } else { f64::from(field) * 16.0 };
            let burst_us = if s.bursts == 0 { 0.0 } else { eht_ppdu_duration_us((s.bytes / s.bursts) as usize, bw, mcs, s.ctrl.gi_idx()) };
            let link_sleeping = self.is_sta_link_sleeping(s.sta_key, lid);
            if let Some(win) = self.ba_tx_window.get_mut(&(s.sta_key, 0)).filter(|w| w.peek_mcs(lid, cap) == mcs) {
                // Ingest and retry deltas do not prove delivery when no BA
                // arrived. One poll can cover multiple unanswered bursts.
                if s.ba_rx == 0 {
                    if !link_sleeping {
                        win.ls_mut(lid).note_silence(mcs, s.timeouts);
                    }
                } else {
                    win.note_timeouts(lid, s.timeouts, s.ba_rx, burst_us as f32, wait_us as f32);
                    let sample = BurstArfSample {
                        tx_mcs: mcs,
                        tx_bw: bw,
                        is_small_cap: false,
                        acked: s.acked,
                        lost: s.lost,
                        from_ba: true,
                        bar_recovered_clean: false,
                    };
                    win.note_burst_outcome(lid, &sample, cap, false);
                }
            }
            self.sync_fastpath_sta_rate(hal, s.sta_key);
        }
        if let Some(sta) = out.stalled {
            if self.fastpath.commit_ba_stall_recovery(hal, sta) {
                let hold_ms = self.fastpath.ba_stall_hold_left_ns(&sta, self.fastpath.last_rate_poll_ns).unwrap_or(0) / 1_000_000;
                self.log("WARN", "fastpath", format!(
                    "BA stall recovery slot={} station={} dl_ba_timeout_cnt={} dl_ba_rx_cnt={}; on the processor path for {hold_ms} ms",
                    stat.sta_slot, fmt_mac(&sta), stat.dl_ba_timeout_cnt, stat.dl_ba_rx_cnt
                ));
                return;
            }
        }
        if let Some((sta_key, next_sn)) = out.flushed {
            self.pl_ba_obs.remove(&(sta_key, 0));
            self.pl_ba_obs.remove(&(sta_key, 1));
            self.dual_probe_base.remove(&sta_key);
            let next_sn = next_sn & 0xFFF;
            self.qos_seq.insert((sta_key, 0), next_sn);
            // PL consumed unseen UL sequence numbers while owning this station: re-anchor every
            // software UL RX BA reorder window so post-flush UL frames are never dropped as old dups.
            for (&(mac, _), sess) in self.ba_rx_sessions.iter_mut() {
                if mac == sta_key {
                    sess.rx_win.resync_after_pl_handoff();
                }
            }
            if out.restart_ba {
                // A disconnect while waiting for the flush already tore down the BA window.
                if self.ba_tx_window.contains_key(&(sta_key, 0)) {
                    self.restart_fastpath_ba(sta_key);
                }
            } else {
                if let Some(win) = self.ba_tx_window.get_mut(&(sta_key, 0)) {
                    win.win_start = next_sn;
                    // PL `FLUSH_STA` discards any un-acked MPDUs in `[win_start..next_sn)`;
                    // emit a Compressed BAR so the peer's RX BA reorder window advances to `next_sn`.
                    let bar_lid = [0u8, 1]
                        .into_iter()
                        .find(|&l| {
                            self.is_link_operational(l)
                                && self.station_links.get(&sta_key).is_some_and(|s| s.contains(&l))
                                && !self.is_sta_link_sleeping(sta_key, l)
                        })
                        .or_else(|| self.is_link_operational(0).then_some(0));
                    if let Some(lid) = bar_lid {
                        let bar_ra = self.sta_link_macs.get(&sta_key).and_then(|m| m.get(&lid)).copied().unwrap_or(sta_key);
                        let bar = build_bar(&bar_ra, &self.link_bssid(lid), 0, next_sn);
                        let meta = self.mgmt_meta(lid, true);
                        if self.tx(hal, &bar, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                            self.stats.bar_tx += 1;
                        }
                    }
                }
                self.log("INFO", "fastpath", format!(
                    "Flushed PL Data Plane slot {} for {} -> resynced SW TID0 next_sn={}",
                    stat.sta_slot, fmt_mac(&sta_key), next_sn
                ));
            }
            let now = self.now_ns();
            for k in self.hw_crypto_slots.iter_mut().flatten().filter(|k| k.owner == sta_key) {
                if k.releasing_since.is_some() {
                    k.releasing_since = Some(now); // the fast path stopped relying on it just now
                }
            }
        }
    }

    fn purge_ack_owner_for_sta(&mut self, sta: [u8; 6], tid_filter: Option<u8>, link_filter: Option<u8>) {
        for lid in 0..2usize {
            if link_filter.map(|f| usize::from(f) != lid).unwrap_or(false) {
                continue;
            }
            let drop_it = match &self.ack_owner[lid] {
                Some(AckOwner::Ordinary(a)) => tid_filter.is_none() && a.sta_arf == Some(sta),
                Some(AckOwner::SingleMpdu { sta: s, tid, .. }) => {
                    *s == sta && tid_filter.map(|t| t == *tid).unwrap_or(true)
                }
                None => false,
            };
            if drop_it {
                self.ack_owner[lid] = None;
            }
            if tid_filter.is_none() {
                self.ordinary_tx_q[lid].retain(|q| q.sta_key != Some(sta));
            }
        }
    }

    /// Restarts the station's sequence numbers, so nothing may keep using its current key or
    /// fast-path slot: flush the fast path and release the key slot (a new 4-way installs anew).
    fn clear_sta_ba_state(&mut self, hal: &mut dyn RadioHal, sta: [u8; 6]) {
        self.fastpath.flush_sta(hal, &sta);
        self.release_key_slots(|o| *o == sta);
        self.qos_seq.retain(|&(s, _), _| s != sta);
        self.ba_rx_sessions.retain(|&(s, _), _| s != sta);
        self.ba_tx_window.retain(|&(s, _), _| s != sta);
        self.addba_pending.retain(|&(s, _), _| s != sta);
        self.addba_backoff_until_ns.retain(|&(s, _), _| s != sta);
        self.eht_retry.retain(|&(s, _), _| s != sta);
        self.sta_nonht_links.retain(|&(s, _)| s != sta);
        self.sta_eht_ever_acked.retain(|&(s, _)| s != sta);
        self.sta_eht_arq_fails.retain(|&(s, _), _| s != sta);
        self.sta_nonht_arf.retain(|&(s, _), _| s != sta);
        self.purge_ack_owner_for_sta(sta, None, None);
    }

    fn remove_sta_all_state(&mut self, hal: &mut dyn RadioHal, sta_key: [u8; 6]) {
        self.stations.remove(&sta_key);
        self.sta_eht_gi.remove(&sta_key);
        self.sta_max_ampdu.remove(&sta_key);
        self.station_links.remove(&sta_key);
        self.sta_link_last_rx_ns.retain(|&(s, _), _| s != sta_key);
        self.sta_link_auth_rx.retain(|&(s, _), _| s != sta_key);
        self.sta_link_tx_fail_streak.retain(|&(s, _), _| s != sta_key);
        self.station_last_link.remove(&sta_key);
        if let Some(lmap) = self.sta_link_macs.remove(&sta_key) {
            for lmac in lmap.values() {
                self.link_mac_to_sta.remove(lmac);
            }
        }
        self.link_mac_to_sta.retain(|_, v| *v != sta_key);
        self.sta_last_seq.retain(|&(s, _), _| s != sta_key);
        self.ps_sleeping_links.retain(|&(s, _), _| s != sta_key);
        self.ps_queues.remove(&sta_key);
        self.eapol_pending.remove(&sta_key);
        self.sta_meta.remove(&sta_key);
        self.sta_overrides.remove(&sta_key);
        self.clear_sta_ba_state(hal, sta_key);
        self.fastpath.forget_sta(&sta_key);
        self.sec.remove_sta(&sta_key);
        hal.flush_dedup();
    }

    /// Single-source MLD detection across both WPA2/WPA3 (`sec.stas`) and Open (`sta_link_macs`) networks.
    #[inline]
    fn is_sta_mlo(&self, sta_key: [u8; 6]) -> bool {
        self.sec.stas.get(&sta_key).map(|s| s.is_mlo).unwrap_or(false)
            || self.sta_link_macs.get(&sta_key).map(|m| m.len() > 1).unwrap_or(false)
    }

    /// Retarget a queued MPDU (without FCS) to `new_link` (`P1-8`):
    /// - Rewrites OTA `Addr1` (STA link MAC) and `Addr2` (AP link BSSID) for `new_link`.
    /// - Returns `false` if the frame is protected (`Protected` bit set) for a non-MLO STA,
    ///   since non-MLO CCMP/GCMP AAD binds link-specific A1/A2 and changing them would break MIC!
    ///   (For MLO STAs, IEEE 802.11be AAD binds MLD addresses, so OTA A1/A2 rewrite stays valid.)
    fn retarget_mpdu_for_link(&self, sta_key: [u8; 6], mpdu: &mut [u8], new_link: u8) -> bool {
        if mpdu.len() < 16 {
            return false;
        }
        let is_protected = (mpdu[1] & 0x40) != 0;
        let is_mlo = self.is_sta_mlo(sta_key);
        if is_protected && !is_mlo {
            return false;
        }
        let da_ota = self
            .sta_link_macs
            .get(&sta_key)
            .and_then(|m| m.get(&new_link))
            .copied()
            .unwrap_or(sta_key);
        let bssid = self.link_bssid(new_link);
        mpdu[4..10].copy_from_slice(&da_ota);
        mpdu[10..16].copy_from_slice(&bssid);
        true
    }

    /// Single-source purge/migration of ALL queued & in-flight TX state on a disallowed or disabled
    /// link `lid` (`P1-8` / `P0-3b`): cancels active ARQ/BA/BAR state on `lid`, migrates eligible
    /// frames to `fallback_lid` with rewritten OTA A1/A2 (or drops safely if non-migratable),
    /// ensuring ZERO stale frames, retries, or BARs leak onto `lid` after disable or policy change!
    fn purge_link_tx_state(&mut self, lid: u8, fallback_lid: Option<u8>) {
        let idx = (lid as usize).min(1);
        let fb_op = fallback_lid.filter(|&other| self.is_link_operational(other));
        if let Some(owner) = self.ack_owner[idx].take() {
            if let AckOwner::Ordinary(arq) = owner {
                let mut migrated = false;
                if let (Some(other), Some(s)) = (fb_op, arq.sta_arf) {
                    let sta_ok = self.station_links.get(&s).map(|ls| ls.contains(&other)).unwrap_or(false);
                    if sta_ok && arq.fmt == FMT_NON_HT {
                        let mut mpdu = arq.payload.clone();
                        if self.retarget_mpdu_for_link(s, &mut mpdu, other) {
                            let meta = self.link_data_meta(other, Some(self.primary_subband(other)));
                            self.ordinary_tx_q[other as usize].push_back(QueuedOrdinaryFrame {
                                mpdu,
                                rate_idx: arq.rate_idx,
                                meta,
                                extra: arq.extra,
                                fmt: arq.fmt,
                                bw: arq.bw,
                                gi_idx: arq.gi_idx,
                                sta_id: arq.sta_id,
                                sta_key: Some(s),
                                arf_track: arq.arf_track,
                            });
                            migrated = true;
                        }
                    }
                }
                if !migrated {
                    self.stats.tx_unicast_dropped += 1;
                    self.stats.tx_retry_fail += 1;
                    if let Some(s) = arq.sta_arf {
                        if let Some(m) = self.sta_meta.get_mut(&s) {
                            m.tx_drops += 1;
                        }
                    }
                }
            }
        }
        let drained_q = std::mem::take(&mut self.ordinary_tx_q[idx]);
        for mut qf in drained_q {
            if let (Some(other), Some(s)) = (fb_op, qf.sta_key) {
                let sta_ok = self.station_links.get(&s).map(|ls| ls.contains(&other)).unwrap_or(false);
                if sta_ok && self.retarget_mpdu_for_link(s, &mut qf.mpdu, other) {
                    qf.meta = self.link_data_meta(other, Some(self.primary_subband(other)));
                    self.ordinary_tx_q[other as usize].push_back(qf);
                    continue;
                }
            }
            if let Some(s) = qf.sta_key {
                self.stats.tx_unicast_dropped += 1;
                self.stats.tx_retry_fail += 1;
                if let Some(m) = self.sta_meta.get_mut(&s) {
                    m.tx_drops += 1;
                }
            }
        }
        // Retarget or drop PS-buffered frames targeting `lid`
        let ps_keys: Vec<[u8; 6]> = self.ps_queues.keys().copied().collect();
        for sta in ps_keys {
            let Some(old_q) = self.ps_queues.remove(&sta) else { continue; };
            let mut new_q = VecDeque::with_capacity(old_q.len());
            for mut item in old_q {
                if item.link_id != lid {
                    new_q.push_back(item);
                    continue;
                }
                if let Some(other) = fb_op {
                    let sta_ok = self.station_links.get(&sta).map(|ls| ls.contains(&other)).unwrap_or(false);
                    if sta_ok && self.retarget_mpdu_for_link(sta, &mut item.mpdu, other) {
                        item.link_id = other;
                        item.meta = self.link_data_meta(other, Some(self.primary_subband(other)));
                        new_q.push_back(item);
                        continue;
                    }
                }
                self.stats.tx_unicast_dropped += 1;
                self.stats.tx_retry_fail += 1;
                if let Some(m) = self.sta_meta.get_mut(&sta) {
                    m.tx_drops += 1;
                }
            }
            if !new_q.is_empty() {
                self.ps_queues.insert(sta, new_q);
            }
        }
        // Management retries derive both the addresses and radio metadata from
        // the destination link at send time, even after a live migration.
        let migrate = |sta: &[u8; 6], link: &mut u8| {
            if *link != lid { return true; }
            let Some(other) = fb_op.filter(|l| self.station_links.get(sta).is_some_and(|ls| ls.contains(l))) else {
                return false;
            };
            *link = other;
            true
        };
        self.eapol_pending.retain(|sta, ep| migrate(sta, &mut ep.link_id));
        self.addba_pending.retain(|(sta, _), ap| migrate(sta, &mut ap.link_id));
        for ((sta, _), win) in &mut self.ba_tx_window {
            win.cancel_link(lid);
            migrate(sta, &mut win.link_id);
            win.stripe_credit = 0;
            if !self.link_enabled[idx] {
                if let Some(ls) = win.link_state.get_mut(&lid) {
                    // !HEURISTIC!: reacquire a restarted radio at MCS 0. Its
                    // previous rate may be undecodable even with good uplink RSSI.
                    *ls = Default::default();
                    ls.mcs = Some(0);
                }
            }
        }
        for (sta, last) in &mut self.station_last_link {
            migrate(sta, last);
        }
    }

    /// Apply complete control-plane link enable/disable lifecycle (symmetric for Link 0 and Link 1):
    /// updates `link_enabled`, `dual_band`, `sec.dual_band`, cancels disabled-link CSA/ARQ/BA/EAPOL/ADDBA,
    /// and steers dual-link stations onto the remaining operational link without burning retries.
    fn apply_link_enabled_state(&mut self, lid: u8, enabled: bool) {
        let idx = (lid as usize).min(1);
        self.link_enabled[idx] = enabled;
        self.dual_band = self.link_enabled[0] && self.link_enabled[1];
        self.sec.dual_band = self.dual_band;
        if !enabled {
            self.pending_csa[idx] = None;
            self.ps_sleeping_links.retain(|&(_, l), _| l != lid);
            self.purge_link_tx_state(lid, Some(lid ^ 1));
            // Preserve the MLD's shared SN space, key/PN and negotiated BA session.
            // Only observations from this radio's previous run are stale.
            self.sta_link_last_rx_ns.retain(|&(_, l), _| l != lid);
            self.sta_link_auth_rx.retain(|&(_, l), _| l != lid);
            self.sta_link_tx_fail_streak.retain(|&(_, l), _| l != lid);
            self.sta_eht_arq_fails.retain(|&(_, l), _| l != lid);
            self.sta_nonht_arf.retain(|&(_, l), _| l != lid);
            for meta in self.sta_meta.values_mut() {
                meta.rssi_dbm.remove(&lid.to_string());
                if lid == 0 { meta.last_l0_tx_ns = None; }
                else if lid == 1 { meta.last_l1_tx_ns = None; }
            }
        }
    }

    pub fn kick_station(&mut self, hal: &mut dyn RadioHal, sta_mac: [u8; 6], reason: u16) -> bool {
        let sta_key = self.link_mac_to_sta.get(&sta_mac).copied().unwrap_or(sta_mac);
        if !self.stations.contains_key(&sta_key) {
            return false;
        }
        let mut links: Vec<u8> = self
            .station_links
            .get(&sta_key)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_else(|| vec![*self.station_last_link.get(&sta_key).unwrap_or(&0)]);
        links.sort_unstable();
        for lid in links {
            if !self.is_link_operational(lid) {
                continue;
            }
            let da_ota = self
                .sta_link_macs
                .get(&sta_key)
                .and_then(|m| m.get(&lid))
                .copied()
                .unwrap_or(sta_key);
            let sc = self.next_seq_ctrl();
            let mut frame = build_deauth_frame(&da_ota, &self.link_bssid(lid), sc, reason, false);
            // PL `wifi8_crypto` bypasses all management (`ft == 0`) frames: ALWAYS apply SW PMF!
            frame = self.sec.encrypt_tx_mgmt(&frame, &sta_key, None);
            let meta = self.mgmt_meta(lid, true);
            let _ = self.tx(hal, &frame, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() });
        }
        self.remove_sta_all_state(hal, sta_key);
        self.log("WARN", "ap", format!("Kicked station {} (reason={reason})", fmt_mac(&sta_key)));
        true
    }

    pub fn set_station_override(
        &mut self,
        hal: &mut dyn RadioHal,
        sta_mac: [u8; 6],
        patch: &serde_json::Value,
    ) -> Result<StaOverride, String> {
        let sta_key = self.link_mac_to_sta.get(&sta_mac).copied().unwrap_or(sta_mac);
        if !self.stations.contains_key(&sta_key) {
            return Err(format!("station {} not connected", fmt_mac(&sta_mac)));
        }
        let obj = patch.as_object().ok_or("station override must be a JSON object")?;
        let mut ov = self.sta_overrides.get(&sta_key).cloned().unwrap_or_default();
        if let Some(pin) = obj.get("pin_link") {
            if pin.is_null() || pin.as_str() == Some("auto") || pin.as_str() == Some("") {
                ov.pin_link = serde_json::json!("auto");
            } else if let Some(n) = pin.as_u64().or_else(|| pin.as_str().and_then(|s| s.parse().ok())) {
                if n <= 1 {
                    let p = n as u8;
                    ov.pin_link = serde_json::json!(p);
                    self.station_last_link.insert(sta_key, p);
                    if let Some(win) = self.ba_tx_window.get_mut(&(sta_key, 0)) {
                        win.link_id = p;
                    }
                    if let Some(old_q) = self.ps_queues.remove(&sta_key) {
                        let mut new_q = VecDeque::with_capacity(old_q.len());
                        let new_meta = self.link_data_meta(p, Some(self.primary_subband(p)));
                        for mut item in old_q {
                            if item.link_id == p || self.retarget_mpdu_for_link(sta_key, &mut item.mpdu, p) {
                                item.link_id = p;
                                item.meta = new_meta;
                                new_q.push_back(item);
                            }
                        }
                        if !new_q.is_empty() {
                            self.ps_queues.insert(sta_key, new_q);
                        }
                    }
                    // Cancel any in-flight work on the unpinned link for this STA
                    let other = p ^ 1;
                    self.purge_ack_owner_for_sta(sta_key, None, Some(other));
                    if let Some(win) = self.ba_tx_window.get_mut(&(sta_key, 0)) {
                        win.cancel_link(other);
                    }
                } else {
                    return Err(format!("invalid pin_link: {n}"));
                }
            } else {
                return Err(format!("invalid pin_link: {pin}"));
            }
        }
        if let Some(fm) = obj.get("force_mcs") {
            if fm.is_null() || fm.as_str() == Some("") {
                ov.force_mcs = None;
            } else if let Some(m) = fm.as_u64() {
                if eht_mcs_params(m as u8).is_none() {
                    return Err(format!("unsupported force_mcs: {m}"));
                }
                if m > u64::from(self.tx_admitted_mcs(0)) {
                    return Err(format!("force_mcs {m}: the radio's transmit admission refuses MCS above {} at {} MHz", self.tx_admitted_mcs(0), self.link_bw_mhz(0)));
                }
                ov.force_mcs = Some(m as u8);
            } else {
                return Err(format!("invalid force_mcs: {fm}"));
            }
        }
        if let Some(fnht) = obj.get("force_nonht").and_then(|v| v.as_bool()) {
            ov.force_nonht = fnht;
            self.eht_retry.retain(|&(s, _), _| s != sta_key);
            if fnht {
                self.sta_nonht_links.insert((sta_key, 0));
                self.sta_nonht_links.insert((sta_key, 1));
                let lid = *self.station_last_link.get(&sta_key).unwrap_or(&0);
                self.activate_nonht_fallback(hal, sta_key, 0, lid);
            } else {
                self.sta_nonht_links.remove(&(sta_key, 0));
                self.sta_nonht_links.remove(&(sta_key, 1));
                self.sta_eht_arq_fails.remove(&(sta_key, 0));
                self.sta_eht_arq_fails.remove(&(sta_key, 1));
                if let Some(win) = self.ba_tx_window.get_mut(&(sta_key, 0)) {
                    win.reset_nonht_fallback(0);
                    win.reset_nonht_fallback(1);
                } else if self.block_ack && self.sta_eht_gi.contains_key(&sta_key) {
                    let lid = *self.station_last_link.get(&sta_key).unwrap_or(&0);
                    self.schedule_addba_tx(sta_key, lid, 0);
                }
            }
        }
        self.sta_overrides.insert(sta_key, ov.clone());
        self.sync_fastpath_sta_rate(hal, sta_key);
        self.log("INFO", "ap", format!("Updated overrides for {}", fmt_mac(&sta_key)));
        Ok(ov)
    }

    fn schedule_addba_tx(&mut self, sta_mac: [u8; 6], link_id: u8, tid: u8) {
        if !self.block_ack || self.ba_tx_window.contains_key(&(sta_mac, tid & 0xF)) {
            return;
        }
        let dlg = self.addba_dialog;
        self.addba_dialog = (self.addba_dialog % 255) + 1;
        let tid_m = tid & 0xF;
        let start_sn = *self.qos_seq.get(&(sta_mac, tid_m)).unwrap_or(&0) & 0xFFF;
        let next_ns = self.now_ns() + 25_000_000;
        self.addba_backoff_until_ns.remove(&(sta_mac, tid_m));
        self.addba_pending.insert(
            (sta_mac, tid_m),
            AddbaPending { dialog: dlg, start_sn, link_id, retries_left: 8, next_tx_ns: next_ns, saved_arf: Vec::new() },
        );
    }

    fn retry_eht(&mut self, sta: [u8; 6], lid: u8, probe: bool) {
        let key = (sta, lid);
        self.sta_nonht_links.remove(&key);
        self.sta_eht_arq_fails.remove(&key);
        if probe { self.eht_retry.insert(key, None); } else { self.eht_retry.remove(&key); }
        if let Some(win) = self.ba_tx_window.get_mut(&(sta, 0)) {
            win.reset_nonht_fallback(lid);
            if probe { win.ls_mut(lid).mcs = Some(0); }
        } else if self.sta_eht_gi.contains_key(&sta) && !self.fastpath.is_sta_slot_busy(&sta) {
            self.schedule_addba_tx(sta, lid, 0);
        }
    }

    fn activate_nonht_fallback(&mut self, hal: &mut dyn RadioHal, sta: [u8; 6], tid: u8, link_id: u8) {
        let first = self.sta_nonht_links.insert((sta, link_id));
        if first {
            self.addba_pending.remove(&(sta, tid));
            let deadline = self.now_ns() + blockack::NONHT_COOLDOWN_NS;
            self.eht_retry.insert((sta, link_id), Some(deadline));
            self.log("WARN", "ap", format!("Link {link_id} EHT failed -> falling back to Non-HT OFDM for {}", fmt_mac(&sta)));
        }
        let Some(mut win) = self.ba_tx_window.remove(&(sta, tid)) else {
            return;
        };
        self.purge_ack_owner_for_sta(sta, Some(tid), Some(link_id));
        if !self.is_link_operational(link_id) {
            let lost = win.in_flight.len() + win.pending.len();
            self.stats.tx_unicast_dropped += lost as u64;
            return;
        }
        let meta = self.link_data_meta(link_id, Some(self.primary_subband(link_id)));
        let rate_idx = self.get_nonht_rate_idx(sta, link_id);
        let ws = win.win_start;
        let mut inflight_keys: Vec<u16> = win.in_flight.keys().copied().collect();
        inflight_keys.sort_by_key(|&s| s.wrapping_sub(ws) & 0xFFF);
        let mut rescue: Vec<Vec<u8>> = Vec::new();
        for sn in inflight_keys {
            if let Some(ent) = win.in_flight.remove(&sn) {
                rescue.push(ent.mpdu_no_fcs);
            }
        }
        for mut raw in rescue {
            if raw.len() >= 2 { raw[1] |= 0x08; }
            let ri = if raw.len() < 120 { 0 } else { rate_idx };
            self.enqueue_or_send_ordinary(
                hal,
                link_id,
                QueuedOrdinaryFrame {
                    arf_track: raw.len() >= 120,
                    mpdu: raw,
                    rate_idx: ri,
                    meta,
                    extra: 0,
                    fmt: FMT_NON_HT,
                    bw: BW_20MHZ,
                    gi_idx: 0,
                    sta_id: None,
                    sta_key: Some(sta),
                },
            );
        }
        while let Some((_, mpdu)) = win.pending.pop_front() {
            let ri = if mpdu.len() < 120 { 0 } else { rate_idx };
            self.enqueue_or_send_ordinary(
                hal,
                link_id,
                QueuedOrdinaryFrame {
                    arf_track: mpdu.len() >= 120,
                    mpdu,
                    rate_idx: ri,
                    meta,
                    extra: 0,
                    fmt: FMT_NON_HT,
                    bw: BW_20MHZ,
                    gi_idx: 0,
                    sta_id: None,
                    sta_key: Some(sta),
                },
            );
        }
    }

    /// Calibrated conversion from PL Schmidl-Cox L-STF 16-sample mean energy (`0..32767`) to dBm.
    pub fn rssi_energy_to_dbm(energy: u16) -> i32 {
        if energy == 0 {
            return -95;
        }
        (10.0 * (f64::from(energy) / 32768.0).log10() - 42.0)
            .round()
            .clamp(-95.0, -25.0) as i32
    }

    /// Decode per-packet RSSI dBm from `ETH_DIR_RX` `word1[31:26]` when `word1[20]` (v8 telemetry valid) is set.
    #[inline]
    pub fn decode_rx_word1_rssi_dbm(rx_word1: u32) -> Option<i32> {
        if (rx_word1 & (1 << 20)) != 0 {
            let code = ((rx_word1 >> 26) & 0x3F) as i32;
            if code > 0 {
                return Some(code - 100);
            }
        }
        None
    }

    /// Record strictly per-station RSSI ONLY from received frames attributed to `sta_key`
    /// carrying a valid PL per-packet `rx_rssi_valid` field (`word1[20] == 1`).
    fn record_sta_rssi(&mut self, sta_key: [u8; 6], link_id: u8, rx_word1: u32) {
        let lid = if link_id == 1 { 1usize } else { 0usize };
        if let Some(dbm) = Self::decode_rx_word1_rssi_dbm(rx_word1) {
            if self.stations.contains_key(&sta_key) {
                let m = self.ensure_sta_meta(sta_key, None);
                m.rssi_dbm.insert(lid.to_string(), dbm);
            }
        }
    }

    /// Single source of truth for downlink link eligibility across regular TX (`handle_tap_eth`),
    /// BA queue draining + MLO striping (`drain_tx_q`), and steering (`maybe_steer_last_link`).
    /// Excludes Null/Probe frames (which never touch `sta_link_last_rx_ns` or `sta_link_auth_rx`),
    /// and requires Link 1 to independently prove authenticated data/BA delivery (`>= 2` frames,
    /// low TX failure streak) whenever Link 0 is associated.
    pub fn is_link_dl_eligible(&self, sta_key: [u8; 6], link_id: u8, now_ns: u64, require_recent: bool) -> bool {
        if !self.is_link_operational(link_id) {
            return false;
        }
        if !self.station_links.get(&sta_key).map(|s| s.contains(&link_id)).unwrap_or(false) {
            return false;
        }
        let rx_ns = *self.sta_link_last_rx_ns.get(&(sta_key, link_id)).unwrap_or(&0);
        if rx_ns == 0 && (require_recent || link_id != 0 || self.mlo_policy == MloPolicy::Dup) {
            return false;
        }
        if require_recent {
            let active_win_ns = u64::from(self.active_link_window_ms) * 1_000_000;
            if now_ns.saturating_sub(rx_ns) >= active_win_ns {
                return false;
            }
        }
        if let Some(rssi) = self
            .sta_meta
            .get(&sta_key)
            .and_then(|m| m.rssi_dbm.get(if link_id == 0 { "0" } else { "1" }).copied())
        {
            if rssi <= -120 {
                return false;
            }
        }
        let fails = self.sta_link_tx_fail_streak.get(&(sta_key, link_id)).copied().unwrap_or(0);
        // !HEURISTIC!: two failed downlink exchanges require a new successful probe.
        if link_id == 0 && require_recent && fails >= 2 {
            return false;
        }
        let has_l0 = self.station_links.get(&sta_key).map(|s| s.contains(&0)).unwrap_or(false);
        if link_id == 1 && has_l0 && self.mlo_policy != MloPolicy::Link1 {
            let auth_l1 = *self.sta_link_auth_rx.get(&(sta_key, 1)).unwrap_or(&0);
            let min_auth = if matches!(self.mlo_policy, MloPolicy::Stripe | MloPolicy::Dup) { 1 } else { 2 };
            if auth_l1 < min_auth || fails >= 2 {
                return false;
            }
        }
        true
    }

    /// Single authoritative downlink link scheduler implementing all 5 `MloPolicy` modes
    /// (`Link0`, `Link1`, `Steer`, `Stripe`, `Dup`), per-STA `pin_link`, link enable gating,
    /// and per-link power-save awareness.
    pub fn select_tx_links(
        &self,
        sta_key: [u8; 6],
        now_ns: u64,
        allow_multi: bool,
        ignore_ps: bool,
    ) -> Vec<u8> {
        self.tx_plan(sta_key, now_ns, allow_multi, ignore_ps).0
    }

    /// Candidate links and whether this drain is limited to one recovery probe.
    fn tx_plan(&self, sta_key: [u8; 6], now_ns: u64, allow_multi: bool, ignore_ps: bool) -> (Vec<u8>, bool) {
        let pin = self.sta_overrides.get(&sta_key).and_then(StaOverride::pinned_link);
        let sta_has = |l: u8| -> bool {
            self.is_link_operational(l)
                && self.station_links.get(&sta_key).map(|s| s.contains(&l)).unwrap_or(false)
                && (ignore_ps || !self.is_sta_link_sleeping(sta_key, l))
        };
        let dl_elig = |l: u8, recent: bool| -> bool {
            self.is_link_dl_eligible(sta_key, l, now_ns, recent)
                && (ignore_ps || !self.is_sta_link_sleeping(sta_key, l))
        };

        if let Some(p) = pin {
            let links = if self.is_link_operational(p) && (ignore_ps || !self.is_sta_link_sleeping(sta_key, p)) {
                vec![p]
            } else {
                Vec::new()
            };
            return (links, false);
        }

        let has_both = self.has_both_links(&sta_key);
        let links = match self.mlo_policy {
            MloPolicy::Link0 => {
                if sta_has(0) { vec![0] } else { Vec::new() }
            }
            MloPolicy::Link1 => {
                if sta_has(1) { vec![1] } else { Vec::new() }
            }
            MloPolicy::Steer | MloPolicy::Stripe => {
                let l0 = dl_elig(0, true);
                let l1 = dl_elig(1, true);
                if l0 {
                    if self.mlo_policy == MloPolicy::Stripe && allow_multi && has_both {
                        if l1 {
                            return (vec![0, 1], false);
                        }
                        let fails1 = self.sta_link_tx_fail_streak.get(&(sta_key, 1)).copied().unwrap_or(0);
                        // !HEURISTIC!: probe a quiet or previously-failed secondary link once per
                        // activity window (2x backoff when fails1 >= 2) so Link 0-initiated MLDs
                        // and post-Steer policy switches prove Link 1 liveness without permanent lockout.
                        let probe_gap_ns = u64::from(self.active_link_window_ms)
                            .saturating_mul(if fails1 >= 2 { 2_000_000 } else { 1_000_000 });
                        if sta_has(1)
                            && self.sta_meta.get(&sta_key).and_then(|m| m.last_l1_tx_ns)
                                .is_none_or(|t| now_ns.saturating_sub(t) >= probe_gap_ns)
                        {
                            return (vec![1], true);
                        }
                    }
                    return (vec![0], false);
                }
                let backup = l1 || dl_elig(1, false);
                // !HEURISTIC!: try one burst per activity window on a quiet or
                // failed primary. Only a submitted burst consumes the opportunity.
                if has_both && backup && dl_elig(0, false)
                    && self.sta_meta.get(&sta_key).and_then(|m| m.last_l0_tx_ns)
                        .is_none_or(|t| now_ns.saturating_sub(t) >= u64::from(self.active_link_window_ms) * 1_000_000)
                {
                    return (vec![0], true);
                }
                if backup {
                    vec![1]
                } else if sta_has(0) {
                    vec![0]
                } else if sta_has(1) {
                    vec![1]
                } else {
                    Vec::new()
                }
            }
            MloPolicy::Dup => {
                let fails1 = self.sta_link_tx_fail_streak.get(&(sta_key, 1)).copied().unwrap_or(0);
                if allow_multi && has_both && dl_elig(0, false) && (dl_elig(1, false) || (sta_has(1) && fails1 < 2)) {
                    vec![0, 1]
                } else if dl_elig(0, false) || sta_has(0) {
                    vec![0]
                } else if dl_elig(1, false) || sta_has(1) {
                    vec![1]
                } else {
                    Vec::new()
                }
            }
        };
        (links, false)
    }

    /// Protected MLO steering update using the single authenticated delivery-health gate.
    fn maybe_steer_last_link(&mut self, sta_key: [u8; 6], link_id: u8, now_ns: u64) {
        if !self.is_link_operational(link_id) {
            return;
        }
        if self.sta_overrides.get(&sta_key).and_then(|o| o.pinned_link()).is_some() {
            return;
        }
        if self.mlo_policy == MloPolicy::Link0 && link_id == 1 {
            return;
        }
        if self.mlo_policy == MloPolicy::Link1 && link_id == 0 {
            return;
        }
        let has_l0 = self.station_links.get(&sta_key).map(|s| s.contains(&0)).unwrap_or(false);
        if link_id == 0 || !has_l0 || self.mlo_policy == MloPolicy::Link1 {
            self.station_last_link.insert(sta_key, link_id);
            return;
        }
        let l0_recent = self.is_link_dl_eligible(sta_key, 0, now_ns, true);
        if !l0_recent && self.is_link_dl_eligible(sta_key, 1, now_ns, false) {
            self.station_last_link.insert(sta_key, 1);
        }
    }

    fn note_link_tx_failure(&mut self, sta_key: [u8; 6], link_id: u8) {
        let streak = self.sta_link_tx_fail_streak.entry((sta_key, link_id)).or_insert(0);
        *streak = streak.saturating_add(1);
        if link_id == 1
            && *streak >= 2
            && self.mlo_policy != MloPolicy::Link1
            && self.sta_overrides.get(&sta_key).and_then(|o| o.pinned_link()).is_none()
            && self.station_links.get(&sta_key).map(|s| s.contains(&0)).unwrap_or(false)
            && self.link_enabled[0]
        {
            self.station_last_link.insert(sta_key, 0);
        }
    }

    fn record_rx_phy_telemetry(&mut self, link_id: u8, status: u32, pass_ok: bool, psdu_len: usize, mlo_meta: u32, rx_word1: u32) {
        let lid = if link_id == 1 { 1usize } else { 0usize };
        let dec = unpack_rx_status(status);
        let base_fmt = dec.fmt_id & 0xF;
        let bw_code = (dec.fmt_id >> 4) & 0x3;
        let mcs_val: i16 = if fmt_uses_ldpc(base_fmt) {
            let it_bin = (dec.rate_or_iter as usize).min(16);
            self.ldpc_iter_hist[lid][it_bin] += 1;
            if (rx_word1 & (1 << 20)) != 0 {
                ((rx_word1 >> 21) & 0x1F) as i16
            } else {
                -1
            }
        } else if base_fmt == FMT_NON_HT {
            (dec.rate_or_iter & 0x7) as i16
        } else if base_fmt == FMT_DSSS {
            (dec.rate_or_iter & 0x1) as i16
        } else {
            // HT-MF BCC (non-LDPC): never increment ldpc_iter_hist!
            if (rx_word1 & (1 << 20)) != 0 {
                ((rx_word1 >> 21) & 0x1F) as i16
            } else {
                dec.rate_or_iter as i16
            }
        };
        let n_sym = if matches!(base_fmt, FMT_HE_SU | FMT_EHT_MU) && mcs_val >= 0 {
            eht_n_sym(psdu_len, bw_code, mcs_val as u8)
        } else {
            None
        };
        self.rx_matrix.entry((lid as u8, base_fmt, bw_code, mcs_val)).or_default().count(pass_ok, n_sym, psdu_len);

        // Before `PHY_CAP_RX_VERIFIED` the record word1 `[23:16]` carried the subchannel bitmap;
        // from it on, bit 16 is the radio's mark and only the MLO meta word carries the bitmap.
        if mlo_meta != 0 || (rx_word1 != 0 && !self.rx_verified) {
            let (sub_busy, rx_color) = if mlo_meta != 0 {
                let m = Wifi8MloMeta(mlo_meta);
                (m.subch_busy(), m.bss_color())
            } else {
                (((rx_word1 >> 16) & 0xF) as u8, 0)
            };
            self.record_cca_and_obss(lid as u8, sub_busy, rx_color, wall_time_secs());
        }
    }

    /// Subchannels whose busy state the radio reports per link: Link 0 from the record (4) or,
    /// with ABI rev 2, from `phy_status2` (8); Link 1 from the record.
    fn subch_reported(&self) -> [usize; 2] {
        [if self.phy2.is_some() { 8 } else { SUBCH_BUSY_REPORTED }, SUBCH_BUSY_REPORTED]
    }

    fn count_subch_busy(&mut self, lid: usize, bits: u8) {
        self.subch_cca_total[lid] += 1;
        for ch_i in 0..8 {
            if ((bits >> ch_i) & 1) != 0 {
                self.subch_cca_counts[lid][ch_i] += 1;
            }
        }
    }

    /// ABI rev >= 2: write `rx_carrier_cfg` when the channels differ from what it holds: at
    /// bring-up, and on the next service pass after a channel change.
    /// Each link's carrier is the frequency its RFDC mixer is tuned to.
    pub fn sync_rx_carrier_cfg(&mut self, hal: &mut dyn RadioHal) {
        let mhz = [channel_freq_mhz(self.rfdc_center_ch, false), self.link1_band.freq_mhz(self.link1_center_ch)];
        if self.rx_carrier_cfg.is_some_and(|(_, m)| m == mhz) {
            return;
        }
        let tone = mhz.map(|f| phy2::RxCarrierCfg::tone_per_carrier_q30(u64::from(f) * 1_000_000));
        assert!(tone.iter().all(|&t| t != 0), "rx_carrier_cfg 0 means not set");
        let w = phy2::RxCarrierCfg { tone_per_carrier_q30: tone }.pack();
        if hal.write_rx_carrier_cfg(w) {
            self.rx_carrier_cfg = Some((w, mhz));
        }
    }

    /// Consume every FIFO word, including multiple wraps between polls. Count the first
    /// reading from zero. A poll with no words leaves both the base and totals intact.
    pub(crate) fn poll_crypto_status(&mut self, hal: &mut dyn RadioHal) {
        while let Some(new) = hal.next_crypto_status() {
            let old = std::mem::replace(&mut self.last_crypto, new);
            let d = new.delta_since(old, self.hw_crypto_pn_sn);
            let t = &mut self.crypto_totals;
            t.tx_enc_cnt += u64::from(d.tx_enc_cnt);
            t.rx_ok_cnt += u64::from(d.rx_ok_cnt);
            t.rx_replay_cnt += u64::from(d.rx_replay_cnt);
            t.rx_mic_fail_cnt += u64::from(d.rx_mic_fail_cnt);
            t.tx_block_cnt += u64::from(d.tx_block_cnt);
        }
    }

    /// Keep `rx_carrier_cfg` equal to the current channels on every pass (a channel change reaches the
    /// receiver's drift correction at once). Drain crypto on all revisions. On ABI rev >= 2, read
    /// `phy_status2/3` (busy, wrapping counters, drop alarm).
    fn poll_radio_status(&mut self, hal: &mut dyn RadioHal, t_ns: u64) {
        self.sync_rx_carrier_cfg(hal);
        if t_ns.saturating_sub(self.last_radio_poll_ns) < PHY_STATUS_POLL_NS {
            return;
        }
        self.last_radio_poll_ns = t_ns;
        self.poll_crypto_status(hal); // also present on ABI rev 1
        let Some((w2, w3)) = hal.read_phy_status2() else { return };
        let (s2, s3) = (phy2::PhyStatus2::unpack(w2), phy2::PhyStatus3::unpack(w3));
        self.count_subch_busy(0, s2.subch_busy);
        let p = self.phy2.get_or_insert_with(|| Phy2Stats { last: (w2, w3), ..Default::default() });
        let (o2, o3) = (phy2::PhyStatus2::unpack(p.last.0), phy2::PhyStatus3::unpack(p.last.1));
        for l in 0..2 {
            p.track_bound[l] += u64::from(s2.track_bound[l].wrapping_sub(o2.track_bound[l]));
        }
        for c in 0..4 {
            p.narrowed[c] += u64::from(s3.narrowed[c].wrapping_sub(o3.narrowed[c]));
        }
        let new_drops: Vec<usize> = (0..2).filter(|&l| s2.drop_blocks[l] != 0 && p.drop_blocks[l] == 0).collect();
        p.drop_blocks = s2.drop_blocks;
        p.last = (w2, w3);
        for l in new_drops {
            self.log("WARN", "phy", format!("Link {l} receiver dropped samples ({} blocks)", s2.drop_blocks[l]));
        }
    }

    fn restart_fastpath_ba(&mut self, sta: [u8; 6]) {
        let prev = self.ba_tx_window.remove(&(sta, 0));
        let now = self.now_ns();
        let lid = self
            .select_tx_links(sta, now, false, true)
            .first()
            .copied()
            .or_else(|| self.station_last_link.get(&sta).copied())
            .unwrap_or(0);
        self.schedule_addba_tx(sta, lid, 0);
        if let (Some(p), Some(ent)) = (prev, self.addba_pending.get_mut(&(sta, 0))) {
            ent.saved_arf = p.snapshot_arf();
        }
    }

    /// The record path: after a DMA reset (a record may have left cut), the fast path is reset as at
    /// start-up and its slots are armed again by the usual rule. The reset loses where each armed
    /// station's downlink sequence stood, so its TID 0 Block Ack session is set up again (a new
    /// ADDBA from the daemon's sequence number). Slow sends and resets are logged at most once per
    /// `TX_PATH_LOG_NS` with the last MM2S status word.
    fn poll_tx_path(&mut self, hal: &mut dyn RadioHal, t_ns: u64) {
        let st = hal.tx_path_status();
        let (events, resets, at_ns) = self.tx_path_seen;
        if st.resets() > resets && self.fastpath.active() {
            let armed: Vec<[u8; 6]> = self.fastpath.sta_slots.iter().flatten().map(|e| e.sta_key).collect();
            self.fastpath.reset_all(hal);
            for sta in armed {
                self.restart_fastpath_ba(sta);
            }
        }
        let now_events = st.slow + st.resets();
        let log_due = now_events > events && t_ns.saturating_sub(at_ns) >= TX_PATH_LOG_NS;
        if log_due {
            self.log("WARN", "dma", format!("record path: {} slow sends, {} DMA resets on an error bit, {} past the wait bound; last: {}", st.slow, st.reset_on_error, st.reset_past_bound, st.last_event.as_deref().unwrap_or("")));
        }
        self.tx_path_seen = (if log_due { now_events } else { events }, st.resets(), if log_due { t_ns } else { at_ns });
    }

    /// The EHT MCS ceiling of a link at its operating width in one direction: the configured
    /// maximum, held below the first row the operating set leaves open (`OperatingSet::eht_cap`).
    pub fn resolved_force_mcs(&self, sta_key: &[u8; 6], lid: u8) -> Option<u8> {
        let cap = self.max_mcs(lid, true);
        self.sta_overrides.get(sta_key).and_then(|o| o.force_mcs).map(|m| m.min(cap))
    }

    pub fn max_mcs(&self, link_id: u8, tx: bool) -> u8 {
        let cfg = self.configured_mcs(link_id).min(if tx { self.tx_admitted_mcs(link_id) } else { u8::MAX });
        let Some(t) = &self.op_set else { return cfg };
        cfg.min(t.eht_cap(link_id, self.link_bw_mhz(link_id), tx).map_or(0, |(m, _)| m))
    }

    /// The highest MCS the radio's transmit admission takes on a link at its width: at 160 MHz this build
    /// refuses an HE / EHT / UHR PPDU above `TX_MAX_MCS_160` at every GI (the radio's own constant).
    fn tx_admitted_mcs(&self, link_id: u8) -> u8 {
        if self.link_bw_mhz(link_id) == 160 { TX_MAX_MCS_160 } else { u8::MAX }
    }

    fn configured_mcs(&self, link_id: u8) -> u8 {
        if link_id == 1 { self.tx_mcs_l1.unwrap_or(self.tx_mcs) } else { self.tx_mcs }
    }

    pub(crate) fn link_bw_code(&self, lid: u8) -> u8 {
        bw_mhz_to_code(self.link_bw_mhz(lid)).unwrap()
    }

    fn link_bw_mhz(&self, link_id: u8) -> u16 {
        if link_id == 0 { self.bw_mhz } else { self.link1_bw_mhz }
    }

    /// Per link at its operating width: the ceiling each direction runs at and what is withheld
    /// above the configured maximum, with the reason (status API and config answer).
    pub fn operating_set_json(&self) -> serde_json::Value {
        let Some(t) = &self.op_set else { return serde_json::json!({ "table": "none loaded (simulation): nothing withheld" }) };
        let link = |l: u8| {
            let bw = self.link_bw_mhz(l);
            let cfg = self.configured_mcs(l);
            let dir = |tx: bool| match t.eht_cap(l, bw, tx) {
                Err(why) => serde_json::json!({ "max_mcs": 0, "withheld": format!("{bw} MHz itself: {why}") }),
                Ok((m, top)) => serde_json::json!({
                    "max_mcs": cfg.min(m),
                    "withheld": top.filter(|&(w, _)| w <= cfg).map(|(w, why)| format!("MCS {w}-{cfg} at {bw} MHz: {why}")),
                }),
            };
            let not_proven = t.eht_rx_advertised_not_proven(l, bw, self.max_mcs(l, false));
            serde_json::json!({ "bw_mhz": bw, "configured_max_mcs": cfg, "tx": dir(true), "rx": dir(false), "rx_advertised_not_proven_mcs": not_proven, "rx_measured_not_proven_mcs": t.eht_rx_measured(l, bw) })
        };
        serde_json::json!({ "bitstream_sha256": t.bitstream_sha256, "radio_tip": t.radio_tip, "limits": t.limits, "link0": link(0), "link1": link(1) })
    }

    /// The Nominal Packet Padding a link advertises: the configured value, raised on Link 0 to the
    /// reply tail the radio's receive chain is budgeted for; never lower. EHT capabilities carry it
    /// (floor `phy2::REPLY_PAD_EHT_US`), HE capabilities carry it clamped to HE's largest, 16 us,
    /// which meets their floor `phy2::REPLY_PAD_US`.
    fn advertised_pad_us(&self, link_id: u8) -> u8 {
        const _: () = assert!(phy2::REPLY_PAD_US <= 16 && phy2::REPLY_PAD_EHT_US >= phy2::REPLY_PAD_US);
        let cfg = self.nominal_pad_us[usize::from(link_id).min(1)];
        if link_id == 0 { cfg.max(phy2::REPLY_PAD_EHT_US as u8) } else { cfg }
    }

    fn record_cca_and_obss(&mut self, link_id: u8, sub_busy: u8, rx_color: u8, wall_ts: f64) {
        let lid = if link_id == 1 { 1usize } else { 0usize };
        if self.subch_reported()[lid] == SUBCH_BUSY_REPORTED {
            self.count_subch_busy(lid, sub_busy);
        }
        if self.subch_cca_history.len() >= 120 {
            self.subch_cca_history.pop_front();
        }
        self.subch_cca_history.push_back(SubchCcaSample {
            ts: (wall_ts * 1000.0).round() / 1000.0,
            link_id: lid as u8,
            subch_busy: sub_busy,
            bss_color: rx_color,
        });
        if rx_color != 0 && rx_color != self.bss_color {
            let ent = self.obss_colors.entry(rx_color).or_insert_with(|| ObssColorInfo {
                bss_color: rx_color,
                frames: 0,
                links: HashSet::new(),
                last_seen: wall_ts,
            });
            ent.frames += 1;
            ent.links.insert(lid as u8);
            ent.last_seen = wall_ts;
        }
    }

    // -----------------------------------------------------------------------
    // CSI Ingestion, Asynchronous ISAC Worker (`swifi-isac`), & Closed-Loop Steer
    // -----------------------------------------------------------------------
    /// Spawn the dedicated asynchronous `swifi-isac` worker thread (idempotent).
    /// Once active, `on_csi_frame()` hands frames off via a non-blocking bounded
    /// channel (drop-on-full), moving all 512-pt CIR / 64-frame Micro-Doppler DSP,
    /// `.sxc`/`.jsonl` recording, and SSE fan-out off the real-time MAC/DMA core.
    pub fn start_async_isac_worker(&mut self) -> Result<(), String> {
        if self.isac_worker.is_none() {
            let w = AsyncIsacWorker::spawn(
                Arc::clone(&self.csi_hub),
                Arc::clone(&self.isac_steer_pending),
            )?;
            self.isac_worker = Some(w);
        }
        Ok(())
    }

    pub fn patch_isac_config(&mut self, patch: &serde_json::Value) -> Result<serde_json::Value, String> {
        let (res, sounding) = {
            let mut hub = self.csi_hub.lock().unwrap();
            let v = hub.isac.patch_config(patch)?;
            (v, hub.is_sounding_active())
        };
        self.isac_sounding_active.store(sounding, Ordering::Relaxed);
        self.log("INFO", "isac", format!("Updated ISAC config: {}", res["config"]));
        Ok(res)
    }

    fn apply_isac_proactive_steer(&mut self, target_sta: Option<&str>, risk: f64) {
        let steered = self.isac_proactive_steer(target_sta);
        {
            let mut hub = self.csi_hub.lock().unwrap();
            hub.isac.record_proactive_steer(steered, risk);
        }
        if steered > 0 {
            self.log(
                "WARN",
                "isac",
                format!("Proactively steered {steered} MLO STA(s) L0 -> L1 (risk={risk:.2})"),
            );
        }
    }

    pub fn on_csi_frame(&mut self, csi: CsiFrame) {
        let lid = if csi.link_id == 1 { 1usize } else { 0usize };
        self.csi_total_rx += 1;
        self.stats.csi_rx = self.csi_total_rx;
        if csi.subch_busy != 0 || csi.bss_color != 0 {
            self.record_cca_and_obss(lid as u8, csi.subch_busy, csi.bss_color, csi.wall_ts);
        }
        // NOTE: Do NOT broadcast link-wide CSI RSSI onto every station on this link —
        // per-station RSSI is strictly recorded from station-attributed RX frames with `rx_rssi_valid`.
        if let Some(ref worker) = self.isac_worker {
            // Non-blocking handoff to `swifi-isac` worker (drop-on-full: MAC thread never blocks).
            worker.try_submit(csi);
            return;
        }
        // Synchronous fallback when async worker is not started (unit tests / offline scripts).
        let steer = {
            let mut hub = self.csi_hub.lock().unwrap();
            let s = hub.process_csi_frame(csi);
            if s.is_some() {
                hub.take_pending_steer();
            }
            s
        };
        if let Some((target_sta, risk)) = steer {
            self.apply_isac_proactive_steer(target_sta.as_deref(), risk);
        }
    }

    pub fn isac_proactive_steer(&mut self, target_sta_mac: Option<&str>) -> usize {
        if !(self.dual_band && self.link_enabled[1]) || self.mlo_policy == MloPolicy::Link0 {
            return 0;
        }
        let target_b = target_sta_mac.and_then(|s| parse_mac(s).ok());
        let mut steered = 0usize;
        let sta_keys: Vec<[u8; 6]> = self.stations.keys().copied().collect();
        for sta_key in sta_keys {
            if let Some(tb) = target_b {
                let sta_mld = self.sec.stas.get(&sta_key).map(|s| s.sta_mld_mac);
                let in_links = self.sta_link_macs.get(&sta_key).map(|m| m.values().any(|&v| v == tb)).unwrap_or(false);
                if sta_key != tb && sta_mld != Some(tb) && !in_links {
                    continue;
                }
            } else {
                let has_l1 = self.station_links.get(&sta_key).map(|s| s.contains(&1)).unwrap_or(false);
                if !has_l1 {
                    continue;
                }
            }
            self.station_last_link.insert(sta_key, 1);
            let ov = self.sta_overrides.entry(sta_key).or_default();
            ov.pin_link = serde_json::json!(1);
            if let Some(win) = self.ba_tx_window.get_mut(&(sta_key, 0)) {
                win.link_id = 1;
            }
            steered += 1;
        }
        steered
    }

    pub fn subscribe_csi(&mut self, link_id: Option<u8>, tx: SyncSender<CsiFrame>) {
        self.csi_hub.lock().unwrap().subscribe_csi(link_id, tx);
    }

    pub fn start_csi_capture(
        &mut self,
        fmt: &str,
        link_id: Option<u8>,
        max_frames: usize,
        path: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let (st, out_path) = self
            .csi_hub
            .lock()
            .unwrap()
            .start_csi_capture(fmt, link_id, max_frames, path)?;
        self.log(
            "INFO",
            "csi",
            format!("Started CSI capture ({fmt}) -> {}", out_path.display()),
        );
        Ok(st)
    }

    pub fn stop_csi_capture(&mut self) -> serde_json::Value {
        let (st, frames) = self.csi_hub.lock().unwrap().stop_csi_capture();
        self.log("INFO", "csi", format!("Stopped CSI capture ({frames} frames)"));
        st
    }

    pub fn get_csi_capture_status(&mut self) -> serde_json::Value {
        self.csi_hub.lock().unwrap().get_csi_capture_status()
    }

    pub fn read_csi_capture_file(&mut self) -> Result<(Vec<u8>, String, &'static str), String> {
        self.csi_hub.lock().unwrap().read_csi_capture_file()
    }

    pub fn get_csi_latest(&self, link_id: Option<u8>) -> Option<CsiFrame> {
        self.csi_hub.lock().unwrap().get_csi_latest(link_id)
    }

    pub fn get_csi_history(&self, link_id: Option<u8>, limit: usize, include_iq: bool) -> Vec<serde_json::Value> {
        self.csi_hub.lock().unwrap().get_csi_history(link_id, limit, include_iq)
    }

    /// `idle`: one ABI rev 2 idle readout with the Link 0 CCA word it is compared against.
    pub fn get_research_phy_stats(&self, idle: Option<Result<([u32; 10], u16), String>>) -> serde_json::Value {
        let mut matrix_rows = Vec::new();
        for (&(lid, base_fmt, bw_code, mcs_val), cell) in &self.rx_matrix {
            let (p, f) = (cell.pass, cell.fail);
            let tot = p + f;
            let rate_label = if base_fmt == FMT_NON_HT {
                format!("{}M", RATE_IDX_TO_MBPS[(mcs_val.max(0) as usize).min(7)])
            } else if mcs_val >= 0 {
                format!("MCS {mcs_val}")
            } else {
                "Auto".into()
            };
            matrix_rows.push(serde_json::json!({
                "link_id": lid,
                "fmt": base_fmt,
                "fmt_name": fmt_name(base_fmt),
                "bw": bw_code,
                "bw_mhz": bw_code_to_mhz(bw_code),
                "mcs": mcs_val,
                "rate_label": rate_label,
                "pass": p,
                "fail": f,
                "pass_rate": if tot > 0 { ((p as f64 / tot as f64) * 10000.0).round() / 100.0 } else { 100.0 },
                "by_symbols": rx_buckets_json(&RX_SYM_BUCKETS, &cell.by_symbols),
                "by_psdu_bytes": rx_buckets_json(&RX_BYTE_BUCKETS, &cell.by_bytes),
            }));
        }
        let mk_cca = |lid: usize| {
            let tot = self.subch_cca_total[lid];
            // Subchannels the radio does not report are `null` ("not reported"), never 0 %.
            let n = self.subch_reported()[lid];
            let reported = |i: usize| i < n;
            let pct: Vec<Option<f64>> = (0..8)
                .map(|i| reported(i).then(|| {
                    let c = self.subch_cca_counts[lid][i];
                    if tot > 0 { ((c as f64 / tot as f64) * 1000.0).round() / 10.0 } else { 0.0 }
                }))
                .collect();
            let counts: Vec<Option<u64>> = (0..8).map(|i| reported(i).then(|| self.subch_cca_counts[lid][i])).collect();
            serde_json::json!({ "samples": tot, "busy_pct": pct, "counts": counts })
        };
        let mut obss: Vec<serde_json::Value> = self
            .obss_colors
            .values()
            .map(|v| {
                let mut ls: Vec<u8> = v.links.iter().copied().collect();
                ls.sort_unstable();
                serde_json::json!({
                    "bss_color": v.bss_color, "frames": v.frames, "links": ls,
                    "last_seen": (v.last_seen * 1000.0).round() / 1000.0,
                })
            })
            .collect();
        obss.sort_by(|a, b| b["frames"].as_u64().cmp(&a["frames"].as_u64()));
        let hist_tail: Vec<&SubchCcaSample> = self
            .subch_cca_history
            .iter()
            .skip(self.subch_cca_history.len().saturating_sub(40))
            .collect();
        let (csi_buf_l0, csi_buf_l1, csi_dropped) = {
            let hub = self.csi_hub.lock().unwrap();
            let (b0, b1) = hub.ring_lens();
            (b0, b1, hub.dropped_count())
        };
        serde_json::json!({
            "own_bss_color": self.bss_color,
            "csi_en": self.csi_en,
            "csi_total_rx": self.csi_total_rx,
            "csi_dropped": csi_dropped,
            "csi_buffered": { "link0": csi_buf_l0, "link1": csi_buf_l1 },
            "ldpc_iter_hist": { "link0": self.ldpc_iter_hist[0], "link1": self.ldpc_iter_hist[1] },
            "rx_matrix": matrix_rows,
            "subch_cca": { "link0": mk_cca(0), "link1": mk_cca(1) },
            "subch_cca_history": hist_tail,
            "obss_colors": obss,
            "rx_carrier_cfg": self.rx_carrier_cfg.map(|(w, mhz)| serde_json::json!({ "word": format!("0x{w:08X}"), "carrier_mhz": mhz })),
            "phy_status2": self.phy2.as_ref().map(|p| serde_json::json!({
                "tracker_bound_packets": p.track_bound,
                "narrowed_txops": { "to_20": p.narrowed[0], "to_40": p.narrowed[1], "to_80": p.narrowed[2], "punctured": p.narrowed[3] },
                "dropped_sample_blocks": p.drop_blocks,
            })),
            "idle": idle.map(|r| match r {
                Ok((w, cca)) => idle_readout_json(&w, cca),
                Err(e) => serde_json::json!({ "error": e }),
            }),
        })
    }

    pub fn inject_test_frame(&mut self, hal: &mut dyn RadioHal, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        let lid = if body.get("link_id").and_then(|v| v.as_u64()).unwrap_or(0) == 1 { 1u8 } else { 0u8 };
        if !self.is_link_operational(lid) {
            return Err(format!("link {lid} is disabled"));
        }
        let fmt = body.get("format").or_else(|| body.get("fmt")).and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        if fmt > 7 { return Err(format!("unsupported format: {fmt}")); }
        let bw = body.get("bw").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        if bw > 3 || (lid == 1 && bw > self.link_bw_code(1)) {
            return Err(format!("unsupported bw: {bw}"));
        }
        let mcs = body.get("mcs").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        if fmt == FMT_NON_HT {
            if mcs > 7 { return Err(format!("Non-HT rate idx out of range: {mcs}")); }
        } else if eht_mcs_params(mcs).is_none() {
            return Err(format!("unsupported EHT/UHR MCS: {mcs}"));
        }
        let cnt = body.get("count").and_then(|v| v.as_u64()).unwrap_or(1).clamp(1, 64) as usize;
        let bo = body.get("tx_pwr_backoff_db").and_then(|v| v.as_u64()).unwrap_or(0).min(15) as u8;
        let ll = body.get("ll_preempt").and_then(|v| v.as_bool()).unwrap_or(false);
        let mask = match body.get("subband_mask") {
            Some(v) if v.is_u64() => (v.as_u64().unwrap() & 0xFF) as u8,
            Some(v) if v.is_string() => {
                let s = v.as_str().unwrap().trim();
                if s.is_empty() { self.primary_subband(lid) }
                else if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u8::from_str_radix(h, 16).map_err(|_| format!("invalid hex subband_mask: {s}"))?
                } else {
                    s.parse::<u8>().map_err(|_| format!("invalid subband_mask: {s}"))?
                }
            }
            _ if bw != BW_20MHZ => self.data_subband(lid),
            _ => self.primary_subband(lid),
        };
        let sta_id = match body.get("sta_id").and_then(|v| v.as_u64()) {
            None | Some(0) => None,
            Some(id) if id <= 2007 => Some(id as u16),
            Some(id) => return Err(format!("sta_id out of range 1..2007: {id}")),
        };
        let da = match body.get("dst_mac").and_then(|v| v.as_str()) {
            Some(s) if !s.trim().is_empty() => parse_mac(s)?,
            _ => BROADCAST_MAC,
        };
        let meta = Wifi8MloMeta::pack(
            if lid == 1 { MLO_MODE_LINK1 } else { MLO_MODE_LINK0 },
            ll, self.obss_pd_en, mask, bo, lid, self.npca_en, self.bss_color,
            !self.hw_dedup, self.csma_en, self.csi_en, self.csma_cw_exp, false,
        )
        .0;
        let bssid = self.link_bssid(lid);
        let mut last_psdu_len = 0usize;
        for _ in 0..cnt {
            let sc = self.next_seq_ctrl();
            let mut mpdu = build_mgmt_hdr(0x0288, 44, &da, &bssid, &bssid, sc).to_vec();
            mpdu.extend_from_slice(&0u16.to_le_bytes()); // QoS ctrl
            mpdu.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0xB5]);
            mpdu.extend_from_slice(b"SWIFI-TEST-PHY-");
            mpdu.extend_from_slice(&(lid as u16).to_le_bytes());
            mpdu.extend_from_slice(&(sc >> 4).to_le_bytes());
            for b in 0..32u8 { mpdu.push(b); }
            let (psdu, append_fcs) = if fmt != FMT_NON_HT {
                (build_ampdu_psdu(&[append_ieee_fcs(&mpdu)], false, self.max_ampdu_bytes)?, false)
            } else {
                (mpdu, true)
            };
            last_psdu_len = psdu.len() + if append_fcs { 4 } else { 0 };
            self.tx(hal, &psdu, TxParams {
                rate_idx: mcs, fmt, bw, mlo_meta: meta,
                ldpc2x: fmt == FMT_UHR_MU, bss_color: self.bss_color, append_fcs, sta_id,
                ..Default::default()
            })?;
            self.stats.injected_tx += 1;
        }
        self.log("INFO", "research", format!("Injected {cnt}x {} frame(s) on Link {lid}", fmt_name(fmt)));
        Ok(serde_json::json!({
            "ok": true, "injected": cnt, "link_id": lid, "fmt": fmt, "fmt_name": fmt_name(fmt),
            "bw": bw, "bw_mhz": bw_code_to_mhz(bw), "mcs": mcs,
            "subband_mask": format!("0x{mask:02X}"), "tx_pwr_backoff_db": bo,
            "ll_preempt": ll, "sta_id": sta_id, "psdu_bytes": last_psdu_len,
            "mlo_meta": format!("0x{meta:08X}"),
        }))
    }

    // -----------------------------------------------------------------------
    // RX Processing (`handle_rx_mpdu`)
    // -----------------------------------------------------------------------
    pub fn handle_rx_mpdu<F: FnMut(&[u8])>(
        &mut self,
        hal: &mut dyn RadioHal,
        raw_psdu: &[u8],
        status: u32,
        mlo_meta: u32,
        rx_word1: u32,
        mut tap_write: F,
    ) {
        // A refused header (length 0, no pass, a reason): counted by link, format and reason, nowhere else.
        let rs = Wifi8RxStatus(status as i32);
        if rs.psdu_bytes() == 0 && !rs.ldpc_pass() && rs.refused_reason() != phy2::RX_REFUSED_NONE {
            let key = format!("L{} {} {}", rs.link_id(), fmt_name(rs.format_bw_tag() & 0xf), refused_reason_name(rs.refused_reason()));
            *self.stats.rx_refused.entry(key).or_default() += 1;
            return;
        }
        if self.hw_crypto && raw_psdu.len() == 1 {
            if raw_psdu[0] == CRYPTO_DROP_MIC {
                self.sec.stats.mic_fail += 1;
                self.sync_sec_stats();
                return;
            }
            if raw_psdu[0] == CRYPTO_DROP_REPLAY {
                self.sec.stats.replay_drop += 1;
                self.sync_sec_stats();
                return;
            }
        }
        let dec = unpack_rx_status(status);
        // Drop all RX frames arriving on a disabled link (no Probe/Auth/Assoc/Data/telemetry).
        if !self.link_enabled[(dec.link_id as usize).min(1)] {
            return;
        }
        if dec.ack_sent {
            self.stats.hw_ack_tx += 1;
        }
        let is_ldpc = fmt_uses_ldpc(dec.fmt_id);
        let is_ampdu = rs.is_ampdu();
        // P0-2: On a partially failed LDPC aggregate where PL verified >=1 MPDU FCS (`dec.fcs_ok`)
        // and transmitted a BA bitmap, preserve `ldpc_fail` telemetry WITHOUT discarding the aggregate!
        // Also do NOT require `raw_psdu[3] == 0x4E` so delimiter #0 corruption still resyncs identically
        // to PL `AmpduTracker` (`forge/.../stream.rs:3322-3377`).
        let partial_ampdu_ok = !dec.pass_ok && is_ampdu && dec.fcs_ok && raw_psdu.len() >= 18;
        if (!dec.pass_ok && !partial_ampdu_ok) || raw_psdu.len() < 14 {
            self.stats.rx_bad_fcs += 1;
            if is_ldpc {
                self.stats.ldpc_fail += 1;
            }
            self.record_rx_phy_telemetry(dec.link_id, status, false, raw_psdu.len(), mlo_meta, rx_word1);
            return;
        }
        if is_ldpc {
            if dec.pass_ok {
                self.stats.ldpc_pass += 1;
            } else {
                self.stats.ldpc_fail += 1;
            }
        }
        if is_ampdu && raw_psdu.len() >= 18 {
            if dec.link_id == 1 { self.stats.rx_link1 += 1; } else { self.stats.rx_link0 += 1; }
            self.stats.rx_eht_uhr += 1;
            let (mpdus, bad_subs) = unwrap_ampdu_psdu_ex(raw_psdu, self.rx_verified);
            self.stats.rx_bad_fcs += bad_subs as u64;
            self.record_rx_phy_telemetry(dec.link_id, status, dec.pass_ok && !mpdus.is_empty() && bad_subs == 0, raw_psdu.len(), mlo_meta, rx_word1);
            if mpdus.is_empty() && bad_subs == 0 {
                self.stats.rx_bad_fcs += 1;
                return;
            }
            for (mpdu, radio_verified) in mpdus {
                if self.acs.scanning {
                    if let Some(ref mut step) = self.acs.active_step {
                        step.record_rx(dec.link_id, &mpdu, mlo_meta, rx_word1, &self.bssid, &self.link1_bssid);
                    }
                    continue;
                }
                self.handle_rx_single_mpdu(hal, &mpdu, radio_verified, dec.link_id, rx_word1, &mut tap_write);
            }
            return;
        }
        if !(dec.fcs_ok && dec.delim_ok) {
            self.stats.rx_bad_fcs += 1;
            self.record_rx_phy_telemetry(dec.link_id, status, false, raw_psdu.len(), mlo_meta, rx_word1);
            return;
        }
        self.record_rx_phy_telemetry(dec.link_id, status, true, raw_psdu.len(), mlo_meta, rx_word1);
        if dec.link_id == 1 { self.stats.rx_link1 += 1; } else { self.stats.rx_link0 += 1; }
        let mpdu_no_fcs = &raw_psdu[..raw_psdu.len() - 4];
        if self.acs.scanning {
            if let Some(ref mut step) = self.acs.active_step {
                step.record_rx(dec.link_id, mpdu_no_fcs, mlo_meta, rx_word1, &self.bssid, &self.link1_bssid);
            }
            return;
        }
        let radio_verified = self.rx_verified && (rx_word1 & RX_REC_PL_VERIFIED) != 0;
        self.handle_rx_single_mpdu(hal, mpdu_no_fcs, radio_verified, dec.link_id, rx_word1, &mut tap_write);
    }

    fn handle_rx_single_mpdu<F: FnMut(&[u8])>(
        &mut self,
        hal: &mut dyn RadioHal,
        mpdu_in: &[u8],
        radio_verified: bool,
        link_id: u8,
        rx_word1: u32,
        tap_write: &mut F,
    ) {
        if mpdu_in.len() < 10 { return; }
        let fc = u16::from_le_bytes([mpdu_in[0], mpdu_in[1]]);
        let ftype = (fc >> 2) & 0x3;
        let fsub = (fc >> 4) & 0xF;
        let to_ds = ((fc >> 8) & 1) != 0;
        let mut ra = [0u8; 6];
        ra.copy_from_slice(&mpdu_in[4..10]);
        let reply_meta = self.mgmt_meta(link_id, true);

        if ftype == 0 && mpdu_in.len() >= 24 {
            let mut sa = [0u8; 6];
            sa.copy_from_slice(&mpdu_in[10..16]);
            if !self.is_own_bssid(&ra) && ra != BROADCAST_MAC {
                self.obss_rx_frames[(link_id as usize).min(1)] += 1;
                return;
            }
            if fsub == 8 && !self.is_own_bssid(&sa) {
                self.obss_rx_frames[(link_id as usize).min(1)] += 1;
                return;
            }
            match fsub {
                4 => {
                    if self.hidden_ssid && extract_ssid_ie(&mpdu_in[24..]).as_deref() != Some(&self.ssid) {
                        return;
                    }
                    self.stats.probes += 1;
                    let resp = self.build_probe_resp(sa, link_id);
                    let _ = self.tx(hal, &resp, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                }
                11 if self.is_own_bssid(&ra) => {
                    self.stats.auths += 1;
                    let auth_body = &mpdu_in[24..];
                    let mut peer_mld = None;
                    if auth_body.len() >= 8 {
                        let alg_rx = u16::from_le_bytes([auth_body[0], auth_body[1]]);
                        let seq_rx = u16::from_le_bytes([auth_body[2], auth_body[3]]);
                        if alg_rx == AUTH_ALG_SAE && seq_rx == 1 {
                            let gid = u16::from_le_bytes([auth_body[6], auth_body[7]]);
                            let fixed = 8 + if gid == 19 { 96 } else if gid == 20 { 144 } else { 0 };
                            if fixed > 8 && auth_body.len() > fixed {
                                peer_mld = extract_peer_mlo_info(&auth_body[fixed..]).0;
                            }
                        }
                    }
                    if !self.is_mac_allowed(&sa) || peer_mld.map(|m| !self.is_mac_allowed(&m)).unwrap_or(false) {
                        self.stats.acl_reject += 1;
                        let alg_rx = if auth_body.len() >= 2 { u16::from_le_bytes([auth_body[0], auth_body[1]]) } else { AUTH_ALG_OPEN };
                        let seq_rx = if auth_body.len() >= 4 { u16::from_le_bytes([auth_body[2], auth_body[3]]) } else { 1 };
                        self.log("WARN", "acl", format!("Rejected Auth Req from {} on Link {link_id}", fmt_mac(&sa)));
                        let resp = self.build_auth_resp(sa, link_id, alg_rx, if alg_rx == AUTH_ALG_SAE { seq_rx } else { 2 }, STATUS_UNSPECIFIED, &[]);
                        let _ = self.tx(hal, &resp, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                        return;
                    }
                    let (alg, seq, st_code, mut extra) = self.sec.handle_auth(sa, auth_body, link_id, peer_mld);
                    let is_mlo = self.sec.stas.get(&sa).map(|s| s.is_mlo).unwrap_or(false);
                    if alg == AUTH_ALG_SAE && self.dual_band && is_mlo && (st_code == STATUS_SUCCESS || st_code == STATUS_SAE_HASH_TO_ELEMENT) {
                        let bi_tu = beacon_interval_ms_to_tu(self.beacon_interval_ms);
                        extra.extend_from_slice(&build_basic_ml_ie(
                            self.ap_mld_mac, link_id, true, false, false, true, 0, bi_tu, self.link1_bssid, &[],
                        ));
                    }
                    let resp = self.build_auth_resp(sa, link_id, alg, seq, st_code, &extra);
                    let _ = self.tx(hal, &resp, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                }
                0 | 2 if self.is_own_bssid(&ra) => {
                    self.stats.assocs += 1;
                    let ie_off = if fsub == 2 { 34 } else { 28 };
                    let assoc_ies = if mpdu_in.len() > ie_off { &mpdu_in[ie_off..] } else { &[] };
                    let (peer_mld, partners) = if !assoc_ies.is_empty() { extract_peer_mlo_info(assoc_ies) } else { (None, HashMap::new()) };
                    if !self.is_mac_allowed(&sa) || peer_mld.map(|m| !self.is_mac_allowed(&m)).unwrap_or(false) {
                        self.stats.acl_reject += 1;
                        let resp = self.build_assoc_resp(sa, fsub == 2, link_id, STATUS_UNSPECIFIED);
                        let _ = self.tx(hal, &resp, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                        return;
                    }
                    let sta_mfpc = rsn_caps_from_ies(assoc_ies)
                        .is_some_and(|c| (c & RSN_CAP_MFPC) != 0);
                    let need_sae = matches!(self.sec.mode.as_str(), "wpa3" | "wpa3-gcmp256");
                    if (need_sae && !self.sec.stas.get(&sa).map(|s| s.sae_complete).unwrap_or(false))
                        || (self.sec.mode == "wpa2" && self.sec.pmf_required && !sta_mfpc)
                    {
                        let resp = self.build_assoc_resp(sa, fsub == 2, link_id, STATUS_UNSPECIFIED);
                        let _ = self.tx(hal, &resp, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                        return;
                    }
                    let (phy_mode, eht_gi) = sta_phy(assoc_ies, peer_mld);
                    match eht_gi {
                        Some(gi) => self.sta_eht_gi.insert(sa, gi),
                        None => self.sta_eht_gi.remove(&sa),
                    };
                    let sta_max_ampdu = sta_max_ampdu_bytes(assoc_ies);
                    match sta_max_ampdu {
                        Some(b) => self.sta_max_ampdu.insert(sa, b),
                        None => self.sta_max_ampdu.remove(&sa),
                    };
                    self.log("INFO", "ap", format!(
                        "Assoc OK on Link {link_id} for {} ({phy_mode}, max_ampdu={:?} B, mld={})",
                        fmt_mac(&sa), sta_max_ampdu, peer_mld.is_some()
                    ));
                    let now = self.now_ns();
                    let mut links = HashSet::new();
                    links.insert(link_id);
                    let mut lmacs = HashMap::new();
                    lmacs.insert(link_id, sa);
                    self.link_mac_to_sta.insert(sa, sa);
                    if let Some(mld) = peer_mld { self.link_mac_to_sta.insert(mld, sa); }
                    for (plid, pmac) in partners {
                        if self.is_link_operational(plid) {
                            links.insert(plid);
                            lmacs.insert(plid, pmac);
                            self.link_mac_to_sta.insert(pmac, sa);
                        }
                    }
                    self.station_links.insert(sa, links);
                    self.sta_link_macs.insert(sa, lmacs);
                    self.sta_link_last_rx_ns.retain(|&(s, _), _| s != sa);
                    self.sta_link_last_rx_ns.insert((sa, link_id), now);
                    self.station_last_link.insert(sa, link_id);
                    self.sta_last_seq.retain(|&(s, _), _| s != sa);
                    self.ps_sleeping_links.retain(|&(s, _), _| s != sa);
                    self.ps_queues.remove(&sa);
                    self.clear_sta_ba_state(hal, sa);
                    hal.flush_dedup();
                    self.ensure_sta_meta(sa, Some(phy_mode));
                    let resp = self.build_assoc_resp(sa, fsub == 2, link_id, STATUS_SUCCESS);
                    let _ = self.tx(hal, &resp, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                    if self.sec.enabled() {
                        if let Some(m1) = self.sec.start_4way(sa, peer_mld, Some(peer_mld.is_some()), sta_mfpc) {
                            let sc = self.next_seq_ctrl();
                            let f = build_eapol_mpdu(&sa, &self.link_bssid(link_id), sc, &m1);
                            if self.tx(hal, &f, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                                self.stats.eapol_tx += 1;
                            }
                            self.eapol_pending.insert(sa, EapolPending {
                                body: m1, link_id, retries_left: 6, next_tx_ns: now + 25_000_000,
                            });
                        }
                    } else if eht_gi.is_some() {
                        self.schedule_addba_tx(sa, link_id, 0);
                    }
                }
                10 | 12 if self.is_own_bssid(&ra) => {
                    let sa_key = self.link_mac_to_sta.get(&sa).copied().unwrap_or(sa);
                    // PL `wifi8_crypto` bypasses all management frames: ALWAYS decrypt PMF in SW!
                    if (mpdu_in[1] & 0x40) != 0 {
                        let _ = self.sec.decrypt_rx_mgmt(mpdu_in, &sa_key);
                        self.sync_sec_stats();
                    }
                    self.remove_sta_all_state(hal, sa_key);
                }
                13 if self.is_own_bssid(&ra) && mpdu_in.len() >= 28 => {
                    let sa_key = self.link_mac_to_sta.get(&sa).copied().unwrap_or(sa);
                    let owned_mpdu;
                    // PL `wifi8_crypto` bypasses all management frames: ALWAYS decrypt PMF Action in SW!
                    let mpdu = if (mpdu_in[1] & 0x40) != 0 {
                        let dec = self.sec.decrypt_rx_mgmt(mpdu_in, &sa_key);
                        self.sync_sec_stats();
                        let Some(d) = dec else { return; };
                        if d.len() < 28 { return; }
                        owned_mpdu = d;
                        &owned_mpdu[..]
                    } else {
                        mpdu_in
                    };
                    let (cat, act) = (mpdu[24], mpdu[25]);
                    if cat == 3 && act == 0 && mpdu.len() >= 33 {
                        let dialog = mpdu[26];
                        let ba_param = u16::from_le_bytes([mpdu[27], mpdu[28]]);
                        let ssn = (u16::from_le_bytes([mpdu[31], mpdu[32]]) >> 4) & 0xFFF;
                        self.stats.addba_rx += 1;
                        let sc = self.next_seq_ctrl();
                        let mut resp_f = if self.block_ack && !self.decline_rx_addba {
                            let tid = ((ba_param >> 2) & 0xF) as u8;
                            let req_win = (ba_param >> 6) & 0x3FF;
                            let win_sz = if req_win > 0 { req_win.min(64) } else { 64 };
                            // Strictly clear bit 0 (A-MSDU not supported on UL BA RX path)
                            let resp_param = 2u16 | (u16::from(tid) << 2) | (win_sz << 6);
                            self.ba_rx_sessions.insert(
                                (sa_key, tid),
                                BaRxSession {
                                    win_size: win_sz,
                                    start_sn: ssn,
                                    link_id,
                                    rx_win: BlockAckRxWindow::new(win_sz, ssn),
                                },
                            );
                            self.stats.addba_accepted += 1;
                            build_addba_resp(&sa, &self.link_bssid(link_id), sc, dialog, resp_param, STATUS_SUCCESS)
                        } else {
                            build_addba_resp(&sa, &self.link_bssid(link_id), sc, dialog, ba_param & !1u16, 37)
                        };
                        // PL `wifi8_crypto` bypasses all management frames: ALWAYS encrypt PMF Action in SW!
                        resp_f = self.sec.encrypt_tx_mgmt(&resp_f, &sa_key, None);
                        let _ = self.tx(hal, &resp_f, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() });
                    } else if cat == 3 && act == 1 && mpdu.len() >= 33 {
                        let dialog = mpdu[26];
                        let st_code = u16::from_le_bytes([mpdu[27], mpdu[28]]);
                        let ba_param = u16::from_le_bytes([mpdu[29], mpdu[30]]);
                        let tid = ((ba_param >> 2) & 0xF) as u8;
                        let pend = self.addba_pending.get(&(sa_key, tid)).cloned();
                        // Verify dialog token when an ADDBA Request is pending (ignore stale responses)
                        if let Some(ref p) = pend {
                            if p.dialog != dialog {
                                return;
                            }
                        }
                        self.addba_pending.remove(&(sa_key, tid));
                        if st_code == STATUS_SUCCESS && self.block_ack {
                            self.addba_backoff_until_ns.remove(&(sa_key, tid));
                            let win_sz = ((ba_param >> 6) & 0x3FF).max(1);
                            let start_sn = pend
                                .as_ref()
                                .map(|p| p.start_sn)
                                .unwrap_or_else(|| *self.qos_seq.get(&(sa_key, tid)).unwrap_or(&0));
                            let mut new_win = BlockAckTxWindow::new(
                                sa_key,
                                tid,
                                win_sz,
                                start_sn,
                                link_id,
                                self.ack_gate_ba,
                                self.max_inflight_bursts,
                            );
                            if let Some(p) = pend.as_ref().filter(|p| !p.saved_arf.is_empty()) {
                                new_win.restore_arf(&p.saved_arf);
                            } else if let Some(prev) = self.ba_tx_window.get(&(sa_key, tid)) {
                                new_win.restore_arf(&prev.snapshot_arf());
                            }
                            if self.sec.enabled() && self.sta_hw_crypto_active(&sa_key, false, link_id) {
                                new_win.hw_crypto_overhead = self.sec.overhead_bytes;
                            }
                            if self.eht_retry.get(&(sa_key, link_id)) == Some(&None) {
                                new_win.ls_mut(link_id).mcs = Some(0);
                            }
                            self.ba_tx_window.insert((sa_key, tid), new_win);
                            self.stats.ba_tx_sessions += 1;
                            self.log("INFO", "ap", format!("ADDBA Resp OK on Link {link_id} for {} (tid={tid}, win={win_sz})", fmt_mac(&sa_key)));
                        } else {
                            self.addba_backoff_until_ns.insert((sa_key, tid), self.now_ns() + 3_000_000_000);
                            self.log("WARN", "ap", format!("ADDBA Resp declined (status={st_code}) on Link {link_id} for {} (tid={tid})", fmt_mac(&sa_key)));
                            if self.eht_retry.get(&(sa_key, link_id)) == Some(&None) {
                                self.activate_nonht_fallback(hal, sa_key, tid, link_id);
                            }
                        }
                    } else if cat == 3 && act == 2 && mpdu.len() >= 30 {
                        let delba = u16::from_le_bytes([mpdu[26], mpdu[27]]);
                        let init_flag = ((delba >> 11) & 1) != 0;
                        let tid = ((delba >> 12) & 0xF) as u8;
                        if init_flag {
                            self.ba_rx_sessions.remove(&(sa_key, tid));
                        } else {
                            if tid == 0 {
                                self.fastpath.flush_sta(hal, &sa_key);
                            }
                            let prev = self.ba_tx_window.remove(&(sa_key, tid));
                            self.addba_pending.remove(&(sa_key, tid));
                            self.purge_ack_owner_for_sta(sa_key, Some(tid), None);
                            if let Some(p) = prev {
                                self.schedule_addba_tx(sa_key, link_id, tid);
                                if let Some(ent) = self.addba_pending.get_mut(&(sa_key, tid)) {
                                    ent.saved_arf = p.snapshot_arf();
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if ftype == 1 {
            let lid_idx = (link_id as usize).min(1);
            if fsub == 8 && mpdu_in.len() >= 20 && ra == self.link_bssid(link_id) {
                // P0-5: PL `AmpduTracker` is the sole immediate SIFS Compressed BA transmitter on BAR.
                // PS strictly advances its UL RX reorder window and flushes delivered frames to TAP
                // without emitting a conflicting duplicate software BA!
                let mut ta = [0u8; 6];
                ta.copy_from_slice(&mpdu_in[10..16]);
                let ta_key = self.link_mac_to_sta.get(&ta).copied().unwrap_or(ta);
                let bar_ctrl = u16::from_le_bytes([mpdu_in[16], mpdu_in[17]]);
                let tid = ((bar_ctrl >> 12) & 0xF) as u8;
                let bar_ssn = (u16::from_le_bytes([mpdu_in[18], mpdu_in[19]]) >> 4) & 0xFFF;
                if let Some(sess) = self.ba_rx_sessions.get_mut(&(ta_key, tid)) {
                    let (flushed, _ba_ssn, _ba_bmp) = sess.rx_win.on_bar(bar_ssn);
                    for eth in flushed {
                        tap_write(&eth);
                    }
                }
            } else if fsub == 10 && mpdu_in.len() >= 16 && ra == self.link_bssid(link_id) {
                // PS-Poll: peer woke up on this link.
                let mut ta = [0u8; 6];
                ta.copy_from_slice(&mpdu_in[10..16]);
                let ta_key = self.link_mac_to_sta.get(&ta).copied().unwrap_or(ta);
                if self.ps_sleeping_links.remove(&(ta_key, link_id)).is_some() {
                    let now = self.now_ns();
                    self.drain_ps_queue_link(hal, ta_key, link_id);
                    self.drain_tx_q(hal, Some(now));
                }
            } else if fsub == 13 && mpdu_in.len() >= 10 && ra == self.link_bssid(link_id) {
                // Single authoritative ordinary-ACK owner per link: ONE ACK can NEVER complete two frames!
                self.stats.dl_ack_rx += 1;
                let ack_ns = self.now_ns();
                match self.ack_owner[lid_idx].take() {
                    Some(AckOwner::Ordinary(acked_arq)) => {
                        self.stats.tx_unicast_acked += 1;
                        if let Some(sta_arf) = acked_arq.sta_arf {
                            self.sta_link_tx_fail_streak.insert((sta_arf, link_id), 0);
                            if link_id == 0 { self.sta_link_last_rx_ns.insert((sta_arf, 0), ack_ns); }
                        }
                        if acked_arq.fmt != FMT_NON_HT && acked_arq.payload.len() >= 14 {
                            let mut da = [0u8; 6];
                            da.copy_from_slice(&acked_arq.payload[8..14]);
                            let da_key = self.link_mac_to_sta.get(&da).copied().unwrap_or(da);
                            if !self.sta_nonht_links.contains(&(da_key, link_id)) {
                                self.eht_retry.remove(&(da_key, link_id));
                            }
                            self.sta_eht_ever_acked.insert((da_key, link_id));
                            self.sta_eht_arq_fails.remove(&(da_key, link_id));
                        } else if acked_arq.fmt == FMT_NON_HT && acked_arq.arf_track {
                            if let Some(sta_arf) = acked_arq.sta_arf {
                                self.note_nonht_outcome(sta_arf, link_id, true, acked_arq.was_retried, false);
                            }
                        }
                        self.pump_ordinary_tx_q(hal, link_id);
                    }
                    Some(AckOwner::SingleMpdu { sta: b_sta, tid: b_tid, sn }) => {
                        let max_m = self.max_mcs(link_id, true);
                        let is_mlo = self.sec.stas.get(&b_sta).map(|s| s.is_mlo).unwrap_or(false);
                        let allow_fb = self.eht_nonht_auto_fallback && !is_mlo;
                        if let Some(win) = self.ba_tx_window.get_mut(&(b_sta, b_tid)) {
                            let out = win.on_single_ack(link_id, sn);
                            self.stats.ba_acked_mpdus += out.acked as u64;
                            self.stats.tx_unicast_acked += out.acked as u64;
                            if out.acked > 0 {
                                self.eht_retry.remove(&(b_sta, link_id));
                                self.sta_eht_ever_acked.insert((b_sta, link_id));
                                self.sta_link_tx_fail_streak.insert((b_sta, link_id), 0);
                                if link_id == 0 { self.sta_link_last_rx_ns.insert((b_sta, 0), ack_ns); }
                            }
                            for sample in &out.resolved_bursts {
                                let _ = win.note_burst_outcome(link_id, sample, max_m, allow_fb);
                            }
                        }
                        self.pump_ordinary_tx_q(hal, link_id);
                    }
                    None => {}
                }
            } else if fsub == 9 && mpdu_in.len() >= 28 && ra == self.link_bssid(link_id) {
                let mut ta = [0u8; 6];
                ta.copy_from_slice(&mpdu_in[10..16]);
                let ta_key = self.link_mac_to_sta.get(&ta).copied().unwrap_or(ta);
                let now = self.now_ns();
                let ba_ctrl = u16::from_le_bytes([mpdu_in[16], mpdu_in[17]]);
                let ssc = u16::from_le_bytes([mpdu_in[18], mpdu_in[19]]);
                let ba_type = (ba_ctrl >> 1) & 0xF;
                let tid = ((ba_ctrl >> 12) & 0xF) as u8;
                let ssn = (ssc >> 4) & 0xFFF;
                let bitmap_slice = if mpdu_in.len() >= 52 { &mpdu_in[20..52] } else { &mpdu_in[20..28] };
                self.stats.ba_rx += 1;
                if ba_type == 2 {
                    let key = if self.ba_tx_window.contains_key(&(ta_key, tid)) { (ta_key, tid) } else { (ta, tid) };
                    // The PL already processed this copy. FLUSH_STA hands the window back.
                    // Record per-link BA counts, RSSI, and liveness before returning so dual-link
                    // rate adaptation and sleep-mark clearing stay accurate on both links.
                    if tid == 0 && self.fastpath.is_sta_slot_busy(&key.0) {
                        let acked: u32 = bitmap_slice.iter().map(|b| b.count_ones()).sum();
                        let e = self.pl_ba_obs.entry((key.0, link_id)).or_insert((0, 0));
                        e.0 = e.0.saturating_add(1);
                        e.1 = e.1.saturating_add(acked);
                        self.sta_link_last_rx_ns.insert((key.0, link_id), now);
                        *self.sta_link_auth_rx.entry((key.0, link_id)).or_insert(0) += 1;
                        self.sta_link_tx_fail_streak.insert((key.0, link_id), 0);
                        self.record_sta_rssi(key.0, link_id, rx_word1);
                        // !HEURISTIC!: 20 ms guard prevents an in-flight pre-PM=1 BA from clearing a fresh sleep mark.
                        if self.ps_sleeping_links.get(&(key.0, link_id)).is_some_and(|&t0| {
                            t0 == 0 || now.saturating_sub(t0) >= 20_000_000
                        }) {
                            self.ps_sleeping_links.remove(&(key.0, link_id));
                        }
                        return;
                    }
                    let max_m = self.max_mcs(link_id, true);
                    let is_mlo = self.sec.stas.get(&key.0).map(|s| s.is_mlo).unwrap_or(false);
                    let allow_fb = self.eht_nonht_auto_fallback && !is_mlo;
                    let csma_en = self.csma_en;
                    let mut trigger_fb = false;
                    let mut outcome_opt = None;
                    if let Some(win) = self.ba_tx_window.get_mut(&key) {
                        let out = win.on_block_ack(ssn, bitmap_slice, link_id, now, csma_en);
                        for sample in &out.resolved_bursts {
                            if win.note_burst_outcome(link_id, sample, max_m, allow_fb) {
                                trigger_fb = true;
                            }
                        }
                        outcome_opt = Some(out);
                    }
                    if let Some(out) = outcome_opt {
                        let lost_tot = out.dropped + out.retired;
                        self.stats.ba_acked_mpdus += out.acked as u64;
                        self.stats.tx_unicast_acked += out.acked as u64;
                        self.stats.tx_unicast_dropped += lost_tot as u64;
                        self.stats.tx_retry_fail += lost_tot as u64;
                        if lost_tot > 0 {
                            if let Some(m) = self.sta_meta.get_mut(&key.0) {
                                m.tx_drops += lost_tot as u64;
                            }
                            self.note_link_tx_failure(key.0, link_id);
                        }
                        // Gate Link-1/link-health updates strictly on valid, session-matching,
                        // relevant BAs so stray/duplicate BAs can NEVER spoof Link 1 health!
                        if out.relevant {
                            self.sta_link_last_rx_ns.insert((key.0, link_id), now);
                            if self.ps_sleeping_links.remove(&(key.0, link_id)).is_some() {
                                self.drain_ps_queue_link(hal, key.0, link_id);
                            }
                            if out.acked > 0 {
                                self.eht_retry.remove(&(key.0, link_id));
                                self.sta_eht_ever_acked.insert((key.0, link_id));
                                *self.sta_link_auth_rx.entry((key.0, link_id)).or_insert(0) += 1;
                                self.sta_link_tx_fail_streak.insert((key.0, link_id), 0);
                            }
                            self.record_sta_rssi(key.0, link_id, rx_word1);
                            self.maybe_steer_last_link(key.0, link_id, now);
                            // P0-4 FIX: Release `AckOwner::SingleMpdu` whenever that S-MPDU burst
                            // is no longer actively in flight on `link_id` (whether ACKed, NACKed
                            // to `needs_retx=true`, or dropped!). Previously checking
                            // `!in_flight.contains_key(sn)` leaked `AckOwner::SingleMpdu` forever
                            // when a BA NACKed an S-MPDU, deadlocking both BA retx and `ordinary_tx_q`!
                            let release_smpdu = match &self.ack_owner[lid_idx] {
                                Some(AckOwner::SingleMpdu { sta, tid: t, sn }) if *sta == key.0 && *t == tid => {
                                    self.ba_tx_window
                                        .get(&key)
                                        .map(|w| !w.is_smpdu_inflight_on_link(link_id, *sn))
                                        .unwrap_or(true)
                                }
                                _ => false,
                            };
                            if release_smpdu {
                                self.ack_owner[lid_idx] = None;
                                self.pump_ordinary_tx_q(hal, link_id);
                            }
                        }
                        if let Some(adv_ssn) = out.advance_bar_ssn {
                            let bar_ra = self.sta_link_macs.get(&key.0).and_then(|m| m.get(&link_id)).copied().unwrap_or(key.0);
                            let bar = build_bar(&bar_ra, &self.link_bssid(link_id), tid, adv_ssn);
                            let meta = self.mgmt_meta(link_id, true);
                            if self.tx(hal, &bar, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                                self.stats.bar_tx += 1;
                            }
                        }
                        if trigger_fb {
                            self.activate_nonht_fallback(hal, key.0, tid, link_id);
                        }
                    }
                }
            }
        } else if ftype == 2 && to_ds && self.is_own_bssid(&ra) && mpdu_in.len() >= 24 {
            let mut sa_ota = [0u8; 6];
            sa_ota.copy_from_slice(&mpdu_in[10..16]);
            let sa = self.link_mac_to_sta.get(&sa_ota).copied().unwrap_or(sa_ota);
            let now = self.now_ns();
            self.record_sta_rssi(sa, link_id, rx_word1);
            if self.stations.contains_key(&sa) {
                // Per-link power-save tracking: a Link 1 PM=1 QoS-Null NEVER stalls Link 0 DL!
                if (fc & 0x1000) != 0 {
                    let newly_sleeping = !self.ps_sleeping_links.contains_key(&(sa, link_id));
                    if newly_sleeping {
                        self.ps_sleeping_links.insert((sa, link_id), now);
                        if let Some(win) = self.ba_tx_window.get_mut(&(sa, 0)) {
                            if win.cancel_link(link_id) > 0 {
                                let lid_idx = (link_id as usize).min(1);
                                if matches!(&self.ack_owner[lid_idx], Some(AckOwner::SingleMpdu { sta: s, tid: 0, .. }) if *s == sa) {
                                    self.ack_owner[lid_idx] = None;
                                }
                                let partner = link_id ^ 1;
                                let partner_awake = self.is_link_operational(partner)
                                    && self.station_links.get(&sa).is_some_and(|s| s.contains(&partner))
                                    && !self.is_sta_link_sleeping(sa, partner);
                                if partner_awake {
                                    self.drain_tx_q(hal, Some(now));
                                }
                            }
                        }
                    }
                } else if self.ps_sleeping_links.remove(&(sa, link_id)).is_some() {
                    self.drain_ps_queue_link(hal, sa, link_id);
                    self.drain_tx_q(hal, Some(now));
                }
            }
            // Exclude Null-Data / QoS-Null frames from link eligibility, `sta_link_last_rx_ns`,
            // and steering so stray Link 1 Null frames can NEVER blackhole DL traffic!
            if fsub == 4 || fsub == 12 { return; }
            let sc = u16::from_le_bytes([mpdu_in[22], mpdu_in[23]]);
            let rx_sn = (sc >> 4) & 0xFFF;
            let qos_tid: Option<u8> = if (fsub & 0x8) != 0 && mpdu_in.len() >= 26 {
                Some(mpdu_in[24] & 0xF)
            } else {
                None
            };
            let has_rx_ba = qos_tid
                .map(|t| self.ba_rx_sessions.contains_key(&(sa, t)))
                .unwrap_or(false);
            if self.sw_dedup && !has_rx_ba {
                let tid_i: i8 = qos_tid.map(|t| t as i8).unwrap_or(-1);
                if (fc & 0x0800) != 0 && self.sta_last_seq.get(&(sa, tid_i)) == Some(&sc) {
                    self.stats.sw_dup_drop += 1;
                    return;
                }
                self.sta_last_seq.insert((sa, tid_i), sc);
            }
            let mut hdr_len = if (fsub & 0x8) != 0 { 26usize } else { 24usize };
            if (fsub & 0x8) != 0 && (mpdu_in[1] & 0x80) != 0 { hdr_len += 4; }
            if is_eapol_mpdu(mpdu_in) {
                self.station_links.entry(sa).or_default().insert(link_id);
                self.sta_link_last_rx_ns.insert((sa, link_id), now);
                self.stats.eapol_rx += 1;
                let mut active: Vec<u8> = self.station_links.get(&sa).map(|s| s.iter().copied().collect()).unwrap_or_else(|| vec![link_id]);
                active.sort_unstable();
                let reply = self.sec.handle_eapol_rx(sa, &mpdu_in[hdr_len + 8..], link_id, Some(&active));
                self.sync_sec_stats();
                self.flush_pending_hw_key(hal);
                if let Some(m3) = reply {
                    let sc = self.next_seq_ctrl();
                    let f = build_eapol_mpdu(&sa_ota, &self.link_bssid(link_id), sc, &m3);
                    if self.tx(hal, &f, TxParams { mlo_meta: reply_meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                        self.stats.eapol_tx += 1;
                    }
                    self.eapol_pending.insert(sa, EapolPending {
                        body: m3, link_id, retries_left: 6, next_tx_ns: now + 100_000_000,
                    });
                } else if self.sec.is_authorized(&sa) {
                    self.eapol_pending.remove(&sa);
                    if self.sta_eht_gi.contains_key(&sa) {
                        self.schedule_addba_tx(sa, link_id, 0);
                    }
                    self.log("INFO", "sec", format!("Link {link_id} EAPOL M4 OK from {} -> AUTHORIZED ({})", fmt_mac(&sa_ota), self.sec.mode));
                }
                return;
            }
            let dec_buf;
            let mpdu = if self.sec.enabled() {
                if !self.sec.is_authorized(&sa) {
                    self.sec.stats.unauth_drop += 1;
                    self.sync_sec_stats();
                    return;
                }
                // A station keyed in the radio: the radio decrypts and its replay window is the
                // one of record, so only its mark admits a frame; software never decrypts.
                if self.sta_hw_crypto_active(&sa, false, link_id) {
                    if !radio_verified {
                        if (mpdu_in[1] & 0x40) != 0 {
                            self.sec.stats.radio_keyed_encrypted += 1;
                        } else {
                            self.sec.stats.unauth_drop += 1;
                        }
                        self.sync_sec_stats();
                        return;
                    }
                    mpdu_in
                } else {
                    let dec = self.sec.decrypt_rx_data(mpdu_in, &sa);
                    self.sync_sec_stats();
                    let Some(d) = dec else { return; };
                    dec_buf = d;
                    &dec_buf[..]
                }
            } else {
                mpdu_in
            };
            let tap_sa = self
                .sec
                .stas
                .get(&sa)
                .filter(|s| s.is_mlo && self.sta_link_macs.get(&sa).map(|m| m.len() > 1).unwrap_or(false))
                .map(|s| s.sta_mld_mac)
                .unwrap_or(sa_ota);
            let Some(eth) = wifi_to_eth(mpdu, Some(&tap_sa)) else { return; };
            let learn = self.fastpath_learns() && self.stations.contains_key(&sa);
            self.fastpath.observe_lan(hal, &eth, sa, true, learn, now);
            self.station_links.entry(sa).or_default().insert(link_id);
            self.sta_link_last_rx_ns.insert((sa, link_id), now);
            *self.sta_link_auth_rx.entry((sa, link_id)).or_insert(0) += 1;
            // Uplink data alone cannot prove the primary downlink recovered.
            if link_id != 0 {
                self.sta_link_tx_fail_streak.insert((sa, link_id), 0);
            }
            self.maybe_steer_last_link(sa, link_id, now);
            self.stats.rx_data += 1;
            let rx_b = eth.len() as u64;
            if link_id == 1 {
                self.stats.rx_bytes_l1 += rx_b;
                self.stats.rx_packets_l1 += 1;
            } else {
                self.stats.rx_bytes_l0 += rx_b;
                self.stats.rx_packets_l0 += 1;
            }
            if self.stations.contains_key(&sa) {
                let m = self.ensure_sta_meta(sa, None);
                m.rx_packets += 1;
                m.rx_bytes += rx_b;
            }
            // While the PL carries connections of this station, the numbers it consumes never
            // reach software: deliver at once (duplicates dropped) instead of reordering.
            let pl_shares_tids = self.fastpath.is_sta_slot_busy(&sa);
            if let Some(tid_u) = qos_tid {
                if let Some(sess) = self.ba_rx_sessions.get_mut(&(sa, tid_u)) {
                    let prev_dups = sess.rx_win.dup_drops;
                    let ordered = if pl_shares_tids {
                        sess.rx_win.pass_mpdu(rx_sn, eth)
                    } else {
                        sess.rx_win.receive_mpdu(rx_sn, eth)
                    };
                    self.stats.sw_dup_drop += sess.rx_win.dup_drops.saturating_sub(prev_dups);
                    for frame in ordered {
                        tap_write(&frame);
                    }
                    return;
                }
            }
            tap_write(&eth);
        }
    }

    // -----------------------------------------------------------------------
    // Downlink TAP -> Wi-Fi TX & Timers (`handle_tap_eth`, `drain_tx_q`)
    // -----------------------------------------------------------------------
    fn wide_tx_fmt(&self) -> u8 {
        if self.tx_format == "uhr" { FMT_UHR_MU } else { FMT_EHT_MU }
    }

    fn eth_to_80211_data(
        &mut self,
        eth: &[u8],
        link_id: u8,
        qos: bool,
        tid: u8,
        seq_num: Option<u16>,
    ) -> Option<(Vec<u8>, u8)> {
        if eth.len() < 14 || eth.len() > MAX_ETH_FRAME { return None; }
        let mut da = [0u8; 6];
        da.copy_from_slice(&eth[0..6]);
        let is_mcast = (da[0] & 1) != 0;
        let da_key = if is_mcast { da } else { self.link_mac_to_sta.get(&da).copied().unwrap_or(da) };
        if !is_mcast && !self.stations.contains_key(&da_key) { return None; }
        if is_mcast && self.stations.is_empty() { return None; }
        if self.sec.enabled() && !is_mcast && !self.sec.is_authorized(&da_key) {
            self.sec.stats.unauth_drop += 1;
            self.sync_sec_stats();
            return None;
        }
        let da_ota = if is_mcast {
            da
        } else {
            self.sta_link_macs.get(&da_key).and_then(|m| m.get(&link_id)).copied().unwrap_or(da_key)
        };
        let sn = seq_num.unwrap_or_else(|| { let sc = self.next_seq_ctrl(); sc >> 4 });
        let mut mpdu = eth_to_80211_qos(eth, &self.link_bssid(link_id), &da_ota, qos, tid, 0, sn)?;
        // Keep software AEAD authoritative whenever PL `f_crypto` does not handle the frame
        // (on `v11`: 4-STA MLO + 2-link GTK + 64 KiB A-MPDU offloaded; on `v10d`: legacy guard).
        if self.sec.enabled() && !self.sta_hw_crypto_active(&da_key, is_mcast, link_id) {
            mpdu = self.sec.encrypt_tx_data(&mpdu, &da_key, link_id)?;
        }
        let rate_idx = if is_mcast || is_ctrl_l3(eth) || mpdu.len() < 120 {
            0
        } else {
            self.get_nonht_rate_idx(da_key, link_id)
        };
        Some((mpdu, rate_idx))
    }

    #[allow(clippy::too_many_arguments)]
    fn send_data_now(
        &mut self,
        hal: &mut dyn RadioHal,
        mpdu: &[u8],
        rate_idx: u8,
        meta: u32,
        extra: usize,
        link_id: u8,
        is_unicast: bool,
        fmt: u8,
        bw: u8,
        gi_idx: u8,
        sta_id: Option<u16>,
        sta_key: Option<[u8; 6]>,
        arf_track: bool,
    ) -> Result<u64, String> {
        let lid_idx = (link_id as usize).min(1);
        let (wire_psdu, air_us, append_fcs) = if fmt != FMT_NON_HT {
            let psdu = build_ampdu_psdu(&[append_ieee_fcs(mpdu)], false, self.max_ampdu_bytes)?;
            let air = Self::air_us(psdu.len(), rate_idx, fmt, bw, gi_idx);
            (psdu, air, false)
        } else {
            let air = Self::air_us(mpdu.len(), rate_idx, FMT_NON_HT, BW_20MHZ, 0);
            (mpdu.to_vec(), air, true)
        };
        self.tx(hal, &wire_psdu, TxParams {
            rate_idx,
            fmt,
            bw: if fmt != FMT_NON_HT { bw } else { BW_20MHZ },
            mlo_meta: meta,
            gi_idx: if fmt != FMT_NON_HT { gi_idx } else { 0 },
            ldpc2x: fmt == FMT_UHR_MU,
            bss_color: self.bss_color,
            append_fcs,
            psdu_extra_bytes: if fmt != FMT_NON_HT { 0 } else { extra },
            sta_id,
            ..Default::default()
        })?;
        // Capture post-TX timestamp AFTER `hal.tx_frame` succeeds.
        let post_tx_ns = self.now_ns();
        if let Some(sta) = sta_key {
            if let Some(meta) = self.sta_meta.get_mut(&sta) {
                if link_id == 0 { meta.last_l0_tx_ns = Some(post_tx_ns); }
                else if link_id == 1 { meta.last_l1_tx_ns = Some(post_tx_ns); }
            }
        }
        if fmt != FMT_NON_HT {
            self.stats.tx_ampdu += 1;
        }
        if link_id == 1 {
            self.stats.tx_bytes_l1 += mpdu.len() as u64;
            self.stats.tx_packets_l1 += 1;
        } else {
            self.stats.tx_bytes_l0 += mpdu.len() as u64;
            self.stats.tx_packets_l0 += 1;
        }
        if is_unicast && self.arq_retries > 0 {
            let mut rb = mpdu.to_vec();
            if rb.len() >= 2 { rb[1] |= 0x08; }
            let retry_payload = if fmt != FMT_NON_HT {
                build_ampdu_psdu(&[append_ieee_fcs(&rb)], false, self.max_ampdu_bytes).unwrap_or(rb)
            } else {
                rb
            };
            // !HEURISTIC!: CSMA-aware ordinary ACK deadline (6 ms with CSMA, 2.5 ms without).
            let ack_margin_us = if self.csma_en { 6000u64 } else { 2500u64 };
            self.ack_owner[lid_idx] = Some(AckOwner::Ordinary(ArqPending {
                payload: retry_payload,
                rate_idx,
                meta,
                extra,
                retries_left: self.arq_retries,
                deadline_ns: post_tx_ns.saturating_add((air_us + ack_margin_us) * 1000),
                fmt,
                bw,
                gi_idx,
                sta_id,
                sta_arf: sta_key,
                arf_track,
                was_retried: false,
            }));
        }
        Ok(air_us)
    }

    /// Queue an ordinary unicast frame behind any in-flight `AckOwner` on `link_id` so back-to-back
    /// frames never blindly overwrite `ack_owner`, then immediately pump if the link is idle.
    fn enqueue_or_send_ordinary(&mut self, hal: &mut dyn RadioHal, link_id: u8, frame: QueuedOrdinaryFrame) {
        let lid_idx = (link_id as usize).min(1);
        self.ordinary_tx_q[lid_idx].push_back(frame);
        self.pump_ordinary_tx_q(hal, link_id);
    }

    // Sleeping peers retain FIFO order without stopping another station or the TAP reader.
    fn next_ordinary(&self, lid: usize) -> Option<usize> {
        self.ordinary_tx_q[lid].iter().position(|q| q.sta_key.is_none_or(|s| !self.is_sta_link_sleeping(s, lid as u8)))
    }

    fn pump_ordinary_tx_q(&mut self, hal: &mut dyn RadioHal, link_id: u8) {
        let lid_idx = (link_id as usize).min(1);
        if !self.is_link_operational(link_id) || self.ack_owner[lid_idx].is_some() {
            return;
        }
        let Some(pos) = self.next_ordinary(lid_idx) else { return; };
        let qf = self.ordinary_tx_q[lid_idx].remove(pos).unwrap();
        if self
            .send_data_now(
                hal,
                &qf.mpdu,
                qf.rate_idx,
                qf.meta,
                qf.extra,
                link_id,
                true,
                qf.fmt,
                qf.bw,
                qf.gi_idx,
                qf.sta_id,
                qf.sta_key,
                qf.arf_track,
            )
            .is_err()
        {
            // A rejected DMA submission leaves FIFO order and counters unchanged.
            self.ordinary_tx_q[lid_idx].insert(pos, qf);
        }
    }

    fn drain_ps_queue_link(&mut self, hal: &mut dyn RadioHal, sta: [u8; 6], link_id: u8) {
        let Some(mut q) = self.ps_queues.remove(&sta) else { return; };
        let mut remaining = VecDeque::new();
        let mut to_send = Vec::new();
        while let Some(item) = q.pop_front() {
            if item.link_id == link_id || !self.dual_band {
                to_send.push(item);
            } else {
                remaining.push_back(item);
            }
        }
        if !remaining.is_empty() {
            self.ps_queues.insert(sta, remaining);
        }
        let n = to_send.len();
        for (idx, mut item) in to_send.into_iter().enumerate() {
            if idx + 1 < n && item.mpdu.len() >= 2 {
                item.mpdu[1] |= 0x20; // More Data bit
            }
            self.stats.tx_data += 1;
            let arf = item.rate_idx > 0 && item.mpdu.len() >= 120;
            self.enqueue_or_send_ordinary(
                hal,
                link_id,
                QueuedOrdinaryFrame {
                    mpdu: item.mpdu,
                    rate_idx: item.rate_idx,
                    meta: item.meta,
                    extra: item.extra,
                    fmt: FMT_NON_HT,
                    bw: BW_20MHZ,
                    gi_idx: 0,
                    sta_id: None,
                    sta_key: Some(sta),
                    arf_track: arf,
                },
            );
        }
    }

    /// Enqueue an Ethernet frame from TAP into the AP TX pipeline and immediately drain TX queues.
    pub fn handle_tap_eth(&mut self, hal: &mut dyn RadioHal, eth: &[u8], now_ns: Option<u64>) {
        self.handle_tap_eth_ex(hal, eth, now_ns, false);
    }

    /// Enqueue an Ethernet frame from TAP WITHOUT triggering `drain_tx_q` on BA-window frames so
    /// the router loop can enqueue an entire TCP super-frame before
    /// invoking `drain_tx_q()` once. Control L3 frames (ARP/DHCP) and multicast still flush cleanly.
    pub fn handle_tap_eth_enq(&mut self, hal: &mut dyn RadioHal, eth: &[u8], now_ns: Option<u64>) {
        self.handle_tap_eth_ex(hal, eth, now_ns, true);
    }

    fn handle_tap_eth_ex(
        &mut self,
        hal: &mut dyn RadioHal,
        eth: &[u8],
        now_ns: Option<u64>,
        defer_drain: bool,
    ) {
        if self.acs.scanning || eth.len() < 14 { return; }
        let mut da = [0u8; 6];
        da.copy_from_slice(&eth[0..6]);
        let is_mcast = (da[0] & 1) != 0;
        let ctrl_l3 = is_ctrl_l3(eth);

        if is_mcast {
            let mut active: Vec<u8> = Vec::new();
            match self.mlo_policy {
                MloPolicy::Link0 => {
                    if self.is_link_operational(0) { active.push(0); }
                }
                MloPolicy::Link1 => {
                    if self.is_link_operational(1) { active.push(1); }
                }
                _ => {
                    for (sta_key, links) in &self.station_links {
                        if let Some(pin) = self.sta_overrides.get(sta_key).and_then(|o| o.pinned_link()) {
                            if self.is_link_operational(pin) {
                                active.push(pin);
                            }
                        } else {
                            for &l in links {
                                if self.is_link_operational(l) {
                                    active.push(l);
                                }
                            }
                        }
                    }
                    active.sort_unstable();
                    active.dedup();
                    if active.is_empty() && self.is_link_operational(0) {
                        active.push(0);
                    } else if active.is_empty() && self.is_link_operational(1) {
                        active.push(1);
                    }
                }
            }
            for lid in active {
                if let Some((mpdu, ri)) = self.eth_to_80211_data(eth, lid, false, 0, None) {
                    let extra = if self.sec.enabled()
                        && self.sta_hw_crypto_active(&da, true, lid)
                    {
                        self.sec.overhead_bytes
                    } else {
                        0
                    };
                    let meta = self.link_data_meta(lid, Some(self.primary_subband(lid)));
                    if self.send_data_now(hal, &mpdu, ri, meta, extra, lid, false, FMT_NON_HT, BW_20MHZ, 0, None, None, false).is_ok() {
                        self.stats.tx_data += 1;
                    }
                }
            }
            return;
        }

        let da_key = self.link_mac_to_sta.get(&da).copied().unwrap_or(da);
        if !self.stations.contains_key(&da_key) {
            return;
        }
        let t_now = now_ns.unwrap_or_else(|| self.now_ns());
        // TCP FIN / RST ends a carried connection; other packets teach the fast path connections.
        let learn = self.fastpath_learns();
        self.fastpath.observe_lan(hal, eth, da_key, false, learn, t_now);
        // The PL owns TID 0 until its `FLUSH_STA` reply hands back `next_sn`.
        let fp_owns_tid0 = self.fastpath.is_sta_slot_busy(&da_key);
        let ov = self.sta_overrides.get(&da_key).cloned().unwrap_or_default();
        let cand_links = self.select_tx_links(da_key, t_now, false, false);
        let lid = if let Some(&first) = cand_links.first() {
            first
        } else {
            // All operational links for this STA are currently sleeping (or policy link unavailable):
            // resolve ignoring PS so we buffer cleanly for the right TIM link.
            let ps_links = self.select_tx_links(da_key, t_now, false, true);
            let Some(&pl) = ps_links.first() else {
                return;
            };
            pl
        };
        let link_sleeping = self.is_sta_link_sleeping(da_key, lid);
        {
            let m = self.ensure_sta_meta(da_key, None);
            m.tx_packets += 1;
            m.tx_bytes += eth.len() as u64;
        }
        let ba = self.ba_tx_window.contains_key(&(da_key, 0));
        let sw_ba = !fp_owns_tid0 && ba;
        let wide = match self.tx_format.as_str() {
            "nonht" => false,
            "eht" | "uhr" => true,
            _ => self.bw_mhz >= 40 && ba,
        };
        if let Some(gi_idx) = self.effective_eht_gi(hal, &da_key).filter(|_| {
            wide && !ctrl_l3 && !ov.force_nonht && !self.sta_nonht_links.contains(&(da_key, lid))
                && (sw_ba || !link_sleeping)
        }) {
            if !fp_owns_tid0
                && self.block_ack
                && !ba
                && !self.addba_pending.contains_key(&(da_key, 0))
                && (!self.sec.enabled() || self.sec.is_authorized(&da_key))
                && t_now >= *self.addba_backoff_until_ns.get(&(da_key, 0)).unwrap_or(&0)
            {
                self.schedule_addba_tx(da_key, lid, 0);
            }
            // Cap sleeping STAs at 256 MPDUs; for awake STAs cap bulk frames (>256 B) at 256 MPDUs
            // so SW fallback never bloats TID 0 (blocking PL data-plane handoff) while small TCP
            // control/ACK and ICMP keepalive frames stay lossless.
            if sw_ba
                && (link_sleeping || eth.len() > 256)
                && self.ba_tx_window.get(&(da_key, 0)).is_some_and(|w| w.pending.len() >= 256)
            {
                self.stats.tx_unicast_dropped += 1;
                return;
            }
            // Learning a flow leaves TID 0 with software until SET_STA succeeds.
            let tx_tid = if fp_owns_tid0 { FP_SW_SIDE_TID } else { 0 };
            let sn = self.next_qos_seq(da_key, tx_tid);
            let Some((mpdu, _)) = self.eth_to_80211_data(eth, lid, true, tx_tid, Some(sn)) else { return; };
            self.stats.tx_data += 1;
            self.stats.tx_unicast_orig += 1;
            if sw_ba {
                let win = self.ba_tx_window.get_mut(&(da_key, 0)).unwrap();
                win.link_id = lid;
                win.pending.push_back((sn, mpdu));
                if link_sleeping {
                    self.stats.ps_buffered += 1;
                } else if !defer_drain {
                    self.drain_tx_q(hal, now_ns);
                }
                return;
            }
            let fmt = self.wide_tx_fmt();
            let eff_bw = self.link_bw_code(lid);
            let max_m = self.max_mcs(lid, true);
            let base_mcs = self.resolved_force_mcs(&da_key, lid).unwrap_or_else(|| {
                if self.eht_retry.contains_key(&(da_key, lid)) {
                    0
                } else {
                    self.ba_tx_window
                        .get(&(da_key, 0))
                        .map_or(max_m, |w| w.peek_mcs(lid, max_m))
                }
            });
            // Match `drain_tx_q` small-frame robustness so TID 6 TCP SYN-ACK / FIN / ICMP
            // control frames are never blasted at undecodable high-QAM MCS (e.g. MCS 13 in NLOS).
            let eff_mcs = if (fp_owns_tid0 || ov.force_mcs.is_none()) && mpdu.len() < 160 {
                base_mcs.min(1)
            } else {
                base_mcs
            };
            let meta = self.link_data_meta(lid, None);
            let aid = self.stations.get(&da_key).copied();
            let extra = if self.sec.enabled()
                && self.sta_hw_crypto_active(&da_key, false, lid)
                && !is_eapol_mpdu(&mpdu)
            {
                self.sec.overhead_bytes
            } else {
                0
            };
            self.enqueue_or_send_ordinary(
                hal,
                lid,
                QueuedOrdinaryFrame {
                    mpdu,
                    rate_idx: eff_mcs,
                    meta,
                    extra,
                    fmt,
                    bw: eff_bw,
                    gi_idx,
                    sta_id: aid,
                    sta_key: Some(da_key),
                    arf_track: false,
                },
            );
            return;
        }
        if let Some((mpdu, ri)) = self.eth_to_80211_data(eth, lid, false, 0, None) {
            let extra = if self.sec.enabled()
                && self.sta_hw_crypto_active(&da_key, false, lid)
                && !is_eapol_mpdu(&mpdu)
            {
                self.sec.overhead_bytes
            } else {
                0
            };
            let l0_mask = if ctrl_l3 || self.subband_mask == self.wide_subband_mask { self.primary_subband(0) } else { self.subband_mask };
            let meta = self.link_data_meta(lid, Some(if lid == 0 { l0_mask } else { self.primary_subband(lid) }));
            self.stats.tx_unicast_orig += 1;
            if link_sleeping {
                self.ps_queues.entry(da_key).or_default().push_back(PsBufferedFrame { mpdu, rate_idx: ri, meta, extra, link_id: lid });
                self.stats.ps_buffered += 1;
                return;
            }
            self.stats.tx_data += 1;
            let arf_track = !ctrl_l3 && mpdu.len() >= 120;
            self.enqueue_or_send_ordinary(
                hal,
                lid,
                QueuedOrdinaryFrame {
                    mpdu,
                    rate_idx: ri,
                    meta,
                    extra,
                    fmt: FMT_NON_HT,
                    bw: BW_20MHZ,
                    gi_idx: 0,
                    sta_id: None,
                    sta_key: Some(da_key),
                    arf_track,
                },
            );
        }
    }

    fn record_ba_tx(&mut self, sta: [u8; 6], tid: u8, lid: u8, prep: &PreparedAmpdu) {
        self.stats.tx_ampdu += 1;
        self.stats.tx_ba_ppdus += 1;
        self.stats.tx_ba_new_mpdus += prep.fresh_count as u64;
        self.stats.tx_ba_retx_mpdus += prep.n_retx as u64;
        if lid == 1 {
            self.stats.tx_bytes_l1 += prep.psdu.len() as u64;
            self.stats.tx_packets_l1 += prep.sent_sns.len() as u64;
        } else {
            self.stats.tx_bytes_l0 += prep.psdu.len() as u64;
            self.stats.tx_packets_l0 += prep.sent_sns.len() as u64;
        }
        // A multi-MPDU burst expects a BlockAck and must preserve any ordinary ACK owner.
        if prep.is_smpdu {
            let owner = &mut self.ack_owner[lid as usize];
            assert!(owner.is_none());
            *owner = Some(AckOwner::SingleMpdu { sta, tid, sn: prep.sent_sns[0] });
        }
    }

    pub fn drain_tx_q(&mut self, hal: &mut dyn RadioHal, now_ns_opt: Option<u64>) {
        if self.acs.scanning { return; }
        let t_ns = now_ns_opt.unwrap_or_else(|| self.now_ns());

        // Consume asynchronous proactive MLO steer events posted by `swifi-isac` worker (lock-free fast path)
        if self.isac_steer_pending.swap(false, Ordering::AcqRel) {
            let pending = self.csi_hub.lock().unwrap().take_pending_steer();
            if let Some((target_sta, risk)) = pending {
                self.apply_isac_proactive_steer(target_sta.as_deref(), risk);
            }
        }

        // IEEE 802.11bf Active Sounding Polls (`active_ndpa`, lock-free skip in passive/steer modes)
        let sounding_req = if self.isac_sounding_active.load(Ordering::Relaxed) {
            self.csi_hub.lock().unwrap().isac.poll_sounding(t_ns)
        } else {
            None
        };
        if let Some((target_sta, lid)) = sounding_req {
            if self.is_link_operational(lid) {
                let sta_key = if let Some(ref ts) = target_sta {
                    parse_mac(ts)
                        .ok()
                        .map(|b| self.link_mac_to_sta.get(&b).copied().unwrap_or(b))
                        .filter(|k| self.stations.contains_key(k))
                } else {
                    self.stations.keys().next().copied()
                };
                if let Some(sk) = sta_key {
                    let da_ota = self.sta_link_macs.get(&sk).and_then(|m| m.get(&lid)).copied().unwrap_or(sk);
                    let sc = self.next_seq_ctrl();
                    let frame = build_qos_null_poll(&da_ota, &self.link_bssid(lid), sc);
                    let meta = self.mgmt_meta(lid, true);
                    if self.tx(hal, &frame, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                        self.csi_hub.lock().unwrap().isac.record_sounding_sent();
                    }
                }
            }
        }

        // EAPOL retries
        let eapol_keys: Vec<[u8; 6]> = self.eapol_pending.keys().copied().collect();
        for sta in eapol_keys {
            let Some(ep) = self.eapol_pending.get(&sta).cloned() else { continue; };
            if self.sec.is_authorized(&sta) || !self.stations.contains_key(&sta) || !self.is_link_operational(ep.link_id) {
                self.eapol_pending.remove(&sta);
                continue;
            }
            if t_ns < ep.next_tx_ns { continue; }
            if ep.retries_left > 0 {
                let ra_ota = self.sta_link_macs.get(&sta).and_then(|m| m.get(&ep.link_id)).copied().unwrap_or(sta);
                let sc = self.next_seq_ctrl();
                let f = build_eapol_mpdu(&ra_ota, &self.link_bssid(ep.link_id), sc, &ep.body);
                if self.tx(hal, &f, TxParams { mlo_meta: self.mgmt_meta(ep.link_id, true), bss_color: self.bss_color, ..Default::default() }).is_ok() {
                    self.stats.eapol_tx += 1;
                    self.eapol_pending.insert(sta, EapolPending {
                        retries_left: ep.retries_left - 1, next_tx_ns: t_ns + 350_000_000, ..ep
                    });
                }
            } else {
                self.eapol_pending.remove(&sta);
            }
        }

        // Recovery must outlive the removed window, including failed ADDBA negotiation.
        while let Some((&(sta, lid), _)) = self.eht_retry.iter().find(|(key, deadline)| {
            deadline.is_some_and(|d| d <= t_ns) && !self.fastpath.is_sta_slot_busy(&key.0)
        }) {
            self.retry_eht(sta, lid, true);
        }

        // ADDBA TX retries (preserve initial `start_sn` across retransmissions, and for dual-link
        // MLDs alternate both operational links and both PMF AAD modes so Link 1 sleep/fade never
        // leaves an MLD stuck without a BlockAck TX window!).
        let addba_keys: Vec<([u8; 6], u8)> = self.addba_pending.keys().copied().collect();
        for key in addba_keys {
            let Some(ap) = self.addba_pending.get(&key).cloned() else { continue; };
            if !self.stations.contains_key(&key.0) || self.ba_tx_window.contains_key(&key) {
                self.addba_pending.remove(&key);
                continue;
            }
            let partner = ap.link_id ^ 1;
            let has_partner = self.is_link_operational(partner)
                && self.station_links.get(&key.0).is_some_and(|s| s.contains(&partner));
            let base_lid = if self.is_link_operational(ap.link_id) {
                ap.link_id
            } else if has_partner {
                partner
            } else {
                self.addba_pending.remove(&key);
                continue;
            };
            if t_ns < ap.next_tx_ns { continue; }
            if ap.retries_left > 0 {
                let alt_link = (((ap.retries_left - 1) >> 1) & 1) == 0;
                let tx_lid = if has_partner && alt_link && self.is_link_operational(ap.link_id) {
                    partner
                } else {
                    base_lid
                };
                let ra_ota = self.sta_link_macs.get(&key.0).and_then(|m| m.get(&tx_lid)).copied().unwrap_or(key.0);
                let sc = self.next_seq_ctrl();
                // The fast path sends TID 0 within the 256 MPDUs an EHT recipient's Block Ack covers.
                let long = key.1 == 0 && self.fastpath.active() && self.fastpath.cap_long_ampdu == Some(true)
                    && self.sta_eht_gi.contains_key(&key.0);
                let mut req = build_addba_req(&ra_ota, &self.link_bssid(tx_lid), sc, key.1, if long { 256 } else { 64 }, ap.start_sn, ap.dialog);
                // PL `wifi8_crypto` bypasses all management frames: ALWAYS encrypt PMF ADDBA Req in SW!
                let alt_aad = self.sec.stas.get(&key.0).filter(|s| s.is_mlo && (ap.retries_left & 1) != 0).map(|s| !s.mgmt_use_link_aad);
                req = self.sec.encrypt_tx_mgmt(&req, &key.0, alt_aad);
                if self.tx(hal, &req, TxParams { mlo_meta: self.mgmt_meta(tx_lid, true), bss_color: self.bss_color, ..Default::default() }).is_ok() {
                    self.stats.addba_tx += 1;
                    self.addba_pending.insert(key, AddbaPending {
                        link_id: base_lid, retries_left: ap.retries_left - 1, next_tx_ns: t_ns + 350_000_000, ..ap
                    });
                }
            } else {
                self.addba_pending.remove(&key);
                self.addba_backoff_until_ns.insert(key, t_ns + 3_000_000_000);
                self.log("WARN", "ap", format!("ADDBA Req exhausted for {} (tid={}, link={base_lid})", fmt_mac(&key.0), key.1));
                if self.eht_retry.get(&(key.0, base_lid)) == Some(&None) {
                    self.activate_nonht_fallback(hal, key.0, key.1, base_lid);
                }
            }
        }

        // P0-4 invariant guard: ensure no stale `AckOwner::SingleMpdu` can ever linger once its
        // S-MPDU burst has left `inflight_bursts` (e.g. BA NACK, timeout, DELBA, or link move).
        for lid in [0u8, 1u8] {
            let lid_idx = lid as usize;
            let stale_smpdu = match &self.ack_owner[lid_idx] {
                Some(AckOwner::SingleMpdu { sta, tid, sn }) => self
                    .ba_tx_window
                    .get(&(*sta, *tid))
                    .map(|w| !w.is_smpdu_inflight_on_link(lid, *sn))
                    .unwrap_or(true),
                _ => false,
            };
            if stale_smpdu {
                self.ack_owner[lid_idx] = None;
            }
        }

        // Ordinary ARQ timeouts & FIFO pump per link
        for lid in [0u8, 1u8] {
            let lid_idx = lid as usize;
            let expired_arq = match &self.ack_owner[lid_idx] {
                Some(AckOwner::Ordinary(ent)) if t_ns >= ent.deadline_ns => Some(ent.clone()),
                _ => None,
            };
            if let Some(ent) = expired_arq {
                if ent.retries_left > 0 {
                    let tx_rate = if ent.rate_idx > 0 {
                        if ent.rate_idx >= 3 { ent.rate_idx - 2 } else { ent.rate_idx - 1 }
                    } else {
                        ent.rate_idx
                    };
                    let air = Self::air_us(ent.payload.len(), tx_rate, ent.fmt, ent.bw, ent.gi_idx);
                    if self
                        .tx(hal, &ent.payload, TxParams {
                            rate_idx: tx_rate, fmt: ent.fmt, bw: ent.bw, mlo_meta: ent.meta,
                            psdu_extra_bytes: if ent.fmt != FMT_NON_HT { 0 } else { ent.extra },
                            gi_idx: ent.gi_idx, ldpc2x: ent.fmt == FMT_UHR_MU, bss_color: self.bss_color,
                            append_fcs: ent.fmt == FMT_NON_HT, sta_id: ent.sta_id, ..Default::default()
                        })
                        .is_ok()
                    {
                        if ent.fmt == FMT_NON_HT && ent.arf_track {
                            if let Some(sta_arf) = ent.sta_arf {
                                self.note_nonht_outcome(sta_arf, lid, false, true, false);
                            }
                        }
                        self.stats.tx_retry += 1;
                        if let Some(s) = ent.sta_arf {
                            if let Some(m) = self.sta_meta.get_mut(&s) { m.tx_retries += 1; }
                        }
                        let post_ns = now_ns_opt.unwrap_or_else(|| self.now_ns());
                        let ack_margin_us = if self.csma_en { 6000u64 } else { 2500u64 };
                        self.ack_owner[lid_idx] = Some(AckOwner::Ordinary(ArqPending {
                            rate_idx: tx_rate,
                            retries_left: ent.retries_left - 1,
                            deadline_ns: post_ns.saturating_add((air + ack_margin_us) * 1000),
                            was_retried: true,
                            ..ent
                        }));
                    }
                } else {
                    self.ack_owner[lid_idx] = None;
                    self.stats.tx_unicast_dropped += 1;
                    self.stats.tx_retry_fail += 1;
                    if let Some(s) = ent.sta_arf {
                        if let Some(m) = self.sta_meta.get_mut(&s) { m.tx_drops += 1; }
                        if ent.fmt == FMT_NON_HT && ent.arf_track {
                            self.note_nonht_outcome(s, lid, false, true, true);
                        }
                        self.note_link_tx_failure(s, lid);
                    }
                    if ent.fmt != FMT_NON_HT && self.eht_nonht_auto_fallback && ent.payload.len() >= 14 {
                        let mut da = [0u8; 6];
                        da.copy_from_slice(&ent.payload[8..14]);
                        let da_key = self.link_mac_to_sta.get(&da).copied().unwrap_or(da);
                        let is_mlo = self.sec.stas.get(&da_key).map(|s| s.is_mlo).unwrap_or(false);
                        if !is_mlo && !self.sta_eht_ever_acked.contains(&(da_key, lid)) && !self.sta_nonht_links.contains(&(da_key, lid)) {
                            let c = self.sta_eht_arq_fails.entry((da_key, lid)).or_insert(0);
                            *c += 1;
                            if *c >= 3 {
                                self.activate_nonht_fallback(hal, da_key, 0, lid);
                            }
                        }
                    }
                    self.pump_ordinary_tx_q(hal, lid);
                }
            } else {
                self.pump_ordinary_tx_q(hal, lid);
            }
        }

        // BlockAck TX windows (pipelined multi-burst A-MPDU + Dual-Band STR MLO)
        let ba_keys: Vec<([u8; 6], u8)> = self.ba_tx_window.keys().copied().collect();
        for (sta, tid) in ba_keys {
            let Some(gi_idx) = self.effective_eht_gi(hal, &sta).filter(|_| self.stations.contains_key(&sta)) else {
                self.ba_tx_window.remove(&(sta, tid));
                continue;
            };
            let is_mlo = self.is_sta_mlo(sta);
            let ov = self.sta_overrides.get(&sta).cloned().unwrap_or_default();

            // Step A: Service per-link BA timeouts on ALL links that currently have in-flight bursts
            // (even if MLO policy just switched mid-flight, old bursts still time out cleanly!).
            let active_burst_links: Vec<u8> = self
                .ba_tx_window
                .get(&(sta, tid))
                .map(|w| {
                    let mut ls: Vec<u8> = w
                        .link_state
                        .iter()
                        .filter(|(_, s)| s.awaiting_ba())
                        .map(|(&l, _)| l)
                        .collect();
                    ls.sort_unstable();
                    ls
                })
                .unwrap_or_default();
            let mut fell_back = false;
            for lid in active_burst_links {
                if !self.is_link_operational(lid) {
                    continue;
                }
                if self.is_sta_link_sleeping(sta, lid) {
                    let partner = lid ^ 1;
                    let other_awake = self.is_link_operational(partner)
                        && self.station_links.get(&sta).is_some_and(|s| s.contains(&partner))
                        && !self.is_sta_link_sleeping(sta, partner);
                    if other_awake {
                        if let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) {
                            if win.cancel_link(lid) > 0 {
                                let lid_idx = (lid as usize).min(1);
                                if matches!(&self.ack_owner[lid_idx], Some(AckOwner::SingleMpdu { sta: s, tid: t, .. }) if *s == sta && *t == tid) {
                                    self.ack_owner[lid_idx] = None;
                                }
                            }
                        }
                    }
                    continue;
                }
                let max_mcs = self.max_mcs(lid, true);
                let allow_fb = self.eht_nonht_auto_fallback && !is_mlo;
                let csma_en = self.csma_en;
                let (to_out, fb_triggered) = {
                    let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) else { break; };
                    let to = win.on_timeout(t_ns, lid, csma_en);
                    let mut fb = false;
                    for sample in &to.resolved_bursts {
                        if win.note_burst_outcome(lid, sample, max_mcs, allow_fb) {
                            fb = true;
                        }
                    }
                    (to, fb)
                };
                self.stats.tx_unicast_dropped += to_out.dropped as u64;
                self.stats.tx_retry_fail += to_out.dropped as u64;
                if to_out.dropped > 0 {
                    if let Some(m) = self.sta_meta.get_mut(&sta) {
                        m.tx_drops += to_out.dropped as u64;
                    }
                }
                if to_out.dropped > 0 || (lid == 0 && to_out.retx_marked > 0) {
                    self.note_link_tx_failure(sta, lid);
                }
                if to_out.retx_marked > 0 || to_out.dropped > 0 {
                    let lid_idx = (lid as usize).min(1);
                    if matches!(&self.ack_owner[lid_idx], Some(AckOwner::SingleMpdu { sta: s, tid: t, .. }) if *s == sta && *t == tid) {
                        self.ack_owner[lid_idx] = None;
                    }
                }
                if fb_triggered {
                    self.activate_nonht_fallback(hal, sta, tid, lid);
                    fell_back = true;
                    break;
                }
                if to_out.send_bar {
                    let bar_ra = self.sta_link_macs.get(&sta).and_then(|m| m.get(&lid)).copied().unwrap_or(sta);
                    let bar = build_bar(&bar_ra, &self.link_bssid(lid), tid, to_out.bar_ssn);
                    let meta = self.mgmt_meta(lid, true);
                    if self.tx(hal, &bar, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                        self.stats.bar_tx += 1;
                    } else if let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) {
                        // DMA rejected BAR -> revert `bar_sent` so BAR retries cleanly without false timeout!
                        if let Some(ls) = win.link_state.get_mut(&lid) {
                            for b in &mut ls.inflight_bursts {
                                if b.bar_sent && b.bar_deadline_ns > t_ns {
                                    b.bar_sent = false;
                                    b.bar_ssn_sent = None;
                                    b.bar_deadline_ns = 0;
                                }
                            }
                        }
                    }
                } else if let Some(adv_ssn) = to_out.advance_bar_ssn {
                    let bar_ra = self.sta_link_macs.get(&sta).and_then(|m| m.get(&lid)).copied().unwrap_or(sta);
                    let bar = build_bar(&bar_ra, &self.link_bssid(lid), tid, adv_ssn);
                    let meta = self.mgmt_meta(lid, true);
                    if self.tx(hal, &bar, TxParams { mlo_meta: meta, bss_color: self.bss_color, ..Default::default() }).is_ok() {
                        self.stats.bar_tx += 1;
                    }
                }
            }
            if fell_back {
                continue;
            }
            if let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) {
                win.heal_orphaned_inflight();
            }

            // Step B: Select operational, awake TX links via the single authoritative `MloPolicy` scheduler
            let (mut tx_links, probe) = self.tx_plan(sta, t_ns, true, false);
            if tx_links.is_empty() {
                continue;
            }
            if let Some(&first_lid) = tx_links.first() {
                if let Some(w) = self.ba_tx_window.get_mut(&(sta, tid)) {
                    w.link_id = first_lid;
                }
            }
            let primary_for_fb = tx_links[0];
            tx_links.retain(|&l| !self.sta_nonht_links.contains(&(sta, l)));
            if tx_links.is_empty() {
                self.activate_nonht_fallback(hal, sta, tid, primary_for_fb);
                continue;
            }

            let sta_aid = self.stations.get(&sta).copied();
            // P1-9: True dual-link `MloPolicy::Dup` — prepare the IDENTICAL SNs & payloads for
            // BOTH Link 0 and Link 1 BEFORE committing ONCE so Link 0 never consumes `pending`
            // ahead of Link 1!
            if self.mlo_policy == MloPolicy::Dup && tx_links.len() == 2 {
                loop {
                    let ready_both = self
                        .ba_tx_window
                        .get(&(sta, tid))
                        .map(|w| w.dup_ready_on_both(t_ns))
                        .unwrap_or(false);
                    if !ready_both {
                        break;
                    }
                    let fmt = self.wide_tx_fmt();
                    let bw0 = self.link_bw_code(0);
                    let bw1 = self.link_bw_code(1);
                    let (max_m0, max_m1) = (self.max_mcs(0, true), self.max_mcs(1, true));
                    let (mcs0, sc0, mcs1, sc1) = {
                        let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) else { break; };
                        let single_small = ov.force_mcs.is_none()
                            && win.ready_mpdu_count() == 1
                            && win.peek_next_mpdu_len().map(|n| n < 160).unwrap_or(false);
                        let b0 = ov.force_mcs.map_or_else(|| win.get_mcs(0, max_m0), |m| m.min(max_m0));
                        let b1 = ov.force_mcs.map_or_else(|| win.get_mcs(1, max_m1), |m| m.min(max_m1));
                        if single_small {
                            (b0.min(1), true, b1.min(1), true)
                        } else {
                            (b0, false, b1, false)
                        }
                    };
                    let cap0 = max_eht_psdu_bytes_for_duration(bw0, mcs0, gi_idx, MAX_EHT_PPDU_US);
                    let cap1 = max_eht_psdu_bytes_for_duration(bw1, mcs1, gi_idx, MAX_EHT_PPDU_US);
                    let shared_cap = self.max_ampdu_bytes.min(MAX_PL_PSDU_BYTES).min(cap0).min(cap1).min(self.narrowing_agg_cap(0, mcs0)).min(self.sta_ampdu_cap(&sta));
                    let a1_0 = if is_mlo { self.sta_link_macs.get(&sta).and_then(|m| m.get(&0)).copied() } else { None };
                    let a2_0 = if is_mlo { Some(self.link_bssid(0)) } else { None };
                    let a1_1 = if is_mlo { self.sta_link_macs.get(&sta).and_then(|m| m.get(&1)).copied() } else { None };
                    let a2_1 = if is_mlo { Some(self.link_bssid(1)) } else { None };
                    let (p0, p1) = match self.ba_tx_window.get(&(sta, tid)) {
                        Some(w) => (
                            w.prepare_next_ampdu(shared_cap, mcs0, bw0, gi_idx, sc0, a1_0, a2_0),
                            w.prepare_next_ampdu(shared_cap, mcs1, bw1, gi_idx, sc1, a1_1, a2_1),
                        ),
                        None => break,
                    };
                    let (Some(prep0), Some(prep1)) = (p0, p1) else {
                        break;
                    };
                    debug_assert_eq!(prep0.sent_sns, prep1.sent_sns);
                    // Serialize ordinary-ACK-eligible S-MPDUs on both links (`P1-6`)
                    if prep0.is_smpdu && (self.ack_owner[0].is_some() || self.ack_owner[1].is_some()) {
                        break;
                    }
                    let meta0 = self.link_data_meta(0, None);
                    let meta1 = self.link_data_meta(1, None);
                    let mut sent: Vec<(u8, &PreparedAmpdu, u64)> = Vec::with_capacity(2);
                    let extra0 = if self.sec.enabled() && self.sta_hw_crypto_active(&sta, false, 0) {
                        prep0.sent_sns.len() * self.sec.overhead_bytes
                    } else {
                        0
                    };
                    let extra1 = if self.sec.enabled() && self.sta_hw_crypto_active(&sta, false, 1) {
                        prep1.sent_sns.len() * self.sec.overhead_bytes
                    } else {
                        0
                    };
                    if self
                        .tx(hal, &prep0.psdu, TxParams {
                            rate_idx: prep0.tx_mcs, fmt, bw: prep0.tx_bw, mlo_meta: meta0,
                            gi_idx, ldpc2x: fmt == FMT_UHR_MU, bss_color: self.bss_color,
                            append_fcs: false, psdu_extra_bytes: extra0, sta_id: sta_aid, ..Default::default()
                        })
                        .is_ok()
                    {
                        sent.push((0, &prep0, now_ns_opt.unwrap_or_else(|| self.now_ns())));
                    }
                    if self
                        .tx(hal, &prep1.psdu, TxParams {
                            rate_idx: prep1.tx_mcs, fmt, bw: prep1.tx_bw, mlo_meta: meta1,
                            gi_idx, ldpc2x: fmt == FMT_UHR_MU, bss_color: self.bss_color,
                            append_fcs: false, psdu_extra_bytes: extra1, sta_id: sta_aid, ..Default::default()
                        })
                        .is_ok()
                    {
                        sent.push((1, &prep1, now_ns_opt.unwrap_or_else(|| self.now_ns())));
                    }
                    if sent.is_empty() {
                        break;
                    }
                    let arq_retries = self.arq_retries;
                    let csma_en = self.csma_en;
                    if let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) {
                        win.commit_prepared_multi(&sent, arq_retries, csma_en);
                    }
                    for &(lid, prep, _) in &sent {
                        self.record_ba_tx(sta, tid, lid, prep);
                    }
                    self.stats.tx_retry += prep0.n_retx as u64;
                    if prep0.n_retx > 0 {
                        if let Some(m) = self.sta_meta.get_mut(&sta) {
                            m.tx_retries += prep0.n_retx as u64;
                        }
                    }
                }
                continue;
            }

            let stripe = tx_links.len() == 2;
            let rates = if stripe {
                let win = &self.ba_tx_window[&(sta, tid)];
                [0, 1].map(|lid| {
                    let cap = self.max_mcs(lid, true);
                    let mcs = ov.force_mcs.map_or_else(|| win.peek_mcs(lid, cap), |m| m.min(cap));
                    let bw = self.link_bw_code(lid);
                    eht_n_dbps(bw, mcs).unwrap() as i32
                })
            } else { [0; 2] };
            'bursts: loop {
                if stripe {
                    // !HEURISTIC!: weight equal-sized bursts by bits/symbol. Let
                    // the other radio take work when the preferred one is full.
                    let w = &self.ba_tx_window[&(sta, tid)];
                    let slow_busy = rates[1] < rates[0] && w.ls(1).is_some_and(|ls| ls.awaiting_ba());
                    let first = u8::from(!slow_busy && w.stripe_credit + rates[1] >= rates[0]);
                    tx_links.copy_from_slice(&[first, first ^ 1]);
                }
                for &lid in &tx_links {
                    let lid_idx = (lid as usize).min(1);
                    let max_mcs = self.max_mcs(lid, true);
                    let ready = self.ba_tx_window.get(&(sta, tid)).map(|w| w.has_ready_work(lid)).unwrap_or(false);
                    if !ready {
                        continue;
                    }
                    // Order MCS selection BEFORE A-MPDU byte budgeting so the IEEE 5.484 ms
                    // PPDU duration ceiling is strictly enforced for the actual chosen MCS!
                    let fmt = self.wide_tx_fmt();
                    let eff_bw = self.link_bw_code(lid);
                    let (eff_mcs, is_small_cap) = {
                        let win = self.ba_tx_window.get_mut(&(sta, tid)).unwrap();
                        let base_mcs = ov.force_mcs.map_or_else(|| win.get_mcs(lid, max_mcs), |m| m.min(max_mcs));
                        let single_small = ov.force_mcs.is_none()
                            && win.ready_mpdu_count() == 1
                            && win.peek_next_mpdu_len().map(|n| n < 160).unwrap_or(false);
                        if single_small {
                            (base_mcs.min(1), true)
                        } else {
                            (base_mcs, false)
                        }
                    };
                    let a1_ov = if is_mlo { self.sta_link_macs.get(&sta).and_then(|m| m.get(&lid)).copied() } else { None };
                    let a2_ov = if is_mlo { Some(self.link_bssid(lid)) } else { None };
                    let link_agg_cap = self.max_ampdu_bytes.min(self.max_pl_psdu_for_link(lid)).min(self.narrowing_agg_cap(lid, eff_mcs)).min(self.sta_ampdu_cap(&sta));
                    let prep = self.ba_tx_window.get(&(sta, tid)).and_then(|w| {
                        w.prepare_next_ampdu(link_agg_cap, eff_mcs, eff_bw, gi_idx, is_small_cap, a1_ov, a2_ov)
                    });
                    let Some(prep) = prep else {
                        continue;
                    };
                    // P1-6: Serialize ALL ordinary-ACK-eligible frames (`Ordinary` AND `SingleMpdu`)
                    // per link so overlapping S-MPDUs can NEVER drop or steal `ack_owner`!
                    if prep.is_smpdu && self.ack_owner[lid_idx].is_some() {
                        continue;
                    }
                    let meta = self.link_data_meta(lid, None);
                    let extra = if self.sec.enabled() && self.sta_hw_crypto_active(&sta, false, lid) {
                        prep.sent_sns.len() * self.sec.overhead_bytes
                    } else {
                        0
                    };
                    if self
                        .tx(hal, &prep.psdu, TxParams {
                            rate_idx: prep.tx_mcs,
                            fmt,
                            bw: prep.tx_bw,
                            mlo_meta: meta,
                            gi_idx,
                            ldpc2x: fmt == FMT_UHR_MU,
                            bss_color: self.bss_color,
                            append_fcs: false,
                            psdu_extra_bytes: extra,
                            sta_id: sta_aid,
                            ..Default::default()
                        })
                        .is_err()
                    {
                        // DMA rejection/error: zero window mutation, zero fake PHY loss!
                        continue;
                    }
                    // Capture post-TX timestamp AFTER `hal.tx_frame` succeeded!
                    let post_tx_ns = now_ns_opt.unwrap_or_else(|| self.now_ns());
                    let arq_retries = self.arq_retries;
                    let csma_en = self.csma_en;
                    if let Some(win) = self.ba_tx_window.get_mut(&(sta, tid)) {
                        win.commit_prepared_ampdu(&prep, arq_retries, lid, post_tx_ns, csma_en);
                        if stripe {
                            let delta = if lid == 0 { rates[1] } else { -rates[0] };
                            win.stripe_credit = (win.stripe_credit + delta).clamp(-rates[1], rates[0]);
                        }
                        if let Some(meta) = self.sta_meta.get_mut(&sta) {
                            if lid == 0 { meta.last_l0_tx_ns = Some(post_tx_ns); }
                            else if lid == 1 { meta.last_l1_tx_ns = Some(post_tx_ns); }
                        }
                    }
                    self.record_ba_tx(sta, tid, lid, &prep);
                    self.stats.tx_retry += prep.n_retx as u64;
                    if prep.n_retx > 0 {
                        if let Some(m) = self.sta_meta.get_mut(&sta) {
                            m.tx_retries += prep.n_retx as u64;
                        }
                    }
                    if probe { break 'bursts; }
                    continue 'bursts;
                }
                break;
            }
        }

        // Option C `wifi8_fastpath` periodic maintenance: promote drained TID 0 BA sessions,
        // sync live ARF rates (`FP_OP_SET_STA_RATE`), poll stats & mirror Linux conntrack flows.
        self.clear_drained_key_slots(hal);
        self.poll_radio_status(hal, t_ns);
        self.poll_tx_path(hal, t_ns);
        if hal.has_hw_fastpath() {
            let wan_if = self.network_config.active_wan_iface().to_string();
            let wan_ip = self.network_config.wan_ip.clone();
            let wan_gw = self.network_config.wan_gateway.clone();
            let is_live = hal.topology_mode() == "router";
            for (sta, ticks) in self.fastpath.periodic_tick(hal, t_ns, &wan_if, &wan_ip, &wan_gw, is_live) {
                self.log("WARN", "fastpath", format!("FLUSH_STA for {} unanswered after {ticks} maintenance intervals; sent again", fmt_mac(&sta)));
            }
        }
        if self.fastpath.active() && hal.has_hw_fastpath() {
            // A slot takes TID 0 only for learned connections, and gives it back with the last one.
            self.fastpath.pull_wan_heads(hal, t_ns);
            for sta_key in self.fastpath.pending_stations() {
                if !self.stations.contains_key(&sta_key) {
                    self.fastpath.refuse_pending(&sta_key, "station_unknown");
                    continue;
                }
                if !self.fastpath_keep_armed(&sta_key, t_ns) {
                    self.fastpath.refuse_pending(&sta_key, "station_ineligible");
                    continue;
                }
                if !self.fastpath.has_slot_for(&sta_key) {
                    self.fastpath.refuse_pending(&sta_key, "table_full");
                    continue;
                }
                if !self.fastpath.is_sta_offloaded(&sta_key) {
                    let _ = self.try_enable_fastpath_sta(hal, sta_key);
                }
                if self.fastpath.install_pending(hal, &sta_key, t_ns) {
                    self.sync_fastpath_sta_rate(hal, sta_key);
                }
            }
            let offloaded: Vec<[u8; 6]> =
                self.fastpath.sta_slots.iter().flatten().filter(|e| !e.flushing).map(|e| e.sta_key).collect();
            let idle = self.fastpath.idle_slots();
            for sta_key in offloaded {
                let keep = self.fastpath_keep_armed(&sta_key, t_ns);
                let is_idle = idle.contains(&sta_key);
                if !keep || is_idle {
                    if !keep {
                        let l0_ps_ms = self.ps_sleeping_links.get(&(sta_key, 0))
                            .map(|&t0| t_ns.saturating_sub(t0) / 1_000_000);
                        let l1_ps = self.is_sta_link_sleeping(sta_key, 1);
                        let dual = self.fastpath.sta_slot(&sta_key)
                            .and_then(|s| self.fastpath.sta_slots[usize::from(s)].as_ref())
                            .is_some_and(|e| e.has_link1());
                        self.log("INFO", "fastpath", format!(
                            "Flushing PL Data Plane for {} (l0_ps_ms={l0_ps_ms:?} l1_ps={l1_ps} dual={dual})",
                            fmt_mac(&sta_key)
                        ));
                    }
                    self.fastpath.flush_sta(hal, &sta_key);
                } else {
                    self.sync_fastpath_sta_rate(hal, sta_key);
                }
            }
        }
        for msg in std::mem::take(&mut self.fastpath.refusal_log) {
            self.log("WARN", "fastpath", msg);
        }
    }

    /// Release uplink frames that waited in a reorder buffer longer than its release time
    /// (a sequence number that never arrives must not hold the rest back). Call once per loop.
    pub fn poll_rx_reorder<F: FnMut(&[u8])>(&mut self, mut tap_write: F) {
        let now = self.now_ns();
        for sess in self.ba_rx_sessions.values_mut() {
            let released = sess.rx_win.release_expired(now);
            if !released.is_empty() {
                self.stats.rx_reorder_releases += 1;
            }
            for f in released {
                tap_write(&f);
            }
        }
    }

    // -----------------------------------------------------------------------
    // RouterConfig Snapshot & Live Hot-Patch (Single Source of Truth)
    // -----------------------------------------------------------------------
    pub fn to_router_config(&self, hw: &crate::hw::MmioSnapshot, redact_secrets: bool) -> RouterConfig {
        let ssid_s = String::from_utf8_lossy(&self.ssid).to_string();
        let nonht_mbps = RATE_IDX_TO_MBPS[(self.data_rate_idx as usize).min(7)];
        let (sec_mode, sec_pw, sec_pmf) = self.sec.settings();
        let pw_set = !sec_pw.is_empty();
        let cfg = RouterConfig {
            radios: RadiosConfig {
                link0: RadioLinkConfig {
                    enabled: self.link_enabled[0],
                    ssid: ssid_s.clone(),
                    hidden_ssid: self.hidden_ssid,
                    band: Some(RadioBand::Ghz5),
                    channel: self.primary_ch,
                    auto_channel: self.auto_channel[0],
                    allow_dfs: self.allow_dfs,
                    bw_mhz: self.bw_mhz,
                    beacon_interval_ms: self.beacon_interval_ms,
                    max_eht_mcs: self.tx_mcs,
                    nominal_packet_padding_us: Some(self.nominal_pad_us[0]),
                    nonht_arf_enabled: self.nonht_arf_enabled,
                    nonht_rate_mbps: nonht_mbps,
                    tx_vop_ua: hw.rfdc.vop_l0,
                    tx_qmc_gain: self.tx_qmc_gain_cfg[0],
                    rx_dsa_db: hw.rfdc.dsa_l0,
                    cca_threshold: Some(hw.cca_l0),
                    sifs_us: Some(self.sifs_us_cfg[0]),
                    tdd_switch: Some(hw.tdd_switch),
                    dsss_1m_rx_enabled: None,
                },
                link1: RadioLinkConfig {
                    enabled: self.link_enabled[1],
                    ssid: ssid_s,
                    hidden_ssid: self.hidden_ssid,
                    band: Some(self.link1_band),
                    channel: self.link1_channel,
                    auto_channel: self.auto_channel[1],
                    allow_dfs: false,
                    bw_mhz: self.link1_bw_mhz,
                    beacon_interval_ms: self.beacon_interval_ms,
                    max_eht_mcs: self.configured_mcs(1),
                    nominal_packet_padding_us: Some(self.nominal_pad_us[1]),
                    nonht_arf_enabled: self.nonht_arf_enabled,
                    nonht_rate_mbps: nonht_mbps,
                    tx_vop_ua: hw.rfdc.vop_l1,
                    tx_qmc_gain: self.tx_qmc_gain_cfg[1],
                    rx_dsa_db: hw.rfdc.dsa_l1,
                    cca_threshold: Some(hw.cca_l1),
                    sifs_us: Some(self.sifs_us_cfg[1]),
                    tdd_switch: Some(hw.tdd_switch),
                    dsss_1m_rx_enabled: Some(self.dsss_1m_rx_enabled),
                },
            },
            mlo: MloConfig {
                mlo_mode: self.mlo_mode_name().to_string(),
                active_link_window_ms: self.active_link_window_ms,
                bss_color: self.bss_color,
                ack_gate_ba: self.ack_gate_ba,
                decline_rx_addba: self.decline_rx_addba,
                hw_dedup: self.hw_dedup,
                eht_sta_id_en: self.eht_sta_id_en,
                eht_nonht_auto_fallback: self.eht_nonht_auto_fallback,
                max_ampdu_bytes: self.max_ampdu_bytes,
                rx_max_ampdu_bytes: self.rx_max_ampdu_bytes,
                wmm_be_aifsn: self.wmm_be_aifsn,
                max_inflight_bursts: self.max_inflight_bursts,
                csma_en: self.csma_en,
                csma_cw_exp: self.csma_cw_exp,
                csi_en: self.csi_en,
                obss_pd_en: self.obss_pd_en,
                tx_pwr_backoff_db: self.tx_backoff_db,
                ll_preempt: self.ll_preempt,
                hw_fastpath_offload: self.fastpath.config_enabled,
                ba_stall_polls: self.fastpath.ba_stall_polls,
                diag_keep_abort: false,
            },
            security: SecurityConfig {
                mode: sec_mode,
                passphrase: if redact_secrets {
                    if pw_set { REDACTED_SECRET.into() } else { String::new() }
                } else {
                    sec_pw
                },
                passphrase_set: pw_set,
                pmf: sec_pmf,
                hw_crypto_offload: self.hw_crypto_mode,
                mac_acl_mode: self.mac_acl_mode.clone(),
                mac_acl_list: {
                    let mut v: Vec<String> = self.mac_acl_list.iter().map(fmt_mac).collect();
                    v.sort();
                    v
                },
            },
            network: self.network_config.clone(),
        };
        cfg
    }

    pub fn apply_config_patch(
        &mut self,
        hal: &mut dyn RadioHal,
        patch: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let out = self.apply_config_patch_deferred(hal, patch, false)?;
        Ok(out.response)
    }

    pub fn apply_config_patch_deferred(
        &mut self,
        hal: &mut dyn RadioHal,
        patch: &serde_json::Value,
        defer_rfdc: bool,
    ) -> Result<ConfigPatchResult, String> {
        let obj = patch.as_object().ok_or("config patch must be a JSON object")?;
        let cur_hw = hal.read_mmio_snapshot();

        // -------------------------------------------------------------------
        // PHASE 1: Pure read-only validation of the ENTIRE patch (zero mutations on error!)
        // -------------------------------------------------------------------
        let mut applied = Vec::<String>::new();
        let restart_required = Vec::<String>::new();
        let mut warnings = Vec::<String>::new();
        let mut hw_patch = HwCtrlPatch::default();
        let mut hw_dirty = false;
        let mut rfdc_l0 = RfdcLinkPatch::default();
        let mut rfdc_l1 = RfdcLinkPatch::default();
        let mut rfdc0_dirty = false;
        let mut rfdc1_dirty = false;
        let mut pending_commit_l0: Option<(ChannelPlan5g, u16, u8)> = None;
        let mut pending_commit_l1: Option<Link1Plan> = None;

        // Candidate AP state deltas (committed in Phase 3 ONLY after all validation + HW ctrl succeed)
        let mut new_link_enabled: [Option<bool>; 2] = [None, None];
        let mut new_ssid: Option<Vec<u8>> = None;
        let mut new_hidden_ssid: Option<bool> = None;
        let mut new_beacon_interval_ms: Option<f64> = None;
        let mut new_tx_mcs: Option<u8> = None;
        let mut new_tx_mcs_l1: Option<u8> = None;
        let mut new_nominal_pad: [Option<u8>; 2] = [None, None];
        let mut new_nonht_arf: Option<bool> = None;
        let mut new_data_rate_idx: Option<u8> = None;
        let mut new_auto_channel: [Option<bool>; 2] = [None, None];
        let mut new_allow_dfs: Option<bool> = None;
        let mut new_dsss_rx: Option<bool> = None;
        let mut new_qmc_cfg: [Option<Option<f64>>; 2] = [None, None];
        let mut new_sifs_cfg: [f64; 2] = self.sifs_us_cfg;
        let mut sifs_dirty = false;

        let mut new_mlo_policy: Option<MloPolicy> = None;
        let mut new_active_link_window_ms: Option<u32> = None;
        let mut new_bss_color: Option<u8> = None;
        let mut new_ack_gate_ba: Option<bool> = None;
        let mut rx_max_ampdu_bytes = self.rx_max_ampdu_bytes;
        let mut wmm_be_aifsn = self.wmm_be_aifsn;
        let mut new_max_ampdu_bytes: Option<usize> = None;
        let mut new_max_inflight_bursts: Option<usize> = None;
        let mut new_csma_en: Option<bool> = None;
        let mut new_csma_cw_exp: Option<u8> = None;
        let mut new_csi_en: Option<bool> = None;
        let mut new_obss_pd_en: Option<bool> = None;
        let mut new_tx_backoff_db: Option<u8> = None;
        let mut new_ll_preempt: Option<bool> = None;
        let mut new_decline_rx_addba: Option<bool> = None;
        let mut new_hw_dedup: Option<bool> = None;
        let mut new_eht_sta_id_en: Option<bool> = None;
        let mut new_eht_nonht_auto_fallback: Option<bool> = None;
        let mut new_hw_fastpath_offload: Option<bool> = None;
        let mut new_ba_stall_polls = None;

        let mut sec_reconfig: Option<SecuritySettings> = None;
        let mut new_hw_crypto: Option<bool> = None;
        let mut new_mac_acl_mode: Option<String> = None;
        let mut new_mac_acl_list: Option<HashSet<[u8; 6]>> = None;

        let mut cand_net = self.network_config.clone();
        let mut network_changed = false;

        let prev_ssid = String::from_utf8_lossy(&self.ssid).to_string();
        let mut l0_changed_ssid = false;
        let mut l0_changed_sifs = false;
        let mut l0_changed_tdd = false;
        let mut target_bw_l0 = self.bw_mhz;
        let l1_was_enabled = self.link_enabled[1];

        if let Some(radios) = obj.get("radios").and_then(|v| v.as_object()) {
            for (name, lid) in [("link0", 0u8), ("link1", 1u8)] {
                let Some(cfg) = radios.get(name).and_then(|v| v.as_object()) else { continue; };
                if let Some(en) = cfg.get("enabled").and_then(|v| v.as_bool()) {
                    new_link_enabled[lid as usize] = Some(en);
                    if lid == 0 { hw_patch.link0_enabled = Some(en); } else { hw_patch.link1_enabled = Some(en); }
                    hw_dirty = true;
                    applied.push(format!("radios.{name}.enabled"));
                }
                if let Some(s) = cfg.get("ssid").and_then(|v| v.as_str()) {
                    let s = s.trim();
                    if s.is_empty() || s.len() > 32 { return Err("SSID must be 1..32 bytes".into()); }
                    if !(lid == 1 && l0_changed_ssid && s == prev_ssid) {
                        new_ssid = Some(s.as_bytes().to_vec());
                        applied.push(format!("radios.{name}.ssid"));
                        if lid == 0 && s != prev_ssid { l0_changed_ssid = true; }
                    }
                }
                if let Some(h) = cfg.get("hidden_ssid").and_then(|v| v.as_bool()) {
                    if lid == 0 { new_hidden_ssid = Some(h); applied.push("radios.link0.hidden_ssid".into()); }
                }
                if let Some(bi) = cfg.get("beacon_interval_ms").and_then(|v| v.as_f64()) {
                    if !(20.0..=1000.0).contains(&bi) { return Err("beacon_interval_ms must be 20..1000".into()); }
                    if lid == 0 { new_beacon_interval_ms = Some(bi); applied.push("radios.link0.beacon_interval_ms".into()); }
                }
                if let Some(mcs) = cfg.get("max_eht_mcs").and_then(|v| v.as_u64()) {
                    if eht_mcs_params(mcs as u8).is_none() { return Err(format!("unsupported max_eht_mcs: {mcs}")); }
                    if lid == 0 { new_tx_mcs = Some(mcs as u8); } else { new_tx_mcs_l1 = Some(mcs as u8); }
                    applied.push(format!("radios.{name}.max_eht_mcs"));
                }
                if let Some(p) = cfg.get("nominal_packet_padding_us").and_then(|v| v.as_u64()) {
                    let p = u8::try_from(p).ok().filter(|p| NOMINAL_PAD_ACCEPTED_US.contains(p))
                        .ok_or(format!("nominal_packet_padding_us must be 0, 8, 16 or 20: {p}"))?;
                    new_nominal_pad[lid as usize] = Some(p);
                    if lid == 0 && u32::from(p) < phy2::REPLY_PAD_EHT_US {
                        warnings.push(format!("radios.link0.nominal_packet_padding_us {p} is below the radio's reply budget; {} us is advertised", phy2::REPLY_PAD_EHT_US));
                    }
                    applied.push(format!("radios.{name}.nominal_packet_padding_us"));
                }
                if let Some(arf) = cfg.get("nonht_arf_enabled").and_then(|v| v.as_bool()) {
                    if lid == 0 { new_nonht_arf = Some(arf); applied.push("radios.link0.nonht_arf_enabled".into()); }
                }
                if let Some(rm) = cfg.get("nonht_rate_mbps").and_then(|v| v.as_u64()) {
                    let ri = rate_mbps_to_idx(rm as u16).ok_or(format!("unsupported nonht_rate_mbps: {rm}"))?;
                    if lid == 0 { new_data_rate_idx = Some(ri); applied.push("radios.link0.nonht_rate_mbps".into()); }
                }
                if let Some(ac) = cfg.get("auto_channel").and_then(|v| v.as_bool()) {
                    new_auto_channel[lid as usize] = Some(ac);
                    applied.push(format!("radios.{name}.auto_channel"));
                }
                if lid == 0 {
                    if let Some(dfs) = cfg.get("allow_dfs").and_then(|v| v.as_bool()) {
                        new_allow_dfs = Some(dfs);
                        applied.push("radios.link0.allow_dfs".into());
                    }
                }
                let band = match cfg.get("band") {
                    Some(v) => serde_json::from_value::<RadioBand>(v.clone()).map_err(|e| e.to_string())?,
                    None if lid == 1 => self.link1_band,
                    None => RadioBand::Ghz5,
                };
                if lid == 0 && band != RadioBand::Ghz5 {
                    return Err("Link 0 requires 5 GHz".into());
                }
                let keys = ["channel", "bw_mhz", "band"];
                // RFDC boot skips a disabled link. Its first enable must apply the saved plan.
                let enable_l1 = lid == 1 && !l1_was_enabled && new_link_enabled[1] == Some(true);
                if enable_l1 || keys.iter().any(|k| cfg.contains_key(*k)) {
                    let default_band_ch = || match band {
                        RadioBand::Ghz2 => 6,
                        RadioBand::Ghz5 => 149,
                        RadioBand::Ghz6 => 37,
                    };
                    let band_changed = lid == 1 && band != self.link1_band;
                    let current = if lid == 0 {
                        self.primary_ch
                    } else if band_changed {
                        default_band_ch()
                    } else {
                        self.link1_channel
                    };
                    let nch = match cfg.get("channel") {
                        None => current,
                        Some(v) if v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("auto")) => {
                            new_auto_channel[lid as usize] = Some(true);
                            applied.push(format!("radios.{name}.auto_channel"));
                            current
                        }
                        Some(v) => {
                            if new_auto_channel[lid as usize] != Some(true) {
                                new_auto_channel[lid as usize] = Some(false);
                            }
                            v.as_u64().and_then(|n| n.try_into().ok())
                                .or_else(|| v.as_str()?.parse().ok())
                                .ok_or_else(|| format!("invalid {name} channel: {v}"))?
                        }
                    };
                    let mut nbw = match cfg.get("bw_mhz") {
                        Some(v) => v.as_u64().and_then(|n| u16::try_from(n).ok())
                            .ok_or_else(|| format!("invalid {name} bw_mhz: {v}"))?,
                        None => self.link_bw_mhz(lid),
                    };
                    if band_changed && band == RadioBand::Ghz2 && nbw > 40 {
                        nbw = 20;
                    }
                    if lid == 0 {
                        target_bw_l0 = nbw;
                        if nch != self.primary_ch || nbw != self.bw_mhz {
                            let plan = resolve_5g_channel_plan(nch, nbw)?;
                            rfdc_l0.nco_mhz = Some(band.nco_mhz(plan.rfdc_center_ch));
                            rfdc_l0.primary_ch = Some(plan.primary_ch);
                            rfdc_l0.center_ch = Some(plan.rfdc_center_ch);
                            rfdc_l0.bw_mhz = Some(nbw);
                            rfdc0_dirty = true;
                            pending_commit_l0 = Some((plan, nbw, bw_mhz_to_code(nbw).unwrap()));
                        }
                    } else if enable_l1 || (band, nch, nbw) != (self.link1_band, self.link1_channel, self.link1_bw_mhz) {
                        let plan = Link1Plan::resolve(band, nch, nbw)?;
                        if let Some(set) = &self.op_set {
                            set.require_link1_width(nbw)?;
                        }
                        rfdc_l1.nco_mhz = Some(band.nco_mhz(plan.center_ch));
                        rfdc_l1.primary_ch = Some(plan.primary_ch);
                        rfdc_l1.center_ch = Some(plan.center_ch);
                        rfdc_l1.bw_mhz = Some(nbw);
                        rfdc1_dirty = true;
                        pending_commit_l1 = Some(plan);
                    }
                    for k in keys.into_iter().filter(|k| cfg.contains_key(*k)) {
                        applied.push(format!("radios.{name}.{k}"));
                    }
                }
                if lid == 1 {
                    if band != RadioBand::Ghz2 {
                        new_auto_channel[1] = Some(false);
                    }
                    if let Some(dsss) = cfg.get("dsss_1m_rx_enabled").and_then(|v| v.as_bool())
                        .or_else(|| (band != self.link1_band).then_some(band == RadioBand::Ghz2))
                    {
                        let enabled = dsss && band == RadioBand::Ghz2;
                        new_dsss_rx = Some(enabled);
                        hw_patch.dsss_1m_rx_enabled = Some(enabled);
                        hw_dirty = true;
                        applied.push("radios.link1.dsss_1m_rx_enabled".into());
                    }
                }
                if let Some(vop) = cfg.get("tx_vop_ua").and_then(|v| v.as_u64()) {
                    if vop > MAX_RFDC_VOP_UA as u64 { return Err(format!("tx_vop_ua {vop} exceeds {MAX_RFDC_VOP_UA}")); }
                    if lid == 0 { rfdc_l0.vop_ua = Some(vop as u32); rfdc0_dirty = true; }
                    else { rfdc_l1.vop_ua = Some(vop as u32); rfdc1_dirty = true; }
                    applied.push(format!("radios.{name}.tx_vop_ua"));
                }
                if let Some(qmc_v) = cfg.get("tx_qmc_gain") {
                    if qmc_v.is_null() {
                        // Reset to automatic per-BW QMC gain policy (`None`)
                        new_qmc_cfg[lid as usize] = Some(None);
                        if lid == 0 {
                            rfdc_l0.qmc_gain = Some(resolve_auto_qmc_gain_l0(target_bw_l0));
                            rfdc0_dirty = true;
                        } else {
                            rfdc_l1.qmc_gain = Some(1.0);
                            rfdc1_dirty = true;
                        }
                        applied.push(format!("radios.{name}.tx_qmc_gain"));
                    } else if let Some(qmc) = qmc_v.as_f64() {
                        if !(0.0..=2.0).contains(&qmc) { return Err(format!("tx_qmc_gain {qmc} out of 0..2")); }
                        new_qmc_cfg[lid as usize] = Some(Some(qmc));
                        if lid == 0 { rfdc_l0.qmc_gain = Some(qmc); rfdc0_dirty = true; }
                        else { rfdc_l1.qmc_gain = Some(qmc); rfdc1_dirty = true; }
                        applied.push(format!("radios.{name}.tx_qmc_gain"));
                    } else {
                        return Err(format!("invalid {name} tx_qmc_gain: {qmc_v}"));
                    }
                }
                if let Some(dsa) = cfg.get("rx_dsa_db").and_then(|v| v.as_f64()) {
                    if !(0.0..=27.0).contains(&dsa) { return Err(format!("rx_dsa_db {dsa} out of 0..27")); }
                    if lid == 0 { rfdc_l0.dsa_db = Some(dsa); rfdc0_dirty = true; }
                    else { rfdc_l1.dsa_db = Some(dsa); rfdc1_dirty = true; }
                    applied.push(format!("radios.{name}.rx_dsa_db"));
                }
                if let Some(cca) = cfg.get("cca_threshold").and_then(|v| v.as_u64()) {
                    if cca > 65535 { return Err("cca_threshold out of 0..65535".into()); }
                    if lid == 0 { hw_patch.cca_l0 = Some(cca as u16); } else { hw_patch.cca_l1 = Some(cca as u16); }
                    hw_dirty = true;
                    applied.push(format!("radios.{name}.cca_threshold"));
                }
                if let Some(sifs) = cfg.get("sifs_us").and_then(|v| v.as_f64()) {
                    if !(0.0..=31.5).contains(&sifs) { return Err("sifs_us out of 0..31.5".into()); }
                    if lid == 0 {
                        if (sifs - self.sifs_us_cfg[0]).abs() >= 1e-6 {
                            l0_changed_sifs = true;
                            new_sifs_cfg[0] = sifs;
                            new_sifs_cfg[1] = sifs;
                            sifs_dirty = true;
                            applied.push("radios.link0.sifs_us".into());
                        }
                    } else {
                        // Only apply independent Link 1 SIFS when it wasn't just the unchanged old form value
                        let untouched_form = l0_changed_sifs && (sifs - self.sifs_us_cfg[1]).abs() < 1e-6;
                        if !untouched_form && (sifs - new_sifs_cfg[1]).abs() >= 1e-6 {
                            new_sifs_cfg[1] = sifs;
                            sifs_dirty = true;
                            applied.push("radios.link1.sifs_us".into());
                        }
                    }
                }
                if let Some(tdd) = cfg.get("tdd_switch").and_then(|v| v.as_bool()) {
                    if !(lid == 1 && l0_changed_tdd && tdd == cur_hw.tdd_switch) {
                        hw_patch.tdd_en = Some(tdd);
                        hw_dirty = true;
                        applied.push(format!("radios.{name}.tdd_switch"));
                        if lid == 0 && tdd != cur_hw.tdd_switch {
                            l0_changed_tdd = true;
                        }
                    }
                }
            }
        }
        // Automatically recompute Link 0 QMC gain when BW changes AND QMC policy is `None` (auto)!
        let eff_qmc0_cfg = new_qmc_cfg[0].unwrap_or(self.tx_qmc_gain_cfg[0]);
        if target_bw_l0 != self.bw_mhz && eff_qmc0_cfg.is_none() && rfdc_l0.qmc_gain.is_none() {
            rfdc_l0.qmc_gain = Some(resolve_auto_qmc_gain_l0(target_bw_l0));
            rfdc0_dirty = true;
        }
        if sifs_dirty {
            // P1-11: Strictly validate hardware-representable L0/L1 SIFS delta BEFORE mutating state!
            let trim = try_encode_sifs_l1_trim(new_sifs_cfg[0], new_sifs_cfg[1])?;
            hw_patch.sifs_us = Some(new_sifs_cfg[0]);
            hw_patch.sifs_l1_trim_half_us = Some(trim);
            hw_dirty = true;
        }

        if let Some(mlo) = obj.get("mlo").and_then(|v| v.as_object()) {
            if let Some(mm) = mlo.get("mlo_mode").and_then(|v| v.as_str()) {
                let pol = MloPolicy::parse(mm).ok_or(format!("unsupported mlo_mode: {mm}"))?;
                new_mlo_policy = Some(pol);
                hw_patch.mlo_mode = Some(pol.to_hw_code());
                hw_dirty = true;
                applied.push("mlo.mlo_mode".into());
            }
            if let Some(aw) = mlo.get("active_link_window_ms").and_then(|v| v.as_u64()) {
                if !(20..=10000).contains(&aw) { return Err("active_link_window_ms out of 20..10000".into()); }
                new_active_link_window_ms = Some(aw as u32);
                applied.push("mlo.active_link_window_ms".into());
            }
            if let Some(bc) = mlo.get("bss_color").and_then(|v| v.as_u64()) {
                if !(1..=63).contains(&bc) { return Err("bss_color out of 1..63".into()); }
                new_bss_color = Some(bc as u8);
                hw_patch.bss_color = Some(bc as u8);
                hw_dirty = true;
                applied.push("mlo.bss_color".into());
            }
            if let Some(ag) = mlo.get("ack_gate_ba").and_then(|v| v.as_bool()) {
                new_ack_gate_ba = Some(ag);
                applied.push("mlo.ack_gate_ba".into());
            }
            if let Some(v) = mlo.get("rx_max_ampdu_bytes") {
                rx_max_ampdu_bytes = serde_json::from_value(v.clone()).map_err(|e| format!("rx_max_ampdu_bytes: {e}"))?;
                applied.push("mlo.rx_max_ampdu_bytes".into());
            }
            if let Some(v) = mlo.get("wmm_be_aifsn") {
                wmm_be_aifsn = serde_json::from_value(v.clone()).map_err(|e| format!("wmm_be_aifsn: {e}"))?;
                applied.push("mlo.wmm_be_aifsn".into());
            }
            crate::config::validate_rx_advertising(rx_max_ampdu_bytes, wmm_be_aifsn)?;
            if let Some(mab) = mlo.get("max_ampdu_bytes").and_then(|v| v.as_u64()) {
                let pl_cap = self.max_agg_l0() as u64;
                if !(128..=pl_cap).contains(&mab) {
                    return Err(format!("max_ampdu_bytes out of 128..{pl_cap}"));
                }
                new_max_ampdu_bytes = Some(mab as usize);
                if let Some(lim) = self.fastpath.agg_limit.filter(|&l| mab as usize > l) {
                    warnings.push(format!("mlo.max_ampdu_bytes {mab}: fast-path slots on this radio (ABI rev 1) are held at {lim} B; larger aggregates stalled its transmit path"));
                }
                applied.push("mlo.max_ampdu_bytes".into());
            }
            if let Some(mib) = mlo.get("max_inflight_bursts").and_then(|v| v.as_u64()) {
                if !(1..=MAX_INFLIGHT_BURSTS_LIMIT as u64).contains(&mib) { return Err(format!("max_inflight_bursts out of 1..{MAX_INFLIGHT_BURSTS_LIMIT}")); }
                new_max_inflight_bursts = Some(mib as usize);
                applied.push("mlo.max_inflight_bursts".into());
            }
            if let Some(v) = mlo.get("csma_en").and_then(|x| x.as_bool()) { new_csma_en = Some(v); hw_patch.csma_en = Some(v); hw_dirty = true; applied.push("mlo.csma_en".into()); }
            if let Some(v) = mlo.get("csma_cw_exp").and_then(|x| x.as_u64()) {
                if v > 7 { return Err("csma_cw_exp out of 0..7".into()); }
                new_csma_cw_exp = Some(v as u8); hw_patch.csma_cw_exp = Some(v as u8); hw_dirty = true; applied.push("mlo.csma_cw_exp".into());
            }
            if let Some(v) = mlo.get("diag_keep_abort").and_then(|x| x.as_bool()) { hw_patch.keep_abort = Some(v); hw_dirty = true; applied.push("mlo.diag_keep_abort".into()); }
            if let Some(v) = mlo.get("csi_en").and_then(|x| x.as_bool()) { new_csi_en = Some(v); hw_patch.csi_en = Some(v); hw_dirty = true; applied.push("mlo.csi_en".into()); }
            if let Some(v) = mlo.get("obss_pd_en").and_then(|x| x.as_bool()) { new_obss_pd_en = Some(v); hw_patch.obss_pd_en = Some(v); hw_dirty = true; applied.push("mlo.obss_pd_en".into()); }
            if let Some(v) = mlo.get("tx_pwr_backoff_db").and_then(|x| x.as_u64()) {
                if v > 15 { return Err("tx_pwr_backoff_db out of 0..15".into()); }
                new_tx_backoff_db = Some(v as u8); hw_patch.tx_pwr_backoff_db = Some(v as u8); hw_dirty = true; applied.push("mlo.tx_pwr_backoff_db".into());
            }
            if let Some(v) = mlo.get("ll_preempt").and_then(|x| x.as_bool()) { new_ll_preempt = Some(v); hw_patch.ll_preempt = Some(v); hw_dirty = true; applied.push("mlo.ll_preempt".into()); }
            if let Some(v) = mlo.get("decline_rx_addba").and_then(|x| x.as_bool()) { new_decline_rx_addba = Some(v); applied.push("mlo.decline_rx_addba".into()); }
            if let Some(v) = mlo.get("hw_dedup").and_then(|x| x.as_bool()) { new_hw_dedup = Some(v); hw_patch.hw_dedup = Some(v); hw_dirty = true; applied.push("mlo.hw_dedup".into()); }
            if let Some(v) = mlo.get("eht_sta_id_en").and_then(|x| x.as_bool()) { new_eht_sta_id_en = Some(v); applied.push("mlo.eht_sta_id_en".into()); }
            if let Some(v) = mlo.get("eht_nonht_auto_fallback").and_then(|x| x.as_bool()) { new_eht_nonht_auto_fallback = Some(v); applied.push("mlo.eht_nonht_auto_fallback".into()); }
            if let Some(v) = mlo.get("ba_stall_polls") {
                new_ba_stall_polls = Some(serde_json::from_value::<u32>(v.clone())
                    .map_err(|_| "ba_stall_polls must be an unsigned 32-bit integer")?);
                applied.push("mlo.ba_stall_polls".into());
            }
            if let Some(v) = mlo.get("hw_fastpath_offload").and_then(|x| x.as_bool()) { new_hw_fastpath_offload = Some(v); applied.push("mlo.hw_fastpath_offload".into()); }
        }

        if let Some(sec) = obj.get("security").and_then(|v| v.as_object()) {
            let sm = sec.get("mode").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase());
            let spw = sec.get("passphrase").and_then(|v| v.as_str()).filter(|&s| s != REDACTED_SECRET).map(|s| s.to_string());
            let spmf = sec.get("pmf").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase());
            if sm.is_some() || spw.is_some() || spmf.is_some() {
                let live = self.sec.settings();
                let new = resolve_security(&live, sm.as_deref(), spw.as_deref(), spmf.as_deref())?;
                if new != live {
                    sec_reconfig = Some(new);
                    for k in ["mode", "passphrase", "pmf"].into_iter().filter(|k| sec.contains_key(*k)) {
                        applied.push(format!("security.{k}"));
                    }
                }
            }
            if let Some(v) = sec.get("hw_crypto_offload") {
                let mode = HwCryptoOffload::from_json(v)
                    .ok_or_else(|| format!("hw_crypto_offload must be \"auto\", true or false, not {v}"))?;
                if mode == HwCryptoOffload::On && !self.hw_crypto_cap {
                    warnings.push(format!("hw_crypto_offload requested but the bitstream lacks {}", self.hw_crypto_missing.join(", ")));
                } else {
                    self.hw_crypto_mode = mode;
                    let want_hw = mode.resolve(self.hw_crypto_cap, self.hw_crypto_pn_sn);
                    if want_hw != self.hw_crypto {
                        new_hw_crypto = Some(want_hw);
                        applied.push("security.hw_crypto_offload".into());
                    }
                }
            }
            if let Some(am) = sec.get("mac_acl_mode").and_then(|v| v.as_str()) {
                let a = am.trim().to_ascii_lowercase();
                if !["disabled", "allow", "deny"].contains(&a.as_str()) {
                    return Err(format!("unsupported mac_acl_mode: {a}"));
                }
                new_mac_acl_mode = Some(a);
                applied.push("security.mac_acl_mode".into());
            }
            if let Some(list) = sec.get("mac_acl_list").and_then(|v| v.as_array()) {
                let mut parsed = HashSet::new();
                for item in list {
                    if let Some(s) = item.as_str().map(|x| x.trim()).filter(|x| !x.is_empty()) {
                        parsed.insert(parse_mac(s)?);
                    }
                }
                new_mac_acl_list = Some(parsed);
                applied.push("security.mac_acl_list".into());
            }
        }

        if let Some(net) = obj.get("network").and_then(|v| v.as_object()) {
            if let Some(wp) = net.get("wan_port").and_then(|v| v.as_str()) {
                let p = wp.trim().to_ascii_lowercase();
                if !crate::config::WAN_PORTS.contains(&p.as_str()) {
                    return Err(format!("unsupported network.wan_port '{p}' (expected '1g' or '100g')"));
                }
                cand_net.wan_port = p;
                applied.push("network.wan_port".into());
                network_changed = true;
            }
            if let Some(s) = net.get("wan_1g_iface").and_then(|v| v.as_str()) {
                cand_net.wan_1g_iface = s.trim().to_string();
                applied.push("network.wan_1g_iface".into());
                network_changed = true;
            }
            if let Some(s) = net.get("wan_100g_iface").and_then(|v| v.as_str()) {
                cand_net.wan_100g_iface = s.trim().to_string();
                applied.push("network.wan_100g_iface".into());
                network_changed = true;
            }
            if let Some(wm) = net.get("wan_mode").and_then(|v| v.as_str()) {
                let m = wm.trim().to_ascii_lowercase();
                if !crate::config::WAN_MODES.contains(&m.as_str()) {
                    return Err(format!("unsupported network.wan_mode '{m}' (expected 'dhcp' or 'static')"));
                }
                cand_net.wan_mode = m;
                applied.push("network.wan_mode".into());
                network_changed = true;
            }
            if let Some(s) = net.get("wan_ip").and_then(|v| v.as_str()) {
                let ip_s = s.trim();
                if !ip_s.is_empty() {
                    let Some((addr, pfx_s)) = ip_s.split_once('/') else {
                        return Err(format!("network.wan_ip '{ip_s}' must be IPv4/CIDR (e.g. 10.100.0.2/24)"));
                    };
                    addr.parse::<std::net::Ipv4Addr>()
                        .map_err(|_| format!("invalid network.wan_ip address '{addr}'"))?;
                    let pfx: u8 = pfx_s.parse().map_err(|_| format!("invalid network.wan_ip prefix '{pfx_s}'"))?;
                    if pfx == 0 || pfx > 32 {
                        return Err(format!("network.wan_ip prefix /{pfx} out of 1..32"));
                    }
                }
                cand_net.wan_ip = ip_s.to_string();
                applied.push("network.wan_ip".into());
                network_changed = true;
            }
            if let Some(s) = net.get("wan_gateway").and_then(|v| v.as_str()) {
                let gw_s = s.trim();
                if !gw_s.is_empty() {
                    gw_s.parse::<std::net::Ipv4Addr>()
                        .map_err(|_| format!("invalid network.wan_gateway '{gw_s}'"))?;
                }
                cand_net.wan_gateway = gw_s.to_string();
                applied.push("network.wan_gateway".into());
                network_changed = true;
            }
            if let Some(s) = net.get("nat_wan_iface").and_then(|v| v.as_str()) {
                cand_net.wan_port = if s.contains("100g") { "100g".into() } else { "1g".into() };
                applied.push("network.wan_port".into());
                network_changed = true;
            }
            if let Some(s) = net.get("lan_ip").and_then(|v| v.as_str()) {
                cand_net.lan_ip = s.trim().to_string();
                applied.push("network.lan_ip".into());
                network_changed = true;
            }
            if let Some(s) = net.get("dhcp_range").and_then(|v| v.as_str()) {
                cand_net.dhcp_range = s.trim().to_string();
                applied.push("network.dhcp_range".into());
                network_changed = true;
            }
            if let Some(arr) = net.get("dns_servers").and_then(|v| v.as_array()) {
                cand_net.dns_servers = arr.iter().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect();
                applied.push("network.dns_servers".into());
                network_changed = true;
            }
            cand_net.normalize();
        }

        // -------------------------------------------------------------------
        // PHASE 2: Apply PL MMIO control patch BEFORE mutating live AP state
        // -------------------------------------------------------------------
        if hw_dirty {
            hal.update_ctrl(&hw_patch)?;
        }

        // -------------------------------------------------------------------
        // PHASE 3: Infallible commit of validated state changes
        // -------------------------------------------------------------------
        for lid in 0..2u8 {
            if let Some(en) = new_link_enabled[lid as usize] {
                self.apply_link_enabled_state(lid, en);
            }
            if let Some(ac) = new_auto_channel[lid as usize] {
                self.auto_channel[lid as usize] = ac;
            }
            if let Some(q_opt) = new_qmc_cfg[lid as usize] {
                self.tx_qmc_gain_cfg[lid as usize] = q_opt;
            }
        }
        // The SSID is part of the security identity (the PSK is derived from it).
        let ssid_changed = new_ssid.as_ref().is_some_and(|s| *s != self.ssid);
        if let Some(s) = new_ssid {
            self.ssid = s;
        }
        if let Some(h) = new_hidden_ssid { self.hidden_ssid = h; }
        if let Some(bi) = new_beacon_interval_ms { self.beacon_interval_ms = bi; }
        if let Some(m) = new_tx_mcs { self.tx_mcs = m; }
        if let Some(m) = new_tx_mcs_l1 { self.tx_mcs_l1 = Some(m); }
        // New beacons and association responses carry it; an associated station keeps the
        // padding it was given until it associates again.
        for (lid, p) in new_nominal_pad.into_iter().enumerate() {
            if let Some(p) = p { self.nominal_pad_us[lid] = p; }
        }
        if let Some(a) = new_nonht_arf { self.nonht_arf_enabled = a; }
        if let Some(r) = new_data_rate_idx { self.data_rate_idx = r; }
        if let Some(d) = new_allow_dfs { self.allow_dfs = d; }
        if let Some(d) = new_dsss_rx { self.dsss_1m_rx_enabled = d; }
        if sifs_dirty { self.sifs_us_cfg = new_sifs_cfg; }
        if let Some(p) = new_mlo_policy {
            self.mlo_policy = p;
            // P1-8: Immediately purge/migrate queued & in-flight TX state on any disallowed link
            // so ZERO stale Non-HT retries, BA bursts, or BARs leak after a hot policy switch!
            match p {
                MloPolicy::Link0 => self.purge_link_tx_state(1, Some(0)),
                MloPolicy::Link1 => {
                    self.fastpath.flush_all_stas(hal);
                    self.purge_link_tx_state(0, Some(1));
                }
                MloPolicy::Stripe | MloPolicy::Dup => {
                    if p == MloPolicy::Dup {
                        self.fastpath.flush_all_stas(hal);
                    }
                    // Clear stale secondary-link failure/fallback cooldowns inherited from prior
                    // modes so Stripe/Dup immediately probes and schedules both links cleanly.
                    self.sta_link_tx_fail_streak.clear();
                    self.sta_nonht_links.clear();
                    for m in self.sta_meta.values_mut() {
                        m.last_l1_tx_ns = None;
                    }
                    for w in self.ba_tx_window.values_mut() {
                        for ls in w.link_state.values_mut() {
                            ls.phy_busy_until_ns = 0;
                        }
                    }
                }
                MloPolicy::Steer => {}
            }
        }
        if let Some(aw) = new_active_link_window_ms { self.active_link_window_ms = aw; }
        if let Some(bc) = new_bss_color { self.bss_color = bc; }
        if let Some(ag) = new_ack_gate_ba {
            self.ack_gate_ba = ag;
            for w in self.ba_tx_window.values_mut() {
                w.ack_gate = ag;
                w.max_inflight_bursts = if ag { 1 } else { self.max_inflight_bursts };
            }
        }
        self.rx_max_ampdu_bytes = rx_max_ampdu_bytes;
        if self.wmm_be_aifsn != wmm_be_aifsn {
            self.wmm_be_aifsn = wmm_be_aifsn;
            self.wmm_change_count = (self.wmm_change_count + 1) & 15;
        }
        if let Some(mab) = new_max_ampdu_bytes { self.max_ampdu_bytes = mab; }
        if let Some(mib) = new_max_inflight_bursts {
            self.max_inflight_bursts = mib;
            for w in self.ba_tx_window.values_mut() {
                w.max_inflight_bursts = if w.ack_gate { 1 } else { mib };
            }
        }
        if let Some(v) = new_csma_en { self.csma_en = v; }
        if let Some(v) = new_csma_cw_exp { self.csma_cw_exp = v; }
        if let Some(v) = new_csi_en { self.csi_en = v; }
        if let Some(v) = new_obss_pd_en { self.obss_pd_en = v; }
        if let Some(v) = new_tx_backoff_db { self.tx_backoff_db = v; }
        if let Some(v) = new_ll_preempt { self.ll_preempt = v; }
        if let Some(v) = new_decline_rx_addba {
            self.decline_rx_addba = v;
            if v {
                self.ba_rx_sessions.clear();
            }
        }
        if let Some(v) = new_hw_dedup { self.hw_dedup = v; }
        if let Some(v) = new_eht_sta_id_en { self.eht_sta_id_en = v; }
        if let Some(v) = new_eht_nonht_auto_fallback { self.eht_nonht_auto_fallback = v; }
        if new_max_ampdu_bytes.is_some() || new_tx_mcs.is_some() || new_tx_mcs_l1.is_some()
            || new_hw_fastpath_offload.is_some() || new_ba_stall_polls.is_some()
            || new_eht_nonht_auto_fallback == Some(false)
        {
            for (sta, lid) in self.eht_retry.keys().copied().collect::<Vec<_>>() {
                self.retry_eht(sta, lid, false);
            }
            self.sta_eht_arq_fails.clear();
            for w in self.ba_tx_window.values_mut() {
                for ls in w.link_state.values_mut() {
                    ls.nonht_fallback = false;
                    ls.eht0_fails = 0;
                }
            }
        }
        if let Some(v) = new_ba_stall_polls {
            self.fastpath.set_ba_stall_polls(v);
        }
        if let Some(v) = new_hw_fastpath_offload {
            self.fastpath.config_enabled = v;
            if !v {
                self.fastpath.flush_all_stas(hal);
            }
        }
        if target_bw_l0 != self.bw_mhz || pending_commit_l1.is_some_and(|p| p.bw_mhz != self.link1_bw_mhz)
            || new_link_enabled[0] == Some(false)
            || (new_link_enabled[1] == Some(false)
                && self.fastpath.sta_slots.iter().flatten().any(|e| e.link_id == 1))
        {
            self.fastpath.flush_all_stas(hal);
        } else if new_mlo_policy.is_some() || new_link_enabled[1].is_some() {
            for slot in 0..FP_MAX_STA_SLOTS {
                if let Some(sta_key) = self.fastpath.sta_slots[slot].as_ref().filter(|e| !e.flushing).map(|e| e.sta_key) {
                    self.sync_fastpath_sta_rate(hal, sta_key);
                }
            }
        }

        if sec_reconfig.is_some() || new_hw_crypto.is_some() || ssid_changed {
            // A key lives in one place for its whole life: every station is deauthenticated under
            // its current keys and reconnects with fresh ones (new PSK, new group keys).
            let stas: Vec<[u8; 6]> = self.stations.keys().copied().collect();
            for sta in stas {
                self.kick_station(hal, sta, 2); // reason 2: previous authentication no longer valid
            }
            let (mode, pw, pmf) = sec_reconfig.unwrap_or_else(|| self.sec.settings());
            self.sec.reconfigure(Some(&mode), Some(&pw), Some(&pmf), Some(&self.ssid))?;
            if let Some(want_hw) = new_hw_crypto {
                self.hw_crypto = want_hw;
            }
            self.refresh_hw_network_crypto(hal);
        }
        if let Some(am) = new_mac_acl_mode { self.mac_acl_mode = am; }
        if let Some(list) = new_mac_acl_list { self.mac_acl_list = list; }
        if network_changed {
            let wan = |n: &crate::config::NetworkConfig| {
                (n.active_wan_iface().to_string(), n.wan_ip.clone(), n.wan_gateway.clone())
            };
            if wan(&self.network_config) != wan(&cand_net) {
                self.fastpath.flush_all_stas(hal);
                self.fastpath.set_wan([0; 6], [0; 4], 0, [0; 6], [0; 4]);
            }
            self.network_config = cand_net;
        }

        // -------------------------------------------------------------------
        // PHASE 4: Execute or defer RFDC / CSA retuning
        // -------------------------------------------------------------------
        let mut pending_rfdc_l0 = None;
        let mut pending_rfdc_l1 = None;
        let mut out_commit_l0 = None;
        let mut out_commit_l1 = None;
        let mut csa_armed = false;
        if defer_rfdc && (rfdc0_dirty || rfdc1_dirty) {
            let use_csa = !self.stations.is_empty() && self.beacon_loop_active;
            if rfdc0_dirty {
                if use_csa && pending_commit_l0.is_some() {
                    let (plan, nbw, bwc) = pending_commit_l0.take().unwrap();
                    self.arm_csa_switch_5g(plan, nbw, bwc, rfdc_l0, "manual".into(), None);
                    csa_armed = true;
                } else {
                    pending_rfdc_l0 = Some(rfdc_l0);
                    out_commit_l0 = pending_commit_l0;
                }
            }
            if rfdc1_dirty {
                if use_csa && l1_was_enabled && self.link_enabled[1] && pending_commit_l1.is_some() {
                    let ch1 = pending_commit_l1.take().unwrap();
                    self.arm_csa_link1(ch1, rfdc_l1, "manual".into());
                    csa_armed = true;
                } else {
                    pending_rfdc_l1 = Some(rfdc_l1);
                    out_commit_l1 = pending_commit_l1;
                }
            }
        } else {
            if rfdc0_dirty {
                match hal.update_rfdc(0, &rfdc_l0) {
                    Ok(_) => self.commit_rfdc_channels(pending_commit_l0, None),
                    Err(e) => warnings.push(format!("RFDC L0: {e}")),
                }
            }
            if rfdc1_dirty {
                match hal.update_rfdc(1, &rfdc_l1) {
                    Ok(_) => self.commit_rfdc_channels(None, pending_commit_l1),
                    Err(e) => warnings.push(format!("RFDC L1: {e}")),
                }
            }
        }
        let hw_snap = hal.read_mmio_snapshot();
        // Every key received is answered: applied (listed above, or its running value already
        // equals the request; a redacted secret means "keep"), restart_required, or rejected
        // with the reason.
        let now = serde_json::to_value(self.to_router_config(&hw_snap, false)).map_err(|e| e.to_string())?;
        let shown = self.to_router_config(&hw_snap, true);
        let shown_v = serde_json::to_value(&shown).map_err(|e| e.to_string())?;
        let mut rejected = Vec::<String>::new();
        for (path, want) in json_leaves(patch) {
            if applied.contains(&path) || restart_required.contains(&path) {
                continue;
            }
            let ptr = format!("/{}", path.replace('.', "/"));
            match now.pointer(&ptr) {
                Some(v) if *v == want || shown_v.pointer(&ptr) == Some(&want) => applied.push(path),
                Some(_) => rejected.push(format!("{path}: not changeable at run time")),
                None => rejected.push(format!("{path}: unknown key")),
            }
        }
        self.log("INFO", "config", format!("Applied runtime config keys: {}", applied.join(", ")));
        if !rejected.is_empty() {
            self.log("WARN", "config", format!("Rejected config keys: {}", rejected.join(", ")));
        }
        let rfdc_async = pending_rfdc_l0.is_some() || pending_rfdc_l1.is_some() || csa_armed;
        Ok(ConfigPatchResult {
            response: serde_json::json!({
                "ok": true,
                "accepted": rfdc_async,
                "rfdc_async": rfdc_async,
                "csa_active": csa_armed,
                "applied": applied,
                "restart_required": restart_required,
                "rejected": rejected,
                "warnings": warnings,
                "operating_set": self.operating_set_json(),
                "config": shown,
            }),
            pending_rfdc_l0,
            pending_rfdc_l1,
            pending_commit_l0: out_commit_l0,
            pending_commit_l1: out_commit_l1,
            csa_armed,
            network_changed,
        })
    }

    /// Commit validated channel plans onto live beacons & ISAC ONLY after
    /// hardware RFDC NCO programming and mixer readback succeed.
    pub fn commit_rfdc_channels(
        &mut self,
        l0: Option<(ChannelPlan5g, u16, u8)>,
        l1: Option<Link1Plan>,
    ) {
        if let Some((plan, nbw, bwc)) = l0 {
            self.primary_ch = plan.primary_ch;
            self.ccfs0 = plan.ccfs0;
            self.ccfs1 = plan.ccfs1;
            self.rfdc_center_ch = plan.rfdc_center_ch;
            self.primary_subch_mask = plan.primary_subch_mask;
            self.wide_subband_mask = plan.wide_subband_mask;
            self.subband_mask = plan.wide_subband_mask;
            self.bw_mhz = nbw;
            self.bw_code = bwc;
        }
        if let Some(plan) = l1 {
            self.link1_channel = plan.primary_ch;
            self.link1_center_ch = plan.center_ch;
            self.link1_band = plan.band;
            self.link1_bw_mhz = plan.bw_mhz;
            self.link1_primary_mask = plan.primary_mask;
        }
        let mut hub = self.csi_hub.lock().unwrap();
        hub.isac.link1_band = self.link1_band;
        hub.isac.update_channels(self.rfdc_center_ch, self.link1_center_ch);
    }

    /// Seed realistic commercial Wi-Fi 7 MLO clients, PHY stats, and multipath CSI for `swifi demo`.
    pub fn seed_demo_state(&mut self) {
        let op13 = parse_mac("94:8b:c1:42:10:01").unwrap();
        let op13_l1 = parse_mac("94:8b:c1:42:10:02").unwrap();
        let op13_mld = parse_mac("94:8b:c1:42:10:00").unwrap();
        let iphone = parse_mac("aa:01:31:f3:64:fd").unwrap();
        let now = self.now_ns();

        self.stations.insert(op13, 1);
        self.sta_eht_gi.insert(op13, 0);
        self.station_links.insert(op13, HashSet::from([0, 1]));
        self.station_last_link.insert(op13, 0);
        self.sta_link_last_rx_ns.insert((op13, 0), now);
        self.sta_link_last_rx_ns.insert((op13, 1), now);
        self.sta_link_auth_rx.insert((op13, 0), 100);
        self.sta_link_auth_rx.insert((op13, 1), 100);
        self.sta_link_macs.insert(op13, HashMap::from([(0, op13), (1, op13_l1)]));
        self.link_mac_to_sta.insert(op13, op13);
        self.link_mac_to_sta.insert(op13_l1, op13);
        self.link_mac_to_sta.insert(op13_mld, op13);
        let tk_len = self.sec.tk_len;
        let st1 = self.sec.get_or_create_sta(op13, Some(op13_mld));
        st1.authorized = true; st1.is_mlo = true; st1.sae_complete = true; st1.sta_mode = "wpa3".into();
        st1.tk = security::random_bytes(tk_len);
        self.sta_meta.insert(op13, StaMeta {
            last_l0_tx_ns: None,
            last_l1_tx_ns: None,
            connected_ns: 0, last_rx_ns: now, phy_mode: "11be MLO".into(),
            tx_packets: 18420, rx_packets: 12910, tx_bytes: 24_800_000, rx_bytes: 9_400_000,
            tx_retries: 142, tx_drops: 0,
            rssi_dbm: BTreeMap::from([("0".into(), -63), ("1".into(), -58)]),
        });

        self.stations.insert(iphone, 4);
        self.sta_eht_gi.insert(iphone, 0);
        self.station_links.insert(iphone, HashSet::from([0]));
        self.station_last_link.insert(iphone, 0);
        self.sta_link_last_rx_ns.insert((iphone, 0), now);
        self.sta_link_macs.insert(iphone, HashMap::from([(0, iphone)]));
        self.link_mac_to_sta.insert(iphone, iphone);
        let st2 = self.sec.get_or_create_sta(iphone, None);
        st2.authorized = true; st2.is_mlo = false; st2.sae_complete = true; st2.sta_mode = "wpa3".into();
        st2.tk = security::random_bytes(tk_len);
        self.sta_meta.insert(iphone, StaMeta {
            last_l0_tx_ns: None,
            last_l1_tx_ns: None,
            connected_ns: 0, last_rx_ns: now, phy_mode: "11be".into(),
            tx_packets: 9310, rx_packets: 7420, tx_bytes: 11_200_000, rx_bytes: 4_100_000,
            tx_retries: 88, tx_drops: 0,
            rssi_dbm: BTreeMap::from([("0".into(), -61)]),
        });

        self.stats.beacons = 6200; self.stats.auths = 6; self.stats.assocs = 4;
        self.stats.tx_data = 27730; self.stats.tx_unicast_orig = 27730;
        self.stats.tx_unicast_acked = 27480; self.stats.tx_unicast_dropped = 0;
        self.stats.rx_data = 20330; self.stats.tx_ampdu = 4890;
        self.stats.dl_ack_rx = 14200; self.stats.ba_acked_mpdus = 13280; self.stats.ba_rx = 4810;
        self.stats.tx_bytes_l0 = 29_500_000; self.stats.rx_bytes_l0 = 10_200_000;
        self.stats.tx_bytes_l1 = 6_500_000; self.stats.rx_bytes_l1 = 3_300_000;
        self.stats.tx_packets_l0 = 21100; self.stats.rx_packets_l0 = 15400;
        self.stats.tx_packets_l1 = 6630; self.stats.rx_packets_l1 = 4930;
        self.stats.ldpc_pass = 19820; self.stats.ldpc_fail = 48; self.stats.tx_retry = 230;

        self.ldpc_iter_hist[0] = [0, 4200, 6800, 3900, 1750, 820, 410, 190, 95, 42, 18, 9, 4, 2, 1, 0, 12];
        self.ldpc_iter_hist[1] = [0, 1100, 2150, 1480, 740, 360, 180, 90, 44, 18, 9, 5, 2, 1, 0, 0, 6];
        self.rx_matrix.insert((0, FMT_EHT_MU, BW_80MHZ, 7), RxCell::totals(11420, 18));
        self.rx_matrix.insert((0, FMT_EHT_MU, BW_80MHZ, 5), RxCell::totals(5180, 9));
        self.rx_matrix.insert((0, FMT_NON_HT, BW_20MHZ, 4), RxCell::totals(2840, 11));
        self.rx_matrix.insert((1, FMT_EHT_MU, BW_20MHZ, 3), RxCell::totals(4120, 14));
        self.rx_matrix.insert((1, FMT_NON_HT, BW_20MHZ, 0), RxCell::totals(1650, 6));

        let base_ticks = (wall_time_secs() * 250_000_000.0) as u64 - 20 * 25_000_000;
        for s_i in 0..20u16 {
            let tk = base_ticks + (s_i as u64) * 25_000_000;
            self.on_csi_frame(synthesize_demo_csi_frame(0, s_i, s_i as f64 * 0.1, Some(tk)));
            self.on_csi_frame(synthesize_demo_csi_frame(1, s_i, s_i as f64 * 0.1, Some(tk)));
        }
        self.acs.seed_demo_report(self.primary_ch, self.bw_mhz, self.link1_channel, self.bss_color);
        self.log("INFO", "ap", "swifi Demo Dual-Band STR MLO AP booted (5 GHz Ch36 80MHz + 2.4 GHz Ch6 20MHz)");
        self.log("INFO", "sec", "WPA3-SAE H2E + PMF 802.11w active; 2 stations authorized (OnePlus 13 MLO + iPhone 16 Pro)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw::MockHal;

    /// The drift correction needs each link's carrier: the word is written at bring-up, is never 0
    /// for a link that is up, and follows a channel change on the next pass.
    #[test]
    fn rx_carrier_cfg_follows_both_links_channels() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, parse_mac("02:53:44:58:01:08").unwrap(), true).unwrap();
        let want = |ap: &Wifi8AccessPoint| {
            [channel_freq_mhz(ap.rfdc_center_ch, false), channel_freq_mhz(ap.link1_channel, true)]
                .map(|f| phy2::RxCarrierCfg::tone_per_carrier_q30(u64::from(f) * 1_000_000))
        };
        ap.sync_rx_carrier_cfg(&mut hal);
        let got = phy2::RxCarrierCfg::unpack(hal.rx_carrier_cfg.expect("written at bring-up")).tone_per_carrier_q30;
        assert!(hal.link0_enabled && hal.link1_enabled && got.iter().all(|&t| t != 0), "{got:?}");
        assert_eq!(got, want(&ap));
        let ch1 = if ap.link1_channel == 11 { 1 } else { 11 };
        ap.commit_rfdc_channels(None, Some(Link1Plan::resolve(RadioBand::Ghz2, ch1, 20).unwrap()));
        ap.poll_radio_status(&mut hal, 0);
        let got = phy2::RxCarrierCfg::unpack(hal.rx_carrier_cfg.unwrap()).tone_per_carrier_q30;
        assert_eq!(got, want(&ap));
        assert_eq!(channel_freq_mhz(ap.link1_channel, true), if ch1 == 11 { 2462 } else { 2412 });
    }

    /// A header the radio refused is counted by link, format and reason and nowhere else; a failed decode
    /// (no reason) still counts as a bad frame.
    #[test]
    fn refused_headers_count_by_link_format_and_reason() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, parse_mac("02:53:44:58:01:08").unwrap(), true).unwrap();
        let he80 = Wifi8RxStatus::refused((2 << 4) | FMT_HE_SU, phy2::RX_REFUSED_MCS).with_mlo_flags(1, false);
        for _ in 0..2 {
            ap.handle_rx_mpdu(&mut hal, &[], he80.0 as u32, 0, 0, |_| {});
        }
        ap.handle_rx_mpdu(&mut hal, &[], Wifi8RxStatus::refused(FMT_NON_HT, phy2::RX_REFUSED_SIG_DECODE).0 as u32, 0, 0, |_| {});
        let want: BTreeMap<String, u64> = [("L1 HE-SU MCS".into(), 2), ("L0 Non-HT SIG decode".into(), 1)].into();
        assert_eq!(ap.stats.rx_refused, want);
        assert_eq!((ap.stats.rx_bad_fcs, ap.stats.ldpc_fail), (0, 0));
        ap.handle_rx_mpdu(&mut hal, &[], 0, 0, 0, |_| {});
        assert_eq!(ap.stats.rx_bad_fcs, 1, "status 0 without a reason is not a refusal");
        assert_eq!(ap.stats.rx_refused.values().sum::<u64>(), 3);
    }

    #[test]
    fn ordinary_ack_pressure_preserves_the_admitted_batch() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, [2; 6], true).unwrap();
        let mut hal = MockHal::default();
        let sta = [4; 6];
        ap.stations.insert(sta, 1);
        ap.station_links.entry(sta).or_default().insert(0);
        let mut eth = [0; 128];
        eth[..6].copy_from_slice(&sta);
        eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        for _ in 0..160 {
            ap.handle_tap_eth_enq(&mut hal, &eth, None);
        }
        assert!(!ap.tap_batch_ready(&hal));
        assert_eq!(ap.ordinary_tx_q[0].len(), 159);
        assert_eq!((ap.stats.tx_unicast_dropped, ap.stats.tx_retry_fail), (0, 0));

        ap.ps_sleeping_links.insert((sta, 0), 0);
        assert!(ap.tap_batch_ready(&hal));
        let other = [6; 6];
        ap.stations.insert(other, 2);
        ap.station_links.entry(other).or_default().insert(0);
        eth[..6].copy_from_slice(&other);
        ap.handle_tap_eth_enq(&mut hal, &eth, None);
        ap.ack_owner[0] = None;
        ap.pump_ordinary_tx_q(&mut hal, 0);
        assert!(matches!(&ap.ack_owner[0], Some(AckOwner::Ordinary(p)) if p.sta_arf == Some(other)));
    }

    #[test]
    fn ht_receive_framing_comes_from_the_radio() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        let bssid = parse_mac("02:53:49:44:58:01").unwrap();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, bssid, true).unwrap();
        let mut hal = MockHal::default();
        let bare = append_ieee_fcs(&build_mgmt_hdr(0x0048, 0, &bssid, &[2; 6], &bssid, 0));
        let agg = build_ampdu_psdu(std::slice::from_ref(&bare), false, 256).unwrap();
        // Only a marked HT single is bare. An old unmarked HT record still requires delimiters.
        for (bytes, rate) in [(&bare, 0x84), (&agg, 4), (&bare, 4)] {
            let st = Wifi8RxStatus::new(bytes.len(), true, true, true, rate, FMT_HT_MF);
            ap.handle_rx_mpdu(&mut hal, bytes, st.0 as u32, 0, bytes.len() as u32, |_| {});
        }
        let cell = &ap.rx_matrix[&(0, FMT_HT_MF, BW_20MHZ, 4)];
        assert_eq!((cell.pass, cell.fail, ap.stats.rx_bad_fcs), (2, 1, 1));
    }

    /// At 160 MHz the daemon never picks or accepts a transmit MCS the radio's admission refuses.
    #[test]
    fn tx_mcs_at_160_mhz_follows_the_radio_admission_limit() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, parse_mac("02:53:44:58:01:08").unwrap(), true).unwrap();
        ap.tx_mcs = 13;
        ap.bw_mhz = 160;
        assert_eq!(ap.max_mcs(0, true), TX_MAX_MCS_160);
        assert_eq!(ap.max_mcs(0, false), 13, "receive is not limited");
        let mut hal = MockHal::default();
        let sta = parse_mac("92:11:22:33:44:01").unwrap();
        ap.stations.insert(sta, 1);
        assert!(ap.set_station_override(&mut hal, sta, &serde_json::json!({"force_mcs": TX_MAX_MCS_160 + 1})).is_err());
        assert!(ap.set_station_override(&mut hal, sta, &serde_json::json!({"force_mcs": TX_MAX_MCS_160})).is_ok());
        ap.bw_mhz = 80;
        assert_eq!(ap.max_mcs(0, true), 13);
    }

    #[test]
    fn fallback_reopens_ba_on_timer_and_patch() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.security.pmf = "disabled".into();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, [2; 6], true).unwrap();
        let mut hal = MockHal::default();
        let sta = [4; 6];
        ap.stations.insert(sta, 1);
        ap.station_links.entry(sta).or_default().insert(0);
        ap.sta_eht_gi.insert(sta, 0);
        ap.block_ack = true;
        ap.virtual_clock_ns = Some(0);
        ap.ba_tx_window.insert((sta, 0), BlockAckTxWindow::new(sta, 0, 64, 0, 0, false, 4));
        ap.activate_nonht_fallback(&mut hal, sta, 0, 0);
        ap.drain_tx_q(&mut hal, Some(blockack::NONHT_COOLDOWN_NS - 1));
        assert!(ap.sta_nonht_links.contains(&(sta, 0)));
        ap.virtual_clock_ns = Some(blockack::NONHT_COOLDOWN_NS);
        ap.drain_tx_q(&mut hal, None);
        assert!(ap.addba_pending.contains_key(&(sta, 0)));
        assert!(!ap.sta_nonht_links.contains(&(sta, 0)));
        // Reopen the real session and acknowledge an MCS 0 aggregate.
        let dialog = ap.addba_pending[&(sta, 0)].dialog;
        let bssid = ap.link_bssid(0);
        let mut resp = build_addba_resp(&bssid, &sta, 0, dialog, (64 << 6) | 2, STATUS_SUCCESS);
        resp[16..22].copy_from_slice(&bssid);
        let receive = |ap: &mut Wifi8AccessPoint, hal: &mut MockHal, frame: &[u8]| {
            let psdu = append_ieee_fcs(frame);
            let status = psdu.len() as u32 | (7 << 12);
            ap.handle_rx_mpdu(hal, &psdu, status, 0, 0, |_| {});
        };
        receive(&mut ap, &mut hal, &resp);
        let win = &ap.ba_tx_window[&(sta, 0)];
        assert_eq!(win.peek_mcs(0, 7), 0);
        let sn = win.win_start;
        let mut eth = [0u8; 512];
        eth[..6].copy_from_slice(&sta);
        eth[12..14].copy_from_slice(&[8, 0]);
        ap.tx_format = "eht".into();
        for _ in 0..2 { ap.handle_tap_eth_enq(&mut hal, &eth, None); }
        ap.drain_tx_q(&mut hal, None);
        assert_eq!(ap.ba_tx_window[&(sta, 0)].in_flight.len(), 2);
        assert_eq!(hal.tx_log.last().unwrap().params.rate_idx, 0);
        receive(&mut ap, &mut hal, &build_compressed_ba(&bssid, &sta, 0, sn, 3));
        assert_eq!(ap.stats.ba_acked_mpdus, 2);
        assert!(ap.eht_retry.is_empty());
        for patch in [
            serde_json::json!({"mlo":{"max_ampdu_bytes":8192}}),
            serde_json::json!({"radios":{"link0":{"max_eht_mcs":3}}}),
            serde_json::json!({"mlo":{"hw_fastpath_offload":false}}),
        ] {
            ap.activate_nonht_fallback(&mut hal, sta, 0, 0);
            ap.apply_config_patch(&mut hal, &patch).unwrap();
            assert!(ap.sta_nonht_links.is_empty() && ap.eht_retry.is_empty());
        }
        ap.set_station_override(&mut hal, sta, &serde_json::json!({"force_nonht":true})).unwrap();
        ap.apply_config_patch(&mut hal, &serde_json::json!({"mlo":{"max_ampdu_bytes":8192}})).unwrap();
        ap.drain_tx_q(&mut hal, Some(3 * blockack::NONHT_COOLDOWN_NS));
        assert!(ap.sta_nonht_links.contains(&(sta, 0)));
    }

    #[test]
    fn dual_link_addba_alternates_links_and_rearms_on_dl() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.security.pmf = "disabled".into();
        cfg.radios.link1.enabled = true;
        let mut ap = Wifi8AccessPoint::from_config(&cfg, [2, 0, 0, 0, 0, 8], true).unwrap();
        let mut hal = MockHal::default();
        let sta = [4, 0, 0, 0, 0, 0x33];
        let sta_l0 = [4, 0, 0, 0, 0, 0x34];
        ap.stations.insert(sta, 1);
        ap.station_links.entry(sta).or_default().extend([0u8, 1u8]);
        ap.sta_link_macs.insert(sta, HashMap::from([(0u8, sta_l0), (1u8, sta)]));
        ap.sta_eht_gi.insert(sta, 0);
        ap.block_ack = true;
        ap.virtual_clock_ns = Some(0);
        ap.schedule_addba_tx(sta, 1, 0);
        let mut links_sent = Vec::new();
        for step in 1..=9u64 {
            let t = step * 400_000_000;
            let prev = hal.tx_log.len();
            ap.drain_tx_q(&mut hal, Some(t));
            if hal.tx_log.len() > prev {
                let lid = ((hal.tx_log.last().unwrap().params.mlo_meta >> 12) & 0x3) as u8;
                links_sent.push(lid);
            }
        }
        assert_eq!(links_sent, vec![1, 1, 0, 0, 1, 1, 0, 0]);
        assert!(!ap.addba_pending.contains_key(&(sta, 0)));
        // After cooldown, downlink traffic automatically re-schedules ADDBA instead of staying stuck un-aggregated.
        let mut eth = [0u8; 512];
        eth[..6].copy_from_slice(&sta);
        eth[12..14].copy_from_slice(&[8, 0]);
        ap.handle_tap_eth_enq(&mut hal, &eth, Some(4_000_000_000));
        assert!(!ap.addba_pending.contains_key(&(sta, 0))); // still in 3s cooldown
        ap.handle_tap_eth_enq(&mut hal, &eth, Some(7_000_000_000));
        assert!(ap.addba_pending.contains_key(&(sta, 0)));
    }

    #[test]
    fn mlo_sleeping_link_cancels_inflight_bursts_and_fails_over_without_deadlock() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.security.pmf = "disabled".into();
        cfg.radios.link1.enabled = true;
        cfg.mlo.mlo_mode = "stripe".into();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, [2, 0, 0, 0, 0, 8], true).unwrap();
        let mut hal = MockHal::default();
        let sta = [4, 0, 0, 0, 0, 0x33];
        let sta_l1 = [4, 0, 0, 0, 0, 0x34];
        ap.stations.insert(sta, 1);
        ap.station_links.entry(sta).or_default().extend([0u8, 1u8]);
        ap.sta_link_macs.insert(sta, HashMap::from([(0u8, sta), (1u8, sta_l1)]));
        ap.link_mac_to_sta.insert(sta, sta);
        ap.link_mac_to_sta.insert(sta_l1, sta);
        ap.sta_eht_gi.insert(sta, 0);
        ap.sta_link_last_rx_ns.insert((sta, 0), 1_000_000_000);
        ap.sta_link_last_rx_ns.insert((sta, 1), 1_000_000_000);
        ap.sta_link_auth_rx.insert((sta, 1), 5);
        ap.block_ack = true;
        ap.tx_format = "eht".into();
        ap.ba_tx_window.insert((sta, 0), BlockAckTxWindow::new(sta, 0, 64, 0, 0, false, 4));
        let mut eth = [0u8; 512];
        eth[..6].copy_from_slice(&sta);
        eth[12..14].copy_from_slice(&[8, 0]);
        for _ in 0..8 {
            ap.handle_tap_eth_enq(&mut hal, &eth, Some(1_000_000_000));
        }
        ap.drain_tx_q(&mut hal, Some(1_000_000_000));
        assert!(!ap.ba_tx_window[&(sta, 0)].in_flight.is_empty());
        // Station sends PM=1 QoS-Null on Link 0 while Link 1 stays awake.
        let bssid0 = ap.link_bssid(0);
        let mut pm_null = build_mgmt_hdr(0x11C8, 0, &bssid0, &sta, &bssid0, 0).to_vec();
        pm_null.extend_from_slice(&0u16.to_le_bytes());
        let psdu = append_ieee_fcs(&pm_null);
        let rx_st = (psdu.len() as u32 & 0xFFF) | (7 << 12);
        let before_tx = hal.tx_log.len();
        ap.handle_rx_mpdu(&mut hal, &psdu, rx_st, 0, 0, |_| {});
        assert!(ap.is_sta_link_sleeping(sta, 0));
        assert!(!ap.is_sta_link_sleeping(sta, 1));
        assert!(hal.tx_log.len() > before_tx, "awake Link 1 must immediately retransmit bursts cancelled on sleeping Link 0");
        let last_lid = ((hal.tx_log.last().unwrap().params.mlo_meta >> 12) & 0x3) as u8;
        assert_eq!(last_lid, 1);
    }

    #[test]
    fn nonht_arf_persistence_and_mac_acl_and_eht_sta_id() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.security.pmf = "disabled".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();

        let sta = parse_mac("aa:bb:cc:dd:ee:01").unwrap();
        // Persistent Non-HT ARF steps down on failure and steps up after 10 clean ACKs
        assert_eq!(ap.get_nonht_rate_idx(sta, 0), 4); // 24 Mbps default
        ap.note_nonht_outcome(sta, 0, false, true, true);
        assert_eq!(ap.get_nonht_rate_idx(sta, 0), 2); // stepped down by 2 to 12 Mbps
        for _ in 0..10 {
            ap.note_nonht_outcome(sta, 0, true, false, false);
        }
        assert_eq!(ap.get_nonht_rate_idx(sta, 0), 3); // probed up to 18 Mbps

        // MAC ACL deny blocks Auth Req
        ap.mac_acl_mode = "deny".into();
        ap.mac_acl_list.insert(sta);
        let mut auth = build_mgmt_hdr(0x00B0, 314, &ap_mac, &sta, &ap_mac, 0).to_vec();
        auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
        let psdu = append_ieee_fcs(&auth);
        let rx_st = (psdu.len() as u32 & 0xFFF) | (1 << 12) | (1 << 13) | (1 << 14);
        ap.handle_rx_mpdu(&mut hal, &psdu, rx_st, 0, 0, |_| {});
        assert_eq!(ap.stats.acl_reject, 1);

        // Allow station, associate, and verify STA-ID (AID) tag on EHT DL frame
        ap.mac_acl_mode = "disabled".into();
        ap.handle_rx_mpdu(&mut hal, &psdu, rx_st, 0, 0, |_| {});
        let mut assoc = build_mgmt_hdr(0x0000, 314, &ap_mac, &sta, &ap_mac, 0x10).to_vec();
        assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]); // Cap + Listen Interval
        assoc.extend_from_slice(&build_eht_caps_ie(80, 7, 0)); // Explicit IEEE 802.11be EHT Caps IE
        let apsd = append_ieee_fcs(&assoc);
        let arx = (apsd.len() as u32 & 0xFFF) | (1 << 12) | (1 << 13) | (1 << 14);
        ap.handle_rx_mpdu(&mut hal, &apsd, arx, 0, 0, |_| {});
        let aid = *ap.stations.get(&sta).expect("station associated");
        hal.tx_log.clear();

        let mut eth = vec![0u8; 200];
        eth[0..6].copy_from_slice(&sta);
        eth[6..12].copy_from_slice(&ap_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        ap.handle_tap_eth(&mut hal, &eth, None);
        assert_eq!(hal.tx_log.len(), 1);
        assert_eq!(hal.tx_log[0].params.fmt, FMT_EHT_MU);
        assert_eq!(hal.tx_log[0].params.sta_id, Some(aid));
    }

    #[test]
    fn pin_link_strict_and_dead_mlo_link_and_hw_crypto_hotpatch() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.security.pmf = "disabled".into();
        cfg.security.hw_crypto_offload = HwCryptoOffload::Off;
        cfg.mlo.mlo_mode = "stripe".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();

        // 1. hw_crypto_offload hot-patch must apply cleanly when HAL supports hw_crypto!
        let r = ap.apply_config_patch(&mut hal, &serde_json::json!({"security":{"hw_crypto_offload":true}})).unwrap();
        let applied = r["applied"].as_array().unwrap();
        assert!(applied.iter().any(|v| v == "security.hw_crypto_offload"));
        assert!(ap.hw_crypto);

        // 2. Dual-link STA where Link 1 has 0 RX (RSSI -127) must never receive DL on Link 1
        let sta = parse_mac("94:8b:c1:42:10:01").unwrap();
        let now = ap.now_ns().max(1_000_000_000);
        ap.stations.insert(sta, 1);
        ap.sta_eht_gi.insert(sta, 0);
        ap.station_links.insert(sta, HashSet::from([0, 1]));
        ap.station_last_link.insert(sta, 1); // stale last link = 1
        ap.sta_link_last_rx_ns.insert((sta, 0), now);
        ap.sta_link_last_rx_ns.insert((sta, 1), 0); // zero RX on Link 1!
        ap.sta_meta.insert(sta, StaMeta {
            rssi_dbm: BTreeMap::from([("0".into(), -59), ("1".into(), -127)]),
            ..Default::default()
        });

        hal.tx_log.clear();
        let mut eth = vec![0u8; 200];
        eth[0..6].copy_from_slice(&sta);
        eth[6..12].copy_from_slice(&ap_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        ap.handle_tap_eth(&mut hal, &eth, Some(now + 10_000_000));
        assert_eq!(hal.tx_log.len(), 1);
        assert_eq!((hal.tx_log[0].params.mlo_meta >> 12) & 3, 0, "must steer away from dead Link 1!");

        // 3. Strict pin_link: 0 must leak ZERO unicast or multicast frames to Link 1
        ap.set_station_override(&mut hal, sta, &serde_json::json!({"pin_link": 0})).unwrap();
        hal.tx_log.clear();
        let mut bcast = vec![0u8; 120];
        bcast[0..6].copy_from_slice(&[0xFF; 6]);
        bcast[6..12].copy_from_slice(&ap_mac);
        bcast[12..14].copy_from_slice(&[0x08, 0x06]);
        ap.handle_tap_eth(&mut hal, &bcast, Some(now + 20_000_000));
        ap.handle_tap_eth(&mut hal, &eth, Some(now + 25_000_000));
        assert!(hal.tx_log.iter().all(|tx| ((tx.params.mlo_meta >> 12) & 3) == 0), "pin_link=0 leaked to Link 1!");

        // 4. P2-FPGA-3: v7 ps_dma 64 B zero-payload telemetry frame (!pass_ok) parses & counts cleanly
        let bad_hdr = EthMloHeader {
            dst_mac: BROADCAST_MAC,
            src_mac: ap_mac,
            version: ETH_MLO_VERSION,
            direction: ETH_DIR_RX,
            link_id: 0,
            word0: (FMT_EHT_MU as u32) << 24, // pass_ok = 0, fmt_id = EHT_MU
            word1: 0,
            mlo_meta: 0,
            payload_len: 0,
            frame_seq: 99,
        };
        let wire_64 = bad_hdr.pack_frame(&[]);
        assert_eq!(wire_64.len(), 64);
        let (parsed, pay) = EthMloHeader::parse(&wire_64).expect("64B telemetry frame must parse");
        assert_eq!(parsed.direction, ETH_DIR_RX);
        assert!(pay.is_empty());
        let bad_before = ap.stats.rx_bad_fcs;
        let ldpc_fail_before = ap.stats.ldpc_fail;
        ap.handle_rx_mpdu(&mut hal, pay, parsed.word0, parsed.mlo_meta, parsed.word1, |_| {});
        assert_eq!(ap.stats.rx_bad_fcs, bad_before + 1);
        assert_eq!(ap.stats.ldpc_fail, ldpc_fail_before + 1);
    }

    #[test]
    fn mlo_steer_protection_and_live_rssi_extraction() {
        let mut cfg = RouterConfig::default();
        assert_eq!(cfg.security.hw_crypto_offload, HwCryptoOffload::Auto, "FPGA AEAD by capability by default");
        cfg.security.mode = "open".into();
        cfg.security.pmf = "disabled".into();
        cfg.mlo.mlo_mode = "steer".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        assert!(!ap.npca_en, "autonomous NPCA relocation must default to disabled!");
        assert!(!ap.hw_crypto, "software crypto must default to enabled!");

        let sta = parse_mac("ee:6c:49:2e:d4:f7").unwrap();
        let sta_l1 = parse_mac("ee:6c:49:2e:d4:f0").unwrap();
        let now = ap.now_ns().max(1_000_000_000);
        ap.stations.insert(sta, 9);
        ap.sta_eht_gi.insert(sta, 0);
        ap.station_links.insert(sta, HashSet::from([0, 1]));
        ap.sta_link_macs.insert(sta, HashMap::from([(0, sta), (1, sta_l1)]));
        ap.link_mac_to_sta.insert(sta, sta);
        ap.link_mac_to_sta.insert(sta_l1, sta);
        ap.station_last_link.insert(sta, 0);
        ap.sta_link_last_rx_ns.insert((sta, 0), now);
        ap.ba_tx_window.insert(
            (sta, 0),
            BlockAckTxWindow::new(sta, 0, 64, 1, 0, true, 1),
        );

        // 1. Stray QoS-Null frame on Link 1 must NEVER steal `station_last_link`,
        //    update `sta_link_last_rx_ns`, OR let `drain_tx_q` BA draining steer to Link 1!
        let mut qnull = vec![0xC8, 0x01, 0x00, 0x00]; // ftype=2, fsub=12 (QoS-Null), ToDS=1
        qnull.extend_from_slice(&ap.link1_bssid);
        qnull.extend_from_slice(&sta_l1);
        qnull.extend_from_slice(&ap.link1_bssid);
        qnull.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        let qnull_fcs = append_ieee_fcs(&qnull);
        let rx_st_l1 = (qnull_fcs.len() as u32 & 0xFFF) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 30);
        // Pack v8 word1 with telemetry valid (bit 20), mcs=5 (bits 25:21), rssi=-58 dBm => code 42 (bits 31:26)
        let w1_v8 = (qnull_fcs.len() as u32) | (1 << 20) | (5 << 21) | (42 << 26);
        ap.handle_rx_mpdu(&mut hal, &qnull_fcs, rx_st_l1, 0, w1_v8, |_| {});
        assert_eq!(ap.station_last_link.get(&sta), Some(&0), "stray Link 1 QoS-Null flipped last_link!");
        assert_eq!(ap.sta_link_last_rx_ns.get(&(sta, 1)).copied().unwrap_or(0), 0, "Null frame must not touch sta_link_last_rx_ns!");
        // Per-packet v8 RSSI (-58 dBm) attributed to `sta` populates sta_meta.rssi_dbm["1"]!
        assert_eq!(ap.sta_meta.get(&sta).and_then(|m| m.rssi_dbm.get("1")).copied(), Some(-58));

        // Even after Link 0 goes quiet beyond active_link_window_ms AND in stripe mode,
        // BA queue draining MUST keep Link 0 selected (NEVER move to unproven Link 1)!
        ap.mlo_policy = MloPolicy::Stripe;
        hal.tx_log.clear();
        let mut eth = vec![0u8; 300];
        eth[0..6].copy_from_slice(&sta);
        eth[6..12].copy_from_slice(&ap_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        let later = now + 1_000_000_000; // 1 s later (> 250 ms active_link_window)
        ap.handle_tap_eth(&mut hal, &eth, Some(later));
        assert!(!hal.tx_log.is_empty());
        assert!(
            hal.tx_log.iter().all(|tx| ((tx.params.mlo_meta >> 12) & 3) == 0),
            "BA drain/stripe leaked DL onto unproven Link 1 after Null frame!"
        );

        // 2. Link-wide CSI frame MUST NOT contaminate per-station `sta_meta.rssi_dbm["0"]`!
        let csi0 = crate::hw::synthesize_demo_csi_frame(0, 1, 0.5, None);
        ap.on_csi_frame(csi0);
        assert!(
            ap.sta_meta.get(&sta).and_then(|m| m.rssi_dbm.get("0")).is_none(),
            "Link-wide CSI RSSI must NOT overwrite per-station RSSI!"
        );

        // 3. HT-MF (BCC) and DSSS RX frames MUST NOT increment `ldpc_pass`, `ldpc_fail`, or `ldpc_iter_hist`!
        let lp0 = ap.stats.ldpc_pass;
        let lf0 = ap.stats.ldpc_fail;
        let hist0: u64 = ap.ldpc_iter_hist[1].iter().sum();
        let st_ht_fail = ((FMT_HT_MF as u32) << 24) | (1 << 30);
        let st_dsss_fail = ((FMT_DSSS as u32) << 24) | (1 << 30);
        ap.handle_rx_mpdu(&mut hal, &[], st_ht_fail, 0, 0, |_| {});
        ap.handle_rx_mpdu(&mut hal, &[], st_dsss_fail, 0, 0, |_| {});
        assert_eq!(ap.stats.ldpc_pass, lp0);
        assert_eq!(ap.stats.ldpc_fail, lf0);
        assert_eq!(ap.ldpc_iter_hist[1].iter().sum::<u64>(), hist0);

        // 4. Consecutive TX failures on Link 1 auto-fallback `station_last_link` back to Link 0
        ap.station_last_link.insert(sta, 1);
        ap.note_link_tx_failure(sta, 1);
        ap.note_link_tx_failure(sta, 1);
        assert_eq!(ap.station_last_link.get(&sta), Some(&0), "Link 1 TX fail streak did not fall back to Link 0!");
    }

    #[test]
    fn rfdc_deferred_retune_does_not_mutate_beacon_before_hw_confirm() {
        let cfg = RouterConfig::default();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        assert_eq!((ap.primary_ch, ap.bw_mhz, ap.link1_channel), (36, 80, 6));

        // Deferred PATCH must NOT mutate live beacon channel state or hal.rfdc until commit_rfdc_channels!
        let res = ap
            .apply_config_patch_deferred(
                &mut hal,
                &serde_json::json!({"radios":{"link0":{"channel":40,"bw_mhz":20},"link1":{"channel":11}}}),
                true,
            )
            .unwrap();
        assert!(res.pending_rfdc_l0.is_some());
        assert!(res.pending_rfdc_l1.is_some());
        assert!(res.pending_commit_l0.is_some());
        assert_eq!(res.pending_commit_l1.map(|p| p.primary_ch), Some(11));
        assert_eq!(
            (ap.primary_ch, ap.bw_mhz, ap.link1_channel),
            (36, 80, 6),
            "Beacon channel state must stay unchanged before hardware NCO confirm!"
        );
        assert_eq!(hal.rfdc.primary_ch, 36);

        // Once hardware mixer readback succeeds, commit updates beacons + ISAC cleanly:
        ap.commit_rfdc_channels(res.pending_commit_l0, res.pending_commit_l1);
        assert_eq!((ap.primary_ch, ap.bw_mhz, ap.link1_channel), (40, 20, 11));
    }

    #[test]
    fn ieee80211_csa_five_beacon_countdown_and_scan_tx_pause() {
        let cfg = RouterConfig::default();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal::default();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        ap.beacon_loop_active = true;
        // Connect 1 station so live channel switch arms IEEE 802.11 §11.8.8 5-beacon CSA
        let sta = parse_mac("aa:bb:cc:dd:ee:09").unwrap();
        ap.stations.insert(sta, 1);

        let res = ap
            .apply_config_patch_deferred(
                &mut hal,
                &serde_json::json!({"radios":{"link0":{"channel":157,"bw_mhz":80}}}),
                true,
            )
            .unwrap();
        assert!(res.csa_armed, "channel switch with connected STA must arm CSA");
        assert!(res.pending_rfdc_l0.is_none(), "must NOT hop immediately before CSA beacons finish");
        assert_eq!(ap.primary_ch, 36, "channel stays on Ch 36 during CSA countdown");
        assert!(!ap.auto_channel[0], "explicit numeric channel sets auto_channel=false");

        // Send 5 consecutive beacons and verify exact CSA IE (37) count = 5, 4, 3, 2, 1 + Wide BW CS IE (194)
        hal.tx_log.clear();
        for exp_count in (1..=5u8).rev() {
            ap.send_beacon(&mut hal, 0);
            let bcn = &hal.tx_log.last().unwrap().payload;
            let ies = &bcn[36..];
            let mut pos = 0usize;
            let mut got_csa = None;
            let mut got_wb = None;
            while pos + 2 <= ies.len() {
                let eid = ies[pos];
                let elen = ies[pos + 1] as usize;
                let body = &ies[pos + 2..pos + 2 + elen];
                if eid == EID_CSA && elen == 3 {
                    got_csa = Some((body[0], body[1], body[2]));
                } else if eid == EID_WIDE_BW_CS && elen == 3 {
                    got_wb = Some((body[0], body[1], body[2]));
                }
                pos += 2 + elen;
            }
            assert_eq!(got_csa, Some((1, 157, exp_count)), "missing/wrong CSA IE at count={exp_count}");
            assert_eq!(got_wb, Some((1, 155, 0)), "missing/wrong Wide BW CS IE for 80 MHz Ch 157");
            if exp_count > 1 {
                assert!(ap.take_ready_csa_hops().0.is_none());
            }
        }
        // Right after count=1 beacon, hop becomes ready!
        let (h0, h1) = ap.take_ready_csa_hops();
        assert!(h1.is_none());
        let hop = h0.expect("CSA hop must be ready after 5th beacon");
        assert_eq!((hop.from_channel, hop.to_channel, hop.to_bw_mhz), (36, 157, 80));
        ap.commit_rfdc_channels(hop.plan_5g, None);
        assert_eq!((ap.primary_ch, ap.rfdc_center_ch), (157, 155));

        // While passive ACS scan is active, beacons and DL TX must be paused (0 self-TX pollution)
        hal.tx_log.clear();
        ap.acs.scanning = true;
        ap.send_beacon(&mut hal, 0);
        ap.send_beacon(&mut hal, 1);
        assert!(hal.tx_log.is_empty(), "beacons must be paused during ACS passive dwell");
    }

    #[test]
    fn eht_sta_without_vht_caps_unlocks_full_395k_ampdu_and_ba_clears_link_sleep() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.radios.link0.bw_mhz = 160;
        cfg.radios.link0.max_eht_mcs = 11;
        cfg.mlo.max_ampdu_bytes = FP_MAX_AMPDU_BYTES;
        cfg.mlo.hw_fastpath_offload = true;
        let mut ap = Wifi8AccessPoint::from_config(&cfg, [0x02, 0x53, 0x44, 0x58, 0x01, 0x08], true).unwrap();
        ap.fastpath.cap_psdu_64k = true;
        ap.fastpath.cap_long_ampdu = Some(true);
        ap.fastpath.cap_ba_wait_longest = Some(true);

        let sta = [0x1e, 0x11, 0x5b, 0x9a, 0x43, 0x7b];
        ap.stations.insert(sta, 1);
        // Simulate OnePlus 13 AssocReq without VHT_CAPS: HT(e=3) + HE(he_ext=3) + EHT(eht_ext=1)
        let ht3 = [EID_HT_CAPS, 26, 0x6f, 0x01, 3].iter().copied().chain([0u8; 23]).collect::<Vec<u8>>();
        let he3 = ext_ie(EXT_HE_CAPS, &[0, 0, 0, 3 << 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let eht1 = ext_ie(EXT_EHT_CAPS, &[0x03, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let assoc_ies = [ht3, he3, eht1].concat();
        let cap = sta_max_ampdu_bytes(&assoc_ies).unwrap();
        assert!(cap >= FP_MAX_AMPDU_BYTES);
        ap.sta_max_ampdu.insert(sta, cap);

        // Open network: unlocks full 395,264 B (256 MPDUs)
        let open = ap.fastpath_agg_limits(&sta, 0, BW_160MHZ, 10, 3);
        assert_eq!(open.bytes, FP_MAX_AMPDU_BYTES as u32);
        assert_eq!(open.mpdus, FP_MAX_AGG_MPDUS as u16);

        // WPA3 network: still unlocks full 395,264 B cleartext (399,360 B on air <= 524,284 B MAX_TX_PSDU_BYTES)
        ap.sec.reconfigure(Some("wpa3"), Some("testpassphrase123"), Some("required"), Some(b"test")).unwrap();
        let wpa3 = ap.fastpath_agg_limits(&sta, 0, BW_160MHZ, 10, 3);
        assert_eq!(wpa3.bytes, FP_MAX_AMPDU_BYTES as u32);
        assert_eq!(wpa3.mpdus, FP_MAX_AGG_MPDUS as u16);

        // Hardware BA activity on Link 1 clears stale Link 1 sleep state.
        let mut hal = MockHal { fastpath_v11: true, ..MockHal::default() };
        ap.fastpath.cap_fastpath_v11 = true;
        ap.fastpath.set_wan([1; 6], [10, 100, 0, 2], 24, [2; 6], [10, 100, 0, 1]);
        let slot = ap.fastpath.enable_sta(&mut hal, sta, FpSetStaCmd::default()).unwrap();
        ap.ps_sleeping_links.insert((sta, 1), 0);
        ap.on_fastpath_stat(&mut hal, FpStatReply { sta_slot: slot, sta_en: true, ba_links: 0x3, ..Default::default() });
        assert!(!ap.is_sta_link_sleeping(sta, 1));
    }

    #[test]
    fn mlo_stripe_force_mcs_clamped_flush_bar_and_l1_tim_wakeup() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.radios.link0.bw_mhz = 80;
        cfg.radios.link0.max_eht_mcs = 11;
        cfg.radios.link1.enabled = true;
        cfg.radios.link1.max_eht_mcs = 4;
        cfg.mlo.mlo_mode = "stripe".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal { fastpath_v11: true, ..MockHal::default() };
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        let sta = parse_mac("aa:bb:cc:dd:ee:44").unwrap();
        let sta_l1 = parse_mac("aa:bb:cc:dd:ee:45").unwrap();
        ap.stations.insert(sta, 7);
        ap.station_links.insert(sta, [0u8, 1].into_iter().collect());
        ap.sta_link_macs.insert(sta, [(0u8, sta), (1u8, sta_l1)].into_iter().collect());
        ap.link_mac_to_sta.insert(sta, sta);
        ap.link_mac_to_sta.insert(sta_l1, sta);
        ap.sta_eht_gi.insert(sta, 1);
        ap.ba_tx_window.insert((sta, 0), BlockAckTxWindow::new(sta, 0, 256, 1, 0, true, 1));

        // 1. force_mcs=10 for Link 0 MUST clamp to Link 1's max_eht_mcs=4!
        ap.set_station_override(&mut hal, sta, &serde_json::json!({"force_mcs": 10})).unwrap();
        assert_eq!(ap.resolved_force_mcs(&sta, 0), Some(10));
        assert_eq!(ap.resolved_force_mcs(&sta, 1), Some(4));

        // 2. Active Stripe PL Data Plane slot with sleeping Link 1 sets AID=7 in Link 1 beacon TIM!
        ap.fastpath.cap_fastpath_v11 = true;
        ap.fastpath.set_wan([1; 6], [10, 100, 0, 2], 24, [2; 6], [10, 100, 0, 1]);
        let slot = ap.fastpath.enable_sta(&mut hal, sta, FpSetStaCmd::default()).unwrap();
        let conn = crate::mac::fastpath::FpConn {
            proto: 17, lan_ip: [192, 168, 88, 51], lan_port: 5000,
            wan_ip: [10, 100, 0, 2], wan_port: 5000, rem_ip: [10, 100, 0, 1], rem_port: 5201,
        };
        assert!(ap.fastpath.install_flow(&mut hal, conn, slot, 1).is_some());
        ap.ps_sleeping_links.insert((sta, 1), 0);
        let bcn1 = ap.build_beacon(1);
        // Find TIM IE (EID=5) and verify AID=7 bit (byte 3, bit 7 = 0x80) is set
        let mut p = 36usize;
        let mut tim_has_aid7 = false;
        while p + 2 <= bcn1.len() {
            let (eid, elen) = (bcn1[p], bcn1[p + 1] as usize);
            if eid == 5 && elen >= 4 && (bcn1[p + 2 + 3] & (1 << 7)) != 0 {
                tim_has_aid7 = true;
            }
            p += 2 + elen;
        }
        assert!(tim_has_aid7, "Link 1 beacon TIM must wake sleeping Link 1 for active Stripe fastpath slot");

        // 3. FLUSH_STA completion emits Compressed BAR(tid=0, ssn=next_sn) so peer RX reorder advances.
        let bars_before = ap.stats.bar_tx;
        ap.fastpath.flush_sta(&mut hal, &sta);
        ap.on_fastpath_stat(&mut hal, FpStatReply { sta_slot: slot, flushed: true, next_sn: 333, ..Default::default() });
        assert_eq!(ap.stats.bar_tx, bars_before + 1);
        assert_eq!(ap.qos_seq.get(&(sta, 0)).copied(), Some(333));
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).map(|w| w.win_start), Some(333));

        // 4. SW BA backlog is bounded to 256 MPDUs without burning SNs (both sleeping and awake).
        ap.ps_sleeping_links.insert((sta, 0), 0);
        let mut eth = vec![0u8; 300];
        eth[0..6].copy_from_slice(&sta);
        eth[6..12].copy_from_slice(&ap_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        for _ in 0..300 {
            ap.handle_tap_eth(&mut hal, &eth, Some(10_000_000));
        }
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().pending.len(), 256);
        assert_eq!(ap.qos_seq.get(&(sta, 0)).copied(), Some((333 + 256) & 0xFFF));

        // 5. Awake SW BA queue caps bulk frames (>256 B) at 256 MPDUs without dropping small control/ACK frames.
        ap.ps_sleeping_links.clear();
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().pending.clear();
        ap.qos_seq.insert((sta, 0), 100);
        for _ in 0..300 {
            ap.handle_tap_eth_enq(&mut hal, &eth, Some(11_000_000));
        }
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().pending.len(), 256);
        assert_eq!(ap.qos_seq.get(&(sta, 0)).copied(), Some((100 + 256) & 0xFFF));
        let mut small_ctl = vec![0u8; 74];
        small_ctl[0..6].copy_from_slice(&sta);
        small_ctl[6..12].copy_from_slice(&ap_mac);
        small_ctl[12..14].copy_from_slice(&[0x08, 0x00]);
        ap.handle_tap_eth_enq(&mut hal, &small_ctl, Some(11_000_000));
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().pending.len(), 257);

        // 6. Dual-link PL silence adaptation steps undecodable Link 1 MCS down on `ba_links=1`
        //    with sustained timeouts, keeps MCS unchanged on `ba_links=3`, and honors Link-0 PS grace + TIM.
        ap.virtual_clock_ns = Some(1_000_000_000);
        ap.network_config.wan_port = "100g".into();
        ap.tx_mcs_l1 = Some(13);
        ap.sta_overrides.remove(&sta);
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().pending.clear();
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(1).mcs = Some(13);
        let slot2 = ap.try_enable_fastpath_sta(&mut hal, sta).unwrap();
        let l1_cmd = ap.fastpath_template(&hal, sta, 1);
        assert!(ap.fastpath.set_link1(&mut hal, slot2, l1_cmd, false));
        assert!(ap.fastpath.install_flow(&mut hal, conn, slot2, 1_000_000_000).is_some());
        // Establish stat baseline
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: slot2, sta_en: true, ba_links: 3, dl_ba_rx_cnt: 10, dl_ba_timeout_cnt: 0, ..Default::default()
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 13);
        // Link 1 silent (ba_links=1) across 3 consecutive 100 ms polls -> steps Link 1 down 13 -> 12
        for k in 1..=3u32 {
            ap.on_fastpath_stat(&mut hal, FpStatReply {
                sta_slot: slot2, sta_en: true, ba_links: 1,
                dl_ba_rx_cnt: 10 + 10 * k, dl_ba_timeout_cnt: 5 * k, ..Default::default()
            });
        }
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 12);
        // Link 0 silent (ba_links=2) MUST NOT step Link 0 down, and clean `ba_links=3` polls
        // probe Link 0 back up one link at a time, reverting cleanly on a timeout spike.
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(0).mcs = Some(2);
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: slot2, sta_en: true, ba_links: 2, dl_ba_rx_cnt: 50, dl_ba_timeout_cnt: 24, ..Default::default()
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(0, 11), 2);
        for k in 1..=2u32 {
            ap.on_fastpath_stat(&mut hal, FpStatReply {
                sta_slot: slot2, sta_en: true, ba_links: 3,
                dl_ba_rx_cnt: 50 + 20 * k, dl_ba_timeout_cnt: 24, ..Default::default()
            });
        }
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(0, 11), 3);
        // Timeout spike (>=33% total timeout share) immediately reverts the active upward probe back to 2.
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: slot2, sta_en: true, ba_links: 3, dl_ba_rx_cnt: 100, dl_ba_timeout_cnt: 34, ..Default::default()
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(0, 11), 2);
        // Link 1 recovers upward via `ba_links & 2` even when Link 0 has ~40% NLOS baseline timeouts,
        // and reverts immediately on `ba_links == 1` (Link 1 silence).
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(1).mcs = Some(5);
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(1).entered_at =
            ap.ba_tx_window.get(&(sta, 0)).unwrap().ls(1).unwrap().windows;
        for k in 1..=2u32 {
            ap.on_fastpath_stat(&mut hal, FpStatReply {
                sta_slot: slot2, sta_en: true, ba_links: 3,
                dl_ba_rx_cnt: 100 + 20 * k, dl_ba_timeout_cnt: 34 + 12 * k, ..Default::default()
            });
        }
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 6);
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: slot2, sta_en: true, ba_links: 1, dl_ba_rx_cnt: 160, dl_ba_timeout_cnt: 70, ..Default::default()
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 5);
        // Brief Link-0 PM=1 (< 500 ms) keeps dual-link PL armed and sets Link-0 Beacon TIM; >= 500 ms flushes.
        ap.ps_sleeping_links.insert((sta, 0), 1_000_000_000);
        assert!(ap.fastpath_keep_armed(&sta, 1_200_000_000));
        let bcn0 = ap.build_beacon(0);
        let mut p0 = 36usize;
        let mut l0_tim_has_aid7 = false;
        while p0 + 2 <= bcn0.len() {
            let (eid, elen) = (bcn0[p0], bcn0[p0 + 1] as usize);
            if eid == 5 && elen >= 4 && (bcn0[p0 + 2 + 3] & (1 << 7)) != 0 {
                l0_tim_has_aid7 = true;
            }
            p0 += 2 + elen;
        }
        assert!(l0_tim_has_aid7, "Link 0 beacon TIM must wake sleeping Link 0 for active PL slot");
        assert!(!ap.fastpath_keep_armed(&sta, 1_600_000_000));

        // 7. TID 6 small control frames (< 160 B) while PL owns TID 0 cap MCS <= 1 (never 4096-QAM).
        ap.ps_sleeping_links.clear();
        ap.ack_owner = [None, None];
        ap.ordinary_tx_q = [VecDeque::new(), VecDeque::new()];
        ap.handle_tap_eth(&mut hal, &small_ctl, Some(1_200_000_000));
        assert!(matches!(&ap.ack_owner[0], Some(AckOwner::Ordinary(a)) if a.rate_idx <= 1));

        // 8. After PL flushes, active SW Link-1 DL still advertises Link-0 TIM until idle (>= 2 s).
        ap.fastpath.flush_sta(&mut hal, &sta);
        ap.on_fastpath_stat(&mut hal, FpStatReply { sta_slot: slot2, flushed: true, next_sn: 10, ..Default::default() });
        ap.ps_sleeping_links.insert((sta, 0), 1_400_000_000);
        ap.sta_meta.entry(sta).or_insert_with(|| StaMeta {
            connected_ns: 0, last_l0_tx_ns: None, last_l1_tx_ns: Some(1_500_000_000), last_rx_ns: 0,
            phy_mode: String::new(), tx_packets: 0, rx_packets: 0, tx_bytes: 0, rx_bytes: 0,
            tx_retries: 0, tx_drops: 0, rssi_dbm: BTreeMap::new(),
        }).last_l1_tx_ns = Some(1_500_000_000);
        let tim_has_aid7 = |bcn: &[u8]| {
            let mut p = 36usize;
            while p + 2 <= bcn.len() {
                let (eid, elen) = (bcn[p], bcn[p + 1] as usize);
                if eid == 5 && elen >= 4 && (bcn[p + 2 + 3] & (1 << 7)) != 0 {
                    return true;
                }
                p += 2 + elen;
            }
            false
        };
        ap.virtual_clock_ns = Some(1_700_000_000);
        assert!(tim_has_aid7(&ap.build_beacon(0)), "post-flush SW Link-1 DL must still wake sleeping Link 0 via TIM");
        ap.virtual_clock_ns = Some(4_000_000_000);
        assert!(!tim_has_aid7(&ap.build_beacon(0)), "idle sleeping Link 0 must return to TIM=0");
    }

    #[test]
    fn dual_str_non_hol_agg_cap_probe_regression_and_ps_grace() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.radios.link1.enabled = true;
        cfg.mlo.mlo_mode = "stripe".into();
        cfg.mlo.max_ampdu_bytes = 395_264;
        cfg.mlo.hw_fastpath_offload = true;
        cfg.network.wan_port = "100g".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal { fastpath_v11: true, ..MockHal::default() };
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        ap.fastpath.cap_fastpath_v11 = true;
        ap.fastpath.cap_psdu_64k = true;
        ap.fastpath.cap_long_ampdu = Some(true);
        ap.fastpath.cap_ampdu_256 = Some(true);
        ap.fastpath.cap_ba_wait_longest = Some(true);
        ap.fastpath.cap_rx_verified = Some(true);
        ap.fastpath.cap_per_slot_counters = Some(true);
        ap.fastpath.set_wan(ap_mac, [10, 100, 0, 2], 24, [0xaa; 6], [10, 100, 0, 1]);

        let sta = parse_mac("aa:bb:cc:dd:ee:44").unwrap();
        let sta_l1 = parse_mac("aa:bb:cc:dd:ee:45").unwrap();
        ap.stations.insert(sta, 5);
        ap.sta_eht_gi.insert(sta, 3);
        ap.station_links.insert(sta, HashSet::from([0, 1]));
        ap.sta_link_macs.insert(sta, HashMap::from([(0, sta), (1, sta_l1)]));
        ap.ba_tx_window.insert((sta, 0), BlockAckTxWindow::new(sta, 0, 256, 0, 0, false, 4));
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(0).mcs = Some(4);
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(1).mcs = Some(9);

        // 1. Dual-link STR caps Link 0 aggregate below single-link 142 KB to avoid 64 KiB FIFO HoL blocking,
        //    while single-link Link0 preserves the full airtime-bounded aggregate.
        let str_lim = ap.fastpath_agg_limits(&sta, 0, BW_80MHZ, 4, 3);
        assert!(str_lim.bytes <= 65_536 && str_lim.bytes >= 55_000, "unexpected STR L0 cap: {}", str_lim.bytes);
        ap.mlo_policy = MloPolicy::Link0;
        let single_lim = ap.fastpath_agg_limits(&sta, 0, BW_80MHZ, 4, 3);
        assert!(single_lim.bytes > 120_000, "single-link L0 must keep full long A-MPDU: {}", single_lim.bytes);
        ap.mlo_policy = MloPolicy::Stripe;

        // 2. Arm dual-link slot and verify Link-1 500 ms PM=1 grace + both-link 250 ms PM=1 grace.
        ap.virtual_clock_ns = Some(2_000_000_000);
        let slot = ap.try_enable_fastpath_sta(&mut hal, sta).unwrap();
        let l1_cmd = ap.fastpath_template(&hal, sta, 1);
        assert!(ap.fastpath.set_link1(&mut hal, slot, l1_cmd, false));
        let conn = crate::mac::fastpath::FpConn {
            proto: 17, lan_ip: [192, 168, 88, 50], wan_ip: [10, 100, 0, 2],
            rem_ip: [10, 100, 0, 1], lan_port: 50000, wan_port: 50000, rem_port: 5201,
        };
        assert!(ap.fastpath.install_flow(&mut hal, conn, slot, 2_000_000_000).is_some());
        ap.ps_sleeping_links.insert((sta, 0), 2_000_000_000);
        ap.ps_sleeping_links.insert((sta, 1), 2_000_000_000);
        assert!(ap.fastpath_keep_armed(&sta, 2_150_000_000), "brief both-link PM=1 (<250 ms) keeps active slot armed");
        assert!(!ap.fastpath_keep_armed(&sta, 2_300_000_000), "sustained both-link PM=1 (>=250 ms) flushes slot");

        // 3. Dual-link Link 1 upward probe into over-rate MCS 10 reverts immediately when timeouts/retx jump.
        ap.ps_sleeping_links.clear();
        ap.tx_mcs_l1 = Some(13);
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: slot, sta_en: true, ba_links: 3, dl_ba_rx_cnt: 50, dl_ba_timeout_cnt: 5,
            dl_offload_pkts: 1000, dl_mpdu_retx_cnt: 100, ..Default::default()
        });
        // Lock L0 backoff high so L1 is the next link to probe upward (9 -> 10).
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(0).mcs_backoff[5] = 64;
        for k in 1..=2u32 {
            ap.pl_ba_obs.insert((sta, 0), (30, 900));
            ap.pl_ba_obs.insert((sta, 1), (30, 600));
            ap.on_fastpath_stat(&mut hal, FpStatReply {
                sta_slot: slot, sta_en: true, ba_links: 3,
                dl_ba_rx_cnt: 50 + 60 * k, dl_ba_timeout_cnt: 5 + 6 * k,
                dl_offload_pkts: 1000 + 1500 * k, dl_mpdu_retx_cnt: 100 + 150 * k, ..Default::default()
            });
        }
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 10);
        // Next poll at MCS 10 jumps timeouts from 10% -> 40% -> immediate revert 10 -> 9!
        ap.pl_ba_obs.insert((sta, 0), (30, 900));
        ap.pl_ba_obs.insert((sta, 1), (10, 150));
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: slot, sta_en: true, ba_links: 3,
            dl_ba_rx_cnt: 210, dl_ba_timeout_cnt: 33,
            dl_offload_pkts: 5000, dl_mpdu_retx_cnt: 900, ..Default::default()
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 9);
    }

    #[test]
    fn standalone_link1_fastpath_and_single_link_tcp_ppdu_cap() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.radios.link0.enabled = false;
        cfg.radios.link1.enabled = true;
        cfg.radios.link1.bw_mhz = 20;
        cfg.radios.link1.max_eht_mcs = 13;
        cfg.mlo.mlo_mode = "link1".into();
        cfg.mlo.max_ampdu_bytes = 395_264;
        cfg.mlo.hw_fastpath_offload = true;
        cfg.network.wan_port = "100g".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut hal = MockHal { fastpath_v11: true, ..MockHal::default() };
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        ap.fastpath.cap_fastpath_v11 = true;
        ap.fastpath.cap_psdu_64k = true;
        ap.fastpath.cap_long_ampdu = Some(true);
        ap.fastpath.cap_ampdu_256 = Some(true);
        ap.fastpath.cap_ba_wait_longest = Some(true);
        ap.fastpath.cap_rx_verified = Some(true);
        ap.fastpath.cap_per_slot_counters = Some(true);
        ap.fastpath.cap_link1 = true;
        ap.fastpath.set_wan(ap_mac, [10, 100, 0, 2], 24, [0xaa; 6], [10, 100, 0, 1]);

        let sta = parse_mac("aa:bb:cc:dd:ee:77").unwrap();
        ap.stations.insert(sta, 3);
        ap.sta_eht_gi.insert(sta, 3);
        ap.station_links.insert(sta, HashSet::from([1]));
        ap.sta_link_macs.insert(sta, HashMap::from([(1, sta)]));
        ap.ba_tx_window.insert((sta, 0), BlockAckTxWindow::new(sta, 0, 256, 1, 0, false, 9));
        ap.ba_tx_window.get_mut(&(sta, 0)).unwrap().ls_mut(1).mcs = Some(9);

        // 1. Standalone Link 1 arms the PL data plane with link_id=1 and feeds Link 1 ARF.
        let slot = ap.try_enable_fastpath_sta(&mut hal, sta).unwrap();
        assert_eq!(ap.fastpath.sta_slots[usize::from(slot)].as_ref().unwrap().link_id, 1);
        assert!(!ap.fastpath.sta_slots[usize::from(slot)].as_ref().unwrap().has_link1());
        let tcp_conn = crate::mac::fastpath::FpConn {
            proto: 6, lan_ip: [192, 168, 88, 55], wan_ip: [10, 100, 0, 2],
            rem_ip: [10, 100, 0, 1], lan_port: 50001, wan_port: 50001, rem_port: 5201,
        };
        assert!(ap.fastpath.install_flow(&mut hal, tcp_conn, slot, 1_000_000_000).is_some());
        let caps_reply = FpStatReply {
            sta_slot: slot, sta_en: true, cap_rx_verified: true, cap_per_slot_counters: true,
            cap_ba_wait_longest: true, cap_long_ampdu: true, cap_ampdu_256: true, cap_mlo_dup: true,
            ..Default::default()
        };
        // Link 1 silence steps down Link 1 MCS (not Link 0).
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            ba_links: 2, dl_ba_rx_cnt: 5, dl_ba_timeout_cnt: 0, ..caps_reply
        });
        for k in 1..=3u32 {
            ap.on_fastpath_stat(&mut hal, FpStatReply {
                ba_links: 0, dl_ba_rx_cnt: 5, dl_ba_timeout_cnt: 5 * k, ..caps_reply
            });
        }
        assert!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13) < 9);
        // Switching policy to Link0 invalidates the Link 1 slot so it flushes cleanly.
        ap.link_enabled[0] = true;
        ap.station_links.get_mut(&sta).unwrap().insert(0);
        ap.mlo_policy = MloPolicy::Link0;
        assert!(!ap.fastpath_keep_armed(&sta, 1_100_000_000));

        // 2. Single-link TCP caps Link 0 aggregate to ~3.0 ms (~78 KiB at 80M MCS 4) while keeping
        //    high-MCS 160M bursts at full 395 KiB and leaving UDP-only flows uncapped.
        ap.fastpath.reset_all(&mut hal);
        let slot0 = ap.try_enable_fastpath_sta(&mut hal, sta).unwrap();
        assert_eq!(ap.fastpath.sta_slots[usize::from(slot0)].as_ref().unwrap().link_id, 0);
        let udp_lim_80 = ap.fastpath_agg_limits(&sta, 0, BW_80MHZ, 4, 3);
        assert!(udp_lim_80.bytes > 120_000, "udp_lim_80={}", udp_lim_80.bytes);
        assert!(ap.fastpath.install_flow(&mut hal, tcp_conn, slot0, 1_200_000_000).is_some());
        let tcp_lim_80 = ap.fastpath_agg_limits(&sta, 0, BW_80MHZ, 4, 3);
        assert!(tcp_lim_80.bytes <= 85_000 && tcp_lim_80.bytes >= 65_000, "unexpected 80M TCP cap: {}", tcp_lim_80.bytes);
        let tcp_lim_160_m11 = ap.fastpath_agg_limits(&sta, 0, BW_160MHZ, 11, 3);
        assert_eq!(tcp_lim_160_m11.bytes, FP_MAX_AMPDU_BYTES as u32);
        // Coexisting active UDP flow (e.g. iperf3 UDP alongside TCP control socket) restores full UDP airtime.
        let udp_conn = crate::mac::fastpath::FpConn { proto: 17, lan_port: 50002, wan_port: 50002, ..tcp_conn };
        let udp_idx = ap.fastpath.install_flow(&mut hal, udp_conn, slot0, 1_200_000_000).unwrap();
        let mixed_lim_80 = ap.fastpath_agg_limits(&sta, 0, BW_80MHZ, 4, 3);
        assert!(mixed_lim_80.bytes > 120_000, "UDP+TCP control must stay uncapped: {}", mixed_lim_80.bytes);
        // Once the prior UDP flow goes idle (1 maintenance poll without hits), TCP regains the 3.0 ms cap.
        ap.fastpath.flows[usize::from(udp_idx)].as_mut().unwrap().idle_polls = 1;
        let tcp_after_udp_80 = ap.fastpath_agg_limits(&sta, 0, BW_80MHZ, 4, 3);
        assert!(
            tcp_after_udp_80.bytes <= 85_000 && tcp_after_udp_80.bytes >= 65_000,
            "idle UDP must not suppress TCP cap: {}",
            tcp_after_udp_80.bytes
        );
        // Single-link L0 slot keeps 250 ms active-flow PS grace even when unused L1 has long slept.
        ap.ps_sleeping_links.insert((sta, 1), 1);
        ap.ps_sleeping_links.insert((sta, 0), 2_000_000_000);
        assert!(ap.fastpath_keep_armed(&sta, 2_050_000_000));
    }

    #[test]
    fn fastpath_q1024_single_sta_and_reclaim_on_second_sta() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.mlo.hw_fastpath_offload = true;
        cfg.network.wan_port = "100g".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, false).unwrap();
        let mut hal = MockHal { fastpath_v11: true, ..MockHal::default() };
        ap.fastpath.cap_fastpath_v11 = true;
        ap.fastpath.cap_link1 = true;
        ap.fastpath.set_wan([1; 6], [10, 100, 0, 2], 24, [2; 6], [10, 100, 0, 1]);
        ap.fastpath.on_stat_reply(&mut hal, FpStatReply {
            cap_rx_verified: true, cap_per_slot_counters: true, cap_ba_wait_longest: true,
            cap_long_ampdu: true, cap_ampdu_256: true, cap_mlo_dup: true, cap_q1024_ecn: true,
            ..Default::default()
        });
        assert_eq!(ap.fastpath.cap_q1024_ecn, Some(true));

        let sta0 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let sta1 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
        ap.stations.insert(sta0, 1);
        ap.station_links.insert(sta0, [0u8].into_iter().collect());
        ap.sta_eht_gi.insert(sta0, 3);
        ap.ba_tx_window.insert((sta0, 0), BlockAckTxWindow::new(sta0, 0, 256, 1, 0, true, 1));
        let s0 = ap.try_enable_fastpath_sta(&mut hal, sta0).unwrap();
        assert!(ap.fastpath.sta_slots[usize::from(s0)].as_ref().unwrap().q1024);

        // Second STA joining triggers clean flush reclaim of slot 0's shared 1,024-slot ring;
        // once slot 0 flushes, both STAs arm cleanly in isolated 512-slot halves (`q1024 == false`).
        ap.stations.insert(sta1, 2);
        ap.station_links.insert(sta1, [0u8].into_iter().collect());
        ap.sta_eht_gi.insert(sta1, 3);
        ap.ba_tx_window.insert((sta1, 0), BlockAckTxWindow::new(sta1, 0, 256, 1, 0, true, 1));
        assert!(ap.try_enable_fastpath_sta(&mut hal, sta1).is_none());
        assert!(ap.fastpath.sta_slots[usize::from(s0)].as_ref().unwrap().flushing);
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            sta_slot: s0, flushed: true, next_sn: 1, cap_per_slot_counters: true, cap_q1024_ecn: true, ..Default::default()
        });
        let r0 = ap.try_enable_fastpath_sta(&mut hal, sta0).unwrap();
        let r1 = ap.try_enable_fastpath_sta(&mut hal, sta1).unwrap();
        assert!(!ap.fastpath.sta_slots[usize::from(r0)].as_ref().unwrap().q1024);
        assert!(!ap.fastpath.sta_slots[usize::from(r1)].as_ref().unwrap().q1024);
    }

    #[test]
    fn dual_str_cold_start_stepdown_l1_probe_isolation_and_l0_sleep_fallback() {
        let mut cfg = RouterConfig::default();
        cfg.security.mode = "open".into();
        cfg.mlo.mlo_mode = "stripe".into();
        cfg.mlo.hw_fastpath_offload = true;
        cfg.radios.link0.enabled = true;
        cfg.radios.link1.enabled = true;
        cfg.network.wan_port = "100g".into();
        let ap_mac = parse_mac("02:53:44:58:01:08").unwrap();
        let mut ap = Wifi8AccessPoint::from_config(&cfg, ap_mac, true).unwrap();
        let mut hal = MockHal { fastpath_v11: true, ..MockHal::default() };
        ap.fastpath.cap_fastpath_v11 = true;
        ap.fastpath.cap_link1 = true;
        ap.fastpath.set_wan([1; 6], [10, 100, 0, 2], 24, [2; 6], [10, 100, 0, 1]);
        ap.fastpath.on_stat_reply(&mut hal, FpStatReply {
            cap_rx_verified: true, cap_per_slot_counters: true, cap_ba_wait_longest: true,
            cap_long_ampdu: true, cap_ampdu_256: true, cap_mlo_dup: true, cap_q1024_ecn: true,
            ..Default::default()
        });

        let sta = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09];
        ap.stations.insert(sta, 1);
        ap.station_links.insert(sta, [0u8, 1u8].into_iter().collect());
        ap.sta_link_macs.insert(sta, [(0u8, sta), (1u8, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0a])].into_iter().collect());
        ap.sta_eht_gi.insert(sta, 3);
        ap.ba_tx_window.insert((sta, 0), BlockAckTxWindow::new(sta, 0, 256, 1, 0, true, 1));
        let slot = ap.try_enable_fastpath_sta(&mut hal, sta).unwrap();
        let l1_cmd = ap.fastpath_template(&mut hal, sta, 1);
        assert!(ap.fastpath.set_link1(&mut hal, slot, l1_cmd, false));
        let caps_reply = FpStatReply {
            sta_slot: slot, sta_en: true, cap_rx_verified: true, cap_per_slot_counters: true,
            cap_ba_wait_longest: true, cap_long_ampdu: true, cap_ampdu_256: true, cap_mlo_dup: true,
            cap_q1024_ecn: true, ..Default::default()
        };

        // 1. Cold-start `ba_links == 0` with >=3 timeouts immediately steps down both awake links.
        let m0_before = ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(0, 13);
        let m1_before = ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13);
        ap.on_fastpath_stat(&mut hal, FpStatReply { ba_links: 0, dl_ba_rx_cnt: 0, dl_ba_timeout_cnt: 1, ..caps_reply });
        ap.on_fastpath_stat(&mut hal, FpStatReply { ba_links: 0, dl_ba_rx_cnt: 0, dl_ba_timeout_cnt: 8, ..caps_reply });
        assert!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(0, 13) < m0_before);
        assert!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13) < m1_before);

        // 2. Link 1 upward probe (5 -> 6) survives Link 0 NLOS timeout jitter while `obs[1]` holds steady.
        {
            let win = ap.ba_tx_window.get_mut(&(sta, 0)).unwrap();
            win.ls_mut(0).mcs = Some(4);
            win.ls_mut(0).mcs_backoff[5] = 64;
            let w1 = win.ls_mut(1);
            w1.mcs = Some(5);
            w1.probing = false;
            w1.entered_at = w1.windows;
        }
        ap.pl_ba_obs.insert((sta, 0), (20, 400));
        ap.pl_ba_obs.insert((sta, 1), (20, 300));
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            ba_links: 3, dl_ba_rx_cnt: 40, dl_ba_timeout_cnt: 12,
            dl_offload_pkts: 800, dl_mpdu_retx_cnt: 120, ..caps_reply
        });
        ap.pl_ba_obs.insert((sta, 0), (20, 400));
        ap.pl_ba_obs.insert((sta, 1), (20, 300));
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            ba_links: 3, dl_ba_rx_cnt: 80, dl_ba_timeout_cnt: 16,
            dl_offload_pkts: 1600, dl_mpdu_retx_cnt: 240, ..caps_reply
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 6);
        assert!(ap.ba_tx_window.get(&(sta, 0)).unwrap().ls(1).unwrap().probing);
        // Next poll: Link 0 NLOS jitter bumps aggregate to_permille (+150) & retx (+120) while `obs[1]` stays 20!
        ap.pl_ba_obs.insert((sta, 0), (20, 350));
        ap.pl_ba_obs.insert((sta, 1), (20, 300));
        ap.on_fastpath_stat(&mut hal, FpStatReply {
            ba_links: 3, dl_ba_rx_cnt: 120, dl_ba_timeout_cnt: 26,
            dl_offload_pkts: 2400, dl_mpdu_retx_cnt: 480, ..caps_reply
        });
        assert_eq!(ap.ba_tx_window.get(&(sta, 0)).unwrap().peek_mcs(1, 13), 6);
    }
}

/// Receive pass / fail of one (link, format, bandwidth, MCS) cell, also split by data-symbol
/// count (calculated from the PSDU length, HE / EHT only) and by PSDU length.
#[derive(Clone, Debug, Default)]
pub struct RxCell {
    pub pass: u64,
    pub fail: u64,
    pub by_symbols: [(u64, u64); 5],
    pub by_bytes: [(u64, u64); 5],
}

const RX_SYM_BUCKETS: [(usize, &str); 5] = [(1, "1"), (4, "2-4"), (16, "5-16"), (64, "17-64"), (usize::MAX, ">64")];
const RX_BYTE_BUCKETS: [(usize, &str); 5] =
    [(256, "<=256"), (1600, "257-1600"), (4096, "1601-4096"), (16384, "4097-16384"), (usize::MAX, ">16384")];

/// One ABI rev 2 idle readout: Link 0 subchannel energy and its least value since the last
/// readout against the busy threshold (threshold units), and each link's DC in converter codes.
pub fn idle_readout_json(items: &[u32; 10], cca_l0: u16) -> serde_json::Value {
    let subch: Vec<serde_json::Value> = items[..8]
        .iter()
        .map(|&w| {
            let e = phy2::SubchEnergy::unpack(w);
            serde_json::json!({ "subch": e.subch, "energy": e.energy, "energy_min": e.energy_min })
        })
        .collect();
    let dc = |w: u32| {
        let d = phy2::IdleDc::unpack(w);
        serde_json::json!({ "mean_i_codes": f64::from(d.mean_i_q2) / 4.0, "mean_q_codes": f64::from(d.mean_q_q2) / 4.0 })
    };
    serde_json::json!({
        "busy_threshold": subch_threshold(i32::from(cca_l0)),
        "subchannels": subch,
        "dc": [dc(items[usize::from(phy2::IDLE_ITEM_DC_L0)]), dc(items[usize::from(phy2::IDLE_ITEM_DC_L1)])],
    })
}

/// `(dotted path, value)` of every non-object value under `v`.
fn json_leaves(v: &serde_json::Value) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    let mut stack = vec![(String::new(), v)];
    while let Some((path, v)) = stack.pop() {
        match v.as_object() {
            Some(o) => stack.extend(o.iter().map(|(k, c)| (if path.is_empty() { k.clone() } else { format!("{path}.{k}") }, c))),
            None => out.push((path, v.clone())),
        }
    }
    out
}

fn rx_buckets_json(buckets: &[(usize, &str); 5], counts: &[(u64, u64); 5]) -> serde_json::Value {
    buckets
        .iter()
        .zip(counts)
        .filter(|(_, c)| c.0 + c.1 > 0)
        .map(|((_, name), c)| serde_json::json!({ "bucket": name, "pass": c.0, "fail": c.1 }))
        .collect()
}

impl RxCell {
    fn totals(pass: u64, fail: u64) -> Self {
        Self { pass, fail, ..Self::default() }
    }

    fn count(&mut self, pass: bool, n_sym: Option<usize>, psdu_len: usize) {
        let add = |c: &mut (u64, u64)| if pass { c.0 += 1 } else { c.1 += 1 };
        if pass { self.pass += 1 } else { self.fail += 1 }
        if let Some(n) = n_sym {
            add(&mut self.by_symbols[RX_SYM_BUCKETS.iter().position(|&(hi, _)| n <= hi).unwrap()]);
        }
        add(&mut self.by_bytes[RX_BYTE_BUCKETS.iter().position(|&(hi, _)| psdu_len <= hi).unwrap()]);
    }
}
