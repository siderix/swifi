// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Unified Hardware Abstraction Layer (`DataPlane` + `RadioHal`) & `MockHal`.
//!
//! Backends:
//! - [`mmio::StandaloneDmaHal`]: Coherent ZOCL/CMA 64-bit `ps_dma` (`0xA012_0000`) + `wan_dma` (`0xA013_0000`).
//! - [`MockHal`]: In-memory loopback + 3-tap moving-target multipath CSI generator for `swifi demo` & tests.

pub mod bitstream;
mod gso;
pub mod mmio;
pub mod rfdc;
pub mod tap;

use crate::abi::{
    effective_sifs_us, pack_crypto_key_cmd_v11, pack_csi_frame, pack_ctrl_gpio,
    pack_sifs_l1_trim_bits, parse_csi_frame, unpack_mlo_status, unpack_phy_status,
    unpack_pps_status, unpack_sifs_l1_trim_bits, CryptoKeyCmdV11, CryptoStatusDecoded, CsiFrame,
    EthMloHeader, FpStatReply, MloStatusDecoded, PhyStatusDecoded, PpsStatusDecoded, Wifi8Ctrl,
    Wifi8MloMeta, BROADCAST_MAC, BW_20MHZ, BW_80MHZ, CLOCKMATRIX_DEFAULT_ADDR, CTRL_DEDUP_FLUSH,
    FMT_EHT_MU, FMT_NON_HT,
    MAX_RFDC_VOP_UA, MLO_CFG_CSMA_CW_MASK, MLO_CFG_CSMA_CW_SHIFT, MLO_CFG_CSMA_EN, MLO_CFG_CSI_EN,
    MLO_CFG_DSSS_DIS, MLO_CFG_L0_DIS, MLO_CFG_L1_DIS, MLO_CFG_SIFS_L1_TRIM_MASK,
    MLO_CFG_STANDALONE_DMA, ETH_DIR_CSI, ETH_DIR_FASTPATH_CMD, ETH_DIR_FASTPATH_STAT, ETH_DIR_RX,
    ETH_MLO_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct TxParams {
    pub rate_idx: u8,
    pub scram_seed: u16,
    pub fmt: u8,
    pub bw: u8,
    pub mlo_meta: u32,
    pub ldpc2x: bool,
    pub bss_color: u8,
    pub gi_idx: u8,
    pub append_fcs: bool,
    pub psdu_extra_bytes: usize,
    pub sta_id: Option<u16>,
}

impl Default for TxParams {
    fn default() -> Self {
        Self {
            rate_idx: 0,
            scram_seed: 0x5D,
            fmt: FMT_NON_HT,
            bw: BW_20MHZ,
            mlo_meta: 0xF0,
            ldpc2x: false,
            bss_color: 13,
            gi_idx: 0,
            append_fcs: true,
            psdu_extra_bytes: 0,
            sta_id: None,
        }
    }
}

#[derive(Clone, Debug)]
pub enum RxEvent {
    Frame {
        psdu: Vec<u8>,
        status: u32,
        mlo_meta: u32,
        word1: u32,
    },
    Csi(CsiFrame),
    FastpathStat(FpStatReply),
}

/// How one record's MM2S transfer on the PS DMA ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mm2sEnd {
    /// The channel went idle: the record left whole.
    Idle,
    /// An error bit in the status register (the value).
    ErrorBit(u32),
    /// Still transferring past the record wait bound (`TX_RECORD_WAIT_BOUND_US`; the value).
    PastBound(u32),
}

/// The record path: sends slower than `TX_RECORD_SLOW_US` (waited out, never cut), DMA resets on
/// an error bit and past the bound, and the last of these with its MM2S status word.
#[derive(Clone, Debug, Default, Serialize)]
pub struct TxPathStatus {
    pub slow: u64,
    pub reset_on_error: u64,
    pub reset_past_bound: u64,
    pub last_event: Option<String>,
}

impl TxPathStatus {
    /// Account one send: `slow_sr` is the status word when it was still running at the slow budget.
    /// True when the DMA must be reset (the record did not leave whole).
    pub fn record(&mut self, slow_sr: Option<u32>, end: Mm2sEnd) -> bool {
        if let Some(sr) = slow_sr {
            self.slow += 1;
            self.last_event = Some(format!("slow: MM2S SR=0x{sr:08X} at the slow budget, then {end:?}"));
        }
        match end {
            Mm2sEnd::Idle => return false,
            Mm2sEnd::ErrorBit(sr) => {
                self.reset_on_error += 1;
                self.last_event = Some(format!("MM2S error bit SR=0x{sr:08X}: DMA reset"));
            }
            Mm2sEnd::PastBound(sr) => {
                self.reset_past_bound += 1;
                self.last_event = Some(format!("MM2S still transferring past the record wait bound, SR=0x{sr:08X}: DMA reset"));
            }
        }
        true
    }

    pub fn resets(&self) -> u64 {
        self.reset_on_error + self.reset_past_bound
    }
}

/// The `ETH_DIR_FASTPATH_CMD` record of one fast-path command: its header and its words, little-endian.
pub fn fastpath_cmd_record(src_mac: [u8; 6], frame_seq: u16, word0: u32, words: &[u32]) -> (EthMloHeader, Vec<u8>) {
    let hdr = command_header(src_mac, frame_seq, ETH_DIR_FASTPATH_CMD, word0, words);
    (hdr, command_bytes(words).into_owned())
}

fn command_bytes(words: &[u32]) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(target_endian = "little")]
    // SAFETY: u32 has no padding. The byte view borrows the original slice.
    unsafe { std::slice::from_raw_parts(words.as_ptr().cast(), std::mem::size_of_val(words)).into() }
    #[cfg(target_endian = "big")]
    { words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>().into() }
}

fn command_header(src_mac: [u8; 6], frame_seq: u16, direction: u8, word0: u32, words: &[u32]) -> EthMloHeader {
    EthMloHeader {
        dst_mac: BROADCAST_MAC,
        src_mac,
        version: ETH_MLO_VERSION,
        direction,
        link_id: 0,
        word0,
        word1: words.len() as u32,
        mlo_meta: 0,
        payload_len: std::mem::size_of_val(words) as u16,
        frame_seq,
    }
}

/// The event one `0x8958` record toward the processor carries (`ps_rx`: receive PSDUs, CSI, fast-path
/// status replies); `None` for any other record.
pub fn rx_event_from_record(raw: &[u8]) -> Option<RxEvent> {
    rx_event_reuse(raw, &mut Vec::new())
}

fn rx_event_reuse(raw: &[u8], scratch: &mut Vec<u8>) -> Option<RxEvent> {
    let (hdr, pay) = EthMloHeader::parse(raw)?;
    match hdr.direction {
        ETH_DIR_CSI => parse_csi_frame(&hdr, pay).map(RxEvent::Csi),
        ETH_DIR_FASTPATH_STAT => FpStatReply::parse(hdr.word0, pay).map(RxEvent::FastpathStat),
        ETH_DIR_RX => {
            scratch.clear();
            scratch.extend_from_slice(pay);
            Some(RxEvent::Frame { psdu: std::mem::take(scratch), status: hdr.word0, mlo_meta: hdr.mlo_meta, word1: hdr.word1 })
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HwCtrlPatch {
    pub link0_enabled: Option<bool>,
    pub link1_enabled: Option<bool>,
    pub mlo_mode: Option<u8>,
    pub bss_color: Option<u8>,
    pub npca_en: Option<bool>,
    pub cca_l0: Option<u16>,
    pub cca_l1: Option<u16>,
    pub sifs_us: Option<f64>,
    pub sifs_l1_trim_half_us: Option<i8>,
    pub tdd_en: Option<bool>,
    pub hw_dedup: Option<bool>,
    pub dsss_1m_rx_enabled: Option<bool>,
    pub csma_en: Option<bool>,
    pub csma_cw_exp: Option<u8>,
    pub csi_en: Option<bool>,
    pub obss_pd_en: Option<bool>,
    pub tx_pwr_backoff_db: Option<u8>,
    pub ll_preempt: Option<bool>,
    /// `CTRL_KEEP_ABORT` (the `mlo.diag_keep_abort` diagnostic).
    pub keep_abort: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RfdcLinkPatch {
    pub vop_ua: Option<u32>,
    pub qmc_gain: Option<f64>,
    pub dsa_db: Option<f64>,
    pub nco_mhz: Option<f64>,
    pub primary_ch: Option<u8>,
    pub center_ch: Option<u8>,
    pub bw_mhz: Option<u16>,
}

impl RfdcLinkPatch {
    pub fn is_empty(&self) -> bool {
        self.vop_ua.is_none()
            && self.qmc_gain.is_none()
            && self.dsa_db.is_none()
            && self.nco_mhz.is_none()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EthCsr {
    pub link_up: bool,
    pub rx_frames: u32,
    pub rx_drops: u32,
    pub tx_frames: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RfdcDiag {
    pub dac0_mix_mode: bool,
    pub dac0_nz: u8,
    pub vop_l0: Option<u32>,
    pub vop_l1: Option<u32>,
    pub qmc_l0: Option<f64>,
    pub qmc_l1: Option<f64>,
    pub dsa_l0: Option<f64>,
    pub dsa_l1: Option<f64>,
    pub primary_ch: u8,
    pub center_ch: u8,
    pub bw_mhz: u16,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WanStats {
    pub iface: String,
    pub active: bool,
    pub link_up: bool,
    pub native_rust_dma: bool,
    pub fastpath_c: bool,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_drops: u64,
    pub rx_drops: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ClockMatrixStatus {
    pub detected: bool,
    pub address: u8,
    pub dpll: u8,
    pub product_id: Option<String>,
    pub firmware: Option<String>,
    pub dco_ppb: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClockSyncStatus {
    pub clock_source: String,
    pub lmk_pll1_locked: Option<bool>,
    pub lmk_pll2_locked: Option<bool>,
    pub lmk_reg_0147: Option<String>,
    pub lmk_note: Option<String>,
    pub pps: PpsStatusDecoded,
    pub clockmatrix: ClockMatrixStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MmioSnapshot {
    pub reachable: bool,
    pub source: String,
    pub phy_ctrl: Option<String>,
    pub phy_status: Option<String>,
    pub phy_status_decoded: Option<PhyStatusDecoded>,
    pub ap_cfg_lo: Option<String>,
    pub ap_cfg_hi: Option<String>,
    pub mlo_cfg: Option<String>,
    pub mlo_status: Option<String>,
    pub mlo_status_decoded: Option<MloStatusDecoded>,
    pub eth_csr: EthCsr,
    pub crypto_status: CryptoStatusDecoded,
    pub pps_status: PpsStatusDecoded,
    pub tx0_gpio: Option<String>,
    pub rx0_gpio: Option<String>,
    pub tx1_gpio: Option<String>,
    pub rx1_gpio: Option<String>,
    pub link0_enabled: bool,
    pub link1_enabled: bool,
    pub mlo_mode_hw: u8,
    pub bss_color: u8,
    pub npca_en: bool,
    pub rfdc: RfdcDiag,
    pub cca_l0: u16,
    pub cca_l1: u16,
    pub sifs_us: f64,
    pub sifs_l1_trim_half_us: i8,
    pub effective_sifs_l0_us: f64,
    pub effective_sifs_l1_us: f64,
    pub tdd_switch: bool,
    pub dedup_en: bool,
    pub standalone_dma: bool,
    pub has_ps_dma: bool,
    pub has_wan_dma: bool,
    pub csma_en: bool,
    pub csma_cw_exp: u8,
    pub csi_en: bool,
    pub obss_pd_en: bool,
    pub tx_pwr_backoff_db: u8,
    pub ll_preempt: bool,
    pub dsss_1m_rx_enabled: bool,
    pub clock_source: String,
    pub bitfile: String,
}

/// Core packet data-plane interface (implemented by DMA, 100GbE AF_PACKET, FIFO, and Mock).
pub trait DataPlane: Send {
    fn tx_frame(&mut self, payload: &[u8], params: &TxParams) -> Result<(), String>;
    fn poll_rx(&mut self) -> Option<RxEvent>;
    fn poll_rx_reuse(&mut self, _scratch: &mut Vec<u8>) -> Option<RxEvent> {
        self.poll_rx()
    }
    fn has_hw_crypto(&self) -> bool {
        false
    }
    /// True when PL advertises `PHY_CAP_CRYPTO_V11` (`phy_status[8] = 1`): 4-STA MLO slots,
    /// 2-link GTK, MLD-MAC AAD/Nonce override, streaming 64 KiB A-MPDU TX/RX, and 17-bucket replay.
    fn has_hw_crypto_v11(&self) -> bool {
        false
    }
    /// True when PL advertises `PHY_CAP_FASTPATH_V11` (`phy_status[9] = 1`): Option C PL IPv4 NAT + URAM A-MPDU.
    fn has_hw_fastpath(&self) -> bool {
        false
    }
    /// True when PL advertises `PHY_CAP_PSDU_64K` (`phy_status[10] = 1`): Link 0 TX/RX up to 65,532 B.
    fn has_psdu_64k(&self) -> bool {
        false
    }
    /// True when PL advertises `PHY_CAP_CRYPTO_PN_SN` (`phy_status[11] = 1`): PN from the
    /// sequence number, `CRYPTO_W0_NET_CFG` fail-closed, blocked-frame count in `crypto_status`.
    fn has_crypto_pn_sn(&self) -> bool {
        false
    }
    /// True when PL advertises `PHY_CAP_RX_VERIFIED` (`phy_status[16] = 1`): every MPDU the radio
    /// decrypted carries its mark; without it nothing the radio decrypted is trusted.
    fn has_rx_verified(&self) -> bool {
        false
    }
    /// `PHY_CAP_RX_MARK_IGNORES_BUSY`: the receive mark cannot come from the busy bit.
    fn has_rx_mark_ignores_busy(&self) -> bool {
        false
    }
    fn install_crypto_key(
        &mut self,
        _cipher_id: u8,
        _key_id: u8,
        _tk: &[u8],
        _tx_pn: u64,
        _reset_pn: bool,
        _rx_strip_fcs: bool,
    ) -> Result<Vec<u32>, String> {
        Err("hardware backend lacks wifi8_crypto".into())
    }
    fn install_crypto_key_v11(
        &mut self,
        cmd: &CryptoKeyCmdV11,
        tk: &[u8],
    ) -> Result<Vec<u32>, String> {
        if !self.has_hw_crypto_v11() {
            return Err("hardware backend lacks v11 wifi8_crypto".into());
        }
        Ok(pack_crypto_key_cmd_v11(cmd, tk))
    }
    /// Transmit an Option C `ETH_DIR_FASTPATH_CMD = 5` in-band control frame over `ps_dma`.
    fn send_fastpath_cmd(&mut self, _word0: u32, _words: &[u32]) -> Result<(), String> {
        if !self.has_hw_fastpath() {
            return Err("hardware backend lacks v11 wifi8_fastpath".into());
        }
        Ok(())
    }
}

/// Full Radio + PL MMIO + RFDC Hardware Abstraction Layer.
pub trait RadioHal: DataPlane + Send {
    fn topology_mode(&self) -> &'static str;
    fn read_mmio_snapshot(&mut self) -> MmioSnapshot;
    fn update_ctrl(&mut self, patch: &HwCtrlPatch) -> Result<MmioSnapshot, String>;
    fn update_rfdc(&mut self, link_id: u8, patch: &RfdcLinkPatch) -> Result<RfdcDiag, String>;
    /// Optional handle to run RFDC tuning asynchronously on a worker thread without holding the AP lock.
    fn rfdc_controller(&self) -> Option<rfdc::RfdcController> {
        None
    }
    /// Commit updated RFDC diagnostics after background tuning completes.
    fn record_rfdc_diag(&mut self, _link_id: u8, _patch: &RfdcLinkPatch) {}
    fn soft_reset(&mut self, target: &str) -> Result<serde_json::Value, String>;
    fn flush_dedup(&mut self) {}
    /// Fast single-register read of live PL per-20-MHz CCA busy bitmaps `(link0_subch_busy, link1_subch_busy)`.
    fn read_live_subch_busy(&mut self) -> (u8, u8) {
        (0, 0)
    }
    /// The record path's slow sends, DMA resets and last event; none without a PS DMA.
    fn tx_path_status(&self) -> TxPathStatus {
        TxPathStatus::default()
    }
    /// The radio's `phy_status` ABI revision; `None` when there is no radio register (simulation).
    fn phy_abi_rev(&self) -> Option<u8> {
        None
    }
    /// Pop one crypto status FIFO word. An empty FIFO is distinct from a real zero word.
    fn next_crypto_status(&mut self) -> Option<CryptoStatusDecoded> {
        None
    }
    /// ABI rev >= 2 only: `(phy_status2, phy_status3)` raw words (`phy2::PhyStatus2/3`).
    fn read_phy_status2(&mut self) -> Option<(u32, u32)> {
        None
    }
    /// ABI rev >= 2 only: write `rx_carrier_cfg` (`phy2::RxCarrierCfg`); false = no such register.
    fn write_rx_carrier_cfg(&mut self, _w: u32) -> bool {
        false
    }
    /// ABI rev >= 2 only: one idle readout (items 0..=9, `phy2::idle_item`), then restart the
    /// least-energy tracking; `Err` when the radio did not present every item.
    fn read_idle(&mut self) -> Option<Result<[u32; 10], String>> {
        None
    }
    /// Hook called right after each ACS frequency hop (used by `MockHal` to simulate tuned channel
    /// CCA occupancy and neighbor OBSS beacons; no-op on live RFSoC where `RfdcSweepSession` tunes mixers).
    fn on_acs_tune(&mut self, _l0_center_ch: Option<u8>, _l1_ch: Option<u8>) {}
    fn wan_stats(&mut self) -> Option<WanStats> {
        None
    }
    /// Headers of the IPv4 TCP / UDP packets the `wan100g` bridge moved since the last call,
    /// `(to_wan, header)`, appended to `out`; `false` when there is no bridge (no WAN view).
    fn wan_heads(&mut self, _out: &mut Vec<(bool, crate::mac::fastpath::L4Head)>) -> bool {
        false
    }
    /// Read live reference clock source, LMK04828 PLL lock, 1PPS monitor, and Renesas ClockMatrix I2C status.
    fn read_clock_sync(&mut self) -> ClockSyncStatus {
        let snap = self.read_mmio_snapshot();
        ClockSyncStatus {
            clock_source: snap.clock_source,
            lmk_pll1_locked: None,
            lmk_pll2_locked: None,
            lmk_reg_0147: None,
            lmk_note: None,
            pps: snap.pps_status,
            clockmatrix: ClockMatrixStatus {
                detected: false,
                address: CLOCKMATRIX_DEFAULT_ADDR,
                dpll: 1,
                ..Default::default()
            },
        }
    }
    /// Switch LMK04828 reference clock source (`internal`/`external`/`auto`) and/or tune ClockMatrix DCO (ppb).
    fn apply_clock_sync(
        &mut self,
        _clock_source: Option<&str>,
        _dpll: u8,
        _cm_dco_ppb: Option<f64>,
    ) -> Result<ClockSyncStatus, String> {
        Err("clock sync control not supported on this backend".into())
    }
}

pub fn topology_label(mode: &str) -> &'static str {
    match mode {
        "router" => "SWiFi Router",
        "demo" => "SWiFi Router (Demo)",
        _ => "SWiFi Router",
    }
}

// ---------------------------------------------------------------------------
// MockHal (In-Memory Loopback + Realistic 3-Tap Moving-Target CSI Generator)
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct RecordedTx {
    pub payload: Vec<u8>,
    pub params: TxParams,
}

/// Deterministic synthetic neighbor AP profile for `MockHal` ACS simulation & CI tests.
#[derive(Clone, Debug)]
pub struct MockObssAp {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub channel: u8,
    pub bw_mhz: u16,
    pub bss_color: u8,
    pub rssi_dbm: i32,
    pub frames_per_tune: u8,
}

/// Per-channel mock RF environment used by `MockHal` during ACS sweeps.
#[derive(Clone, Debug)]
pub struct MockRfEnvironment {
    /// Link 0 5 GHz: `(rfdc_center_ch -> subch_busy_8bit)`
    pub l0_subch_busy: std::collections::HashMap<u8, u8>,
    /// Link 1 2.4 GHz: `(channel -> busy_bitmap)`
    pub l1_busy: std::collections::HashMap<u8, u8>,
    /// Neighbor OBSS APs heard on Link 0 (5 GHz)
    pub l0_aps: Vec<MockObssAp>,
    /// Neighbor OBSS APs heard on Link 1 (2.4 GHz)
    pub l1_aps: Vec<MockObssAp>,
}

impl Default for MockRfEnvironment {
    fn default() -> Self {
        let mut l0_subch_busy = std::collections::HashMap::new();
        // UNII-1 80 MHz block (center 42: subch 2=Ch36, 3=Ch40, 4=Ch44, 5=Ch48) is congested
        l0_subch_busy.insert(42, 0b0011_1100);
        // Individual 20 MHz centers in UNII-1 also busy
        for ch in [36u8, 40, 44, 48] {
            l0_subch_busy.insert(ch, 0b0001_1000);
        }
        // UNII-3 80 MHz block (center 155: subch 2=Ch149, 3=Ch153, 4=Ch157, 5=Ch161): Ch 149 light, Ch 157/161 pristine
        l0_subch_busy.insert(155, 0b0000_0100);
        l0_subch_busy.insert(149, 0b0000_1000);

        let mut l1_busy = std::collections::HashMap::new();
        l1_busy.insert(1, 0x01);
        l1_busy.insert(6, 0x0F); // Ch 6 heavily congested
        l1_busy.insert(11, 0x00); // Ch 11 cleanest

        let l0_aps = vec![
            MockObssAp {
                bssid: [0x10, 0x22, 0x33, 0x44, 0x55, 0x01],
                ssid: "Neighbor-5G-Office".into(),
                channel: 36,
                bw_mhz: 80,
                bss_color: 21,
                rssi_dbm: -54,
                frames_per_tune: 5,
            },
            MockObssAp {
                bssid: [0x10, 0x22, 0x33, 0x44, 0x55, 0x02],
                ssid: "Lab-Mesh-5G".into(),
                channel: 44,
                bw_mhz: 80,
                bss_color: 33,
                rssi_dbm: -61,
                frames_per_tune: 4,
            },
            MockObssAp {
                bssid: [0x10, 0x22, 0x33, 0x44, 0x55, 0x03],
                ssid: "Far-UNII3-AP".into(),
                channel: 149,
                bw_mhz: 20,
                bss_color: 13, // Collides with default BSS Color 13 -> tests auto color avoidance!
                rssi_dbm: -84,
                frames_per_tune: 1,
            },
        ];
        let l1_aps = vec![
            MockObssAp {
                bssid: [0x20, 0x22, 0x33, 0x44, 0x55, 0x01],
                ssid: "Cafe-2G-Ch6".into(),
                channel: 6,
                bw_mhz: 20,
                bss_color: 7,
                rssi_dbm: -52,
                frames_per_tune: 6,
            },
            MockObssAp {
                bssid: [0x20, 0x22, 0x33, 0x44, 0x55, 0x02],
                ssid: "IoT-Hub-Ch5".into(),
                channel: 5, // Adjacent overlap onto Ch 6 (dist=1) & Ch 1 (dist=4)
                bw_mhz: 20,
                bss_color: 9,
                rssi_dbm: -58,
                frames_per_tune: 3,
            },
            MockObssAp {
                bssid: [0x20, 0x22, 0x33, 0x44, 0x55, 0x03],
                ssid: "Printer-Ch1".into(),
                channel: 1,
                bw_mhz: 20,
                bss_color: 11,
                rssi_dbm: -69,
                frames_per_tune: 2,
            },
        ];
        Self {
            l0_subch_busy,
            l1_busy,
            l0_aps,
            l1_aps,
        }
    }
}

/// Build a valid IEEE 802.11 Beacon MPDU (with trailing CRC-32 FCS) for `MockHal` OBSS simulation.
pub fn build_mock_obss_beacon_psdu(ap: &MockObssAp, is_2g4: bool, seq: u16) -> Vec<u8> {
    use crate::mac::frame::{
        append_ieee_fcs, build_mgmt_hdr, ext_ie, ie, EID_HT_OPERATION, EXT_EHT_OPERATION,
        EXT_HE_OPERATION,
    };
    let mut mpdu = build_mgmt_hdr(
        0x0080,
        0,
        &BROADCAST_MAC,
        &ap.bssid,
        &ap.bssid,
        (seq & 0xFFF) << 4,
    )
    .to_vec();
    mpdu.extend_from_slice(&0u64.to_le_bytes()); // TSF
    mpdu.extend_from_slice(&100u16.to_le_bytes()); // Beacon interval
    mpdu.extend_from_slice(&0x0401u16.to_le_bytes()); // Capability
    mpdu.extend_from_slice(&ie(0, ap.ssid.as_bytes()));
    if is_2g4 {
        mpdu.extend_from_slice(&ie(3, &[ap.channel]));
    }
    let mut ht_op = vec![ap.channel, if ap.bw_mhz >= 40 { 1 } else { 0 }];
    ht_op.extend_from_slice(&[0u8; 20]);
    mpdu.extend_from_slice(&ie(EID_HT_OPERATION, &ht_op));
    if ap.bss_color != 0 {
        let mut he_op = vec![0xF0, 0x3F, 0x00, ap.bss_color & 0x3F];
        he_op.extend_from_slice(&0xFFFCu16.to_le_bytes());
        mpdu.extend_from_slice(&ext_ie(EXT_HE_OPERATION, &he_op));
    }
    let bw_code: u8 = match ap.bw_mhz {
        40 => 1,
        80 => 2,
        160 => 3,
        _ => 0,
    };
    let eht_op = vec![0x01, 0x11, 0x00, 0x00, 0x00, bw_code, ap.channel, 0];
    mpdu.extend_from_slice(&ext_ie(EXT_EHT_OPERATION, &eht_op));
    append_ieee_fcs(&mpdu)
}

pub struct MockHal {
    pub mode: &'static str,
    pub tx_log: Vec<RecordedTx>,
    pub rx_queue: VecDeque<RxEvent>,
    pub reset_log: Vec<String>,
    pub installed_keys: Vec<(u8, u8, Vec<u8>, u64)>,
    pub hw_crypto_cap: bool,
    pub bitfile: String,
    pub clock_source: String,
    pub cca_l0: u16,
    pub cca_l1: u16,
    pub sifs_us: f64,
    pub tdd_en: bool,
    pub eth_100g_en: bool,
    pub mlo_cfg: u32,
    pub ctrl_gpio: u32,
    pub link0_enabled: bool,
    pub link1_enabled: bool,
    pub tx0_gpio: u32,
    pub rx0_gpio: u32,
    pub tx1_gpio: u32,
    pub rx1_gpio: u32,
    pub dsss_1m_rx_enabled: bool,
    pub rfdc: RfdcDiag,
    pub eth_rx: u32,
    pub eth_tx: u32,
    pub eth_drops: u32,
    pub sim_env: MockRfEnvironment,
    pub sim_subch_busy: [u8; 2],
    pub sim_tuned_l0: Option<u8>,
    pub sim_tuned_l1: Option<u8>,
    pub sim_cm_dco_ppb: f64,
    /// The last `rx_carrier_cfg` written (the mock behaves as an ABI revision 2 radio here).
    pub rx_carrier_cfg: Option<u32>,
    pub fastpath_v11: bool,
}

impl Default for MockHal {
    fn default() -> Self {
        let mlo_cfg = Wifi8MloMeta::pack(
            0, false, false, 0x0F, 0, 0, false, 13, true, true, true, 2, true,
        )
        .0;
        let ctrl_gpio = pack_ctrl_gpio(
            true, true, true, true, true, 4096, false, false, false, 0.0, false, false,
        );
        Self {
            mode: "demo",
            tx_log: Vec::new(),
            rx_queue: VecDeque::new(),
            reset_log: Vec::new(),
            installed_keys: Vec::new(),
            hw_crypto_cap: true,
            bitfile: "swifi_rfsoc4x2.bit".into(),
            clock_source: "internal".into(),
            cca_l0: 2048,
            cca_l1: 4096,
            sifs_us: 0.0,
            tdd_en: true,
            eth_100g_en: true,
            mlo_cfg,
            ctrl_gpio,
            link0_enabled: true,
            link1_enabled: true,
            tx0_gpio: 0x3,
            rx0_gpio: 0x3,
            tx1_gpio: 0x3,
            rx1_gpio: 0x3,
            dsss_1m_rx_enabled: true,
            rfdc: RfdcDiag {
                dac0_mix_mode: true,
                dac0_nz: 2,
                vop_l0: Some(40500),
                vop_l1: Some(16000),
                qmc_l0: Some(1.0),
                qmc_l1: Some(1.0),
                dsa_l0: Some(0.0),
                dsa_l1: Some(0.0),
                primary_ch: 36,
                center_ch: 42,
                bw_mhz: 80,
            },
            eth_rx: 42180,
            eth_tx: 211460,
            eth_drops: 0,
            sim_env: MockRfEnvironment::default(),
            sim_subch_busy: [0, 0],
            sim_tuned_l0: Some(42),
            sim_tuned_l1: Some(6),
            sim_cm_dco_ppb: 0.0,
            rx_carrier_cfg: None,
            fastpath_v11: false,
        }
    }
}

impl DataPlane for MockHal {
    fn tx_frame(&mut self, payload: &[u8], params: &TxParams) -> Result<(), String> {
        let link_id = ((params.mlo_meta >> 12) & 0x3) as u8;
        if (link_id == 0 && !self.link0_enabled) || (link_id == 1 && !self.link1_enabled) {
            return Err(format!("link {link_id} is disabled"));
        }
        let psdu_len = payload.len() + params.psdu_extra_bytes + if params.append_fcs { 4 } else { 0 };
        let _ = Wifi8Ctrl::try_pack(
            psdu_len, params.fmt, params.rate_idx, params.gi_idx, params.ldpc2x,
            params.bss_color, true, params.append_fcs, params.scram_seed, 0, params.bw,
            false, 0, params.sta_id,
        )?;
        self.tx_log.push(RecordedTx {
            payload: payload.to_vec(),
            params: params.clone(),
        });
        if self.tx_log.len() > 2048 {
            self.tx_log.drain(..1024);
        }
        self.eth_tx = self.eth_tx.wrapping_add(1);
        Ok(())
    }

    fn poll_rx(&mut self) -> Option<RxEvent> {
        self.rx_queue.pop_front()
    }

    fn has_hw_crypto(&self) -> bool {
        self.hw_crypto_cap
    }

    fn has_hw_fastpath(&self) -> bool {
        self.fastpath_v11
    }

    fn install_crypto_key(
        &mut self,
        cipher_id: u8,
        key_id: u8,
        tk: &[u8],
        tx_pn: u64,
        reset_pn: bool,
        rx_strip_fcs: bool,
    ) -> Result<Vec<u32>, String> {
        let words = crate::abi::pack_crypto_key_cmd(cipher_id, key_id, tk, tx_pn, reset_pn, rx_strip_fcs);
        self.installed_keys.push((cipher_id, key_id, tk.to_vec(), tx_pn));
        Ok(words)
    }
}

impl RadioHal for MockHal {
    fn topology_mode(&self) -> &'static str {
        self.mode
    }

    fn write_rx_carrier_cfg(&mut self, w: u32) -> bool {
        self.rx_carrier_cfg = Some(w);
        true
    }

    fn read_mmio_snapshot(&mut self) -> MmioSnapshot {
        let phy_st = 0xA500_0001u32 | (self.ctrl_gpio & 0x001E_0000);
        let dedup_bit = if ((self.mlo_cfg >> 31) & 1) != 0 { 0 } else { 1 << 7 };
        let mlo_st = 0x4218_0010u32 | dedup_bit;
        MmioSnapshot {
            reachable: true,
            source: "mock-hal".into(),
            phy_ctrl: Some(format!("0x{:08X}", self.ctrl_gpio)),
            phy_status: Some(format!("0x{phy_st:08X}")),
            phy_status_decoded: Some(unpack_phy_status(phy_st)),
            ap_cfg_lo: Some("0x58445302".into()),
            ap_cfg_hi: Some(format!("0x{:08X}", (u32::from(self.cca_l0) << 16) | 0x0801)),
            mlo_cfg: Some(format!("0x{:08X}", self.mlo_cfg)),
            mlo_status: Some(format!("0x{mlo_st:08X}")),
            mlo_status_decoded: Some(unpack_mlo_status(mlo_st)),
            eth_csr: EthCsr {
                link_up: true,
                rx_frames: self.eth_rx,
                rx_drops: self.eth_drops,
                tx_frames: self.eth_tx,
            },
            crypto_status: CryptoStatusDecoded::default(),
            pps_status: unpack_pps_status(1 | (250_000_000u32 << 4), 120),
            tx0_gpio: Some(format!("0x{:08X}", self.tx0_gpio)),
            rx0_gpio: Some(format!("0x{:08X}", self.rx0_gpio)),
            tx1_gpio: Some(format!("0x{:08X}", self.tx1_gpio)),
            rx1_gpio: Some(format!("0x{:08X}", self.rx1_gpio)),
            link0_enabled: self.link0_enabled,
            link1_enabled: self.link1_enabled,
            mlo_mode_hw: (self.mlo_cfg & 0x3) as u8,
            bss_color: ((self.mlo_cfg >> 20) & 0x3F) as u8,
            npca_en: ((self.mlo_cfg >> 14) & 1) != 0,
            rfdc: self.rfdc.clone(),
            cca_l0: self.cca_l0,
            cca_l1: self.cca_l1,
            sifs_us: self.sifs_us,
            sifs_l1_trim_half_us: unpack_sifs_l1_trim_bits(self.mlo_cfg),
            effective_sifs_l0_us: effective_sifs_us(self.sifs_us, unpack_sifs_l1_trim_bits(self.mlo_cfg)).0,
            effective_sifs_l1_us: effective_sifs_us(self.sifs_us, unpack_sifs_l1_trim_bits(self.mlo_cfg)).1,
            tdd_switch: self.tdd_en,
            dedup_en: ((self.mlo_cfg >> 31) & 1) == 0,
            standalone_dma: (self.mlo_cfg & MLO_CFG_STANDALONE_DMA) != 0,
            has_ps_dma: true,
            has_wan_dma: true,
            csma_en: (self.mlo_cfg & MLO_CFG_CSMA_EN) != 0,
            csma_cw_exp: ((self.mlo_cfg >> MLO_CFG_CSMA_CW_SHIFT) & 0x7) as u8,
            csi_en: (self.mlo_cfg & MLO_CFG_CSI_EN) != 0,
            obss_pd_en: ((self.mlo_cfg >> 3) & 1) != 0,
            tx_pwr_backoff_db: ((self.mlo_cfg >> 8) & 0xF) as u8,
            ll_preempt: ((self.mlo_cfg >> 2) & 1) != 0,
            dsss_1m_rx_enabled: self.dsss_1m_rx_enabled,
            clock_source: self.clock_source.clone(),
            bitfile: self.bitfile.clone(),
        }
    }

    fn update_ctrl(&mut self, p: &HwCtrlPatch) -> Result<MmioSnapshot, String> {
        if let Some(v) = p.link0_enabled {
            self.link0_enabled = v;
            let g = if v { 0x3 } else { 0x0 };
            self.tx0_gpio = g;
            self.rx0_gpio = g;
            self.mlo_cfg = if v { self.mlo_cfg & !MLO_CFG_L0_DIS } else { self.mlo_cfg | MLO_CFG_L0_DIS };
        }
        if let Some(v) = p.link1_enabled {
            self.link1_enabled = v;
            let g = if v { 0x3 } else { 0x0 };
            self.tx1_gpio = g;
            self.rx1_gpio = g;
            self.mlo_cfg = if v { self.mlo_cfg & !MLO_CFG_L1_DIS } else { self.mlo_cfg | MLO_CFG_L1_DIS };
        }
        if let Some(trim) = p.sifs_l1_trim_half_us {
            self.mlo_cfg = (self.mlo_cfg & !MLO_CFG_SIFS_L1_TRIM_MASK) | pack_sifs_l1_trim_bits(trim);
        }
        if let Some(v) = p.mlo_mode {
            self.mlo_cfg = (self.mlo_cfg & !0x3) | u32::from(v & 0x3);
        }
        if let Some(v) = p.bss_color {
            self.mlo_cfg = (self.mlo_cfg & !(0x3F << 20)) | (u32::from(v & 0x3F) << 20);
        }
        if let Some(v) = p.npca_en {
            self.mlo_cfg = if v { self.mlo_cfg | (1 << 14) } else { self.mlo_cfg & !(1 << 14) };
        }
        if let Some(v) = p.cca_l0 { self.cca_l0 = v; }
        if let Some(v) = p.cca_l1 { self.cca_l1 = v; }
        if let Some(v) = p.sifs_us { self.sifs_us = v.clamp(0.0, 31.5); }
        if let Some(v) = p.tdd_en { self.tdd_en = v; }
        if let Some(v) = p.hw_dedup {
            self.mlo_cfg = if v { self.mlo_cfg & !(1 << 31) } else { self.mlo_cfg | (1 << 31) };
        }
        if let Some(v) = p.csma_en {
            self.mlo_cfg = if v { self.mlo_cfg | MLO_CFG_CSMA_EN } else { self.mlo_cfg & !MLO_CFG_CSMA_EN };
        }
        if let Some(v) = p.csma_cw_exp {
            let cw = u32::from(v.min(7));
            self.mlo_cfg = (self.mlo_cfg & !MLO_CFG_CSMA_CW_MASK) | (cw << MLO_CFG_CSMA_CW_SHIFT);
        }
        if let Some(v) = p.csi_en {
            self.mlo_cfg = if v { self.mlo_cfg | MLO_CFG_CSI_EN } else { self.mlo_cfg & !MLO_CFG_CSI_EN };
        }
        if let Some(v) = p.obss_pd_en {
            self.mlo_cfg = if v { self.mlo_cfg | (1 << 3) } else { self.mlo_cfg & !(1 << 3) };
        }
        if let Some(v) = p.tx_pwr_backoff_db {
            self.mlo_cfg = (self.mlo_cfg & !(0xF << 8)) | (u32::from(v.min(15)) << 8);
        }
        if let Some(v) = p.ll_preempt {
            self.mlo_cfg = if v { self.mlo_cfg | (1 << 2) } else { self.mlo_cfg & !(1 << 2) };
        }
        if let Some(v) = p.dsss_1m_rx_enabled {
            self.dsss_1m_rx_enabled = v;
            self.mlo_cfg = if v { self.mlo_cfg & !MLO_CFG_DSSS_DIS } else { self.mlo_cfg | MLO_CFG_DSSS_DIS };
        }
        let dedup_bit = (self.ctrl_gpio & CTRL_DEDUP_FLUSH) != 0;
        self.ctrl_gpio = pack_ctrl_gpio(
            true, true, true, self.tdd_en, self.eth_100g_en, self.cca_l1, false, false, false,
            self.sifs_us, dedup_bit, false,
        );
        Ok(self.read_mmio_snapshot())
    }

    fn update_rfdc(&mut self, link_id: u8, p: &RfdcLinkPatch) -> Result<RfdcDiag, String> {
        if let Some(v) = p.vop_ua {
            if v > MAX_RFDC_VOP_UA {
                return Err(format!("RFDC VOP {v} exceeds {MAX_RFDC_VOP_UA}"));
            }
            if link_id == 1 { self.rfdc.vop_l1 = Some(v); } else { self.rfdc.vop_l0 = Some(v); }
        }
        if let Some(v) = p.qmc_gain {
            if !(0.0..=2.0).contains(&v) {
                return Err(format!("RFDC QMC gain {v} out of range 0..2"));
            }
            if link_id == 1 { self.rfdc.qmc_l1 = Some(v); } else { self.rfdc.qmc_l0 = Some(v); }
        }
        if let Some(v) = p.dsa_db {
            if !(0.0..=27.0).contains(&v) {
                return Err(format!("RFDC DSA {v} out of range 0..27"));
            }
            if link_id == 1 { self.rfdc.dsa_l1 = Some(v); } else { self.rfdc.dsa_l0 = Some(v); }
        }
        if link_id == 0 {
            if let Some(ch) = p.primary_ch { self.rfdc.primary_ch = ch; }
            if let Some(cc) = p.center_ch { self.rfdc.center_ch = cc; }
            if let Some(bw) = p.bw_mhz { self.rfdc.bw_mhz = bw; }
        }
        Ok(self.rfdc.clone())
    }

    fn record_rfdc_diag(&mut self, link_id: u8, p: &RfdcLinkPatch) {
        if let Some(v) = p.vop_ua {
            if link_id == 1 { self.rfdc.vop_l1 = Some(v); } else { self.rfdc.vop_l0 = Some(v); }
        }
        if let Some(v) = p.qmc_gain {
            if link_id == 1 { self.rfdc.qmc_l1 = Some(v); } else { self.rfdc.qmc_l0 = Some(v); }
        }
        if let Some(v) = p.dsa_db {
            if link_id == 1 { self.rfdc.dsa_l1 = Some(v); } else { self.rfdc.dsa_l0 = Some(v); }
        }
        if link_id == 0 {
            if let Some(ch) = p.primary_ch { self.rfdc.primary_ch = ch; }
            if let Some(cc) = p.center_ch { self.rfdc.center_ch = cc; }
            if let Some(bw) = p.bw_mhz { self.rfdc.bw_mhz = bw; }
        }
    }

    fn soft_reset(&mut self, target: &str) -> Result<serde_json::Value, String> {
        let t = target.trim().to_ascii_lowercase();
        let actions: Vec<&str> = match t.as_str() {
            "rx0" => vec!["rx0"],
            "rx1" => vec!["rx1"],
            "eth_tx" => vec!["eth_tx"],
            "dedup_flush" => vec!["dedup_flush"],
            "all" => vec!["rx0", "rx1", "eth_tx", "dedup_flush"],
            _ => return Err(format!("unsupported reset target: {target}")),
        };
        for &a in &actions {
            if a == "rx0" && !self.link0_enabled { continue; }
            if a == "rx1" && !self.link1_enabled { continue; }
            self.reset_log.push(a.to_string());
            if a == "dedup_flush" {
                self.ctrl_gpio ^= CTRL_DEDUP_FLUSH;
            }
        }
        Ok(serde_json::json!({
            "ok": true,
            "target": t,
            "actions": actions,
            "phy_ctrl": format!("0x{:08X}", self.ctrl_gpio),
        }))
    }

    fn flush_dedup(&mut self) {
        self.ctrl_gpio ^= CTRL_DEDUP_FLUSH;
        self.reset_log.push("dedup_flush".into());
    }

    fn read_live_subch_busy(&mut self) -> (u8, u8) {
        (self.sim_subch_busy[0], self.sim_subch_busy[1])
    }

    fn on_acs_tune(&mut self, l0_center_ch: Option<u8>, l1_ch: Option<u8>) {
        if let Some(c0) = l0_center_ch {
            self.sim_tuned_l0 = Some(c0);
            let busy0 = self.sim_env.l0_subch_busy.get(&c0).copied().unwrap_or(0);
            self.sim_subch_busy[0] = busy0;
            // Enqueue synthetic OBSS beacons whose channel falls inside this 5 GHz center block
            let mut seq = 1u16;
            for ap in &self.sim_env.l0_aps {
                let in_block = (i16::from(ap.channel) - i16::from(c0)).abs() <= 14;
                if in_block {
                    for _ in 0..ap.frames_per_tune {
                        let psdu = build_mock_obss_beacon_psdu(ap, false, seq);
                        seq = seq.wrapping_add(1);
                        let rssi_code = ((ap.rssi_dbm + 100).clamp(1, 63)) as u32;
                        let word1 = (psdu.len() as u32) | (1 << 20) | (rssi_code << 26);
                        let status = (psdu.len() as u32 & 0xFFF) | (1 << 12) | (1 << 13) | (1 << 14);
                        let ext_hi = ((u32::from(busy0) >> 4) & 0xF) << 26;
                        let ext_flag = if busy0 > 0xF { 1u32 << 30 } else { 0 };
                        let mlo_meta = ((u32::from(busy0) & 0xF) << 16)
                            | ((u32::from(ap.bss_color) & 0x3F) << 20)
                            | ext_hi
                            | ext_flag;
                        self.rx_queue.push_back(RxEvent::Frame {
                            psdu,
                            status,
                            mlo_meta,
                            word1,
                        });
                    }
                }
            }
        }
        if let Some(c1) = l1_ch {
            self.sim_tuned_l1 = Some(c1);
            let busy1 = self.sim_env.l1_busy.get(&c1).copied().unwrap_or(0);
            self.sim_subch_busy[1] = busy1;
            let mut seq = 100u16;
            for ap in &self.sim_env.l1_aps {
                // Hear co-channel AND overlapping adjacent-channel (|delta| <= 3) 2.4 GHz beacons
                let dist = (i16::from(ap.channel) - i16::from(c1)).abs();
                if dist <= 3 {
                    for _ in 0..ap.frames_per_tune {
                        let psdu = build_mock_obss_beacon_psdu(ap, true, seq);
                        seq = seq.wrapping_add(1);
                        let eff_rssi = (ap.rssi_dbm - 4 * i32::from(dist)).max(-96);
                        let rssi_code = ((eff_rssi + 100).clamp(1, 63)) as u32;
                        let word1 = (psdu.len() as u32) | (1 << 20) | (rssi_code << 26);
                        let status = (psdu.len() as u32 & 0xFFF)
                            | (1 << 12)
                            | (1 << 13)
                            | (1 << 14)
                            | (1 << 30);
                        let mlo_meta = (u32::from(ap.bss_color) & 0x3F) << 20;
                        self.rx_queue.push_back(RxEvent::Frame {
                            psdu,
                            status,
                            mlo_meta,
                            word1,
                        });
                    }
                }
            }
        }
    }

    fn read_clock_sync(&mut self) -> ClockSyncStatus {
        let snap = self.read_mmio_snapshot();
        ClockSyncStatus {
            clock_source: self.clock_source.clone(),
            lmk_pll1_locked: Some(true),
            lmk_pll2_locked: Some(true),
            lmk_reg_0147: Some(match self.clock_source.as_str() {
                "external" => "0x0A".into(),
                "auto" => "0x4A".into(),
                _ => "0x1A".into(),
            }),
            lmk_note: Some("simulated LMK04828 + ClockMatrix".into()),
            pps: snap.pps_status,
            clockmatrix: ClockMatrixStatus {
                detected: true,
                address: CLOCKMATRIX_DEFAULT_ADDR,
                dpll: 1,
                product_id: Some("0x4001".into()),
                firmware: Some("4.8.7".into()),
                dco_ppb: Some(self.sim_cm_dco_ppb),
                error: None,
            },
        }
    }

    fn apply_clock_sync(
        &mut self,
        clock_source: Option<&str>,
        dpll: u8,
        cm_dco_ppb: Option<f64>,
    ) -> Result<ClockSyncStatus, String> {
        if let Some(src) = clock_source {
            if !matches!(src, "internal" | "external" | "auto") {
                return Err(format!("invalid clock_source '{src}' (expected internal, external, or auto)"));
            }
            self.clock_source = src.to_string();
        }
        if let Some(ppb) = cm_dco_ppb {
            let _ = crate::hw::mmio::encode_dpll_wr_freq(ppb, 0)?;
            self.sim_cm_dco_ppb = ppb;
        }
        let mut st = self.read_clock_sync();
        st.clockmatrix.dpll = dpll;
        Ok(st)
    }

    fn wan_stats(&mut self) -> Option<WanStats> {
        Some(WanStats {
            iface: "wan100g".into(),
            active: true,
            link_up: true,
            native_rust_dma: true,
            fastpath_c: true,
            tx_frames: u64::from(self.eth_tx),
            rx_frames: u64::from(self.eth_rx),
            tx_bytes: u64::from(self.eth_tx) * 1280,
            rx_bytes: u64::from(self.eth_rx) * 960,
            tx_drops: 0,
            rx_drops: u64::from(self.eth_drops),
        })
    }
}

/// Synthesize a realistic 3-tap indoor multipath + moving-target CSI frame via exact `ETH_DIR_CSI = 3` ABI.
pub fn synthesize_demo_csi_frame(
    link_id: u8,
    seq: u16,
    phase_t: f64,
    timestamp_ticks: Option<u64>,
) -> CsiFrame {
    let lid = if link_id == 1 { 1u8 } else { 0u8 };
    let n_tones = if lid == 1 { 242usize } else { 256usize };
    let bw = if lid == 1 { BW_20MHZ } else { BW_80MHZ };
    let mcs = if lid == 1 { 3u8 } else { 7u8 };
    let df_hz = if lid == 1 { 78_125.0 } else { 312_500.0 };

    let dop_phase = if lid == 0 {
        2.0 * std::f64::consts::PI * 1.6 * phase_t
    } else {
        0.55 * (2.0 * std::f64::consts::PI * 0.25 * phase_t).sin()
    };
    let taps = [
        (1.00, 12e-9, 0.25),
        (if lid == 0 { 0.52 } else { 0.38 }, 48e-9, -1.1 + dop_phase),
        (0.22, 118e-9, 2.05),
    ];
    let scale = if lid == 0 { 9200.0 } else { 7800.0 };
    let half = (n_tones / 2) as i32;
    let mut h_re = Vec::with_capacity(n_tones);
    let mut h_im = Vec::with_capacity(n_tones);
    // Deterministic lightweight PRNG for subtle thermal noise (zero external rand crate)
    let mut rng_state = ((seq as u64).wrapping_mul(6364136223846793005)) ^ ((lid as u64 + 1) << 40) ^ 0x9E37_79B9_7F4A_7C15;
    let mut next_noise = || -> f64 {
        rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let u = ((rng_state >> 33) as i32) as f64 / (i32::MAX as f64);
        u * 90.0
    };
    for idx in 0..n_tones {
        let k = idx as i32 - half;
        let fk = k as f64 * df_hz;
        let mut re_v = 0.0;
        let mut im_v = 0.0;
        for &(amp, tau, phi0) in &taps {
            let ang = phi0 - 2.0 * std::f64::consts::PI * fk * tau;
            re_v += amp * ang.cos();
            im_v += amp * ang.sin();
        }
        let ratio = k as f64 / (half.max(1) as f64);
        let roll = 1.0 - 0.14 * ratio * ratio;
        let rv = (re_v * roll * scale + next_noise()).round().clamp(-32000.0, 32000.0) as i16;
        let iv = (im_v * roll * scale + next_noise()).round().clamp(-32000.0, 32000.0) as i16;
        h_re.push(rv);
        h_im.push(iv);
    }
    // Match true PL units (`host/wifi8_abi.h:204-205`):
    // cfo_raw = signed Q16 cycles per 3.2 us (`312.5 kHz / 65536`), sco_raw = signed Q20 cycles/tone.
    let cfo_hz = (if lid == 0 { -1820.0 } else { 940.0 }) + 120.0 * (phase_t * 0.3).sin();
    let cfo_raw = crate::abi::hz_to_cfo_raw(cfo_hz);
    let sco_deg_per_tone = (if lid == 0 { -0.012 } else { 0.008 }) + 0.002 * (phase_t * 0.5).cos();
    let sco_raw = ((sco_deg_per_tone / 360.0) * 1_048_576.0).round().clamp(-32768.0, 32767.0) as i16;
    let rssi_e = ((if lid == 0 { 4200.0 } else { 3100.0 }) + 250.0 * (phase_t + lid as f64).sin()) as u16;
    let ts_ticks = timestamp_ticks.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_nanos() / 4) as u64)
            .unwrap_or(0)
    });
    let sub_busy: u32 = if lid == 0 {
        if seq % 3 == 0 { 0x05 } else { 0x01 }
    } else if seq % 2 == 0 {
        0x01
    } else {
        0x00
    };
    let obss_c: u32 = if seq % 5 == 0 {
        7
    } else if seq % 7 == 0 {
        41
    } else {
        13
    };
    let rx_mlo = (sub_busy << 16) | ((obss_c & 0x3F) << 20);
    let rx_st = 512u32
        | (1 << 12)
        | (1 << 13)
        | (1 << 14)
        | (3 << 16)
        | (((u32::from(bw) << 4) | u32::from(FMT_EHT_MU)) << 24)
        | (u32::from(lid) << 30);
    let wire = pack_csi_frame(
        BROADCAST_MAC,
        [0x02, 0x53, 0x44, 0x58, 0x01, 0x08],
        lid,
        &h_re,
        &h_im,
        ts_ticks,
        cfo_raw,
        sco_raw,
        rssi_e,
        rx_st,
        FMT_EHT_MU,
        bw,
        mcs,
        rx_mlo,
        seq,
    );
    let (hdr, pay) = EthMloHeader::parse(&wire).expect("valid demo CSI header");
    parse_csi_frame(&hdr, pay).expect("valid demo CSI payload")
}
