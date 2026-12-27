// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Single-source Siderix Wi-Fi 7/8 (`IEEE 802.11be` / `P802.11bn`) Hardware/Software ABI.
//!
//! Matches the FPGA `swifi` kernel ABI (`src/phy_abi.rs`) bit-for-bit:
//! - 17-slave RFSoC 4x2 AXI-Lite MMIO map (`0xA000_0000 .. 0xA013_0000`)
//! - 2-word `Wifi8Ctrl` (16-bit extended `psdu_bytes` up to `8,192 B` & 11-bit `STA-ID`/AID)
//! - 32-bit `Wifi8MloMeta` & `mlo_cfg` PL control bits (Standalone DMA, CSMA/CA, CSI, Dedup)
//! - 32-bit `ctrl_gpio` & status decoders (`phy_status`, `mlo_status`, `pps_status`, `rx_status`)
//! - 32-byte `EtherType 0x8958` fronthaul / `ps_dma` framing (`TX`/`RX`/`CRYPTO_CMD`/`CSI`)
//! - 16-byte `CsiHeader`, decoded `CsiFrame`, and compact binary `.sxc` (`SXC1`) codec.

use serde::{Deserialize, Serialize};
use crate::phy_abi::{sig, stream, ChannelBw, CodingPlan, McsParams, PpduFormat};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Unified 14-Slave RFSoC 4x2 AXI-Lite MMIO Map (`v7`: `0xA000_0000 .. 0xA013_0000`)
// ---------------------------------------------------------------------------
pub const BASE_RFDC: u64 = 0xA000_0000;
pub const BASE_PHY_GPIO: u64 = 0xA004_0000;
pub const BASE_TX_GPIO: u64 = 0xA005_0000;
pub const BASE_RX_GPIO: u64 = 0xA006_0000;
pub const BASE_AP_CFG: u64 = 0xA007_0000;
pub const BASE_CRYPTO: u64 = 0xA00B_0000;
pub const BASE_CLOCKMATRIX_IIC: u64 = 0xA00C_0000;
pub const BASE_PPS_GPIO: u64 = 0xA00D_0000;
pub const BASE_ETH_CSR: u64 = 0xA00E_0000;
pub const BASE_TX1_GPIO: u64 = 0xA00F_0000;
pub const BASE_RX1_GPIO: u64 = 0xA010_0000;
pub const BASE_MLO_CFG: u64 = 0xA011_0000;
pub const BASE_PS_DMA: u64 = 0xA012_0000;
pub const BASE_WAN_DMA: u64 = 0xA013_0000;

/// Authoritative 14-slave `v7` RFSoC 4x2 AXI-Lite MMIO map (`ps_dma` & `wan_dma` hardwired).
pub const MMIO_SLAVES: [(&str, u64); 14] = [
    ("rfdc", BASE_RFDC),
    ("phy_gpio", BASE_PHY_GPIO),
    ("tx_gpio", BASE_TX_GPIO),
    ("rx_gpio", BASE_RX_GPIO),
    ("ap_cfg_gpio", BASE_AP_CFG),
    ("f_crypto", BASE_CRYPTO),
    ("clockmatrix_iic", BASE_CLOCKMATRIX_IIC),
    ("pps_gpio", BASE_PPS_GPIO),
    ("eth_csr", BASE_ETH_CSR),
    ("tx1_gpio", BASE_TX1_GPIO),
    ("rx1_gpio", BASE_RX1_GPIO),
    ("mlo_cfg_gpio", BASE_MLO_CFG),
    ("ps_dma", BASE_PS_DMA),
    ("wan_dma", BASE_WAN_DMA),
];

pub const MMIO_SPAN: usize = 0x10000;
pub const PL_CLK_HZ: u64 = 250_000_000;

// AXI GPIO channel register offsets
pub const GPIO_DATA: usize = 0x00;
pub const GPIO2_DATA: usize = 0x08;

// AXI-Stream FIFO (PG080 axi_fifo_mm_s:4.3) register offsets
pub const FIFO_ISR: usize = 0x00;
pub const FIFO_TDFR: usize = 0x08;
pub const FIFO_TDFV: usize = 0x0C;
pub const FIFO_TDFD: usize = 0x10;
pub const FIFO_TLR: usize = 0x14;
pub const FIFO_RDFR: usize = 0x18;
pub const FIFO_RDFO: usize = 0x1C;
pub const FIFO_RDFD: usize = 0x20;
pub const FIFO_RLR: usize = 0x24;

// Xilinx axi_dma:7.1 (PG021) Direct Register Mode offsets
pub const DMA_MM2S_DMACR: usize = 0x00;
pub const DMA_MM2S_DMASR: usize = 0x04;
pub const DMA_MM2S_SA: usize = 0x18;
pub const DMA_MM2S_SA_MSB: usize = 0x1C;
pub const DMA_MM2S_LENGTH: usize = 0x28;
pub const DMA_S2MM_DMACR: usize = 0x30;
pub const DMA_S2MM_DMASR: usize = 0x34;
pub const DMA_S2MM_DA: usize = 0x48;
pub const DMA_S2MM_DA_MSB: usize = 0x4C;
pub const DMA_S2MM_LENGTH: usize = 0x58;

pub const DMA_CR_RS: u32 = 1 << 0;
pub const DMA_CR_RESET: u32 = 1 << 2;
pub const DMA_SR_HALTED: u32 = 1 << 0;
pub const DMA_SR_IDLE: u32 = 1 << 1;
pub const DMA_SR_IOC_IRQ: u32 = 1 << 12;
pub const DMA_SR_ERR_MASK: u32 = 0x0000_0770;

// Xilinx axi_iic:2.1 (PG090) register offsets & bits
pub const IIC_ISR: usize = 0x020;
pub const IIC_SOFTR: usize = 0x040;
pub const IIC_CR: usize = 0x100;
pub const IIC_SR: usize = 0x104;
pub const IIC_TX_FIFO: usize = 0x108;
pub const IIC_RX_FIFO: usize = 0x10C;
pub const IIC_RX_PIRQ: usize = 0x120;
pub const IIC_CR_EN: u32 = 0x01;
pub const IIC_CR_TXFIFO_RST: u32 = 0x02;
pub const IIC_SR_BB: u32 = 0x04;
pub const IIC_SR_TX_FULL: u32 = 0x10;
pub const IIC_SR_RX_EMPTY: u32 = 0x40;
pub const IIC_SR_TX_EMPTY: u32 = 0x80;
pub const IIC_TX_START: u32 = 0x100;
pub const IIC_TX_STOP: u32 = 0x200;
pub const IIC_ISR_ERR: u32 = 0x03;

// Renesas 8A34001 ClockMatrix DCO constants
pub const CLOCKMATRIX_DCO_ADDR_BASE: u16 = 0xC838;
pub const CLOCKMATRIX_MAX_ADJ_PPB: f64 = 25_000.0;
pub const CLOCKMATRIX_DEFAULT_ADDR: u8 = 0x5B;

// ---------------------------------------------------------------------------
// PL `ctrl_gpio` (`0xA004_0000`) & `mlo_cfg` (`0xA011_0000`) Bit Masks
// ---------------------------------------------------------------------------
pub const CTRL_CCA_L1_MASK: u32 = 0x0000_FFFF;
pub const CTRL_ETH_TX_RESET: u32 = 1 << 16;
pub const CTRL_LIVE_AIR_EN: u32 = 1 << 17;
pub const CTRL_HW_ACK_EN: u32 = 1 << 18;
pub const CTRL_TX_BLANK_EN: u32 = 1 << 19;
pub const CTRL_TDD_EN: u32 = 1 << 20;
pub const CTRL_ETH_100G_EN: u32 = 1 << 21;
pub const CTRL_DEDUP_FLUSH: u32 = 1 << 22;
pub const CTRL_KEEP_ABORT: u32 = 1 << 23;
pub const CTRL_HW_CTS_DIS: u32 = 1 << 24;
pub const CTRL_SIFS_NO_PACE: u32 = 1 << 25;
pub const CTRL_SIFS_SHIFT: u32 = 26;
pub const CTRL_SIFS_MASK: u32 = 0x3F << CTRL_SIFS_SHIFT;

pub const MLO_CFG_STANDALONE_DMA: u32 = 1 << 12;
pub const MLO_CFG_DSSS_DIS: u32 = 1 << 13; // v7+: 1 disables Link 1 802.11b DSSS RX in PL `rx_dsss_op`
pub const MLO_CFG_CSMA_EN: u32 = 1 << 15;
pub const MLO_CFG_CSI_EN: u32 = 1 << 16;
pub const MLO_CFG_CSMA_CW_SHIFT: u32 = 17;
pub const MLO_CFG_CSMA_CW_MASK: u32 = 0x7 << MLO_CFG_CSMA_CW_SHIFT;
pub const MLO_CFG_L0_DIS: u32 = 1 << 26; // v10+: 1 mutes/disables Link 0 TX/RX/HW-ACK in PL
pub const MLO_CFG_L1_DIS: u32 = 1 << 27; // v10+: 1 mutes/disables Link 1 OFDM+DSSS TX/RX/HW-ACK in PL
pub const MLO_CFG_SIFS_L1_TRIM_SHIFT: u32 = 28; // v10+: 3-bit signed (-4..+3) * 0.5 us Link 1 SIFS trim
pub const MLO_CFG_SIFS_L1_TRIM_MASK: u32 = 0x7 << MLO_CFG_SIFS_L1_TRIM_SHIFT;
pub const MLO_CFG_DEDUP_DIS: u32 = 1 << 31;

/// Validate and compute v10 Link 1 3-bit signed SIFS trim (`-4..=+3` in `0.5 us` steps = `-2.0..=+1.5 us`)
/// relative to Link 0 base `sifs_l0_us` (`0.0` = hardware calibrated 16.0 us OTA auto default).
/// Strictly rejects unrepresentable L0/L1 SIFS deltas instead of silently clipping!
pub fn try_encode_sifs_l1_trim(sifs_l0_us: f64, sifs_l1_us: f64) -> Result<i8, String> {
    if !sifs_l0_us.is_finite() || !(0.0..=31.5).contains(&sifs_l0_us) {
        return Err(format!("radios.link0.sifs_us {sifs_l0_us} out of valid range 0..=31.5"));
    }
    if !sifs_l1_us.is_finite() || !(0.0..=31.5).contains(&sifs_l1_us) {
        return Err(format!("radios.link1.sifs_us {sifs_l1_us} out of valid range 0..=31.5"));
    }
    let l0_steps = (sifs_l0_us * 2.0).round() as i32;
    if sifs_l0_us > 0.0 && l0_steps == 0 {
        return Err(format!(
            "radios.link0.sifs_us ({sifs_l0_us:.2} us) must be 0.0 (auto) or >= 0.5 us"
        ));
    }
    if l0_steps == 0 && sifs_l1_us == 0.0 {
        return Ok(0);
    }
    let base_l0 = if l0_steps > 0 {
        (l0_steps as f64) * 0.5
    } else {
        16.0
    };
    let target_l1 = if sifs_l1_us > 0.0 { sifs_l1_us } else { 16.0 };
    let delta_us = target_l1 - base_l0;
    if !(-2.0 - 1e-6..=1.5 + 1e-6).contains(&delta_us) {
        return Err(format!(
            "unrepresentable SIFS combination: link0={sifs_l0_us:.1} us (effective base {base_l0:.1} us), \
             link1={sifs_l1_us:.1} us (delta {delta_us:+.1} us outside v10 hardware trim range -2.0..=+1.5 us)"
        ));
    }
    let trim = (delta_us * 2.0).round() as i32;
    if !(-4..=3).contains(&trim) {
        return Err(format!(
            "unrepresentable SIFS trim {trim} half-us (hardware supports -4..=+3)"
        ));
    }
    Ok(trim as i8)
}

/// Compute effective programmed OTA OFDM SIFS `(link0_us, link1_us)` from `ctrl_gpio[31:26]` base
/// (`0.0` = hardware calibrated 16.0 us auto) and `mlo_cfg[30:28]` signed half-us Link 1 trim.
#[inline]
pub fn effective_sifs_us(sifs_l0_us: f64, trim_half_us: i8) -> (f64, f64) {
    let l0_steps = (sifs_l0_us.clamp(0.0, 31.5) * 2.0).round() as u32;
    let base = if l0_steps > 0 {
        (l0_steps as f64) * 0.5
    } else {
        16.0
    };
    let trim = trim_half_us.clamp(-4, 3);
    (base, (base + f64::from(trim) * 0.5).max(0.5))
}

/// Pack 3-bit signed two's-complement `trim_half_us` (`-4..=+3`) into `mlo_cfg[30:28]`.
#[inline]
pub const fn pack_sifs_l1_trim_bits(trim_half_us: i8) -> u32 {
    let clamped = if trim_half_us < -4 {
        -4
    } else if trim_half_us > 3 {
        3
    } else {
        trim_half_us
    };
    ((clamped as i32 & 0x7) as u32) << MLO_CFG_SIFS_L1_TRIM_SHIFT
}

/// Unpack 3-bit signed two's-complement `mlo_cfg[30:28]` into `-4..=+3` half-microseconds.
#[inline]
pub const fn unpack_sifs_l1_trim_bits(mlo_cfg: u32) -> i8 {
    let raw = ((mlo_cfg >> MLO_CFG_SIFS_L1_TRIM_SHIFT) & 0x7) as i8;
    if raw >= 4 { raw - 8 } else { raw }
}

// ---------------------------------------------------------------------------
// Fronthaul / `ps_dma` Wire Constants (`EtherType 0x8958`, 32 B header)
// ---------------------------------------------------------------------------
pub const ETH_TYPE_WIFI8_MLO: u16 = 0x8958;
pub const ETH_MLO_VERSION: u8 = 1;
pub const ETH_DIR_TX: u8 = 0;
pub const ETH_DIR_RX: u8 = 1;
pub const ETH_DIR_CRYPTO_CMD: u8 = 2;
pub const ETH_DIR_CSI: u8 = 3;
pub const ETH_DIR_FASTPATH_CMD: u8 = 5;
pub const ETH_DIR_FASTPATH_STAT: u8 = 6;
pub const ETH_MLO_HDR_BYTES: usize = 32;
pub const CSI_HDR_BYTES: usize = 16;
pub const CSI_BINARY_MAGIC: &[u8; 4] = b"SXC1";
pub const MAX_PL_PSDU_BYTES: usize = 32_768;
/// Link 0 maximum PSDU length when PL advertises `PHY_CAP_PSDU_64K` (`phy_status[10] = 1`).
pub const MAX_PL_PSDU_BYTES_64K: usize = stream::MAX_PL_PSDU_BYTES;
/// Unified RTL Non-HT/DSSS FEC + L-SIG maximum PSDU length (`2,048 B`).
pub const MAX_NONHT_PSDU_BYTES: usize = 2_048;
pub const MAX_RFDC_VOP_UA: u32 = 40500;

pub const CRYPTO_MODE_BYPASS: u8 = 0;
pub const CRYPTO_MODE_CCMP128: u8 = 1;
pub const CRYPTO_MODE_GCMP256: u8 = 2;
pub const CRYPTO_DROP_MIC: u8 = 0xEE;
pub const CRYPTO_DROP_REPLAY: u8 = 0xEF;

pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

// PPDU Formats (`Wifi8Ctrl.word0[19:17]`)
pub const FMT_NON_HT: u8 = 0;
pub const FMT_EHT_MU: u8 = 1;
pub const FMT_UHR_MU: u8 = 2;
pub const FMT_UHR_TB_DRU: u8 = 3;
pub const FMT_UHR_ELR: u8 = 4;
pub const FMT_HE_SU: u8 = 5;
pub const FMT_HT_MF: u8 = 6;
pub const FMT_DSSS: u8 = 7;

/// Returns `true` iff the PPDU base format uses LDPC FEC on the live PL receiver.
/// Non-HT (`0`) and HT-MF (`6`) use BCC; Clause 16 DSSS (`7`) is uncoded Barker-11.
#[inline]
pub const fn fmt_uses_ldpc(fmt_id: u8) -> bool {
    matches!(
        fmt_id & 0xF,
        FMT_EHT_MU | FMT_UHR_MU | FMT_UHR_TB_DRU | FMT_UHR_ELR | FMT_HE_SU
    )
}

/// Convert PL CSI `cfo_raw` (signed Q16 cycles per 3.2 us, `312.5 kHz / 65536 = 4.7683716 Hz/LSB`)
/// into Hz, matching `host/wifi8_abi.h:204` and `sim/tb_wifi8_e2e.sv:2415`.
#[inline]
pub fn cfo_raw_to_hz(cfo_raw: i32) -> f64 {
    ((f64::from(cfo_raw) * (312_500.0 / 65_536.0)) * 100.0).round() / 100.0
}

/// Encode Hz into PL CSI `cfo_raw` (signed Q16 cycles per 3.2 us).
#[inline]
pub fn hz_to_cfo_raw(cfo_hz: f64) -> i32 {
    (cfo_hz * (65_536.0 / 312_500.0)).round() as i32
}

/// Convert PL CSI `sco_raw` (signed Q20 cycles/tone, `2^-20` cycles/tone/LSB) into cycles/tone.
#[inline]
pub fn sco_raw_to_cycles_per_tone(sco_raw: i16) -> f64 {
    f64::from(sco_raw) / 1_048_576.0
}

/// Convert PL CSI `sco_raw` (signed Q20 cycles/tone) into degrees/tone (`0.00034332 deg/tone/LSB`).
#[inline]
pub fn sco_raw_to_deg_per_tone(sco_raw: i16) -> f64 {
    ((f64::from(sco_raw) * (360.0 / 1_048_576.0)) * 10_000.0).round() / 10_000.0
}

// Channel Bandwidth codes (`Wifi8Ctrl.word1[16:15]`)
pub const BW_20MHZ: u8 = 0;
pub const BW_40MHZ: u8 = 1;
pub const BW_80MHZ: u8 = 2;
pub const BW_160MHZ: u8 = 3;

// Dual-Band MLO TX Steering Modes (`Wifi8MloMeta[1:0]`)
pub const MLO_MODE_LINK0: u8 = 0;
pub const MLO_MODE_LINK1: u8 = 1;
pub const MLO_MODE_AUTO_STRIPE: u8 = 2;
pub const MLO_MODE_UHR_DUP: u8 = 3;

/// Typed 5-mode PS MLO scheduling policy (never conflates fixed `Link0` with adaptive `Steer`).
/// Note: The PL `mlo_cfg_gpio[1:0]` register has a 2-bit mode field (`0=L0/Steer`, `1=L1`,
/// `2=Stripe`, `3=Dup`); PS software owns authoritative per-frame link selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MloPolicy {
    Link0,
    Link1,
    Steer,
    Stripe,
    Dup,
}

impl MloPolicy {
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "link0" => Some(Self::Link0),
            "link1" => Some(Self::Link1),
            "steer" => Some(Self::Steer),
            "stripe" => Some(Self::Stripe),
            "dup" => Some(Self::Dup),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Link0 => "link0",
            Self::Link1 => "link1",
            Self::Steer => "steer",
            Self::Stripe => "stripe",
            Self::Dup => "dup",
        }
    }

    pub const fn to_hw_code(self) -> u8 {
        match self {
            Self::Link0 | Self::Steer => MLO_MODE_LINK0,
            Self::Link1 => MLO_MODE_LINK1,
            Self::Stripe => MLO_MODE_AUTO_STRIPE,
            Self::Dup => MLO_MODE_UHR_DUP,
        }
    }
}

/// IEEE 802.11be maximum EHT PPDU duration (`5.484 ms`).
pub const MAX_EHT_PPDU_US: f64 = stream::PPDU_MAX_TIME_US as f64;

/// Automatic Link 0 `tx_qmc_gain`: unity at every width, since the radio drives 20 to 160 MHz HE, EHT and UHR at
/// the same digital scale. A manual gain up to 2.0 adds up to 6 dB of drive.
// !HEURISTIC!: calibrated at 80 MHz on the RFSoC 4x2 (no 64-QAM clipping). At 160 MHz it is within 0.5 dB of the
// 1.88 calibrated for the 6 dB lower digital scale the radio had there.
pub const fn resolve_auto_qmc_gain_l0(_bw_mhz: u16) -> f64 {
    1.0
}

#[inline]
pub fn resolve_qmc_gain_l0(manual_override: Option<f64>, bw_mhz: u16) -> f64 {
    manual_override.unwrap_or_else(|| resolve_auto_qmc_gain_l0(bw_mhz))
}

/// Convert configured beacon interval in ms into IEEE 802.11 Time Units (`1 TU = 1.024 ms`).
#[inline]
pub fn beacon_interval_ms_to_tu(ms: f64) -> u16 {
    (ms / 1.024).round().clamp(20.0, 1000.0) as u16
}

/// Convert IEEE 802.11 Time Units (`1 TU = 1.024 ms`) back into exact milliseconds.
#[inline]
pub fn beacon_interval_tu_to_ms(tu: u16) -> f64 {
    f64::from(tu) * 1.024
}

pub const GI_IDX_TO_US: [f64; 3] = [0.8, 1.6, 3.2];
pub const RATE_IDX_TO_MBPS: [u16; 8] = [6, 9, 12, 18, 24, 36, 48, 54];

pub fn rate_mbps_to_idx(mbps: u16) -> Option<u8> {
    RATE_IDX_TO_MBPS
        .iter()
        .position(|&r| r == mbps)
        .map(|i| i as u8)
}

pub fn fmt_name(fmt: u8) -> &'static str {
    match fmt {
        0 => "Non-HT",
        1 => "EHT-MU",
        2 => "UHR-MU",
        3 => "UHR-TB",
        4 => "UHR-ELR",
        5 => "HE-SU",
        6 => "HT-MF",
        7 => "DSSS",
        _ => "Unknown",
    }
}

/// The radio's reason for refusing a frame header (`phy2::RX_REFUSED_*`, the status word's [19:16]).
pub fn refused_reason_name(reason: u8) -> &'static str {
    match reason {
        phy2::RX_REFUSED_SIG_CHECK => "signal-field check",
        phy2::RX_REFUSED_NOT_SU => "not single-user",
        phy2::RX_REFUSED_CODING => "coding",
        phy2::RX_REFUSED_STREAMS => "streams",
        phy2::RX_REFUSED_MCS => "MCS",
        phy2::RX_REFUSED_LTF => "LTF count",
        phy2::RX_REFUSED_STBC_DCM => "STBC/DCM",
        phy2::RX_REFUSED_DOPPLER => "Doppler",
        phy2::RX_REFUSED_WIDTH => "width",
        phy2::RX_REFUSED_LENGTH => "length",
        phy2::RX_REFUSED_PLAN => "decoder plan",
        phy2::RX_REFUSED_SIG_FORM => "SIG form",
        phy2::RX_REFUSED_SIG_DECODE => "SIG decode",
        _ => "unknown",
    }
}

pub fn bw_code_to_mhz(bw: u8) -> u16 {
    match bw & 3 {
        0 => 20,
        1 => 40,
        2 => 80,
        _ => 160,
    }
}

pub fn bw_mhz_to_code(mhz: u16) -> Option<u8> {
    match mhz {
        20 => Some(BW_20MHZ),
        40 => Some(BW_40MHZ),
        80 => Some(BW_80MHZ),
        160 => Some(BW_160MHZ),
        _ => None,
    }
}

pub fn mlo_name_to_mode(name: &str) -> Option<u8> {
    MloPolicy::parse(name).map(MloPolicy::to_hw_code)
}

pub fn eht_n_sd(bw: u8) -> usize {
    ChannelBw::from_u8(bw).n_sd(PpduFormat::EhtMu)
}

/// Returns `(n_bpscs, rate_num, rate_den)` for valid EHT/UHR 1-SS MCS indices.
pub fn eht_mcs_params(mcs: u8) -> Option<(usize, usize, usize)> {
    let m = McsParams::from_mcs(mcs);
    matches!(mcs, 0..=13 | 17 | 19 | 20 | 23).then_some((m.nbpscs, m.rate.num(), m.rate.den()))
}

pub(crate) fn eht_n_dbps(bw: u8, mcs: u8) -> Option<usize> {
    let (bits, num, den) = eht_mcs_params(mcs)?;
    Some(eht_n_sd(bw) * bits * num / den)
}

/// One spatial stream, excluding preamble and packet extension. A 4x LTF
/// has the same useful duration and guard interval as a data symbol.
pub fn eht_phy_mbps(bw: u8, mcs: u8, gi_idx: u8) -> Option<f64> {
    Some(eht_n_dbps(bw, mcs)? as f64 * 10.0 / sig::ltf_sym_dur_10(gi_idx, 0) as f64)
}

fn eht_plan(psdu_bytes: usize, bw: u8, mcs: u8) -> CodingPlan {
    CodingPlan::compute_bw(PpduFormat::EhtMu, ChannelBw::from_u8(bw), mcs, psdu_bytes, false)
}

/// Final LDPC symbol count, including any extra segment that wraps to a new symbol.
pub fn eht_n_sym(psdu_bytes: usize, bw: u8, mcs: u8) -> Option<usize> {
    eht_mcs_params(mcs)?;
    Some(eht_plan(psdu_bytes, bw, mcs).n_sym)
}

/// EHT-MU airtime in microseconds, including the GI-specific LTF and packet extension.
pub fn eht_ppdu_duration_us(psdu_bytes: usize, bw: u8, mcs: u8, gi_idx: u8) -> f64 {
    eht_plan(psdu_bytes, bw, mcs).tx_time_10(gi_idx & 3) as f64 / 10.0
}

/// The last length software sends within the budget.
pub fn max_eht_psdu_bytes_for_duration(bw: u8, mcs: u8, gi_idx: u8, max_us: f64) -> usize {
    max_eht_psdu_bytes_within(bw, mcs, gi_idx, max_us, MAX_PL_PSDU_BYTES_64K)
}

/// The last length up to `longest` within the budget. Each initial quarter advances by at most
/// one extra segment, so final quarters (and airtime) never go backward.
pub fn max_eht_psdu_bytes_within(bw: u8, mcs: u8, gi_idx: u8, max_us: f64, longest: usize) -> usize {
    let (mut lo, mut hi) = (0, longest);
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        if eht_ppdu_duration_us(mid, bw, mcs, gi_idx) <= max_us {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

// ---------------------------------------------------------------------------
// MAC & 5 GHz Channel Plan Helpers
// ---------------------------------------------------------------------------
pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let norm = s.trim().replace('-', ":");
    let parts: Vec<&str> = norm.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address: {s}"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC octet in {s}"))?;
    }
    Ok(out)
}

pub fn fmt_mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// Derive affiliated link MAC matching `wifi8_modem` (`link 1 = last octet ^ 0x01`).
pub fn affiliated_link_mac(ap_mld_mac: [u8; 6], link_id: u8) -> [u8; 6] {
    if link_id == 0 {
        ap_mld_mac
    } else {
        let mut out = ap_mld_mac;
        out[5] ^= 0x01;
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelPlan5g {
    pub primary_ch: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
    pub rfdc_center_ch: u8,
    pub primary_subch_mask: u8,
    pub wide_subband_mask: u8,
}

const CH5G_160M_BLOCKS: [(u8, u8, u8); 3] = [(36, 64, 50), (100, 128, 114), (149, 177, 163)];
const CH5G_80M_BLOCKS: [(u8, u8, u8); 7] = [
    (36, 48, 42),
    (52, 64, 58),
    (100, 112, 106),
    (116, 128, 122),
    (132, 144, 138),
    (149, 161, 155),
    (165, 177, 171),
];
const CH5G_40M_BLOCKS: [(u8, u8, u8); 14] = [
    (36, 40, 38),
    (44, 48, 46),
    (52, 56, 54),
    (60, 64, 62),
    (100, 104, 102),
    (108, 112, 110),
    (116, 120, 118),
    (124, 128, 126),
    (132, 136, 134),
    (140, 144, 142),
    (149, 153, 151),
    (157, 161, 159),
    (165, 169, 167),
    (173, 177, 175),
];

/// Single source of truth for 5 GHz primary/center alignment matching `mlo::subband_bin_offset_512`.
pub fn resolve_5g_channel_plan(primary_ch: u8, bw_mhz: u16) -> Result<ChannelPlan5g, String> {
    match bw_mhz {
        20 => Ok(ChannelPlan5g {
            primary_ch,
            ccfs0: primary_ch,
            ccfs1: 0,
            rfdc_center_ch: primary_ch,
            primary_subch_mask: 0xFF,
            wide_subband_mask: 0xFF,
        }),
        40 => {
            for &(lo, hi, c40) in &CH5G_40M_BLOCKS {
                if primary_ch == lo || primary_ch == hi || primary_ch == c40 {
                    let p = if primary_ch == c40 { lo } else { primary_ch };
                    let tz = ((5 * (p as i32 - c40 as i32) + 70) / 20) as u32;
                    return Ok(ChannelPlan5g {
                        primary_ch: p,
                        ccfs0: c40,
                        ccfs1: 0,
                        rfdc_center_ch: c40,
                        primary_subch_mask: 1u8 << tz,
                        wide_subband_mask: 0xFF,
                    });
                }
            }
            Err(format!("unsupported 5 GHz 40 MHz channel: {primary_ch}"))
        }
        80 => {
            for &(lo, hi, c80) in &CH5G_80M_BLOCKS {
                if (primary_ch >= lo && primary_ch <= hi && (primary_ch - lo) % 4 == 0)
                    || primary_ch == c80
                {
                    let p = if primary_ch == c80 { lo } else { primary_ch };
                    let tz = ((5 * (p as i32 - c80 as i32) + 70) / 20) as u32;
                    return Ok(ChannelPlan5g {
                        primary_ch: p,
                        ccfs0: c80,
                        ccfs1: 0,
                        rfdc_center_ch: c80,
                        primary_subch_mask: 1u8 << tz,
                        wide_subband_mask: 0x0F,
                    });
                }
            }
            Err(format!("unsupported 5 GHz 80 MHz channel: {primary_ch}"))
        }
        160 => {
            for &(lo, hi, c160) in &CH5G_160M_BLOCKS {
                if (primary_ch >= lo && primary_ch <= hi && (primary_ch - lo) % 4 == 0)
                    || primary_ch == c160
                {
                    let p = if primary_ch == c160 { lo } else { primary_ch };
                    let ccfs0 = CH5G_80M_BLOCKS
                        .iter()
                        .find(|&&(l8, h8, _)| p >= l8 && p <= h8)
                        .map(|&(_, _, c80)| c80)
                        .unwrap_or(c160);
                    let tz = ((5 * (p as i32 - c160 as i32) + 70) / 20) as u32;
                    return Ok(ChannelPlan5g {
                        primary_ch: p,
                        ccfs0,
                        ccfs1: c160,
                        rfdc_center_ch: c160,
                        primary_subch_mask: 1u8 << tz,
                        wide_subband_mask: 0xFF,
                    });
                }
            }
            Err(format!("unsupported 5 GHz 160 MHz channel: {primary_ch}"))
        }
        _ => Err(format!("unsupported bandwidth: {bw_mhz} MHz")),
    }
}

/// Strictly orthogonal 2.4 GHz ACS candidate channels.
pub const ACS_CANDIDATES_2G: [u8; 3] = [1, 6, 11];

/// Single-source 2.4 GHz ACS candidate list (`[1, 6, 11]`).
pub fn acs_candidates_2g() -> &'static [u8] {
    &ACS_CANDIDATES_2G
}

/// Returns `true` iff a 5 GHz channel falls inside UNII-2A / UNII-2C DFS bands (`52..=144`).
#[inline]
pub const fn is_dfs_channel_5g(ch: u8) -> bool {
    ch >= 52 && ch <= 144
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RadioBand {
    #[serde(rename = "2g4")]
    Ghz2,
    #[serde(rename = "5g")]
    Ghz5,
    #[serde(rename = "6g")]
    Ghz6,
}

impl RadioBand {
    pub const fn freq_mhz(self, ch: u8) -> u16 {
        let offset = 5 * ch as u16;
        match self {
            Self::Ghz2 if ch == 14 => 2484,
            Self::Ghz2 => 2407 + offset,
            Self::Ghz5 => 5000 + offset,
            Self::Ghz6 => 5950 + offset,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Ghz2 => "2.4 GHz",
            Self::Ghz5 => "5 GHz",
            Self::Ghz6 => "6 GHz",
        }
    }
}

/// A centered 80 MS/s path. The primary mask addresses its four local 20 MHz
/// slots, while the full data mask is 0xf at every centered width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link1Plan {
    pub band: RadioBand,
    pub bw_mhz: u16,
    pub primary_ch: u8,
    pub center_ch: u8,
    pub primary_mask: u8,
}

impl Link1Plan {
    pub fn resolve(band: RadioBand, ch: u8, bw_mhz: u16) -> Result<Self, String> {
        let invalid = || format!("unsupported Link 1 {} channel {ch} at {bw_mhz} MHz", band.label());
        if !matches!(bw_mhz, 20 | 40 | 80) {
            return Err(invalid());
        }
        let (primary_ch, center_ch) = match band {
            RadioBand::Ghz2 if bw_mhz == 20 && (1..=14).contains(&ch) => (ch, ch),
            RadioBand::Ghz2 if bw_mhz == 40 && (1..=11).contains(&ch) => {
                (ch, if ch <= 7 { ch + 2 } else { ch - 2 })
            }
            RadioBand::Ghz5 => {
                if bw_mhz == 20 && !CH5G_40M_BLOCKS.iter().any(|&(lo, hi, _)| ch == lo || ch == hi) {
                    return Err(invalid());
                }
                let p = resolve_5g_channel_plan(ch, bw_mhz)?;
                (p.primary_ch, p.rfdc_center_ch)
            }
            RadioBand::Ghz6 if (1..=233).contains(&ch) => {
                // A block spans bw/5 channel numbers. Accept its center as
                // shorthand for the first primary, as in the 5 GHz plan.
                let span = (bw_mhz / 5) as u8;
                let lo = 1 + (ch - 1) / span * span;
                let center = lo + span / 2 - 2;
                if (ch != center && (ch - lo) % 4 != 0) || lo + span - 4 > 233
                    || band.freq_mhz(center) - bw_mhz / 2 < 6000
                {
                    return Err(invalid());
                }
                (if ch == center { lo } else { ch }, center)
            }
            _ => return Err(invalid()),
        };
        let primary_mask = if bw_mhz == 20 { 0xf } else {
            1 << ((i16::from(primary_ch) - i16::from(center_ch) + 6) / 4)
        };
        Ok(Self { band, bw_mhz, primary_ch, center_ch, primary_mask })
    }
}

/// The two original ACS bands.
pub const fn channel_freq_mhz(ch: u8, is_2g4: bool) -> u16 {
    (if is_2g4 { RadioBand::Ghz2 } else { RadioBand::Ghz5 }).freq_mhz(ch)
}

/// Single-source 5 GHz ACS candidate primary channels aligned to `resolve_5g_channel_plan(ch, bw_mhz)`.
///
/// - Non-DFS default (`allow_dfs == false`): UNII-1 (`36, 40, 44, 48`) + UNII-3 (`149, 153, 157, 161`,
///   plus `165` for 20 MHz only). For `160 MHz` (which spans DFS `52–64`), keeps `[36]` by default.
/// - Opt-in lab/shielded-bench DFS (`allow_dfs == true`, no radar CAC): adds valid UNII-2A/2C
///   (`52..=144`) blocks, and `[36, 100]` for `160 MHz`.
pub fn acs_candidates_5g(bw_mhz: u16, allow_dfs: bool) -> Vec<u8> {
    match bw_mhz {
        20 => {
            if allow_dfs {
                vec![
                    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132,
                    136, 140, 144, 149, 153, 157, 161, 165,
                ]
            } else {
                vec![36, 40, 44, 48, 149, 153, 157, 161, 165]
            }
        }
        40 | 80 => {
            if allow_dfs {
                vec![
                    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132,
                    136, 140, 144, 149, 153, 157, 161,
                ]
            } else {
                vec![36, 40, 44, 48, 149, 153, 157, 161]
            }
        }
        160 => {
            if allow_dfs {
                vec![36, 100]
            } else {
                vec![36]
            }
        }
        _ => vec![36],
    }
}

/// Group 5 GHz ACS candidates by unique `rfdc_center_ch` so wideband (40/80/160 MHz) scans
/// tune each center block once and sense all constituent 20 MHz subchannels in parallel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Acs5gScanBlock {
    pub rfdc_center_ch: u8,
    pub bw_mhz: u16,
    pub primaries: Vec<u8>,
}

pub fn acs_5g_scan_blocks(bw_mhz: u16, allow_dfs: bool) -> Vec<Acs5gScanBlock> {
    let mut blocks: Vec<Acs5gScanBlock> = Vec::new();
    for ch in acs_candidates_5g(bw_mhz, allow_dfs) {
        if let Ok(plan) = resolve_5g_channel_plan(ch, bw_mhz) {
            if let Some(blk) = blocks
                .iter_mut()
                .find(|b| b.rfdc_center_ch == plan.rfdc_center_ch)
            {
                if !blk.primaries.contains(&plan.primary_ch) {
                    blk.primaries.push(plan.primary_ch);
                }
            } else {
                blocks.push(Acs5gScanBlock {
                    rfdc_center_ch: plan.rfdc_center_ch,
                    bw_mhz,
                    primaries: vec![plan.primary_ch],
                });
            }
        }
    }
    blocks
}

// ---------------------------------------------------------------------------
// Two-Word Unified Packet Control Descriptor (`Wifi8Ctrl`)
// ---------------------------------------------------------------------------
pub const CTRL_W0_STA_ID_EN: u32 = 1 << 31;
pub const CTRL_W1_PSDU_HI_SHIFT: u32 = 11;
pub const CTRL_W1_PSDU_HI_MASK: u32 = 0xF;
pub const CTRL_W1_STA_ID_SHIFT: u32 = 17;
pub const CTRL_W1_STA_ID_MASK: u32 = 0x7FF;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Wifi8Ctrl {
    pub word0: u32,
    pub word1: u32,
}

impl Wifi8Ctrl {
    /// Checked descriptor packing against an explicit PL ceiling (`32_768` on v10d/L1, `65_532` on v11 L0).
    #[allow(clippy::too_many_arguments)]
    pub fn try_pack_cap(
        psdu_bytes: usize,
        format: u8,
        mcs: u8,
        gi_idx: u8,
        ldpc2x: bool,
        bss_color: u8,
        include_preamble: bool,
        append_fcs: bool,
        scram_seed: u16,
        max_iter: u8,
        bw: u8,
        check_smpdu: bool,
        packet_id: u8,
        sta_id: Option<u16>,
        pl_max_psdu_bytes: usize,
    ) -> Result<Self, String> {
        let pl_cap = pl_max_psdu_bytes.clamp(MAX_NONHT_PSDU_BYTES, MAX_PL_PSDU_BYTES_64K);
        let max_for_fmt = if format == FMT_NON_HT || format == FMT_DSSS {
            MAX_NONHT_PSDU_BYTES.min(pl_cap)
        } else {
            pl_cap
        };
        if psdu_bytes < 14 || psdu_bytes > max_for_fmt {
            return Err(format!(
                "psdu_bytes {psdu_bytes} out of valid range 14..={max_for_fmt} for fmt {format}"
            ));
        }
        let len = psdu_bytes as u32;
        let mut word0 = (len & 0xFFF)
            | ((u32::from(mcs & 0x1F)) << 12)
            | ((u32::from(format & 0x7)) << 17)
            | ((ldpc2x as u32) << 20)
            | ((u32::from(gi_idx & 0x3)) << 21)
            | ((u32::from(bss_color & 0x3F)) << 23)
            | ((include_preamble as u32) << 29)
            | ((append_fcs as u32) << 30);
        let w1_14_11 = if format != FMT_NON_HT && len > 0xFFF {
            (len >> 12) & CTRL_W1_PSDU_HI_MASK
        } else {
            u32::from(max_iter & 0xF)
        };
        let mut word1 = u32::from(scram_seed & 0x7FF)
            | (w1_14_11 << CTRL_W1_PSDU_HI_SHIFT)
            | ((u32::from(bw & 0x3)) << 15)
            | ((check_smpdu as u32) << 27)
            | ((u32::from(packet_id & 0xF)) << 28);
        if let Some(aid) = sta_id {
            if (format == FMT_EHT_MU || format == FMT_UHR_MU) && (1..=2007).contains(&aid) {
                word0 |= CTRL_W0_STA_ID_EN;
                word1 = (word1 & !(CTRL_W1_STA_ID_MASK << CTRL_W1_STA_ID_SHIFT))
                    | ((u32::from(aid) & CTRL_W1_STA_ID_MASK) << CTRL_W1_STA_ID_SHIFT);
            }
        }
        Ok(Self { word0, word1 })
    }

    /// Checked descriptor packing against standard `MAX_PL_PSDU_BYTES` (`32_768 B`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_pack(
        psdu_bytes: usize,
        format: u8,
        mcs: u8,
        gi_idx: u8,
        ldpc2x: bool,
        bss_color: u8,
        include_preamble: bool,
        append_fcs: bool,
        scram_seed: u16,
        max_iter: u8,
        bw: u8,
        check_smpdu: bool,
        packet_id: u8,
        sta_id: Option<u16>,
    ) -> Result<Self, String> {
        Self::try_pack_cap(
            psdu_bytes, format, mcs, gi_idx, ldpc2x, bss_color, include_preamble, append_fcs,
            scram_seed, max_iter, bw, check_smpdu, packet_id, sta_id, MAX_PL_PSDU_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pack(
        psdu_bytes: u16,
        format: u8,
        mcs: u8,
        gi_idx: u8,
        ldpc2x: bool,
        bss_color: u8,
        include_preamble: bool,
        append_fcs: bool,
        scram_seed: u16,
        max_iter: u8,
        bw: u8,
        check_smpdu: bool,
        packet_id: u8,
        sta_id: Option<u16>,
    ) -> Self {
        Self::try_pack(
            usize::from(psdu_bytes),
            format,
            mcs,
            gi_idx,
            ldpc2x,
            bss_color,
            include_preamble,
            append_fcs,
            scram_seed,
            max_iter,
            bw,
            check_smpdu,
            packet_id,
            sta_id,
        )
        .expect("Wifi8Ctrl::pack invalid psdu_bytes")
    }

    pub const fn format(self) -> u8 {
        ((self.word0 >> 17) & 0x7) as u8
    }

    pub const fn mcs(self) -> u8 {
        ((self.word0 >> 12) & 0x1F) as u8
    }

    pub const fn gi_idx(self) -> u8 {
        ((self.word0 >> 21) & 0x3) as u8
    }

    pub const fn bw(self) -> u8 {
        ((self.word1 >> 15) & 0x3) as u8
    }

    /// Decode full 16-bit TX `psdu_bytes` (`word0[11:0] | (word1[14:11] << 12)` for non-NonHT TX
    /// descriptors where `max_iter` is 0 for `len <= 4095`).
    pub const fn psdu_bytes_tx(self) -> u16 {
        let lo = self.word0 & 0xFFF;
        if self.format() != FMT_NON_HT && self.format() != FMT_DSSS {
            let hi = (self.word1 >> CTRL_W1_PSDU_HI_SHIFT) & CTRL_W1_PSDU_HI_MASK;
            let ext = lo | (hi << 12);
            if ext <= MAX_PL_PSDU_BYTES_64K as u32 {
                ext as u16
            } else {
                lo as u16
            }
        } else {
            lo as u16
        }
    }

    pub const fn sta_id(self) -> Option<u16> {
        if (self.word0 & CTRL_W0_STA_ID_EN) != 0 {
            Some(((self.word1 >> CTRL_W1_STA_ID_SHIFT) & CTRL_W1_STA_ID_MASK) as u16)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// 32-bit `Wifi8MloMeta` & `mlo_cfg` Packing / Unpacking
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Wifi8MloMeta(pub u32);

impl Wifi8MloMeta {
    #[allow(clippy::too_many_arguments)]
    pub const fn pack(
        mlo_mode: u8,
        ll_preempt: bool,
        obss_pd_en: bool,
        subband_mask: u8,
        tx_pwr_backoff_db: u8,
        link_id: u8,
        npca_en: bool,
        bss_color: u8,
        dedup_disable: bool,
        csma_en: bool,
        csi_en: bool,
        csma_cw_exp: u8,
        standalone_dma: bool,
    ) -> Self {
        let ext = subband_mask > 0x0F;
        let mask = if subband_mask == 0 { 0x0F } else { subband_mask };
        let lo = (mask & 0xF) as u32;
        let hi = ((mask >> 4) & 0xF) as u32;
        let mut w = (mlo_mode as u32 & 0x3)
            | ((ll_preempt as u32) << 2)
            | ((obss_pd_en as u32) << 3)
            | (lo << 4)
            | ((tx_pwr_backoff_db as u32 & 0xF) << 8)
            | ((link_id as u32 & 0x3) << 12)
            | ((npca_en as u32) << 14)
            | (if csma_en { MLO_CFG_CSMA_EN } else { 0 })
            | (if csi_en { MLO_CFG_CSI_EN } else { 0 })
            | (((csma_cw_exp as u32) & 0x7) << MLO_CFG_CSMA_CW_SHIFT)
            | (((bss_color as u32) & 0x3F) << 20)
            | (if ext { (hi << 26) | (1 << 30) } else { 0 })
            | (if dedup_disable { MLO_CFG_DEDUP_DIS } else { 0 });
        if standalone_dma {
            w |= MLO_CFG_STANDALONE_DMA;
        }
        Self(w)
    }

    pub const fn mlo_mode(self) -> u8 {
        (self.0 & 0x3) as u8
    }
    pub const fn ll_preempt(self) -> bool {
        ((self.0 >> 2) & 1) != 0
    }
    pub const fn obss_pd_en(self) -> bool {
        ((self.0 >> 3) & 1) != 0
    }
    pub const fn subband_mask(self) -> u8 {
        let lo = ((self.0 >> 4) & 0xF) as u8;
        if ((self.0 >> 30) & 1) != 0 {
            let hi = ((self.0 >> 26) & 0xF) as u8;
            let raw = (hi << 4) | lo;
            if raw == 0 { 0xFF } else { raw }
        } else if lo == 0 {
            0x0F
        } else {
            lo
        }
    }
    pub const fn tx_pwr_backoff_db(self) -> u8 {
        ((self.0 >> 8) & 0xF) as u8
    }
    pub const fn link_id(self) -> u8 {
        ((self.0 >> 12) & 0x3) as u8
    }
    pub const fn standalone_dma(self) -> bool {
        (self.0 & MLO_CFG_STANDALONE_DMA) != 0
    }
    pub const fn npca_en(self) -> bool {
        ((self.0 >> 14) & 1) != 0
    }
    pub const fn csma_en(self) -> bool {
        (self.0 & MLO_CFG_CSMA_EN) != 0
    }
    pub const fn csi_en(self) -> bool {
        (self.0 & MLO_CFG_CSI_EN) != 0
    }
    pub const fn csma_cw_exp(self) -> u8 {
        ((self.0 >> MLO_CFG_CSMA_CW_SHIFT) & 0x7) as u8
    }
    /// CCA busy of 20 MHz subchannels 0 to 3 (`[19:16]`, `SUBCH_BUSY_REPORTED` bits). The radio
    /// reports no busy state for subchannels 4 to 7: `[29:26]` is the packet's own sub-band mask
    /// (`subband_mask`).
    pub const fn subch_busy(self) -> u8 {
        ((self.0 >> 16) & 0xF) as u8
    }
    pub const fn bss_color(self) -> u8 {
        ((self.0 >> 20) & 0x3F) as u8
    }
    pub const fn dedup_disable(self) -> bool {
        (self.0 & MLO_CFG_DEDUP_DIS) != 0
    }
}

// ---------------------------------------------------------------------------
// `ctrl_gpio`, `phy_status`, `mlo_status`, `pps_status`, `rx_status`, `crypto`
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
pub fn pack_ctrl_gpio(
    live_air_en: bool,
    ack_en: bool,
    blank_en: bool,
    tdd_en: bool,
    eth_100g_en: bool,
    cca_threshold_l1: u16,
    keep_abort: bool,
    hw_cts_dis: bool,
    sifs_no_pace: bool,
    sifs_us: f64,
    dedup_flush: bool,
    eth_tx_reset: bool,
) -> u32 {
    let sifs_steps = ((sifs_us.max(0.0) * 2.0).round() as u32).min(0x3F);
    let mut ctrl =
        (u32::from(cca_threshold_l1) & CTRL_CCA_L1_MASK) | ((sifs_steps << CTRL_SIFS_SHIFT) & CTRL_SIFS_MASK);
    if eth_tx_reset { ctrl |= CTRL_ETH_TX_RESET; }
    if live_air_en { ctrl |= CTRL_LIVE_AIR_EN; }
    if ack_en { ctrl |= CTRL_HW_ACK_EN; }
    if blank_en { ctrl |= CTRL_TX_BLANK_EN; }
    if tdd_en { ctrl |= CTRL_TDD_EN; }
    if eth_100g_en { ctrl |= CTRL_ETH_100G_EN; }
    if dedup_flush { ctrl |= CTRL_DEDUP_FLUSH; }
    if keep_abort { ctrl |= CTRL_KEEP_ABORT; }
    if hw_cts_dis { ctrl |= CTRL_HW_CTS_DIS; }
    if sifs_no_pace { ctrl |= CTRL_SIFS_NO_PACE; }
    ctrl
}

/// `phy_status` (`0xA004_0008`, `phy_gpio` ch2) capability & ABI revision bits (`v11+`).
pub const PHY_CAP_CRYPTO_V11: u32 = 1 << 8;
pub const PHY_CAP_FASTPATH_V11: u32 = 1 << 9;
pub const PHY_CAP_PSDU_64K: u32 = 1 << 10;
/// `wifi8_crypto` numbers QoS data from the sequence number, takes `CRYPTO_W0_NET_CFG`, and
/// reports blocked plain frames in `crypto_status[11:8]`.
pub const PHY_CAP_CRYPTO_PN_SN: u32 = 1 << 11;
/// The radio's per-MPDU mark (decrypted, MIC passed, PN accepted), defined once in the radio's
/// source: `PHY_CAP_RX_VERIFIED` (phy_status bit 16), delimiter `AMPDU_DELIM_PL_VERIFIED`, record
/// word1 `RX_REC_PL_VERIFIED` (before the capability, word1 `[23:16]` was the subchannel bitmap).
pub use crate::phy_abi::mlo::{subch_threshold, PHY_CAP_RX_VERIFIED, RX_REC_PL_VERIFIED};
/// The radio's ABI revision 2/3 words.
pub use crate::phy_abi::abi as phy2;
pub use crate::phy_abi::stream::{Wifi8RxStatus, TX_MAX_MCS_160};
pub use crate::phy_abi::sig::{ampdu_delimiter, AmpduDelim, AMPDU_DELIM_PL_VERIFIED};
/// The radio's receive mark is set only by its crypto engine, never by the busy bit that shares
/// its position (Build 2d and older set it from that bit on plaintext basic-rate frames). It
/// reads 0 on every older radio: their revision field never reached bit 15.
pub const PHY_CAP_RX_MARK_IGNORES_BUSY: u32 = 1 << 15;
pub const PHY_ABI_REV_SHIFT: u32 = 12;
pub const PHY_ABI_REV_MASK: u32 = 0x7 << PHY_ABI_REV_SHIFT;

/// `wifi8_crypto` (`0xA00B_0000` / `ETH_DIR_CRYPTO_CMD`) `v11` `word0[15:7]` flags.
pub const CRYPTO_V11_MAX_STA_SLOTS: usize = 4;
pub const CRYPTO_W0_HAS_EXT: u32 = 1 << 7;
pub const CRYPTO_W0_IS_GTK: u32 = 1 << 8;
pub const CRYPTO_W0_PMF_EN: u32 = 1 << 9;
pub const CRYPTO_W0_AMPDU_EN: u32 = 1 << 10;
pub const CRYPTO_W0_SLOT_SHIFT: u32 = 11;
pub const CRYPTO_W0_CLEAR_SLOT: u32 = 1 << 15;
/// `BYPASS` command that only sets the network protection state (`PHY_CAP_CRYPTO_PN_SN` only:
/// an older bitstream reads it as the legacy reset).
pub const CRYPTO_W0_NET_CFG: u32 = 1 << 17;
pub const CRYPTO_W0_PROTECTED_NET: u32 = 1 << 16;

/// Option C `wifi8_fastpath` in-band `0x8958` (`ETH_DIR_FASTPATH_CMD = 5` / `STAT = 6`) constants.
pub const FP_OP_RESET_ALL: u8 = 0;
/// `FP_OP_QUERY_STAT` reply header word0 bit 16: the fast path translates a protected slot's
/// uplink only with the radio's mark and only from the slot's station.
pub const FP_STAT_CAP_RX_VERIFIED: u32 = 1 << 16;
/// Reply word0 bit 18: words 0-8 (offload packets / bytes both ways, A-MPDUs, retries, Block
/// Acks, Block Ack timeouts, drops) count only the queried slot. Without it they are global, so
/// the daemon arms at most one station.
pub const FP_STAT_CAP_PER_SLOT_COUNTERS: u32 = 1 << 18;
/// Reply word0 bit 17: a SET_STA Block Ack wait field of 0 means the longest legal exchange
/// (the fast path's own definition). Without it, 0 means 2 ms and the field holds at most
/// 255 x 16 us.
pub const FP_STAT_CAP_BA_WAIT_LONGEST: u32 = 1 << 17;
pub use phy2::{
    FP_LINK1_DUP, FP_MAX_AGG_MPDUS, FP_MAX_AMPDU_BYTES, FP_MIN_AGG_BYTES, FP_STA_Q1024,
    FP_STAT_CAP_AMPDU_256, FP_STAT_CAP_LONG_AMPDU, FP_STAT_CAP_MLO_DUP, FP_STAT_CAP_Q1024_ECN,
};
pub const FP_OP_SET_STA: u8 = 1;
pub const FP_OP_SET_STA_RATE: u8 = 2;
pub const FP_OP_FLUSH_STA: u8 = 3;
pub const FP_OP_SET_FLOW: u8 = 4;
pub const FP_OP_QUERY_STAT: u8 = 5;
pub use phy2::FP_OP_SET_LINK1;
pub const FP_MAX_STA_SLOTS: usize = 2;
pub const FP_MAX_FLOWS: usize = 64;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct PhyStatusDecoded {
    pub alive: bool,
    pub crypto_v11: bool,
    pub fastpath_v11: bool,
    pub psdu_64k: bool,
    pub crypto_pn_sn: bool,
    pub rx_verified: bool,
    pub rx_mark_ignores_busy: bool,
    pub phy_abi_rev: u8,
    pub ctrl_live_air: bool,
    pub ctrl_hw_ack: bool,
    pub ctrl_tx_blank: bool,
    pub ctrl_tdd_en: bool,
    pub live_tdd: bool,
    pub tx_active: bool,
    pub blank_active: bool,
    pub hw_ack_cnt: u8,
    /// SIFS replies dropped because their packet's `rx_end` stamp was missing or expired
    /// (saturating: Link 0 at 15, Link 1 at 7); nonzero means the reply pairing bound was violated.
    pub resp_drop_l0: u8,
    pub resp_drop_l1: u8,
}

pub const fn unpack_phy_status(w: u32) -> PhyStatusDecoded {
    PhyStatusDecoded {
        alive: (w & 1) != 0,
        crypto_v11: (w & PHY_CAP_CRYPTO_V11) != 0,
        fastpath_v11: (w & PHY_CAP_FASTPATH_V11) != 0,
        psdu_64k: (w & PHY_CAP_PSDU_64K) != 0,
        crypto_pn_sn: (w & PHY_CAP_CRYPTO_PN_SN) != 0,
        rx_verified: (w & PHY_CAP_RX_VERIFIED) != 0,
        rx_mark_ignores_busy: (w & PHY_CAP_RX_MARK_IGNORES_BUSY) != 0,
        phy_abi_rev: ((w & PHY_ABI_REV_MASK) >> PHY_ABI_REV_SHIFT) as u8,
        ctrl_live_air: ((w >> 17) & 1) != 0,
        ctrl_hw_ack: ((w >> 18) & 1) != 0,
        ctrl_tx_blank: ((w >> 19) & 1) != 0,
        ctrl_tdd_en: ((w >> 20) & 1) != 0,
        live_tdd: ((w >> 21) & 1) != 0,
        tx_active: ((w >> 22) & 1) != 0,
        blank_active: ((w >> 23) & 1) != 0,
        hw_ack_cnt: ((w >> 24) & 0xFF) as u8,
        resp_drop_l0: ((w >> 1) & 0xF) as u8,
        resp_drop_l1: ((w >> 5) & 0x7) as u8,
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct MloStatusDecoded {
    pub subch_busy: u8,
    pub l1_tdd: bool,
    pub l1_tx_active: bool,
    pub l1_blank: bool,
    pub dedup_en: bool,
    pub mld_dup_cnt: u8,
    pub l1_hw_acks: u8,
    pub delivered_cnt: u8,
}

pub const fn unpack_mlo_status(w: u32) -> MloStatusDecoded {
    MloStatusDecoded {
        subch_busy: (w & 0xF) as u8,
        l1_tdd: ((w >> 4) & 1) != 0,
        l1_tx_active: ((w >> 5) & 1) != 0,
        l1_blank: ((w >> 6) & 1) != 0,
        dedup_en: ((w >> 7) & 1) != 0,
        mld_dup_cnt: ((w >> 8) & 0xFF) as u8,
        l1_hw_acks: ((w >> 16) & 0xFF) as u8,
        delivered_cnt: ((w >> 24) & 0xFF) as u8,
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub struct PpsStatusDecoded {
    pub seen: bool,
    pub lost: bool,
    pub extra_edge: bool,
    pub period_cc: u32,
    pub count: u32,
    pub freq_offset_ppm: Option<f64>,
}

pub fn unpack_pps_status(status_word: u32, count_word: u32) -> PpsStatusDecoded {
    let period_cc = (status_word >> 4) & 0x0FFF_FFFF;
    let freq_offset_ppm = if period_cc > 0 {
        Some(((period_cc as f64 - PL_CLK_HZ as f64) / PL_CLK_HZ as f64) * 1e6)
    } else {
        None
    };
    PpsStatusDecoded {
        seen: (status_word & 1) != 0,
        lost: ((status_word >> 1) & 1) != 0,
        extra_edge: ((status_word >> 2) & 1) != 0,
        period_cc,
        count: count_word,
        freq_offset_ppm,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxStatusDecoded {
    pub psdu_bytes: u16,
    pub pass_ok: bool,
    pub fcs_ok: bool,
    pub delim_ok: bool,
    pub ack_sent: bool,
    pub rate_or_iter: u8,
    pub fmt_id: u8,
    pub link_id: u8,
    pub mld_dup: bool,
}

pub const fn unpack_rx_status(w: u32) -> RxStatusDecoded {
    RxStatusDecoded {
        psdu_bytes: (w & 0xFFF) as u16,
        pass_ok: ((w >> 12) & 1) != 0,
        fcs_ok: ((w >> 13) & 1) != 0,
        delim_ok: ((w >> 14) & 1) != 0,
        ack_sent: ((w >> 15) & 1) != 0,
        rate_or_iter: Wifi8RxStatus(w as i32).max_iters(),
        fmt_id: ((w >> 24) & 0x3F) as u8,
        link_id: ((w >> 30) & 1) as u8,
        mld_dup: ((w >> 31) & 1) != 0,
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
pub struct CryptoStatusDecoded<T = u8> {
    pub tx_enc_cnt: T,
    pub rx_ok_cnt: T,
    pub rx_mic_fail_cnt: T,
    pub rx_replay_cnt: T,
    /// Plain data frames the PL blocked in a protected network (saturates at 15).
    pub tx_block_cnt: T,
}

impl CryptoStatusDecoded {
    /// Changes between actual FIFO words, with each field's wire width and saturation.
    pub(crate) fn delta_since(self, old: Self, pn_sn: bool) -> Self {
        let mic_mask = if pn_sn { 0x0f } else { 0xff };
        let delta = CryptoStatusDecoded {
            tx_enc_cnt: self.tx_enc_cnt.wrapping_sub(old.tx_enc_cnt),
            rx_ok_cnt: self.rx_ok_cnt.wrapping_sub(old.rx_ok_cnt),
            rx_replay_cnt: self.rx_replay_cnt.wrapping_sub(old.rx_replay_cnt),
            rx_mic_fail_cnt: self.rx_mic_fail_cnt.wrapping_sub(old.rx_mic_fail_cnt) & mic_mask,
            tx_block_cnt: self.tx_block_cnt.saturating_sub(old.tx_block_cnt),
        };
        // No reset bit. The saturating counter can only fall on restart. The engine
        // publishes after each frame (zero or one event per word). !HEURISTIC!: treat
        // a return to the first word as restart unless a single step explains it,
        // including a genuine 255 -> 0 (or MIC 15 -> 0) wrap.
        let events = |s: CryptoStatusDecoded| {
            u16::from(s.tx_enc_cnt) + u16::from(s.rx_ok_cnt) + u16::from(s.rx_replay_cnt)
                + u16::from(s.rx_mic_fail_cnt) + u16::from(s.tx_block_cnt)
        };
        let reset = self.tx_block_cnt < old.tx_block_cnt || (events(self) <= 1 && events(delta) > 1);
        if reset { self } else { delta }
    }
}

/// `pn_sn` (`PHY_CAP_CRYPTO_PN_SN`): `[15:12]` MIC failures, `[11:8]` blocked frames; else
/// `[15:8]` MIC failures.
pub const fn unpack_crypto_status(w: u32, pn_sn: bool) -> CryptoStatusDecoded {
    CryptoStatusDecoded {
        tx_enc_cnt: ((w >> 24) & 0xFF) as u8,
        rx_ok_cnt: ((w >> 16) & 0xFF) as u8,
        rx_mic_fail_cnt: if pn_sn { ((w >> 12) & 0xF) as u8 } else { ((w >> 8) & 0xFF) as u8 },
        rx_replay_cnt: (w & 0xFF) as u8,
        tx_block_cnt: if pn_sn { ((w >> 8) & 0xF) as u8 } else { 0 },
    }
}

/// Structured `wifi8_crypto` `v11` key command (100% backward-compatible with `v10d` when `w0[15:7] == 0`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CryptoKeyCmdV11 {
    pub cipher_id: u8,
    pub key_id: u8,
    pub reset_pn: bool,
    pub rx_strip_fcs: bool,
    pub has_ext: bool,
    pub is_gtk: bool,
    pub pmf_en: bool,
    pub ampdu_en: bool,
    pub slot_idx: u8,
    pub clear_slot: bool,
    /// `Some(p)`: a `BYPASS` command that only sets the network protection state.
    pub protected_net: Option<bool>,
    pub tx_pn: u64,
    pub peer_link0_mac: [u8; 6],
    pub peer_mld_mac: [u8; 6],
    pub ap_mld_mac: [u8; 6],
    pub peer_link1_mac: [u8; 6],
}

/// Pack `wifi8_crypto` `v11` `key_cmd` 32-bit LE words:
/// - `mode == 0` (bypass / clear): `1` word (`w0[15]=clear_slot` clears only `slot_idx`;
///   `w0[8]=is_gtk` clears GTK; `w0[15:7]==0` resets all slots cleanly like `v10d`).
/// - `mode == 1` (CCMP-128): `7` words (`!has_ext`) or `13` words (`has_ext`, +6 MAC extension words).
/// - `mode == 2` (GCMP-256): `11` words (`!has_ext`) or `17` words (`has_ext`, +6 MAC extension words).
pub fn pack_crypto_key_cmd_v11(cmd: &CryptoKeyCmdV11, tk: &[u8]) -> Vec<u32> {
    assert!(cmd.cipher_id <= CRYPTO_MODE_GCMP256);
    assert!(cmd.key_id <= 3);
    assert!(cmd.slot_idx < 16);
    let emit_ext = cmd.has_ext && cmd.cipher_id != CRYPTO_MODE_BYPASS;
    let w0 = u32::from(cmd.cipher_id & 0x7)
        | (u32::from(cmd.key_id & 0x3) << 3)
        | ((cmd.reset_pn as u32) << 5)
        | ((cmd.rx_strip_fcs as u32) << 6)
        | ((emit_ext as u32) << 7)
        | ((cmd.is_gtk as u32) << 8)
        | ((cmd.pmf_en as u32) << 9)
        | ((cmd.ampdu_en as u32) << 10)
        | (u32::from(cmd.slot_idx & 0xF) << CRYPTO_W0_SLOT_SHIFT)
        | ((cmd.clear_slot as u32) << 15)
        | cmd.protected_net.map_or(0, |p| CRYPTO_W0_NET_CFG | if p { CRYPTO_W0_PROTECTED_NET } else { 0 });
    assert!(cmd.protected_net.is_none() || cmd.cipher_id == CRYPTO_MODE_BYPASS);
    if cmd.cipher_id == CRYPTO_MODE_BYPASS {
        return vec![w0];
    }
    let exp_len = if cmd.cipher_id == CRYPTO_MODE_CCMP128 { 16 } else { 32 };
    assert_eq!(tk.len(), exp_len, "unexpected TK length for cipher {}", cmd.cipher_id);
    let mut words = Vec::with_capacity(3 + exp_len / 4 + if emit_ext { 6 } else { 0 });
    words.push(w0);
    for chunk in tk.chunks_exact(4) {
        words.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    words.push((cmd.tx_pn & 0xFFFF_FFFF) as u32);
    words.push(((cmd.tx_pn >> 32) & 0xFFFF) as u32);
    if emit_ext {
        let l0 = cmd.peer_link0_mac;
        let mld = cmd.peer_mld_mac;
        let ap = cmd.ap_mld_mac;
        let l1 = cmd.peer_link1_mac;
        words.push(u32::from_le_bytes([l0[0], l0[1], l0[2], l0[3]]));
        words.push(u32::from_le_bytes([l0[4], l0[5], mld[0], mld[1]]));
        words.push(u32::from_le_bytes([mld[2], mld[3], mld[4], mld[5]]));
        words.push(u32::from_le_bytes([ap[0], ap[1], ap[2], ap[3]]));
        words.push(u32::from_le_bytes([ap[4], ap[5], l1[0], l1[1]]));
        words.push(u32::from_le_bytes([l1[2], l1[3], l1[4], l1[5]]));
    }
    words
}

/// Unpack `wifi8_crypto` `v10d`/`v11` `key_cmd` words back into `(CryptoKeyCmdV11, tk)`.
pub fn unpack_crypto_key_cmd_v11(words: &[u32]) -> Result<(CryptoKeyCmdV11, Vec<u8>), String> {
    let Some(&w0) = words.first() else {
        return Err("empty crypto key_cmd".into());
    };
    let cipher_id = (w0 & 0x7) as u8;
    let mut cmd = CryptoKeyCmdV11 {
        cipher_id,
        key_id: ((w0 >> 3) & 0x3) as u8,
        reset_pn: ((w0 >> 5) & 1) != 0,
        rx_strip_fcs: ((w0 >> 6) & 1) != 0,
        has_ext: (w0 & CRYPTO_W0_HAS_EXT) != 0,
        is_gtk: (w0 & CRYPTO_W0_IS_GTK) != 0,
        pmf_en: (w0 & CRYPTO_W0_PMF_EN) != 0,
        ampdu_en: (w0 & CRYPTO_W0_AMPDU_EN) != 0,
        slot_idx: ((w0 >> CRYPTO_W0_SLOT_SHIFT) & 0xF) as u8,
        clear_slot: (w0 & CRYPTO_W0_CLEAR_SLOT) != 0,
        ..Default::default()
    };
    if cipher_id == CRYPTO_MODE_BYPASS {
        return Ok((cmd, Vec::new()));
    }
    let tk_words = match cipher_id {
        CRYPTO_MODE_CCMP128 => 4usize,
        CRYPTO_MODE_GCMP256 => 8usize,
        _ => return Err(format!("invalid cipher_id {cipher_id}")),
    };
    let need = 1 + tk_words + 2 + if cmd.has_ext { 6 } else { 0 };
    if words.len() != need {
        return Err(format!("crypto key_cmd len {} != expected {need}", words.len()));
    }
    let mut tk = Vec::with_capacity(tk_words * 4);
    for &w in &words[1..1 + tk_words] {
        tk.extend_from_slice(&w.to_le_bytes());
    }
    let pn_lo = u64::from(words[1 + tk_words]);
    let pn_hi = u64::from(words[2 + tk_words] & 0xFFFF);
    cmd.tx_pn = pn_lo | (pn_hi << 32);
    if cmd.has_ext {
        let e = &words[3 + tk_words..];
        let b0 = e[0].to_le_bytes();
        let b1 = e[1].to_le_bytes();
        let b2 = e[2].to_le_bytes();
        let b3 = e[3].to_le_bytes();
        let b4 = e[4].to_le_bytes();
        let b5 = e[5].to_le_bytes();
        cmd.peer_link0_mac = [b0[0], b0[1], b0[2], b0[3], b1[0], b1[1]];
        cmd.peer_mld_mac = [b1[2], b1[3], b2[0], b2[1], b2[2], b2[3]];
        cmd.ap_mld_mac = [b3[0], b3[1], b3[2], b3[3], b4[0], b4[1]];
        cmd.peer_link1_mac = [b4[2], b4[3], b5[0], b5[1], b5[2], b5[3]];
    }
    Ok((cmd, tk))
}

/// Pack legacy `v10d` `wifi8_crypto` `key_cmd` 32-bit words (`1`, `7`, or `11` LE u32 words, `w0[15:7] == 0`).
pub fn pack_crypto_key_cmd(
    cipher_id: u8,
    key_id: u8,
    tk: &[u8],
    tx_pn: u64,
    reset_pn: bool,
    rx_strip_fcs: bool,
) -> Vec<u32> {
    pack_crypto_key_cmd_v11(
        &CryptoKeyCmdV11 {
            cipher_id,
            key_id,
            reset_pn,
            rx_strip_fcs,
            tx_pn,
            ..Default::default()
        },
        tk,
    )
}

// ---------------------------------------------------------------------------
// Option C `wifi8_fastpath` In-Band `0x8958` Control & Telemetry Codecs (`v11`)
// ---------------------------------------------------------------------------
#[inline]
pub const fn fp_cmd_word0(op: u8, sta_slot: u8, clear_hit_bitmap: bool) -> u32 {
    (op as u32) | (((sta_slot as u32) & 0x3) << 8) | ((clear_hit_bitmap as u32) << 10)
}

/// The header-word fields of an A-MPDU's caps (SET_STA, SET_STA_RATE): the top bits of its bytes and MPDUs, and
/// the narrowed width's bytes.
const fn fp_agg_word0(max_agg_bytes: u32, max_agg_mpdus: u16, narrow_agg_bytes: u16) -> u32 {
    (max_agg_bytes >> 16 << phy2::FP_CMD_AGG_TOP_SHIFT)
        | ((max_agg_mpdus as u32) >> 8 << phy2::FP_CMD_MPDUS_TOP_SHIFT)
        | ((narrow_agg_bytes as u32) << phy2::FP_CMD_NARROW_SHIFT)
}

const fn fp_agg_fields(word0: u32, bytes: u32, mpdus: u32) -> (u32, u16, u16) {
    (
        (bytes & 0xFFFF) | (word0 >> phy2::FP_CMD_AGG_TOP_SHIFT & 7) << 16,
        ((mpdus & 0xFF) | (word0 >> phy2::FP_CMD_MPDUS_TOP_SHIFT & 1) << 8) as u16,
        (word0 >> phy2::FP_CMD_NARROW_SHIFT) as u16,
    )
}

#[inline]
pub const fn fp_flow_word0(flow_idx: u8) -> u32 {
    (FP_OP_SET_FLOW as u32) | (((flow_idx as u32) & 0x7F) << 9)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FpSetStaCmd {
    pub sta_slot: u8,
    pub enable: bool,
    pub reset_sn: bool,
    pub link_id: u8,
    pub tid: u8,
    pub ba_start_sn: u16,
    pub max_retries: u8,
    pub max_agg_mpdus: u16,
    pub max_agg_bytes: u32,
    /// The cap for a PPDU refused at a narrowed width (0: `max_agg_bytes`; `FP_STAT_CAP_LONG_AMPDU` only).
    pub narrow_agg_bytes: u16,
    /// The peer agreed to a Block Ack window of 256 (`FP_STAT_CAP_LONG_AMPDU` fast paths only).
    pub ba_win_256: bool,
    pub agg_wait_us: u8,
    pub ba_timeout_us_div16: u8,
    pub tx_word0_tmpl: u32,
    pub tx_word1_tmpl: u32,
    pub mlo_meta_tmpl: u32,
    pub sta_link_mac: [u8; 6],
    pub ap_link_mac: [u8; 6],
    pub wan_mac: [u8; 6],
    pub gw_mac: [u8; 6],
    pub ap_wan_ipv4: [u8; 4],
    pub dur_id: u16,
    pub bar_rate_idx: u8,
    /// The station's network is protected: the PL translates its uplink only with the radio's
    /// mark (`FP_STAT_CAP_RX_VERIFIED` fast paths only).
    pub protected: bool,
    /// Shared 1,024-slot URAM ring mode (`FP_STA_Q1024`, single active STA, `FP_STAT_CAP_Q1024_ECN` only).
    pub q1024: bool,
}

impl FpSetStaCmd {
    /// Rev 3 uses exactly the SET_STA prefix, with no sequence reset or station-wide fields.
    /// When `dup` is true, sets [`FP_LINK1_DUP`] (bit 1) for zero-CPU PL UHR-DUP duplication.
    pub fn link1_words(&self, dup: bool) -> [u32; 8] {
        let mut words: [u32; 8] = self.pack().1[..8].try_into().unwrap();
        words[0] = (words[0] & 1) | if dup && (words[0] & 1) != 0 { FP_LINK1_DUP } else { 0 };
        words[1] &= 0xff00_ffff;
        words
    }

    pub fn rate(&self) -> FpSetStaRateCmd {
        FpSetStaRateCmd {
            sta_slot: self.sta_slot,
            tx_word0_tmpl: self.tx_word0_tmpl,
            tx_word1_tmpl: self.tx_word1_tmpl,
            mlo_meta_tmpl: self.mlo_meta_tmpl,
            max_agg_bytes: self.max_agg_bytes,
            narrow_agg_bytes: self.narrow_agg_bytes,
            max_agg_mpdus: self.max_agg_mpdus,
            agg_wait_us: self.agg_wait_us,
        }
    }

    pub fn pack(&self) -> (u32, [u32; 14]) {
        assert!(usize::from(self.sta_slot) < FP_MAX_STA_SLOTS);
        let mpdus = self.max_agg_mpdus.clamp(1, FP_MAX_AGG_MPDUS as u16);
        let word0 = fp_cmd_word0(FP_OP_SET_STA, self.sta_slot, false) | fp_agg_word0(self.max_agg_bytes, mpdus, self.narrow_agg_bytes);
        let w0 = (self.enable as u32)
            | ((self.reset_sn as u32) << 1)
            | (u32::from(self.link_id & 0x1) << 2)
            | if self.ba_win_256 { phy2::FP_STA_BA256 } else { 0 }
            | (u32::from(self.tid & 0xF) << 4)
            | (u32::from(self.ba_start_sn & 0xFFF) << 8)
            | (u32::from(self.max_retries.clamp(1, 15)) << 20)
            | (u32::from(mpdus & 0xFF) << 24);
        let w1 = (self.max_agg_bytes & 0xFFFF)
            | (u32::from(self.agg_wait_us) << 16)
            | (u32::from(self.ba_timeout_us_div16) << 24);
        let s = self.sta_link_mac;
        let a = self.ap_link_mac;
        let wm = self.wan_mac;
        let gm = self.gw_mac;
        let words = [
            w0,
            w1,
            self.tx_word0_tmpl,
            self.tx_word1_tmpl,
            self.mlo_meta_tmpl,
            u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            u32::from_le_bytes([s[4], s[5], a[0], a[1]]),
            u32::from_le_bytes([a[2], a[3], a[4], a[5]]),
            u32::from_le_bytes([wm[0], wm[1], wm[2], wm[3]]),
            u32::from_le_bytes([wm[4], wm[5], gm[0], gm[1]]),
            u32::from_le_bytes([gm[2], gm[3], gm[4], gm[5]]),
            u32::from_be_bytes(self.ap_wan_ipv4),
            u32::from(self.dur_id) | (u32::from(self.bar_rate_idx & 0xF) << 16),
            (self.protected as u32) | if self.q1024 { FP_STA_Q1024 } else { 0 },
        ];
        (word0, words)
    }

    pub fn unpack(word0: u32, w: &[u32]) -> Result<Self, String> {
        if (word0 & 0xFF) as u8 != FP_OP_SET_STA || w.len() != 14 {
            return Err("invalid FP_OP_SET_STA packet".into());
        }
        let s0 = w[5].to_le_bytes();
        let sa = w[6].to_le_bytes();
        let a1 = w[7].to_le_bytes();
        let wm0 = w[8].to_le_bytes();
        let wg = w[9].to_le_bytes();
        let g1 = w[10].to_le_bytes();
        let (max_agg_bytes, max_agg_mpdus, narrow_agg_bytes) = fp_agg_fields(word0, w[1], w[0] >> 24);
        Ok(Self {
            sta_slot: ((word0 >> 8) & 0x3) as u8,
            enable: (w[0] & 1) != 0,
            reset_sn: ((w[0] >> 1) & 1) != 0,
            link_id: ((w[0] >> 2) & 0x1) as u8,
            ba_win_256: w[0] & phy2::FP_STA_BA256 != 0,
            tid: ((w[0] >> 4) & 0xF) as u8,
            ba_start_sn: ((w[0] >> 8) & 0xFFF) as u16,
            max_retries: ((w[0] >> 20) & 0xF) as u8,
            max_agg_mpdus,
            max_agg_bytes,
            narrow_agg_bytes,
            agg_wait_us: ((w[1] >> 16) & 0xFF) as u8,
            ba_timeout_us_div16: ((w[1] >> 24) & 0xFF) as u8,
            tx_word0_tmpl: w[2],
            tx_word1_tmpl: w[3],
            mlo_meta_tmpl: w[4],
            sta_link_mac: [s0[0], s0[1], s0[2], s0[3], sa[0], sa[1]],
            ap_link_mac: [sa[2], sa[3], a1[0], a1[1], a1[2], a1[3]],
            wan_mac: [wm0[0], wm0[1], wm0[2], wm0[3], wg[0], wg[1]],
            gw_mac: [wg[2], wg[3], g1[0], g1[1], g1[2], g1[3]],
            ap_wan_ipv4: w[11].to_be_bytes(),
            dur_id: (w[12] & 0xFFFF) as u16,
            bar_rate_idx: ((w[12] >> 16) & 0xF) as u8,
            protected: (w[13] & 1) != 0,
            q1024: (w[13] & FP_STA_Q1024) != 0,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FpSetStaRateCmd {
    pub sta_slot: u8,
    pub tx_word0_tmpl: u32,
    pub tx_word1_tmpl: u32,
    pub mlo_meta_tmpl: u32,
    pub max_agg_bytes: u32,
    /// As in [`FpSetStaCmd`].
    pub narrow_agg_bytes: u16,
    pub max_agg_mpdus: u16,
    pub agg_wait_us: u8,
}

impl FpSetStaRateCmd {
    pub fn ctrl(self) -> Wifi8Ctrl {
        Wifi8Ctrl { word0: self.tx_word0_tmpl, word1: self.tx_word1_tmpl }
    }

    pub fn pack(&self) -> (u32, [u32; 4]) {
        assert!(usize::from(self.sta_slot) < FP_MAX_STA_SLOTS);
        let mpdus = self.max_agg_mpdus.clamp(1, FP_MAX_AGG_MPDUS as u16);
        let word0 = fp_cmd_word0(FP_OP_SET_STA_RATE, self.sta_slot, false) | fp_agg_word0(self.max_agg_bytes, mpdus, self.narrow_agg_bytes);
        let w3 = (self.max_agg_bytes & 0xFFFF)
            | (u32::from(mpdus & 0xFF) << 16)
            | (u32::from(self.agg_wait_us) << 24);
        (word0, [self.tx_word0_tmpl, self.tx_word1_tmpl, self.mlo_meta_tmpl, w3])
    }

    pub fn unpack(word0: u32, w: &[u32]) -> Result<Self, String> {
        if (word0 & 0xFF) as u8 != FP_OP_SET_STA_RATE || w.len() != 4 {
            return Err("invalid FP_OP_SET_STA_RATE packet".into());
        }
        let (max_agg_bytes, max_agg_mpdus, narrow_agg_bytes) = fp_agg_fields(word0, w[3], w[3] >> 16);
        Ok(Self {
            sta_slot: ((word0 >> 8) & 0x3) as u8,
            tx_word0_tmpl: w[0],
            tx_word1_tmpl: w[1],
            mlo_meta_tmpl: w[2],
            max_agg_bytes,
            narrow_agg_bytes,
            max_agg_mpdus,
            agg_wait_us: ((w[3] >> 24) & 0xFF) as u8,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FpSetFlowCmd {
    pub flow_idx: u8,
    pub proto: u8,
    pub sta_slot: u8,
    pub valid: bool,
    pub lan_ip: [u8; 4],
    pub wan_ip: [u8; 4],
    pub rem_ip: [u8; 4],
    pub lan_port: u16,
    pub wan_port: u16,
    pub rem_port: u16,
}

impl FpSetFlowCmd {
    pub fn pack(&self) -> (u32, [u32; 6]) {
        assert!(usize::from(self.flow_idx) < FP_MAX_FLOWS);
        let word0 = fp_flow_word0(self.flow_idx);
        let w0 = u32::from(self.proto)
            | (u32::from(self.sta_slot & 0x3) << 8)
            | ((self.valid as u32) << 16);
        let words = [
            w0,
            u32::from_be_bytes(self.lan_ip),
            u32::from_be_bytes(self.wan_ip),
            u32::from_be_bytes(self.rem_ip),
            u32::from(self.lan_port) | (u32::from(self.wan_port) << 16),
            u32::from(self.rem_port),
        ];
        (word0, words)
    }

    pub fn unpack(word0: u32, w: &[u32]) -> Result<Self, String> {
        if (word0 & 0xFF) as u8 != FP_OP_SET_FLOW || w.len() != 6 {
            return Err("invalid FP_OP_SET_FLOW packet".into());
        }
        Ok(Self {
            flow_idx: ((word0 >> 9) & 0x7F) as u8,
            proto: (w[0] & 0xFF) as u8,
            sta_slot: ((w[0] >> 8) & 0x3) as u8,
            valid: ((w[0] >> 16) & 1) != 0,
            lan_ip: w[1].to_be_bytes(),
            wan_ip: w[2].to_be_bytes(),
            rem_ip: w[3].to_be_bytes(),
            lan_port: (w[4] & 0xFFFF) as u16,
            wan_port: ((w[4] >> 16) & 0xFFFF) as u16,
            rem_port: (w[5] & 0xFFFF) as u16,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
pub struct FpStatReply {
    /// `FP_STAT_CAP_RX_VERIFIED`: the fast path honors `FpSetStaCmd::protected`.
    pub cap_rx_verified: bool,
    /// `FP_STAT_CAP_PER_SLOT_COUNTERS`.
    pub cap_per_slot_counters: bool,
    /// `FP_STAT_CAP_BA_WAIT_LONGEST`.
    pub cap_ba_wait_longest: bool,
    /// `FP_STAT_CAP_LONG_AMPDU`.
    pub cap_long_ampdu: bool,
    /// `FP_STAT_CAP_AMPDU_256`.
    pub cap_ampdu_256: bool,
    /// `FP_STAT_CAP_MLO_DUP`: `FP_OP_SET_LINK1` honors [`FP_LINK1_DUP`] (PL UHR-DUP).
    pub cap_mlo_dup: bool,
    /// `FP_STAT_CAP_Q1024_ECN`: PL supports [`FP_STA_Q1024`] 1,024-slot shared ring and ECN CE marking.
    pub cap_q1024_ecn: bool,
    pub sta_slot: u8,
    pub sta_en: bool,
    pub flushed: bool,
    /// Rev 3: links with a matching BA since the previous snapshot.
    pub ba_links: u8,
    pub dl_offload_pkts: u32,
    pub dl_offload_bytes: u32,
    pub ul_offload_pkts: u32,
    pub ul_offload_bytes: u32,
    pub dl_ampdu_tx_cnt: u32,
    pub dl_mpdu_retx_cnt: u32,
    pub dl_ba_rx_cnt: u32,
    pub dl_ba_timeout_cnt: u32,
    pub dl_drop_cnt: u32,
    pub dl_punt_cnt: u32,
    pub ul_punt_cnt: u32,
    pub next_sn: u16,
    pub win_start: u16,
    pub flow_hit_bitmap: u64,
}

impl FpStatReply {
    /// MPDUs queued or sent and not acknowledged yet.
    pub fn outstanding(&self) -> u16 {
        self.next_sn.wrapping_sub(self.win_start) & 0xFFF
    }

    pub fn pack(&self) -> (u32, [u32; 14]) {
        let word0 = (self.sta_en as u32)
            | ((self.flushed as u32) << 1)
            | (u32::from(self.ba_links & 3) << 2)
            | (u32::from(self.sta_slot & 0x3) << 8)
            | if self.cap_rx_verified { FP_STAT_CAP_RX_VERIFIED } else { 0 }
            | if self.cap_per_slot_counters { FP_STAT_CAP_PER_SLOT_COUNTERS } else { 0 }
            | if self.cap_ba_wait_longest { FP_STAT_CAP_BA_WAIT_LONGEST } else { 0 }
            | if self.cap_long_ampdu { FP_STAT_CAP_LONG_AMPDU } else { 0 }
            | if self.cap_ampdu_256 { FP_STAT_CAP_AMPDU_256 } else { 0 }
            | if self.cap_mlo_dup { FP_STAT_CAP_MLO_DUP } else { 0 }
            | if self.cap_q1024_ecn { FP_STAT_CAP_Q1024_ECN } else { 0 };
        let w11 = u32::from(self.next_sn & 0xFFF) | (u32::from(self.win_start & 0xFFF) << 12);
        let words = [
            self.dl_offload_pkts,
            self.dl_offload_bytes,
            self.ul_offload_pkts,
            self.ul_offload_bytes,
            self.dl_ampdu_tx_cnt,
            self.dl_mpdu_retx_cnt,
            self.dl_ba_rx_cnt,
            self.dl_ba_timeout_cnt,
            self.dl_drop_cnt,
            self.dl_punt_cnt,
            self.ul_punt_cnt,
            w11,
            (self.flow_hit_bitmap & 0xFFFF_FFFF) as u32,
            (self.flow_hit_bitmap >> 32) as u32,
        ];
        (word0, words)
    }

    pub fn parse(word0: u32, payload: &[u8]) -> Option<Self> {
        if payload.len() < 56 {
            return None;
        }
        let mut w = [0u32; 14];
        for (i, slot) in w.iter_mut().enumerate() {
            let o = i * 4;
            *slot = u32::from_le_bytes([payload[o], payload[o + 1], payload[o + 2], payload[o + 3]]);
        }
        Some(Self {
            cap_rx_verified: (word0 & FP_STAT_CAP_RX_VERIFIED) != 0,
            cap_per_slot_counters: (word0 & FP_STAT_CAP_PER_SLOT_COUNTERS) != 0,
            cap_ba_wait_longest: (word0 & FP_STAT_CAP_BA_WAIT_LONGEST) != 0,
            cap_long_ampdu: (word0 & FP_STAT_CAP_LONG_AMPDU) != 0,
            cap_ampdu_256: (word0 & FP_STAT_CAP_AMPDU_256) != 0,
            cap_mlo_dup: (word0 & FP_STAT_CAP_MLO_DUP) != 0,
            cap_q1024_ecn: (word0 & FP_STAT_CAP_Q1024_ECN) != 0,
            sta_slot: ((word0 >> 8) & 0x3) as u8,
            sta_en: (word0 & 1) != 0,
            flushed: ((word0 >> 1) & 1) != 0,
            ba_links: ((word0 >> 2) & 3) as u8,
            dl_offload_pkts: w[0],
            dl_offload_bytes: w[1],
            ul_offload_pkts: w[2],
            ul_offload_bytes: w[3],
            dl_ampdu_tx_cnt: w[4],
            dl_mpdu_retx_cnt: w[5],
            dl_ba_rx_cnt: w[6],
            dl_ba_timeout_cnt: w[7],
            dl_drop_cnt: w[8],
            dl_punt_cnt: w[9],
            ul_punt_cnt: w[10],
            next_sn: (w[11] & 0xFFF) as u16,
            win_start: ((w[11] >> 12) & 0xFFF) as u16,
            flow_hit_bitmap: u64::from(w[12]) | (u64::from(w[13]) << 32),
        })
    }
}

// ---------------------------------------------------------------------------
// 32-Byte `EtherType 0x8958` Fronthaul / `ps_dma` Wire Header
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthMloHeader {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub version: u8,
    pub direction: u8,
    pub link_id: u8,
    pub word0: u32,
    pub word1: u32,
    pub mlo_meta: u32,
    pub payload_len: u16,
    pub frame_seq: u16,
}

impl EthMloHeader {
    pub fn pack(&self, out: &mut [u8; ETH_MLO_HDR_BYTES]) {
        out[0..6].copy_from_slice(&self.dst_mac);
        out[6..12].copy_from_slice(&self.src_mac);
        out[12..14].copy_from_slice(&ETH_TYPE_WIFI8_MLO.to_be_bytes());
        out[14] = (self.version & 0x0F) | ((self.direction & 0x0F) << 4);
        out[15] = self.link_id;
        out[16..20].copy_from_slice(&self.word0.to_le_bytes());
        out[20..24].copy_from_slice(&self.word1.to_le_bytes());
        out[24..28].copy_from_slice(&self.mlo_meta.to_le_bytes());
        out[28..30].copy_from_slice(&self.payload_len.to_le_bytes());
        out[30..32].copy_from_slice(&self.frame_seq.to_le_bytes());
    }

    /// Pack 32-byte `0x8958` header + `payload` (zero-padded to >= 64 B) directly into `dst`
    /// without intermediate heap allocation.
    pub fn pack_frame_into(&self, payload: &[u8], dst: &mut [u8]) -> Result<usize, String> {
        let mut h = *self;
        h.payload_len = u16::try_from(payload.len())
            .map_err(|_| format!("0x8958 payload {} B exceeds u16::MAX", payload.len()))?;
        let total = (ETH_MLO_HDR_BYTES + payload.len()).max(64);
        if total > dst.len() {
            return Err(format!("0x8958 frame {} B exceeds {} B DMA buffer", total, dst.len()));
        }
        let mut hdr_bytes = [0u8; ETH_MLO_HDR_BYTES];
        h.pack(&mut hdr_bytes);
        dst[..ETH_MLO_HDR_BYTES].copy_from_slice(&hdr_bytes);
        let pay_end = ETH_MLO_HDR_BYTES + payload.len();
        dst[ETH_MLO_HDR_BYTES..pay_end].copy_from_slice(payload);
        if total > pay_end {
            dst[pay_end..total].fill(0);
        }
        Ok(total)
    }

    pub fn pack_frame(&self, payload: &[u8]) -> Vec<u8> {
        let total = (ETH_MLO_HDR_BYTES + payload.len()).max(64);
        let mut out = vec![0u8; total];
        let _ = self.pack_frame_into(payload, &mut out);
        out
    }

    pub fn parse(frame: &[u8]) -> Option<(Self, &[u8])> {
        if frame.len() < ETH_MLO_HDR_BYTES {
            return None;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype != ETH_TYPE_WIFI8_MLO {
            return None;
        }
        let ver_dir = frame[14];
        let version = ver_dir & 0x0F;
        if version != ETH_MLO_VERSION {
            return None;
        }
        let payload_len = u16::from_le_bytes([frame[28], frame[29]]);
        let end = ETH_MLO_HDR_BYTES + payload_len as usize;
        if end > frame.len() {
            return None;
        }
        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&frame[0..6]);
        src_mac.copy_from_slice(&frame[6..12]);
        let hdr = Self {
            dst_mac,
            src_mac,
            version,
            direction: (ver_dir >> 4) & 0x0F,
            link_id: frame[15],
            word0: u32::from_le_bytes([frame[16], frame[17], frame[18], frame[19]]),
            word1: u32::from_le_bytes([frame[20], frame[21], frame[22], frame[23]]),
            mlo_meta: u32::from_le_bytes([frame[24], frame[25], frame[26], frame[27]]),
            payload_len,
            frame_seq: u16::from_le_bytes([frame[30], frame[31]]),
        };
        Some((hdr, &frame[ETH_MLO_HDR_BYTES..end]))
    }
}

// ---------------------------------------------------------------------------
// 16-Byte `CsiHeader`, Decoded `CsiFrame`, & Binary `.sxc` (`SXC1`) Codec
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CsiHeader {
    pub timestamp_lo: u32,
    pub timestamp_hi: u32,
    pub cfo_raw: i32,
    pub sco_raw: i16,
    pub rssi_energy: u16,
}

impl CsiHeader {
    pub fn to_le_bytes(&self) -> [u8; CSI_HDR_BYTES] {
        let mut b = [0u8; CSI_HDR_BYTES];
        b[0..4].copy_from_slice(&self.timestamp_lo.to_le_bytes());
        b[4..8].copy_from_slice(&self.timestamp_hi.to_le_bytes());
        b[8..12].copy_from_slice(&self.cfo_raw.to_le_bytes());
        b[12..14].copy_from_slice(&self.sco_raw.to_le_bytes());
        b[14..16].copy_from_slice(&self.rssi_energy.to_le_bytes());
        b
    }

    pub fn from_le_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < CSI_HDR_BYTES {
            return None;
        }
        Some(Self {
            timestamp_lo: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            timestamp_hi: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            cfo_raw: i32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            sco_raw: i16::from_le_bytes([b[12], b[13]]),
            rssi_energy: u16::from_le_bytes([b[14], b[15]]),
        })
    }

    pub const fn timestamp_ticks(&self) -> u64 {
        ((self.timestamp_hi as u64) << 32) | (self.timestamp_lo as u64)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CsiFrame {
    pub seq: u16,
    pub wall_ts: f64,
    pub link_id: u8,
    pub rx_status: u32,
    pub timestamp_ticks: u64,
    pub timestamp_ns: u64,
    pub cfo_raw: i32,
    pub cfo_hz: f64,
    pub sco_raw: i16,
    /// Pilot phase slope in cycles per subcarrier (`sco_raw * 2^-20`, signed Q20).
    pub sco_cycles_per_tone: f64,
    /// Pilot phase slope in degrees per subcarrier (`sco_raw * 360 * 2^-20`).
    pub sco_deg_per_tone: f64,
    pub rssi_energy: u16,
    pub n_tones: u16,
    pub fmt: u8,
    pub fmt_name: String,
    pub bw: u8,
    pub bw_mhz: u16,
    pub mcs: u8,
    pub subch_busy: u8,
    pub bss_color: u8,
    pub re: Vec<i16>,
    pub im: Vec<i16>,
    pub mag_db: Vec<f64>,
    pub phase_rad: Vec<f64>,
}

pub fn wall_time_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[allow(clippy::too_many_arguments)]
pub fn pack_csi_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    link_id: u8,
    h_re: &[i16],
    h_im: &[i16],
    timestamp_ticks: u64,
    cfo_raw: i32,
    sco_raw: i16,
    rssi_energy: u16,
    rx_status: u32,
    fmt: u8,
    bw: u8,
    mcs: u8,
    mlo_meta: u32,
    seq: u16,
) -> Vec<u8> {
    assert_eq!(h_re.len(), h_im.len());
    let n_tones = h_re.len() as u16;
    let word1 = u32::from(n_tones)
        | (u32::from(fmt & 0x7) << 16)
        | (u32::from(bw & 0x3) << 19)
        | (u32::from(mcs & 0x1F) << 21);
    let csi_hdr = CsiHeader {
        timestamp_lo: (timestamp_ticks & 0xFFFF_FFFF) as u32,
        timestamp_hi: ((timestamp_ticks >> 32) & 0xFFFF_FFFF) as u32,
        cfo_raw,
        sco_raw,
        rssi_energy,
    };
    let mut payload = Vec::with_capacity(CSI_HDR_BYTES + 4 * h_re.len());
    payload.extend_from_slice(&csi_hdr.to_le_bytes());
    for (&r, &q) in h_re.iter().zip(h_im.iter()) {
        payload.extend_from_slice(&r.to_le_bytes());
        payload.extend_from_slice(&q.to_le_bytes());
    }
    let eth_hdr = EthMloHeader {
        dst_mac,
        src_mac,
        version: ETH_MLO_VERSION,
        direction: ETH_DIR_CSI,
        link_id: link_id & 1,
        word0: rx_status,
        word1,
        mlo_meta,
        payload_len: payload.len() as u16,
        frame_seq: seq,
    };
    eth_hdr.pack_frame(&payload)
}

pub fn parse_csi_frame(hdr: &EthMloHeader, payload: &[u8]) -> Option<CsiFrame> {
    if hdr.direction != ETH_DIR_CSI {
        return None;
    }
    let n_tones = (hdr.word1 & 0xFFFF) as usize;
    let fmt = ((hdr.word1 >> 16) & 0x7) as u8;
    let bw = ((hdr.word1 >> 19) & 0x3) as u8;
    let mcs = ((hdr.word1 >> 21) & 0x1F) as u8;
    let need = CSI_HDR_BYTES + 4 * n_tones;
    if payload.len() < need {
        return None;
    }
    let csi_hdr = CsiHeader::from_le_bytes(payload)?;
    let ts_ticks = csi_hdr.timestamp_ticks();
    let link_id = hdr.link_id & 1;
    let cfo_hz = cfo_raw_to_hz(csi_hdr.cfo_raw);
    let sco_cycles_per_tone = sco_raw_to_cycles_per_tone(csi_hdr.sco_raw);
    let sco_deg_per_tone = sco_raw_to_deg_per_tone(csi_hdr.sco_raw);
    let meta = Wifi8MloMeta(hdr.mlo_meta);
    let mut re = Vec::with_capacity(n_tones);
    let mut im = Vec::with_capacity(n_tones);
    let mut mag_db = Vec::with_capacity(n_tones);
    let mut phase_rad = Vec::with_capacity(n_tones);
    for i in 0..n_tones {
        let off = CSI_HDR_BYTES + 4 * i;
        let r = i16::from_le_bytes([payload[off], payload[off + 1]]);
        let q = i16::from_le_bytes([payload[off + 2], payload[off + 3]]);
        re.push(r);
        im.push(q);
        let pwr = ((r as f64) * (r as f64) + (q as f64) * (q as f64)).max(1.0);
        mag_db.push((10.0 * pwr.log10() * 100.0).round() / 100.0);
        phase_rad.push(((q as f64).atan2(r as f64) * 10000.0).round() / 10000.0);
    }
    Some(CsiFrame {
        seq: hdr.frame_seq,
        wall_ts: wall_time_secs(),
        link_id,
        rx_status: hdr.word0,
        timestamp_ticks: ts_ticks,
        timestamp_ns: ts_ticks.saturating_mul(4),
        cfo_raw: csi_hdr.cfo_raw,
        cfo_hz,
        sco_raw: csi_hdr.sco_raw,
        sco_cycles_per_tone,
        sco_deg_per_tone,
        rssi_energy: csi_hdr.rssi_energy,
        n_tones: n_tones as u16,
        fmt,
        fmt_name: fmt_name(fmt).to_string(),
        bw,
        bw_mhz: bw_code_to_mhz(bw),
        mcs,
        subch_busy: meta.subch_busy(),
        bss_color: meta.bss_color(),
        re,
        im,
        mag_db,
        phase_rad,
    })
}

const SXC_REC_HDR_BYTES: usize = 24;

/// Encode one `CsiFrame` into a compact binary `.sxc` (`SXC1`) record (`24 B hdr + 4*n_tones B`).
/// Exact match to Python `struct.pack("<QBBBBHihHH", ...)`.
pub fn encode_csi_sxc_record(csi: &CsiFrame) -> Vec<u8> {
    let n = csi.re.len().min(csi.im.len()).min(u16::MAX as usize);
    let meta_u16 = u16::from(csi.subch_busy) | (u16::from(csi.bss_color & 0x3F) << 8);
    let mut out = Vec::with_capacity(SXC_REC_HDR_BYTES + 4 * n);
    out.extend_from_slice(&csi.timestamp_ns.to_le_bytes()); // 8
    out.push(csi.link_id); // 1
    out.push(csi.fmt); // 1
    out.push(csi.bw); // 1
    out.push(csi.mcs); // 1
    out.extend_from_slice(&(n as u16).to_le_bytes()); // 2
    out.extend_from_slice(&csi.cfo_raw.to_le_bytes()); // 4
    out.extend_from_slice(&csi.sco_raw.to_le_bytes()); // 2
    out.extend_from_slice(&csi.rssi_energy.to_le_bytes()); // 2
    out.extend_from_slice(&meta_u16.to_le_bytes()); // 2 (total = 24 B)
    for i in 0..n {
        out.extend_from_slice(&csi.re[i].to_le_bytes());
        out.extend_from_slice(&csi.im[i].to_le_bytes());
    }
    out
}

/// Decode a `.sxc` (`SXC1`) binary CSI capture stream back into `Vec<CsiFrame>`.
pub fn decode_csi_sxc_stream(blob: &[u8]) -> Result<Vec<CsiFrame>, String> {
    if blob.len() < 4 || &blob[0..4] != CSI_BINARY_MAGIC {
        return Err("invalid SXC1 binary CSI capture header".to_string());
    }
    let mut out = Vec::new();
    let mut pos = 4usize;
    let mut seq = 0u16;
    while pos + SXC_REC_HDR_BYTES <= blob.len() {
        let h = &blob[pos..pos + SXC_REC_HDR_BYTES];
        let ts_ns = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let link_id = h[8] & 1;
        let fmt = h[9];
        let bw = h[10];
        let mcs = h[11];
        let n_tones = u16::from_le_bytes([h[12], h[13]]) as usize;
        let cfo_raw = i32::from_le_bytes([h[14], h[15], h[16], h[17]]);
        let sco_raw = i16::from_le_bytes([h[18], h[19]]);
        let rssi_energy = u16::from_le_bytes([h[20], h[21]]);
        let meta_u16 = u16::from_le_bytes([h[22], h[23]]);
        pos += SXC_REC_HDR_BYTES;
        let iq_bytes = 4 * n_tones;
        if pos + iq_bytes > blob.len() {
            break;
        }
        let mut re = Vec::with_capacity(n_tones);
        let mut im = Vec::with_capacity(n_tones);
        let mut mag_db = Vec::with_capacity(n_tones);
        let mut phase_rad = Vec::with_capacity(n_tones);
        for i in 0..n_tones {
            let off = pos + 4 * i;
            let r = i16::from_le_bytes([blob[off], blob[off + 1]]);
            let q = i16::from_le_bytes([blob[off + 2], blob[off + 3]]);
            re.push(r);
            im.push(q);
            let pwr = ((r as f64) * (r as f64) + (q as f64) * (q as f64)).max(1.0);
            mag_db.push((10.0 * pwr.log10() * 100.0).round() / 100.0);
            phase_rad.push(((q as f64).atan2(r as f64) * 10000.0).round() / 10000.0);
        }
        pos += iq_bytes;
        out.push(CsiFrame {
            seq,
            wall_ts: 0.0,
            link_id,
            rx_status: 0,
            timestamp_ticks: ts_ns / 4,
            timestamp_ns: ts_ns,
            cfo_raw,
            cfo_hz: cfo_raw_to_hz(cfo_raw),
            sco_raw,
            sco_cycles_per_tone: sco_raw_to_cycles_per_tone(sco_raw),
            sco_deg_per_tone: sco_raw_to_deg_per_tone(sco_raw),
            rssi_energy,
            n_tones: n_tones as u16,
            fmt,
            fmt_name: fmt_name(fmt).to_string(),
            bw,
            bw_mhz: bw_code_to_mhz(bw),
            mcs,
            subch_busy: (meta_u16 & 0xFF) as u8,
            bss_color: ((meta_u16 >> 8) & 0x3F) as u8,
            re,
            im,
            mag_db,
            phase_rad,
        });
        seq = seq.wrapping_add(1);
    }
    Ok(out)
}

/// Subchannels whose CCA busy state the radio reports (`Wifi8MloMeta::subch_busy`).
pub const SUBCH_BUSY_REPORTED: usize = 4;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eht_plan_matches_radio_at_every_pl_length() {
        use crate::phy_abi::{sig, Wifi8TxDescriptor};
        for bw in 0..=3 {
            for mcs in 0..=13 {
                let desc = Wifi8TxDescriptor::new(PpduFormat::EhtMu, mcs, 0, false, 0, 0).with_preamble(true);
                let radio = stream::Wifi8Ctrl::new(desc, 0, 0, false, 0).with_bw(ChannelBw::from_u8(bw));
                let mut caps = [0; 3];
                for len in 1..=MAX_PL_PSDU_BYTES_64K {
                    let p = radio.with_tx_psdu_bytes(len).tx_coding_plan();
                    assert_eq!(eht_n_sym(len, bw, mcs), Some(p.n_sym));
                    let pe = phy2::tx_pe_us(p.format, mcs, p.a as u8) as usize;
                    for gi in 0..=2 {
                        let t = 200 + sig::eht_after_lsig_10(p.n_sym, gi, u8::from(gi == 1), pe);
                        assert_eq!(eht_ppdu_duration_us(len, bw, mcs, gi), t as f64 / 10.0);
                        if t <= stream::PPDU_MAX_TIME_US * 10 {
                            caps[gi as usize] = len;
                        }
                    }
                }
                for (gi, cap) in caps.into_iter().enumerate() {
                    assert_eq!(max_eht_psdu_bytes_for_duration(bw, mcs, gi as u8, MAX_EHT_PPDU_US), cap);
                }
            }
        }
    }

    #[test]
    fn crypto_restart_discards_pre_reset_base() {
        let prior = unpack_crypto_status(0x7840_3002, true);
        // A restart may first report one event, with no intermediate zero word.
        let first = unpack_crypto_status(0x0001_0000, true);
        assert_eq!(first.delta_since(prior, true), first);
        // The saturating field falling proves a reset even if earlier words were lost.
        let saturated = unpack_crypto_status(0x7840_3f02, true);
        let later = unpack_crypto_status(0x0302_0100, true);
        assert_eq!(later.delta_since(saturated, true), later);
        let mic_wrap = unpack_crypto_status(0x0000_f000, true);
        assert_eq!(CryptoStatusDecoded::default().delta_since(mic_wrap, true).rx_mic_fail_cnt, 1);
    }

    #[test]
    fn wifi8_ctrl_extended_psdu_and_sta_id_parity() {
        // <= 4095 B: v5 compat max_iter in word1[14:11]
        let c1 = Wifi8Ctrl::pack(1500, FMT_EHT_MU, 7, 0, false, 13, true, false, 0x5D, 12, BW_80MHZ, false, 3, Some(42));
        assert_eq!(c1.word0 & 0xFFF, 1500);
        assert_eq!((c1.word0 >> 12) & 0x1F, 7);
        assert_eq!((c1.word0 >> 17) & 0x7, FMT_EHT_MU as u32);
        assert_eq!((c1.word0 >> 31) & 1, 1);
        assert_eq!((c1.word1 >> 11) & 0xF, 12);
        assert_eq!(c1.sta_id(), Some(42));
        assert_eq!(c1.bw(), BW_80MHZ);

        // > 4095 B up to 32,768 B (v10 MAX_PL_PSDU_BYTES): upper 4 bits in word1[14:11]
        let c2 = Wifi8Ctrl::pack(8192, FMT_UHR_MU, 13, 1, true, 21, true, false, 0x123, 0, BW_160MHZ, false, 5, Some(2007));
        assert_eq!(c2.psdu_bytes_tx(), 8192);
        assert_eq!((c2.word0 & 0xFFF) | (((c2.word1 >> 11) & 0xF) << 12), 8192);
        assert_eq!(c2.sta_id(), Some(2007));
        assert_eq!((c2.word0 >> 20) & 1, 1); // ldpc2x

        let c32k = Wifi8Ctrl::try_pack(32_768, FMT_EHT_MU, 7, 0, false, 13, true, false, 0x5D, 0, BW_80MHZ, false, 1, Some(1)).unwrap();
        assert_eq!(c32k.psdu_bytes_tx(), 32_768);
        assert!(Wifi8Ctrl::try_pack(32_769, FMT_EHT_MU, 7, 0, false, 13, true, false, 0x5D, 0, BW_80MHZ, false, 1, None).is_err());
        // Unified 2,048 B Non-HT/DSSS PSDU limit matching RTL FEC/L-SIG clamp
        assert!(Wifi8Ctrl::try_pack(2_048, FMT_NON_HT, 4, 0, false, 13, true, true, 0x5D, 0, BW_20MHZ, false, 0, None).is_ok());
        assert!(Wifi8Ctrl::try_pack(2_049, FMT_NON_HT, 4, 0, false, 13, true, true, 0x5D, 0, BW_20MHZ, false, 0, None).is_err());
        assert!(Wifi8Ctrl::try_pack(2_049, FMT_DSSS, 0, 0, false, 13, true, true, 0x5D, 0, BW_20MHZ, false, 0, None).is_err());
        assert_eq!(MMIO_SLAVES.len(), 14);
        assert_eq!(MLO_CFG_DSSS_DIS, 1 << 13);
        assert_eq!(MLO_CFG_L0_DIS, 1 << 26);
        assert_eq!(MLO_CFG_L1_DIS, 1 << 27);
        for trim in -4i8..=3i8 {
            assert_eq!(unpack_sifs_l1_trim_bits(pack_sifs_l1_trim_bits(trim)), trim);
        }
        assert_eq!(try_encode_sifs_l1_trim(0.0, 0.0).unwrap(), 0);
        assert_eq!(try_encode_sifs_l1_trim(10.0, 11.5).unwrap(), 3);
        assert_eq!(try_encode_sifs_l1_trim(10.0, 8.0).unwrap(), -4);
        assert_eq!(try_encode_sifs_l1_trim(0.0, 14.0).unwrap(), -4);
        assert!(try_encode_sifs_l1_trim(0.0, 10.0).is_err(), "L0=auto(16us), L1=10us must be rejected, not clipped!");
        assert!(try_encode_sifs_l1_trim(16.0, 10.0).is_err());
        assert!(try_encode_sifs_l1_trim(10.0, 14.0).is_err());
        assert_eq!(effective_sifs_us(0.0, 0), (16.0, 16.0));
        assert_eq!(effective_sifs_us(10.0, 3), (10.0, 11.5));
        assert_eq!(effective_sifs_us(10.0, -4), (10.0, 8.0));

        // Non-HT ignores STA-ID
        let c3 = Wifi8Ctrl::pack(256, FMT_NON_HT, 4, 0, false, 13, true, true, 0x5D, 16, BW_20MHZ, false, 0, Some(5));
        assert_eq!(c3.sta_id(), None);
        assert_eq!((c3.word0 >> 30) & 1, 1);
    }

    #[test]
    fn subch_busy_is_only_the_cca_bits_not_the_packet_sub_band_mask() {
        // An 80 MHz packet in a 160 MHz block: mask 0x3C (hi nibble 0x3 in [29:26], ext bit 30),
        // and the radio saw subchannel 1 busy.
        let m = Wifi8MloMeta((1 << 30) | (0x3 << 26) | (0x2 << 16) | (0xC << 4));
        assert_eq!(m.subch_busy(), 0x2);
        assert_eq!(m.subband_mask(), 0x3C);
    }

    #[test]
    fn mlo_meta_and_eth_hdr_and_sxc_roundtrip() {
        let meta = Wifi8MloMeta::pack(
            MLO_MODE_AUTO_STRIPE, true, true, 0xF7, 6, 0, true, 13, true, true, true, 5, true,
        );
        assert_eq!(meta.mlo_mode(), MLO_MODE_AUTO_STRIPE);
        assert!(meta.ll_preempt());
        assert!(meta.obss_pd_en());
        assert_eq!(meta.subband_mask(), 0xF7);
        assert_eq!(meta.tx_pwr_backoff_db(), 6);
        assert!(meta.standalone_dma());
        assert!(meta.npca_en());
        assert!(meta.csma_en());
        assert!(meta.csi_en());
        assert_eq!(meta.csma_cw_exp(), 5);
        assert_eq!(meta.bss_color(), 13);
        assert!(meta.dedup_disable());

        let re = vec![1000i16, -2000, 3000, -4000];
        let im = vec![500i16, 1500, -2500, 3500];
        let cfo_15k_raw = hz_to_cfo_raw(15_000.0);
        assert_eq!(cfo_15k_raw, 3146);
        let wire = pack_csi_frame(
            BROADCAST_MAC, [0x02, 0x53, 0x44, 0x58, 0x01, 0x08], 0,
            &re, &im, 0x0000_0001_2345_6789, cfo_15k_raw, -1024, 4200,
            0x0103_7200, FMT_EHT_MU, BW_80MHZ, 7, (0x05 << 16) | (13 << 20), 77,
        );
        let (eh, pay) = EthMloHeader::parse(&wire).expect("parse 0x8958");
        assert_eq!(eh.direction, ETH_DIR_CSI);
        assert_eq!(eh.frame_seq, 77);
        let csi = parse_csi_frame(&eh, pay).expect("parse CSI");
        assert_eq!(csi.n_tones, 4);
        assert_eq!(csi.timestamp_ticks, 0x0000_0001_2345_6789);
        assert_eq!(csi.timestamp_ns, 0x0000_0001_2345_6789 * 4);
        assert_eq!(csi.cfo_raw, 3146);
        // Exact PL unit check (`host/wifi8_abi.h:204` / `tb_wifi8_e2e.sv:2415`): 15 kHz CFO -> ~15001.30 Hz (NOT 117 Hz!)
        assert!((csi.cfo_hz - 15_001.30).abs() < 0.05, "cfo_hz={}", csi.cfo_hz);
        // Exact PL Q20 SCO check (`host/wifi8_abi.h:205`): -1024 / 2^20 = -1/1024 cycles/tone
        assert_eq!(csi.sco_raw, -1024);
        assert!((csi.sco_cycles_per_tone - (-1.0 / 1024.0)).abs() < 1e-12);
        assert!((csi.sco_deg_per_tone - (-0.3516)).abs() < 1e-3);
        assert_eq!(csi.rssi_energy, 4200);
        assert_eq!(csi.re, re);
        assert_eq!(csi.im, im);

        let mut blob = Vec::from(&CSI_BINARY_MAGIC[..]);
        blob.extend_from_slice(&encode_csi_sxc_record(&csi));
        let dec = decode_csi_sxc_stream(&blob).expect("decode sxc");
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].timestamp_ns, csi.timestamp_ns);
        assert_eq!(dec[0].cfo_hz, csi.cfo_hz);
        assert_eq!(dec[0].sco_cycles_per_tone, csi.sco_cycles_per_tone);
        assert_eq!(dec[0].re, re);
        assert_eq!(dec[0].im, im);
        assert_eq!(dec[0].bss_color, 13);
        assert_eq!(dec[0].subch_busy, 0x05);

        // FEC classification: Non-HT, HT-MF (BCC), and DSSS are NOT LDPC!
        assert!(!fmt_uses_ldpc(FMT_NON_HT));
        assert!(!fmt_uses_ldpc(FMT_HT_MF));
        assert!(!fmt_uses_ldpc(FMT_DSSS));
        assert!(fmt_uses_ldpc(FMT_EHT_MU));
        assert!(fmt_uses_ldpc(FMT_UHR_MU));
        assert!(fmt_uses_ldpc(FMT_HE_SU));
    }

    #[test]
    fn channel_plan_5g_alignment() {
        let p80 = resolve_5g_channel_plan(36, 80).unwrap();
        assert_eq!((p80.primary_ch, p80.ccfs0, p80.ccfs1, p80.rfdc_center_ch), (36, 42, 0, 42));
        let p160 = resolve_5g_channel_plan(36, 160).unwrap();
        assert_eq!((p160.primary_ch, p160.ccfs0, p160.ccfs1, p160.rfdc_center_ch), (36, 42, 50, 50));
        assert_eq!(p160.primary_subch_mask, 1);
    }

    #[test]
    fn v11_phy_caps_crypto_key_cmd_and_fastpath_wire_codecs() {
        // 1. `phy_status` capability bits (v11 = 0x1700 vs v10d = 0x0000)
        let st_v10 = unpack_phy_status(0xA500_0001);
        assert!(st_v10.alive);
        assert!(!st_v10.crypto_v11 && !st_v10.fastpath_v11 && !st_v10.psdu_64k);
        assert_eq!(st_v10.phy_abi_rev, 0);

        let st_v11 = unpack_phy_status(0xA500_1701);
        assert!(st_v11.alive && st_v11.crypto_v11 && st_v11.fastpath_v11 && st_v11.psdu_64k);
        assert_eq!(st_v11.phy_abi_rev, 1);
        assert!(!st_v11.rx_mark_ignores_busy);
        // Bit 15 is the busy-bit guard, outside the revision field [14:12].
        for (w, rev) in [(0x0001_9F01, 1), (0x0001_AF01, 2)] {
            let st = unpack_phy_status(w);
            assert!(st.rx_mark_ignores_busy && st.rx_verified);
            assert_eq!(st.phy_abi_rev, rev);
        }

        // 2. Link 0 64 KiB PSDU descriptor packing (65,532 B accepted; 65,533 B rejected)
        let c64 = Wifi8Ctrl::try_pack_cap(
            MAX_PL_PSDU_BYTES_64K, FMT_EHT_MU, 8, 0, false, 13, true, false, 0x5D, 0, BW_80MHZ,
            false, 0, Some(7), MAX_PL_PSDU_BYTES_64K,
        )
        .expect("65,532 B Link 0 PSDU must pack cleanly");
        assert_eq!(usize::from(c64.psdu_bytes_tx()), MAX_PL_PSDU_BYTES_64K);
        assert_eq!(c64.sta_id(), Some(7));
        assert!(Wifi8Ctrl::try_pack_cap(
            MAX_PL_PSDU_BYTES_64K + 1, FMT_EHT_MU, 8, 0, false, 13, true, false, 0x5D, 0, BW_80MHZ,
            false, 0, Some(7), MAX_PL_PSDU_BYTES_64K,
        ).is_err());

        // 3. `f_crypto` v10d (1/7/11 words) and v11 (13/17 words + clear_slot + 2-link GTK)
        let tk128 = [0x11u8; 16];
        let tk256 = [0x22u8; 32];
        let leg1 = pack_crypto_key_cmd(CRYPTO_MODE_BYPASS, 0, &[], 0, true, false);
        assert_eq!(leg1.len(), 1);
        assert_eq!(leg1[0] & 0xFF80, 0);
        let leg7 = pack_crypto_key_cmd(CRYPTO_MODE_CCMP128, 0, &tk128, 42, true, true);
        assert_eq!(leg7.len(), 7);
        assert_eq!(leg7[0] & 0xFF80, 0);
        let leg11 = pack_crypto_key_cmd(CRYPTO_MODE_GCMP256, 0, &tk256, 42, true, true);
        assert_eq!(leg11.len(), 11);

        let v11_ccmp = CryptoKeyCmdV11 {
            cipher_id: CRYPTO_MODE_CCMP128,
            key_id: 0,
            reset_pn: false,
            rx_strip_fcs: true,
            has_ext: true,
            is_gtk: false,
            pmf_en: true,
            ampdu_en: true,
            slot_idx: 3,
            clear_slot: false,
            protected_net: None,
            tx_pn: 0x0000_1234_5678_9ABC,
            peer_link0_mac: [0xee, 0x6c, 0x49, 0x2e, 0xd4, 0xf7],
            peer_mld_mac: [0xee, 0x6c, 0x49, 0x2e, 0xd4, 0x70],
            ap_mld_mac: [0x02, 0x53, 0x44, 0x58, 0x01, 0x08],
            peer_link1_mac: [0xee, 0x6c, 0x49, 0x2e, 0xd4, 0xf8],
        };
        let w13 = pack_crypto_key_cmd_v11(&v11_ccmp, &tk128);
        assert_eq!(w13.len(), 13);
        let (dec_c, dec_tk) = unpack_crypto_key_cmd_v11(&w13).unwrap();
        assert_eq!(dec_c, v11_ccmp);
        assert_eq!(dec_tk, tk128);

        let v11_gcmp = CryptoKeyCmdV11 { cipher_id: CRYPTO_MODE_GCMP256, slot_idx: 1, ..v11_ccmp };
        let w17 = pack_crypto_key_cmd_v11(&v11_gcmp, &tk256);
        assert_eq!(w17.len(), 17);
        let (dec_g, dec_tk2) = unpack_crypto_key_cmd_v11(&w17).unwrap();
        assert_eq!(dec_g, v11_gcmp);
        assert_eq!(dec_tk2, tk256);

        let clr = CryptoKeyCmdV11 {
            cipher_id: CRYPTO_MODE_BYPASS,
            slot_idx: 2,
            clear_slot: true,
            ..Default::default()
        };
        let w_clr = pack_crypto_key_cmd_v11(&clr, &[]);
        assert_eq!(w_clr.len(), 1);
        assert_eq!(unpack_crypto_key_cmd_v11(&w_clr).unwrap().0, clr);

        // 4. Option C `wifi8_fastpath` wire codecs (SET_STA, SET_STA_RATE, SET_FLOW, STAT)
        let set_sta = FpSetStaCmd {
            sta_slot: 1,
            enable: true,
            reset_sn: true,
            link_id: 0,
            tid: 0,
            ba_start_sn: 2049,
            max_retries: 7,
            max_agg_mpdus: 256,
            max_agg_bytes: 395_264,
            narrow_agg_bytes: 58_000,
            ba_win_256: true,
            agg_wait_us: 4,
            ba_timeout_us_div16: 125,
            tx_word0_tmpl: c64.word0,
            tx_word1_tmpl: c64.word1,
            mlo_meta_tmpl: 0x00D0_80F0,
            sta_link_mac: [0xee, 0x6c, 0x49, 0x2e, 0xd4, 0xf7],
            ap_link_mac: [0x02, 0x53, 0x44, 0x58, 0x01, 0x08],
            wan_mac: [0x00, 0x0a, 0x35, 0x11, 0x22, 0x33],
            gw_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            ap_wan_ipv4: [10, 100, 0, 2],
            dur_id: 60,
            bar_rate_idx: 4,
            protected: true,
            q1024: true,
        };
        let (sw0, swords) = set_sta.pack();
        assert_eq!(FpSetStaCmd::unpack(sw0, &swords).unwrap(), set_sta);

        let set_rate = FpSetStaRateCmd {
            sta_slot: 1,
            tx_word0_tmpl: c64.word0,
            tx_word1_tmpl: c64.word1,
            mlo_meta_tmpl: 0x00D0_80F0,
            max_agg_bytes: 132_768,
            narrow_agg_bytes: 4_911,
            max_agg_mpdus: 86,
            agg_wait_us: 6,
        };
        let (rw0, rwords) = set_rate.pack();
        assert_eq!(FpSetStaRateCmd::unpack(rw0, &rwords).unwrap(), set_rate);

        let set_flow = FpSetFlowCmd {
            flow_idx: 63,
            proto: 6,
            sta_slot: 1,
            valid: true,
            lan_ip: [192, 168, 88, 50],
            wan_ip: [10, 100, 0, 2],
            rem_ip: [10, 100, 0, 1],
            lan_port: 51234,
            wan_port: 41000,
            rem_port: 5201,
        };
        let (fw0, fwords) = set_flow.pack();
        assert_eq!(FpSetFlowCmd::unpack(fw0, &fwords).unwrap(), set_flow);

        let stat = FpStatReply {
            cap_rx_verified: true,
            cap_per_slot_counters: true,
            cap_ba_wait_longest: true,
            cap_long_ampdu: true,
            cap_ampdu_256: true,
            cap_mlo_dup: true,
            cap_q1024_ecn: true,
            sta_slot: 1,
            sta_en: false,
            flushed: true,
            ba_links: 3,
            dl_offload_pkts: 100_000,
            dl_offload_bytes: 150_000_000,
            ul_offload_pkts: 50_000,
            ul_offload_bytes: 3_200_000,
            dl_ampdu_tx_cnt: 2_500,
            dl_mpdu_retx_cnt: 42,
            dl_ba_rx_cnt: 2_495,
            dl_ba_timeout_cnt: 5,
            dl_drop_cnt: 0,
            dl_punt_cnt: 12,
            ul_punt_cnt: 8,
            next_sn: 4095,
            win_start: 4095,
            flow_hit_bitmap: 0x8000_0000_0000_0005,
        };
        let (tw0, twords) = stat.pack();
        let mut tbytes = Vec::with_capacity(56);
        for w in twords {
            tbytes.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(FpStatReply::parse(tw0, &tbytes).unwrap(), stat);
    }

    #[test]
    fn link1_plan_supports_2g4_20_and_40mhz() {
        let p20 = Link1Plan::resolve(RadioBand::Ghz2, 6, 20).unwrap();
        assert_eq!((p20.primary_ch, p20.center_ch, p20.primary_mask), (6, 6, 0xf));
        let p40_lo = Link1Plan::resolve(RadioBand::Ghz2, 6, 40).unwrap();
        assert_eq!((p40_lo.primary_ch, p40_lo.center_ch, p40_lo.primary_mask), (6, 8, 0x02));
        let p40_hi = Link1Plan::resolve(RadioBand::Ghz2, 11, 40).unwrap();
        assert_eq!((p40_hi.primary_ch, p40_hi.center_ch, p40_hi.primary_mask), (11, 9, 0x04));
        assert!(Link1Plan::resolve(RadioBand::Ghz2, 6, 80).is_err());
    }
}

/// How far one operating-set row is established.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RowStatus {
    Proven,
    /// On time in the radio's settled gate, not proven: used like `Calculated`, reported.
    Measured,
    Calculated,
    Open,
}

/// One row of a bitstream's operating set: a link, a format, a width and one MCS (1 SS), per
/// direction; `*_why` is required unless the row is proven.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpRow {
    pub link: u8,
    pub format: String,
    pub width_mhz: u16,
    pub mcs: u8,
    pub tx: RowStatus,
    #[serde(default)]
    pub tx_why: String,
    pub rx: RowStatus,
    #[serde(default)]
    pub rx_why: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OpLimits {
    pub rx_max_ampdu_bytes: usize,
    pub rx_max_psdu_bytes: usize,
    pub tx_max_ampdu_bytes: usize,
    pub tx_max_psdu_bytes: usize,
    /// Per EHT MCS 0..=13: the largest Link 0 aggregate that stays within one PPDU if the radio
    /// narrows it to 20 MHz at the start of its TXOP (empty = no such bound).
    #[serde(default)]
    pub tx_max_ampdu_bytes_by_mcs: Vec<usize>,
}

/// A bitstream's operating set (`<stem>.opset.toml`, written by the radio, hashed by the integrator).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperatingSet {
    pub schema: u32,
    pub bitstream_sha256: String,
    pub radio_tip: String,
    pub abi_rev: u8,
    #[serde(rename = "row")]
    pub rows: Vec<OpRow>,
    pub limits: OpLimits,
}

pub const EHT_MCS_MAX: u8 = 13;

impl OperatingSet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let s: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if s.schema != 1 {
            return Err(format!("schema {} (this daemon reads 1)", s.schema));
        }
        if s.limits.rx_max_ampdu_bytes < 8191 {
            return Err("rx_max_ampdu_bytes below the minimum HT advertisement (8191)".into());
        }
        let by_mcs = s.limits.tx_max_ampdu_bytes_by_mcs.len();
        if by_mcs != 0 && by_mcs != usize::from(EHT_MCS_MAX) + 1 {
            return Err(format!("tx_max_ampdu_bytes_by_mcs has {by_mcs} values, not {}", EHT_MCS_MAX + 1));
        }
        if let Some(r) = s.rows.iter().find(|r| (r.tx != RowStatus::Proven && r.tx_why.is_empty()) || (r.rx != RowStatus::Proven && r.rx_why.is_empty())) {
            return Err(format!("row link {} {} {} MHz MCS {}: a reason is required unless proven", r.link, r.format, r.width_mhz, r.mcs));
        }
        Ok(s)
    }

    /// The highest EHT MCS of `(link, width_mhz)` in one direction below which every MCS has a row
    /// that is not open, and the first withheld MCS with its reason (a missing row is open).
    /// `Err` = MCS 0 is withheld: the width itself is not established.
    pub fn eht_cap(&self, link: u8, width_mhz: u16, tx: bool) -> Result<(u8, Option<(u8, &str)>), &str> {
        let open = |m: u8| -> Option<&str> {
            let row = self.rows.iter().find(|r| r.link == link && r.format == "eht" && r.width_mhz == width_mhz && r.mcs == m);
            match row.map(|r| if tx { (r.tx, r.tx_why.as_str()) } else { (r.rx, r.rx_why.as_str()) }) {
                None => Some("no row"),
                Some((RowStatus::Open, why)) => Some(why),
                Some(_) => None,
            }
        };
        if let Some(why) = open(0) {
            return Err(why);
        }
        let top = (1..=EHT_MCS_MAX).find_map(|m| open(m).map(|why| (m, why)));
        Ok((top.map_or(EHT_MCS_MAX, |(m, _)| m - 1), top))
    }

    pub fn require_link1_width(&self, width_mhz: u16) -> Result<(), String> {
        self.eht_cap(1, width_mhz, true).map(|_| ()).map_err(|why| format!("Link 1 TX at {width_mhz} MHz: {why}"))
    }

    /// Link 0 aggregate bound at `mcs` against the radio's narrowing (`usize::MAX` without one).
    pub fn narrowing_agg_cap(&self, link: u8, mcs: u8) -> usize {
        let v = &self.limits.tx_max_ampdu_bytes_by_mcs;
        if link != 0 || v.is_empty() { usize::MAX } else { v[usize::from(mcs.min(EHT_MCS_MAX))] }
    }

    /// EHT MCS of `(link, width_mhz)` whose receive row is measured, not proven.
    pub fn eht_rx_measured(&self, link: u8, width_mhz: u16) -> Vec<u8> {
        self.rows.iter().filter(|r| r.link == link && r.format == "eht" && r.width_mhz == width_mhz && r.rx == RowStatus::Measured).map(|r| r.mcs).collect()
    }

    /// Receive rows the EHT MCS map still advertises although open: its granularity above 20 MHz
    /// is 0-9 / 10-11 / 12-13, and the AP's map has that form at every width.
    pub fn eht_rx_advertised_not_proven(&self, link: u8, width_mhz: u16, rx_cap: u8) -> Vec<u8> {
        let top = if rx_cap >= 12 { 13 } else if rx_cap >= 10 { 11 } else { 9 };
        (0..=top)
            .filter(|&m| !self.rows.iter().any(|r| r.link == link && r.format == "eht" && r.width_mhz == width_mhz && r.mcs == m && r.rx != RowStatus::Open))
            .collect()
    }
}
