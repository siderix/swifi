// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Fast Compiled IEEE 802.11 Frame, CRC-32 FCS, A-MPDU,
//! IEEE 802.3 <-> 802.11 LLC/SNAP, and Strict IEEE 802.11be/bn Management IE Codec.

use crate::abi::{ampdu_delimiter, AmpduDelim, AMPDU_DELIM_PL_VERIFIED, BROADCAST_MAC, BW_160MHZ, BW_80MHZ, RadioBand, bw_mhz_to_code, MAX_PL_PSDU_BYTES_64K};
use crate::mac::security::{EAPOL_ETHERTYPE, LLC_SNAP_HDR, STATUS_SUCCESS};
use std::collections::{BTreeMap, HashMap};

// IEEE 802.11g/n/ac/ax/be / P802.11bn Management Element IDs & Extension IDs
pub const EID_CSA: u8 = 37;
pub const EID_ERP: u8 = 42;
pub const EID_HT_CAPS: u8 = 45;
pub const EID_EXT_RATES: u8 = 50;
pub const EID_HT_OPERATION: u8 = 61;
pub const EID_VHT_CAPS: u8 = 191;
pub const EID_VHT_OPERATION: u8 = 192;
pub const EID_WIDE_BW_CS: u8 = 194;
pub const EID_RNR: u8 = 201;
pub const EID_EXTENSION: u8 = 255;

pub const EXT_HE_CAPS: u8 = 35;
pub const EXT_HE_OPERATION: u8 = 36;
pub const EXT_HE_6GHZ_CAPS: u8 = 59;
pub const EXT_EHT_OPERATION: u8 = 106;
pub const EXT_MULTI_LINK: u8 = 107;
pub const EXT_EHT_CAPS: u8 = 108;
pub const EXT_TID_TO_LINK: u8 = 109;
pub const EXT_UHR_CAPS: u8 = 150;

/// OFDM rates 6, 12 and 24 Mb/s (500 kb/s units): bits 0, 1, 2 of `phy2::BSS_BASIC_RATES`.
const OFDM_BASIC_CANDIDATES: [u8; 3] = [0x0C, 0x18, 0x30];

/// Marks basic (0x80) exactly the OFDM rates of `phy2::BSS_BASIC_RATES`, on both links (the radio
/// answers both links' OFDM frames from that one set); DSSS rates keep the basic bit they are given.
const fn mark_ofdm_basic<const N: usize>(mut rates: [u8; N]) -> [u8; N] {
    let mut i = 0;
    while i < N {
        let mut b = 0;
        while b < OFDM_BASIC_CANDIDATES.len() {
            if rates[i] & 0x7F == OFDM_BASIC_CANDIDATES[b] {
                rates[i] = if crate::abi::phy2::BSS_BASIC_RATES >> b & 1 != 0 { rates[i] | 0x80 } else { rates[i] & 0x7F };
            }
            b += 1;
        }
        i += 1;
    }
    rates
}

pub const DEFAULT_SUPPORTED_RATES: [u8; 8] = mark_ofdm_basic([0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C]);
pub const DSSS_SUPPORTED_RATES: [u8; 8] = mark_ofdm_basic([0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]);
pub const DSSS_EXTENDED_RATES: [u8; 4] = mark_ofdm_basic([0x30, 0x48, 0x60, 0x6C]);

// Compile-time IEEE 802.11 CRC-32 lookup table (0xEDB88320 reflected polynomial)
const CRC32_TABLE: [u32; 256] = {
    let mut tbl = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut b = 0;
        while b < 8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            b += 1;
        }
        tbl[i as usize] = c;
        i += 1;
    }
    tbl
};

/// Hardware-speed IEEE 802.11 CRC-32 FCS (table-driven, zero heap allocation).
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[inline]
pub fn append_ieee_fcs(mpdu_no_fcs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mpdu_no_fcs.len() + 4);
    out.extend_from_slice(mpdu_no_fcs);
    out.extend_from_slice(&crc32_ieee(mpdu_no_fcs).to_le_bytes());
    out
}

/// Pack 1 (S-MPDU, `EOF=1`) or multiple MPDUs (A-MPDU, `EOF=0` + 4B pad) up to `max_bytes` (capped at `65,532 B`).
/// `mpdus` already contain trailing 4-byte FCS when `append_fcs == false`.
pub fn build_ampdu_psdu(mpdus: &[Vec<u8>], append_fcs: bool, max_bytes: usize) -> Result<Vec<u8>, String> {
    if mpdus.is_empty() {
        return Err("A-MPDU requires at least one MPDU".into());
    }
    let cap = max_bytes.min(MAX_PL_PSDU_BYTES_64K);
    let eof = mpdus.len() == 1;
    let mut out = Vec::with_capacity(cap.min(mpdus.iter().map(|m| m.len() + 12).sum()));
    for (i, mpdu) in mpdus.iter().enumerate() {
        let m_len = if append_fcs { mpdu.len() + 4 } else { mpdu.len() };
        if m_len < 14 || m_len > 0x3FFF {
            return Err(format!("MPDU length {m_len} out of range"));
        }
        let pad = if i + 1 < mpdus.len() { (4 - (m_len & 3)) & 3 } else { 0 };
        if out.len() + 4 + m_len + pad > cap {
            return Err(format!("A-MPDU exceeds cap {cap}"));
        }
        assert!(m_len <= 0x3FFF, "A-MPDU subframe length exceeds 14-bit max: {m_len}");
        out.extend_from_slice(&ampdu_delimiter(m_len, eof));
        out.extend_from_slice(mpdu);
        if append_fcs {
            out.extend_from_slice(&crc32_ieee(mpdu).to_le_bytes());
        }
        for _ in 0..pad {
            out.push(0);
        }
    }
    Ok(out)
}

/// Unwrap single S-MPDU or multi-MPDU A-MPDU PSDU -> `(valid_mpdus_no_fcs, bad_subframes)`.
///
/// Delimiter resynchronization matches PL `AmpduTracker` (`forge/.../stream.rs:3322-3377`)
/// bit-for-bit (`P0-2`): walks on 4-byte boundaries, hunts past corrupt delimiters or
/// out-of-bounds lengths without aborting, handles inter-subframe null delimiters (`EOF=0, mlen=0`),
/// stops at trailing EOF null padding (`EOF=1, mlen=0`) or after a non-zero `EOF=1` subframe,
/// and CRC-32 FCS verifies every unmarked MPDU.
pub fn unwrap_ampdu_psdu(raw_psdu: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let (mpdus, bad) = unwrap_ampdu_psdu_ex(raw_psdu, false);
    (mpdus.into_iter().map(|(m, _)| m).collect(), bad)
}

/// A-MPDU unwrap -> `((mpdu_no_fcs, radio_verified), bad_subframes)`. With `marks`
/// (`PHY_CAP_RX_VERIFIED`) a subframe whose delimiter carries `AMPDU_DELIM_PL_VERIFIED` was
/// decrypted by the radio with its MIC and PN checked; its FCS field is not checked. A zero FCS
/// alone vouches for nothing.
pub fn unwrap_ampdu_psdu_ex(raw_psdu: &[u8], marks: bool) -> (Vec<(Vec<u8>, bool)>, usize) {
    let n = raw_psdu.len();
    if n < 8 {
        return (Vec::new(), 1);
    }
    let mut mpdus = Vec::new();
    let mut bad = 0usize;
    let mut in_bad_gap = false;
    let mut pos = 0usize;

    // The one delimiter rule of every A-MPDU walk (radio, fast-path splitter, this daemon).
    let null_delim = u32::from_le_bytes(ampdu_delimiter(0, false));
    while pos + 4 <= n {
        let d = u32::from_le_bytes(raw_psdu[pos..pos + 4].try_into().unwrap());
        let step = AmpduDelim::step(d, pos, n);
        let mlen = step.mpdu_len;
        if mlen == 0 {
            if step.end || d == null_delim {
                in_bad_gap = false; // EOF padding or a spacing null delimiter
            } else if !in_bad_gap {
                bad += 1; // damaged delimiter, or a length that does not fit
                in_bad_gap = true;
            }
        } else {
            in_bad_gap = false;
            let sub = &raw_psdu[pos + 4..pos + 4 + mlen];
            if mlen < 14 {
                bad += 1;
            } else if marks && (d & AMPDU_DELIM_PL_VERIFIED) != 0 {
                mpdus.push((sub[..mlen - 4].to_vec(), true));
            } else if crc32_ieee(&sub[..mlen - 4]) == u32::from_le_bytes(sub[mlen - 4..].try_into().unwrap()) {
                mpdus.push((sub[..mlen - 4].to_vec(), false));
            } else {
                bad += 1;
            }
        }
        if step.end {
            break;
        }
        pos += step.advance;
    }
    (mpdus, bad)
}

/// Fast IEEE 802.3 -> 802.11 Data / QoS-Data + LLC/SNAP encapsulation (`FromDS = 1`).
#[allow(clippy::too_many_arguments)]
pub fn eth_to_80211_qos(
    eth: &[u8],
    bssid: &[u8; 6],
    da_ota: &[u8; 6],
    qos: bool,
    tid: u8,
    ack_policy: u8,
    seq_num: u16,
) -> Option<Vec<u8>> {
    if eth.len() < 14 || eth.len() > MAX_ETH_FRAME {
        return None;
    }
    let is_mcast = (eth[0] & 1) != 0;
    let use_qos = qos && !is_mcast;
    let hdr_len = if use_qos { 26usize } else { 24usize };
    let pay = &eth[14..];
    let mut out = Vec::with_capacity(hdr_len + 8 + pay.len());
    let fc: u16 = if use_qos { 0x0288 } else { 0x0208 };
    let dur: u16 = if use_qos || !is_mcast { 44 } else { 0 };
    let seq_ctrl = (seq_num & 0x0FFF) << 4;
    out.extend_from_slice(&fc.to_le_bytes());
    out.extend_from_slice(&dur.to_le_bytes());
    out.extend_from_slice(da_ota);
    out.extend_from_slice(bssid);
    out.extend_from_slice(&eth[6..12]); // SA
    out.extend_from_slice(&seq_ctrl.to_le_bytes());
    if use_qos {
        let qos_ctrl = u16::from(tid & 0x0F) | (u16::from(ack_policy & 0x03) << 5);
        out.extend_from_slice(&qos_ctrl.to_le_bytes());
    }
    out.extend_from_slice(&LLC_SNAP_HDR);
    out.push(eth[12]);
    out.push(eth[13]);
    out.extend_from_slice(pay);
    Some(out)
}

/// Fast IEEE 802.11 Data / QoS-Data (`ToDS = 1`) -> IEEE 802.3 Ethernet decapsulation.
pub fn wifi_to_eth(mpdu: &[u8], tap_sa_override: Option<&[u8; 6]>) -> Option<Vec<u8>> {
    if mpdu.len() < 32 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let ftype = (fc >> 2) & 0x3;
    let fsub = (fc >> 4) & 0xF;
    if ftype != 2 || ((fc >> 8) & 1) == 0 {
        return None;
    }
    let mut hdr_len = if (fsub & 0x8) != 0 { 26usize } else { 24usize };
    if (fsub & 0x8) != 0 && (mpdu[1] & 0x80) != 0 {
        hdr_len += 4;
    }
    if mpdu.len() < hdr_len + 8 || mpdu[hdr_len..hdr_len + 6] != LLC_SNAP_HDR {
        return None;
    }
    let pay = &mpdu[hdr_len + 8..];
    let mut out = Vec::with_capacity(14 + pay.len());
    out.extend_from_slice(&mpdu[16..22]); // DA = Addr3
    if let Some(sa) = tap_sa_override {
        out.extend_from_slice(sa);
    } else {
        out.extend_from_slice(&mpdu[10..16]);
    }
    out.push(mpdu[hdr_len + 6]);
    out.push(mpdu[hdr_len + 7]);
    out.extend_from_slice(pay);
    Some(out)
}

pub(crate) const MAX_ETH_FRAME: usize = 1500 + 14 + 2 * 4;

pub fn is_ctrl_l3(eth: &[u8]) -> bool {
    if eth.len() < 14 {
        return false;
    }
    let et = &eth[12..14];
    let pay = &eth[14..];
    if et == [0x08, 0x06] {
        return true; // ARP
    }
    if et == [0x08, 0x00] && pay.len() >= 24 && pay[9] == 17 {
        let ihl = ((pay[0] & 0xF) as usize) * 4;
        if pay.len() >= ihl + 4 {
            let sp = u16::from_be_bytes([pay[ihl], pay[ihl + 1]]);
            let dp = u16::from_be_bytes([pay[ihl + 2], pay[ihl + 3]]);
            return (sp == 67 && dp == 68) || (sp == 68 && dp == 67);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Strict IEEE 802.11g/n/ac/ax/be & Wi-Fi 8 UHR Management IE Builders / Parsers
// ---------------------------------------------------------------------------
#[inline]
pub fn ie(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(tag);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}

#[inline]
pub fn ext_ie(ext_id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + body.len());
    out.push(EID_EXTENSION);
    out.push((1 + body.len()) as u8);
    out.push(ext_id);
    out.extend_from_slice(body);
    out
}

/// IEEE 802.11 §11.8.8 Channel Switch Announcement IE (Element ID `37`, len `3`):
/// `[mode (1 = quiet TX until switch), new_channel, count (beacons remaining)]`.
#[inline]
pub fn build_csa_ie(mode: u8, new_channel: u8, count: u8) -> Vec<u8> {
    ie(EID_CSA, &[mode, new_channel, count])
}

/// IEEE 802.11 §9.4.2.160 Wide Bandwidth Channel Switch IE (Element ID `194`, len `3`):
/// `[new_bw_code (0 = 20/40 MHz, 1 = 80/160 MHz), ccfs0, ccfs1]`.
#[inline]
pub fn build_wide_bw_cs_ie(bw_mhz: u16, ccfs0: u8, ccfs1: u8) -> Vec<u8> {
    let new_bw_code: u8 = if bw_mhz >= 80 { 1 } else { 0 };
    ie(EID_WIDE_BW_CS, &[new_bw_code, ccfs0, ccfs1])
}

/// Strict IEEE 802.11be §9.4.2.313.4 AP `EHT Capabilities` IE (ID 255, Ext 108):
/// - AP `20 / 40 / 80 MHz`: **3-byte** `<= 80 MHz` Supported EHT-MCS & NSS Set
///   (per IEEE 802.11be Table 9-401d / Linux `ieee80211-eht.h` & Apple iOS — the 4-byte
///   20 MHz-only map applies strictly to non-AP STAs, NOT APs!).
/// - AP `160 MHz`: **6-byte** `<= 80 MHz + 160 MHz` map.
/// - 6 GHz 320 MHz B1 and B32 (`phy_caps[4]`) are strictly cleared (`0`) on 2.4/5 GHz!
/// - Advertised MCS ranges respect `max_eht_mcs` (1-SS MCS 0–9 base, plus 10–11 / 12–13 only when enabled).
pub fn build_eht_caps_ie(eff_bw_mhz: u16, max_eht_mcs: u8, pad_us: u8) -> Vec<u8> {
    let mac_caps = 0x0003u16.to_le_bytes(); // EPCS + EHT OM Control
    let phy_b0 = if eff_bw_mhz > 20 { 0x04u8 } else { 0x00u8 }; // B2: 242-tone RU in BW > 20 MHz
    // PPE Thresholds Present (byte 5, 0x08) stays 0, so the common padding applies.
    let phy_b5 = nominal_pad_code(pad_us) << EHT_PHY_CAP5_NOMINAL_PAD_SHIFT;
    let phy_caps = [phy_b0, 0, 0, 0, 0, phy_b5, 0, 0, 0];
    let b0 = 0x11u8; // 1-SS RX/TX MCS 0..9
    let b1 = if max_eht_mcs >= 10 { 0x11u8 } else { 0x00u8 }; // 1-SS MCS 10..11
    let b2 = if max_eht_mcs >= 12 { 0x11u8 } else { 0x00u8 }; // 1-SS MCS 12..13
    let mcs_nss: Vec<u8> = if eff_bw_mhz == 160 {
        vec![b0, b1, b2, b0, b1, b2]
    } else {
        vec![b0, b1, b2]
    };
    let mut body = Vec::with_capacity(2 + 9 + mcs_nss.len());
    body.extend_from_slice(&mac_caps);
    body.extend_from_slice(&phy_caps);
    body.extend_from_slice(&mcs_nss);
    ext_ie(EXT_EHT_CAPS, &body)
}

/// Nominal Packet Padding fields (Linux `ieee80211-he.h` / `ieee80211-eht.h` names): HE PHY
/// capabilities byte 9 bits 7:6 (0 / 8 / 16 us), EHT PHY capabilities byte 5 bits 5:4
/// (0 / 8 / 16 / 20 us). The PPE Thresholds Present bits (HE byte 6 0x80, EHT byte 5 0x08) stay 0.
pub const HE_PHY_CAP9_NOMINAL_PAD_SHIFT: u8 = 6;
pub const HE_PHY_CAP9_NOMINAL_PAD_MASK: u8 = 0xc0;
pub const HE_PHY_CAP6_PPE_THRESHOLDS: u8 = 0x80;
pub const EHT_PHY_CAP5_NOMINAL_PAD_SHIFT: u8 = 4;
pub const EHT_PHY_CAP5_NOMINAL_PAD_MASK: u8 = 0x30;
pub const EHT_PHY_CAP5_PPE_THRESHOLDS: u8 = 0x08;

/// 0 / 8 / 16 / 20 us as the EHT code 0 / 1 / 2 / 3; HE has no 20 us code (its largest is 16 us).
fn nominal_pad_code(pad_us: u8) -> u8 {
    match pad_us {
        0 => 0,
        8 => 1,
        16 => 2,
        20 => 3,
        _ => panic!("nominal packet padding {pad_us} us"),
    }
}

pub fn build_eht_operation_ie(eff_bw: u8, ccfs0: u8, ccfs1: u8, subband_mask: u8) -> Vec<u8> {
    let full_mask: u8 = if eff_bw == BW_160MHZ { 0xFF } else { 0x0F };
    let punc_present = (eff_bw == BW_80MHZ || eff_bw == BW_160MHZ) && ((subband_mask & full_mask) != full_mask);
    let op_params = 0x01u8 | if punc_present { 0x02 } else { 0x00 };
    let mut body = vec![op_params, 0x11, 0x00, 0x00, 0x00, eff_bw & 0x7, ccfs0, ccfs1];
    if punc_present {
        let disabled = u16::from((!subband_mask) & full_mask);
        body.extend_from_slice(&disabled.to_le_bytes());
    }
    ext_ie(EXT_EHT_OPERATION, &body)
}

pub fn build_uhr_caps_ie(subband_mask: u8, tx_backoff_db: u8, bss_color: u8, npca_en: bool, obss_pd_en: bool) -> Vec<u8> {
    let mut feat: u16 = 0x000F | (1 << 4) | (1 << 6) | (1 << 8);
    if npca_en { feat |= 1 << 5; }
    if obss_pd_en || tx_backoff_db > 0 { feat |= 1 << 7; }
    let mut body = Vec::with_capacity(5);
    body.extend_from_slice(&feat.to_le_bytes());
    body.push(subband_mask);
    body.push(tx_backoff_db & 0xF);
    body.push(bss_color & 0x3F);
    ext_ie(EXT_UHR_CAPS, &body)
}

pub fn build_tid_to_link_ie(mlo_mode_name: &str, dual_band: bool) -> Vec<u8> {
    if mlo_mode_name == "steer" && dual_band {
        let mut body = Vec::with_capacity(18);
        body.extend_from_slice(&0xFF02u16.to_le_bytes());
        for tid in 0..8u8 {
            let link_mask: u16 = if tid >= 4 { 0x0001 } else { 0x0003 };
            body.extend_from_slice(&link_mask.to_le_bytes());
        }
        ext_ie(EXT_TID_TO_LINK, &body)
    } else {
        // Default IEEE 802.11be TID-to-Link mapping is implicit; omit IE to avoid 1-byte non-compliant body.
        Vec::new()
    }
}

/// WMM Parameter Element for OFDM stations. AC records contain ACI/AIFSN,
/// ECWmax/ECWmin and little-endian TXOP in units of 32 us. No ACM or U-APSD.
pub fn build_wmm_parameter_ie(be_aifsn: u8, change_count: u8) -> Vec<u8> {
    ie(221, &[
        0x00, 0x50, 0xf2, 2, 1, 1, change_count & 15, 0,
        be_aifsn, 0xa4, 0, 0, // BE
        0x27, 0xa4, 0, 0,     // BK
        0x42, 0x43, 94, 0,    // VI
        0x62, 0x32, 47, 0,    // VO
    ])
}

pub fn build_prereq_ies(
    band: RadioBand,
    ch: u8,
    bw_mhz: u16,
    ccfs0: u8,
    ccfs1: u8,
    bss_color: u8,
    include_op: bool,
    pad_us: u8,
    ht_ampdu_exp: u8,
) -> Vec<u8> {
    let mut ies = Vec::new();
    if band != RadioBand::Ghz6 {
        let is_2g4_40 = band == RadioBand::Ghz2 && bw_mhz == 40;
        let ht_cap_info = super::ht_cap::HT_CAP_INFO | if is_2g4_40 { 0x0002 } else { 0 };
        let mut ht_body = Vec::with_capacity(26);
        ht_body.extend_from_slice(&ht_cap_info.to_le_bytes());
        ht_body.push(ht_ampdu_exp);
        ht_body.push(0xFF);
        ht_body.extend_from_slice(&[0u8; 22]);
        ies.extend_from_slice(&ie(EID_HT_CAPS, &ht_body));

        if include_op {
            // HT Operation (EID 61, 22 B) — 20 MHz primary channel only on 5 GHz (no HT40 secondary offset);
            // 2.4 GHz 40 MHz advertises SCA (1) / SCB (3) + STA Channel Width (bit 2).
            let hto_b1 = if is_2g4_40 && ccfs0 != ch {
                (if ccfs0 > ch { 1u8 } else { 3u8 }) | 0x04
            } else {
                0u8
            };
            let mut hto = vec![ch, hto_b1];
            hto.extend_from_slice(&[0u8; 20]);
            ies.extend_from_slice(&ie(EID_HT_OPERATION, &hto));
        }
    }

    // VHT Capabilities / VHT Operation IEs are intentionally omitted: live PL RX has no VHT decoder,
    // so advertising VHT causes commercial STAs (iPhone / OnePlus) to emit undecodable VHT PPDUs.

    // HE Capabilities (EID 255/35)
    // The HT base carries the entire RX limit. HE and EHT extensions stay zero.
    let ch_wset: u8 = if band == RadioBand::Ghz2 && bw_mhz == 40 {
        0x01 // B0: 40 MHz in 2.4 GHz
    } else if bw_mhz == 20 {
        0x00
    } else if bw_mhz == 160 {
        0x06
    } else {
        0x02
    };
    let mut he_body = vec![0u8; 6];
    he_body.push((ch_wset << 1) & 0xFE);
    he_body.push(0x20);
    he_body.extend_from_slice(&[0u8; 9]);
    he_body[6 + 9] = nominal_pad_code(pad_us).min(2) << HE_PHY_CAP9_NOMINAL_PAD_SHIFT;
    let n_mcs = if bw_mhz == 160 { 4 } else { 2 };
    for _ in 0..n_mcs {
        he_body.extend_from_slice(&0xFFFEu16.to_le_bytes());
    }
    ies.extend_from_slice(&ext_ie(EXT_HE_CAPS, &he_body));

    if include_op {
        let color = bss_color & 0x3F;
        let color_info = color | if color == 0 { 0x80 } else { 0 };
        let mut heo = vec![0xF0, 0x3F, 0x00, color_info];
        heo.extend_from_slice(&0xFFFCu16.to_le_bytes());
        if band == RadioBand::Ghz6 {
            heo[2] |= 0x02; // HE Operation Parameters bit 17, 6 GHz Operation Information present.
            heo.extend_from_slice(&[ch, bw_mhz_to_code(bw_mhz).unwrap(), ccfs0, ccfs1, 6]);
        }
        ies.extend_from_slice(&ext_ie(EXT_HE_OPERATION, &heo));
    }
    if band == RadioBand::Ghz6 {
        // Carry the same A-MPDU exponent in HE 6 GHz Band Capabilities, with SM power save disabled.
        ies.extend_from_slice(&ext_ie(EXT_HE_6GHZ_CAPS, &[ht_ampdu_exp << 3, 0x06]));
    }
    ies
}

pub fn build_rnr_ie(
    self_link_id: u8,
    partner_bssid: [u8; 6],
    partner_ch: u8,
    partner_band: RadioBand,
    ssid: &[u8],
) -> Vec<u8> {
    let partner_id: u8 = if self_link_id == 0 { 1 } else { 0 };
    // IEEE 802.11 Annex E / §9.4.2.170.2: RNR reports the partner AP's 20 MHz primary channel,
    // so Operating Class MUST be the 20 MHz class (115/118/121/125 in 5 GHz, 81 in 2.4 GHz),
    // never 80/160 MHz center-frequency classes 128/129 where ch 36 is invalid!
    let op_class = match partner_band {
        RadioBand::Ghz2 if partner_ch == 14 => 82,
        RadioBand::Ghz2 => 81,
        RadioBand::Ghz6 => 131,
        RadioBand::Ghz5 => match partner_ch {
            36..=48 => 115,
            52..=64 => 118,
            100..=144 => 121,
            149..=177 => 125,
            _ => 115,
        }
    };
    let short_ssid = crc32_ieee(ssid);
    let tbtt_hdr: u16 = 16 << 8;
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&tbtt_hdr.to_le_bytes());
    body.push(op_class);
    body.push(partner_ch);
    body.push(0xFF);
    body.extend_from_slice(&partner_bssid);
    body.extend_from_slice(&short_ssid.to_le_bytes());
    body.push(0x22); // Same SSID + Co-located AP
    body.push(0x7F); // PSD 20 MHz unknown
    body.push(0x00); // MLD ID = 0
    body.extend_from_slice(&u16::from(partner_id & 0xF).to_le_bytes());
    ie(EID_RNR, &body)
}

#[allow(clippy::too_many_arguments)]
pub fn build_basic_ml_ie(
    ap_mld_mac: [u8; 6],
    self_link_id: u8,
    dual_band: bool,
    include_per_sta: bool,
    is_assoc_resp: bool,
    auth_only: bool,
    cap_info: u16,
    beacon_interval_tu: u16,
    partner_bssid: [u8; 6],
    partner_ies: &[u8],
) -> Vec<u8> {
    if auth_only {
        let mut body = Vec::with_capacity(9);
        body.extend_from_slice(&0x0000u16.to_le_bytes());
        body.push(7u8);
        body.extend_from_slice(&ap_mld_mac);
        return ext_ie(EXT_MULTI_LINK, &body);
    }
    let ml_ctrl: u16 = 0x01F0;
    let max_sim_links: u16 = if dual_band { 1 } else { 0 };
    let mld_caps: u16 = (max_sim_links & 0xF) | (1 << 5);
    let mut common = Vec::with_capacity(14);
    common.extend_from_slice(&ap_mld_mac);
    common.push(self_link_id & 0xF);
    common.push(0); // BSS Params Change Count
    common.extend_from_slice(&0u16.to_le_bytes()); // Medium Sync Delay
    common.extend_from_slice(&0u16.to_le_bytes()); // EML Caps (true STR)
    common.extend_from_slice(&mld_caps.to_le_bytes());

    let mut body = Vec::new();
    body.extend_from_slice(&ml_ctrl.to_le_bytes());
    body.push((1 + common.len()) as u8);
    body.extend_from_slice(&common);

    if include_per_sta && dual_band {
        let partner_id: u16 = if self_link_id == 0 { 1 } else { 0 };
        let (sta_ctrl, sta_info_fields, sta_profile) = if is_assoc_resp {
            let mut prof = Vec::with_capacity(4 + partner_ies.len());
            prof.extend_from_slice(&cap_info.to_le_bytes());
            prof.extend_from_slice(&STATUS_SUCCESS.to_le_bytes());
            prof.extend_from_slice(partner_ies);
            (0x0030u16 | (partner_id & 0xF), partner_bssid.to_vec(), prof)
        } else {
            let mut info_f = partner_bssid.to_vec();
            info_f.extend_from_slice(&beacon_interval_tu.to_le_bytes());
            let mut prof = Vec::with_capacity(2 + partner_ies.len());
            prof.extend_from_slice(&cap_info.to_le_bytes());
            prof.extend_from_slice(partner_ies);
            (0x0070u16 | (partner_id & 0xF), info_f, prof)
        };
        let mut sub_body = Vec::with_capacity(3 + sta_info_fields.len() + sta_profile.len());
        sub_body.extend_from_slice(&sta_ctrl.to_le_bytes());
        sub_body.push((1 + sta_info_fields.len()) as u8);
        sub_body.extend_from_slice(&sta_info_fields);
        sub_body.extend_from_slice(&sta_profile);
        if sub_body.len() <= 255 {
            body.push(0); // Per-STA Profile subelement ID
            body.push(sub_body.len() as u8);
            body.extend_from_slice(&sub_body);
        }
    }
    ext_ie(EXT_MULTI_LINK, &body)
}

pub fn build_tim_ie(buffered_aids: &[u16]) -> Vec<u8> {
    let mut vmap: BTreeMap<usize, u8> = BTreeMap::new();
    for &aid in buffered_aids {
        if (1..=2007).contains(&aid) {
            let idx = (aid >> 3) as usize;
            *vmap.entry(idx).or_insert(0) |= 1u8 << (aid & 7);
        }
    }
    if vmap.is_empty() {
        return ie(5, &[0, 1, 0, 0]);
    }
    let n1 = *vmap.keys().next().unwrap() & !1usize;
    let n2 = *vmap.keys().next_back().unwrap();
    let mut body = vec![0, 1, n1 as u8];
    for i in n1..=n2 {
        body.push(*vmap.get(&i).unwrap_or(&0));
    }
    ie(5, &body)
}

/// Extract `(peer_mld_mac, {partner_link_id: partner_sta_mac})` from Basic Multi-Link IE.
pub fn extract_peer_mlo_info(ies_buf: &[u8]) -> (Option<[u8; 6]>, HashMap<u8, [u8; 6]>) {
    let mut pos = 0usize;
    while pos + 2 <= ies_buf.len() {
        let eid = ies_buf[pos];
        let elen = ies_buf[pos + 1] as usize;
        if pos + 2 + elen > ies_buf.len() {
            break;
        }
        let body = &ies_buf[pos + 2..pos + 2 + elen];
        if eid == EID_EXTENSION && body.len() >= 10 && body[0] == EXT_MULTI_LINK {
            let ml_ctrl = u16::from_le_bytes([body[1], body[2]]);
            let common_len = body[3] as usize;
            if (ml_ctrl & 0x7) == 0 && common_len >= 7 && 3 + common_len <= body.len() {
                let mut mld = [0u8; 6];
                mld.copy_from_slice(&body[4..10]);
                let mut partners = HashMap::new();
                let mut spos = 3 + common_len;
                while spos + 2 <= body.len() {
                    let sub_id = body[spos];
                    let sub_len = body[spos + 1] as usize;
                    if spos + 2 + sub_len > body.len() {
                        break;
                    }
                    let sbody = &body[spos + 2..spos + 2 + sub_len];
                    if sub_id == 0 && sbody.len() >= 9 {
                        let sta_ctrl = u16::from_le_bytes([sbody[0], sbody[1]]);
                        let p_lid = (sta_ctrl & 0xF) as u8;
                        if (sta_ctrl & 0x0020) != 0 && sbody[2] >= 7 {
                            let mut pmac = [0u8; 6];
                            pmac.copy_from_slice(&sbody[3..9]);
                            partners.insert(p_lid, pmac);
                        }
                    }
                    spos += 2 + sub_len;
                }
                return (Some(mld), partners);
            }
        }
        pos += 2 + elen;
    }
    (None, HashMap::new())
}

pub fn extract_ssid_ie(ies_buf: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    while pos + 2 <= ies_buf.len() {
        let eid = ies_buf[pos];
        let elen = ies_buf[pos + 1] as usize;
        if pos + 2 + elen > ies_buf.len() {
            break;
        }
        if eid == 0 {
            return Some(ies_buf[pos + 2..pos + 2 + elen].to_vec());
        }
        pos += 2 + elen;
    }
    None
}

/// Maximum HE A-MPDU length in octets (IEEE 802.11ax-2021 9.4.2.248.2 / Table 9-322b).
const MAX_HE_AMPDU_BYTES: usize = 6_500_631;
/// Maximum EHT A-MPDU length in octets (IEEE 802.11be 9.4.2.313.2).
const MAX_EHT_AMPDU_BYTES: usize = 15_523_200;

/// The longest A-MPDU a station accepts, in bytes, from its HT, VHT, HE 6 GHz, HE, and EHT
/// Capabilities elements (IEEE 802.11-2020 9.4.2.55.3 / 9.4.2.157.2, 802.11ax 9.4.2.248.2,
/// 802.11be 9.4.2.313.2).
/// - Base exponent: VHT (B23..B25) or HE 6 GHz (B3..B5) when present (0..=7, saturated at 7),
///   else HT A-MPDU Parameters (B0..B1, 0..=3, saturated at 3).
/// - When the base is saturated, HE MAC Capabilities B27..B28 (`body[4] >> 3 & 0x3`) extends
///   the exponent by `0..=3`, and when also saturated (`he_ext == 3`), EHT MAC Capabilities B8
///   (`body[2] & 0x1`) extends it by `0..=1`.
/// - None: no HT, VHT, or HE 6 GHz Capabilities element, so the station takes no A-MPDU.
pub fn sta_max_ampdu_bytes(ies: &[u8]) -> Option<usize> {
    let (mut ht, mut vht, mut he6, mut he_ext, mut eht_ext) = (None, None, None, 0u32, 0u32);
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let (eid, elen) = (ies[pos], ies[pos + 1] as usize);
        if pos + 2 + elen > ies.len() {
            break;
        }
        let body = &ies[pos + 2..pos + 2 + elen];
        if eid == EID_HT_CAPS && elen >= 3 {
            ht = Some(u32::from(body[2] & 0x3));
        } else if eid == EID_VHT_CAPS && elen >= 4 {
            vht = Some((u32::from_le_bytes([body[0], body[1], body[2], body[3]]) >> 23) & 0x7);
        } else if eid == EID_EXTENSION && elen >= 1 {
            match body[0] {
                EXT_HE_6GHZ_CAPS if elen >= 3 => he6 = Some(u32::from((body[1] >> 3) & 0x7)),
                EXT_HE_CAPS if elen >= 5 => he_ext = u32::from((body[4] >> 3) & 0x3),
                EXT_EHT_CAPS if elen >= 3 => eht_ext = u32::from(body[2] & 0x1),
                _ => {}
            }
        }
        pos += 2 + elen;
    }
    let (base, sat) = match vht.or(he6) {
        Some(e) => (e, 7),
        None => (ht?, 3),
    };
    let ext = if base == sat { he_ext + if he_ext == 3 { eht_ext } else { 0 } } else { 0 };
    let cap = if ext > 3 { MAX_EHT_AMPDU_BYTES } else { MAX_HE_AMPDU_BYTES };
    Some(((1usize << (13 + base + ext)) - 1).min(cap))
}

/// Linux IEEE80211_EHT_PHY_CAP4_EHT_MU_PPDU_4_EHT_LTF_08_GI (EHT PHY bit 35).
pub const EHT_PHY_CAP4_MU_4X_LTF_08_GI: u8 = 0x08;

/// Association PHY mode and, for EHT peers, the downlink GI supported by
/// both ends. The transmitter pairs GI 0 with 4x LTF and GI 1 with 2x LTF.
pub fn sta_phy(ies: &[u8], peer_mld: Option<[u8; 6]>) -> (&'static str, Option<u8>) {
    let (mut gi, mut has_he, mut has_vht, mut has_ht) = (peer_mld.map(|_| 1), false, false, false);
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let eid = ies[pos];
        let elen = ies[pos + 1] as usize;
        if pos + 2 + elen > ies.len() {
            break;
        }
        if eid == EID_EXTENSION && elen >= 1 {
            match ies[pos + 2] {
                // Extension identifier, two MAC capability bytes, nine PHY bytes.
                EXT_EHT_CAPS if elen >= 12 => {
                    let short = ies[pos + 2 + 1 + 2 + 4] & EHT_PHY_CAP4_MU_4X_LTF_08_GI != 0;
                    gi = Some(u8::from(!short));
                }
                EXT_HE_CAPS => has_he = true,
                _ => {}
            }
        } else if eid == EID_VHT_CAPS {
            has_vht = true;
        } else if eid == EID_HT_CAPS {
            has_ht = true;
        }
        pos += 2 + elen;
    }
    let mode = if peer_mld.is_some() { "11be MLO" }
    else if gi.is_some() { "11be" }
    else if has_he { "11ax" }
    else if has_vht { "11ac" }
    else if has_ht { "11n" }
    else { "Non-HT" };
    (mode, gi)
}

// ---------------------------------------------------------------------------
// Management & Control Frame Builders
// ---------------------------------------------------------------------------
pub fn build_mgmt_hdr(fc: u16, dur: u16, a1: &[u8; 6], a2: &[u8; 6], a3: &[u8; 6], seq_ctrl: u16) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..2].copy_from_slice(&fc.to_le_bytes());
    h[2..4].copy_from_slice(&dur.to_le_bytes());
    h[4..10].copy_from_slice(a1);
    h[10..16].copy_from_slice(a2);
    h[16..22].copy_from_slice(a3);
    h[22..24].copy_from_slice(&seq_ctrl.to_le_bytes());
    h
}

pub fn build_bar(ra: &[u8; 6], bssid: &[u8; 6], tid: u8, start_sn: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&0x0084u16.to_le_bytes());
    // Duration = SIFS (16 us) + 6 Mbps Compressed BA (32 B -> 68 us) = 84 us
    out.extend_from_slice(&84u16.to_le_bytes());
    out.extend_from_slice(ra);
    out.extend_from_slice(bssid);
    let bar_ctrl: u16 = (2 << 1) | (u16::from(tid & 0xF) << 12);
    out.extend_from_slice(&bar_ctrl.to_le_bytes());
    out.extend_from_slice(&((start_sn & 0xFFF) << 4).to_le_bytes());
    out
}

/// Build an IEEE 802.11 64-bit Compressed BlockAck control frame (`FC = 0x0094`, 32 B without FCS).
pub fn build_compressed_ba(ra: &[u8; 6], ta: &[u8; 6], tid: u8, ssn: u16, bitmap_u64: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&0x0094u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(ra);
    out.extend_from_slice(ta);
    let ba_ctrl: u16 = (2 << 1) | (u16::from(tid & 0xF) << 12);
    out.extend_from_slice(&ba_ctrl.to_le_bytes());
    out.extend_from_slice(&((ssn & 0xFFF) << 4).to_le_bytes());
    out.extend_from_slice(&bitmap_u64.to_le_bytes());
    out
}

pub fn build_addba_req(ra: &[u8; 6], bssid: &[u8; 6], seq_ctrl: u16, tid: u8, win_size: u16, start_sn: u16, dialog: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.extend_from_slice(&build_mgmt_hdr(0x00D0, 314, ra, bssid, bssid, seq_ctrl));
    out.push(3); // Block Ack Category
    out.push(0); // ADDBA Request
    out.push(dialog);
    let ba_param: u16 = 0x0002 | (u16::from(tid & 0xF) << 2) | (win_size.clamp(1, 256) << 6);
    out.extend_from_slice(&ba_param.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&((start_sn & 0xFFF) << 4).to_le_bytes());
    out
}

pub fn build_addba_resp(ra: &[u8; 6], bssid: &[u8; 6], seq_ctrl: u16, dialog: u8, ba_param: u16, status: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.extend_from_slice(&build_mgmt_hdr(0x00D0, 314, ra, bssid, bssid, seq_ctrl));
    out.push(3);
    out.push(1);
    out.push(dialog);
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&ba_param.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn build_eapol_mpdu(ra: &[u8; 6], bssid: &[u8; 6], seq_ctrl: u16, eapol_body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + eapol_body.len());
    out.extend_from_slice(&build_mgmt_hdr(0x0208, 44, ra, bssid, bssid, seq_ctrl));
    out.extend_from_slice(&LLC_SNAP_HDR);
    out.extend_from_slice(&EAPOL_ETHERTYPE);
    out.extend_from_slice(eapol_body);
    out
}

pub fn build_qos_null_poll(ra: &[u8; 6], bssid: &[u8; 6], seq_ctrl: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(26);
    out.extend_from_slice(&build_mgmt_hdr(0x02C8, 44, ra, bssid, bssid, seq_ctrl));
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn build_deauth_frame(ra: &[u8; 6], bssid: &[u8; 6], seq_ctrl: u16, reason: u16, disassoc: bool) -> Vec<u8> {
    let fc: u16 = if disassoc { 0x00A0 } else { 0x00C0 };
    let dur: u16 = if *ra == BROADCAST_MAC { 0 } else { 314 };
    let mut out = Vec::with_capacity(26);
    out.extend_from_slice(&build_mgmt_hdr(fc, dur, ra, bssid, bssid, seq_ctrl));
    out.extend_from_slice(&reason.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::MAX_PL_PSDU_BYTES;

    #[test]
    fn nominal_packet_padding_reads_back_from_he_and_eht_capabilities() {
        // Element: EID, length, extension ID, then MAC and PHY capabilities (HE 6 + 11 B, EHT 2 + 9 B).
        let he_phy = |ies: &[u8]| {
            let mut i = 0;
            loop {
                if ies[i] == EID_EXTENSION && ies[i + 2] == EXT_HE_CAPS {
                    return ies[i + 3 + 6..i + 3 + 6 + 11].to_vec();
                }
                i += 2 + usize::from(ies[i + 1]);
            }
        };
        for (us, he, eht) in [(0u8, 0u8, 0u8), (8, 1, 1), (16, 2, 2), (20, 2, 3)] {
            let h = he_phy(&build_prereq_ies(RadioBand::Ghz5, 36, 80, 42, 0, 13, true, us, 2));
            assert_eq!((h[9] & HE_PHY_CAP9_NOMINAL_PAD_MASK) >> HE_PHY_CAP9_NOMINAL_PAD_SHIFT, he, "HE {us} us");
            assert_eq!(h[6] & HE_PHY_CAP6_PPE_THRESHOLDS, 0);
            let e = build_eht_caps_ie(80, 7, us);
            assert_eq!(e[2], EXT_EHT_CAPS);
            let phy5 = e[3 + 2 + 5];
            assert_eq!((phy5 & EHT_PHY_CAP5_NOMINAL_PAD_MASK) >> EHT_PHY_CAP5_NOMINAL_PAD_SHIFT, eht, "EHT {us} us");
            assert_eq!(phy5 & EHT_PHY_CAP5_PPE_THRESHOLDS, 0);
        }
    }

    #[test]
    fn strict_eht_capabilities_ie_per_bw() {
        // AP 20 MHz -> 2B MAC + 9B PHY + 3B <=80MHz MCS/NSS = 14B body (+1B ext_id = 15B len)
        let ie20 = build_eht_caps_ie(20, 5, 0);
        assert_eq!(ie20[0], EID_EXTENSION);
        assert_eq!(ie20[1], 15);
        assert_eq!(ie20[2], EXT_EHT_CAPS);
        assert_eq!(ie20[5] & 0x06, 0x00); // B1(320MHz)=0, B2(242RU>20)=0
        assert_eq!(ie20[9], 0x00); // B32 6GHz DUP cleared
        assert_eq!(&ie20[14..17], &[0x11, 0x00, 0x00]); // MCS 0..9 only when max_eht_mcs=5

        // AP 80 MHz -> 2B MAC + 9B PHY + 3B MCS/NSS = 14B body (+1B ext_id = 15B len)
        let ie80 = build_eht_caps_ie(80, 11, 0);
        assert_eq!(ie80[1], 15);
        assert_eq!(ie80[5] & 0x06, 0x04); // B1=0, B2=1
        assert_eq!(ie80[9], 0x00);
        assert_eq!(&ie80[14..17], &[0x11, 0x11, 0x00]);

        // AP 160 MHz -> 2B MAC + 9B PHY + 6B MCS/NSS = 17B body (+1B ext_id = 18B len)
        let ie160 = build_eht_caps_ie(160, 13, 0);
        assert_eq!(ie160[1], 18);
        assert_eq!(ie160[5] & 0x06, 0x04); // B1=0, B2=1
        assert_eq!(ie160[9], 0x00);
        assert_eq!(&ie160[14..20], &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11]);

        // Prerequisite IEs: HT20-only (no HT40 bit 1), HT A-MPDU exp=2, HE A-MPDU ext=0 (32 KB), ZERO VHT IEs!
        let prereq = build_prereq_ies(RadioBand::Ghz5, 36, 80, 42, 0, 13, true, 0, 2);
        let mut pos = 0usize;
        let mut saw_ht_cap = false;
        let mut saw_he_cap = false;
        let mut saw_vht = false;
        while pos + 2 <= prereq.len() {
            let tag = prereq[pos];
            let len = prereq[pos + 1] as usize;
            let body = &prereq[pos + 2..pos + 2 + len];
            if tag == EID_HT_CAPS {
                saw_ht_cap = true;
                let ht_cap_info = u16::from_le_bytes([body[0], body[1]]);
                assert_eq!(ht_cap_info & 0x0002, 0, "HT40 Supported Channel Width must be cleared!");
                assert_eq!(ht_cap_info & 0x0040, 0, "HT40 Short GI must be cleared!");
                assert_eq!(body[2] & 0x03, 2, "HT A-MPDU Length Exponent for 32,767 bytes");
            }
            if tag == EID_EXTENSION && len >= 5 && body[0] == EXT_HE_CAPS {
                saw_he_cap = true;
                assert_eq!((body[4] >> 3) & 0x3, 0, "HE extension requires a saturated base");
            }
            if tag == EID_VHT_CAPS || tag == EID_VHT_OPERATION {
                saw_vht = true;
            }
            pos += 2 + len;
        }
        assert!(saw_ht_cap && saw_he_cap);
        assert!(!saw_vht, "VHT IEs must NOT be advertised!");

        // IEEE 802.11 §11.8.8 CSA IE (ID 37) + Wide Bandwidth Channel Switch IE (ID 194)
        let csa = build_csa_ie(1, 149, 5);
        assert_eq!(csa, vec![EID_CSA, 3, 1, 149, 5]);
        let wb80 = build_wide_bw_cs_ie(80, 155, 0);
        assert_eq!(wb80, vec![EID_WIDE_BW_CS, 3, 1, 155, 0]);
        let wb40 = build_wide_bw_cs_ie(40, 151, 0);
        assert_eq!(wb40, vec![EID_WIDE_BW_CS, 3, 0, 151, 0]);
        let wb160 = build_wide_bw_cs_ie(160, 106, 114);
        assert_eq!(wb160, vec![EID_WIDE_BW_CS, 3, 1, 106, 114]);
    }

    #[test]
    fn ampdu_pack_unwrap_and_eth_roundtrip() {
        let mut eth = vec![0u8; 1500];
        eth[0..6].copy_from_slice(&[0x94, 0x8B, 0xC1, 0x42, 0x10, 0x01]);
        eth[6..12].copy_from_slice(&[0x02, 0x53, 0x44, 0x58, 0x01, 0x08]);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        for i in 14..1500 { eth[i] = (i & 0xFF) as u8; }

        let bssid = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
        let da = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x01];
        let mut mpdus = Vec::new();
        for sn in 0..5u16 {
            mpdus.push(eth_to_80211_qos(&eth, &bssid, &da, true, 0, 0, sn).unwrap());
        }
        let psdu = build_ampdu_psdu(&mpdus, true, MAX_PL_PSDU_BYTES).unwrap();
        assert!(psdu.len() > 7500 && psdu.len() <= MAX_PL_PSDU_BYTES);
        let (unwrapped, bad) = unwrap_ampdu_psdu(&psdu);
        assert_eq!(bad, 0);
        assert_eq!(unwrapped.len(), 5);
        assert_eq!(unwrapped[0], mpdus[0]);

        // P0-2: Corrupt delimiter #0 AND corrupt MPDU #2 FCS -> PL-identical 4-byte resync recovers
        // MPDUs #1, #3, #4 cleanly without aborting at the first bad delimiter!
        let mut damaged = psdu.clone();
        let sub_stride = 4 + ((mpdus[0].len() + 4 + 3) & !3);
        damaged[2] ^= 0xFF; // corrupt delimiter #0 CRC8
        damaged[2 * sub_stride + 20] ^= 0x55; // corrupt MPDU #2 payload -> FCS mismatch
        let (resynced, bad_cnt) = unwrap_ampdu_psdu(&damaged);
        assert_eq!(resynced.len(), 3, "must recover MPDUs 1, 3, 4 after delim #0 & FCS #2 corruption");
        assert_eq!(resynced[0], mpdus[1]);
        assert_eq!(resynced[1], mpdus[3]);
        assert_eq!(resynced[2], mpdus[4]);
        assert_eq!(bad_cnt, 2, "1 bad delimiter gap + 1 bad FCS subframe");
    }

    #[test]
    fn a_station_s_a_mpdu_limit_follows_its_vht_or_ht_exponent() {
        let ht = |e: u8| [EID_HT_CAPS, 26, 0x6f, 0x01, e].iter().copied().chain([0u8; 23]).collect::<Vec<u8>>();
        let vht = |e: u32| [EID_VHT_CAPS, 12].iter().copied().chain((e << 23).to_le_bytes()).chain([0u8; 8]).collect::<Vec<u8>>();
        let he = |ext: u8| ext_ie(EXT_HE_CAPS, &[0, 0, 0, (ext & 3) << 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let he6 = |e: u8| ext_ie(EXT_HE_6GHZ_CAPS, &[(e & 7) << 3, 0x06]);
        let eht = |ext: u8| ext_ie(EXT_EHT_CAPS, &[0x03, ext & 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(sta_max_ampdu_bytes(&[]), None);
        assert_eq!(sta_max_ampdu_bytes(&ht(0)), Some(8_191));
        assert_eq!(sta_max_ampdu_bytes(&ht(3)), Some(65_535));
        assert_eq!(sta_max_ampdu_bytes(&[ht(3), vht(0)].concat()), Some(8_191), "VHT decides when present");
        assert_eq!(sta_max_ampdu_bytes(&[ht(0), vht(7)].concat()), Some(1_048_575));
        // HE/EHT STA associating without VHT_CAPS (SWiFi AP omits VHT).
        assert_eq!(sta_max_ampdu_bytes(&[ht(3), he(1)].concat()), Some(131_071));
        assert_eq!(sta_max_ampdu_bytes(&[ht(3), he(2)].concat()), Some(262_143));
        assert_eq!(sta_max_ampdu_bytes(&[ht(3), he(3)].concat()), Some(524_287));
        assert_eq!(sta_max_ampdu_bytes(&[ht(3), he(3), eht(1)].concat()), Some(1_048_575));
        assert_eq!(sta_max_ampdu_bytes(&[ht(3), he(2), eht(1)].concat()), Some(262_143));
        // Unsaturated base ignores HE/EHT extensions per IEEE 802.11ax/be.
        assert_eq!(sta_max_ampdu_bytes(&[ht(2), he(3), eht(1)].concat()), Some(32_767));
        assert_eq!(sta_max_ampdu_bytes(&[vht(6), he(3), eht(1)].concat()), Some(524_287));
        // Saturated VHT / HE 6 GHz base + HE + EHT extensions.
        assert_eq!(sta_max_ampdu_bytes(&[vht(7), he(3)].concat()), Some(MAX_HE_AMPDU_BYTES));
        assert_eq!(sta_max_ampdu_bytes(&[vht(7), he(3), eht(1)].concat()), Some(MAX_EHT_AMPDU_BYTES));
        assert_eq!(sta_max_ampdu_bytes(&[he6(7), he(3), eht(1)].concat()), Some(MAX_EHT_AMPDU_BYTES));
    }

    #[test]
    fn prereq_ies_advertise_2g4_40mhz_when_configured() {
        let ies = build_prereq_ies(RadioBand::Ghz2, 6, 40, 8, 0, 13, true, 0, 3);
        let (mut pos, mut ht_w40, mut hto_b1, mut he_b0) = (0usize, false, 0u8, 0u8);
        while pos + 2 <= ies.len() {
            let (tag, len) = (ies[pos], ies[pos + 1] as usize);
            let body = &ies[pos + 2..pos + 2 + len];
            if tag == EID_HT_CAPS {
                ht_w40 = (u16::from_le_bytes([body[0], body[1]]) & 0x0002) != 0;
            } else if tag == EID_HT_OPERATION {
                hto_b1 = body[1];
            } else if tag == EID_EXTENSION && len >= 8 && body[0] == EXT_HE_CAPS {
                he_b0 = body[7];
            }
            pos += 2 + len;
        }
        assert!(ht_w40, "2.4 GHz 40 MHz must set HT40 Supported Channel Width");
        assert_eq!(hto_b1, 0x05, "ch 6 -> center 8 must set SCA (1) + STA Channel Width (4)");
        assert_eq!(he_b0 & 0x02, 0x02, "2.4 GHz 40 MHz must set HE Channel Width Set B0");
    }

    #[test]
    fn rnr_ie_uses_20mhz_primary_operating_class_for_5ghz_partners() {
        let bssid = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
        let rnr_ch36 = build_rnr_ie(1, bssid, 36, RadioBand::Ghz5, b"Siderix-WiFi8-MLO");
        assert_eq!(rnr_ch36[0], EID_RNR);
        assert_eq!(rnr_ch36[4], 115, "5 GHz ch 36 @ 80 MHz must use 20 MHz op class 115, not 128");
        assert_eq!(rnr_ch36[5], 36);
        let rnr_ch149 = build_rnr_ie(1, bssid, 149, RadioBand::Ghz5, b"Siderix-WiFi8-MLO");
        assert_eq!(rnr_ch149[4], 125);
        assert_eq!(rnr_ch149[5], 149);
        let rnr_2g4 = build_rnr_ie(0, bssid, 6, RadioBand::Ghz2, b"Siderix-WiFi8-MLO");
        assert_eq!(rnr_2g4[4], 81);
        assert_eq!(rnr_2g4[5], 6);
    }
}
