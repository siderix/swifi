// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Deterministic Closed-Loop STA MLD Simulation & Regression Test Suite (`swifi` v0.9.6).
//!
//! Exercises the full `Wifi8AccessPoint` + `BlockAckTxWindow` + `BlockAckRxWindow` + `RouterState`
//! control and data planes against a virtual-time RF medium (`SimMedium`) and real IEEE 802.11be
//! MLD station emulator (`SimStaMld`) with zero wall-clock sleeps or flakiness.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use swifi::abi::*;
use swifi::api::{run_acs_scan_on_state, RouterState};
use swifi::config::RouterConfig;
use swifi::hw::{
    DataPlane, EthCsr, HwCtrlPatch, MmioSnapshot, RadioHal, RfdcDiag, RfdcLinkPatch, RxEvent,
    Mm2sEnd, TxParams, TxPathStatus,
};
use swifi::mac::blockack::BlockAckRxWindow;
use swifi::mac::frame::*;
use swifi::mac::Wifi8AccessPoint;

const AP_MLD_MAC: [u8; 6] = [0x02, 0x53, 0x44, 0x58, 0x01, 0x08];
const STA1_L0: [u8; 6] = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x01];
const STA1_L1: [u8; 6] = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x02];
const STA1_MLD: [u8; 6] = [0x94, 0x8B, 0xC1, 0x42, 0x10, 0x00];
const STA2_L0: [u8; 6] = [0xAA, 0x01, 0x31, 0xF3, 0x64, 0xFD];

#[derive(Clone, Debug)]
struct ScheduledRx {
    deliver_at_ns: u64,
    event: RxEvent,
}

#[derive(Clone, Debug)]
struct SimTxRecord {
    link_id: u8,
    params: TxParams,
    payload: Vec<u8>,
}

/// Independent IEEE 802.11be STA MLD emulator with per-TID 64-entry RX scoreboard,
/// real Compressed BlockAck (`0x0094`) and Ordinary ACK (`0x00D4`) generation, and
/// exact delivered-packet tracking.
struct SimStaMld {
    sta_key: [u8; 6],
    link_macs: HashMap<u8, [u8; 6]>,
    rx_wins: HashMap<u8, BlockAckRxWindow>,
    delivered_seqs: HashSet<u32>,
    delivered_order: Vec<u32>,
    duplicate_deliveries: u64,
    ba_sent_count: u64,
    ack_sent_count: u64,
    bar_rx_count: u64,
    /// Per-link RF impairment: drop EHT PPDUs transmitted at `mcs > max_clean_mcs`.
    max_clean_mcs: [u8; 2],
    /// Deterministic selective drop of specific `(link_id, sn)` first-attempt deliveries.
    drop_sn_once: HashSet<(u8, u16)>,
    /// Drop the next N Compressed BAs (simulates lost UL BA while DL data arrived cleanly!).
    drop_next_bas: usize,
    /// Delay the next Compressed BA by `delay_ba_extra_ns`.
    delay_ba_extra_ns: u64,
    /// Send `dup_ba_copies` extra duplicate copies of every generated Compressed BA.
    dup_ba_copies: usize,
    /// Drop all frames on a link (simulates hard RF fade).
    drop_all_on_link: [bool; 2],
    /// When true, emit frame-anchored Compressed BAs (`SSN = first decoded SN, bit 0 = 1`)
    /// to verify `P0-6` never grants fake ACK credit for missing leading SNs behind `SSN`.
    frame_anchored_ba: bool,
    /// Last BA frame produced per TID (for manual delayed/duplicate replay tests).
    last_ba_frame: HashMap<(u8, u8), Vec<u8>>,
    /// Pairwise key `(cipher, TK, MLD AAD addresses)`: protected frames are decrypted and their
    /// packet numbers checked per TID after BlockAck reordering, as a receiver does.
    ptk: Option<(u8, Vec<u8>, Option<([u8; 6], [u8; 6])>)>,
    last_pn: HashMap<u8, u64>,
}

impl SimStaMld {
    fn new(sta_key: [u8; 6], link1_mac: Option<[u8; 6]>) -> Self {
        let mut link_macs = HashMap::new();
        link_macs.insert(0, sta_key);
        if let Some(m1) = link1_mac {
            link_macs.insert(1, m1);
        }
        Self {
            sta_key,
            link_macs,
            rx_wins: HashMap::new(),
            delivered_seqs: HashSet::new(),
            delivered_order: Vec::new(),
            duplicate_deliveries: 0,
            ba_sent_count: 0,
            ack_sent_count: 0,
            bar_rx_count: 0,
            max_clean_mcs: [13, 13],
            drop_sn_once: HashSet::new(),
            drop_next_bas: 0,
            delay_ba_extra_ns: 0,
            dup_ba_copies: 0,
            drop_all_on_link: [false, false],
            frame_anchored_ba: false,
            last_ba_frame: HashMap::new(),
            ptk: None,
            last_pn: HashMap::new(),
        }
    }

    /// Receiver after reordering: decrypt a protected MPDU (MIC must verify) and drop it, as a
    /// receiver does, when its packet number is not above the last one of its class (TID, or 16
    /// for non-QoS data). A drop is a test failure: the AP lost a frame the station received.
    fn deliver(&mut self, mpdu_no_fcs: &[u8]) {
        if mpdu_no_fcs.len() < 24 || mpdu_no_fcs[1] & 0x40 == 0 {
            self.record_payload_tag(mpdu_no_fcs);
            return;
        }
        let (cipher, tk, mld) = self.ptk.clone().expect("protected frame to a station model without a key");
        let ov = mld.map(|(sta, ap)| (sta, ap, <[u8; 6]>::try_from(&mpdu_no_fcs[16..22]).unwrap()));
        let (plain, pn, _) = if cipher == CRYPTO_MODE_GCMP256 {
            swifi::mac::security::gcmp256_decrypt(&tk, mpdu_no_fcs, ov)
        } else {
            swifi::mac::security::ccmp128_decrypt(&tk, mpdu_no_fcs, ov)
        }
        .expect("station model: MIC failure");
        let class = swifi::mac::security::data_pn_class(&plain);
        let last = self.last_pn.entry(class).or_insert(0);
        assert!(pn > *last, "station {:02x?} class {class}: PN {pn} not above {last} after reordering (receiver drops it)", self.sta_key);
        *last = pn;
        self.record_payload_tag(&plain);
    }

    fn owns_ra(&self, link_id: u8, ra: &[u8; 6]) -> bool {
        self.link_macs.get(&link_id) == Some(ra) || *ra == self.sta_key
    }

    fn record_payload_tag(&mut self, mpdu_no_fcs: &[u8]) {
        // Unpack LLC/SNAP payload's 4-byte sequence tag written by `make_tagged_eth`.
        if mpdu_no_fcs.len() < 40 {
            return;
        }
        let fc = u16::from_le_bytes([mpdu_no_fcs[0], mpdu_no_fcs[1]]);
        let fsub = (fc >> 4) & 0xF;
        let hdr_len = if (fsub & 0x8) != 0 { 26usize } else { 24usize };
        if mpdu_no_fcs.len() >= hdr_len + 12 && &mpdu_no_fcs[hdr_len..hdr_len + 6] == &swifi::mac::security::LLC_SNAP_HDR {
            let off = hdr_len + 8;
            if mpdu_no_fcs.len() >= off + 4 && &mpdu_no_fcs[off..off + 4] == b"TAG!" && mpdu_no_fcs.len() >= off + 8 {
                let tag = u32::from_le_bytes([
                    mpdu_no_fcs[off + 4],
                    mpdu_no_fcs[off + 5],
                    mpdu_no_fcs[off + 6],
                    mpdu_no_fcs[off + 7],
                ]);
                if self.delivered_seqs.insert(tag) {
                    self.delivered_order.push(tag);
                } else {
                    self.duplicate_deliveries += 1;
                }
            }
        }
    }
}

/// Deterministic virtual-time RF medium + PL MMIO mock implementing `RadioHal`.
struct SimMedium {
    now_ns: u64,
    link_enabled: [bool; 2],
    tx_gpio: [u32; 2],
    rx_gpio: [u32; 2],
    mlo_cfg: u32,
    ctrl_gpio: u32,
    cca: [u16; 2],
    sifs_us: f64,
    tdd_en: bool,
    rfdc: RfdcDiag,
    eth_csr: EthCsr,
    /// Per-link air busy cursor so queued bursts serialize faithfully on air.
    air_busy_until_ns: [u64; 2],
    /// Deterministic CSMA deferral sequence (nanoseconds) cycled on each TX per link.
    csma_jitter_seq_ns: Vec<u64>,
    csma_jitter_idx: usize,
    /// Injectable DMA failures (returns Err without touching air or STA).
    fail_next_tx: usize,
    /// The record path's accounting, run on every send exactly as on the board.
    tx_path: TxPathStatus,
    /// How the next sends' MM2S transfers end (`fail_next_tx` = an error bit); empty = idle at once.
    dma_script: VecDeque<(Option<u32>, Mm2sEnd)>,
    /// `Some` = a radio register with this ABI revision.
    abi_rev: Option<u8>,
    /// ABI rev 2 radio: `(phy_status2, phy_status3)`; `None` = an older radio.
    crypto_fifo: VecDeque<u32>,
    phy2_words: Option<(u32, u32)>,
    rx_carrier_cfg_writes: Vec<u32>,
    fail_next_bar: usize,
    /// Hold STA BA/ACK generation in `pending_rx` until `now_ns >= deliver_at_ns`.
    pending_rx: Vec<ScheduledRx>,
    tx_log: Vec<SimTxRecord>,
    stas: BTreeMap<[u8; 6], SimStaMld>,
    /// When `false`, medium only records TX and does not auto-reply with STA ACK/BA.
    auto_sta_reply: bool,
    reset_log: Vec<String>,
    crypto_key_log: Vec<u8>,
    crypto_v11: bool,
    /// `PHY_CAP_RX_VERIFIED`: the radio marks every MPDU it decrypted.
    rx_verified: bool,
    /// `PHY_CAP_RX_MARK_IGNORES_BUSY`: the simulated radio has no busy bit to leak into the mark.
    rx_mark_ignores_busy: bool,
    fastpath_v11: bool,
    psdu_64k: bool,
    crypto_v11_log: Vec<(CryptoKeyCmdV11, Vec<u8>)>,
    fp_cmd_log: Vec<(u32, Vec<u32>)>,
    /// PL `wifi8_crypto` TX model: `PHY_CAP_CRYPTO_PN_SN` bitstream (else v11d numbering).
    crypto_pn_sn: bool,
    pl_slots: [Option<PlKeySlot>; 6],
    protected_net: bool,
    /// Plain data frames blocked in a protected network; must stay 0 unless `allow_blocked`.
    tx_blocked: u32,
    allow_blocked: bool,
    /// `(link, MPDU)` as the PL sent it (after its crypto stage).
    pl_tx_log: Vec<(u8, Vec<u8>)>,
}

/// One PL key slot of the TX model: 0..3 stations, 4..5 group keys of link 0 / 1.
#[derive(Clone, Debug)]
struct PlKeySlot {
    cipher: u8,
    key_id: u8,
    tk: Vec<u8>,
    macs: Vec<[u8; 6]>,
    mld: Option<([u8; 6], [u8; 6])>,
    ctr: u64,
    sn_top: [u64; 16],
}

impl Drop for SimMedium {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.allow_blocked || self.tx_blocked == 0, "{} plain data frames blocked by the PL", self.tx_blocked);
        }
    }
}

impl SimMedium {
    fn new(ap_bssid: [u8; 6]) -> Self {
        let _ = ap_bssid;
        let mlo_cfg = Wifi8MloMeta::pack(
            MLO_MODE_LINK0,
            false,
            false,
            0x0F,
            0,
            0,
            false,
            13,
            true,
            true,
            false,
            2,
            true,
        )
        .0;
        let ctrl_gpio = pack_ctrl_gpio(true, true, true, true, true, 4096, false, false, false, 0.0, false, false);
        Self {
            now_ns: 1_000_000_000, // 1.0 s virtual epoch
            link_enabled: [true, true],
            tx_gpio: [0x3, 0x3],
            rx_gpio: [0x3, 0x3],
            mlo_cfg,
            ctrl_gpio,
            cca: [2048, 4096],
            sifs_us: 0.0,
            tdd_en: true,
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
            eth_csr: EthCsr { link_up: true, rx_frames: 0, rx_drops: 0, tx_frames: 0 },
            air_busy_until_ns: [0, 0],
            csma_jitter_seq_ns: Vec::new(),
            csma_jitter_idx: 0,
            fail_next_tx: 0,
            tx_path: TxPathStatus::default(),
            dma_script: VecDeque::new(),
            abi_rev: None,
            crypto_fifo: VecDeque::new(),
            phy2_words: None,
            rx_carrier_cfg_writes: Vec::new(),
            fail_next_bar: 0,
            pending_rx: Vec::new(),
            tx_log: Vec::new(),
            stas: BTreeMap::new(),
            auto_sta_reply: true,
            reset_log: Vec::new(),
            crypto_key_log: Vec::new(),
            crypto_v11: false,
            rx_verified: false,
            rx_mark_ignores_busy: true,
            fastpath_v11: false,
            psdu_64k: false,
            crypto_v11_log: Vec::new(),
            fp_cmd_log: Vec::new(),
            crypto_pn_sn: false,
            pl_slots: Default::default(),
            protected_net: false,
            tx_blocked: 0,
            allow_blocked: false,
            pl_tx_log: Vec::new(),
        }
    }

    /// PL crypto stage on one TX MPDU (no FCS), following `crypto_ctrl`: encrypt unprotected data
    /// (not EAPOL, not null) for a matching slot; in a protected network block the rest.
    fn pl_crypto_tx(&mut self, link: u8, m: Vec<u8>) -> Vec<u8> {
        if m.len() < 24 {
            return m;
        }
        let (ft, fsub, prot) = ((m[0] >> 2) & 3, m[0] >> 4, m[1] & 0x40 != 0);
        let a4 = m[1] & 3 == 3;
        let qos = ft == 2 && m[0] & 0x80 != 0;
        let hl = 24 + if a4 { 6 } else { 0 } + if qos { 2 } else { 0 } + if m[1] & 0x80 != 0 && qos { 4 } else { 0 };
        let eapol = m.len() >= hl + 8 && m[hl..hl + 8] == [0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e];
        if prot || ft != 2 || fsub == 4 || fsub == 12 || eapol {
            return m;
        }
        let ra: [u8; 6] = m[4..10].try_into().unwrap();
        let idx = if ra[0] & 1 != 0 {
            Some(4 + usize::from(link & 1)).filter(|&i| self.pl_slots[i].is_some())
        } else {
            (0..4).find(|&i| self.pl_slots[i].as_ref().is_some_and(|k| k.macs.contains(&ra)))
        };
        let Some(i) = idx else {
            if !self.protected_net {
                return m;
            }
            self.tx_blocked += 1;
            let mut b = m;
            b[hl..].fill(0);
            return b;
        };
        let pn_sn = self.crypto_pn_sn;
        let k = self.pl_slots[i].as_mut().unwrap();
        let pn = if pn_sn && qos && i < 4 {
            let tid = usize::from(m[hl - 2] & 0xF);
            let (top, sn) = (k.sn_top[tid], u64::from(u16::from_le_bytes([m[22], m[23]]) >> 4));
            let d = sn.wrapping_sub(top) & 0xFFF;
            let n = if d < 2048 { top + d } else { top + d - 4096 };
            k.sn_top[tid] = k.sn_top[tid].max(n);
            (n << 5) | tid as u64
        } else {
            k.ctr += 1;
            if pn_sn { (k.ctr << 5) | 16 } else { k.ctr }
        };
        let ov = k.mld.map(|(sta, ap)| (sta, ap, <[u8; 6]>::try_from(&m[16..22]).unwrap()));
        if k.cipher == CRYPTO_MODE_GCMP256 {
            swifi::mac::security::gcmp256_encrypt(&k.tk, &m, pn, k.key_id, ov).unwrap()
        } else {
            swifi::mac::security::ccmp128_encrypt(&k.tk, &m, pn, k.key_id, ov).unwrap()
        }
    }

    fn add_sta(&mut self, sta: SimStaMld) {
        self.stas.insert(sta.sta_key, sta);
    }

    fn next_csma_delay_ns(&mut self) -> u64 {
        if self.csma_jitter_seq_ns.is_empty() {
            return 0;
        }
        let d = self.csma_jitter_seq_ns[self.csma_jitter_idx % self.csma_jitter_seq_ns.len()];
        self.csma_jitter_idx = self.csma_jitter_idx.wrapping_add(1);
        d
    }

    fn make_rx_event(link_id: u8, mpdu_no_fcs: &[u8], rssi_dbm: i32, fmt: u8) -> RxEvent {
        let psdu = append_ieee_fcs(mpdu_no_fcs);
        let rssi_code = ((rssi_dbm + 100).clamp(1, 63)) as u32;
        let word1 = (psdu.len() as u32) | (1 << 20) | (rssi_code << 26);
        let status = (psdu.len() as u32 & 0xFFF)
            | (1 << 12)
            | (1 << 13)
            | (1 << 14)
            | ((u32::from(fmt) & 0xF) << 24)
            | (if link_id == 1 { 1 << 30 } else { 0 });
        RxEvent::Frame { psdu, status, mlo_meta: 0, word1 }
    }

    fn enqueue_rx(&mut self, deliver_at_ns: u64, event: RxEvent) {
        self.pending_rx.push(ScheduledRx { deliver_at_ns, event });
    }

    fn next_event_time(&self) -> Option<u64> {
        self.pending_rx.iter().map(|r| r.deliver_at_ns).min()
    }

    fn process_sta_air_tx(&mut self, link_id: u8, payload: &[u8], params: &TxParams, mpdus: Vec<Vec<u8>>, is_ampdu: bool) {
        if !self.auto_sta_reply {
            return;
        }
        let lid = (link_id as usize).min(1);
        let csma_ns = self.next_csma_delay_ns();
        let air_us = if params.fmt != FMT_NON_HT {
            (eht_ppdu_duration_us(payload.len(), params.bw, params.rate_idx, params.gi_idx).ceil() as u64) + 16
        } else {
            let mbps = RATE_IDX_TO_MBPS[(params.rate_idx as usize).min(7)] as f64;
            44 + ((((payload.len() + 4) * 8) as f64) / mbps) as u64
        };
        let tx_start = self.air_busy_until_ns[lid].max(self.now_ns).saturating_add(csma_ns);
        let tx_end = tx_start.saturating_add(air_us * 1000);
        let ack_end = tx_end.saturating_add(84_000); // SIFS + ACK/BA airtime
        self.air_busy_until_ns[lid] = ack_end;

        if mpdus.is_empty() {
            return;
        }

        let first = &mpdus[0];
        if first.len() < 16 {
            return;
        }
        let mut ra = [0u8; 6];
        ra.copy_from_slice(&first[4..10]);
        let mut ta = [0u8; 6];
        ta.copy_from_slice(&first[10..16]);

        let target_key = self
            .stas
            .iter()
            .find(|(_, s)| s.owns_ra(link_id, &ra))
            .map(|(&k, _)| k);
        let Some(sta_key) = target_key else {
            return;
        };

        let fc0 = u16::from_le_bytes([first[0], first[1]]);
        let ftype0 = (fc0 >> 2) & 0x3;
        let fsub0 = (fc0 >> 4) & 0xF;

        let mut out_rx: Vec<(u64, RxEvent)> = Vec::new();
        {
            let sta = self.stas.get_mut(&sta_key).unwrap();
            if sta.drop_all_on_link[lid] {
                return;
            }
            // Control BAR (fsub = 8) -> reply with Compressed BA reflecting exact STA scoreboard
            if ftype0 == 1 && fsub0 == 8 && first.len() >= 20 {
                sta.bar_rx_count += 1;
                let bar_ctrl = u16::from_le_bytes([first[16], first[17]]);
                let tid = ((bar_ctrl >> 12) & 0xF) as u8;
                let bar_ssn = (u16::from_le_bytes([first[18], first[19]]) >> 4) & 0xFFF;
                let win = sta
                    .rx_wins
                    .entry(tid)
                    .or_insert_with(|| BlockAckRxWindow::new(64, bar_ssn));
                let (_flushed, ssn, bmp) = win.on_bar(bar_ssn);
                let sta_mac = *sta.link_macs.get(&link_id).unwrap_or(&sta.sta_key);
                let ba = build_compressed_ba(&ta, &sta_mac, tid, ssn, bmp);
                sta.ba_sent_count += 1;
                sta.last_ba_frame.insert((link_id, tid), ba.clone());
                out_rx.push((ack_end, Self::make_rx_event(link_id, &ba, -52, FMT_NON_HT)));
            } else if ftype0 == 2 {
                // Data / QoS-Data: apply SNR MCS impairment on EHT/UHR PPDUs
                if is_ampdu && params.rate_idx > sta.max_clean_mcs[lid] {
                    return; // PHY decode fail -> STA hears nothing, sends no BA/ACK!
                }
                let is_qos = (fsub0 & 0x8) != 0;
                if is_ampdu && is_qos {
                    // Process every subframe through the STA's 64-entry BlockAckRxWindow
                    // (strictly pre-initialized from ADDBA `start_sn`, never concealing leading loss!).
                    let mut last_tid = 0u8;
                    let mut any_ok = false;
                    let mut decoded_sns: Vec<u16> = Vec::with_capacity(mpdus.len());
                    let is_eof_smpdu = payload.len() >= 4 && (payload[0] & 1) != 0 && mpdus.len() == 1;
                    for m in &mpdus {
                        if m.len() < 26 {
                            continue;
                        }
                        let sc = u16::from_le_bytes([m[22], m[23]]);
                        let sn = (sc >> 4) & 0xFFF;
                        let tid = m[24] & 0xF;
                        last_tid = tid;
                        if sta.drop_sn_once.remove(&(link_id, sn)) {
                            continue; // Selective single-MPDU corruption!
                        }
                        any_ok = true;
                        decoded_sns.push(sn);
                        let win = sta
                            .rx_wins
                            .entry(tid)
                            .or_insert_with(|| BlockAckRxWindow::new(64, sn));
                        let prev_dups = win.dup_drops;
                        let delivered = win.receive_mpdu(sn, m.clone());
                        if win.dup_drops > prev_dups {
                            // Already seen SN in STA scoreboard; still ACKed via BA/ACK!
                        }
                        for dm in delivered {
                            sta.deliver(&dm);
                        }
                    }
                    if !any_ok {
                        return;
                    }
                    if sta.drop_next_bas > 0 {
                        sta.drop_next_bas -= 1;
                        return; // Simulate dropped UL BA/ACK even though MPDUs arrived!
                    }
                    let ba_t = ack_end.saturating_add(sta.delay_ba_extra_ns);
                    sta.delay_ba_extra_ns = 0;
                    // P1-6: IEEE 802.11 §9.7.3 S-MPDU (`EOF=1`, single MPDU) elicits a real
                    // 14 B Ordinary ACK (`0x00D4`), NOT a Compressed BlockAck!
                    if is_eof_smpdu && !sta.frame_anchored_ba {
                        let mut ack = Vec::with_capacity(10);
                        ack.extend_from_slice(&0x00D4u16.to_le_bytes());
                        ack.extend_from_slice(&0u16.to_le_bytes());
                        ack.extend_from_slice(&ta);
                        sta.ack_sent_count += 1;
                        out_rx.push((ba_t, Self::make_rx_event(link_id, &ack, -50, FMT_NON_HT)));
                    } else {
                        let (ssn, bmp) = if sta.frame_anchored_ba {
                            let base_sn = decoded_sns[0];
                            let mut fb = 0u64;
                            for &s in &decoded_sns {
                                let d = s.wrapping_sub(base_sn) & 0xFFF;
                                if d < 64 {
                                    fb |= 1u64 << d;
                                }
                            }
                            (base_sn, fb)
                        } else {
                            sta.rx_wins.get(&last_tid).unwrap().current_ba_state()
                        };
                        let sta_mac = *sta.link_macs.get(&link_id).unwrap_or(&sta.sta_key);
                        let ba = build_compressed_ba(&ta, &sta_mac, last_tid, ssn, bmp);
                        sta.last_ba_frame.insert((link_id, last_tid), ba.clone());
                        sta.ba_sent_count += 1;
                        out_rx.push((ba_t, Self::make_rx_event(link_id, &ba, -50, FMT_NON_HT)));
                        for c in 0..sta.dup_ba_copies {
                            out_rx.push((
                                ba_t.saturating_add((c as u64 + 1) * 50_000),
                                Self::make_rx_event(link_id, &ba, -50, FMT_NON_HT),
                            ));
                        }
                    }
                } else {
                    // Non-HT unicast Data frame -> deliver immediately and reply with Ordinary ACK (`0x00D4`)
                    sta.deliver(first);
                    let mut ack = Vec::with_capacity(10);
                    ack.extend_from_slice(&0x00D4u16.to_le_bytes());
                    ack.extend_from_slice(&0u16.to_le_bytes());
                    ack.extend_from_slice(&ta);
                    sta.ack_sent_count += 1;
                    out_rx.push((ack_end, Self::make_rx_event(link_id, &ack, -50, FMT_NON_HT)));
                }
            }
        }
        for (t, ev) in out_rx {
            self.enqueue_rx(t, ev);
        }
    }
}

impl DataPlane for SimMedium {
    fn tx_frame(&mut self, payload: &[u8], params: &TxParams) -> Result<(), String> {
        let link_id = ((params.mlo_meta >> 12) & 0x3) as u8;
        if (link_id == 0 && !self.link_enabled[0]) || (link_id == 1 && !self.link_enabled[1]) {
            return Err(format!("link {link_id} is disabled"));
        }
        // Strictly validate descriptor length via checked `Wifi8Ctrl::try_pack_cap`
        let psdu_len = payload.len() + params.psdu_extra_bytes + if params.append_fcs { 4 } else { 0 };
        let pl_cap = if link_id == 0 && self.psdu_64k {
            MAX_PL_PSDU_BYTES_64K
        } else {
            MAX_PL_PSDU_BYTES
        };
        let _ = Wifi8Ctrl::try_pack_cap(
            psdu_len, params.fmt, params.rate_idx, params.gi_idx, params.ldpc2x,
            params.bss_color, true, params.append_fcs, params.scram_seed, 0, params.bw,
            false, 0, params.sta_id, pl_cap,
        )?;
        // Check if this is a BAR and BAR failure injection is active
        let is_bar = params.fmt == FMT_NON_HT && payload.len() >= 2 && u16::from_le_bytes([payload[0], payload[1]]) == 0x0084;
        if is_bar && self.fail_next_bar > 0 {
            self.fail_next_bar -= 1;
            return Err("injected BAR DMA busy".into());
        }
        let (slow_sr, end) = if self.fail_next_tx > 0 {
            self.fail_next_tx -= 1;
            (None, Mm2sEnd::ErrorBit(0x0000_4011))
        } else {
            self.dma_script.pop_front().unwrap_or((None, Mm2sEnd::Idle))
        };
        if self.tx_path.record(slow_sr, end) {
            return Err(self.tx_path.last_event.clone().unwrap());
        }
        self.tx_log.push(SimTxRecord {
            link_id,
            params: params.clone(),
            payload: payload.to_vec(),
        });
        self.eth_csr.tx_frames = self.eth_csr.tx_frames.wrapping_add(1);
        // A-MPDU or single MPDU, then the PL crypto stage on each MPDU.
        let (mpdus, is_ampdu): (Vec<Vec<u8>>, bool) = if params.fmt != FMT_NON_HT {
            let (ms, bad) = unwrap_ampdu_psdu(payload);
            assert_eq!(bad, 0, "AP emitted corrupt A-MPDU delimiter or FCS!");
            (ms, true)
        } else {
            (vec![payload.to_vec()], false)
        };
        let mpdus: Vec<Vec<u8>> = mpdus.into_iter().map(|m| self.pl_crypto_tx(link_id, m)).collect();
        self.pl_tx_log.extend(mpdus.iter().map(|m| (link_id, m.clone())));
        self.process_sta_air_tx(link_id, payload, params, mpdus, is_ampdu);
        Ok(())
    }

    fn poll_rx(&mut self) -> Option<RxEvent> {
        let pos = self
            .pending_rx
            .iter()
            .enumerate()
            .filter(|(_, r)| r.deliver_at_ns <= self.now_ns)
            .min_by_key(|(_, r)| r.deliver_at_ns)
            .map(|(i, _)| i)?;
        Some(self.pending_rx.remove(pos).event)
    }

    fn has_hw_crypto(&self) -> bool {
        true
    }

    fn has_hw_crypto_v11(&self) -> bool {
        self.crypto_v11
    }

    fn has_rx_verified(&self) -> bool {
        self.rx_verified
    }
    fn has_rx_mark_ignores_busy(&self) -> bool {
        self.rx_mark_ignores_busy
    }

    fn has_hw_fastpath(&self) -> bool {
        self.fastpath_v11
    }

    fn has_psdu_64k(&self) -> bool {
        self.psdu_64k
    }

    fn has_crypto_pn_sn(&self) -> bool {
        self.crypto_pn_sn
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
        self.crypto_key_log.push(cipher_id);
        if cipher_id == CRYPTO_MODE_BYPASS {
            self.pl_slots = Default::default();
            self.protected_net = false;
        }
        Ok(pack_crypto_key_cmd(cipher_id, key_id, tk, tx_pn, reset_pn, rx_strip_fcs))
    }

    fn install_crypto_key_v11(
        &mut self,
        cmd: &CryptoKeyCmdV11,
        tk: &[u8],
    ) -> Result<Vec<u32>, String> {
        if !self.crypto_v11 {
            return Err("SimMedium is in v10d mode".into());
        }
        let words = pack_crypto_key_cmd_v11(cmd, tk);
        self.crypto_v11_log.push((*cmd, tk.to_vec()));
        let i = if cmd.is_gtk { 4 + usize::from(cmd.slot_idx & 1) } else { usize::from(cmd.slot_idx & 3) };
        if let Some(p) = cmd.protected_net {
            assert!(self.crypto_pn_sn, "NET_CFG on a bitstream without PHY_CAP_CRYPTO_PN_SN");
            self.protected_net = p;
        } else if cmd.cipher_id == CRYPTO_MODE_BYPASS {
            if cmd.is_gtk || cmd.clear_slot {
                self.pl_slots[i] = None;
            }
        } else {
            let mld = (cmd.has_ext && !cmd.is_gtk && cmd.peer_mld_mac != [0; 6] && cmd.ap_mld_mac != [0; 6])
                .then_some((cmd.peer_mld_mac, cmd.ap_mld_mac));
            let ctr = if cmd.reset_pn { cmd.tx_pn } else { self.pl_slots[i].as_ref().map_or(0, |k| k.ctr) };
            self.pl_slots[i] = Some(PlKeySlot {
                cipher: cmd.cipher_id,
                key_id: cmd.key_id,
                tk: tk.to_vec(),
                macs: vec![cmd.peer_link0_mac, cmd.peer_link1_mac, cmd.peer_mld_mac],
                mld,
                ctr,
                sn_top: [4096; 16],
            });
        }
        Ok(words)
    }

    fn send_fastpath_cmd(&mut self, word0: u32, words: &[u32]) -> Result<(), String> {
        if !self.fastpath_v11 {
            return Err("SimMedium lacks fastpath v11".into());
        }
        self.fp_cmd_log.push((word0, words.to_vec()));
        Ok(())
    }
}

impl RadioHal for SimMedium {
    fn tx_path_status(&self) -> TxPathStatus {
        self.tx_path.clone()
    }
    fn phy_abi_rev(&self) -> Option<u8> {
        self.abi_rev
    }
    fn next_crypto_status(&mut self) -> Option<CryptoStatusDecoded> {
        self.crypto_fifo.pop_front().map(|w| unpack_crypto_status(w, self.crypto_pn_sn))
    }
    fn read_phy_status2(&mut self) -> Option<(u32, u32)> {
        self.phy2_words
    }
    fn write_rx_carrier_cfg(&mut self, w: u32) -> bool {
        if self.phy2_words.is_some() {
            self.rx_carrier_cfg_writes.push(w);
        }
        self.phy2_words.is_some()
    }
    fn topology_mode(&self) -> &'static str {
        "demo"
    }

    fn read_mmio_snapshot(&mut self) -> MmioSnapshot {
        MmioSnapshot {
            reachable: true,
            source: "sim-medium".into(),
            phy_ctrl: Some(format!("0x{:08X}", self.ctrl_gpio)),
            phy_status: Some("0xA5000001".into()),
            phy_status_decoded: Some(unpack_phy_status(0xA500_0001)),
            ap_cfg_lo: Some("0x58445302".into()),
            ap_cfg_hi: Some(format!("0x{:08X}", (u32::from(self.cca[0]) << 16) | 0x0801)),
            mlo_cfg: Some(format!("0x{:08X}", self.mlo_cfg)),
            mlo_status: Some("0x42180010".into()),
            mlo_status_decoded: Some(unpack_mlo_status(0x4218_0010)),
            eth_csr: self.eth_csr.clone(),
            crypto_status: CryptoStatusDecoded { tx_block_cnt: self.tx_blocked.min(15) as u8, ..Default::default() },
            pps_status: unpack_pps_status(0, 0),
            tx0_gpio: Some(format!("0x{:08X}", self.tx_gpio[0])),
            rx0_gpio: Some(format!("0x{:08X}", self.rx_gpio[0])),
            tx1_gpio: Some(format!("0x{:08X}", self.tx_gpio[1])),
            rx1_gpio: Some(format!("0x{:08X}", self.rx_gpio[1])),
            link0_enabled: self.link_enabled[0],
            link1_enabled: self.link_enabled[1],
            mlo_mode_hw: (self.mlo_cfg & 0x3) as u8,
            bss_color: ((self.mlo_cfg >> 20) & 0x3F) as u8,
            npca_en: ((self.mlo_cfg >> 14) & 1) != 0,
            rfdc: self.rfdc.clone(),
            cca_l0: self.cca[0],
            cca_l1: self.cca[1],
            sifs_us: self.sifs_us,
            sifs_l1_trim_half_us: unpack_sifs_l1_trim_bits(self.mlo_cfg),
            effective_sifs_l0_us: effective_sifs_us(self.sifs_us, unpack_sifs_l1_trim_bits(self.mlo_cfg)).0,
            effective_sifs_l1_us: effective_sifs_us(self.sifs_us, unpack_sifs_l1_trim_bits(self.mlo_cfg)).1,
            tdd_switch: self.tdd_en,
            dedup_en: (self.mlo_cfg & MLO_CFG_DEDUP_DIS) == 0,
            standalone_dma: true,
            has_ps_dma: true,
            has_wan_dma: true,
            csma_en: (self.mlo_cfg & MLO_CFG_CSMA_EN) != 0,
            csma_cw_exp: ((self.mlo_cfg >> MLO_CFG_CSMA_CW_SHIFT) & 0x7) as u8,
            csi_en: (self.mlo_cfg & MLO_CFG_CSI_EN) != 0,
            obss_pd_en: ((self.mlo_cfg >> 3) & 1) != 0,
            tx_pwr_backoff_db: ((self.mlo_cfg >> 8) & 0xF) as u8,
            ll_preempt: ((self.mlo_cfg >> 2) & 1) != 0,
            dsss_1m_rx_enabled: (self.mlo_cfg & MLO_CFG_DSSS_DIS) == 0,
            clock_source: "sim".into(),
            bitfile: String::new(),
        }
    }

    fn update_ctrl(&mut self, p: &HwCtrlPatch) -> Result<MmioSnapshot, String> {
        if let Some(en) = p.link0_enabled {
            self.link_enabled[0] = en;
            self.tx_gpio[0] = if en { 0x3 } else { 0x0 };
            self.rx_gpio[0] = if en { 0x3 } else { 0x0 };
            self.mlo_cfg = if en { self.mlo_cfg & !MLO_CFG_L0_DIS } else { self.mlo_cfg | MLO_CFG_L0_DIS };
        }
        if let Some(en) = p.link1_enabled {
            self.link_enabled[1] = en;
            self.tx_gpio[1] = if en { 0x3 } else { 0x0 };
            self.rx_gpio[1] = if en { 0x3 } else { 0x0 };
            self.mlo_cfg = if en { self.mlo_cfg & !MLO_CFG_L1_DIS } else { self.mlo_cfg | MLO_CFG_L1_DIS };
        }
        if let Some(trim) = p.sifs_l1_trim_half_us {
            self.mlo_cfg = (self.mlo_cfg & !MLO_CFG_SIFS_L1_TRIM_MASK) | pack_sifs_l1_trim_bits(trim);
        }
        if let Some(m) = p.mlo_mode {
            self.mlo_cfg = (self.mlo_cfg & !0x3) | u32::from(m & 0x3);
        }
        if let Some(bc) = p.bss_color {
            self.mlo_cfg = (self.mlo_cfg & !(0x3F << 20)) | (u32::from(bc & 0x3F) << 20);
        }
        if let Some(v) = p.npca_en {
            self.mlo_cfg = if v { self.mlo_cfg | (1 << 14) } else { self.mlo_cfg & !(1 << 14) };
        }
        if let Some(v) = p.cca_l0 { self.cca[0] = v; }
        if let Some(v) = p.cca_l1 { self.cca[1] = v; }
        if let Some(v) = p.sifs_us { self.sifs_us = v.clamp(0.0, 31.5); }
        if let Some(v) = p.tdd_en { self.tdd_en = v; }
        if let Some(v) = p.csma_en {
            self.mlo_cfg = if v { self.mlo_cfg | MLO_CFG_CSMA_EN } else { self.mlo_cfg & !MLO_CFG_CSMA_EN };
        }
        if let Some(v) = p.csma_cw_exp {
            self.mlo_cfg = (self.mlo_cfg & !MLO_CFG_CSMA_CW_MASK) | (u32::from(v.min(7)) << MLO_CFG_CSMA_CW_SHIFT);
        }
        if let Some(v) = p.csi_en {
            self.mlo_cfg = if v { self.mlo_cfg | MLO_CFG_CSI_EN } else { self.mlo_cfg & !MLO_CFG_CSI_EN };
        }
        if let Some(v) = p.dsss_1m_rx_enabled {
            self.mlo_cfg = if v { self.mlo_cfg & !MLO_CFG_DSSS_DIS } else { self.mlo_cfg | MLO_CFG_DSSS_DIS };
        }
        Ok(self.read_mmio_snapshot())
    }

    fn update_rfdc(&mut self, link_id: u8, p: &RfdcLinkPatch) -> Result<RfdcDiag, String> {
        self.record_rfdc_diag(link_id, p);
        Ok(self.rfdc.clone())
    }

    fn record_rfdc_diag(&mut self, link_id: u8, p: &RfdcLinkPatch) {
        if let Some(v) = p.vop_ua { if link_id == 1 { self.rfdc.vop_l1 = Some(v); } else { self.rfdc.vop_l0 = Some(v); } }
        if let Some(g) = p.qmc_gain { if link_id == 1 { self.rfdc.qmc_l1 = Some(g); } else { self.rfdc.qmc_l0 = Some(g); } }
        if let Some(d) = p.dsa_db { if link_id == 1 { self.rfdc.dsa_l1 = Some(d); } else { self.rfdc.dsa_l0 = Some(d); } }
        if link_id == 0 {
            if let Some(ch) = p.primary_ch { self.rfdc.primary_ch = ch; }
            if let Some(cc) = p.center_ch { self.rfdc.center_ch = cc; }
            if let Some(bw) = p.bw_mhz { self.rfdc.bw_mhz = bw; }
        }
    }

    fn soft_reset(&mut self, target: &str) -> Result<serde_json::Value, String> {
        for a in match target {
            "all" => vec!["rx0", "rx1", "eth_tx", "dedup_flush"],
            other => vec![other],
        } {
            if a == "rx0" && !self.link_enabled[0] { continue; }
            if a == "rx1" && !self.link_enabled[1] { continue; }
            self.reset_log.push(a.to_string());
        }
        Ok(serde_json::json!({"ok": true, "target": target}))
    }
}

fn make_open_ap(cfg_edit: impl FnOnce(&mut RouterConfig)) -> (Wifi8AccessPoint, SimMedium) {
    let mut cfg = RouterConfig::default();
    cfg.security.mode = "open".into();
    cfg.security.pmf = "disabled".into();
    cfg_edit(&mut cfg);
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let med = SimMedium::new(AP_MLD_MAC);
    ap.virtual_clock_ns = Some(med.now_ns);
    (ap, med)
}

fn make_tagged_eth(dst: [u8; 6], src: [u8; 6], seq_tag: u32, payload_bytes: usize) -> Vec<u8> {
    let mut eth = vec![0u8; 14 + payload_bytes.max(16)];
    eth[0..6].copy_from_slice(&dst);
    eth[6..12].copy_from_slice(&src);
    eth[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4 (non-ctrl)
    eth[14..18].copy_from_slice(b"TAG!");
    eth[18..22].copy_from_slice(&seq_tag.to_le_bytes());
    eth
}

fn build_peer_ml_ie(mld: [u8; 6], partner_lid: u8, partner_mac: [u8; 6]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0000u16.to_le_bytes()); // Basic ML
    body.push(7u8); // common len = 1 + 6
    body.extend_from_slice(&mld);
    // Per-STA Profile subelement ID 0
    let sta_ctrl: u16 = 0x0020 | u16::from(partner_lid & 0xF);
    let mut sub = Vec::new();
    sub.extend_from_slice(&sta_ctrl.to_le_bytes());
    sub.push(7u8);
    sub.extend_from_slice(&partner_mac);
    body.push(0);
    body.push(sub.len() as u8);
    body.extend_from_slice(&sub);
    ext_ie(EXT_MULTI_LINK, &body)
}

/// Associate an EHT STA (single-link or dual-link MLD) over the real Auth + Assoc + ADDBA handshake!
fn associate_eht_sta(
    ap: &mut Wifi8AccessPoint,
    med: &mut SimMedium,
    sta_l0: [u8; 6],
    sta_mld_and_l1: Option<([u8; 6], [u8; 6])>,
    init_start_sn: u16,
    activate_l1_auth_rx: bool,
) {
    associate_with_caps(ap, med, sta_l0, sta_mld_and_l1, init_start_sn, activate_l1_auth_rx, &build_eht_caps_ie(80, 7, 0));
}

fn associate_with_caps(
    ap: &mut Wifi8AccessPoint,
    med: &mut SimMedium,
    sta_l0: [u8; 6],
    sta_mld_and_l1: Option<([u8; 6], [u8; 6])>,
    init_start_sn: u16,
    activate_l1_auth_rx: bool,
    caps: &[u8],
) {
    let bssid0 = ap.bssid;
    // Open Auth Req
    let mut auth = build_mgmt_hdr(0x00B0, 314, &bssid0, &sta_l0, &bssid0, 0).to_vec();
    auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
    let ev = SimMedium::make_rx_event(0, &auth, -48, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(med, &psdu, status, mlo_meta, word1, |_| {});
    }
    // Assoc Req with real IEEE 802.11be EHT Caps IE (+ optional Peer Multi-Link IE)
    let mut assoc = build_mgmt_hdr(0x0000, 314, &bssid0, &sta_l0, &bssid0, 0x10).to_vec();
    assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
    assoc.extend_from_slice(caps);
    if let Some((mld, l1_mac)) = sta_mld_and_l1 {
        assoc.extend_from_slice(&build_peer_ml_ie(mld, 1, l1_mac));
    }
    let ev = SimMedium::make_rx_event(0, &assoc, -48, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert!(ap.stations.contains_key(&sta_l0));
    assert!(ap.sta_eht_gi.contains_key(&sta_l0));

    // Advance virtual clock 30 ms so AP transmits ADDBA Request, then reply with ADDBA Response!
    med.now_ns += 30_000_000;
    ap.virtual_clock_ns = Some(med.now_ns);
    if init_start_sn != 0 {
        // Pre-seed QoS sequence counter if testing wraparound
        ap.ba_tx_window.clear();
    }
    med.tx_log.clear();
    ap.drain_tx_q(med, None);
    let addba_req = med
        .tx_log
        .iter()
        .find(|t| t.payload.len() >= 33 && t.payload[0] == 0xD0 && t.payload[24] == 3 && t.payload[25] == 0)
        .expect("AP must transmit ADDBA Request for EHT STA");
    let dialog = addba_req.payload[26];
    let ba_param = u16::from_le_bytes([addba_req.payload[27], addba_req.payload[28]]);
    let req_ssn = (u16::from_le_bytes([addba_req.payload[31], addba_req.payload[32]]) >> 4) & 0xFFF;
    let resp = build_addba_resp(&bssid0, &sta_l0, 0x20, dialog, ba_param, 0);
    let ev = SimMedium::make_rx_event(0, &resp, -48, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert!(ap.ba_tx_window.contains_key(&(sta_l0, 0)), "BA TX window must open after ADDBA Resp");
    let eff_start_sn = if init_start_sn != 0 {
        if let Some(w) = ap.ba_tx_window.get_mut(&(sta_l0, 0)) {
            w.win_start = init_start_sn & 0xFFF;
        }
        init_start_sn & 0xFFF
    } else {
        req_ssn
    };
    let mut sim_sta = SimStaMld::new(sta_l0, sta_mld_and_l1.map(|(_, m1)| m1));
    // P0-6: Strictly initialize STA RX BA reorder window from ADDBA `start_sn` so leading loss
    // can NEVER be concealed by lazy initialization at the first received SN!
    sim_sta.rx_wins.insert(0, BlockAckRxWindow::new(64, eff_start_sn));
    med.add_sta(sim_sta);
    if activate_l1_auth_rx {
        if let Some((_, l1_mac)) = sta_mld_and_l1 {
            // Send 2 authentic UL data frames on Link 1 so Link 1 independently proves delivery!
            for seq in 0..2u16 {
                let mut ul = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data ToDS=1
                ul.extend_from_slice(&ap.link1_bssid);
                ul.extend_from_slice(&l1_mac);
                ul.extend_from_slice(&AP_MLD_MAC);
                ul.extend_from_slice(&((seq << 4) as u16).to_le_bytes());
                ul.extend_from_slice(&0u16.to_le_bytes()); // QoS ctrl
                ul.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
                ul.extend_from_slice(&[0x08, 0x00, 0x45, 0x00, 0x00, 0x14]);
                let ev = SimMedium::make_rx_event(1, &ul, -55, FMT_NON_HT);
                if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
                    ap.handle_rx_mpdu(med, &psdu, status, mlo_meta, word1, |_| {});
                }
            }
            // Refresh Link 0 RX timestamp too so both links are fresh
            ap.sta_link_last_rx_ns.insert((sta_l0, 0), med.now_ns);
            ap.sta_link_auth_rx.insert((sta_l0, 0), 2);
        }
    }
    med.tx_log.clear();
}

/// Step virtual clock forward, draining any due RX frames and pumping `drain_tx_q`.
fn sim_step(ap: &mut Wifi8AccessPoint, med: &mut SimMedium, advance_ns: u64) {
    med.now_ns = med.now_ns.saturating_add(advance_ns);
    ap.virtual_clock_ns = Some(med.now_ns);
    while let Some(ev) = med.poll_rx() {
        if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
            ap.handle_rx_mpdu(med, &psdu, status, mlo_meta, word1, |_| {});
        }
    }
    ap.drain_tx_q(med, None);
}

fn assert_conservation(ap: &Wifi8AccessPoint) {
    let queued_ba: usize = ap
        .ba_tx_window
        .values()
        .map(|w| w.pending.len() + w.in_flight.len())
        .sum();
    let total_accounted = ap.stats.tx_unicast_acked + ap.stats.tx_unicast_dropped + queued_ba as u64;
    // Allow ordinary in-flight if any (checked strictly when drained)
    assert!(
        total_accounted <= ap.stats.tx_unicast_orig,
        "conservation violated: acked({}) + dropped({}) + ba_rem({}) > orig({})",
        ap.stats.tx_unicast_acked,
        ap.stats.tx_unicast_dropped,
        queued_ba,
        ap.stats.tx_unicast_orig
    );
    let resolved = ap.stats.tx_unicast_acked + ap.stats.tx_unicast_dropped;
    if resolved > 0 {
        let pct = 100.0 * ap.stats.tx_unicast_acked as f64 / resolved as f64;
        assert!((0.0..=100.0).contains(&pct), "delivery pct out of bounds: {pct}");
    }
}

// ===========================================================================
// BA-01: Sustained 10,000-packet MCS 7 clean run (4 bursts, TAP batching!)
// ===========================================================================
#[test]
fn ba_01_sustained_clean_mcs7_10000_packets_4bursts() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 16384;
        c.mlo.csma_en = true;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    let total_pkts = 10_000u32;
    let mut sent = 0u32;
    let mut guard = 0usize;
    while sent < total_pkts || ap.stats.tx_unicast_acked < u64::from(total_pkts) {
        guard += 1;
        assert!(guard < 200_000, "BA-01 stalled at acked={}", ap.stats.tx_unicast_acked);
        // Batch up to 32 TAP frames BEFORE calling drain_tx_q() once (mirrors main.rs loop!)
        let win_room = 64usize.saturating_sub(
            ap.ba_tx_window.get(&(STA1_L0, 0)).map(|w| w.pending.len() + w.in_flight.len()).unwrap_or(0),
        );
        let batch_n = win_room.min(32).min((total_pkts - sent) as usize);
        for _ in 0..batch_n {
            let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, sent, 1400);
            ap.handle_tap_eth_enq(&mut med, &eth, None);
            sent += 1;
        }
        ap.drain_tx_q(&mut med, None);
        let next_t = med.next_event_time().unwrap_or(med.now_ns + 500_000);
        let dt = next_t.saturating_sub(med.now_ns).max(1_000);
        sim_step(&mut ap, &mut med, dt);
    }

    let sta = med.stas.get(&STA1_L0).unwrap();
    assert_eq!(sta.delivered_seqs.len(), total_pkts as usize, "must deliver 100% uniquely");
    assert_eq!(sta.duplicate_deliveries, 0, "zero duplicate deliveries on clean medium");
    assert_eq!(ap.stats.tx_unicast_orig, u64::from(total_pkts));
    assert_eq!(ap.stats.tx_unicast_acked, u64::from(total_pkts));
    assert_eq!(ap.stats.tx_unicast_dropped, 0);
    assert_eq!(ap.stats.bar_tx, 0, "clean MCS 7 4-burst run must fire ZERO unnecessary BARs!");
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7, "MCS must hold at 7!");
    let avg_mpdus_per_ampdu = ap.stats.tx_packets_l0 as f64 / ap.stats.tx_ampdu.max(1) as f64;
    assert!(
        avg_mpdus_per_ampdu >= 6.0,
        "TAP batching must form multi-MPDU aggregates (got avg {avg_mpdus_per_ampdu:.2} MPDUs/A-MPDU)"
    );
    assert_conservation(&ap);
}

// ===========================================================================
// BA-02: 4-Burst Pipelining — BAR/BA for Burst 1 MUST NOT penalize Bursts 2-4
// ===========================================================================
#[test]
fn ba_02_four_burst_pipelining_ba_for_burst1_preserves_bursts_2_to_4() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 3200; // 2x 1400 B MPDUs per burst -> 4 bursts = 8 MPDUs
        c.mlo.csma_en = true;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    // Pause automatic STA replies so we control exact BAR + Burst-1 BA arrival order!
    med.auto_sta_reply = false;
    for i in 0..8u32 {
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1400);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    {
        let w = ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap();
        assert_eq!(w.ls(0).unwrap().inflight_bursts.len(), 4, "all 4 bursts must be pipelined");
        assert_eq!(w.in_flight.len(), 8);
    }

    // Expire ONLY Burst 1 -> BAR is sent for Burst 1 (Bursts 2..4 keep bar_sent = false!)
    let dl1 = ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().ls(0).unwrap().inflight_bursts[0].deadline_ns;
    med.now_ns = dl1;
    ap.virtual_clock_ns = Some(med.now_ns);
    ap.drain_tx_q(&mut med, None);
    assert_eq!(ap.stats.bar_tx, 1);
    {
        let bursts = &ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().ls(0).unwrap().inflight_bursts;
        assert!(bursts[0].bar_sent);
        assert!(!bursts[1].bar_sent && !bursts[2].bar_sent && !bursts[3].bar_sent);
    }

    // Deliver Compressed BA ACKing ONLY Burst 1 (SNs 0, 1: bitmap=0x03 at ssn=0)
    let ba1 = build_compressed_ba(&ap.bssid, &STA1_L0, 0, 0, 0x03);
    let ev = SimMedium::make_rx_event(0, &ba1, -50, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    {
        let w = ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap();
        assert_eq!(w.ls(0).unwrap().inflight_bursts.len(), 3, "Bursts 2..4 must remain in flight!");
        assert_eq!(w.in_flight.len(), 6);
        assert!(w.in_flight.values().all(|e| !e.needs_retx), "Bursts 2..4 must NOT be charged as losses!");
        assert_eq!(w.peek_mcs(0, 7), 7, "MCS must stay at 7 after clean BAR recovery!");
    }

    // Now deliver BA for Bursts 2..4 (SNs 2..7: ssn=2, bitmap=0x3F)
    let ba24 = build_compressed_ba(&ap.bssid, &STA1_L0, 0, 2, 0x3F);
    let ev = SimMedium::make_rx_event(0, &ba24, -50, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert_eq!(ap.stats.tx_unicast_acked, 8);
    assert_eq!(ap.stats.tx_retry, 0);
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7);
    assert_conservation(&ap);
}

// ===========================================================================
// BA-03: SN Wraparound 4095 -> 0 With Selective Holes
// ===========================================================================
#[test]
fn ba_03_sn_wraparound_4095_to_0_with_selective_holes() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_ampdu_bytes = 8192;
        c.mlo.max_inflight_bursts = 4;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 4088, false);

    // Inject holes specifically across the 12-bit wraparound boundary: 4094, 4095, 0, 2!
    let sta_mut = med.stas.get_mut(&STA1_L0).unwrap();
    for sn in [4094u16, 4095, 0, 2] {
        sta_mut.drop_sn_once.insert((0, sn));
    }
    // Enqueue 32 MPDUs starting at SN 4088 (crossing 4095 -> 0 -> 23) directly via window
    let bssid = ap.bssid;
    for i in 0..32u32 {
        let sn = ((4088 + i) & 0xFFF) as u16;
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1200);
        let mpdu = eth_to_80211_qos(&eth, &bssid, &STA1_L0, true, 0, 0, sn).unwrap();
        ap.stats.tx_data += 1;
        ap.stats.tx_unicast_orig += 1;
        ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap().pending.push_back((sn, mpdu));
    }
    let mut steps = 0;
    while ap.stats.tx_unicast_acked < 32 {
        steps += 1;
        assert!(steps < 500, "BA-03 wraparound stalled at acked={}", ap.stats.tx_unicast_acked);
        ap.drain_tx_q(&mut med, None);
        let dt = med.next_event_time().map(|t| t.saturating_sub(med.now_ns).max(1_000)).unwrap_or(1_000_000);
        sim_step(&mut ap, &mut med, dt);
    }
    let sta = med.stas.get(&STA1_L0).unwrap();
    assert_eq!(sta.delivered_seqs.len(), 32, "all 32 frames across 4095->0 must deliver");
    assert_eq!(ap.stats.tx_unicast_acked, 32);
    assert_eq!(ap.stats.tx_unicast_dropped, 0);
    assert!(ap.stats.tx_retry >= 4, "4 selective holes must have been selectively retransmitted");
    assert_conservation(&ap);
}

/// The largest data PSDU the AP sends a station whose association advertised HT A-MPDU exponent `e`, with
/// `mlo.max_ampdu_bytes` = 32,768 and 32 MPDUs of 1,200 bytes queued.
fn largest_ampdu_to_sta_with_ht_exponent(e: u8) -> usize {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_ampdu_bytes = 32_768;
        c.mlo.max_inflight_bursts = 1;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    let mut ht = vec![EID_HT_CAPS, 26, 0x6f, 0x01, e];
    ht.resize(28, 0);
    ap.sta_max_ampdu.insert(STA1_L0, sta_max_ampdu_bytes(&ht).unwrap());
    for i in 0..32u32 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1200), None);
    }
    let mut largest = 0;
    for _ in 0..200 {
        med.tx_log.clear();
        ap.drain_tx_q(&mut med, None);
        largest = med.tx_log.iter().map(|r| r.payload.len()).max().unwrap_or(0).max(largest);
        let dt = med.next_event_time().map(|t| t.saturating_sub(med.now_ns).max(1_000)).unwrap_or(1_000_000);
        sim_step(&mut ap, &mut med, dt);
    }
    largest
}

#[test]
fn ba_03b_aggregates_follow_the_station_s_a_mpdu_limit() {
    let (small, large) = (largest_ampdu_to_sta_with_ht_exponent(0), largest_ampdu_to_sta_with_ht_exponent(3));
    println!("largest PSDU: {small} B at exponent 0 (8,191 B), {large} B at exponent 3 (65,535 B)");
    assert!(small <= 8_191, "{small} B above the station's 8,191 B");
    assert!(large > 8_191, "{large} B: exponent 3 does not lift the cap");
}

// ===========================================================================
// BA-04: Duplicate & Delayed BA Must Not Double-Credit or Penalize Later Bursts
// ===========================================================================
#[test]
fn ba_04_duplicate_and_delayed_ba_no_double_credit_or_false_loss() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 3200;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    med.stas.get_mut(&STA1_L0).unwrap().dup_ba_copies = 3; // every BA arrives 4 times!

    for i in 0..40u32 {
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1400);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    let mut steps = 0;
    while ap.stats.tx_unicast_acked < 40 || !med.pending_rx.is_empty() {
        steps += 1;
        assert!(steps < 500);
        ap.drain_tx_q(&mut med, None);
        let dt = med.next_event_time().map(|t| t.saturating_sub(med.now_ns).max(1_000)).unwrap_or(500_000);
        sim_step(&mut ap, &mut med, dt);
    }
    assert_eq!(ap.stats.tx_unicast_orig, 40);
    assert_eq!(ap.stats.tx_unicast_acked, 40, "duplicate BAs must NEVER double-credit acked count!");
    assert_eq!(ap.stats.tx_retry, 0, "duplicate BAs must NEVER cause false retransmits!");
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7);
    assert_conservation(&ap);
}

// ===========================================================================
// BA-05: Dropped BAs Recovered by BAR Without ARF Collapse
// ===========================================================================
#[test]
fn ba_05_dropped_ba_recovered_by_bar_without_arf_collapse() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 8192;
        c.mlo.csma_en = true;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    // Drop the next 5 UL BAs even though all DL A-MPDUs arrive cleanly at the STA!
    med.stas.get_mut(&STA1_L0).unwrap().drop_next_bas = 5;

    for i in 0..30u32 {
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1400);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    let mut steps = 0;
    while ap.stats.tx_unicast_acked < 30 {
        steps += 1;
        assert!(steps < 1000, "BA-05 stalled at acked={}", ap.stats.tx_unicast_acked);
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 1_000_000); // 1 ms virtual steps
    }
    assert!(ap.stats.bar_tx >= 1, "AP must send BAR to recover dropped BA");
    assert_eq!(ap.stats.tx_unicast_acked, 30);
    assert_eq!(ap.stats.tx_unicast_dropped, 0);
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7, "clean BAR recovery must NOT collapse MCS!");
    assert_conservation(&ap);
}

// ===========================================================================
// BA-06: CSMA Delay Jitter (0..5 ms) Produces Zero Premature BAR Storms
// ===========================================================================
#[test]
fn ba_06_csma_delay_jitter_0_to_5ms_no_premature_bar_storm() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 8192;
        c.mlo.csma_en = true;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    med.csma_jitter_seq_ns = vec![0, 1_200_000, 3_500_000, 5_000_000, 2_100_000, 4_800_000];

    let total = 200u32;
    let mut sent = 0u32;
    let mut steps = 0;
    while sent < total || ap.stats.tx_unicast_acked < u64::from(total) {
        steps += 1;
        assert!(steps < 50_000);
        let win_room = 64usize.saturating_sub(
            ap.ba_tx_window.get(&(STA1_L0, 0)).map(|w| w.pending.len() + w.in_flight.len()).unwrap_or(0),
        );
        let batch = win_room.min(16).min((total - sent) as usize);
        for _ in 0..batch {
            let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, sent, 1400);
            ap.handle_tap_eth_enq(&mut med, &eth, None);
            sent += 1;
        }
        ap.drain_tx_q(&mut med, None);
        let dt = med.next_event_time().map(|t| t.saturating_sub(med.now_ns).max(10_000)).unwrap_or(500_000);
        sim_step(&mut ap, &mut med, dt);
    }
    assert_eq!(ap.stats.bar_tx, 0, "0..5 ms CSMA deferral must NOT trigger premature BAR storm!");
    assert_eq!(ap.stats.tx_unicast_acked, u64::from(total));
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7);
    assert_conservation(&ap);
}

// ===========================================================================
// BA-07: Mixed Ordinary ACK + BA S-MPDU Single-Owner Enforcement
// ===========================================================================
#[test]
fn ba_07_mixed_ordinary_ack_and_smpdu_single_owner() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.csma_en = true;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    med.auto_sta_reply = false;

    // 1. Send an ARP frame (ctrl_l3 -> ordinary Non-HT unicast, occupies AckOwner::Ordinary on Link 0!)
    let mut arp = vec![0u8; 42];
    arp[0..6].copy_from_slice(&STA1_L0);
    arp[6..12].copy_from_slice(&AP_MLD_MAC);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    ap.handle_tap_eth(&mut med, &arp, None);

    // 2. Also enqueue a 1-MPDU data packet into BA window (S-MPDU candidate)
    let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, 1, 500);
    ap.handle_tap_eth(&mut med, &eth, None);
    assert_eq!(ap.stats.tx_unicast_orig, 2);

    // 3. Deliver ONE Ordinary ACK (`0x00D4`): MUST complete ONLY the ARP frame, NEVER dual-complete both!
    let mut ack = vec![0xD4, 0x00, 0x00, 0x00];
    ack.extend_from_slice(&ap.bssid);
    let ev = SimMedium::make_rx_event(0, &ack, -50, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert_eq!(ap.stats.tx_unicast_acked, 1, "ONE ordinary ACK must complete ONLY ONE frame!");

    // 4. Now drain sends the S-MPDU (takes AckOwner::SingleMpdu), and a 2nd ACK completes it cleanly!
    ap.drain_tx_q(&mut med, None);
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().in_flight.len(), 1);
    let ev2 = SimMedium::make_rx_event(0, &ack, -50, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev2 {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert_eq!(ap.stats.tx_unicast_acked, 2, "2nd ACK completes the S-MPDU cleanly!");
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().in_flight.len(), 0);
    assert_conservation(&ap);
}

#[test]
fn abi_rev2_status_counters_carrier_word_and_busy_source() {
    use swifi::abi::phy2::{PhyStatus2, PhyStatus3, RxCarrierCfg};
    // An older radio: nothing is read or written, Link 0 reports subchannels 0 to 3.
    let (mut ap, mut med) = make_open_ap(|_| {});
    sim_step(&mut ap, &mut med, 50_000_000);
    ap.drain_tx_q(&mut med, None);
    assert!(ap.phy2.is_none() && med.rx_carrier_cfg_writes.is_empty());
    let busy = |ap: &Wifi8AccessPoint| ap.get_research_phy_stats(None)["subch_cca"]["link0"]["busy_pct"].clone();
    assert!(busy(&ap)[3].is_number() && busy(&ap)[4].is_null());

    // ABI rev 2: at bring-up the carrier word is each link's mixer center, nonzero on both links.
    let (mut ap, mut med) = make_open_ap(|_| {});
    let st = |busy: u8, tb0: u8, drop0: u8, n20: u8| {
        (PhyStatus2 { subch_busy: busy, track_bound: [tb0, 0], drop_blocks: [drop0, 0] }.pack(),
         PhyStatus3 { narrowed: [n20, 0, 0, 0] }.pack())
    };
    med.phy2_words = Some(st(0b0011_1100, 250, 0, 254));
    let want = |ap: &Wifi8AccessPoint| RxCarrierCfg { tone_per_carrier_q30: [
        RxCarrierCfg::tone_per_carrier_q30(u64::from(swifi::abi::channel_freq_mhz(ap.rfdc_center_ch, false)) * 1_000_000),
        RxCarrierCfg::tone_per_carrier_q30(u64::from(swifi::abi::channel_freq_mhz(ap.link1_channel, true)) * 1_000_000),
    ] }.pack();
    let nonzero = |w: u32| RxCarrierCfg::unpack(w).tone_per_carrier_q30.iter().all(|&t| t != 0);
    ap.sync_rx_carrier_cfg(&mut med);
    assert_eq!(med.rx_carrier_cfg_writes, vec![want(&ap)]);
    assert!(nonzero(med.rx_carrier_cfg_writes[0]));
    let poll = |ap: &mut Wifi8AccessPoint, med: &mut SimMedium| {
        sim_step(ap, med, 25_000_000);
        ap.drain_tx_q(med, None);
    };
    poll(&mut ap, &mut med);
    // Counters wrap: 250 -> 4 is 10 packets, 254 -> 3 is 5 TXOPs; a drop raises the alarm.
    med.phy2_words = Some(st(0b0011_1100, 4, 2, 3));
    poll(&mut ap, &mut med);
    let s = ap.get_research_phy_stats(None);
    assert_eq!(s["phy_status2"]["tracker_bound_packets"][0], 10);
    assert_eq!(s["phy_status2"]["narrowed_txops"]["to_20"], 5);
    assert_eq!(s["phy_status2"]["dropped_sample_blocks"][0], 2);
    assert_eq!(med.rx_carrier_cfg_writes.len(), 1, "unchanged channels: no rewrite");
    // A channel change is written by the next status poll, and the status shows the word.
    ap.commit_rfdc_channels(Some((resolve_5g_channel_plan(149, 80).unwrap(), 80, BW_80MHZ)), Some(Link1Plan::resolve(RadioBand::Ghz2, 6, 20).unwrap()));
    poll(&mut ap, &mut med);
    assert_eq!(med.rx_carrier_cfg_writes.len(), 2);
    let w = med.rx_carrier_cfg_writes[1];
    assert!(w == want(&ap) && w != med.rx_carrier_cfg_writes[0] && nonzero(w));
    let s = ap.get_research_phy_stats(None);
    assert_eq!(s["rx_carrier_cfg"]["word"], format!("0x{w:08X}"));
    assert_eq!(s["rx_carrier_cfg"]["carrier_mhz"][0], 5775);
    // All eight Link 0 subchannels come from phy_status2.
    let b = busy(&ap);
    assert_eq!(b[4], 100.0);
    assert_eq!(b[6], 0.0);
}

#[test]
fn advertised_basic_rates_are_the_radio_basic_rate_set() {
    use swifi::abi::phy2::BSS_BASIC_RATES;
    let (mut ap, _med) = make_open_ap(|_| {});
    let sta = [0x02, 0, 0, 0, 0, 1];
    for (dsss, link) in [(false, 0u8), (false, 1), (true, 1)] {
        ap.dsss_rates = dsss;
        // (frame, offset of the first element): beacon and probe response 24 + 12, association 24 + 6.
        for (f, off) in [(ap.build_beacon(link), 36), (ap.build_probe_resp(sta, link), 36), (ap.build_assoc_resp(sta, false, link, 0), 30)] {
            let (mut i, mut ofdm_seen) = (off, 0u8);
            while i + 2 <= f.len() {
                let (id, len) = (f[i], usize::from(f[i + 1]));
                if id == 1 || id == 50 {
                    for &r in &f[i + 2..i + 2 + len] {
                        if let Some(b) = [0x0C, 0x18, 0x30].iter().position(|&c| c == r & 0x7F) {
                            assert_eq!(r & 0x80 != 0, BSS_BASIC_RATES >> b & 1 != 0, "link {link} rate {r:#04x}");
                            ofdm_seen |= 1 << b;
                        } else if [0x02, 0x04, 0x0B, 0x16].contains(&(r & 0x7F)) {
                            assert!(r & 0x80 != 0, "DSSS rates stay basic");
                        } else {
                            assert!(r & 0x80 == 0, "link {link} rate {r:#04x} is not in the basic set");
                        }
                    }
                }
                i += 2 + len;
            }
            assert_eq!(ofdm_seen, 0b111, "link {link}: every basic-set candidate advertised");
        }
    }
}

#[test]
fn live_config_patch_answers_every_key_of_the_schema() {
    let (mut ap, mut med) = make_open_ap(|_| {});
    let mut patch = serde_json::to_value(ap.to_router_config(&med.read_mmio_snapshot(), true)).unwrap();
    patch["radios"]["link0"]["nominal_packet_padding_us"] = 8.into();
    patch["mlo"]["no_such_key"] = 1.into();
    let r = ap.apply_config_patch(&mut med, &patch).unwrap();
    let listed = |k: &str| ["applied", "restart_required", "rejected"]
        .iter()
        .any(|l| r[*l].as_array().unwrap().iter().any(|v| v.as_str().unwrap().split(':').next() == Some(k)));
    let mut stack = vec![(String::new(), &patch)];
    let mut leaves = 0;
    while let Some((path, v)) = stack.pop() {
        match v.as_object() {
            Some(o) => stack.extend(o.iter().map(|(k, c)| (if path.is_empty() { k.clone() } else { format!("{path}.{k}") }, c))),
            None => {
                leaves += 1;
                assert!(listed(&path), "config key {path} unanswered");
            }
        }
    }
    assert!(leaves > 50, "{leaves} keys");
    assert!(r["applied"].as_array().unwrap().iter().any(|v| v == "radios.link0.nominal_packet_padding_us"));
    assert!(r["rejected"].as_array().unwrap().iter().any(|v| v == "mlo.no_such_key: unknown key"));
    eprintln!("rejected: {}", r["rejected"]);
}

#[test]
fn live_config_patch_applies_nominal_packet_padding() {
    // 12-17 bench: a restored profile with padding 20 ran at the previous run's 0 until restart.
    let (mut ap, mut med) = make_open_ap(|_| {});
    assert_eq!(ap.nominal_pad_us, [20, 20]);
    let r = ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"nominal_packet_padding_us": 0}}})).unwrap();
    assert!(r["applied"].as_array().unwrap().iter().any(|v| v == "radios.link0.nominal_packet_padding_us"));
    // Link 0 never advertises less than the radio's reply budget, and says so.
    assert!(r["warnings"].as_array().unwrap().iter().any(|v| v.as_str().unwrap().contains("below the radio's reply budget")));
    assert_eq!(ap.nominal_pad_us, [0, 20]);
    // The Link 0 beacon carries the radio's floors: EHT 20 us (code 3), HE 16 us (code 2).
    {
        use swifi::mac::frame::*;
        let f = ap.build_beacon(0);
        let (mut i, mut seen) = (36, 0);
        while i + 2 < f.len() {
            if f[i] == EID_EXTENSION && f[i + 2] == EXT_HE_CAPS {
                assert_eq!((f[i + 3 + 6 + 9] & HE_PHY_CAP9_NOMINAL_PAD_MASK) >> HE_PHY_CAP9_NOMINAL_PAD_SHIFT, 2);
                seen += 1;
            }
            if f[i] == EID_EXTENSION && f[i + 2] == EXT_EHT_CAPS {
                assert_eq!((f[i + 3 + 2 + 5] & EHT_PHY_CAP5_NOMINAL_PAD_MASK) >> EHT_PHY_CAP5_NOMINAL_PAD_SHIFT, 3);
                seen += 1;
            }
            i += 2 + usize::from(f[i + 1]);
        }
        assert_eq!(seen, 2);
    }
    assert!(ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link1": {"nominal_packet_padding_us": 12}}})).is_err());
    assert_eq!(ap.nominal_pad_us, [0, 20]);
}

// ===========================================================================
// BA-08: DMA Error / Rejection Causes Zero Window Mutation or Fake PHY Loss
// ===========================================================================
#[test]
fn ba_08_dma_error_rejection_no_mutation_or_fake_phy_loss() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    med.fail_next_tx = 5;
    for i in 0..10u32 {
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    // 5 ticks where DMA rejects every TX: zero window mutation, zero drops, zero MCS collapse!
    for _ in 0..5 {
        ap.drain_tx_q(&mut med, None);
        assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().in_flight.len(), 0);
        assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().pending.len(), 10);
        assert_eq!(ap.stats.tx_unicast_dropped, 0);
        assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7);
    }
    assert_eq!(ap.stats.tx_dma_err, 5);

    // DMA recovers -> all 10 frames transmit and ACK cleanly at MCS 7!
    let mut steps = 0;
    while ap.stats.tx_unicast_acked < 10 {
        steps += 1;
        assert!(steps < 200);
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 500_000);
    }
    assert_eq!(ap.stats.tx_unicast_acked, 10);
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7);
    assert_conservation(&ap);
}

// ===========================================================================
// BA-09: Real RF Loss -> Smooth Step-Down -> Recovery Back to MCS 7
// ===========================================================================
#[test]
fn ba_09_real_rf_loss_smooth_stepdown_and_recovery() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 2;
        c.mlo.max_ampdu_bytes = 4500; // 3x 1400 B MPDUs per burst
        c.mlo.csma_en = false;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    // Phase 1: RF channel degrades -> only MCS <= 4 decodes cleanly!
    med.stas.get_mut(&STA1_L0).unwrap().max_clean_mcs[0] = 4;
    let mut next_tag = 0u32;
    let mut min_mcs_seen = 7u8;
    for _ in 0..80 {
        let win_q = ap.ba_tx_window.get(&(STA1_L0, 0)).map(|w| w.pending.len() + w.in_flight.len()).unwrap_or(0);
        if win_q < 12 {
            for _ in 0..6 {
                let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, next_tag, 1400);
                ap.handle_tap_eth_enq(&mut med, &eth, None);
                next_tag += 1;
            }
        }
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 2_500_000);
        let m = ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7);
        min_mcs_seen = min_mcs_seen.min(m);
        if m == 4 && ap.stats.tx_unicast_acked >= 30 {
            break;
        }
    }
    let mcs_after_fade = ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7);
    assert_eq!(mcs_after_fade, 4, "ARF must step smoothly down to working MCS 4 (got {mcs_after_fade})");
    assert!(min_mcs_seen >= 3, "ARF must NEVER cliff-drop straight to MCS 0 (min seen={min_mcs_seen})");

    // Phase 2: RF clears -> MCS <= 7 decodes cleanly -> ARF probes smoothly back up to MCS 7!
    med.stas.get_mut(&STA1_L0).unwrap().max_clean_mcs[0] = 7;
    for _ in 0..250 {
        let win_q = ap.ba_tx_window.get(&(STA1_L0, 0)).map(|w| w.pending.len() + w.in_flight.len()).unwrap_or(0);
        if win_q < 12 {
            for _ in 0..6 {
                let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, next_tag, 1400);
                ap.handle_tap_eth_enq(&mut med, &eth, None);
                next_tag += 1;
            }
        }
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 1_000_000);
        if ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7) == 7 {
            break;
        }
    }
    assert_eq!(
        ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7),
        7,
        "ARF must probe back up to MCS 7 once RF clears!"
    );
    assert_conservation(&ap);
}

// ===========================================================================
// BA-10 & BA-11: Multi-STA Isolation + DELBA / Reassoc Cleanup
// ===========================================================================
#[test]
fn ba_10_and_11_multi_sta_isolation_and_delba_reassoc_cleanup() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 2;
        c.mlo.max_ampdu_bytes = 4500;
        c.mlo.csma_en = false;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    associate_eht_sta(&mut ap, &mut med, STA2_L0, None, 0, false);

    // STA2 suffers RF fade (MCS > 3 fails) while STA1 stays crystal-clear!
    med.stas.get_mut(&STA2_L0).unwrap().max_clean_mcs[0] = 3;

    let mut tag = 0u32;
    for _ in 0..80 {
        for sta_mac in [STA1_L0, STA2_L0] {
            let q = ap.ba_tx_window.get(&(sta_mac, 0)).map(|w| w.pending.len() + w.in_flight.len()).unwrap_or(0);
            if q < 8 {
                for _ in 0..3 {
                    let eth = make_tagged_eth(sta_mac, AP_MLD_MAC, tag, 1400);
                    ap.handle_tap_eth_enq(&mut med, &eth, None);
                    tag += 1;
                }
            }
        }
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 2_500_000);
    }
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().peek_mcs(0, 7), 7, "STA1 must hold MCS 7 independently");
    assert!(ap.ba_tx_window.get(&(STA2_L0, 0)).unwrap().peek_mcs(0, 7) <= 4, "STA2 must adapt down independently");
    assert_eq!(ap.sta_meta.get(&STA1_L0).unwrap().tx_drops, 0);

    // BA-11: DELBA (initiator=0 -> tears down AP TX BA session + AckOwner!)
    let mut delba = build_mgmt_hdr(0x00D0, 314, &ap.bssid, &STA2_L0, &ap.bssid, 0x30).to_vec();
    delba.push(3); // Category BlockAck
    delba.push(2); // DELBA
    let delba_param: u16 = 0 << 11; // initiator=0, tid=0
    delba.extend_from_slice(&delba_param.to_le_bytes());
    delba.extend_from_slice(&37u16.to_le_bytes());
    let ev = SimMedium::make_rx_event(0, &delba, -50, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert!(!ap.ba_tx_window.contains_key(&(STA2_L0, 0)), "DELBA must tear down STA2 TX BA window");
    assert!(ap.ba_tx_window.contains_key(&(STA1_L0, 0)), "DELBA for STA2 must NOT disturb STA1!");
}

// ===========================================================================
// MLO-01..MLO-05: Strict Link0/Link1 Enforcement, MMIO Sync, Fair Striping, Mid-Flight Switch
// ===========================================================================
#[test]
fn mlo_01_to_05_policy_enforcement_mmio_fair_stripe_and_midflight_switch() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 3200;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);

    // MLO-01: `link0` mode sends 0 B on Link 1 EVEN when Link 0 has been idle 500 ms (> 250 ms window)
    // and Link 1 has fresh authenticated RX!
    med.now_ns += 500_000_000;
    ap.virtual_clock_ns = Some(med.now_ns);
    ap.sta_link_last_rx_ns.insert((STA1_L0, 1), med.now_ns);
    ap.sta_link_auth_rx.insert((STA1_L0, 1), 10);
    med.tx_log.clear();
    for i in 0..10u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    assert!(!med.tx_log.is_empty());
    assert!(med.tx_log.iter().all(|t| t.link_id == 0), "MLO-01: link0 policy leaked traffic to Link 1!");
    assert_eq!(ap.stats.tx_bytes_l1, 0);

    // Drain Link 0 bursts cleanly
    while ap.stats.tx_unicast_acked < 10 {
        sim_step(&mut ap, &mut med, 500_000);
    }

    // MLO-02 & MLO-03: PATCH to `link1` updates PL `mlo_cfg_gpio[1:0] == 1` and sends 0 B on Link 0!
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"mlo_mode": "link1", "bss_color": 31}})).unwrap();
    let snap = med.read_mmio_snapshot();
    assert_eq!(snap.mlo_mode_hw, MLO_MODE_LINK1, "MLO-03: mlo_cfg_gpio[1:0] must reflect link1");
    assert_eq!(snap.bss_color, 31, "MLO-03: mlo_cfg_gpio[25:20] must reflect bss_color=31");
    med.tx_log.clear();
    let l0_bytes_before = ap.stats.tx_bytes_l0;
    for i in 10..20u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    assert!(!med.tx_log.is_empty());
    assert!(med.tx_log.iter().all(|t| t.link_id == 1), "MLO-02: link1 policy leaked traffic to Link 0!");
    assert_eq!(ap.stats.tx_bytes_l0, l0_bytes_before);
    while ap.stats.tx_unicast_acked < 20 {
        sim_step(&mut ap, &mut med, 500_000);
    }

    // MLO-04: `stripe` with both links fresh & authenticated splits bursts fairly across Link 0 & Link 1!
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"mlo_mode": "stripe"}})).unwrap();
    assert_eq!(med.read_mmio_snapshot().mlo_mode_hw, MLO_MODE_AUTO_STRIPE);
    ap.sta_link_last_rx_ns.insert((STA1_L0, 0), med.now_ns);
    ap.sta_link_last_rx_ns.insert((STA1_L0, 1), med.now_ns);
    med.tx_log.clear();
    for i in 20..120u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
        if i % 8 == 7 {
            ap.drain_tx_q(&mut med, None);
            sim_step(&mut ap, &mut med, 500_000);
            ap.sta_link_last_rx_ns.insert((STA1_L0, 0), med.now_ns);
            ap.sta_link_last_rx_ns.insert((STA1_L0, 1), med.now_ns);
        }
    }
    while ap.stats.tx_unicast_acked < 120 {
        sim_step(&mut ap, &mut med, 500_000);
    }
    let l0_bursts = med.tx_log.iter().filter(|t| t.link_id == 0).count();
    let l1_bursts = med.tx_log.iter().filter(|t| t.link_id == 1).count();
    assert!(l0_bursts >= 10 && l1_bursts >= 10, "MLO-04: stripe must split fairly (L0={l0_bursts}, L1={l1_bursts})");

    // MLO-05: Mid-flight switch `stripe -> link0` while bursts are in flight on Link 1!
    med.auto_sta_reply = false;
    for i in 120..128u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"mlo_mode": "link0"}})).unwrap();
    med.auto_sta_reply = true;
    med.tx_log.clear();
    // Advance past timeout so any unacked Link 1 bursts retransmit onto Link 0 cleanly!
    for _ in 0..40 {
        sim_step(&mut ap, &mut med, 2_000_000);
        if ap.stats.tx_unicast_acked >= 128 {
            break;
        }
    }
    assert_eq!(ap.stats.tx_unicast_acked, 128);
    // P1-8: ZERO frames of ANY type (EHT, Non-HT, or BAR!) may leak onto Link 1 after switching to link0!
    let any_after_l1 = med.tx_log.iter().filter(|t| t.link_id == 1).count();
    assert_eq!(any_after_l1, 0, "MLO-05 / P1-8: ZERO frames (including Non-HT & BAR) may transmit on Link 1 after switching to link0!");
    assert_conservation(&ap);
}

#[test]
fn stripe_probes_an_unheard_primary_then_weights_successful_bursts() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "stripe".into();
        c.radios.link0.max_eht_mcs = 8;
        c.radios.link1.max_eht_mcs = 3;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
    ap.sta_link_last_rx_ns.remove(&(STA1_L0, 0));
    ap.sta_link_auth_rx.remove(&(STA1_L0, 0));
    ap.station_last_link.insert(STA1_L0, 1);
    med.stas.get_mut(&STA1_L0).unwrap().drop_all_on_link[0] = true;
    ap.handle_tap_eth(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, 0, 900), None);
    assert_eq!(med.tx_log[0].link_id, 0);
    for _ in 0..25 { sim_step(&mut ap, &mut med, 1_000_000); }
    assert_eq!(ap.stats.tx_unicast_acked, 1, "probe must retry on L1");
    med.stas.get_mut(&STA1_L0).unwrap().drop_all_on_link[0] = false;
    let window = u64::from(ap.active_link_window_ms) * 1_000_000;
    sim_step(&mut ap, &mut med, window);
    ap.sta_link_last_rx_ns.insert((STA1_L0, 1), med.now_ns);
    med.tx_log.clear();
    for tag in 1..=136 {
        ap.handle_tap_eth(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, tag, 900), None);
        sim_step(&mut ap, &mut med, 1_000_000);
    }
    assert_eq!(med.tx_log[0].link_id, 0);
    assert_eq!(ap.stats.tx_unicast_acked, 137);
    // 980 subcarriers x 6 versus 234 x 2 data bits per symbol.
    let l1 = med.tx_log.iter().filter(|t| t.link_id == 1).count();
    assert!((9..=11).contains(&l1), "{l1} L1 bursts");
    assert_conservation(&ap);
}

#[test]
fn mlo_live_return_keeps_the_key_and_shared_ba_window() {
    let (mut ap, mut med) = keyed_mld(true, "steer");
    let slot = ap.sta_hw_crypto_slot(&STA1_L0).unwrap();
    let send = |ap: &mut Wifi8AccessPoint, med: &mut SimMedium, tag| {
        for i in tag..tag + 2 {
            ap.handle_tap_eth_enq(med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 900), None);
        }
        ap.drain_tx_q(med, None);
    };
    send(&mut ap, &mut med, 0);
    sim_step(&mut ap, &mut med, 1_000_000);
    assert_eq!(ap.stats.tx_unicast_acked, 2);
    med.stas.get_mut(&STA1_L0).unwrap().drop_all_on_link[0] = true;
    send(&mut ap, &mut med, 2);
    sim_step(&mut ap, &mut med, 12_000_000);
    assert!(ap.ba_tx_window[&(STA1_L0, 0)].ls(0).unwrap().any_bar_sent());
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios":{"link0":{"enabled":false}}})).unwrap();
    assert_ne!(med.mlo_cfg & MLO_CFG_L0_DIS, 0);
    med.tx_log.clear();
    send(&mut ap, &mut med, 4);
    sim_step(&mut ap, &mut med, 5_000_000);
    assert!(med.tx_log.iter().all(|t| t.link_id == 1));
    assert_eq!(ap.stats.tx_unicast_acked, 6);
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios":{"link0":{"enabled":true}}})).unwrap();
    assert_eq!(med.mlo_cfg & MLO_CFG_L0_DIS, 0);
    assert_eq!((med.tx_gpio[0], med.rx_gpio[0]), (3, 3));
    assert_eq!(ap.sta_hw_crypto_slot(&STA1_L0), Some(slot));
    // After RF restart only the lower rates reach the phone.
    let peer = med.stas.get_mut(&STA1_L0).unwrap();
    peer.drop_all_on_link[0] = false;
    peer.max_clean_mcs[0] = 3;
    med.tx_log.clear();
    send(&mut ap, &mut med, 6);
    sim_step(&mut ap, &mut med, 1_000_000);
    assert_eq!(med.tx_log[0].link_id, 0, "upgrade even before UL resumes");
    assert_eq!(ap.stats.tx_unicast_acked, 8);
    let mut ul = build_mgmt_hdr(0x0188, 0, &ap.bssid, &STA1_L0, &AP_MLD_MAC, 0x50).to_vec();
    ul.extend_from_slice(&[0, 0]);
    ul.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
    ul.extend_from_slice(&[8, 0, 42]);
    let mut received = Vec::new();
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &ul, -45, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1 | RX_REC_PL_VERIFIED, |eth| received.push(eth.to_vec()));
    }
    assert_eq!(&received[0][6..12], &STA1_MLD);
    assert_eq!(received[0][14], 42);
    send(&mut ap, &mut med, 8);
    sim_step(&mut ap, &mut med, 1_000_000);
    assert!(med.tx_log.iter().all(|t| t.link_id == 0));
    assert_eq!(ap.stats.tx_unicast_acked, 10);
    assert_eq!(med.stas[&STA1_L0].delivered_order, (0..10).collect::<Vec<_>>());
    assert_conservation(&ap);
}

// ===========================================================================
// DIS-01..DIS-03: `link1.enabled = false` Complete Lifecycle & PL Hardware Gating
// ===========================================================================
#[test]
fn dis_01_to_03_link1_disable_complete_lifecycle_and_hw_gating() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "stripe".into();
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);

    // Arm a Link 1 CSA switch before disabling Link 1 to verify it gets cancelled!
    ap.arm_csa_switch_2g(11, RfdcLinkPatch::default(), "test".into());
    assert!(ap.pending_csa[1].is_some());

    // Disable Link 1
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link1": {"enabled": false}}})).unwrap();
    let snap = med.read_mmio_snapshot();
    assert!(!ap.link_enabled[1]);
    assert!(!ap.dual_band);
    assert!(!ap.sec.dual_band);
    assert!(ap.pending_csa[1].is_none(), "pending Link 1 CSA must be cancelled!");
    assert_eq!(snap.tx1_gpio.as_deref(), Some("0x00000000"), "tx1_gpio must be gated to 0x0!");
    assert_eq!(snap.rx1_gpio.as_deref(), Some("0x00000000"), "rx1_gpio must be gated to 0x0!");
    assert_ne!(med.mlo_cfg & MLO_CFG_L1_DIS, 0, "v10 MLO_CFG_L1_DIS bit 27 must be set!");

    // soft_reset("all") must NOT re-arm disabled Link 1!
    med.reset_log.clear();
    med.soft_reset("all").unwrap();
    assert!(!med.reset_log.contains(&"rx1".to_string()), "soft_reset must not re-arm disabled rx1!");

    // 0 Link 1 beacons; Link 0 beacons must omit RNR (201), Basic ML (255/107), TID-to-Link (255/109)
    med.tx_log.clear();
    ap.send_beacon(&mut med, 1);
    assert!(med.tx_log.is_empty(), "disabled Link 1 must emit ZERO beacons!");
    ap.send_beacon(&mut med, 0);
    assert_eq!(med.tx_log.len(), 1);
    let ies = &med.tx_log[0].payload[36..];
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let eid = ies[pos];
        let elen = ies[pos + 1] as usize;
        assert_ne!(eid, EID_RNR, "Link 0 beacon must omit RNR IE when Link 1 disabled!");
        if eid == EID_EXTENSION && elen >= 1 {
            assert_ne!(ies[pos + 2], EXT_MULTI_LINK, "Link 0 beacon must omit Basic ML IE when Link 1 disabled!");
            assert_ne!(ies[pos + 2], EXT_TID_TO_LINK, "Link 0 beacon must omit TID-to-Link IE when Link 1 disabled!");
        }
        pos += 2 + elen;
    }

    // RX Probe Req & Data arriving on disabled Link 1 must produce ZERO responses & ZERO TAP writes!
    med.tx_log.clear();
    let mut tap_out = 0usize;
    let probe = build_mgmt_hdr(0x0040, 0, &BROADCAST_MAC, &STA1_L1, &BROADCAST_MAC, 0x10).to_vec();
    let ev = SimMedium::make_rx_event(1, &probe, -50, FMT_NON_HT);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| tap_out += 1);
    }
    assert!(med.tx_log.is_empty(), "disabled Link 1 must NOT answer Probe Req!");
    assert_eq!(tap_out, 0);

    // Re-enable Link 1 -> restores HW GPIOs, clears MLO_CFG_L1_DIS, resumes beacons!
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link1": {"enabled": true}}})).unwrap();
    let snap2 = med.read_mmio_snapshot();
    assert!(ap.link_enabled[1] && ap.dual_band);
    assert_eq!(snap2.tx1_gpio.as_deref(), Some("0x00000003"));
    assert_eq!(snap2.rx1_gpio.as_deref(), Some("0x00000003"));
    assert_eq!(med.mlo_cfg & MLO_CFG_L1_DIS, 0);
    med.tx_log.clear();
    ap.send_beacon(&mut med, 1);
    assert_eq!(med.tx_log.len(), 1);
}

// ===========================================================================
// PS-01 & PS-02: TIM Advertises BA-Queued Packets + Per-Link Sleep Isolation
// ===========================================================================
#[test]
fn ps_01_and_02_tim_ba_buffering_and_per_link_sleep_isolation() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "steer".into();
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
    let aid = *ap.stations.get(&STA1_L0).unwrap();

    // PS-02: Send QoS-Null with PM=1 on Link 1 ONLY -> Link 0 MUST stay awake and deliver immediately!
    let mut qnull_l1_sleep = vec![0xC8, 0x11, 0x00, 0x00]; // ToDS=1 | PM=1
    qnull_l1_sleep.extend_from_slice(&ap.link1_bssid);
    qnull_l1_sleep.extend_from_slice(&STA1_L1);
    qnull_l1_sleep.extend_from_slice(&ap.link1_bssid);
    qnull_l1_sleep.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(1, &qnull_l1_sleep, -55, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert!(ap.is_sta_link_sleeping(STA1_L0, 1));
    assert!(!ap.is_sta_link_sleeping(STA1_L0, 0), "PS-02: Link 1 sleep must NOT mark Link 0 sleeping!");
    med.tx_log.clear();
    let eth0 = make_tagged_eth(STA1_MLD, AP_MLD_MAC, 1, 1000);
    ap.handle_tap_eth(&mut med, &eth0, None);
    assert_eq!(med.tx_log.len(), 1, "PS-02: Link 0 DL must transmit immediately while Link 1 sleeps!");
    assert_eq!(med.tx_log[0].link_id, 0);
    sim_step(&mut ap, &mut med, 500_000);
    assert_eq!(ap.stats.tx_unicast_acked, 1);

    // PS-01: Now put Link 0 to sleep too (PM=1 on Link 0) and enqueue BA data!
    let mut qnull_l0_sleep = vec![0xC8, 0x11, 0x00, 0x00];
    qnull_l0_sleep.extend_from_slice(&ap.bssid);
    qnull_l0_sleep.extend_from_slice(&STA1_L0);
    qnull_l0_sleep.extend_from_slice(&ap.bssid);
    qnull_l0_sleep.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &qnull_l0_sleep, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    med.tx_log.clear();
    for tag in 2..5u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, tag, 1000);
        ap.handle_tap_eth(&mut med, &eth, None);
    }
    assert!(med.tx_log.is_empty(), "PS-01: zero DL TX while STA sleeps on both links!");
    // Beacon TIM (EID 5) MUST set this STA's AID bit even though packets are in `ba_tx_window.pending`!
    let bcn = ap.build_beacon(0);
    let ies = &bcn[36..];
    let mut pos = 0usize;
    let mut tim_has_aid = false;
    while pos + 2 <= ies.len() {
        let eid = ies[pos];
        let elen = ies[pos + 1] as usize;
        let body = &ies[pos + 2..pos + 2 + elen];
        if eid == 5 && elen >= 4 {
            let n1 = (body[2] & 0xFE) as usize;
            let byte_idx = (aid >> 3) as usize;
            if byte_idx >= n1 && byte_idx - n1 + 3 < elen {
                tim_has_aid = (body[3 + byte_idx - n1] & (1u8 << (aid & 7))) != 0;
            }
        }
        pos += 2 + elen;
    }
    assert!(tim_has_aid, "PS-01: Beacon TIM must advertise AID for BA-queued pending packets!");

    // Wake Link 0 (`PM=0`) -> immediately drains all 3 buffered BA packets!
    qnull_l0_sleep[1] = 0x01; // PM=0
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &qnull_l0_sleep, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    sim_step(&mut ap, &mut med, 500_000);
    assert_eq!(ap.stats.tx_unicast_acked, 4, "PS-01: all 3 BA-buffered frames must flush on wake!");
    assert_conservation(&ap);
}

// ===========================================================================
// UL-01 & UL-02: ADDBA Decline + Accepted Sliding UL RX BA Reorder/Dedup/BAR
// ===========================================================================
#[test]
fn ul_01_and_02_addba_decline_and_accepted_sliding_rx_ba_with_bar() {
    let (mut ap, mut med) = make_open_ap(|_| {});
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    // UL-01a: Truncated ADDBA Request (< 33 B) must be silently rejected!
    let mut short_req = build_addba_req(&ap.bssid, &STA1_L0, 0x40, 0, 64, 4094, 7);
    short_req.truncate(31);
    med.tx_log.clear();
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &short_req, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert!(med.tx_log.is_empty(), "truncated <33 B ADDBA Req must be ignored!");

    // UL-01b: Stock `decline_rx_addba=true` declines valid ADDBA Req with status 37 & A-MSDU bit cleared
    let mut req = build_addba_req(&ap.bssid, &STA1_L0, 0x50, 0, 64, 4094, 7);
    req[27] |= 1; // STA requests A-MSDU support bit 0 = 1
    med.tx_log.clear();
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &req, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert_eq!(med.tx_log.len(), 1);
    let resp_decl = &med.tx_log[0].payload;
    assert_eq!(u16::from_le_bytes([resp_decl[27], resp_decl[28]]), 37, "UL-01: must decline with status 37");
    assert_eq!(resp_decl[29] & 1, 0, "A-MSDU bit must be cleared");

    // UL-02: Enable UL RX BA (`decline_rx_addba = false`) -> accept with A-MSDU bit 0 cleared!
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"decline_rx_addba": false}})).unwrap();
    med.tx_log.clear();
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &req, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    let resp_ok = &med.tx_log[0].payload;
    assert_eq!(u16::from_le_bytes([resp_ok[27], resp_ok[28]]), 0, "UL-02: must accept with STATUS_SUCCESS");
    assert_eq!(resp_ok[29] & 1, 0, "UL-02: A-MSDU support bit MUST be 0!");
    assert!(ap.ba_rx_sessions.contains_key(&(STA1_L0, 0)));

    // Send out-of-order UL QoS Data across wraparound: SNs 4095, 1, dup 4095, 4094, 0, then 5 + BAR(4)!
    let bssid_ul = ap.bssid;
    let mk_ul = |sn: u16, tag: u8| -> Vec<u8> {
        let mut m = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data ToDS=1
        m.extend_from_slice(&bssid_ul);
        m.extend_from_slice(&STA1_L0);
        m.extend_from_slice(&AP_MLD_MAC);
        m.extend_from_slice(&((sn & 0xFFF) << 4).to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes()); // TID 0
        m.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
        m.extend_from_slice(&[0x08, 0x00, tag, 0xAA, 0xBB, 0xCC]);
        m
    };
    let mut delivered_tags = Vec::new();
    for (sn, tag) in [(4095, 2), (1, 4), (4095, 2), (4094, 1), (0, 3), (5, 6)] {
        if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &mk_ul(sn, tag), -50, FMT_NON_HT) {
            ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |eth| delivered_tags.push(eth[14]));
        }
    }
    assert_eq!(delivered_tags, vec![1, 2, 3, 4], "UL-02: must deliver SNs 4094,4095,0,1 strictly in order without dup!");
    assert_eq!(ap.stats.sw_dup_drop, 1, "UL-02: duplicate SN 4095 must be filtered!");

    // P0-5: UL BAR(ssn=4) -> PL `AmpduTracker` is sole immediate BA transmitter!
    // PS strictly advances its UL RX reorder window & flushes buffered frames WITHOUT emitting
    // a duplicate software BA!
    med.tx_log.clear();
    let mut bar_flushed = Vec::new();
    let bar = build_bar(&ap.bssid, &STA1_L0, 0, 4);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &bar, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |eth| bar_flushed.push(eth[14]));
    }
    assert!(med.tx_log.is_empty(), "P0-5: PS must NOT emit duplicate software BA on BAR RX!");
    assert!(bar_flushed.is_empty());
    let (ws_after, bmp_after) = ap.ba_rx_sessions.get(&(STA1_L0, 0)).unwrap().rx_win.current_ba_state();
    assert_eq!(ws_after, 4);
    assert_eq!(bmp_after, 1u64 << 1); // SN 5 present at offset 1
    // Advancing BAR past SN 5 (`BAR(ssn=6)`) flushes SN 5 cleanly to TAP with zero PS BA TX!
    let bar6 = build_bar(&ap.bssid, &STA1_L0, 0, 6);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &bar6, -50, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |eth| bar_flushed.push(eth[14]));
    }
    assert!(med.tx_log.is_empty(), "P0-5: zero PS BA TX on BAR(6)!");
    assert_eq!(bar_flushed, vec![6], "P0-5: BAR(6) must flush buffered SN 5 to TAP!");

    // Flipping `decline_rx_addba` back to `true` tears down active RX BA sessions!
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"decline_rx_addba": true}})).unwrap();
    assert!(ap.ba_rx_sessions.is_empty());
}

// ===========================================================================
// CFG-01, RF-01..RF-02, ACS-01..ACS-02, & Size/Duration Boundaries
// ===========================================================================
#[test]
fn cfg_rf_acs_and_size_duration_compliance() {
    let (mut ap, mut med) = make_open_ap(|_| {});

    // CFG-01: Transactional PATCH — mixed valid (`link1.enabled=false`) + invalid (`max_ampdu_bytes=99999`)
    // MUST return Err with ZERO side effects on AP or HAL!
    let err = ap.apply_config_patch(
        &mut med,
        &serde_json::json!({
            "radios": {"link1": {"enabled": false}},
            "mlo": {"mlo_mode": "link0", "max_ampdu_bytes": 99999}
        }),
    );
    assert!(err.is_err(), "oversized max_ampdu_bytes must fail validation");
    assert!(ap.link_enabled[1] && ap.dual_band, "CFG-01: failed PATCH must NOT disable Link 1!");
    assert_eq!(ap.mlo_policy, MloPolicy::Steer, "CFG-01: failed PATCH must NOT mutate mlo_policy!");
    assert_eq!(med.read_mmio_snapshot().tx1_gpio.as_deref(), Some("0x00000003"), "CFG-01: failed PATCH must NOT touch HAL!");

    // RF-01 & RF-02: Auto `tx_qmc_gain: None` (1.0 at every width) + independent L1 SIFS trim!
    assert_eq!(ap.tx_qmc_gain_cfg[0], None);
    assert!((ap.effective_qmc_gain_l0() - 1.0).abs() < 1e-9);
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"bw_mhz": 160}}})).unwrap();
    assert_eq!(ap.bw_mhz, 160);
    assert_eq!(ap.tx_qmc_gain_cfg[0], None, "RF-01: BW change must preserve auto `None` policy!");
    assert!((med.read_mmio_snapshot().rfdc.qmc_l0.unwrap() - 1.0).abs() < 1e-9, "RF-01: 160 MHz auto QMC must be 1.0!");
    assert_eq!(ap.to_router_config(&med.read_mmio_snapshot(), true).radios.link0.tx_qmc_gain, None);

    // Explicit manual QMC override sticks across BW change; `null` resets to auto!
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"tx_qmc_gain": 1.35}}})).unwrap();
    assert_eq!(ap.tx_qmc_gain_cfg[0], Some(1.35));
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"bw_mhz": 80}}})).unwrap();
    assert!((med.read_mmio_snapshot().rfdc.qmc_l0.unwrap() - 1.35).abs() < 1e-9, "manual QMC must stick!");
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"tx_qmc_gain": null}}})).unwrap();
    assert_eq!(ap.tx_qmc_gain_cfg[0], None);
    assert!((med.read_mmio_snapshot().rfdc.qmc_l0.unwrap() - 1.0).abs() < 1e-9, "null resets to 80 MHz auto 1.0!");

    // Independent Link 1 SIFS trim (v10 `mlo_cfg[30:28]`)
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"sifs_us": 10.0}, "link1": {"sifs_us": 11.5}}})).unwrap();
    assert_eq!(med.read_mmio_snapshot().sifs_l1_trim_half_us, 3);

    // Size-boundary matrix: 4095..65536
    for &sz in &[4095usize, 4096, 8191, 8192, 8193, 16352, 16353, 16384, 32767, 32768] {
        let c = Wifi8Ctrl::try_pack(sz, FMT_EHT_MU, 7, 0, false, 13, true, false, 0x5D, 0, BW_80MHZ, false, 0, Some(1))
            .unwrap_or_else(|e| panic!("EHT {sz} B must succeed: {e}"));
        assert_eq!(usize::from(c.psdu_bytes_tx()), sz);
    }
    for &sz in &[32769usize, 65535, 65536] {
        assert!(
            Wifi8Ctrl::try_pack(sz, FMT_EHT_MU, 7, 0, false, 13, true, false, 0x5D, 0, BW_80MHZ, false, 0, None).is_err(),
            "EHT {sz} B > MAX_PL_PSDU_BYTES must be rejected!"
        );
    }

    // IEEE 802.11 5.484 ms max EHT PPDU duration enforcement at 20 MHz MCS 0 even when max_ampdu_bytes = 32768!
    let mut win20 = swifi::mac::blockack::BlockAckTxWindow::new(STA1_L0, 0, 64, 0, 0, false, 4);
    for sn in 0..10u16 {
        win20.pending.push_back((sn, vec![0x88u8; 1500]));
    }
    let prep = win20.prepare_next_ampdu(32_768, 0, BW_20MHZ, 0, false, None, None).unwrap();
    let dur_us = eht_ppdu_duration_us(prep.psdu.len(), BW_20MHZ, 0, 0);
    assert!(
        dur_us <= MAX_EHT_PPDU_US,
        "20 MHz MCS 0 A-MPDU ({} B, {dur_us:.1} us) exceeded IEEE 5.484 ms ceiling!",
        prep.psdu.len()
    );
    assert!(prep.sent_sns.len() <= 3, "20 MHz MCS 0 must cap aggregation at <=3 x 1500 B MPDUs");

    // ACS-01 & ACS-02: WAN Ethernet drops must NOT inflate Wi-Fi retry failure rate, and ACS dwell
    // shifts in-flight BA deadlines cleanly!
    med.eth_csr.rx_drops = 5000;
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    med.auto_sta_reply = false;
    let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, 99, 1000);
    ap.handle_tap_eth(&mut med, &eth, None);
    let dl_before = ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().ls(0).unwrap().inflight_bursts[0].deadline_ns;
    // Use real wall clock for ACS dwell measurement test
    ap.virtual_clock_ns = None;
    let state = Arc::new(Mutex::new(RouterState::new(
        ap,
        Box::new(med),
        PathBuf::new(),
        "tap0".into(),
        None,
        None,
    )));
    {
        let mut g = state.lock().unwrap();
        g.sample_metrics_now();
        let h = g.ap.acs.health.summary();
        assert_eq!(
            h.avg_tx_retry_fail_pct,
            0.0,
            "ACS-02: WAN Ethernet drops must NOT inflate Wi-Fi retry failure rate!"
        );
    }
    let _rep = run_acs_scan_on_state(Arc::clone(&state), "2g", false, "test", false, Some(20)).unwrap();
    let dl_after = state.lock().unwrap().ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().ls(0).unwrap().inflight_bursts[0].deadline_ns;
    assert!(dl_after > dl_before, "ACS-01: ACS dwell must shift in-flight BA deadlines forward!");
}

// ===========================================================================
// P0-2: Partial-LDPC A-MPDU & Corrupt-Delimiter Resync Match PL BA Bitmap
// ===========================================================================
#[test]
fn p0_2_partial_ldpc_ampdu_and_corrupt_delimiter_resync_match_pl_ba_bitmap() {
    let (mut ap, mut med) = make_open_ap(|_| {});
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    let bssid = ap.bssid;
    let mk_ul = |sn: u16, tag: u8| -> Vec<u8> {
        let mut m = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data ToDS=1
        m.extend_from_slice(&bssid);
        m.extend_from_slice(&STA1_L0);
        m.extend_from_slice(&AP_MLD_MAC);
        m.extend_from_slice(&((sn & 0xFFF) << 4).to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes()); // TID 0
        m.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
        m.extend_from_slice(&[0x08, 0x00, tag, 0xCC, 0xDD, 0xEE]);
        m
    };

    // Build a 4-MPDU UL EHT A-MPDU (SNs 10, 11, 12, 13 -> tags 10, 11, 12, 13)
    let mpdus: Vec<Vec<u8>> = (0..4u16).map(|i| mk_ul(10 + i, (10 + i) as u8)).collect();
    let base_psdu = build_ampdu_psdu(&mpdus, true, MAX_PL_PSDU_BYTES).unwrap();
    let stride = 4 + ((mpdus[0].len() + 4 + 3) & !3);

    // Case A: Partial LDPC failure (PL sent BA bitmap `1101` -> MPDU #1 corrupted, MPDUs #0,#2,#3 valid!).
    // PL emits `ldpc_pass (bit 12) = 0`, `fcs_ok (bit 13) = 1`, `delim_ok (bit 14) = 1`, `fmt = FMT_EHT_MU`.
    let mut partial = base_psdu.clone();
    partial[stride + 24] ^= 0xFF; // corrupt MPDU #1 payload -> FCS mismatch
    let st_partial = (partial.len() as u32 & 0xFFF)
        | (1 << 13) // fcs_ok = 1 (at least one MPDU passed CRC-32!)
        | (1 << 14) // delim_ok = 1
        | ((u32::from(FMT_EHT_MU) & 0xF) << 24);
    let w1 = (partial.len() as u32) | (1 << 20) | (50u32 << 26);
    let mut tap_tags = Vec::new();
    ap.handle_rx_mpdu(&mut med, &partial, st_partial, 0, w1, |eth| tap_tags.push(eth[14]));
    assert_eq!(tap_tags, vec![10, 12, 13], "P0-2: TAP deliveries must match PL BA bitmap 1101 exactly!");
    assert_eq!(ap.stats.ldpc_fail, 1, "P0-2: partial-LDPC aggregate must preserve ldpc_fail telemetry!");
    assert_eq!(ap.stats.rx_bad_fcs, 1, "P0-2: exactly 1 bad subframe counted!");

    // Case B: Corrupt delimiter #0 (even signature byte 3!) AND corrupt delimiter #2 -> PL-identical
    // 4-byte resync MUST recover & deliver MPDUs #1 and #3 (tags 11, 13) without aborting!
    let mut resync = base_psdu.clone();
    resync[3] = 0x00; // corrupt delimiter #0 signature byte
    resync[2 * stride + 2] ^= 0xAA; // corrupt delimiter #2 CRC-8
    let st_resync = (resync.len() as u32 & 0xFFF)
        | (1 << 13) // fcs_ok = 1
        | ((u32::from(FMT_EHT_MU) & 0xF) << 24);
    tap_tags.clear();
    ap.handle_rx_mpdu(&mut med, &resync, st_resync, 0, w1, |eth| tap_tags.push(eth[14]));
    assert_eq!(tap_tags, vec![11, 13], "P0-2: 4-byte delimiter resync must match PL AmpduTracker and deliver MPDUs #1 & #3!");
}

// ===========================================================================
// P0-6: Missing SN 4095 + Receipt of SN 0 — Zero Fake ACK & Exact Conservation
// ===========================================================================
#[test]
fn p0_6_missing_sn_4095_followed_by_sn_0_no_fake_ack_and_exact_conservation() {
    // Part A: Compliant reorder-window STA initialized at ADDBA start_sn=4095; SN 4095 lost once, SN 0..2 received!
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_ampdu_bytes = 8192;
        c.mlo.max_inflight_bursts = 2;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 4095, false);
    med.stas.get_mut(&STA1_L0).unwrap().drop_sn_once.insert((0, 4095));

    let bssid = ap.bssid;
    for i in 0..4u32 {
        let sn = ((4095 + i) & 0xFFF) as u16;
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1000);
        let mpdu = eth_to_80211_qos(&eth, &bssid, &STA1_L0, true, 0, 0, sn).unwrap();
        ap.stats.tx_data += 1;
        ap.stats.tx_unicast_orig += 1;
        ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap().pending.push_back((sn, mpdu));
    }
    ap.drain_tx_q(&mut med, None);
    // Deliver first BA (reorder-window STA keeps SSN=4095, bitmap=0b1110 -> 4095 missing, 0..2 ACKed!)
    let dt = med.next_event_time().unwrap().saturating_sub(med.now_ns).max(1_000);
    sim_step(&mut ap, &mut med, dt);
    assert_eq!(ap.stats.tx_unicast_acked, 3, "P0-6A: SN 4095 must NOT be fake-acked!");
    assert!(ap.stats.tx_retry >= 1, "P0-6A: missing SN 4095 must immediately be retransmitted!");
    while ap.stats.tx_unicast_acked < 4 {
        sim_step(&mut ap, &mut med, 500_000);
    }
    let sta = med.stas.get(&STA1_L0).unwrap();
    assert_eq!(sta.delivered_order, vec![0, 1, 2, 3], "P0-6A: exact ordered receiver payload conservation!");
    assert_conservation(&ap);

    // Part B: Frame-anchored BA receiver (`SSN=0, bitmap=0b0111` where `bit_at(0)==1` after SN 4095 lost!):
    // AP MUST NOT treat `d = 4095 >= 2048` as ACKed, MUST keep `win_start = 4095`, and MUST retransmit SN 4095!
    let (mut ap2, mut med2) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_ampdu_bytes = 8192;
        c.mlo.max_inflight_bursts = 2;
    });
    associate_eht_sta(&mut ap2, &mut med2, STA1_L0, None, 4095, false);
    {
        let s = med2.stas.get_mut(&STA1_L0).unwrap();
        s.frame_anchored_ba = true;
        s.drop_sn_once.insert((0, 4095));
    }
    for i in 0..4u32 {
        let sn = ((4095 + i) & 0xFFF) as u16;
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1000);
        let mpdu = eth_to_80211_qos(&eth, &ap2.bssid, &STA1_L0, true, 0, 0, sn).unwrap();
        ap2.stats.tx_data += 1;
        ap2.stats.tx_unicast_orig += 1;
        ap2.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap().pending.push_back((sn, mpdu));
    }
    ap2.drain_tx_q(&mut med2, None);
    let dt2 = med2.next_event_time().unwrap().saturating_sub(med2.now_ns).max(1_000);
    // Process ONLY the incoming frame-anchored BA (`SSN=0, bitmap=0b0111`) before retransmit completes
    med2.now_ns += dt2;
    ap2.virtual_clock_ns = Some(med2.now_ns);
    while let Some(ev) = med2.poll_rx() {
        if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = ev {
            ap2.handle_rx_mpdu(&mut med2, &psdu, status, mlo_meta, word1, |_| {});
        }
    }
    {
        let w = ap2.ba_tx_window.get(&(STA1_L0, 0)).unwrap();
        assert_eq!(ap2.stats.tx_unicast_acked, 3, "P0-6B: frame-anchored BA(SSN=0, bmp=0x7) must NOT fake-ack SN 4095!");
        assert_eq!(w.win_start, 4095, "P0-6B: win_start must stay at unacked SN 4095!");
        assert!(w.in_flight.get(&4095).map(|e| e.needs_retx).unwrap_or(false), "P0-6B: SN 4095 must be marked needs_retx!");
    }
    // Now drain retransmission of SN 4095 and verify receiver delivers all 4 frames [0, 1, 2, 3]!
    while ap2.stats.tx_unicast_acked < 4 {
        sim_step(&mut ap2, &mut med2, 500_000);
    }
    let sta2 = med2.stas.get(&STA1_L0).unwrap();
    assert_eq!(sta2.delivered_order, vec![0, 1, 2, 3], "P0-6B: receiver must get all 4 payloads including recovered SN 4095!");
    assert_conservation(&ap2);

    // Part C: Window retirement (`bar_ssn_sent` skips SN 10) AND cross-link isolation (`other_active_sns`):
    let mut win = swifi::mac::blockack::BlockAckTxWindow::new(STA1_L0, 0, 64, 10, 0, false, 4);
    for sn in 10..14u16 {
        win.pending.push_back((sn, vec![0x88u8; 64]));
    }
    let p_l0 = win.prepare_next_ampdu(200, 7, BW_80MHZ, 0, false, None, None).unwrap(); // SNs 10, 11 on Link 0
    win.commit_prepared_ampdu(&p_l0, 3, 0, 1_000_000, true);
    let p_l1 = win.prepare_next_ampdu(200, 7, BW_20MHZ, 0, false, None, None).unwrap(); // SNs 12, 13 on Link 1
    win.commit_prepared_ampdu(&p_l1, 3, 1, 1_100_000, true);
    // Simulate AP BAR skipping SN 10 (`bar_ssn_sent = Some(11)`), STA responds BA(ssn=14, bmp=0) on Link 0:
    // - SN 10 was BAR-skipped -> `retired = 1` (NOT `acked`!)
    // - SN 11 was delivered on Link 0 -> `acked = 1`
    // - SNs 12, 13 are active ONLY on Link 1 -> MUST NOT receive fake ACK credit from Link 0's BA!
    {
        let b0 = &mut win.ls_mut(0).inflight_bursts[0];
        b0.bar_sent = true;
        b0.bar_ssn_sent = Some(11);
    }
    let out = win.on_block_ack(14, &0u64.to_le_bytes(), 0, 2_000_000, true);
    assert_eq!(out.retired, 1, "P0-6C: BAR-skipped SN 10 must be accounted as retired, not acked!");
    assert_eq!(out.acked, 1, "P0-6C: ONLY Link 0 SN 11 may be acked; Link 1 SNs 12..13 must NOT get fake credit!");
    assert!(win.in_flight.contains_key(&12) && win.in_flight.contains_key(&13), "P0-6C: Link 1 SNs remain for Link 1!");
}

// ===========================================================================
// P1-6: Overlapping S-MPDUs Serialized With Real 14 B Ordinary ACKs (`0x00D4`)
// ===========================================================================
#[test]
fn p1_6_overlapping_smpdu_serialized_with_real_ordinary_acks() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.mlo.max_inflight_bursts = 4;
        c.mlo.max_ampdu_bytes = 600; // forces 1 MPDU per S-MPDU (`EOF=1`)
        c.mlo.csma_en = true;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);

    // Enqueue 12 single-MPDU frames in one batch: because each burst is an S-MPDU (`EOF=1`),
    // AP MUST serialize them via `AckOwner::SingleMpdu` and STA MUST reply with real 14 B Ordinary ACKs!
    for i in 0..12u32 {
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 450);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    assert_eq!(
        med.tx_log.len(),
        1,
        "P1-6: overlapping S-MPDUs must serialize (only 1 ordinary-ACK-eligible S-MPDU in flight at a time!)"
    );
    let mut steps = 0;
    while ap.stats.tx_unicast_acked < 12 {
        steps += 1;
        assert!(steps < 200, "P1-6 stalled at acked={}", ap.stats.tx_unicast_acked);
        let dt = med.next_event_time().map(|t| t.saturating_sub(med.now_ns).max(1_000)).unwrap_or(500_000);
        sim_step(&mut ap, &mut med, dt);
    }
    let sta = med.stas.get(&STA1_L0).unwrap();
    assert_eq!(sta.ack_sent_count, 12, "P1-6: S-MPDUs must elicit real Ordinary ACKs (`0x00D4`), not BAs!");
    assert_eq!(sta.ba_sent_count, 0, "P1-6: zero synthetic BAs on S-MPDU-only traffic!");
    assert_eq!(ap.stats.dl_ack_rx, 12);
    assert_eq!(ap.stats.bar_tx, 0, "P1-6: zero BARs/timeouts on clean serialized S-MPDUs!");
    assert_eq!(sta.delivered_seqs.len(), 12);
    assert_conservation(&ap);
}

// ===========================================================================
// P1-7: ARF Ignores Capped MCS-1 Failures & Holds on Persistent 20% Loss
// ===========================================================================
#[test]
fn p1_7_arf_capped_mcs1_does_not_drop_mcs7_and_persistent_20pct_loss_holds() {
    use swifi::mac::blockack::{BlockAckTxWindow, BurstArfSample};
    let mut win = BlockAckTxWindow::new(STA1_L0, 0, 64, 0, 0, false, 4);
    assert_eq!(win.get_mcs(0, 7), 7);

    // Part A: 5 failed capped small-frame MCS-1 bursts MUST NOT drop established MCS 7!
    for _ in 0..5 {
        let s = BurstArfSample {
            tx_mcs: 1,
            tx_bw: BW_80MHZ,
            is_small_cap: true,
            acked: 0,
            lost: 1,
            from_ba: true,
            bar_recovered_clean: false,
        };
        assert!(!win.note_burst_outcome(0, &s, 7, false));
    }
    assert_eq!(win.peek_mcs(0, 7), 7, "P1-7A: failed small-frame MCS-1 bursts must NOT drop MCS 7!");

    // 2 transient unconfirmed control/BAR timeouts (`from_ba == false`) must NOT immediately collapse MCS 7
    for _ in 0..2 {
        let s = BurstArfSample {
            tx_mcs: 7,
            tx_bw: BW_80MHZ,
            is_small_cap: false,
            acked: 0,
            lost: 5,
            from_ba: false,
            bar_recovered_clean: false,
        };
        assert!(!win.note_burst_outcome(0, &s, 7, false));
    }
    assert_eq!(win.peek_mcs(0, 7), 7, "P1-7A: 2 transient control timeouts must hold MCS 7!");
    // Clean BA resets control timeout streak
    let clean = BurstArfSample {
        tx_mcs: 7, tx_bw: BW_80MHZ, is_small_cap: false, acked: 5, lost: 0, from_ba: true, bar_recovered_clean: false,
    };
    win.note_burst_outcome(0, &clean, 7, false);

    // Part B: persistent 20% loss (1 of 5 MPDUs per burst) at every MCS is not a reason to
    // step down: MCS 7 at 80 % delivery carries more than MCS 6 could (the 12-17 bench, where the
    // old step-down rule ran every WPA3 run down to MCS 0).
    // Old expectation (until sw2): step down 7 -> 6. Disproved by the v11d-sw2 bench handoff,
    // logs/03_fastpath_4x10m_arf_80m_160m_padding_sweep.log lines 7-32 (11-34 % retries, ARF at
    // MCS 0-2 in 12 of 12 runs).
    for _ in 0..8 {
        let m = win.peek_mcs(0, 7);
        let s = BurstArfSample {
            tx_mcs: m,
            tx_bw: BW_80MHZ,
            is_small_cap: false,
            acked: 4,
            lost: 1,
            from_ba: true,
            bar_recovered_clean: false,
        };
        win.note_burst_outcome(0, &s, 7, false);
    }
    assert_eq!(win.peek_mcs(0, 7), 7, "P1-7B: persistent 20% loss holds MCS 7");
}

// ===========================================================================
// P1-8: Hot Policy Switch & Link Disable Rewrite OTA A1/A2 With Zero Leakage
// ===========================================================================
#[test]
fn p1_8_hot_policy_and_disable_rewrites_addresses_and_zero_leakage() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link1".into();
        c.mlo.max_inflight_bursts = 4;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
    med.auto_sta_reply = false;

    // Enqueue 3 Non-HT ARP frames on Link 1: frame 0 enters `ack_owner[1]`, frames 1..2 queue in `ordinary_tx_q[1]`
    // carrying Link 1 addresses (`Addr1 = STA1_L1`, `Addr2 = ap.link1_bssid`).
    for i in 0..3u8 {
        let mut arp = vec![0u8; 42];
        arp[0..6].copy_from_slice(&STA1_MLD);
        arp[6..12].copy_from_slice(&AP_MLD_MAC);
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        arp[41] = i;
        ap.handle_tap_eth(&mut med, &arp, None);
    }
    assert_eq!(med.tx_log.len(), 1);
    assert_eq!(med.tx_log[0].link_id, 1);

    // Hot-switch MLO policy `link1 -> link0`: MUST purge Link 1 (`ack_owner[1]` + `ordinary_tx_q[1]`),
    // migrate queued Non-HT frames to Link 0 with REWRITTEN `Addr1 = STA1_L0`, `Addr2 = ap.bssid`,
    // and transmit ZERO frames of any kind on Link 1!
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"mlo_mode": "link0"}})).unwrap();
    med.tx_log.clear();
    med.auto_sta_reply = true;
    for _ in 0..10 {
        sim_step(&mut ap, &mut med, 1_000_000);
    }
    assert!(
        med.tx_log.iter().all(|t| t.link_id == 0),
        "P1-8: ZERO frames (including Non-HT retries!) may leak onto Link 1 after hot switch to link0!"
    );
    assert_eq!(med.tx_log.len(), 3, "P1-8: all 3 migrated Non-HT frames must transmit on Link 0!");
    for t in &med.tx_log {
        assert_eq!(&t.payload[4..10], &STA1_L0, "P1-8: migrated frame Addr1 must be rewritten to Link 0 STA MAC!");
        assert_eq!(&t.payload[10..16], &ap.bssid, "P1-8: migrated frame Addr2 must be rewritten to Link 0 BSSID!");
    }
    assert_eq!(ap.stats.tx_unicast_acked, 3);
    assert_conservation(&ap);
}

// ===========================================================================
// P1-9: `MloPolicy::Dup` Sends Identical SNs & Payloads on Both Links + Blackout Survival
// ===========================================================================
#[test]
fn p1_9_mlo_dup_sends_identical_sns_and_payloads_on_both_links_and_survives_l0_blackout() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "dup".into();
        c.mlo.max_ampdu_bytes = 6000; // 4 MPDUs per burst
        c.mlo.max_inflight_bursts = 2;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);

    // Phase 1: Pause STA reply for 1 batch so we inspect BOTH Link 0 and Link 1 wire A-MPDUs bit-for-bit!
    med.auto_sta_reply = false;
    med.tx_log.clear();
    for i in 0..4u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    let l0_tx: Vec<&SimTxRecord> = med.tx_log.iter().filter(|t| t.link_id == 0).collect();
    let l1_tx: Vec<&SimTxRecord> = med.tx_log.iter().filter(|t| t.link_id == 1).collect();
    assert_eq!(l0_tx.len(), 1, "P1-9: Link 0 must transmit the dup burst");
    assert_eq!(l1_tx.len(), 1, "P1-9: Link 1 must ALSO transmit the exact same dup burst!");
    assert_eq!(l0_tx[0].params.fmt, FMT_EHT_MU);
    assert_eq!(l1_tx[0].params.fmt, FMT_EHT_MU);

    let (m0, b0) = unwrap_ampdu_psdu(&l0_tx[0].payload);
    let (m1, b1) = unwrap_ampdu_psdu(&l1_tx[0].payload);
    assert_eq!((b0, b1), (0, 0));
    assert_eq!(m0.len(), 4);
    assert_eq!(m1.len(), 4);
    for idx in 0..4 {
        let sn0 = (u16::from_le_bytes([m0[idx][22], m0[idx][23]]) >> 4) & 0xFFF;
        let sn1 = (u16::from_le_bytes([m1[idx][22], m1[idx][23]]) >> 4) & 0xFFF;
        assert_eq!(sn0, sn1, "P1-9: Link 0 and Link 1 dup bursts MUST carry identical SNs!");
        assert_eq!(&m0[idx][26..], &m1[idx][26..], "P1-9: Link 0 and Link 1 dup bursts MUST carry identical payloads!");
        assert_eq!(&m0[idx][4..10], &STA1_L0);
        assert_eq!(&m1[idx][4..10], &STA1_L1);
    }

    // Deliver the dup batch with Link 0 completely blacked out (`drop_all_on_link[0] = true`)!
    // Re-send 16 fresh frames while Link 0 has 100% loss -> Link 1 delivers 100% seamlessly!
    med.auto_sta_reply = true;
    med.stas.get_mut(&STA1_L0).unwrap().drop_all_on_link[0] = true;
    // Complete the 4 paused frames by letting Link 1 BAR/retx or starting clean after stepping:
    for i in 4..20u32 {
        let eth = make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    let mut steps = 0;
    while ap.stats.tx_unicast_acked < 20 {
        steps += 1;
        assert!(steps < 500, "P1-9 blackout stalled at acked={}", ap.stats.tx_unicast_acked);
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 1_000_000);
    }
    let sta = med.stas.get(&STA1_L0).unwrap();
    assert_eq!(sta.delivered_seqs.len(), 20, "P1-9: all 20 frames must deliver cleanly despite 100% Link 0 blackout!");
    assert_eq!(ap.stats.tx_unicast_dropped, 0);
    assert_conservation(&ap);
}

// ===========================================================================
// P1-11: Unrepresentable L0/L1 SIFS Rejected & Effective Programmed SIFS Exposed
// ===========================================================================
#[test]
fn p1_11_unrepresentable_sifs_rejected_and_effective_sifs_exposed() {
    let (mut ap, mut med) = make_open_ap(|_| {});

    // Default auto SIFS: effective programmed OTA OFDM SIFS = (16.0, 16.0)
    let snap0 = med.read_mmio_snapshot();
    assert_eq!(snap0.effective_sifs_l0_us, 16.0);
    assert_eq!(snap0.effective_sifs_l1_us, 16.0);

    // Unrepresentable L0=16.0, L1=10.0 (delta -6.0 us > -2.0 us trim limit) MUST be rejected!
    assert!(
        ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"sifs_us": 16.0}, "link1": {"sifs_us": 10.0}}})).is_err(),
        "P1-11: L0=16, L1=10 must be rejected instead of silently clipping to 14 us!"
    );
    // Unrepresentable L0=0(auto=16), L1=10.0 MUST also be rejected with ZERO state mutation!
    assert!(
        ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link1": {"sifs_us": 10.0}}})).is_err(),
        "P1-11: L0=auto(16), L1=10 must be rejected!"
    );
    assert_eq!(med.read_mmio_snapshot().sifs_l1_trim_half_us, 0);

    // Valid representable L0=10.0, L1=11.5 (delta +1.5 us -> trim +3) succeeds and exposes effective SIFS!
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios": {"link0": {"sifs_us": 10.0}, "link1": {"sifs_us": 11.5}}})).unwrap();
    let snap1 = med.read_mmio_snapshot();
    assert_eq!(snap1.sifs_l1_trim_half_us, 3);
    assert_eq!(snap1.effective_sifs_l0_us, 10.0);
    assert_eq!(snap1.effective_sifs_l1_us, 11.5);
}

// ===========================================================================
// P1-12: HW Crypto Offload Guard Preserves Software AEAD on Multi-MPDU A-MPDU
// ===========================================================================
#[test]
fn p1_12_hw_crypto_offload_guard_preserves_software_aead_on_multi_mpdu_ampdu() {
    let mut cfg = RouterConfig::default();
    cfg.security.mode = "wpa2".into();
    cfg.security.passphrase = "SiderixWifi8Test!".into();
    cfg.security.pmf = "disabled".into();
    cfg.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On; // explicitly test offload enabled!
    cfg.mlo.mlo_mode = "link0".into();
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(AP_MLD_MAC);
    ap.virtual_clock_ns = Some(med.now_ns);
    assert!(ap.hw_crypto);

    // Associate EHT STA on WPA2-PSK AP, authorize with CCMP-128 TK, and open DL BA TX window!
    let bssid0 = ap.bssid;
    let mut auth = build_mgmt_hdr(0x00B0, 314, &bssid0, &STA1_L0, &bssid0, 0).to_vec();
    auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &auth, -48, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    let mut assoc = build_mgmt_hdr(0x0000, 314, &bssid0, &STA1_L0, &bssid0, 0x10).to_vec();
    assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
    assoc.extend_from_slice(&build_eht_caps_ie(80, 7, 0));
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &assoc, -48, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    let tk = [0x42u8; 16];
    {
        let st = ap
            .sec
            .stas
            .entry(STA1_L0)
            .or_insert_with(|| swifi::mac::security::StaSecurityState::new(STA1_L0, STA1_L0));
        st.tk = tk.to_vec();
        st.sta_mode = "wpa2".into();
        st.authorized = true;
    }
    ap.ba_tx_window.insert(
        (STA1_L0, 0),
        swifi::mac::blockack::BlockAckTxWindow::new(STA1_L0, 0, 64, 0, 0, false, 4),
    );

    // 1) DL 4-MPDU A-MPDU with `hw_crypto = true`: PL bypasses multi-MPDU A-MPDUs on TX,
    //    so PS MUST keep software CCMP-128 encryption active (zero plaintext leaks!).
    med.auto_sta_reply = false;
    med.tx_log.clear();
    for i in 0..4u32 {
        let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    assert_eq!(med.tx_log.len(), 1);
    let (dl_mpdus, bad) = unwrap_ampdu_psdu(&med.tx_log[0].payload);
    assert_eq!(bad, 0);
    assert_eq!(dl_mpdus.len(), 4);
    for (idx, m) in dl_mpdus.iter().enumerate() {
        assert_ne!(m[1] & 0x40, 0, "P1-12: DL A-MPDU subframe MUST be CCMP-protected, never plaintext!");
        let dec = swifi::mac::security::ccmp128_decrypt(&tk, m, None)
            .expect("P1-12: DL A-MPDU subframe must authenticate with STA CCMP TK!");
        assert_eq!(&dec.0[26..32], &swifi::mac::security::LLC_SNAP_HDR);
        assert_eq!(&dec.0[34..38], b"TAG!");
        assert_eq!(u32::from_le_bytes(dec.0[38..42].try_into().unwrap()), idx as u32);
    }

    // 2) UL 4-MPDU CCMP-protected A-MPDU with `hw_crypto = true` (PL bypasses multi-MPDU RX, leaving
    //    Protected bit `0x40` set!): PS MUST decrypt all 4 subframes in software with ZERO mic_fail!
    let mut ul_enc = Vec::new();
    for i in 0..4u16 {
        let mut plain = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data ToDS=1
        plain.extend_from_slice(&ap.bssid);
        plain.extend_from_slice(&STA1_L0);
        plain.extend_from_slice(&AP_MLD_MAC);
        plain.extend_from_slice(&((100 + i) << 4).to_le_bytes());
        plain.extend_from_slice(&0u16.to_le_bytes());
        plain.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
        plain.extend_from_slice(&[0x08, 0x00, (50 + i) as u8, 0x11, 0x22, 0x33]);
        let enc = swifi::mac::security::ccmp128_encrypt(&tk, &plain, u64::from(i + 1), 0, None).unwrap();
        ul_enc.push(enc);
    }
    let ul_psdu = build_ampdu_psdu(&ul_enc, true, MAX_PL_PSDU_BYTES).unwrap();
    let st_ok = (ul_psdu.len() as u32 & 0xFFF)
        | (1 << 12)
        | (1 << 13)
        | (1 << 14)
        | ((u32::from(FMT_EHT_MU) & 0xF) << 24);
    let w1 = (ul_psdu.len() as u32) | (1 << 20) | (52u32 << 26);
    let mut rx_tags = Vec::new();
    ap.handle_rx_mpdu(&mut med, &ul_psdu, st_ok, 0, w1, |eth| rx_tags.push(eth[14]));
    assert_eq!(rx_tags, vec![50, 51, 52, 53], "P1-12: all 4 PL-bypassed protected UL A-MPDU subframes must decrypt & deliver!");
    assert_eq!(ap.stats.rx_mic_fail, 0, "P1-12: zero false mic_fail on PL-bypassed protected A-MPDUs!");
}

// ===========================================================================
// P0-4 (v0.9.7): 32 KB A-MPDU Across 12,000 MPDUs (~3 SN Wraps) + S-MPDU BA NACK Deadlock Fix
// ===========================================================================
#[test]
fn p0_4_ba_32kb_12000_mpdus_across_multiple_sn_wraps_and_smpdu_nack_no_stall() {
    let (mut ap, mut med) = make_open_ap(|cfg| {
        cfg.mlo.max_ampdu_bytes = 32_768;
        cfg.mlo.max_inflight_bursts = 8;
        cfg.mlo.ack_gate_ba = false;
        cfg.radios.link0.max_eht_mcs = 8;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    ap.sta_overrides.entry(STA1_L0).or_default().force_mcs = Some(8);

    // Phase A: Reproduce the EXACT 5.82 MB deadlock — Burst 0 is a 1-MPDU S-MPDU (`SN 0`) owned by
    // `AckOwner::SingleMpdu`, followed by pipelined Burst 1 (`SN 1, 2`). Peer misses SN 0, receives
    // SN 1 & 2, and replies Compressed BA (`ssn=0, bitmap=0b110`). Previously Burst 0 left `inflight_bursts`
    // while SN 0 stayed in `win.in_flight` (`needs_retx=true`), leaking `AckOwner::SingleMpdu` FOREVER
    // and blocking BOTH SN 0 retransmission AND all Non-HT unicast (ARP/DHCP/SYN-ACK) on Link 0!
    med.auto_sta_reply = false;
    med.tx_log.clear();
    let single_eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, 0, 1400);
    ap.handle_tap_eth(&mut med, &single_eth, None); // Burst 0: S-MPDU (SN 0) -> sets AckOwner::SingleMpdu
    let eth_b1a = make_tagged_eth(STA1_L0, AP_MLD_MAC, 1, 1400);
    let eth_b1b = make_tagged_eth(STA1_L0, AP_MLD_MAC, 2, 1400);
    ap.handle_tap_eth_enq(&mut med, &eth_b1a, None);
    ap.handle_tap_eth_enq(&mut med, &eth_b1b, None);
    ap.drain_tx_q(&mut med, None); // Burst 1: 2-MPDU A-MPDU (SN 1, 2)
    assert_eq!(med.tx_log.len(), 2, "Burst 0 (S-MPDU) and Burst 1 (2-MPDU) must be transmitted");
    let nack_ba = build_compressed_ba(&ap.bssid, &STA1_L0, 0, 0, 0b110);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } =
        SimMedium::make_rx_event(0, &nack_ba, -42, FMT_NON_HT)
    {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    // Now enqueue a Non-HT ARP (control L3) AND drain TX: BOTH must transmit cleanly without wedging!
    let tx_after_ba = med.tx_log.len();
    let mut arp = vec![0u8; 42];
    arp[0..6].copy_from_slice(&STA1_L0);
    arp[6..12].copy_from_slice(&AP_MLD_MAC);
    arp[12..14].copy_from_slice(&[0x08, 0x06]); // ARP -> Non-HT ordinary queue
    ap.handle_tap_eth(&mut med, &arp, None);
    ap.drain_tx_q(&mut med, None);
    assert!(
        med.tx_log.len() > tx_after_ba,
        "P0-4: S-MPDU BA NACK must release AckOwner immediately so ARP/retry never deadlock!"
    );
    // Cleanly recover SN 0 via normal ACK/BA before starting the 12,000-MPDU stress run
    med.auto_sta_reply = true;
    for _ in 0..80 {
        sim_step(&mut ap, &mut med, 250_000);
        if ap.ba_tx_window.get(&(STA1_L0, 0)).map(|w| w.in_flight.is_empty() && w.pending.is_empty()).unwrap_or(true) {
            break;
        }
    }

    // Phase B: Push 12,000 MPDUs (~3 full 12-bit SN wraps across 0..4096..8192..12000) in 32 KB A-MPDUs
    // with selective losses at wrap boundaries AND a permanent drop to verify BAR(win_start) unblock!
    {
        let sta = med.stas.get_mut(&STA1_L0).unwrap();
        for &sn in &[100u16, 4094, 4095, 0, 1, 2048] {
            sta.drop_sn_once.insert((0, sn));
        }
    }
    let total_pkts: u32 = 12_000;
    let mut seq = 3u32;
    let mut max_subframes_seen = 0usize;
    while seq < total_pkts + 3 {
        // Enqueue a batch of 20 frames (fills ~30 KB A-MPDU at 1400 B each)
        let batch_end = (seq + 19).min(total_pkts + 2);
        while seq <= batch_end {
            let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, seq, 1400);
            ap.handle_tap_eth_enq(&mut med, &eth, None);
            seq += 1;
        }
        let tx_before = med.tx_log.len();
        ap.drain_tx_q(&mut med, None);
        for rec in &med.tx_log[tx_before..] {
            if rec.params.fmt == FMT_EHT_MU {
                let (ms, bad) = unwrap_ampdu_psdu(&rec.payload);
                assert_eq!(bad, 0);
                max_subframes_seen = max_subframes_seen.max(ms.len());
            }
        }
        // Advance virtual time cleanly to drain BAs
        for _ in 0..20 {
            sim_step(&mut ap, &mut med, 200_000);
            if ap
                .ba_tx_window
                .get(&(STA1_L0, 0))
                .map(|w| w.pending.len() < 16 && w.in_flight.len() < 48)
                .unwrap_or(true)
            {
                break;
            }
        }
    }
    for _ in 0..400 {
        sim_step(&mut ap, &mut med, 200_000);
        if ap
            .ba_tx_window
            .get(&(STA1_L0, 0))
            .map(|w| w.pending.is_empty() && w.in_flight.is_empty())
            .unwrap_or(true)
        {
            break;
        }
    }

    let sta = med.stas.get(&STA1_L0).unwrap();
    assert!(
        max_subframes_seen >= 15,
        "expected >=15 MPDUs per 32 KB A-MPDU, saw max {max_subframes_seen}"
    );
    // Note: seq 1 and 2 were consumed in Phase A with auto_sta_reply=false; seq 0 + 3..12002 = 12,001 delivered!
    assert_eq!(
        sta.delivered_seqs.len(),
        (total_pkts as usize) + 1,
        "P0-4: all 12,001 MPDUs across ~3 SN wraps must deliver cleanly with zero stall! (delivered={}, retry={}, fail={})",
        sta.delivered_seqs.len(),
        ap.stats.tx_retry,
        ap.stats.tx_retry_fail
    );
    assert_eq!(ap.stats.tx_retry_fail, 0);

    // Phase C: Simulate retry-exhausted drop (`fail=1`) and confirm immediate BAR(new_win_start) advances peer!
    let win = ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap();
    let sn_drop = win.win_start;
    let sn_ok = (sn_drop + 1) & 0xFFF;
    win.pending.push_back((sn_drop, vec![0x88u8; 64]));
    win.pending.push_back((sn_ok, vec![0x88u8; 64]));
    let prep = win.prepare_next_ampdu(32_768, 8, BW_80MHZ, 0, false, None, None).unwrap();
    win.commit_prepared_ampdu(&prep, 2, 0, med.now_ns, true);
    // Peer ACKs `sn_ok` (`bit 1 = 1`) and NACKs `sn_drop` (`bit 0 = 0`), then we exhaust retries via timeout!
    let mut saw_advance_bar = None;
    let mut bm = [0u8; 8];
    bm[0] = 0b10; // sn_ok acked, sn_drop NACKed (retries_left: 2 -> 1)
    let o1 = win.on_block_ack(sn_drop, &bm, 0, med.now_ns, true);
    assert_eq!(o1.acked, 1);
    assert!(win.in_flight.get(&sn_drop).map(|e| e.needs_retx).unwrap_or(false));
    let mut t_cur = med.now_ns;
    for _ in 0..8 {
        if let Some(p2) = win.prepare_next_ampdu(32_768, 8, BW_80MHZ, 0, false, None, None) {
            win.commit_prepared_ampdu(&p2, 2, 0, t_cur, true);
        }
        t_cur += 50_000_000;
        let tout = win.on_timeout(t_cur, 0, true);
        if tout.advance_bar_ssn.is_some() {
            saw_advance_bar = tout.advance_bar_ssn;
            break;
        }
    }
    assert_eq!(
        saw_advance_bar,
        Some((sn_drop + 1) & 0xFFF),
        "P0-4: retry-exhausted drop must emit advance_bar_ssn so peer RX reorder buffer never stalls!"
    );
}

// ===========================================================================
// P0-4 (v0.9.7): ARF MCS 9 EVM Cliff Holds MCS 8 Without Collapsing to MCS 0
// ===========================================================================
#[test]
fn p0_4_arf_mcs9_evm_cliff_holds_mcs8_without_collapsing_to_mcs0() {
    use swifi::mac::blockack::BurstArfSample;
    let mut win = swifi::mac::blockack::BlockAckTxWindow::new(STA1_L0, 0, 64, 9, 0, false, 4);
    // Start at default max_mcs = 9 on 80 MHz (matching live RFSoC 4x2 where MCS 9 hits an RF EVM
    // cliff with ~90% loss while MCS 8 alternates clean bursts & 14% natural selective retry).
    let mut min_mcs = 9u8;
    let mut mcs9_probes = 0u32;

    for b in 0..800u32 {
        let cur_mcs = win.get_mcs(0, 9);
        if cur_mcs == 9 {
            mcs9_probes += 1;
            // MCS 9 EVM cliff: 10% delivered (18/20 MPDUs lost!)
            win.note_burst_outcome(
                0,
                &BurstArfSample {
                    tx_mcs: 9,
                    tx_bw: BW_80MHZ,
                    is_small_cap: false,
                    acked: 2,
                    lost: 18,
                    bar_recovered_clean: false,
                    from_ba: true,
                },
                9,
                false,
            );
        } else {
            // MCS 8 healthy 80 MHz channel: mix of clean bursts (0-5% loss) and 10-15% selective retry
            let lost = match b % 4 {
                0 | 1 => 0, // clean bursts -> accumulates ok_bursts toward probing MCS 9
                2 => 2,     // 10% selective retry
                _ => 3,     // 15% selective retry
            };
            win.note_burst_outcome(
                0,
                &BurstArfSample {
                    tx_mcs: cur_mcs,
                    tx_bw: BW_80MHZ,
                    is_small_cap: false,
                    acked: 20 - lost,
                    lost,
                    bar_recovered_clean: false,
                    from_ba: true,
                },
                9,
                false,
            );
        }
        let after = win.get_mcs(0, 9);
        min_mcs = min_mcs.min(after);
    }

    assert!(mcs9_probes >= 3 && mcs9_probes <= 10, "expected bounded backoff probes on MCS 9, got {mcs9_probes}");
    assert_eq!(win.get_mcs(0, 9), 8, "ARF must lock cleanly on MCS 8 despite MCS 9 EVM cliff!");
    assert!(
        min_mcs >= 8,
        "P0-4: ARF must NEVER collapse from MCS 8 down to MCS 0 on 14% natural retry + MCS 9 probe cliff (min_mcs={min_mcs})"
    );
    assert!(
        win.ls(0).unwrap().mcs_backoff[9] >= 128,
        "expected exponential probe backoff on failing MCS 9, got {}",
        win.ls(0).unwrap().mcs_backoff[9]
    );
}

// ===========================================================================
// P0-2 (v0.9.7): `hw_crypto_offload=true` PMF Management & MLO `f_crypto` Guard
// ===========================================================================
#[test]
fn p0_2_hw_crypto_pmf_mgmt_and_mlo_guard() {
    let mut cfg = RouterConfig::default();
    cfg.security.mode = "wpa3".into();
    cfg.security.passphrase = "SiderixWiFi8!".into();
    cfg.security.pmf = "required".into();
    cfg.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(ap.bssid);
    ap.virtual_clock_ns = Some(med.now_ns);
    assert!(ap.hw_crypto);

    // Authorize an MLO WPA3-SAE STA whose MLD MAC (`STA1_MLD`) != Link 0 MAC (`STA1_L0`)
    let bssid0 = ap.bssid;
    ap.stations.insert(STA1_L0, 1);
    ap.sta_eht_gi.insert(STA1_L0, 0);
    ap.station_links.insert(STA1_L0, HashSet::from([0, 1]));
    ap.station_last_link.insert(STA1_L0, 0);
    ap.sta_link_last_rx_ns.insert((STA1_L0, 0), med.now_ns);
    ap.sta_link_auth_rx.insert((STA1_L0, 0), 10);
    ap.sta_link_macs.insert(STA1_L0, HashMap::from([(0, STA1_L0), (1, STA1_L1)]));
    ap.link_mac_to_sta.insert(STA1_L0, STA1_L0);
    ap.link_mac_to_sta.insert(STA1_L1, STA1_L0);
    ap.link_mac_to_sta.insert(STA1_MLD, STA1_L0);

    let tk = [0x5Au8; 16];
    {
        let st = ap
            .sec
            .stas
            .entry(STA1_L0)
            .or_insert_with(|| swifi::mac::security::StaSecurityState::new(STA1_L0, STA1_MLD));
        st.is_mlo = true;
        st.sta_mld_mac = STA1_MLD;
        st.sta_mode = "wpa3".into();
        st.tk = tk.to_vec();
        st.authorized = true;
    }

    // 1. Hot-toggling `hw_crypto_offload=true` with an MLO STA MUST install `CRYPTO_MODE_BYPASS`
    //    into v10 PL `f_crypto` (never non-MLD PTK which causes 0xEE MIC fails!).
    med.crypto_key_log.clear();
    ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"hw_crypto_offload": true}})).unwrap();
    assert!(
        med.crypto_key_log.is_empty(),
        "P0-2: unchanged setting is no change, and a v10 PL f_crypto never receives a station key"
    );

    // 2. Incoming PMF-encrypted ADDBA Request from MLO STA -> AP MUST decrypt in software
    //    AND reply with a PMF-encrypted ADDBA Response even when `hw_crypto_offload=true`!
    med.auto_sta_reply = false;
    med.tx_log.clear();
    let mut addba_req = build_addba_req(&bssid0, &STA1_L0, 0x0010, 0, 64, 0, 7);
    addba_req[4..10].copy_from_slice(&bssid0);
    addba_req[10..16].copy_from_slice(&STA1_L0);
    addba_req[16..22].copy_from_slice(&bssid0);
    let ul_ov = Some((AP_MLD_MAC, STA1_MLD, AP_MLD_MAC));
    let enc_req = swifi::mac::security::ccmp128_encrypt(&tk, &addba_req, 1, 0, ul_ov).unwrap();
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } =
        SimMedium::make_rx_event(0, &enc_req, -42, FMT_NON_HT)
    {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    assert_eq!(ap.stats.addba_rx, 1, "P0-2: PMF ADDBA Req must decrypt in software when hw_crypto=true!");
    assert_eq!(med.tx_log.len(), 1, "AP must transmit ADDBA Resp");
    let tx_resp = &med.tx_log[0].payload;
    assert_ne!(
        tx_resp[1] & 0x40,
        0,
        "P0-2: ADDBA Resp MUST be PMF-encrypted in software when hw_crypto=true (PL bypasses mgmt)!"
    );
    let dl_ov = Some((STA1_MLD, AP_MLD_MAC, AP_MLD_MAC));
    let (dec_resp, _, _) = swifi::mac::security::ccmp128_decrypt(&tk, tx_resp, dl_ov)
        .expect("P0-2: STA must decrypt PMF ADDBA Resp with MLD AAD!");
    assert_eq!(dec_resp[24], 3); // Block Ack Action category
    assert_eq!(dec_resp[25], 1); // ADDBA Response

    // 3. DL Non-HT unicast control frame (ARP) to MLO STA with `hw_crypto=true` MUST also be
    //    encrypted in software with MLD AAD (not sent plaintext expecting non-MLD PL crypto!).
    med.tx_log.clear();
    let mut arp = vec![0u8; 42];
    arp[0..6].copy_from_slice(&STA1_MLD);
    arp[6..12].copy_from_slice(&AP_MLD_MAC);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    ap.handle_tap_eth(&mut med, &arp, None);
    assert_eq!(med.tx_log.len(), 1);
    let tx_arp = &med.tx_log[0].payload;
    assert_ne!(tx_arp[1] & 0x40, 0, "P0-2: Non-HT DL frame to MLO STA must be SW-encrypted!");
    let mut a3 = [0u8; 6];
    a3.copy_from_slice(&tx_arp[16..22]);
    let (dec_arp, _, _) = swifi::mac::security::ccmp128_decrypt(&tk, tx_arp, Some((STA1_MLD, AP_MLD_MAC, a3)))
        .expect("P0-2: MLO STA must decrypt SW-encrypted Non-HT ARP with MLD AAD!");
    assert_eq!(&dec_arp[24..30], &swifi::mac::security::LLC_SNAP_HDR);
}

// ===========================================================================
// v11 `f_crypto`: 4-STA MLO + 2-Link GTK + 64 KiB A-MPDU + Per-Slot Clear + 5th STA SW Fallback
// ===========================================================================
#[test]
fn v11_crypto_4sta_mlo_2gtk_64k_ampdu_per_slot_clear_and_5th_sta_sw_fallback() {
    let mut cfg = RouterConfig::default();
    cfg.security.mode = "wpa3".into();
    cfg.security.passphrase = "SiderixWiFi8!".into();
    cfg.security.pmf = "required".into();
    cfg.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    cfg.mlo.max_ampdu_bytes = 64_512;
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(ap.bssid);
    med.crypto_v11 = true;
    med.rx_verified = true;
    med.psdu_64k = true;
    ap.virtual_clock_ns = Some(med.now_ns);
    ap.sync_hw_capabilities(&med);
    assert!(ap.hw_crypto_v11);
    assert_eq!(ap.max_pl_psdu_l0(), MAX_PL_PSDU_BYTES_64K);

    // Seed 5 MLO WPA3 STAs (slots 0..3 go to PL v11; 5th STA falls back cleanly to SW AEAD!)
    let mut sta_keys = Vec::new();
    for i in 0..5u8 {
        let l0 = [0x94, 0x8B, 0xC1, 0x42, 0x20, 0x10 + i * 3];
        let l1 = [0x94, 0x8B, 0xC1, 0x42, 0x20, 0x11 + i * 3];
        let mld = [0x94, 0x8B, 0xC1, 0x42, 0x20, 0x12 + i * 3];
        ap.stations.insert(l0, u16::from(i + 1));
        ap.sta_eht_gi.insert(l0, 0);
        ap.station_links.insert(l0, HashSet::from([0, 1]));
        ap.station_last_link.insert(l0, 0);
        ap.sta_link_last_rx_ns.insert((l0, 0), med.now_ns);
        ap.sta_link_auth_rx.insert((l0, 0), 10);
        ap.sta_link_macs.insert(l0, HashMap::from([(0, l0), (1, l1)]));
        ap.link_mac_to_sta.insert(l0, l0);
        ap.link_mac_to_sta.insert(l1, l0);
        ap.link_mac_to_sta.insert(mld, l0);
        let st = ap
            .sec
            .stas
            .entry(l0)
            .or_insert_with(|| swifi::mac::security::StaSecurityState::new(l0, mld));
        st.is_mlo = true;
        st.sta_mld_mac = mld;
        st.sta_mode = "wpa3".into();
        st.tk = vec![0x30 + i; 16];
        st.authorized = true;
        ap.ba_tx_window.insert(
            (l0, 0),
            swifi::mac::blockack::BlockAckTxWindow::new(l0, 0, 64, 0, 0, false, 4),
        );
        sta_keys.push((l0, l1, mld));
    }

    // Keys arrive as after each STA's EAPOL M4 (start-up installs the group keys first).
    med.crypto_v11_log.clear();
    ap.init_hw_crypto(&mut med);
    for &(l0, _, mld) in &sta_keys {
        let (key_id, tk) = (ap.sec.stas[&l0].key_id, ap.sec.stas[&l0].tk.clone());
        ap.sec.pending_hw_key = Some(swifi::mac::security::PendingHwKeyInstall {
            sta_mac: l0,
            sta_mld_mac: mld,
            is_mlo: true,
            cipher_id: CRYPTO_MODE_CCMP128,
            key_id,
            tk,
            tx_pn: 0,
        });
        ap.flush_pending_hw_key(&mut med);
    }

    // 2 per-link GTKs (slot 0 & slot 1) + 4 MLO STA slots (0..3) installed!
    let gtks: Vec<_> = med.crypto_v11_log.iter().filter(|(c, _)| c.is_gtk).collect();
    assert_eq!(gtks.len(), 2, "v11 must install both Link 0 and Link 1 GTK slots");
    assert_eq!(gtks[0].0.slot_idx, 0);
    assert_eq!(gtks[1].0.slot_idx, 1);

    let sta_cmds: Vec<_> = med
        .crypto_v11_log
        .iter()
        .filter(|(c, _)| !c.is_gtk && c.has_ext)
        .collect();
    assert_eq!(sta_cmds.len(), 4, "v11 must install exactly 4 concurrent MLO STA slots");
    for (idx, (cmd, _)) in sta_cmds.iter().enumerate() {
        assert_eq!(cmd.slot_idx as usize, idx);
        assert!(cmd.ampdu_en, "v11 STA slot must enable streaming A-MPDU offload");
        assert!(!cmd.pmf_en, "PMF mgmt stays in SW for STA AAD quirk auto-detection");
        assert_eq!(cmd.ap_mld_mac, AP_MLD_MAC);
        assert_ne!(cmd.peer_mld_mac, [0; 6]);
        assert_ne!(cmd.peer_link1_mac, [0; 6]);
    }

    // Offloaded STA #0 transmits plaintext A-MPDU with exact `psdu_extra_bytes = N * 16` for PL v11 inline encryption!
    med.auto_sta_reply = false;
    med.tx_log.clear();
    let sta0 = sta_keys[0].0;
    for k in 0..4u32 {
        let eth = make_tagged_eth(sta0, AP_MLD_MAC, k, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    assert_eq!(med.tx_log.len(), 1);
    assert_eq!(med.tx_log[0].params.psdu_extra_bytes, 4 * 16);
    let (subs0, bad0) = unwrap_ampdu_psdu(&med.tx_log[0].payload);
    assert_eq!(bad0, 0);
    assert_eq!(subs0.len(), 4);
    assert_eq!(subs0[0][1] & 0x40, 0, "v11 offloaded STA sends plaintext A-MPDU for PL inline AEAD");

    // 5th STA (no PL slot!) seamlessly uses SW CCMP-128 (`Protected=1`, `psdu_extra_bytes=0`)!
    med.tx_log.clear();
    let sta4 = sta_keys[4].0;
    for k in 0..2u32 {
        let eth = make_tagged_eth(sta4, AP_MLD_MAC, k, 1200);
        ap.handle_tap_eth_enq(&mut med, &eth, None);
    }
    ap.drain_tx_q(&mut med, None);
    assert_eq!(med.tx_log.len(), 1);
    assert_eq!(med.tx_log[0].params.psdu_extra_bytes, 0);
    let (subs4, bad4) = unwrap_ampdu_psdu(&med.tx_log[0].payload);
    assert_eq!(bad4, 0);
    assert_eq!(subs4.len(), 2);
    assert_ne!(subs4[0][1] & 0x40, 0, "5th STA must fall back seamlessly to SW CCMP-128");

    // UL A-MPDU decrypted by the radio (Protected=0, zeroed FCS): only the radio's delimiter mark
    // admits a subframe; the same subframes unmarked fail their FCS.
    let mut ul_plain = Vec::new();
    for i in 0..3u16 {
        let mut m = vec![0x88, 0x01, 0x00, 0x00];
        m.extend_from_slice(&ap.bssid);
        m.extend_from_slice(&sta0);
        m.extend_from_slice(&AP_MLD_MAC);
        m.extend_from_slice(&((200 + i) << 4).to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
        m.extend_from_slice(&[0x08, 0x00, (10 + i) as u8, 0xAA, 0xBB, 0xCC]);
        m.extend_from_slice(&[0u8; 4]); // PL v11 zeroed FCS after MIC verify
        ul_plain.push(m);
    }
    let ul_psdu = build_ampdu_psdu(&ul_plain, false, MAX_PL_PSDU_BYTES_64K).unwrap();
    let (unw, bad_u) = unwrap_ampdu_psdu_ex(&mark_delimiters(&ul_psdu), true);
    assert_eq!(bad_u, 0);
    assert_eq!(unw.len(), 3);
    assert!(unw.iter().all(|(_, marked)| *marked));
    let (unw, bad_u) = unwrap_ampdu_psdu_ex(&ul_psdu, true);
    assert_eq!((unw.len(), bad_u), (0, 3), "a zero FCS alone vouches for nothing");

    // Kick STA #1 -> emits 1-word `CRYPTO_W0_CLEAR_SLOT` targeting ONLY slot 1!
    med.crypto_v11_log.clear();
    let sta1 = sta_keys[1].0;
    assert!(ap.kick_station(&mut med, sta1, 3));
    advance(&mut ap, &mut med, 60_000_000); // the slot is cleared after the drain delay
    let clr = med
        .crypto_v11_log
        .iter()
        .find(|(c, _)| c.clear_slot)
        .expect("kicking offloaded v11 STA must emit per-slot CLEAR_SLOT command");
    assert_eq!(clr.0.cipher_id, CRYPTO_MODE_BYPASS);
    assert_eq!(clr.0.slot_idx, 1);
    assert_eq!(ap.hw_crypto_slots[1], None);
    assert_eq!(ap.hw_crypto_slots[0].map(|k| k.owner), Some(sta0));
}

// ===========================================================================
// v11 Option C `wifi8_fastpath`: TID 0 vs TID 6 Handoff, Rate Update, Flows, FIN/Idle Evict, Flush SN Sync
// ===========================================================================
#[test]
fn a_slow_record_is_waited_out_and_only_a_cut_record_resets() {
    use swifi::mac::fastpath::FpConn;
    // sw5 bench (v11d, 32 KB fast-path aggregates): a record wait past 10 ms was cut by a DMA reset.
    let (mut ap, mut med) = make_open_ap(|cfg| {
        cfg.mlo.hw_fastpath_offload = true;
        cfg.network.wan_port = "100g".into();
    });
    med.fastpath_v11 = true;
    ap.sync_hw_capabilities(&med);
    ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x11, 0x22, 0x33], [10, 100, 0, 2], 24, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [10, 100, 0, 1]);
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    associate_eht_sta(&mut ap, &mut med, STA2_L0, None, 0, false);
    ap.on_fastpath_stat(&mut med, FpStatReply { ..Default::default() });
    let conn = FpConn { proto: 6, lan_ip: [192, 168, 88, 50], wan_ip: [10, 100, 0, 2], rem_ip: [10, 100, 0, 1], lan_port: 41000, wan_port: 41000, rem_port: 5201 };
    ap.fastpath.pending.push((conn, STA1_L0, med.now_ns));
    ap.drain_tx_q(&mut med, None);
    assert!(ap.fastpath.is_sta_offloaded(&STA1_L0));
    let resets_all = |med: &SimMedium| med.fp_cmd_log.iter().filter(|(w0, _)| (*w0 & 0xFF) as u8 == FP_OP_RESET_ALL).count();
    let reset0 = resets_all(&med);
    let send_one = |ap: &mut Wifi8AccessPoint, med: &mut SimMedium, outcome: (Option<u32>, Mm2sEnd)| {
        med.dma_script.push_back(outcome);
        let n = med.tx_log.len();
        ap.handle_tap_eth_enq(med, &make_tagged_eth(STA2_L0, AP_MLD_MAC, n as u32, 1200), None);
        for _ in 0..4 {
            ap.drain_tx_q(med, None);
            sim_step(ap, med, 500_000);
        }
    };
    // Slow but completing: the record leaves whole, nothing is reset, the fast path keeps its slot.
    let sent0 = med.tx_log.len();
    send_one(&mut ap, &mut med, (Some(0x0000_0000), Mm2sEnd::Idle));
    let st = med.tx_path_status();
    assert_eq!((st.slow, st.resets()), (1, 0));
    assert!(med.tx_log.len() > sent0);
    assert_eq!(resets_all(&med), reset0);
    assert!(ap.fastpath.is_sta_offloaded(&STA1_L0));
    assert!(ap.log_ring.iter().any(|l| l.message.contains("1 slow sends") && l.message.contains("SR=0x00000000")));
    // An error bit: the DMA is reset and the fast path is reset as at start-up.
    send_one(&mut ap, &mut med, (None, Mm2sEnd::ErrorBit(0x0000_4011)));
    assert_eq!(med.tx_path_status().reset_on_error, 1);
    assert_eq!(resets_all(&med), reset0 + 1);
    assert!(!ap.fastpath.is_sta_offloaded(&STA1_L0), "slots cleared; armed again when a connection asks");
    // The reset forgot STA1's sequence number: its TID 0 Block Ack session is set up again.
    assert!(!ap.ba_tx_window.contains_key(&(STA1_L0, 0)));
    let n = med.tx_log.len();
    sim_step(&mut ap, &mut med, 30_000_000);
    ap.drain_tx_q(&mut med, None);
    assert!(med.tx_log[n..].iter().any(|t| t.payload.len() >= 33 && t.payload[0] == 0xD0 && t.payload[4..10] == STA1_L0 && t.payload[24] == 3 && t.payload[25] == 0), "ADDBA Request to STA1");
    // Past the wait bound: reset and counted apart.
    send_one(&mut ap, &mut med, (Some(0x0000_0000), Mm2sEnd::PastBound(0x0000_0000)));
    let st = med.tx_path_status();
    assert_eq!((st.slow, st.reset_on_error, st.reset_past_bound), (2, 1, 1));
    assert_eq!(resets_all(&med), reset0 + 2);
    assert!(st.last_event.unwrap().contains("past the record wait bound"));
}

#[test]
fn operating_set_withholds_open_rows_from_caps_and_rate_control() {
    // The file the radio writes beside the bitstream (`hw::bitstream`): Link 0 at 80 MHz proven to
    // MCS 7, calculated to 9, open above; Link 1 at 20 MHz to MCS 3.
    let mut toml = String::from("schema = 1\nbitstream_sha256 = \"00\"\nradio_tip = \"t\"\nabi_rev = 2\n");
    let row = |link: u8, w: u16, m: u8, tx: &str, rx: &str| format!("[[row]]\nlink = {link}\nformat = \"eht\"\nwidth_mhz = {w}\nmcs = {m}\ntx = \"{tx}\"\ntx_why = \"EVM not measured\"\nrx = \"{rx}\"\nrx_why = \"LDPC margin not measured\"\n");
    for m in 0..=13u8 {
        toml += &row(0, 80, m, ["proven", "calculated", "open"][usize::from(m >= 8) + usize::from(m >= 10)], if m == 9 { "open" } else if m >= 10 { "open" } else if m == 8 { "measured" } else { "proven" });
    }
    for m in 0..=3u8 {
        toml += &row(1, 20, m, "proven", "proven");
    }
    toml += "[limits]\nrx_max_ampdu_bytes = 16383\nrx_max_psdu_bytes = 16383\ntx_max_ampdu_bytes = 16384\ntx_max_psdu_bytes = 16384\ntx_max_ampdu_bytes_by_mcs = [4911, 9825, 14739, 19653, 29481, 39309, 44223, 49137, 58965, 65517, 65535, 65535, 65535, 65535]\n";
    let set = OperatingSet::parse(&toml).unwrap();
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "link0".into();
        c.radios.link0.max_eht_mcs = 11;
        c.radios.link1.max_eht_mcs = 3;
    });
    assert_eq!(ap.bw_mhz, 80);
    ap.op_set = Some(set);
    ap.sync_hw_capabilities(&med);
    // Transmit: calculated rows run, open rows do not. Receive: MCS 9 is open, so the ceiling is 8,
    // but the map's smallest entry (0-9) still advertises it: reported, the width is not cut.
    assert_eq!((ap.max_mcs(0, true), ap.max_mcs(0, false), ap.max_mcs(1, true)), (9, 8, 3));
    let s = ap.operating_set_json();
    assert_eq!(s["link0"]["tx"]["withheld"], "MCS 10-11 at 80 MHz: EVM not measured");
    assert_eq!(s["link0"]["rx_advertised_not_proven_mcs"], serde_json::json!([9]));
    assert_eq!(s["link0"]["rx_measured_not_proven_mcs"], serde_json::json!([8]));
    assert!(s["link1"]["tx"]["withheld"].is_null(), "Link 1 is configured at MCS 3, all established");
    // The beacon: EHT MCS 0-9 only; HT exponent 1 (16,383 B), HE extension 0; aggregates <= 16,384 B.
    let bcn = ap.build_beacon(0);
    let eht = build_eht_caps_ie(80, 9, swifi::abi::phy2::REPLY_PAD_EHT_US as u8);
    assert!(bcn.windows(eht.len()).any(|w| w == eht.as_slice()));
    let he = bcn.windows(3).position(|w| w[0] == 255 && w[2] == 35).expect("HE capabilities");
    assert_eq!(sta_max_ampdu_bytes(&bcn[36..]), Some(16_383));
    assert_eq!((bcn[he + 3 + 3] >> 3) & 3, 0);
    assert!(ap.max_ampdu_bytes <= 16_384);
    // Rate control never selects a withheld MCS.
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    med.tx_log.clear();
    for i in 0..60 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1200), None);
    }
    for _ in 0..30 {
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 500_000);
    }
    let eht: Vec<&SimTxRecord> = med.tx_log.iter().filter(|t| t.params.fmt == FMT_EHT_MU && t.payload.len() > 200).collect();
    assert!(!eht.is_empty() && eht.iter().all(|t| t.params.rate_idx <= 9), "{:?}", eht.iter().map(|t| t.params.rate_idx).collect::<Vec<_>>());
    // Every Link 0 aggregate fits one PPDU even if the radio narrows it to 20 MHz.
    let by_mcs = &ap.op_set.as_ref().unwrap().limits.tx_max_ampdu_bytes_by_mcs;
    assert!(eht.iter().all(|t| t.link_id != 0 || t.payload.len() <= by_mcs[usize::from(t.params.rate_idx)]));
    // A width with no established MCS 0 is withheld whole.
    ap.bw_mhz = 160;
    assert_eq!(ap.max_mcs(0, true), 0);
    assert_eq!(ap.operating_set_json()["link0"]["tx"]["withheld"], "160 MHz itself: no row");
}

#[test]
fn rx_advertising_and_optional_wmm_follow_the_operating_set_on_both_links() {
    let (mut ap, mut med) = make_open_ap(|c| c.radios.link1.enabled = true);
    let wmm = [221, 24, 0, 0x50, 0xf2, 2, 1, 1];
    let beacon = ap.build_beacon(0);
    assert_eq!(sta_max_ampdu_bytes(&beacon[36..]), Some(8191));
    assert!(!beacon.windows(wmm.len()).any(|v| v == wmm));
    ap.op_set = Some(OperatingSet::parse(r#"
        schema = 1
        bitstream_sha256 = "test"
        radio_tip = "test"
        abi_rev = 2
        row = []
        [limits]
        rx_max_ampdu_bytes = 65535
        rx_max_psdu_bytes = 3895
        tx_max_ampdu_bytes = 32768
        tx_max_psdu_bytes = 32768
    "#).unwrap());
    for (request, limit, exp) in [(8191, 32767, 0), (32767, 20000, 1), (32767, 65535, 2), (65535, 65535, 3)] {
        ap.op_set.as_mut().unwrap().limits.rx_max_ampdu_bytes = limit;
        ap.apply_config_patch(&mut med, &serde_json::json!({"mlo":{"rx_max_ampdu_bytes":request, "wmm_be_aifsn":3}})).unwrap();
        let param = [221, 24, 0, 0x50, 0xf2, 2, 1, 1, 1, 0, 3, 0xa4, 0, 0, 0x27, 0xa4, 0, 0, 0x42, 0x43, 94, 0, 0x62, 0x32, 47, 0];
        for (frame, profiles) in [(ap.build_beacon(0), 1), (ap.build_probe_resp(STA1_L0, 0), 2),
                                  (ap.build_assoc_resp(STA1_L0, false, 0, 0), 2)] {
            assert_eq!(frame.windows(5).filter(|w| *w == [EID_HT_CAPS, 26, 12, 0, exp]).count(), profiles);
            assert_eq!(frame.windows(param.len()).filter(|w| *w == param).count(), profiles);
        }
    }
    assert!(ap.apply_config_patch(&mut med, &serde_json::json!({"mlo":{"rx_max_ampdu_bytes":8191,"wmm_be_aifsn":16}})).is_err());
    assert_eq!(ap.advertised_rx_max_ampdu_bytes(), 65535);
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo":{"wmm_be_aifsn":null}})).unwrap();
    assert!(!ap.build_beacon(0).windows(wmm.len()).any(|v| v == wmm));
}

#[test]
fn protected_wan_traffic_through_the_processor_is_reported() {
    let mut cfg = RouterConfig::default();
    cfg.security.mode = "wpa3".into();
    cfg.security.passphrase = "SiderixWiFi8!".into();
    cfg.network.wan_port = "100g".into();
    cfg.mlo.hw_fastpath_offload = true;
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(ap.bssid);
    ap.virtual_clock_ns = Some(med.now_ns);
    // A bitstream without the receive mark: named, and the start-up log says it.
    med.fastpath_v11 = true;
    med.crypto_v11 = true;
    med.crypto_pn_sn = true;
    ap.sync_hw_capabilities(&med);
    let s = ap.hw_crypto_json();
    assert_eq!(s["engine_on"], false);
    assert_eq!(s["missing_capabilities"], serde_json::json!(["receive mark (rx_verified)"]));
    assert!(s["protected_100g_through_processor"].as_str().unwrap().contains("rx_verified"));
    assert!(ap.log_ring.iter().any(|l| l.level == "WARN" && l.message.contains("goes through the processor")));
    // Every capability present: the engine runs and nothing is reported.
    med.rx_verified = true;
    ap.sync_hw_capabilities(&med);
    let s = ap.hw_crypto_json();
    assert_eq!((s["engine_on"].clone(), s["protected_100g_through_processor"].clone()), (serde_json::json!(true), serde_json::Value::Null));
}

#[test]
fn abi_rev1_holds_fast_path_aggregates_at_the_clean_size() {
    let (mut ap, mut med) = make_open_ap(|cfg| cfg.mlo.hw_fastpath_offload = true);
    med.fastpath_v11 = true;
    med.abi_rev = Some(1);
    ap.sync_hw_capabilities(&med);
    assert_eq!(ap.fastpath.agg_limit, Some(16_384));
    let r = ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"max_ampdu_bytes": 32768}})).unwrap();
    assert!(r["warnings"].as_array().unwrap().iter().any(|v| v.as_str().unwrap().contains("held at 16384 B")));
    med.abi_rev = Some(2);
    ap.sync_hw_capabilities(&med);
    assert_eq!(ap.fastpath.agg_limit, None);
}

#[test]
fn without_per_slot_counters_a_second_station_stays_on_the_processor() {
    use swifi::mac::fastpath::FpConn;
    let (mut ap, mut med) = make_open_ap(|cfg| {
        cfg.mlo.hw_fastpath_offload = true;
        cfg.network.wan_port = "100g".into();
    });
    med.fastpath_v11 = true;
    ap.sync_hw_capabilities(&med);
    ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x11, 0x22, 0x33], [10, 100, 0, 2], 24, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [10, 100, 0, 1]);
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    associate_eht_sta(&mut ap, &mut med, STA2_L0, None, 0, false);
    let conn = |lan: u8, port: u16| FpConn {
        proto: 6, lan_ip: [192, 168, 88, lan], wan_ip: [10, 100, 0, 2], rem_ip: [10, 100, 0, 1],
        lan_port: port, wan_port: port, rem_port: 5201,
    };
    // v11d / v11e: the stat reply has no FP_STAT_CAP_PER_SLOT_COUNTERS.
    ap.on_fastpath_stat(&mut med, FpStatReply { ..Default::default() });
    let t = med.now_ns;
    ap.fastpath.pending.extend([(conn(50, 41000), STA1_L0, t), (conn(51, 41001), STA2_L0, t)]);
    ap.drain_tx_q(&mut med, None);
    assert!(ap.fastpath.is_sta_offloaded(&STA1_L0));
    assert!(!ap.fastpath.is_sta_slot_busy(&STA2_L0), "global counters: one station at a time");
    let set_sta = |med: &SimMedium| {
        let (w0, w) = med.fp_cmd_log.iter().rev().find(|(w0, _)| (*w0 & 0xFF) as u8 == FP_OP_SET_STA).unwrap();
        FpSetStaCmd::unpack(*w0, w).unwrap()
    };
    // No FP_STAT_CAP_BA_WAIT_LONGEST: the widest field the command holds, 255 x 16 us.
    assert_eq!(set_sta(&med).ba_timeout_us_div16, 255);
    // The second station's downlink completes through the processor.
    let acked0 = ap.stats.tx_unicast_acked;
    for i in 0..20u32 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA2_L0, AP_MLD_MAC, i, 1200), None);
    }
    for _ in 0..200 {
        if ap.stats.tx_unicast_acked >= acked0 + 20 {
            break;
        }
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 500_000);
    }
    assert_eq!(ap.stats.tx_unicast_acked, acked0 + 20);
    // A fast path with per-slot counters arms the second station too.
    ap.on_fastpath_stat(&mut med, FpStatReply { cap_per_slot_counters: true, cap_ba_wait_longest: true, ..Default::default() });
    let t = med.now_ns;
    ap.fastpath.pending.push((conn(51, 41002), STA2_L0, t));
    ap.drain_tx_q(&mut med, None);
    assert!(ap.fastpath.is_sta_offloaded(&STA2_L0));
    assert_eq!(set_sta(&med).ba_timeout_us_div16, 0, "0 = the longest legal exchange");
}

/// `FP_STAT_CAP_LONG_AMPDU`: the ADDBA for TID 0 asks for 256 MPDUs, and a station that agrees gets that window
/// and A-MPDUs past 65,532 bytes at every MCS, 256 MPDUs of them with `FP_STAT_CAP_AMPDU_256` and 128 without.
/// Without either capability both stay as they were.
#[test]
fn a_long_ampdu_fast_path_negotiates_256_mpdus_and_older_ones_keep_64() {
    use swifi::mac::fastpath::FpConn;
    let conn = FpConn {
        proto: 6, lan_ip: [192, 168, 88, 50], wan_ip: [10, 100, 0, 2], rem_ip: [10, 100, 0, 1],
        lan_port: 41000, wan_port: 41000, rem_port: 5201,
    };
    for (long, wide, window, mpdus, bytes) in [
        (true, true, 256, 256, 395_264), (true, false, 256, 128, 197_632), (false, false, 64, 42, 65_532),
    ] {
        let (mut ap, mut med) = make_open_ap(|cfg| {
            cfg.mlo.max_ampdu_bytes = FP_MAX_AMPDU_BYTES;
            cfg.mlo.hw_fastpath_offload = true;
            cfg.radios.link0.bw_mhz = 160;
            cfg.radios.link0.max_eht_mcs = 11;
            cfg.network.wan_port = "100g".into();
        });
        med.fastpath_v11 = true;
        med.psdu_64k = true;
        ap.sync_hw_capabilities(&med);
        ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x11, 0x22, 0x33], [10, 100, 0, 2], 24, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [10, 100, 0, 1]);
        let caps = FpStatReply { cap_ba_wait_longest: true, cap_per_slot_counters: true, cap_long_ampdu: long, cap_ampdu_256: wide, ..Default::default() };
        ap.on_fastpath_stat(&mut med, caps);
        associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
        assert_eq!(ap.ba_tx_window[&(STA1_L0, 0)].agreed, window);
        ap.sta_overrides.entry(STA1_L0).or_default().force_mcs = Some(11);
        ap.fastpath.pending.push((conn, STA1_L0, med.now_ns));
        ap.drain_tx_q(&mut med, None);
        let (w0, w) = med.fp_cmd_log.iter().rev().find(|(w0, _)| (*w0 & 0xFF) as u8 == FP_OP_SET_STA).unwrap();
        let sta = FpSetStaCmd::unpack(*w0, w).unwrap();
        assert_eq!((sta.ba_win_256, sta.max_agg_mpdus, sta.max_agg_bytes), (long, mpdus, bytes));
        // The operating set's 20 MHz bound at MCS 8 holds every PPDU of an older fast path, and on this one only
        // the next PPDU after the radio refused one at a narrowed width.
        // The radio sends every MCS at the operating width: a forced one stays within the operating set.
        let row = |m: u8| format!("[[row]]\nlink = 0\nformat = \"eht\"\nwidth_mhz = {}\nmcs = {m}\ntx = \"proven\"\ntx_why = \"\"\nrx = \"proven\"\nrx_why = \"\"\n", ap.bw_mhz);
        let set = format!(r#"
            schema = 1
            bitstream_sha256 = "test"
            radio_tip = "test"
            abi_rev = 2
            {}
            [limits]
            rx_max_ampdu_bytes = 65535
            rx_max_psdu_bytes = 65535
            tx_max_ampdu_bytes = 197632
            tx_max_psdu_bytes = 197632
            tx_max_ampdu_bytes_by_mcs = [4911, 9825, 14739, 19653, 29481, 39309, 44223, 49137, 58965, 65517, 65535, 65535, 65535, 65535]
        "#, (0..=13).map(row).collect::<String>());
        ap.op_set = Some(OperatingSet::parse(&set).unwrap());
        ap.sta_overrides.entry(STA1_L0).or_default().force_mcs = Some(8);
        assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
        let (w0, w) = med.fp_cmd_log.last().unwrap();
        let rate = FpSetStaRateCmd::unpack(*w0, w).unwrap();
        let want = if long { (197_632, 58_965) } else { (58_965, 0) };
        assert_eq!((rate.max_agg_bytes, rate.narrow_agg_bytes), want);
    }
}

#[test]
fn link1_retune_commits_the_band_center_and_advertised_width_together() {
    let mut old = serde_json::to_value(RouterConfig::default()).unwrap();
    old["radios"]["link1"].as_object_mut().unwrap().remove("band");
    let cfg: RouterConfig = serde_json::from_value(old).unwrap();
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(ap.bssid);
    assert_eq!((ap.link1_band, ap.link1_channel, ap.link1_bw_mhz), (RadioBand::Ghz2, 6, 20));
    for (band, ch, bw, center, nco) in [
        (RadioBand::Ghz5, 36, 20, 36, 1180.0),
        (RadioBand::Ghz5, 40, 40, 38, 1190.0),
        (RadioBand::Ghz5, 44, 80, 42, 1210.0),
        (RadioBand::Ghz6, 45, 20, 45, -1825.0),
        (RadioBand::Ghz6, 45, 40, 43, -1835.0),
        (RadioBand::Ghz6, 45, 80, 39, -1855.0),
    ] {
        let before = (ap.link1_band, ap.link1_channel, ap.link1_bw_mhz);
        let patch = serde_json::json!({"radios":{"link1":{"band":band,"channel":ch,"bw_mhz":bw}}});
        let updates = ap.apply_config_patch_deferred(&mut med, &patch, true).unwrap();
        assert_eq!((ap.link1_band, ap.link1_channel, ap.link1_bw_mhz), before);
        let rf = updates.pending_rfdc_l1.unwrap();
        assert_eq!((rf.nco_mhz, rf.center_ch, rf.bw_mhz), (Some(nco), Some(center), Some(bw)));
        ap.commit_rfdc_channels(None, updates.pending_commit_l1);
        assert_eq!((ap.link1_band, ap.link1_channel, ap.link1_bw_mhz), (band, ch, bw));
        assert!(!ap.auto_channel[1] && !ap.dsss_1m_rx_enabled);
        let op = build_eht_operation_ie(bw_mhz_to_code(bw).unwrap(), center, 0, 0xf);
        assert!(ap.build_beacon(1).windows(op.len()).any(|w| w == op));
    }
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios":{"link1":{"enabled":false}}})).unwrap();
    let enable = serde_json::json!({"radios":{"link1":{"enabled":true}}});
    let updates = ap.apply_config_patch_deferred(&mut med, &enable, true).unwrap();
    assert_eq!(updates.pending_rfdc_l1.unwrap().nco_mhz, Some(-1855.0));
    for (band, ch, bw) in [(RadioBand::Ghz2, 6, 80), (RadioBand::Ghz5, 36, 160),
        (RadioBand::Ghz6, 1, 80), (RadioBand::Ghz6, 233, 40)] {
        assert!(Link1Plan::resolve(band, ch, bw).is_err());
    }
}

#[test]
fn fastpath_str_programs_160_and_80_mhz_on_independent_links() {
    for (band, channel, center, mask) in [(RadioBand::Ghz5, 149, 155, 1), (RadioBand::Ghz6, 45, 39, 8)] {
        let (mut ap, mut med) = make_open_ap(|c| {
            c.radios.link0.bw_mhz = 160;
            let l1 = &mut c.radios.link1;
            l1.band = Some(band);
            l1.channel = channel;
            l1.bw_mhz = 80;
            l1.max_eht_mcs = 11;
            c.mlo.mlo_mode = "stripe".into();
            c.mlo.hw_fastpath_offload = true;
            c.mlo.max_ampdu_bytes = 64_512;
            c.network.wan_port = "100g".into();
        });
        assert_eq!((ap.link1_band, ap.link1_center_ch), (band, center));
        assert_eq!(Wifi8MloMeta(ap.mgmt_meta(1, false)).subband_mask(), mask);
        med.fastpath_v11 = true;
        med.psdu_64k = true;
        med.abi_rev = Some(3);
        ap.sync_hw_capabilities(&med);
        ap.fastpath.set_wan(AP_MLD_MAC, [10, 100, 0, 2], 24, [0xaa; 6], [10, 100, 0, 1]);
        associate_with_caps(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true, &build_eht_caps_ie(160, 11, 0));
        assert_eq!(ap.try_enable_fastpath_sta(&mut med, STA1_L0), Some(0));
        let (h, w) = med.fp_cmd_log.iter().find(|(h, _)| *h as u8 == FP_OP_SET_STA).unwrap();
        let l0 = FpSetStaCmd::unpack(*h, w).unwrap();
        assert_eq!(l0.rate().ctrl().bw(), BW_160MHZ);
        assert!(l0.max_agg_bytes > 32_768);
        let (h, w) = med.fp_cmd_log.last().unwrap();
        assert_eq!((*h, w[0], w[1] & 0xffff), (u32::from(FP_OP_SET_LINK1), 1, 32_768));
        assert_eq!(Wifi8Ctrl { word0: w[2], word1: w[3] }.bw(), BW_80MHZ);
        let meta = Wifi8MloMeta(w[4]);
        assert_eq!((meta.link_id(), meta.mlo_mode(), meta.subband_mask()), (1, MLO_MODE_LINK1, 0xf));
    }
}

#[test]
fn fastpath_str_uses_one_slot_and_only_programs_secondary_on_rev3() {
    for (policy, rev) in [("stripe", 2), ("stripe", 3), ("steer", 3)] {
        let (mut ap, mut med) = make_open_ap(|c| {
            c.mlo.mlo_mode = policy.into();
            c.mlo.hw_fastpath_offload = true;
            c.mlo.max_ampdu_bytes = 64_512;
            c.network.wan_port = "100g".into();
        });
        med.fastpath_v11 = true;
        med.psdu_64k = true;
        med.abi_rev = Some(rev);
        ap.sync_hw_capabilities(&med);
        ap.fastpath.set_wan(AP_MLD_MAC, [10, 100, 0, 2], 24, [0xaa; 6], [10, 100, 0, 1]);
        associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
        assert_eq!(ap.try_enable_fastpath_sta(&mut med, STA1_L0), Some(0));
        assert_eq!(fp_ops(&med, FP_OP_SET_STA), 1);
        assert_eq!(fp_ops(&med, FP_OP_SET_LINK1), usize::from(rev == 3), "{policy}");
        if rev == 3 {
            let (header, words) = med.fp_cmd_log.last().unwrap();
            assert_eq!((*header, words.len(), words[0]), (u32::from(FP_OP_SET_LINK1), 8, 1));
            assert!((1536..=32_768).contains(&(words[1] & 0xffff)));
            assert_eq!(Wifi8Ctrl { word0: words[2], word1: words[3] }.bw(), BW_20MHZ);
            assert_eq!(words[4] & 3, 1);
            let addr: Vec<_> = words[5..].iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(addr[..6], STA1_L1);
            assert_eq!(addr[6..], ap.link_bssid(1));
        }
        assert!(!ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
        ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"mlo_mode": "link0"}})).unwrap();
        assert_eq!(fp_ops(&med, FP_OP_SET_LINK1), if rev == 3 { 2 } else { 0 });
        assert_eq!(ap.fastpath.sta_slot(&STA1_L0), Some(0));
    }
}

#[test]
fn v11_fastpath_option_c_tid0_vs_tid6_handoff_rate_update_flows_and_flush_sn_sync() {
    use swifi::mac::fastpath::{FpConn, FP_SW_SIDE_TID};
    let (mut ap, mut med) = make_open_ap(|cfg| {
        cfg.mlo.max_ampdu_bytes = 64_512;
        cfg.mlo.hw_fastpath_offload = true;
        cfg.network.wan_port = "100g".into(); // the fast path serves the 100GbE WAN only
    });
    med.fastpath_v11 = true;
    med.psdu_64k = true;
    ap.sync_hw_capabilities(&med);
    assert!(ap.fastpath.active());
    ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x11, 0x22, 0x33], [10, 100, 0, 2], 24, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [10, 100, 0, 1]);

    // 1. Associate EHT STA + complete ADDBA(TID 0): no slot without a connection; a learned
    //    connection (packet matching, `tests/direct_path_sim.rs`) promotes it into slot 0.
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    assert!(!ap.fastpath.is_sta_slot_busy(&STA1_L0), "no PL slot without a connection");
    let f1 = FpConn {
        proto: 6,
        lan_ip: [192, 168, 88, 50],
        wan_ip: [10, 100, 0, 2],
        rem_ip: [10, 100, 0, 1],
        lan_port: 51000,
        wan_port: 41000,
        rem_port: 5201,
    };
    let f2 = FpConn { lan_port: 51001, wan_port: 41001, ..f1 };
    let t_now = med.now_ns;
    ap.fastpath.pending.extend([(f1, STA1_L0, t_now), (f2, STA1_L0, t_now)]);
    ap.drain_tx_q(&mut med, None);
    assert!(ap.fastpath.is_sta_offloaded(&STA1_L0), "a learned connection promotes the STA into the PL Data Plane");
    let set_sta_rec = med
        .fp_cmd_log
        .iter()
        .find(|(w0, _)| (*w0 & 0xFF) as u8 == FP_OP_SET_STA)
        .expect("FP_OP_SET_STA must be emitted");
    let parsed_sta = FpSetStaCmd::unpack(set_sta_rec.0, &set_sta_rec.1).unwrap();
    assert!(parsed_sta.enable && parsed_sta.reset_sn);
    assert_eq!(parsed_sta.tid, 0);
    assert_eq!(parsed_sta.ba_start_sn, 0);
    assert_eq!(parsed_sta.ap_wan_ipv4, [10, 100, 0, 2]);
    assert!(parsed_sta.max_agg_bytes > 32_768 && parsed_sta.max_agg_bytes <= 64_512);

    // 2. SW-originated DL data while PL owns TID 0 MUST use TID 6 (zero SN collision with PL TID 0!)
    med.auto_sta_reply = false;
    med.tx_log.clear();
    let sw_eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, 777, 800);
    ap.handle_tap_eth(&mut med, &sw_eth, None);
    assert_eq!(med.tx_log.len(), 1);
    let (sw_subs, bad) = unwrap_ampdu_psdu(&med.tx_log[0].payload);
    assert_eq!(bad, 0);
    assert_eq!(sw_subs.len(), 1);
    let tx_tid = sw_subs[0][24] & 0x0F;
    assert_eq!(tx_tid, FP_SW_SIDE_TID, "SW DL frames for fastpath STA must use TID 6, never TID 0!");
    assert!(
        ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().pending.is_empty(),
        "SW TID 0 BA window must stay completely untouched while PL owns TID 0!"
    );

    // 3. Live ARF rate update pushes `FP_OP_SET_STA_RATE` without flushing ring!
    med.fp_cmd_log.clear();
    ap.sta_overrides.entry(STA1_L0).or_default().force_mcs = Some(5);
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    assert_eq!(med.fp_cmd_log.len(), 1);
    let rate_cmd = FpSetStaRateCmd::unpack(med.fp_cmd_log[0].0, &med.fp_cmd_log[0].1).unwrap();
    assert_eq!((rate_cmd.tx_word0_tmpl >> 12) & 0x1F, 5);
    // A transmit power change alone refreshes the slot's link metadata; an unchanged record sends nothing.
    ap.tx_backoff_db += 3;
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    let rate_cmd2 = FpSetStaRateCmd::unpack(med.fp_cmd_log[1].0, &med.fp_cmd_log[1].1).unwrap();
    assert_eq!(rate_cmd2.mlo_meta_tmpl, ap.link_data_meta(0, Some(ap.subband_mask)));
    assert_ne!(rate_cmd2.mlo_meta_tmpl, rate_cmd.mlo_meta_tmpl);
    assert!(!ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    assert_eq!(med.fp_cmd_log.len(), 2);

    // 4. Both learned connections were installed with the slot -> evict on TCP FIN punt & idle bitmap!
    assert_eq!(ap.fastpath.flows_installed_total, 2);
    let c1 = *ap.fastpath.flows.iter().flatten().find(|f| f.conn == f1).expect("f1 installed");

    // TCP FIN punt immediately evicts f1!
    let mut fin_eth = vec![0u8; 54];
    fin_eth[12..14].copy_from_slice(&[0x08, 0x00]);
    fin_eth[14] = 0x45; // IPv4 IHL=20
    fin_eth[23] = 6; // TCP
    fin_eth[26..30].copy_from_slice(&[192, 168, 88, 50]);
    fin_eth[30..34].copy_from_slice(&[10, 100, 0, 1]);
    fin_eth[34..36].copy_from_slice(&51000u16.to_be_bytes());
    fin_eth[36..38].copy_from_slice(&5201u16.to_be_bytes());
    fin_eth[47] = 0x11; // FIN | ACK
    med.fp_cmd_log.clear();
    ap.fastpath.observe_lan(&mut med, &fin_eth, STA1_L0, true, false, t_now);
    assert_eq!(ap.fastpath.fin_rst_evicts, 1);
    let ev1 = FpSetFlowCmd::unpack(med.fp_cmd_log[0].0, &med.fp_cmd_log[0].1).unwrap();
    assert!(!ev1.valid && ev1.flow_idx == c1.flow_idx);

    // `FP_CONN_IDLE_NS` of idle `ETH_DIR_FASTPATH_STAT` polls (hit bitmap = 0) evict f2!
    use swifi::mac::timing::{FP_CONN_IDLE_NS, FP_MAINTENANCE_NS};
    for _ in 0..FP_CONN_IDLE_NS / FP_MAINTENANCE_NS {
        ap.on_fastpath_stat(&mut med, FpStatReply { sta_slot: 0, sta_en: true, flow_hit_bitmap: 0, ..Default::default() });
    }
    assert_eq!(ap.fastpath.idle_evicts, 1);

    // 5. Disable `hw_fastpath_offload` -> emits `FP_OP_FLUSH_STA` -> `flushed=1` stat resyncs SW TID 0 SN!
    med.fp_cmd_log.clear();
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"hw_fastpath_offload": false}})).unwrap();
    assert!(med.fp_cmd_log.iter().any(|(w0, _)| (*w0 & 0xFF) as u8 == FP_OP_FLUSH_STA));
    ap.on_fastpath_stat(
        &mut med,
        FpStatReply {
            sta_slot: 0,
            sta_en: false,
            flushed: true,
            next_sn: 1337,
            win_start: 1337,
            ..Default::default()
        },
    );
    assert!(!ap.fastpath.is_sta_offloaded(&STA1_L0));
    assert_eq!(ap.ba_tx_window.get(&(STA1_L0, 0)).unwrap().win_start, 1337);
}

// ===========================================================================
// Safe `v10d` Fallback When `phy_status[15:8] == 0`
// ===========================================================================
#[test]
fn v10d_safe_fallback_when_v11_caps_absent() {
    let (mut ap, mut med) = make_open_ap(|cfg| {
        cfg.mlo.hw_fastpath_offload = true;
        cfg.mlo.max_ampdu_bytes = 64_512; // exceeds v10d 32,768 -> must clamp cleanly!
    });
    // Default SimMedium has crypto_v11=false, fastpath_v11=false, psdu_64k=false (exact v10d!)
    ap.sync_hw_capabilities(&med);
    assert!(!ap.hw_crypto_v11);
    assert!(!ap.fastpath.active());
    assert_eq!(ap.max_ampdu_bytes, MAX_PL_PSDU_BYTES);
    assert!(
        ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"max_ampdu_bytes": 64512}})).is_err(),
        "v10d must reject max_ampdu_bytes > 32,768!"
    );
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    assert!(!ap.fastpath.is_sta_offloaded(&STA1_L0));
    assert!(med.fp_cmd_log.is_empty(), "v10d must NEVER emit ETH_DIR_FASTPATH_CMD!");
    assert!(med.crypto_v11_log.is_empty(), "v10d must NEVER emit v11 13-word crypto commands!");
}

// ===========================================================================
// v11 fast path gate: the fast path carries a STA only with the 100GbE port as WAN and with
// hardware-encrypted (or open-network) data frames. Configuration goes through `RouterConfig`
// and `apply_config_patch`; the WAN addresses stand in for what the board reads from Linux.
// ===========================================================================
use swifi::mac::fastpath::FP_SW_SIDE_TID;
const FP_STA: [u8; 6] = [0x94, 0x8B, 0xC1, 0x42, 0x30, 0x10];

/// A radio with every capability the daemon uses: v11 crypto and fast path, 64 KiB PSDUs, the
/// radio's per-MPDU mark (`PHY_CAP_RX_VERIFIED`) and a fast path that honors protected slots.
fn make_pl_ap(cfg_edit: impl FnOnce(&mut RouterConfig)) -> (Wifi8AccessPoint, SimMedium) {
    let mut cfg = RouterConfig::default();
    cfg_edit(&mut cfg);
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(ap.bssid);
    (med.crypto_v11, med.fastpath_v11, med.psdu_64k, med.rx_verified) = (true, true, true, true);
    ap.virtual_clock_ns = Some(med.now_ns);
    ap.sync_hw_capabilities(&med);
    ap.on_fastpath_stat(&mut med, FpStatReply { cap_rx_verified: true, ..Default::default() });
    ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x11, 0x22, 0x33], [10, 100, 0, 2], 24, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [10, 100, 0, 1]);
    (ap, med)
}

/// Authorized WPA3 STA with an open TID 0 BlockAck session; its key is installed as after EAPOL M4.
/// One maintenance pass (`drain_tx_q`) then decides on the fast path.
fn seed_wpa3_sta(ap: &mut Wifi8AccessPoint, med: &mut SimMedium) {
    seed_sta_with_key(ap, med, CRYPTO_MODE_CCMP128, vec![0x5a; 16]);
}

fn seed_sta_with_key(ap: &mut Wifi8AccessPoint, med: &mut SimMedium, cipher_id: u8, tk: Vec<u8>) {
    ap.stations.insert(FP_STA, 1);
    ap.sta_eht_gi.insert(FP_STA, 0);
    ap.station_links.insert(FP_STA, HashSet::from([0]));
    ap.station_last_link.insert(FP_STA, 0);
    ap.sta_link_last_rx_ns.insert((FP_STA, 0), med.now_ns);
    ap.sta_link_auth_rx.insert((FP_STA, 0), 10);
    let st = ap.sec.stas.entry(FP_STA).or_insert_with(|| swifi::mac::security::StaSecurityState::new(FP_STA, FP_STA));
    st.sta_mode = "wpa3".into();
    st.tk = tk.clone();
    st.authorized = true;
    ap.ba_tx_window.insert((FP_STA, 0), swifi::mac::blockack::BlockAckTxWindow::new(FP_STA, 0, 64, 0, 0, false, 4));
    // The 4-way handshake's install path (M4 -> `pending_hw_key`).
    ap.sec.pending_hw_key = Some(swifi::mac::security::PendingHwKeyInstall {
        sta_mac: FP_STA,
        sta_mld_mac: FP_STA,
        is_mlo: false,
        cipher_id,
        key_id: 0,
        tk,
        tx_pn: 0,
    });
    ap.flush_pending_hw_key(med);
    med.auto_sta_reply = false;
    ap.drain_tx_q(med, None);
}

/// Condition a (v11e): 16 downlink frames to the station model (decrypt, reorder, PN check per
/// TID), the first attempt of one MPDU per 4-MPDU A-MPDU lost; returns the frames delivered.
fn protected_dl_with_loss(gcmp: bool, hw_crypto: bool, pn_sn: bool) -> usize {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.security.mode = if gcmp { "wpa3-gcmp256" } else { "wpa3" }.into();
        c.security.hw_crypto_offload = if hw_crypto { swifi::config::HwCryptoOffload::On } else { swifi::config::HwCryptoOffload::Off };
        c.mlo.max_ampdu_bytes = 6000;
    });
    med.crypto_pn_sn = pn_sn;
    ap.sync_hw_capabilities(&med);
    ap.init_hw_crypto(&mut med);
    let (cipher, tk) = if gcmp { (CRYPTO_MODE_GCMP256, vec![0x6b; 32]) } else { (CRYPTO_MODE_CCMP128, vec![0x5a; 16]) };
    seed_sta_with_key(&mut ap, &mut med, cipher, tk.clone());
    assert_eq!(ap.sta_hw_crypto_slot(&FP_STA).is_some(), hw_crypto);
    let mut sta = SimStaMld::new(FP_STA, None);
    sta.rx_wins.insert(0, BlockAckRxWindow::new(64, 0));
    sta.ptk = Some((cipher, tk, None));
    sta.drop_sn_once = HashSet::from([(0, 1), (0, 6), (0, 11), (0, 13)]);
    med.add_sta(sta);
    med.auto_sta_reply = true;
    for i in 0..16u32 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(FP_STA, AP_MLD_MAC, i, 1200), None);
    }
    for _ in 0..200 {
        ap.drain_tx_q(&mut med, None);
        sim_step(&mut ap, &mut med, 1_000_000);
    }
    let prot = med.pl_tx_log.iter().filter(|(_, m)| m[0] & 0x8C == 0x88).all(|(_, m)| m[1] & 0x40 != 0);
    assert!(prot, "a data frame left the PL in plain text");
    med.stas[&FP_STA].delivered_seqs.len()
}

#[test]
fn key_v11e_station_receives_every_frame_in_pn_order_despite_loss() {
    for gcmp in [false, true] {
        for hw in [false, true] {
            assert_eq!(protected_dl_with_loss(gcmp, hw, true), 16, "gcmp={gcmp} hw_crypto={hw}");
        }
    }
}

/// Condition b (v11e): `MloPolicy::Dup` sends each MPDU on both links; both copies must carry one
/// packet number, from software and from the PL, and the station model receives each once.
fn keyed_mld(hw: bool, policy: &str) -> (Wifi8AccessPoint, SimMedium) {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.security.mode = "open".into();
        c.security.pmf = "disabled".into();
        c.mlo.mlo_mode = policy.into();
        c.mlo.max_ampdu_bytes = 6000;
    });
    med.crypto_pn_sn = true;
    ap.sync_hw_capabilities(&med);
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
    // The key as after the 4-way handshake of a WPA3 network.
    ap.sec.reconfigure(Some("wpa3"), Some("correct horse battery"), Some("disabled"), None).unwrap();
    ap.hw_crypto = hw;
    ap.init_hw_crypto(&mut med);
    let tk = vec![0x3c; 16];
    let st = ap.sec.stas.entry(STA1_L0).or_insert_with(|| swifi::mac::security::StaSecurityState::new(STA1_L0, STA1_MLD));
    (st.sta_mode, st.tk, st.is_mlo, st.authorized) = ("wpa3".into(), tk.clone(), true, true);
    ap.sec.pending_hw_key = Some(swifi::mac::security::PendingHwKeyInstall {
        sta_mac: STA1_L0,
        sta_mld_mac: STA1_MLD,
        is_mlo: true,
        cipher_id: CRYPTO_MODE_CCMP128,
        key_id: 0,
        tk: tk.clone(),
        tx_pn: 0,
    });
    ap.flush_pending_hw_key(&mut med);
    assert_eq!(ap.sta_hw_crypto_slot(&STA1_L0).is_some(), hw);
    med.stas.get_mut(&STA1_L0).unwrap().ptk = Some((CRYPTO_MODE_CCMP128, tk, Some((STA1_MLD, AP_MLD_MAC))));
    med.pl_tx_log.clear();
    (ap, med)
}

#[test]
fn key_v11e_dup_copies_on_both_links_carry_one_pn() {
    for hw in [false, true] {
        let (mut ap, mut med) = keyed_mld(hw, "dup");
        for i in 0..8u32 {
            ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, i, 1200), None);
        }
        for _ in 0..50 {
            ap.drain_tx_q(&mut med, None);
            sim_step(&mut ap, &mut med, 1_000_000);
        }
        let mut pn_by_link: [BTreeMap<u16, u64>; 2] = Default::default();
        for (link, m) in med.pl_tx_log.iter().filter(|(_, m)| m[0] & 0x8C == 0x88) {
            assert!(m[1] & 0x40 != 0, "hw_crypto={hw}: a data frame left the PL in plain text");
            let sn = u16::from_le_bytes([m[22], m[23]]) >> 4;
            pn_by_link[usize::from(*link)].insert(sn, ccmp_pn(m, 26));
        }
        assert_eq!(pn_by_link[0].len(), 8, "hw_crypto={hw}: link 0 copies");
        assert_eq!(pn_by_link[0], pn_by_link[1], "hw_crypto={hw}: both copies of an MPDU carry one PN");
        assert_eq!(med.stas[&STA1_L0].delivered_seqs.len(), 8);
    }
}

fn fp_ops(med: &SimMedium, op: u8) -> usize {
    med.fp_cmd_log.iter().filter(|(w0, _)| (*w0 & 0xFF) as u8 == op).count()
}

/// Send `n` downlink frames through the software path; returns (PPDUs, per-subframe (TID, protected)).
/// Asserts the invariant: a data frame leaves PS unprotected only if a PL key slot encrypts it.
fn dl_burst(ap: &mut Wifi8AccessPoint, med: &mut SimMedium, n: u32) -> (usize, Vec<(u8, bool)>) {
    med.tx_log.clear();
    for i in 0..n {
        ap.handle_tap_eth_enq(med, &make_tagged_eth(FP_STA, AP_MLD_MAC, i, 1200), None);
    }
    ap.drain_tx_q(med, None);
    let mut subs = Vec::new();
    for t in &med.tx_log {
        let (s, bad) = unwrap_ampdu_psdu(&t.payload);
        assert_eq!(bad, 0);
        subs.extend(s.iter().filter(|m| m[0] & 0x8C == 0x88).map(|m| (m[24] & 0x0F, m[1] & 0x40 != 0)));
    }
    let pl_key = ap.hw_crypto && ap.sta_hw_crypto_slot(&FP_STA).is_some();
    assert!(subs.iter().all(|&(_, prot)| prot || pl_key), "plain data frame without a PL key slot: {subs:?}");
    (med.tx_log.len(), subs)
}

#[test]
fn fp_gate_default_settings_keep_fastpath_off_and_tid0_aggregated() {
    let (mut ap, mut med) = make_pl_ap(|_| {});
    assert!(ap.fastpath.active(), "hw_fastpath_offload defaults to true on a v11 bitstream");
    seed_wpa3_sta(&mut ap, &mut med);
    give_learned_connection(&mut ap, &mut med);
    assert_eq!(fp_ops(&med, FP_OP_SET_STA), 0, "1g WAN + software AES must not use the fast path");
    assert!(!ap.fastpath.is_sta_offloaded(&FP_STA));
    let (ppdus, subs) = dl_burst(&mut ap, &mut med, 4);
    assert_eq!((ppdus, subs.len()), (1, 4), "downlink must stay one TID 0 A-MPDU");
    assert!(subs.iter().all(|&(tid, prot)| tid == 0 && prot));
}

#[test]
fn fp_gate_wpa3_software_aes_on_100g_never_offloads() {
    let (mut ap, mut med) = make_pl_ap(|c| c.network.wan_port = "100g".into());
    seed_wpa3_sta(&mut ap, &mut med);
    give_learned_connection(&mut ap, &mut med);
    assert_eq!(fp_ops(&med, FP_OP_SET_STA), 0, "the PL would send this STA's data unencrypted");
    assert_eq!(ap.fastpath.refused.station_ineligible, 1, "counted");
    assert!(!ap.fastpath.is_sta_offloaded(&FP_STA));
    let (_, subs) = dl_burst(&mut ap, &mut med, 4);
    assert!(subs.iter().all(|&(tid, prot)| tid == 0 && prot));
}

fn offloaded_wpa3_hw_on_100g() -> (Wifi8AccessPoint, SimMedium) {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.network.wan_port = "100g".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    });
    seed_wpa3_sta(&mut ap, &mut med);
    assert!(!ap.fastpath.is_sta_slot_busy(&FP_STA), "no PL slot without a connection");
    give_learned_connection(&mut ap, &mut med);
    assert!(ap.fastpath.is_sta_offloaded(&FP_STA), "100g WAN + PL key slot must use the fast path");
    assert_eq!(fp_ops(&med, FP_OP_SET_STA), 1);
    (ap, med)
}

fn flush_reply(ap: &mut Wifi8AccessPoint, med: &mut SimMedium) {
    let stat = FpStatReply { sta_slot: 0, flushed: true, next_sn: 77, win_start: 77, ..Default::default() };
    ap.on_fastpath_stat(med, stat);
    assert!(!ap.fastpath.is_sta_slot_busy(&FP_STA));
}

#[test]
fn fp_burst_drains_before_handoff_and_backpressures_exceptions() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.network.wan_port = "100g".into();
        c.security.mode = "open".into();
        c.security.pmf = "disabled".into();
    });
    associate_eht_sta(&mut ap, &mut med, FP_STA, None, 0, false);
    med.tx_log.clear();
    for i in 0..192 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(FP_STA, AP_MLD_MAC, i, 1200), None);
    }
    give_learned_connection(&mut ap, &mut med);
    assert!(!ap.tap_batch_ready(&med));
    assert!(!ap.fastpath.is_sta_slot_busy(&FP_STA));
    for _ in 0..500 {
        sim_step(&mut ap, &mut med, 500_000);
        if ap.fastpath.is_sta_offloaded(&FP_STA) { break; }
    }
    assert!(ap.fastpath.is_sta_offloaded(&FP_STA));
    assert_eq!(ap.stats.tx_unicast_acked, 192);
    assert!(ap.stats.tx_ampdu < 192);
    let (word, data) = med.fp_cmd_log.iter().find(|(w, _)| *w as u8 == FP_OP_SET_STA).unwrap();
    assert_eq!(FpSetStaCmd::unpack(*word, data).unwrap().ba_start_sn, 192);

    // A busy slot owns TID 0 even when Linux has a full burst of exceptions.
    let mut sent = 0;
    let mut paused = false;
    for _ in 0..3000 {
        if ap.tap_batch_ready(&med) {
            for _ in 0..64.min(1092 - sent) {
                ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(FP_STA, AP_MLD_MAC, 192 + sent, 1200), None);
                sent += 1;
            }
        } else {
            paused = true;
        }
        sim_step(&mut ap, &mut med, 500_000);
        if ap.stats.tx_unicast_acked == 192 + 1092 { break; }
    }
    assert!(paused && ap.tap_batch_ready(&med));
    assert_eq!(ap.stats.tx_unicast_acked, 192 + 1092);
    assert_eq!(med.stas[&FP_STA].delivered_seqs.len(), 192 + 1092);
    assert_eq!((ap.stats.tx_unicast_dropped, ap.stats.tx_retry_fail), (0, 0));
    assert!(!ap.ba_tx_window[&(FP_STA, 0)].has_queued_data());
}

#[test]
fn fp_gate_small_peer_window_keeps_software_aggregation() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.network.wan_port = "100g".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    });
    seed_wpa3_sta(&mut ap, &mut med);
    ap.ba_tx_window.get_mut(&(FP_STA, 0)).unwrap().win_size = 32;
    give_learned_connection(&mut ap, &mut med);
    let status = ap.fastpath.status_json();
    assert_eq!(status["not_installed"]["station_ineligible"], 0, "crypto must allow offload");
    assert_eq!(status["flows_pending"], 1);
    assert!(ap.tap_batch_ready(&med), "a small window cannot request a drain");
    assert_eq!(fp_ops(&med, FP_OP_SET_STA), 0);
    let (ppdus, subs) = dl_burst(&mut ap, &mut med, 16);
    assert!(subs.len() > ppdus && subs.iter().all(|&(tid, _)| tid == 0));
}

#[test]
fn fp_gate_wpa3_hw_crypto_on_100g_offloads() {
    let (mut ap, mut med) = offloaded_wpa3_hw_on_100g();
    let (ppdus, subs) = dl_burst(&mut ap, &mut med, 2);
    assert!(!subs.is_empty() && ppdus == subs.len(), "software frames for an offloaded STA go one by one");
    assert!(subs.iter().all(|&(tid, _)| tid == FP_SW_SIDE_TID), "TID 0 belongs to the PL");
}

#[test]
fn fp_gate_live_wan_switch_100g_to_1g_flushes_and_rereads_addresses() {
    let (mut ap, mut med) = offloaded_wpa3_hw_on_100g();
    ap.apply_config_patch(&mut med, &serde_json::json!({"network": {"wan_port": "1g"}})).unwrap();
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 1);
    assert!(!ap.fastpath.wan_l2_ready(), "WAN addresses must be read again for the new port");
    flush_reply(&mut ap, &mut med);
    ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x44, 0x55, 0x66], [192, 0, 2, 10], 24, [0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22], [192, 0, 2, 1]);
    ap.drain_tx_q(&mut med, None);
    assert_eq!(fp_ops(&med, FP_OP_SET_STA), 1, "no fast path with the 1g port as WAN");
    let (ppdus, subs) = dl_burst(&mut ap, &mut med, 4);
    assert_eq!((ppdus, subs.len()), (1, 4));
    assert!(subs.iter().all(|&(tid, _)| tid == 0));
}

fn advance(ap: &mut Wifi8AccessPoint, med: &mut SimMedium, ns: u64) {
    med.now_ns += ns;
    ap.virtual_clock_ns = Some(med.now_ns);
    ap.drain_tx_q(med, None);
}

#[test]
fn fp_lost_flush_reply_is_resent_once_per_interval_and_late_reply_ignored() {
    let (mut ap, mut med) = offloaded_wpa3_hw_on_100g();
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"hw_fastpath_offload": false}})).unwrap();
    ap.apply_config_patch(&mut med, &serde_json::json!({"network": {"wan_port": "1g"}})).unwrap();
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 1, "a flushing slot is not flushed twice");
    advance(&mut ap, &mut med, 1_100_000_000);
    advance(&mut ap, &mut med, 1_100_000_000);
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 2, "FLUSH_STA is sent again after a whole interval without reply");
    flush_reply(&mut ap, &mut med);
    let win_start = ap.ba_tx_window.get(&(FP_STA, 0)).unwrap().win_start;
    let late = FpStatReply { sta_slot: 0, flushed: true, next_sn: 999, win_start: 999, ..Default::default() };
    ap.on_fastpath_stat(&mut med, late);
    assert_eq!(ap.ba_tx_window.get(&(FP_STA, 0)).unwrap().win_start, win_start, "a late reply must not re-anchor TID 0");
}

// ===========================================================================
// Key lifecycle: a key lives in one place for its whole life (hardware slot or software), a
// security or hardware-encryption change deauthenticates first, a slot is cleared only 50 ms
// after the last path relying on it stopped, and one PN counter serves data and management.
// ===========================================================================
fn deauths_to(med: &SimMedium, sta: [u8; 6]) -> Vec<Vec<u8>> {
    med.tx_log.iter().filter(|t| t.payload.len() >= 24 && t.payload[0] == 0xC0 && t.payload[4..10] == sta).map(|t| t.payload.clone()).collect()
}

fn ccmp_pn(mpdu: &[u8], hl: usize) -> u64 {
    let h = &mpdu[hl..hl + 8];
    u64::from(h[0]) | u64::from(h[1]) << 8 | u64::from(h[4]) << 16 | u64::from(h[5]) << 24 | u64::from(h[6]) << 32 | u64::from(h[7]) << 40
}

fn sta_key_installs(med: &SimMedium) -> usize {
    med.crypto_v11_log.iter().filter(|(c, _)| !c.is_gtk && !c.clear_slot && c.cipher_id != CRYPTO_MODE_BYPASS).count()
}

fn slot_clears(med: &SimMedium) -> usize {
    med.crypto_v11_log.iter().filter(|(c, _)| c.clear_slot).count()
}

#[test]
fn key_a1_refused_patch_changes_nothing() {
    let (mut ap, mut med) = offloaded_wpa3_hw_on_100g();
    ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"mode": "open", "passphrase": ""}})).unwrap();
    assert!(ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"mode": "wpa3"}})).is_err());
    flush_reply(&mut ap, &mut med);
    advance(&mut ap, &mut med, 60_000_000);
    assert_eq!(ap.to_router_config(&med.read_mmio_snapshot(), false).security.mode, "open");
    assert_eq!(ap.sec.mode, "open");
}

#[test]
fn key_a2_unchanged_values_are_no_change() {
    let (mut ap, mut med) = make_pl_ap(|_| {});
    seed_wpa3_sta(&mut ap, &mut med);
    med.tx_log.clear();
    let (fp0, keys0) = (med.fp_cmd_log.len(), med.crypto_v11_log.len() + med.crypto_key_log.len());
    let same = serde_json::json!({"security": {"mode": "wpa3", "pmf": "required", "hw_crypto_offload": false}});
    ap.apply_config_patch(&mut med, &same).unwrap();
    assert!(ap.stations.contains_key(&FP_STA) && ap.sec.stas.contains_key(&FP_STA), "an unchanged save must keep the station");
    assert!(deauths_to(&med, FP_STA).is_empty());
    assert_eq!((med.fp_cmd_log.len(), med.crypto_v11_log.len() + med.crypto_key_log.len()), (fp0, keys0));
}

#[test]
fn key_a3_passphrase_change_sends_protected_deauth_first() {
    let (mut ap, mut med) = make_pl_ap(|_| {});
    seed_wpa3_sta(&mut ap, &mut med);
    med.tx_log.clear();
    ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"passphrase": "NewPassphrase42"}})).unwrap();
    let d = deauths_to(&med, FP_STA);
    assert_eq!(d.len(), 1, "the station must be told to reconnect");
    assert_ne!(d[0][1] & 0x40, 0, "PMF is required: the deauthentication is protected");
    assert!(!ap.stations.contains_key(&FP_STA));
}

#[test]
fn key_a3_hw_crypto_change_deauths_and_never_hands_a_key_over() {
    // Off: the station leaves the hardware slot through a deauthentication, never by a reinstall.
    let (mut ap, mut med) = offloaded_wpa3_hw_on_100g();
    let gtk_old = ap.sec.gtk.get(&0).cloned();
    let (installs0, clears0) = (sta_key_installs(&med), slot_clears(&med));
    med.tx_log.clear();
    ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"hw_crypto_offload": false}})).unwrap();
    let d = deauths_to(&med, FP_STA);
    assert_eq!(d.len(), 1);
    assert_ne!(d[0][1] & 0x40, 0);
    assert!(!ap.hw_crypto && !ap.stations.contains_key(&FP_STA));
    assert_ne!(ap.sec.gtk.get(&0).cloned(), gtk_old, "the group key is renewed");
    flush_reply(&mut ap, &mut med);
    advance(&mut ap, &mut med, 60_000_000);
    assert_eq!(sta_key_installs(&med), installs0, "no key is handed over");
    assert_eq!(slot_clears(&med), clears0 + 1, "the station slot is cleared after the drain delay");
    assert!(med.crypto_key_log.is_empty(), "no global key reset while running");

    // On: the station reconnects with fresh keys; the old software key is never moved to the PL.
    let (mut ap, mut med) = make_pl_ap(|_| {});
    seed_wpa3_sta(&mut ap, &mut med);
    let installs0 = sta_key_installs(&med);
    med.tx_log.clear();
    ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"hw_crypto_offload": true}})).unwrap();
    assert_eq!(deauths_to(&med, FP_STA).len(), 1);
    advance(&mut ap, &mut med, 60_000_000);
    assert_eq!(sta_key_installs(&med), installs0);
    assert!(ap.hw_crypto);
}

#[test]
fn key_a4_slot_cleared_only_50ms_after_the_last_path_stopped() {
    let (mut ap, mut med) = offloaded_wpa3_hw_on_100g();
    let clears0 = slot_clears(&med);
    assert!(ap.kick_station(&mut med, FP_STA, 3));
    assert_eq!(slot_clears(&med), clears0, "slot stays while the fast path may still send");
    advance(&mut ap, &mut med, 60_000_000);
    assert_eq!(slot_clears(&med), clears0, "no flush reply yet");
    flush_reply(&mut ap, &mut med);
    advance(&mut ap, &mut med, 40_000_000);
    assert_eq!(slot_clears(&med), clears0);
    advance(&mut ap, &mut med, 20_000_000);
    assert_eq!(slot_clears(&med), clears0 + 1);

    // A new install for the same station cancels the pending release.
    let (mut ap, mut med) = make_pl_ap(|c| c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On);
    seed_wpa3_sta(&mut ap, &mut med);
    let clears0 = slot_clears(&med);
    assert!(ap.kick_station(&mut med, FP_STA, 3));
    seed_wpa3_sta(&mut ap, &mut med);
    advance(&mut ap, &mut med, 60_000_000);
    assert_eq!(slot_clears(&med), clears0, "the reinstalled slot must not be cleared");
    assert!(ap.sta_hw_crypto_slot(&FP_STA).is_some());
}

#[test]
fn key_a5_data_and_management_share_one_pn() {
    let (mut ap, mut med) = make_pl_ap(|_| {});
    seed_wpa3_sta(&mut ap, &mut med);
    let mut m = vec![0x88, 0x02, 0x00, 0x00];
    m.extend_from_slice(&FP_STA);
    m.extend_from_slice(&ap.bssid);
    m.extend_from_slice(&AP_MLD_MAC);
    m.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    m.extend_from_slice(&[0u8; 40]);
    let mut last = 0;
    for _ in 0..3 {
        last = ccmp_pn(&ap.sec.encrypt_tx_data(&m, &FP_STA, 0).unwrap(), 26);
    }
    med.tx_log.clear();
    assert!(ap.kick_station(&mut med, FP_STA, 3));
    let d = deauths_to(&med, FP_STA);
    assert_eq!(ccmp_pn(&d[0], 24), ((last >> 5) + 1) << 5 | 17, "management frames: next counter of the same key, class 17");
}

/// The patch the Wi-Fi page sends (`ui.html` btn-apply, dirty 'wifi'), from the live config.
fn wifi_page_patch(ap: &Wifi8AccessPoint, med: &mut SimMedium, ssid: &str) -> serde_json::Value {
    let c = ap.to_router_config(&med.read_mmio_snapshot(), true);
    let (l0, l1) = (&c.radios.link0, &c.radios.link1);
    let ch = |l: &swifi::config::RadioLinkConfig| if l.auto_channel { serde_json::json!("auto") } else { serde_json::json!(l.channel) };
    serde_json::json!({
        "radios": {
            "link0": {"ssid": ssid, "hidden_ssid": l0.hidden_ssid, "enabled": l0.enabled, "auto_channel": l0.auto_channel,
                      "allow_dfs": l0.allow_dfs, "channel": ch(l0), "bw_mhz": l0.bw_mhz},
            "link1": {"enabled": l1.enabled, "auto_channel": l1.auto_channel, "channel": ch(l1)}
        },
        "mlo": {"mlo_mode": c.mlo.mlo_mode},
        "security": {"mode": c.security.mode}
    })
}

/// The patch the Security page sends (dirty 'sec').
fn security_page_patch(ap: &Wifi8AccessPoint, med: &mut SimMedium, pmf: &str) -> serde_json::Value {
    let c = ap.to_router_config(&med.read_mmio_snapshot(), true);
    serde_json::json!({"security": {"pmf": pmf, "hw_crypto_offload": c.security.hw_crypto_offload,
        "mac_acl_mode": c.security.mac_acl_mode, "mac_acl_list": c.security.mac_acl_list}})
}

fn make_wpa2_ap() -> (Wifi8AccessPoint, SimMedium) {
    make_pl_ap(|c| {
        c.security.mode = "wpa2".into();
        c.security.pmf = "disabled".into();
    })
}

#[test]
fn key_ssid_rename_is_a_security_change() {
    let (mut ap, mut med) = make_wpa2_ap();
    seed_wpa3_sta(&mut ap, &mut med);
    let same = wifi_page_patch(&ap, &mut med, &String::from_utf8_lossy(&ap.ssid));
    med.tx_log.clear();
    ap.apply_config_patch(&mut med, &same).unwrap();
    assert!(deauths_to(&med, FP_STA).is_empty(), "an unchanged Wi-Fi save keeps the station");
    let renamed = wifi_page_patch(&ap, &mut med, "RenamedNet");
    ap.apply_config_patch(&mut med, &renamed).unwrap();
    assert_eq!(deauths_to(&med, FP_STA).len(), 1, "a renamed network needs a new PSK: the station reconnects");
    assert_eq!(ap.sec.psk_pmk, swifi::mac::security::pbkdf2_pmk(&ap.sec.passphrase, b"RenamedNet").to_vec());
}

#[test]
fn key_wifi_page_save_keeps_the_pmf_choice() {
    let (mut ap, mut med) = make_wpa2_ap();
    let sec_save = security_page_patch(&ap, &mut med, "capable");
    ap.apply_config_patch(&mut med, &sec_save).unwrap();
    assert_eq!(ap.sec.pmf_mode, "capable");
    seed_wpa3_sta(&mut ap, &mut med);
    med.tx_log.clear();
    let same = wifi_page_patch(&ap, &mut med, &String::from_utf8_lossy(&ap.ssid));
    ap.apply_config_patch(&mut med, &same).unwrap();
    assert_eq!(ap.sec.pmf_mode, "capable", "an unchanged mode must not reset PMF to its default");
    assert!(deauths_to(&med, FP_STA).is_empty());
}

/// One connection of `FP_STA` as learned by packet matching (`tests/direct_path_sim.rs`
/// drives the matching itself); the next maintenance pass arms the slot and installs it.
fn give_learned_connection(ap: &mut Wifi8AccessPoint, med: &mut SimMedium) {
    let conn = swifi::mac::fastpath::FpConn { proto: 6, lan_ip: [192, 168, 88, 60], wan_ip: [10, 100, 0, 2], rem_ip: [8, 8, 8, 8], lan_port: 50000, wan_port: 50000, rem_port: 443 };
    ap.fastpath.pending.push((conn, FP_STA, med.now_ns));
    ap.drain_tx_q(med, None);
}

#[test]
fn key_reassociation_flushes_fast_path_and_releases_the_key_slot() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.security.mode = "wpa2".into();
        c.security.pmf = "disabled".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
        c.network.wan_port = "100g".into();
    });
    seed_wpa3_sta(&mut ap, &mut med);
    give_learned_connection(&mut ap, &mut med);
    assert!(ap.fastpath.is_sta_offloaded(&FP_STA) && ap.sta_hw_crypto_slot(&FP_STA).is_some());
    let bssid0 = ap.bssid;
    let mut auth = build_mgmt_hdr(0x00B0, 314, &bssid0, &FP_STA, &bssid0, 0).to_vec();
    auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
    let mut assoc = build_mgmt_hdr(0x0000, 314, &bssid0, &FP_STA, &bssid0, 0x10).to_vec();
    assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
    assoc.extend_from_slice(&build_eht_caps_ie(80, 7, 0));
    for f in [auth, assoc] {
        if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &f, -48, FMT_NON_HT) {
            ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
        }
    }
    assert!(ap.stations.contains_key(&FP_STA), "the station is associated again");
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 1, "sequence numbers restart: the fast path must let go");
    assert!(ap.sta_hw_crypto_slot(&FP_STA).is_none(), "the old key must not stay active");
}

#[test]
fn key_accepted_association_always_ends_the_old_authorization() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.security.mode = "transition".into();
        c.security.pmf = "capable".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    });
    seed_wpa3_sta(&mut ap, &mut med);
    assert!(ap.sta_hw_crypto_slot(&FP_STA).is_some());
    med.tx_log.clear();
    // A new SAE commit clears `sae_complete`; then an association request arrives.
    ap.sec.stas.get_mut(&FP_STA).unwrap().sae_complete = false;
    let bssid0 = ap.bssid;
    let mut assoc = build_mgmt_hdr(0x0000, 314, &bssid0, &FP_STA, &bssid0, 0x10).to_vec();
    assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
    assoc.extend_from_slice(&build_eht_caps_ie(80, 7, 0));
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &assoc, -48, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    let resp = med.tx_log.iter().find(|t| t.payload[0] == 0x10 && t.payload[4..10] == FP_STA).expect("association response");
    assert_eq!(&resp.payload[26..28], &[0, 0], "transition mode accepts the association");
    assert!(!ap.sec.stas[&FP_STA].authorized, "an accepted association ends the old authorization");
    med.tx_log.clear();
    ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(FP_STA, AP_MLD_MAC, 1, 1200), None);
    ap.drain_tx_q(&mut med, None);
    let data_out = med.tx_log.iter().any(|t| {
        let (subs, _) = unwrap_ampdu_psdu(&t.payload);
        let ms = if subs.is_empty() { vec![t.payload.clone()] } else { subs };
        ms.iter().any(|m| m.len() > 24 && m[0] & 0x0C == 0x08 && m[4..10] == FP_STA)
    });
    assert!(!data_out, "no downlink data may leave under the old key");
}

// ===========================================================================
// FPGA encryption on + damaged delimiter: the radio decrypts up to the damage, the MPDUs
// behind it arrive still encrypted. Every MPDU the radio acknowledged must be delivered.
// ===========================================================================
fn ul_ccmp_qos(tk: &[u8; 16], bssid: &[u8; 6], sn: u16, pn: u64, tag: u8) -> (Vec<u8>, Vec<u8>) {
    let mut plain = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data, ToDS
    plain.extend_from_slice(bssid);
    plain.extend_from_slice(&STA1_L0);
    plain.extend_from_slice(&AP_MLD_MAC);
    plain.extend_from_slice(&(sn << 4).to_le_bytes());
    plain.extend_from_slice(&0u16.to_le_bytes()); // TID 0
    plain.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
    plain.extend_from_slice(&[0x08, 0x00, tag, 0x11, 0x22, 0x33]);
    let enc = swifi::mac::security::ccmp128_encrypt(tk, &plain, pn, 0, None).unwrap();
    (plain, enc)
}

/// A-MPDU as the v11 radio hands it over: `(MPDU without FCS, PL-decrypted, delimiter damaged)`.
/// PL-decrypted subframes carry the plaintext with Protected = 0 and FCS `[0; 4]`; the others
/// carry the frame from the air with its FCS.
/// Sets the radio's mark on every delimiter of an A-MPDU (CRC-8 recomputed).
fn mark_delimiters(psdu: &[u8]) -> Vec<u8> {
    let mut out = psdu.to_vec();
    let mut pos = 0;
    while pos + 4 <= out.len() {
        let d = u32::from_le_bytes(out[pos..pos + 4].try_into().unwrap());
        let step = AmpduDelim::step(d, pos, psdu.len());
        out[pos..pos + 4].copy_from_slice(&AmpduDelim::with_verified(d, true).to_le_bytes());
        if step.end {
            break;
        }
        pos += step.advance;
    }
    out
}

/// A-MPDU as a marking radio delivers it: `(mpdu, decrypted by the radio, damaged delimiter)`.
fn radio_ampdu(subs: &[(Vec<u8>, bool, bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (m, pl_dec, damaged)) in subs.iter().enumerate() {
        let mut body = m.clone();
        let fcs = if *pl_dec { 0 } else { crc32_ieee(m) };
        body.extend_from_slice(&fcs.to_le_bytes());
        let mlen = body.len();
        let d = u32::from_le_bytes(ampdu_delimiter(mlen, i + 1 == subs.len()));
        let d = AmpduDelim::with_verified(d, *pl_dec) ^ if *damaged { 0x5A << 16 } else { 0 };
        out.extend_from_slice(&d.to_le_bytes());
        out.extend_from_slice(&body);
        out.resize(out.len() + ((4 - (mlen & 3)) & 3), 0);
    }
    out
}

#[test]
fn fpga_crypto_damaged_delimiter_delivers_every_acknowledged_mpdu_in_order() {
    let mut cfg = RouterConfig::default();
    cfg.security.mode = "wpa2".into();
    cfg.security.passphrase = "SiderixWifi8Test!".into();
    cfg.security.pmf = "disabled".into();
    cfg.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    cfg.mlo.mlo_mode = "link0".into();
    let mut ap = Wifi8AccessPoint::from_config(&cfg, AP_MLD_MAC, true).unwrap();
    let mut med = SimMedium::new(AP_MLD_MAC);
    med.crypto_v11 = true;
    med.rx_verified = true;
    ap.virtual_clock_ns = Some(med.now_ns);
    ap.sync_hw_capabilities(&med);
    assert!(ap.hw_crypto && ap.hw_crypto_v11);
    let bssid0 = ap.bssid;
    let mut auth = build_mgmt_hdr(0x00B0, 314, &bssid0, &STA1_L0, &bssid0, 0).to_vec();
    auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
    let mut assoc = build_mgmt_hdr(0x0000, 314, &bssid0, &STA1_L0, &bssid0, 0x10).to_vec();
    assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
    assoc.extend_from_slice(&build_eht_caps_ie(80, 7, 0));
    for m in [auth, assoc] {
        if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &m, -48, FMT_NON_HT) {
            ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
        }
    }
    let tk = [0x42u8; 16];
    {
        let st = ap.sec.stas.entry(STA1_L0).or_insert_with(|| swifi::mac::security::StaSecurityState::new(STA1_L0, STA1_L0));
        st.tk = tk.to_vec();
        st.sta_mode = "wpa2".into();
        st.authorized = true;
    }
    ap.hw_crypto_slots[0] = Some(swifi::mac::HwKeySlot { owner: STA1_L0, releasing_since: None });
    ap.ba_rx_sessions.insert(
        (STA1_L0, 0),
        swifi::mac::BaRxSession { win_size: 64, start_sn: 100, link_id: 0, rx_win: BlockAckRxWindow::new(64, 100) },
    );
    let bssid = ap.bssid;
    let f: Vec<(Vec<u8>, Vec<u8>)> = (0..6u16).map(|i| ul_ccmp_qos(&tk, &bssid, 100 + i, 1 + u64::from(i), 50 + i as u8)).collect();
    // LDPC failed in part (pass 0), at least one FCS and one delimiter good: the radio status
    // of an A-MPDU with a damaged delimiter.
    let st_partial = |len: usize| (len as u32 & 0xFFF) | (1 << 13) | (1 << 14) | ((u32::from(FMT_EHT_MU) & 0xF) << 24);
    let w1 = |len: usize| (len as u32) | (1 << 20) | (52u32 << 26);

    // SN 100, 101 decrypted by the radio; SN 102 behind a damaged delimiter (lost, not
    // acknowledged); the radio walks past it and decrypts SN 103..105.
    let psdu = radio_ampdu(&[
        (f[0].0.clone(), true, false),
        (f[1].0.clone(), true, false),
        (f[2].1.clone(), false, true),
        (f[3].0.clone(), true, false),
        (f[4].0.clone(), true, false),
        (f[5].0.clone(), true, false),
    ]);
    let mut tags = Vec::new();
    ap.handle_rx_mpdu(&mut med, &psdu, st_partial(psdu.len()), 0, w1(psdu.len()), |eth| tags.push(eth[14]));
    assert_eq!(tags, vec![50, 51], "radio-decrypted MPDUs before the damage are delivered; 103..105 wait for 102");
    // The station retransmits SN 102 (same PN), decrypted by the radio this time.
    let psdu = radio_ampdu(&[(f[2].0.clone(), true, false)]);
    let st_ok = (psdu.len() as u32 & 0xFFF) | (1 << 12) | (1 << 13) | (1 << 14) | ((u32::from(FMT_EHT_MU) & 0xF) << 24);
    ap.handle_rx_mpdu(&mut med, &psdu, st_ok, 0, w1(psdu.len()), |eth| tags.push(eth[14]));
    assert_eq!(tags, vec![50, 51, 52, 53, 54, 55], "every acknowledged MPDU delivered, in order");
    assert_eq!((ap.stats.rx_mic_fail, ap.stats.rx_replay), (0, 0));
    // The radio's replay window is the one of record for this station: an encrypted copy it did not
    // mark (a replay of SN 104) is never decrypted by software, and a plaintext frame without the
    // mark (zero FCS, Protected=0, as the radio would deliver a decrypted one) is not accepted.
    let psdu = radio_ampdu(&[(f[4].1.clone(), false, false)]);
    ap.handle_rx_mpdu(&mut med, &psdu, st_partial(psdu.len()), 0, w1(psdu.len()), |eth| tags.push(eth[14]));
    assert_eq!(ap.stats.rx_radio_keyed_encrypted, 1);
    let mut plain = f[5].0.clone();
    plain.extend_from_slice(&[0; 4]);
    let forged = build_ampdu_psdu(&[plain], false, MAX_PL_PSDU_BYTES_64K).unwrap();
    ap.handle_rx_mpdu(&mut med, &forged, st_partial(forged.len()), 0, w1(forged.len()), |eth| tags.push(eth[14]));
    assert_eq!(tags.len(), 6, "replay and unmarked plaintext not delivered");
}

/// Without the radio's mark nothing the radio decrypted can be told from plaintext from the air:
/// the crypto engine does not run. Without the fast path's capability no protected station is armed.
#[test]
fn hw_crypto_needs_the_radio_mark_and_protected_slots_need_the_fast_path_capability() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.network.wan_port = "100g".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
    });
    med.rx_verified = false;
    ap.sync_hw_capabilities(&med);
    assert!(!ap.hw_crypto, "a radio without PHY_CAP_RX_VERIFIED");
    med.rx_verified = true;
    ap.sync_hw_capabilities(&med);
    assert!(ap.hw_crypto);
    ap.on_fastpath_stat(&mut med, FpStatReply { cap_rx_verified: false, ..Default::default() });
    seed_wpa3_sta(&mut ap, &mut med);
    give_learned_connection(&mut ap, &mut med);
    assert!(!ap.fastpath.is_sta_offloaded(&FP_STA));
    assert_eq!(ap.fastpath.refused.station_ineligible, 1);
}

#[test]
fn crypto_fifo_accumulates_between_status_reads_even_on_abi_rev1() {
    let (mut ap, mut med) = make_open_ap(|_| {});
    med.crypto_pn_sn = true;
    med.abi_rev = Some(1);
    ap.sync_hw_capabilities(&med);
    med.crypto_fifo.push_back(0xfafe_e2ff);
    sim_step(&mut ap, &mut med, 25_000_000);
    assert_eq!(ap.crypto_totals.tx_enc_cnt, 250);
    assert!(med.crypto_fifo.is_empty());

    // Two TX wraps in one poll. MIC wraps at 16, blocked saturates at 15.
    med.crypto_fifo.extend([0x0301_1f00, 0xff01_1f00, 0x0201_1f00]);
    sim_step(&mut ap, &mut med, 25_000_000);
    let expected = serde_json::json!({
        "tx_enc_cnt": 514, "rx_ok_cnt": 257, "rx_mic_fail_cnt": 17,
        "rx_replay_cnt": 256, "tx_block_cnt": 15
    });
    let mut router = RouterState::new(ap, Box::new(med), PathBuf::new(), "tap0".into(), None, None);
    for _ in 0..7 {
        router.sample_metrics_now();
        assert_eq!(router.status_json()["hardware"]["crypto_status"], expected);
    }
}

#[test]
fn crypto_zero_word_wrap_and_engine_restart() {
    let (mut ap, mut med) = make_open_ap(|_| {});
    med.crypto_pn_sn = false;
    ap.sync_hw_capabilities(&med);
    med.crypto_fifo.extend([0xff00_0000, 0, 0, 0x2100_ff00, 0x2100_0200]);
    sim_step(&mut ap, &mut med, 25_000_000);
    assert_eq!((ap.crypto_totals.tx_enc_cnt, ap.crypto_totals.rx_mic_fail_cnt), (289, 258));
    med.crypto_fifo.extend([0, 0, 0x0300_0000]);
    sim_step(&mut ap, &mut med, 25_000_000);
    assert_eq!((ap.crypto_totals.tx_enc_cnt, ap.crypto_totals.rx_mic_fail_cnt), (292, 258));
}

fn arm_ba_slots(polls: u32) -> (Wifi8AccessPoint, SimMedium) {
    let (mut ap, mut med) = make_open_ap(|cfg| {
        cfg.network.wan_port = "100g".into();
        cfg.mlo.ba_stall_polls = polls;
    });
    med.fastpath_v11 = true;
    ap.sync_hw_capabilities(&med);
    ap.fastpath.set_wan([0x00, 0x0a, 0x35, 0x11, 0x22, 0x33], [10, 100, 0, 2], 24, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [10, 100, 0, 1]);
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    associate_eht_sta(&mut ap, &mut med, STA2_L0, None, 0, false);
    ap.on_fastpath_stat(&mut med, FpStatReply { cap_per_slot_counters: true, ..Default::default() });
    for (slot, sta) in [STA1_L0, STA2_L0].into_iter().enumerate() {
        let conn = swifi::mac::fastpath::FpConn {
            proto: 6, lan_ip: [192, 168, 88, 50 + slot as u8], wan_ip: [10, 100, 0, 2],
            rem_ip: [10, 100, 0, 1], lan_port: 41000, wan_port: 41000 + slot as u16, rem_port: 5201,
        };
        ap.fastpath.pending.push((conn, sta, med.now_ns));
    }
    ap.drain_tx_q(&mut med, None);
    assert!(ap.fastpath.is_sta_offloaded(&STA1_L0) && ap.fastpath.is_sta_offloaded(&STA2_L0));
    (ap, med)
}

fn ba_stat(sta_slot: u8, dl_ba_timeout_cnt: u32, dl_ba_rx_cnt: u32) -> FpStatReply {
    FpStatReply {
        sta_slot, dl_ba_timeout_cnt, dl_ba_rx_cnt, sta_en: true, cap_per_slot_counters: true,
        flow_hit_bitmap: u64::MAX, ..Default::default()
    }
}

#[test]
fn fastpath_traffic_uses_real_slot_baselines_and_independent_wrapping_counters() {
    let (mut ap, mut med) = arm_ba_slots(0);
    assert!(ap.fastpath.status_json()["slots"][0]["traffic"].is_null());
    let base = FpStatReply {
        dl_offload_pkts: u32::MAX - 2, dl_offload_bytes: 4000, dl_mpdu_retx_cnt: 100,
        dl_drop_cnt: 20, dl_ampdu_tx_cnt: 400, ul_offload_pkts: 220, ul_offload_bytes: u32::MAX,
        ..ba_stat(0, 71, 400)
    };
    ap.on_fastpath_stat(&mut med, base);
    let first = ap.fastpath.status_json();
    assert_eq!(first["slots"][0]["traffic"]["dl_new_mpdus"], 0);
    ap.on_fastpath_stat(&mut med, FpStatReply {
        dl_offload_pkts: 7, dl_offload_bytes: 19000, dl_mpdu_retx_cnt: 103,
        dl_drop_cnt: 21, dl_ampdu_tx_cnt: 402, ul_offload_pkts: 221, ul_offload_bytes: 51,
        ..ba_stat(0, 72, 401)
    });
    let s = ap.fastpath.status_json();
    assert_eq!(s["slots"][0]["stats"]["dl_offload_pkts"], 7);
    assert_eq!(s["slots"][0]["traffic"], serde_json::json!({
        "samples":2, "dl_new_mpdus":10, "dl_bytes":15000, "dl_retry_marks":3, "dl_drops":1,
        "dl_ampdus":2, "dl_ba_timeouts":1, "dl_ba_rx":1, "ul_packets":1, "ul_bytes":52
    }));
    assert!(s["slots"][1]["traffic"].is_null());
    ap.fastpath.flush_sta(&mut med, &STA1_L0);
    assert!(ap.fastpath.status_json()["slots"][0]["traffic"].is_null());
    ap.on_fastpath_stat(&mut med, FpStatReply { flushed: true, ..base });
    assert_eq!(ap.try_enable_fastpath_sta(&mut med, STA1_L0), Some(0));
    ap.on_fastpath_stat(&mut med, base);
    let next = ap.fastpath.status_json();
    assert_ne!(first["slots"][0]["generation"], next["slots"][0]["generation"]);
    assert_eq!(first["slots"][0]["traffic"], next["slots"][0]["traffic"]);
}

#[test]
fn software_ba_counts_accepted_fresh_and_retry_submissions() {
    let (mut ap, mut med) = make_open_ap(|c| c.mlo.mlo_mode = "link0".into());
    associate_eht_sta(&mut ap, &mut med, STA1_L0, None, 0, false);
    med.stas.get_mut(&STA1_L0).unwrap().drop_sn_once.insert((0, 1));
    for i in 0..4 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA1_L0, AP_MLD_MAC, i, 1200), None);
    }
    med.fail_next_tx = 1;
    ap.drain_tx_q(&mut med, None);
    assert_eq!(ap.stats.tx_ba_ppdus, 0);
    for _ in 0..100 {
        sim_step(&mut ap, &mut med, 500_000);
        if ap.stats.tx_unicast_acked == 4 { break; }
    }
    assert_eq!(ap.stats.tx_unicast_acked, 4);
    assert_eq!((ap.stats.tx_ba_new_mpdus, ap.stats.tx_ba_retx_mpdus, ap.stats.tx_ba_ppdus), (4, 1, 2));
}

#[test]
fn arf_160_short_gi_host_and_fastpath() {
    for (mcs, bits) in [980, 1960, 2940, 3920, 5880, 7840, 8820, 9800, 11760, 13066, 14700, 16333, 17640, 19600].into_iter().enumerate() {
        for (gi, duration) in [(0, 13.6), (1, 14.4), (2, 16.0)] {
            let mbps = eht_phy_mbps(BW_160MHZ, mcs as u8, gi).unwrap();
            assert!((mbps * duration - f64::from(bits)).abs() < 1e-8);
        }
    }
    for (direct, gi) in [(false, 0), (true, 0), (false, 1), (true, 1)] {
        let (mut ap, mut med) = make_open_ap(|cfg| {
            cfg.network.wan_port = "100g".into();
            cfg.radios.link0.bw_mhz = 160;
            cfg.radios.link0.max_eht_mcs = 8;
            cfg.mlo.mlo_mode = "link0".into();
            cfg.mlo.csma_en = false;
        });
        med.fastpath_v11 = direct;
        med.abi_rev = Some(2);
        ap.sync_hw_capabilities(&med);
        let mut caps = build_eht_caps_ie(160, 13, 0);
        if gi == 0 { caps[9] |= EHT_PHY_CAP4_MU_4X_LTF_08_GI; }
        associate_with_caps(&mut ap, &mut med, STA1_L0, None, 0, false, &caps);
        let key = (STA1_L0, 0);
        assert_eq!(ap.ba_tx_window.get_mut(&key).unwrap().get_mcs(0, 8), 8);
        let mut rates = Vec::new();
        if direct {
            ap.fastpath.set_wan(AP_MLD_MAC, [10, 100, 0, 2], 24, [2; 6], [10, 100, 0, 1]);
            assert_eq!(ap.try_enable_fastpath_sta(&mut med, STA1_L0), Some(0));
        }
        ap.apply_config_patch(&mut med, &serde_json::json!({"radios":{"link0":{"max_eht_mcs":13}}})).unwrap();
        if direct {
            let mut stat = FpStatReply { cap_ba_wait_longest: true, ..ba_stat(0, 0, 0) };
            ap.on_fastpath_stat(&mut med, stat);
            for _ in 0..6 {
                // Two batches enter before either BA. Intake alone cannot justify a probe.
                let before = ap.ba_tx_window[&key].peek_mcs(0, 13);
                for _ in 0..2 {
                    stat.dl_offload_pkts += 32;
                    stat.dl_offload_bytes += 32 * 1400;
                    stat.next_sn += 32;
                    ap.on_fastpath_stat(&mut med, stat);
                }
                assert_eq!(ap.ba_tx_window[&key].peek_mcs(0, 13), before);
                for _ in 0..2 {
                    stat.dl_ampdu_tx_cnt += 1;
                    stat.dl_ba_rx_cnt += 1;
                    stat.win_start += 32;
                    ap.on_fastpath_stat(&mut med, stat);
                }
            }
            for (w0, w) in &med.fp_cmd_log {
                let tx = match (*w0 & 255) as u8 {
                    FP_OP_SET_STA => {
                        let c = FpSetStaCmd::unpack(*w0, w).unwrap();
                        Wifi8Ctrl { word0: c.tx_word0_tmpl, word1: c.tx_word1_tmpl }
                    }
                    FP_OP_SET_STA_RATE => FpSetStaRateCmd::unpack(*w0, w).unwrap().ctrl(),
                    _ => continue,
                };
                assert_eq!((tx.bw(), tx.gi_idx()), (BW_160MHZ, gi));
                rates.push(tx.mcs());
            }
            // A BA with all MPDUs marked for retry steps down even with no fresh ingress.
            stat.dl_offload_pkts += 32;
            stat.dl_offload_bytes += 32 * 1400;
            stat.next_sn += 32;
            ap.on_fastpath_stat(&mut med, stat);
            stat.dl_ampdu_tx_cnt += 1;
            stat.dl_mpdu_retx_cnt += 32;
            stat.dl_ba_rx_cnt += 1;
            ap.on_fastpath_stat(&mut med, stat);
            assert_eq!(ap.ba_tx_window[&key].peek_mcs(0, 13), 12);
        } else {
            for tag in 0..48 {
                for i in 0..8 {
                    let eth = make_tagged_eth(STA1_L0, AP_MLD_MAC, tag * 8 + i, 1400);
                    ap.handle_tap_eth_enq(&mut med, &eth, None);
                }
                ap.drain_tx_q(&mut med, None);
                sim_step(&mut ap, &mut med, 1_000_000);
            }
            for tx in med.tx_log.iter().filter(|t| t.params.fmt == FMT_EHT_MU) {
                assert_eq!((tx.params.bw, tx.params.gi_idx), (BW_160MHZ, gi));
                rates.push(tx.params.rate_idx);
            }
            assert_conservation(&ap);
        }
        rates.dedup();
        assert_eq!(rates, [8, 9, 10, 11, 12, 13], "direct={direct}");
    }
}

#[test]
fn fastpath_ceiling_raise_probes_one_step_and_silent_poll_reverts_it() {
    let (mut ap, mut med) = arm_ba_slots(0);
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios":{"link0":{"max_eht_mcs":7}}})).unwrap();
    ap.sync_fastpath_sta_rate(&mut med, STA1_L0);
    ap.apply_config_patch(&mut med, &serde_json::json!({"radios":{"link0":{"max_eht_mcs":13}}})).unwrap();
    ap.sync_fastpath_sta_rate(&mut med, STA1_L0);
    let rate = |ap: &Wifi8AccessPoint| ap.fastpath.sta_slots[0].as_ref().unwrap().last_rate.ctrl().mcs();
    assert_eq!(rate(&ap), 7);
    for i in 0..=2 {
        ap.on_fastpath_stat(&mut med, FpStatReply { dl_offload_pkts: i * 32, ..ba_stat(0, 0, i) });
    }
    assert_eq!(rate(&ap), 8);
    ap.on_fastpath_stat(&mut med, FpStatReply { dl_offload_pkts: 64, ..ba_stat(0, 3, 2) });
    assert_eq!(rate(&ap), 7);
}

/// On a revision 2 radio the aggregation wait holds a burst open across the measured intake time of a
/// largest segment: ten 1,460-byte segments arriving 1,690 clocks apart (4 ns) leave as one burst,
/// because the direct path closes a burst only when the wait has passed since the last MPDU taken in.
#[test]
fn aggregation_wait_spans_the_measured_segment_intake() {
    let (mut ap, mut med) = arm_ba_slots(10);
    let wait_of = |med: &SimMedium, op: u8| {
        let (w0, w) = med.fp_cmd_log.iter().rev().find(|(w0, _)| (*w0 & 0xFF) as u8 == op).unwrap();
        if op == FP_OP_SET_STA { FpSetStaCmd::unpack(*w0, w).unwrap().agg_wait_us } else { FpSetStaRateCmd::unpack(*w0, w).unwrap().agg_wait_us }
    };
    assert_eq!(wait_of(&med, FP_OP_SET_STA), 4, "revision 1 keeps 4 us");
    med.abi_rev = Some(2);
    ap.sync_hw_capabilities(&med);
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    let wait_cc = u32::from(wait_of(&med, FP_OP_SET_STA_RATE)) * 250;
    let arrivals: Vec<u32> = (0..10).map(|k| k * 1_690).collect();
    let bursts = 1 + arrivals.windows(2).filter(|p| p[1] - p[0] >= wait_cc).count();
    assert_eq!((wait_cc, bursts), (2_000, 1));
}

#[test]
fn ba_stall_flushes_only_the_stuck_slot_and_restarts_addba_at_returned_sn() {
    let (mut ap, mut med) = arm_ba_slots(3);
    for i in 0..=3 {
        sim_step(&mut ap, &mut med, swifi::mac::timing::FP_RATE_POLL_NS);
        ap.on_fastpath_stat(&mut med, ba_stat(0, 3126 + 9 * i, 9959));
        ap.on_fastpath_stat(&mut med, ba_stat(1, 3126 + 9 * i, 9959 + i));
        assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), usize::from(i == 3));
    }
    assert!(ap.fastpath.is_sta_offloaded(&STA2_L0));
    assert_eq!(fp_ops(&med, FP_OP_RESET_ALL), 0);
    for i in 3130..3140 {
        ap.on_fastpath_stat(&mut med, ba_stat(0, i, 9959));
    }
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 1);
    assert_eq!(ap.fastpath.status_json()["ba_stall_recoveries"], 1);
    let logs: Vec<_> = ap.log_ring.iter().filter(|e| e.message.contains("BA stall recovery")).collect();
    assert_eq!(logs.len(), 1);
    for part in ["slot=0", &fmt_mac(&STA1_L0), "3153", "9959"] {
        assert!(logs[0].message.contains(part));
    }
    ap.on_fastpath_stat(&mut med, FpStatReply { flushed: true, next_sn: 723, ..ba_stat(0, 3139, 9959) });
    sim_step(&mut ap, &mut med, 30_000_000);
    let req = &med.tx_log.iter().find(|t| t.payload.len() >= 33 && t.payload[0] == 0xd0
        && t.payload[4..10] == STA1_L0 && t.payload[24..26] == [3, 0]).unwrap().payload;
    assert_eq!(u16::from_le_bytes([req[31], req[32]]) >> 4, 723);
    let resp = build_addba_resp(&ap.bssid, &STA1_L0, 0x30, req[26], u16::from_le_bytes([req[27], req[28]]), 0);
    if let RxEvent::Frame { psdu, status, mlo_meta, word1 } = SimMedium::make_rx_event(0, &resp, -48, FMT_NON_HT) {
        ap.handle_rx_mpdu(&mut med, &psdu, status, mlo_meta, word1, |_| {});
    }
    // The station stays on the processor path for the hold (1 s after the first recovery).
    assert!(ap.log_ring.iter().any(|e| e.message.contains("on the processor path for")));
    assert_eq!(ap.try_enable_fastpath_sta(&mut med, STA1_L0), None);
    sim_step(&mut ap, &mut med, swifi::mac::timing::FP_BA_STALL_HOLD_NS);
    assert_eq!(ap.try_enable_fastpath_sta(&mut med, STA1_L0), Some(0));
    for i in 0..=3 {
        // Poll times only: the re-armed slot has no flows, so a full step would flush it as idle.
        ap.fastpath.last_rate_poll_ns += swifi::mac::timing::FP_RATE_POLL_NS;
        ap.on_fastpath_stat(&mut med, ba_stat(0, 3140 + 9 * i, 9959));
        assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 1 + usize::from(i == 3));
    }
    // A repeat doubles the hold, so recoveries cannot loop.
    let left = ap.fastpath.ba_stall_hold_left_ns(&STA1_L0, ap.fastpath.last_rate_poll_ns).unwrap();
    assert!(left > swifi::mac::timing::FP_BA_STALL_HOLD_NS && left <= 2 * swifi::mac::timing::FP_BA_STALL_HOLD_NS);
}

#[test]
fn ba_streak_observes_wrap_progress_idle_and_disable() {
    let (mut ap, mut med) = arm_ba_slots(0);
    for i in 0..10 {
        ap.on_fastpath_stat(&mut med, ba_stat(0, i, u32::MAX));
    }
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo": {"ba_stall_polls": 2}})).unwrap();
    assert_eq!(ap.to_router_config(&med.read_mmio_snapshot(), true).mlo.ba_stall_polls, 2);
    // Base; the Block Ack count wraps (progress, a new base); an idle reply keeps the count; then the
    // expiry count wraps by 19 at 200 ms without progress.
    for (timeout, rx) in [(10, u32::MAX), (u32::MAX - 10, 0), (u32::MAX - 10, 0)] {
        sim_step(&mut ap, &mut med, swifi::mac::timing::FP_RATE_POLL_NS);
        ap.on_fastpath_stat(&mut med, ba_stat(0, timeout, rx));
        assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 0);
    }
    sim_step(&mut ap, &mut med, swifi::mac::timing::FP_RATE_POLL_NS);
    ap.on_fastpath_stat(&mut med, ba_stat(0, 8, 0));
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 1);
}

/// The 2e r2 walk-away: the Block Ack count froze for 22 s while expiries rose in steps of 9 with idle
/// samples between them (counter deltas from the hand-off). Idle samples must not restart the watchdog.
#[test]
fn ba_stall_fires_on_expiries_piled_up_without_block_ack_progress() {
    let (mut ap, mut med) = arm_ba_slots(10);
    let mut t = 5000;
    ap.on_fastpath_stat(&mut med, ba_stat(0, t, 77));
    let mut fired_at = None;
    for (i, delta) in [18, 0, 9, 0, 0, 0, 0, 9, 11, 18].into_iter().enumerate() {
        sim_step(&mut ap, &mut med, 5 * swifi::mac::timing::FP_RATE_POLL_NS);
        t += delta;
        ap.on_fastpath_stat(&mut med, ba_stat(0, t, 77));
        if fp_ops(&med, FP_OP_FLUSH_STA) == 1 && fired_at.is_none() {
            fired_at = Some(i);
        }
    }
    assert_eq!(fired_at, Some(1), "18 expiries and 1 s without a Block Ack");
    assert_eq!(ap.fastpath.ba_stall_recoveries, 1);
}

#[test]
fn auto_crypto_stays_off_without_the_busy_bit_guard() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.network.wan_port = "100g".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::Auto;
    });
    med.crypto_pn_sn = true;
    med.rx_mark_ignores_busy = false; // Build 2d: every other capability present
    ap.sync_hw_capabilities(&med);
    assert!(!ap.hw_crypto);
    let s = ap.hw_crypto_json();
    assert_eq!(s["engine_on"], false);
    assert_eq!(s["missing_capabilities"], serde_json::json!(["receive mark ignores the busy bit (phy_status bit 15)"]));
    let warns: Vec<_> = ap.log_ring.iter().filter(|e| e.level == "WARN" && e.message.starts_with("hardware crypto stays off")).collect();
    assert_eq!(warns.len(), 1);
    // A patch to true or "auto" cannot turn it on either.
    for v in [serde_json::json!(true), serde_json::json!("auto")] {
        let _ = ap.apply_config_patch(&mut med, &serde_json::json!({"security": {"hw_crypto_offload": v}}));
        assert!(!ap.hw_crypto);
    }
}

#[test]
fn auto_crypto_runs_with_the_busy_bit_guard() {
    let (mut ap, mut med) = make_pl_ap(|c| {
        c.network.wan_port = "100g".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::Auto;
    });
    med.crypto_pn_sn = true;
    med.rx_mark_ignores_busy = true;
    ap.sync_hw_capabilities(&med);
    assert!(ap.hw_crypto);
    assert_eq!(ap.hw_crypto_json()["engine_on"], true);
    assert!(!ap.log_ring.iter().any(|e| e.message.contains("phy_status bit 15")));
}

#[test]
fn wpa2_pmf_optional_negotiates_addba_for_mfpc_and_legacy_sta() {
    use swifi::mac::security::{
        aes_key_unwrap, build_eapol_key, build_rsn_ie, ccmp128_decrypt, ccmp128_encrypt,
        derive_ptk, parse_eapol_key, parse_kdes, pbkdf2_pmk, KDE_IGTK, KEY_INFO_MIC,
        KEY_INFO_PAIRWISE, KEY_INFO_SECURE,
    };

    let (mut ap, mut med) = make_pl_ap(|c| {
        c.security.mode = "wpa2".into();
        c.security.pmf = "optional".into();
        c.security.hw_crypto_offload = swifi::config::HwCryptoOffload::On;
        c.mlo.decline_rx_addba = false;
    });
    med.auto_sta_reply = false;
    assert_eq!(ap.sec.pmf_mode, "capable");
    assert!(ap.sec.pmf_capable && !ap.sec.pmf_required);
    let bssid0 = ap.bssid;
    let pmk = pbkdf2_pmk(&ap.sec.passphrase, &ap.ssid);

    let feed_rx = |ap: &mut Wifi8AccessPoint, med: &mut SimMedium, mpdu: &[u8]| {
        if let RxEvent::Frame { psdu, status, mlo_meta, word1 } =
            SimMedium::make_rx_event(0, mpdu, -44, FMT_NON_HT)
        {
            ap.handle_rx_mpdu(med, &psdu, status, mlo_meta, word1, |_| {});
        }
    };
    let build_ul_eapol = |sta: &[u8; 6], body: &[u8], sc: u16| -> Vec<u8> {
        let mut f = build_mgmt_hdr(0x0108, 44, &bssid0, sta, &bssid0, sc).to_vec();
        f.extend_from_slice(&swifi::mac::security::LLC_SNAP_HDR);
        f.extend_from_slice(&swifi::mac::security::EAPOL_ETHERTYPE);
        f.extend_from_slice(body);
        f
    };

    for (sta, sta_mfpc, snonce_byte) in [(STA1_L0, true, 0x31u8), (STA2_L0, false, 0x42u8)] {
        let sta_rsn = build_rsn_ie("wpa2", Some(if sta_mfpc { "capable" } else { "disabled" })).unwrap();
        let mut auth = build_mgmt_hdr(0x00B0, 314, &bssid0, &sta, &bssid0, 0).to_vec();
        auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
        feed_rx(&mut ap, &mut med, &auth);

        med.tx_log.clear();
        let mut assoc = build_mgmt_hdr(0x0000, 314, &bssid0, &sta, &bssid0, 0x10).to_vec();
        assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
        assoc.extend_from_slice(&build_eht_caps_ie(80, 7, 0));
        assoc.extend_from_slice(&sta_rsn);
        feed_rx(&mut ap, &mut med, &assoc);

        assert_eq!(ap.sec.sta_pmf_active(ap.sec.stas.get(&sta)), sta_mfpc);
        let m1_mpdu = med
            .tx_log
            .iter()
            .find(|t| swifi::mac::security::is_eapol_mpdu(&t.payload))
            .expect("AP must send EAPOL M1")
            .payload
            .clone();
        let p_m1 = parse_eapol_key("wpa2", &m1_mpdu[32..]).unwrap();
        let snonce = [snonce_byte; 32];
        let (kck, kek, tk) = derive_ptk("wpa2", &pmk, &bssid0, &sta, &p_m1.nonce, &snonce).unwrap();
        let m2 = build_eapol_key(
            "wpa2",
            KEY_INFO_PAIRWISE | KEY_INFO_MIC | 2,
            16,
            p_m1.replay,
            &snonce,
            &[0; 8],
            &sta_rsn,
            Some(&kck),
        );
        med.tx_log.clear();
        feed_rx(&mut ap, &mut med, &build_ul_eapol(&sta, &m2, 0x20));

        let m3_mpdu = med
            .tx_log
            .iter()
            .find(|t| swifi::mac::security::is_eapol_mpdu(&t.payload))
            .expect("AP must send EAPOL M3")
            .payload
            .clone();
        let p_m3 = parse_eapol_key("wpa2", &m3_mpdu[32..]).unwrap();
        let unwrapped_m3 = aes_key_unwrap(&kek, &p_m3.key_data).unwrap();
        let has_igtk = parse_kdes(&unwrapped_m3).iter().any(|&(_, kt, _)| kt == Some(KDE_IGTK));
        assert_eq!(has_igtk, sta_mfpc, "M3 IGTK presence must follow negotiated STA MFPC={sta_mfpc}");

        let m4 = build_eapol_key(
            "wpa2",
            KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE | 2,
            16,
            p_m3.replay,
            &[0; 32],
            &[0; 8],
            &[],
            Some(&kck),
        );
        feed_rx(&mut ap, &mut med, &build_ul_eapol(&sta, &m4, 0x30));
        assert!(ap.sec.is_authorized(&sta));

        // TX ADDBA: AP encrypts iff STA negotiated MFPC=1; STA replies accordingly -> ba_tx opens.
        med.now_ns += 30_000_000;
        ap.virtual_clock_ns = Some(med.now_ns);
        med.tx_log.clear();
        ap.drain_tx_q(&mut med, None);
        let tx_addba = med
            .tx_log
            .iter()
            .find(|t| t.payload.len() >= 33 && t.payload[0] == 0xD0)
            .expect("AP must transmit TX ADDBA Request")
            .payload
            .clone();
        assert_eq!((tx_addba[1] & 0x40) != 0, sta_mfpc, "TX ADDBA protection must match MFPC={sta_mfpc}");
        let plain_req = if sta_mfpc {
            ccmp128_decrypt(&tk, &tx_addba, None).expect("STA decrypts PMF TX ADDBA Req").0
        } else {
            tx_addba
        };
        assert_eq!((plain_req[24], plain_req[25]), (3, 0));
        let mut resp = build_addba_resp(
            &bssid0,
            &sta,
            0x40,
            plain_req[26],
            u16::from_le_bytes([plain_req[27], plain_req[28]]),
            0,
        );
        resp[16..22].copy_from_slice(&bssid0);
        if sta_mfpc {
            resp = ccmp128_encrypt(&tk, &resp, 1, 0, None).unwrap();
        }
        feed_rx(&mut ap, &mut med, &resp);
        assert!(ap.ba_tx_window.contains_key(&(sta, 0)), "ba_tx must open for MFPC={sta_mfpc}");

        // RX ADDBA: STA sends protected iff MFPC=1; AP accepts and replies with matching protection.
        med.tx_log.clear();
        let mut ul_req = build_addba_req(&bssid0, &sta, 0x50, 0, 64, 0, 9);
        ul_req[16..22].copy_from_slice(&bssid0);
        if sta_mfpc {
            ul_req = ccmp128_encrypt(&tk, &ul_req, 2, 0, None).unwrap();
        }
        feed_rx(&mut ap, &mut med, &ul_req);
        assert!(ap.ba_rx_sessions.contains_key(&(sta, 0)), "ba_rx must open for MFPC={sta_mfpc}");
        let tx_resp = med
            .tx_log
            .iter()
            .find(|t| t.payload.len() >= 33 && t.payload[0] == 0xD0)
            .expect("AP must transmit RX ADDBA Response")
            .payload
            .clone();
        assert_eq!((tx_resp[1] & 0x40) != 0, sta_mfpc, "RX ADDBA Resp protection must match MFPC={sta_mfpc}");
        let plain_resp = if sta_mfpc {
            ccmp128_decrypt(&tk, &tx_resp, None).expect("STA decrypts PMF ADDBA Resp").0
        } else {
            tx_resp
        };
        assert_eq!((plain_resp[24], plain_resp[25]), (3, 1));
    }

    // WPA2 with pmf="required" must reject MFPC=0 and accept MFPC=1 without requiring SAE.
    let (mut ap_req, mut med_req) = make_pl_ap(|c| {
        c.security.mode = "wpa2".into();
        c.security.pmf = "required".into();
    });
    med_req.auto_sta_reply = false;
    for (sta, mfpc, expect_ok) in [(STA2_L0, false, false), (STA1_L0, true, true)] {
        let mut auth = build_mgmt_hdr(0x00B0, 314, &ap_req.bssid, &sta, &ap_req.bssid, 0).to_vec();
        auth.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
        feed_rx(&mut ap_req, &mut med_req, &auth);
        let mut assoc = build_mgmt_hdr(0x0000, 314, &ap_req.bssid, &sta, &ap_req.bssid, 0x10).to_vec();
        assoc.extend_from_slice(&[0x01, 0x04, 0x0A, 0x00]);
        assoc.extend_from_slice(&build_rsn_ie("wpa2", Some(if mfpc { "capable" } else { "disabled" })).unwrap());
        feed_rx(&mut ap_req, &mut med_req, &assoc);
        assert_eq!(ap_req.stations.contains_key(&sta), expect_ok, "wpa2 pmf=required mfpc={mfpc}");
    }
}

#[test]
fn wave_c3_mlo_stripe_recovers_from_l1_fail_streak_and_dispatches_both_links() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "steer".into();
        c.radios.link0.max_eht_mcs = 8;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
    // Simulate a Link 1 fail streak left over from prior Steer operation (auth_l1 = 0, fails1 = 3).
    ap.sta_link_auth_rx.remove(&(STA1_L0, 1));
    ap.sta_link_last_rx_ns.remove(&(STA1_L0, 1));
    ap.sta_link_tx_fail_streak.insert((STA1_L0, 1), 3);

    // Hot-switch to Stripe: stale fail streak must clear and Link 1 must probe + engage STR striping.
    ap.apply_config_patch(&mut med, &serde_json::json!({"mlo":{"mlo_mode":"stripe"}})).unwrap();
    med.tx_log.clear();
    for tag in 0..80u32 {
        ap.handle_tap_eth(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, tag, 900), None);
        sim_step(&mut ap, &mut med, 1_000_000);
    }
    let l0_after_switch = med.tx_log.iter().filter(|t| t.link_id == 0).count();
    let l1_after_switch = med.tx_log.iter().filter(|t| t.link_id == 1).count();
    assert!(l0_after_switch > 0 && l1_after_switch > 0, "Stripe after Steer must use both links: l0={l0_after_switch} l1={l1_after_switch}");

    // Even if Link 1 subsequently accumulates fails1 >= 2 during Stripe, periodic backoff probe
    // must still recover Link 1 once the RF glitch clears (never permanently locking out txL1=0).
    ap.sta_link_tx_fail_streak.insert((STA1_L0, 1), 3);
    let backoff = u64::from(ap.active_link_window_ms) * 2_000_000 + 1_000_000;
    sim_step(&mut ap, &mut med, backoff);
    ap.sta_link_last_rx_ns.insert((STA1_L0, 0), med.now_ns);
    med.tx_log.clear();
    for tag in 80..140u32 {
        ap.handle_tap_eth(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, tag, 900), None);
        sim_step(&mut ap, &mut med, 1_000_000);
    }
    let l1_recovered = med.tx_log.iter().filter(|t| t.link_id == 1).count();
    assert!(l1_recovered > 0, "Stripe must recover Link 1 after fails1 >= 2: l1={l1_recovered}");
    assert_conservation(&ap);
}

#[test]
fn wave_c3_mlo_dup_paces_asymmetric_l1_and_recognizes_late_l1_ba() {
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.mlo_mode = "dup".into();
        c.radios.link0.max_eht_mcs = 8;
        c.radios.link1.max_eht_mcs = 1;
    });
    associate_eht_sta(&mut ap, &mut med, STA1_L0, Some((STA1_MLD, STA1_L1)), 0, true);
    med.auto_sta_reply = false;
    med.tx_log.clear();

    // Enqueue 2 bursts worth of MPDUs; Dup launches burst 0 on both Link 0 and Link 1.
    for tag in 0..4u32 {
        ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, tag, 1400), None);
    }
    ap.drain_tx_q(&mut med, None);
    assert_eq!(med.tx_log.iter().filter(|t| t.link_id == 0).count(), 1);
    assert_eq!(med.tx_log.iter().filter(|t| t.link_id == 1).count(), 1);

    // Fast Link 0 BA arrives after 250 us while slow 2.4 GHz Link 1 is still on air!
    med.now_ns += 250_000;
    ap.virtual_clock_ns = Some(med.now_ns);
    let win = ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap();
    let sn0 = win.win_start;
    let l1_busy_until = win.ls(1).unwrap().phy_busy_until_ns;
    assert!(l1_busy_until > med.now_ns, "slow Link 1 must still be on air at +250 us");
    let bm = [0x0Fu8, 0, 0, 0, 0, 0, 0, 0];
    let o0 = win.on_block_ack(sn0, &bm, 0, med.now_ns, true);
    assert!(o0.relevant && o0.acked == 4);

    // Enqueue fresh work immediately: Dup MUST NOT flood Link 1 before Link 1 finishes airing!
    ap.handle_tap_eth_enq(&mut med, &make_tagged_eth(STA1_MLD, AP_MLD_MAC, 10, 1400), None);
    assert!(!ap.ba_tx_window[&(STA1_L0, 0)].dup_ready_on_both(med.now_ns));
    med.tx_log.clear();
    ap.drain_tx_q(&mut med, None);
    assert_eq!(med.tx_log.len(), 0, "Dup must pace behind slow Link 1 phy_busy_until_ns");

    // Late Link 1 BA for the partner-acked SNs arrives: must register relevant=true and clear busy!
    med.now_ns += 400_000;
    ap.virtual_clock_ns = Some(med.now_ns);
    let o1 = ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap().on_block_ack(sn0, &bm, 1, med.now_ns, true);
    assert!(o1.relevant, "late Link 1 BA for Dup burst must refresh Link 1 liveness");
    assert_eq!(ap.ba_tx_window[&(STA1_L0, 0)].ls(1).unwrap().phy_busy_until_ns, 0);
    assert!(ap.ba_tx_window[&(STA1_L0, 0)].dup_ready_on_both(med.now_ns));
    ap.drain_tx_q(&mut med, None);
    assert_eq!(med.tx_log.iter().filter(|t| t.link_id == 0).count(), 1);
    assert_eq!(med.tx_log.iter().filter(|t| t.link_id == 1).count(), 1);
}

#[test]
fn wave_c3_fastpath_install_flow_evicts_stalest_idle_when_full() {
    use swifi::mac::fastpath::FpConn;
    let (mut ap, mut med) = make_open_ap(|c| {
        c.mlo.hw_fastpath_offload = true;
    });
    med.fastpath_v11 = true;

    let cap = ap.fastpath.flows.len();
    for i in 0..cap {
        let c = FpConn {
            proto: 17,
            lan_ip: [192, 168, 88, 10],
            wan_ip: [10, 0, 0, 1],
            rem_ip: [10, 0, 0, 2],
            lan_port: 5000 + i as u16,
            rem_port: 5201,
            wan_port: 40000 + i as u16,
        };
        assert_eq!(ap.fastpath.install_flow(&mut med, c, 0, (i as u64 + 1) * 1_000_000), Some(i as u8));
    }
    // When all 64 flows are freshly active (idle_polls == 0), a 65th flow is still rejected.
    let extra = FpConn {
        proto: 17,
        lan_ip: [192, 168, 88, 10],
        wan_ip: [10, 0, 0, 1],
        rem_ip: [10, 0, 0, 2],
        lan_port: 9999,
        rem_port: 5201,
        wan_port: 49999,
    };
    assert_eq!(ap.fastpath.install_flow(&mut med, extra, 0, 100_000_000), None);

    // Mark flow 7 as the stalest idle flow (`idle_polls = 2`, flow 3 has `idle_polls = 1`).
    ap.fastpath.flows[3].as_mut().unwrap().idle_polls = 1;
    ap.fastpath.flows[7].as_mut().unwrap().idle_polls = 2;
    let slot = ap.fastpath.install_flow(&mut med, extra, 0, 200_000_000);
    assert_eq!(slot, Some(7), "install_flow must evict the stalest idle slot instead of table_full");
    assert_eq!(ap.fastpath.flows_evicted_total, 1);
    assert_eq!(ap.fastpath.flows[7].unwrap().conn, extra);
}

#[test]
fn wave_d_mandatory_2x_0p8_gi_and_arf_probe_eviction_guard() {
    // 1. Peer without optional 4x+0.8 us GI bit 35 gets mandatory 2x+0.8 us GI (gi_idx=3) on ABI rev >= 3,
    // and safely falls back to 2x+1.6 us GI (gi_idx=1) on ABI rev 2.
    let (mut ap, mut med) = arm_ba_slots(3);
    ap.sta_eht_gi.insert(STA1_L0, 1);
    med.abi_rev = Some(2);
    ap.sync_hw_capabilities(&med);
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    assert_eq!(ap.fastpath.sta_slots[0].as_ref().unwrap().last_rate.ctrl().gi_idx(), 1);
    med.abi_rev = Some(3);
    ap.sync_hw_capabilities(&med);
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    assert_eq!(ap.fastpath.sta_slots[0].as_ref().unwrap().last_rate.ctrl().gi_idx(), 3);

    // 2. An upward ARF probe (MCS 8 -> 9) that immediately hits 18+ BA timeouts steps back down to MCS 8
    // in-place without evicting the fastpath slot.
    ap.tx_mcs = 9;
    ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap().ls_mut(0).mcs = Some(8);
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    assert_eq!(ap.fastpath.sta_slots[0].as_ref().unwrap().last_rate.ctrl().mcs(), 8);
    // Simulate upward probe to MCS 9.
    ap.ba_tx_window.get_mut(&(STA1_L0, 0)).unwrap().ls_mut(0).mcs = Some(9);
    assert!(ap.sync_fastpath_sta_rate(&mut med, STA1_L0));
    assert_eq!(ap.fastpath.sta_slots[0].as_ref().unwrap().last_rate.ctrl().mcs(), 9);
    // Baseline stat, then 20 consecutive BA timeouts with 0 BA RX over 400 ms (>= ba_stall_polls=3).
    ap.on_fastpath_stat(&mut med, ba_stat(0, 100, 50));
    sim_step(&mut ap, &mut med, 4 * swifi::mac::timing::FP_RATE_POLL_NS);
    ap.on_fastpath_stat(&mut med, ba_stat(0, 120, 50));
    assert_eq!(ap.fastpath.ba_stall_recoveries, 0, "failed upward ARF probe must not evict fastpath");
    assert_eq!(fp_ops(&med, FP_OP_FLUSH_STA), 0);
    assert_eq!(ap.fastpath.sta_slots[0].as_ref().unwrap().last_rate.ctrl().mcs(), 8);
}
