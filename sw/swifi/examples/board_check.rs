// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Bench-only board check (not shipped): after the bitstream is loaded, open the PL with both
//! links disabled (no RF transmission), print the MMIO snapshot (capability bits, status
//! registers), and do one fast-path `QUERY_STAT` round trip through `ps_dma` when the bitstream
//! advertises the fast path (`phy_status[9]`).
//!
//! usage: board_check <bitstream.bit>
use std::time::{Duration, Instant};
use swifi::abi::{FP_OP_QUERY_STAT, fp_cmd_word0};
use swifi::hw::mmio::{PlControlBank, StandaloneDmaHal};
use swifi::hw::{DataPlane, RadioHal, RfdcDiag, RxEvent};

fn main() -> Result<(), String> {
    let bit = std::env::args().nth(1).unwrap_or_default();
    let ctrl = PlControlBank::open(
        [0x02, 0x53, 0x44, 0x58, 0x01, 0x00],
        false, // link 0 disabled: no TX
        false, // link 1 disabled: no TX
        0,
        false,
        2048,
        4096,
        16.0,
        false,
        false,
        4,
        false,
        false,
        false,
        0,
        false,
        false,
        1,
        "internal".into(),
        bit,
        false, // revision-2 blocks: not touched here
        RfdcDiag::default(),
    )?;
    let mut hal = StandaloneDmaHal::open(ctrl, None, false)?;
    let snap = hal.read_mmio_snapshot();
    println!("{}", serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?);
    // The capability word decides: a build without the fast path (phy_status[9] = 0) gets no
    // fast-path command at all.
    if !hal.has_hw_fastpath() {
        println!("fast path not in this bitstream (phy_status[9] = 0): QUERY_STAT skipped");
        return Ok(());
    }
    hal.send_fastpath_cmd(fp_cmd_word0(FP_OP_QUERY_STAT, 0, false), &[])?;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(2) {
        if let Some(RxEvent::FastpathStat(r)) = hal.poll_rx() {
            println!("QUERY_STAT reply after {} us: {r:?}", t0.elapsed().as_micros());
            return Ok(());
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    Err("no QUERY_STAT reply within 2 s".into())
}
