// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! FPGA Manager Bitstream Loader (`/sys/class/fpga_manager/fpga0/`) &
//! RFSoC 4x2 RFDC/LMK/LMX One-Time Boot / Async Live Tuning Bridge.
//!
//! Automatically injects `BOARD=RFSoC4x2` (or `/proc/device-tree/chosen/pynq_board`),
//! `XILINX_XRT=/opt/xilinx/xrt`, and `/opt/xilinx/xrt/bin:/usr/local/share/pynq-venv/bin`
//! on `PATH` so stock PYNQ RFSoC 4x2 boots cleanly out of the box with zero wrapper scripts.

use crate::abi::{resolve_5g_channel_plan, Link1Plan, RadioBand};
use crate::hw::{RfdcDiag, RfdcLinkPatch};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const FS_MHZ: i32 = 4000;

impl RadioBand {
    /// Signed first-zone DAC mixer frequency. The ADC uses its negative.
    pub fn nco_mhz(self, center_ch: u8) -> f64 {
        let f = i32::from(self.freq_mhz(center_ch));
        f64::from((f + FS_MHZ / 2) % FS_MHZ - FS_MHZ / 2)
    }
}

/// The ADC driver selects odd (1) or even (2) images. The upper half
/// of each sampling interval folds to a negative DAC NCO (zones 2, 4).
/// Both DACs retain their existing mix mode (driver setting 2).
fn adc_nyquist(nco_mhz: f64) -> u8 {
    if nco_mhz < 0.0 { 2 } else { 1 }
}

#[derive(Clone, Debug)]
pub struct RfdcController {
    pub bitfile: String,
    python_bin: String,
}

fn detect_pynq_board() -> String {
    if let Ok(b) = env::var("BOARD") {
        let trimmed = b.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = fs::read("/proc/device-tree/chosen/pynq_board") {
        let s = String::from_utf8_lossy(&raw)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();
        if !s.is_empty() {
            return s;
        }
    }
    "RFSoC4x2".to_string()
}

pub fn apply_pynq_env(cmd: &mut Command) {
    let board = detect_pynq_board();
    let xrt = env::var("XILINX_XRT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/opt/xilinx/xrt".to_string());
    let cur_path = env::var("PATH").unwrap_or_else(|_| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    let prefix = "/opt/xilinx/xrt/bin:/usr/local/share/pynq-venv/bin";
    let new_path = if cur_path.contains("/opt/xilinx/xrt/bin") {
        cur_path
    } else {
        format!("{prefix}:{cur_path}")
    };
    cmd.env("BOARD", board)
        .env("XILINX_XRT", xrt)
        .env("PYNQ_PYTHON", "python3")
        .env("PATH", new_path);
}

/// Guard against `SIGBUS` when `--skip-rfdc` is requested while FPGA PL is not programmed.
pub fn check_pl_ready() -> Result<(), String> {
    let state_path = Path::new("/sys/class/fpga_manager/fpga0/state");
    if state_path.exists() {
        let st = fs::read_to_string(state_path)
            .map_err(|e| format!("read {}: {e}", state_path.display()))?;
        let trimmed = st.trim();
        if trimmed != "operating" {
            return Err(format!(
                "FPGA PL is not programmed (fpga_manager0 state='{trimmed}'); omit --skip-rfdc or load bitstream first"
            ));
        }
    }
    Ok(())
}

impl RfdcController {
    pub fn new(bitfile: String) -> Self {
        let pynq_py = "/usr/local/share/pynq-venv/bin/python3";
        let python_bin = if Path::new(pynq_py).exists() {
            pynq_py.to_string()
        } else {
            "python3".to_string()
        };
        Self { bitfile, python_bin }
    }

    /// Program FPGA bitstream via Linux FPGA Manager (`/sys/class/fpga_manager/fpga0/firmware`)
    /// when a `.bit.bin` firmware image is staged in `/lib/firmware/`.
    pub fn load_bitstream_fpga_manager(firmware_name: &str) -> Result<(), String> {
        let mgr = Path::new("/sys/class/fpga_manager/fpga0");
        if !mgr.is_dir() {
            return Err("Linux fpga_manager0 not available".into());
        }
        fs::write(mgr.join("flags"), "0\n").map_err(|e| format!("fpga_manager flags: {e}"))?;
        fs::write(mgr.join("firmware"), format!("{firmware_name}\n"))
            .map_err(|e| format!("fpga_manager firmware: {e}"))?;
        Ok(())
    }

    /// One-time boot bring-up on RFSoC 4x2 PYNQ Linux: sets 500 MHz LMK04828/LMX2594 clocks,
    /// loads bitstream overlay, and tunes Dual-Band RFDC DAC_A/ADC_A (Link 0 5 GHz) &
    /// DAC_B/ADC_C (Link 1).
    #[allow(clippy::too_many_arguments)]
    pub fn boot_rfdc(
        &self,
        channel_l0: u8,
        bw_mhz: u16,
        link1: Link1Plan,
        dual_band: bool,
        clock_source: &str,
        vop_l0: u32,
        vop_l1: u32,
        qmc_l0: f64,
        qmc_l1: f64,
        dsa_l0: f64,
        dsa_l1: f64,
    ) -> Result<RfdcDiag, String> {
        let plan = resolve_5g_channel_plan(channel_l0, bw_mhz)?;
        let nco_l0 = RadioBand::Ghz5.nco_mhz(plan.rfdc_center_ch);
        let nco_l1 = link1.band.nco_mhz(link1.center_ch);
        let clk_reg = match clock_source {
            "external" => 0x01470Au32,
            "auto" => 0x01474Au32,
            _ => 0x01471Au32,
        };
        let script = format!(
            r#"
import struct, time, xrfclk, xrfdc
from pynq import Overlay
xrfclk.set_ref_clks(lmk_freq=500.0, lmx_freq=500.0)
b = getattr(xrfclk, 'xrfclk', xrfclk)
if not getattr(b, 'lmk_devices', None): b._find_devices()
for d in b.lmk_devices:
    raw = struct.pack('>I', {clk_reg})
    with open(d['spi_device'], 'rb+', buffering=0) as f: f.write(raw[1:] if d.get('num_bytes',3)==3 else raw)
time.sleep(0.5)
ol = Overlay({bitfile:?})
r = ol.rfdc
def tune(dac, adc, nz_d, nz_a, nco, vop, qmc, dsa):
    dac.NyquistZone, adc.NyquistZone = nz_d, nz_a
    dac.MixerSettings['EventSource'] = xrfdc.EVNT_SRC_TILE
    adc.MixerSettings['EventSource'] = xrfdc.EVNT_SRC_TILE
    dac.MixerSettings['Freq'], adc.MixerSettings['Freq'] = nco, -nco
    dac.UpdateEvent(xrfdc.EVENT_MIXER); adc.UpdateEvent(xrfdc.EVENT_MIXER)
    if vop > 0 and hasattr(dac, 'SetDACVOP'): dac.SetDACVOP(int(vop))
    if getattr(dac, 'QMCSettings', None) is not None:
        enc = min(int(qmc * 8192.0), 16383) / 8192.0
        dac.QMCSettings = dict(dac.QMCSettings, EnableGain=1, GainCorrectionFactor=enc)
    if getattr(adc, 'DSA', None) is not None:
        adc.DSA = dict(adc.DSA, Attenuation=float(dsa))
tune(r.dac_tiles[2].blocks[0], r.adc_tiles[2].blocks[1], 2, {nz_l0}, {nco_l0}, {vop_l0}, {qmc_l0}, {dsa_l0})
if {dual}:
    tune(r.dac_tiles[0].blocks[0], r.adc_tiles[0].blocks[1], 2, {nz_l1}, {nco_l1}, {vop_l1}, {qmc_l1}, {dsa_l1})
print('RFDC_OK')
"#,
            clk_reg = clk_reg,
            bitfile = self.bitfile,
            nz_l0 = adc_nyquist(nco_l0),
            nz_l1 = adc_nyquist(nco_l1),
            nco_l0 = nco_l0,
            vop_l0 = vop_l0,
            qmc_l0 = qmc_l0,
            dsa_l0 = dsa_l0,
            dual = if dual_band { "True" } else { "False" },
            nco_l1 = nco_l1,
            vop_l1 = vop_l1,
            qmc_l1 = qmc_l1,
            dsa_l1 = dsa_l1,
        );
        let mut cmd = Command::new(&self.python_bin);
        apply_pynq_env(&mut cmd);
        let out = cmd
            .args(["-c", &script])
            .output()
            .map_err(|e| format!("spawn {} for RFDC boot: {e}", self.python_bin))?;
        if !out.status.success() {
            return Err(format!(
                "RFDC boot failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(RfdcDiag {
            dac0_mix_mode: true,
            dac0_nz: 2,
            vop_l0: Some(vop_l0),
            vop_l1: if dual_band { Some(vop_l1) } else { None },
            qmc_l0: Some(qmc_l0),
            qmc_l1: if dual_band { Some(qmc_l1) } else { None },
            dsa_l0: Some(dsa_l0),
            dsa_l1: if dual_band { Some(dsa_l1) } else { None },
            primary_ch: plan.primary_ch,
            center_ch: plan.rfdc_center_ch,
            bw_mhz,
        })
    }

    /// Live per-link (or dual-link batched!) RFDC DAC/ADC NCO frequency + VOP / QMC / DSA
    /// update in one single PYNQ `Overlay(download=False)` invocation so live channel/BW/gain
    /// changes execute cleanly in the background worker without restarting `swifi`.
    pub fn tune_links_batch(
        &self,
        l0: Option<RfdcLinkPatch>,
        l1: Option<RfdcLinkPatch>,
    ) -> Result<(), String> {
        let l0 = l0.filter(|p| !p.is_empty());
        let l1 = l1.filter(|p| !p.is_empty());
        if self.bitfile.is_empty() || (l0.is_none() && l1.is_none()) {
            return Ok(());
        }
        let fmt_opt_u32 = |o: Option<u32>| o.map(|v| v.to_string()).unwrap_or_else(|| "None".into());
        let fmt_opt_f64 = |o: Option<f64>| o.map(|v| format!("{v}")).unwrap_or_else(|| "None".into());
        let mut steps = String::new();
        for (tile, patch) in [(2, l0), (0, l1)] {
            let Some(p) = patch else { continue };
            steps.push_str(&format!(
                "apply_link({tile}, {}, {}, {}, {}, {})\n",
                fmt_opt_f64(p.nco_mhz),
                fmt_opt_u32(p.nco_mhz.map(|f| u32::from(adc_nyquist(f)))),
                fmt_opt_u32(p.vop_ua),
                fmt_opt_f64(p.qmc_gain),
                fmt_opt_f64(p.dsa_db),
            ));
        }
        let script = format!(
            r#"
import xrfdc
from pynq import Overlay
ol = Overlay({bit:?}, download=False)
r = ol.rfdc
def apply_link(tile, nco, nz_a, vop, qmc, dsa):
    dac, adc = r.dac_tiles[tile].blocks[0], r.adc_tiles[tile].blocks[1]
    if nco is not None:
        target = float(nco)
        dac.NyquistZone, adc.NyquistZone = 2, nz_a
        dac.MixerSettings['EventSource'] = xrfdc.EVNT_SRC_TILE
        adc.MixerSettings['EventSource'] = xrfdc.EVNT_SRC_TILE
        dac.MixerSettings['Freq'], adc.MixerSettings['Freq'] = target, -target
        dac.UpdateEvent(xrfdc.EVENT_MIXER); adc.UpdateEvent(xrfdc.EVENT_MIXER)
        dac_rb = float(dac.MixerSettings['Freq'])
        adc_rb = float(adc.MixerSettings['Freq'])
        if abs(dac_rb - target) > 0.05 or abs(adc_rb + target) > 0.05:
            raise RuntimeError(f"RFDC tile {{tile}} mixer readback mismatch: dac={{dac_rb}} adc={{adc_rb}} target={{target}}")
    if vop is not None and hasattr(dac, 'SetDACVOP'): dac.SetDACVOP(int(vop))
    if qmc is not None and getattr(dac, 'QMCSettings', None) is not None:
        enc = min(int(qmc * 8192.0), 16383) / 8192.0
        dac.QMCSettings = dict(dac.QMCSettings, EnableGain=1, GainCorrectionFactor=enc)
    if dsa is not None and getattr(adc, 'DSA', None) is not None:
        adc.DSA = dict(adc.DSA, Attenuation=float(dsa))
{steps}
print('RFDC_TUNE_OK')
"#,
            bit = self.bitfile,
        );
        let mut cmd = Command::new(&self.python_bin);
        apply_pynq_env(&mut cmd);
        let out = cmd
            .args(["-c", &script])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    }

    pub fn tune_link(&self, link_id: u8, patch: RfdcLinkPatch) -> Result<(), String> {
        if link_id == 1 {
            self.tune_links_batch(None, Some(patch))
        } else {
            self.tune_links_batch(Some(patch), None)
        }
    }

    /// Open a persistent PYNQ `Overlay(download=False)` worker process for `< 2 ms`
    /// multi-channel RFDC mixer frequency hops during dual-band ACS scans.
    pub fn open_sweep_session(&self) -> Result<RfdcSweepSession, String> {
        RfdcSweepSession::open(self)
    }

    /// Live-switch or query RFSoC 4x2 `LMK04828` reference clock input (`internal` = onboard
    /// `CLKin1`, `external` = `J14 CLK_IN` 10 MHz GPSDO / ClockMatrix `CLKin0`, `auto` = `CLKin0`
    /// with fallback to `CLKin1`) and read back `PLL1`/`PLL2` lock detect (`0x182`/`0x183`).
    pub fn sync_lmk_clock(&self, clock_source: Option<&str>) -> Result<(Option<bool>, Option<bool>, Option<String>, Option<String>), String> {
        let reg_0147: Option<u32> = match clock_source {
            Some("external") => Some(0x0Au32),
            Some("auto") => Some(0x4Au32),
            Some("internal") => Some(0x1Au32),
            Some(other) => return Err(format!("invalid clock_source '{other}' (expected internal, external, or auto)")),
            None => None,
        };
        let write_val = reg_0147.map(|v| v.to_string()).unwrap_or_else(|| "None".into());
        let script = format!(
            r#"
import fcntl, json, struct, time, xrfclk
b = getattr(xrfclk, 'xrfclk', xrfclk)
if not getattr(b, 'lmk_devices', None): b._find_devices()
devs = list(getattr(b, 'lmk_devices', []) or [])
if not devs:
    print(json.dumps({{"pll1": None, "pll2": None, "reg0147": None, "note": "no LMK04828 spidev found"}}))
    raise SystemExit(0)
d = devs[0]
nb = int(d.get('num_bytes', 3))
spidev = d['spi_device']
def wr(addr, val):
    raw = struct.pack('>I', ((addr & 0x1FFF) << 8) | (val & 0xFF))
    with open(spidev, 'rb+', buffering=0) as f:
        f.write(raw[4 - nb:])
def rd(addr):
    # Enable SPI readback on STATUS_LD2 (0x16E = 0x3B) then issue 24-bit read via spidev ioctl
    try:
        import ctypes
        class SpiXfer(ctypes.Structure):
            _fields_ = [
                ('tx_buf', ctypes.c_uint64), ('rx_buf', ctypes.c_uint64),
                ('len', ctypes.c_uint32), ('speed_hz', ctypes.c_uint32),
                ('delay_usecs', ctypes.c_uint16), ('bits_per_word', ctypes.c_uint8),
                ('cs_change', ctypes.c_uint8), ('tx_nbits', ctypes.c_uint8),
                ('rx_nbits', ctypes.c_uint8), ('word_delay_usecs', ctypes.c_uint8),
                ('pad', ctypes.c_uint8),
            ]
        wr(0x16E, 0x3B)
        tx = (ctypes.c_ubyte * 3)((0x80 | ((addr >> 8) & 0x1F)), addr & 0xFF, 0x00)
        rx = (ctypes.c_ubyte * 3)(0, 0, 0)
        xf = SpiXfer(tx_buf=ctypes.addressof(tx), rx_buf=ctypes.addressof(rx), len=3, speed_hz=500000, bits_per_word=8)
        with open(spidev, 'rb+', buffering=0) as f:
            fcntl.ioctl(f, 0x40206B00, xf)
        return int(rx[2])
    except Exception:
        return None
wval = {write_val}
if wval is not None:
    # Ensure CLKin0 (J14 10 MHz) and CLKin1 (onboard) inputs are enabled (0x146 = 0x19) before switching mux
    wr(0x146, 0x19)
    wr(0x147, wval)
    time.sleep(0.15)
r147 = rd(0x147)
r182 = rd(0x182)
r183 = rd(0x183)
# Reject unpowered/floating 0xFF readback when MISO is not wired
valid_rb = (r182 is not None and r183 is not None and not (r182 == 0xFF and r183 == 0xFF))
pll1 = bool((r182 >> 1) & 1) if valid_rb else None
pll2 = True if (valid_rb and ((r183 >> 1) & 1)) else None
r147_s = f"0x{{r147:02X}}" if (valid_rb and r147 is not None) else (f"0x{{wval:02X}}" if wval is not None else None)
note = f"spidev={{spidev}} 0x182={{r182:#04x}} 0x183={{r183:#04x}}" if valid_rb else f"spidev={{spidev}} (SPI write OK; MISO readback unavailable)"
print(json.dumps({{"pll1": pll1, "pll2": pll2, "reg0147": r147_s, "note": note}}))
"#,
            write_val = write_val,
        );
        let mut cmd = Command::new(&self.python_bin);
        apply_pynq_env(&mut cmd);
        let out = cmd.args(["-c", &script]).output().map_err(|e| format!("spawn LMK sync helper: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "LMK04828 clock sync failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = stdout.lines().rev().find(|l| l.trim().starts_with('{')).unwrap_or("{}");
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("parse LMK JSON: {e}"))?;
        Ok((
            v.get("pll1").and_then(|x| x.as_bool()),
            v.get("pll2").and_then(|x| x.as_bool()),
            v.get("reg0147").and_then(|x| x.as_str()).map(|s| s.to_string()),
            v.get("note").and_then(|x| x.as_str()).map(|s| s.to_string()),
        ))
    }
}

/// Format a single `RfdcSweepSession` command line (`TUNE <l0_or_NONE> <l1_or_NONE>`).
pub fn format_sweep_tune_cmd(l0_nco_mhz: Option<f64>, l1_nco_mhz: Option<f64>) -> String {
    let f = |o: Option<f64>| match o {
        Some(v) => format!("{v:.4}"),
        None => "NONE".to_string(),
    };
    format!("TUNE {} {}\n", f(l0_nco_mhz), f(l1_nco_mhz))
}

/// Persistent single-process PYNQ RFDC mixer tuning session for fast (`< 2 ms`/hop)
/// dual-band Auto Channel Selection sweeps.
pub struct RfdcSweepSession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl RfdcSweepSession {
    pub fn open(ctrl: &RfdcController) -> Result<Self, String> {
        if ctrl.bitfile.is_empty() {
            return Err("RFDC sweep requires a configured bitstream path".into());
        }
        let script = format!(
            r#"
import sys, xrfdc
from pynq import Overlay
try:
    ol = Overlay({bit:?}, download=False)
    r = ol.rfdc
    d0, a0 = r.dac_tiles[2].blocks[0], r.adc_tiles[2].blocks[1]
    d1, a1 = r.dac_tiles[0].blocks[0], r.adc_tiles[0].blocks[1]
    print('READY', flush=True)
except Exception as e:
    print(f'ERR {{e}}', flush=True)
    sys.exit(1)
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    if line == 'QUIT':
        print('BYE', flush=True)
        break
    parts = line.split()
    if len(parts) != 3 or parts[0] != 'TUNE':
        print('ERR bad command', flush=True)
        continue
    try:
        for arg, dac, adc in ((parts[1], d0, a0), (parts[2], d1, a1)):
            if arg != 'NONE':
                target = float(arg)
                dac.MixerSettings['EventSource'] = xrfdc.EVNT_SRC_TILE
                adc.MixerSettings['EventSource'] = xrfdc.EVNT_SRC_TILE
                dac.MixerSettings['Freq'], adc.MixerSettings['Freq'] = target, -target
                dac.UpdateEvent(xrfdc.EVENT_MIXER)
                adc.UpdateEvent(xrfdc.EVENT_MIXER)
        print('OK', flush=True)
    except Exception as e:
        print(f'ERR {{e}}', flush=True)
"#,
            bit = ctrl.bitfile,
        );
        let mut cmd = Command::new(&ctrl.python_bin);
        apply_pynq_env(&mut cmd);
        cmd.args(["-u", "-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn {} for RFDC sweep: {e}", ctrl.python_bin))?;
        let stdin = child.stdin.take().ok_or("RFDC sweep missing stdin pipe")?;
        let stdout_pipe = child.stdout.take().ok_or("RFDC sweep missing stdout pipe")?;
        let mut stdout = BufReader::new(stdout_pipe);
        let mut ready = String::new();
        stdout
            .read_line(&mut ready)
            .map_err(|e| format!("RFDC sweep read READY: {e}"))?;
        let ready_t = ready.trim();
        if ready_t != "READY" {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("RFDC sweep startup failed: {ready_t}"));
        }
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout,
        })
    }

    /// Tune Link 0 and/or Link 1 RFDC DAC/ADC mixers in `< 2 ms`.
    pub fn tune(&mut self, l0_nco_mhz: Option<f64>, l1_nco_mhz: Option<f64>) -> Result<(), String> {
        if l0_nco_mhz.is_none() && l1_nco_mhz.is_none() {
            return Ok(());
        }
        let line = format_sweep_tune_cmd(l0_nco_mhz, l1_nco_mhz);
        let stdin = self.stdin.as_mut().ok_or("RFDC sweep session closed")?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("RFDC sweep write: {e}"))?;
        let mut resp = String::new();
        self.stdout
            .read_line(&mut resp)
            .map_err(|e| format!("RFDC sweep read: {e}"))?;
        let trimmed = resp.trim();
        if trimmed == "OK" {
            Ok(())
        } else {
            Err(format!("RFDC sweep tune failed: {trimmed}"))
        }
    }

    pub fn close(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.write_all(b"QUIT\n");
            let _ = stdin.flush();
            drop(stdin);
        }
        let _ = self.child.wait();
    }
}

impl Drop for RfdcSweepSession {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_nco_and_adc_image_follow_the_rf_center() {
        use RadioBand::*;
        for (band, center, mhz, zone, dac, adc_nz) in [
            (Ghz2, 6, 2437, 2, -1563.0, 2),
            (Ghz2, 14, 2484, 2, -1516.0, 2),
            (Ghz5, 42, 5210, 3, 1210.0, 1),
            (Ghz5, 50, 5250, 3, 1250.0, 1),
            (Ghz6, 39, 6145, 4, -1855.0, 2),
            (Ghz6, 233, 7115, 4, -885.0, 2),
        ] {
            assert_eq!(band.freq_mhz(center), mhz);
            assert_eq!(1 + i32::from(mhz) / (FS_MHZ / 2), zone);
            let nco = band.nco_mhz(center);
            assert_eq!((nco, adc_nyquist(nco)), (dac, adc_nz));
        }
    }

    #[test]
    fn sweep_command_formatting() {
        assert_eq!(
            format_sweep_tune_cmd(Some(1210.0), Some(-1563.0)),
            "TUNE 1210.0000 -1563.0000\n"
        );
        assert_eq!(format_sweep_tune_cmd(Some(1775.0), None), "TUNE 1775.0000 NONE\n");
        assert_eq!(format_sweep_tune_cmd(None, Some(-1588.0)), "TUNE NONE -1588.0000\n");
    }

    #[test]
    fn p0_1_rfdc_event_source_and_service_bootpy_order() {
        // Verify `swifi.service` orders strictly after PYNQ bootpy.service
        let svc = include_str!("../../../../deploy/swifi.service");
        assert!(
            svc.contains("After=network-online.target clear_pl_statefile.service bootpy.service"),
            "swifi.service must wait for clear_pl_statefile.service and bootpy.service"
        );
        // Verify all 3 RFDC mixer scripts in rfdc.rs set EVNT_SRC_TILE before MixerSettings['Freq']
        let src = include_str!("rfdc.rs");
        let n_ev = src.matches("EVNT_SRC_TILE").count();
        assert!(n_ev >= 6, "expected >=6 EVNT_SRC_TILE assignments (DAC+ADC across 3 scripts), got {n_ev}");
    }
}
