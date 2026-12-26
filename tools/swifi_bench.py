#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 SWiFi Contributors @ UCSD
"""SWiFi Formal OTA Benchmark Suite (Multi-Location / Multi-Channel).

Production-grade, zero-third-party-dependency Python 3 harness for reproducible
SWiFi Wi-Fi 7/8 over-the-air benchmarking across physical locations, distances,
and RF channels without throughput perturbation or script artifacts.

Key architectural guarantees:
  1. Warm-up & Steady-State Guard: pre-warm burst after any radio/MCS/BW change
     plus iperf3 `-O <warmup_sec>` omit window so second 0 is always steady-state.
  2. Unidirectional MLO Doze Guard: lightweight AC_VO (`-Q 0xc0`, TID 6) 5-10 Hz
     keepalive prevents Qualcomm WCN7851 PM=1 Link 0 Doze during unidirectional
     UDP MLO tests without flushing TID 0 PL Data Plane; all Doze anomalies are
     still measured and flagged honestly.
  3. Explicit ARF Modes: cleanly separates `arf_cap12` (`max_eht_mcs=12`) from
     `arf_uncapped` (`max_eht_mcs=13`) and fixed MCS runs.
  4. Zero-Perturbation Telemetry + Overhead Self-Test: default `--telemetry boundary`
     reads REST/MMIO/ISAC/CPU strictly before and after each window (0% overhead);
     built-in `--check-telemetry-overhead` runs matched A/B tests to prove < 0.5% delta.
  5. Strict Credential Hygiene: passphrases are never hardcoded, printed, or
     written to JSON/CSV/Markdown/logs.
"""
from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime as dt
import io
import json
import math
import os
import re
import shlex
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Constants: IEEE 802.11be 1-SS PHY Table & Channels
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "1.0.0"

# Data subcarriers N_SD for IEEE 802.11be EHT-MU
N_SD: Dict[int, int] = {20: 234, 40: 468, 80: 980, 160: 1960, 320: 3920}

# Bits per subcarrier * code rate (N_BPSCS * R) for EHT MCS 0..13
BPSCS_R: Dict[int, float] = {
    0: 0.5,
    1: 1.0,
    2: 1.5,
    3: 2.0,
    4: 3.0,
    5: 4.0,
    6: 4.5,
    7: 5.0,
    8: 6.0,
    9: 20.0 / 3.0,
    10: 7.5,
    11: 25.0 / 3.0,
    12: 9.0,
    13: 10.0,
}

# Symbol duration T_sym (us) by GI index: 0/3 -> 0.8 us, 1 -> 1.6 us, 2 -> 3.2 us
GI_TSYM_US: Dict[int, float] = {0: 13.6, 1: 14.4, 2: 16.0, 3: 13.6}

VALID_5G_CHANNELS = frozenset({
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128,
    132, 136, 140, 144, 149, 153, 157, 161, 165,
})
VALID_2G4_CHANNELS = frozenset(range(1, 14))
VALID_ENVIRONMENTS = ("los", "nlos", "outdoor", "chamber")
VALID_SUITES = ("quick", "location", "full")
VALID_TELEMETRY_MODES = ("boundary", "none")

# AC_VO (DSCP CS6 / TOS 0xc0 -> WMM TID 6) isolates control/RTT/keepalive from PL Data Plane TID 0
AC_VO_TOS = "0xc0"

CSV_COLUMNS: List[str] = [
    "location", "distance_m", "environment", "channel", "l1_channel",
    "stage", "tag", "proto", "direction", "streams", "bw_mhz", "sec",
    "arf_mode", "max_eht_mcs", "forced_mcs", "active_mcs", "cur_l0_mcs", "cur_l1_mcs",
    "mbps", "peak_1s_mbps", "first_sec_ratio", "phy_mbps", "mac_eff_pct",
    "loss_pct", "jitter_ms", "tcp_retr",
    "fp_mpdu", "fp_retx_pct", "fp_bato_pct", "rssi_l0_dbm", "rssi_l1_dbm",
    "tx_l0", "tx_l1", "l1_hw_acks", "l1_enabled", "ba_links",
    "l0_sleep_events", "mlo_doze_flagged", "mlo_doze_reason",
    "dma_err", "mic_fail", "rx_replay", "ba_stalls",
    "sys_cpu_pct", "swifi_cpu_pct", "err",
]

COMPARE_COLUMNS: List[str] = [
    "run_id", "location", "distance_m", "environment", "channel", "l1_channel",
    "rssi_l0_dbm", "peak_udp_dl_mbps", "peak_udp_mcs", "peak_udp_retx_pct",
    "arf_cap12_udp_mbps", "tcp_dl_p1_mbps", "tcp_dl_p4_mbps", "udp_ul_mbps",
    "mlo_tcp_p4_mbps", "idle_rtt_p50_ms", "idle_rtt_p99_ms",
    "load_rtt_p50_ms", "load_rtt_p99_ms",
    "cir_snr_db", "delay_spread_ns", "health_errors", "doze_flags",
]


# ---------------------------------------------------------------------------
# Pure Math, PHY Rate, Redaction, Telemetry & Anomaly Analysis Helpers
# ---------------------------------------------------------------------------

def max_legal_5g_bw(channel: int) -> int:
    """Return max standard 802.11be 5 GHz channel width (MHz) for primary channel."""
    if channel not in VALID_5G_CHANNELS:
        raise ValueError(f"Unsupported 5 GHz channel: {channel}")
    if channel in range(36, 65) or channel in range(100, 129):
        return 160
    if channel == 165:
        return 20
    return 80


def phy_rate_mbps(bw_mhz: int, mcs: int, gi_idx: int = 0, nss: int = 1) -> Optional[float]:
    """Exact IEEE 802.11be EHT PHY rate in Mbps."""
    if bw_mhz not in N_SD or mcs not in BPSCS_R or gi_idx not in GI_TSYM_US or nss < 1:
        return None
    return round(N_SD[bw_mhz] * BPSCS_R[mcs] * nss / GI_TSYM_US[gi_idx], 2)


def mac_efficiency_pct(
    goodput_mbps: Optional[float],
    bw_mhz: int,
    mcs: Optional[int],
    gi_idx: int = 0,
    nss: int = 1,
) -> Optional[float]:
    """Compute MAC/PHY efficiency (%) against exact IEEE 802.11be PHY rate."""
    if goodput_mbps is None or mcs is None:
        return None
    pr = phy_rate_mbps(bw_mhz, mcs, gi_idx=gi_idx, nss=nss)
    if not pr or pr <= 0:
        return None
    return round(100.0 * goodput_mbps / pr, 2)


def sanitize_tag(raw: str) -> str:
    """Sanitize a location tag for safe directory naming."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw.strip())
    return cleaned.strip("._-") or "location"


def percentile(sorted_vals: Sequence[float], p: float) -> Optional[float]:
    """Linear-interpolated percentile matching numpy/Wave G report convention."""
    if not sorted_vals:
        return None
    if p <= 0:
        return round(float(sorted_vals[0]), 3)
    if p >= 100:
        return round(float(sorted_vals[-1]), 3)
    idx = (len(sorted_vals) - 1) * p / 100.0
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(float(sorted_vals[lo]), 3)
    return round(float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)), 3)


def compute_rtt_stats(
    samples_ms: Sequence[float],
    tx: Optional[int] = None,
    rx: Optional[int] = None,
    target: str = "",
    tos: Optional[str] = None,
    bg_mbps: Optional[float] = None,
) -> Dict[str, Any]:
    """Compute RTT CDF percentiles, mean/stdev, mean IPDV jitter, and packet loss."""
    vals = [float(x) for x in samples_ms]
    rx_cnt = len(vals) if rx is None else int(rx)
    tx_cnt = max(rx_cnt, int(tx)) if tx is not None else rx_cnt
    loss_pct = round(100.0 * max(0, tx_cnt - rx_cnt) / max(1, tx_cnt), 2) if tx_cnt else 0.0
    sr = sorted(vals)
    jitter_ms = None
    if len(vals) > 1:
        diffs = [abs(vals[i] - vals[i - 1]) for i in range(1, len(vals))]
        jitter_ms = round(statistics.mean(diffs), 3)
    return {
        "target": target,
        "tos": tos,
        "bg_mbps": bg_mbps,
        "tx": tx_cnt,
        "rx": rx_cnt,
        "loss_pct": loss_pct,
        "min_ms": round(sr[0], 3) if sr else None,
        "p50_ms": percentile(sr, 50),
        "p90_ms": percentile(sr, 90),
        "p95_ms": percentile(sr, 95),
        "p99_ms": percentile(sr, 99),
        "max_ms": round(sr[-1], 3) if sr else None,
        "mean_ms": round(statistics.mean(sr), 3) if sr else None,
        "stdev_ms": round(statistics.stdev(sr), 3) if len(sr) > 1 else None,
        "jitter_ms": jitter_ms,
        "samples_ms": [round(x, 3) for x in vals],
    }


def detect_cold_start_dip(intervals: Optional[Sequence[float]], threshold: float = 0.85) -> Tuple[Optional[float], bool]:
    """Check whether interval 0 exhibits a cold-start dip vs steady-state median."""
    if not intervals or len(intervals) < 2:
        return None, False
    tail = [float(x) for x in intervals[1:] if x is not None]
    if not tail:
        return None, False
    med = statistics.median(tail)
    if med <= 0:
        return None, False
    ratio = round(float(intervals[0]) / med, 3)
    return ratio, (ratio < threshold)


def compute_isac_summary(
    snap: Dict[str, Any],
    frames_before: Optional[int] = None,
    dt_s: Optional[float] = None,
) -> Dict[str, Any]:
    """Derive concise ISAC/CSI/CIR/Doppler/CCA metrics from API snapshot."""
    state = snap.get("state") or {}
    cir = snap.get("cir") or {}
    doppler = snap.get("doppler") or {}
    csi_wrap = snap.get("csi_latest") or {}
    csi = csi_wrap.get("csi") if isinstance(csi_wrap.get("csi"), dict) else csi_wrap
    phy_stats = snap.get("phy_stats") or {}

    total_frames = int(state.get("frames_processed") or state.get("total_frames") or 0)
    window_frames = (total_frames - frames_before) if frames_before is not None else None
    rate_hz = round(window_frames / dt_s, 1) if (window_frames is not None and dt_s and dt_s > 0) else None

    n_tones = csi.get("n_tones") or csi.get("num_tones")
    if n_tones is None:
        for key in ("mag_db", "re", "im", "phase_rad"):
            if isinstance(csi.get(key), list):
                n_tones = len(csi[key])
                break

    mag_db = csi.get("mag_db") if isinstance(csi.get("mag_db"), list) else []
    csi_mean_mag_db = round(statistics.mean(mag_db), 2) if mag_db else (
        ((state.get("links") or {}).get("link0") or {}).get("mean_mag_db")
    )

    cir_power = cir.get("power_db") if isinstance(cir.get("power_db"), list) else []
    cir_peak_db = round(max(cir_power), 2) if cir_power else None
    cir_median_db = round(statistics.median(cir_power), 2) if cir_power else None
    cir_min_db = round(min(cir_power), 2) if cir_power else None
    # Dynamic range / peak-to-median CIR SNR (dB)
    cir_snr_db = round(cir_peak_db - cir_median_db, 2) if (cir_peak_db is not None and cir_median_db is not None) else None
    cir_dyn_range_db = round(cir_peak_db - cir_min_db, 2) if (cir_peak_db is not None and cir_min_db is not None) else None

    subchs = ((phy_stats.get("idle") or {}).get("subchannels") or [])
    idle_energies = [float(sc.get("energy", 0)) for sc in subchs if isinstance(sc, dict)]
    idle_energy_mean = round(statistics.mean(idle_energies), 2) if idle_energies else None
    idle_energy_max = round(max(idle_energies), 2) if idle_energies else None

    return {
        "total_frames": total_frames,
        "window_frames": window_frames,
        "window_s": round(dt_s, 2) if dt_s is not None else None,
        "measured_rate_hz": rate_hz,
        "n_subcarriers": n_tones,
        "csi_fmt": csi.get("fmt_name"),
        "csi_bw_mhz": csi.get("bw_mhz"),
        "csi_cfo_hz": csi.get("cfo_hz"),
        "csi_mean_mag_db": csi_mean_mag_db,
        "cir_peak_db": cir_peak_db,
        "cir_median_db": cir_median_db,
        "cir_snr_db": cir_snr_db,
        "cir_dyn_range_db": cir_dyn_range_db,
        "dominant_delay_ns": cir.get("peak_delay_ns") if cir.get("peak_delay_ns") is not None else state.get("dominant_delay_ns"),
        "delay_spread_ns": cir.get("delay_spread_ns") if cir.get("delay_spread_ns") is not None else state.get("delay_spread_ns"),
        "doppler_hz": doppler.get("dominant_hz") if doppler.get("dominant_hz") is not None else state.get("doppler_hz"),
        "doppler_fs_hz": doppler.get("fs_hz"),
        "presence": state.get("presence"),
        "motion_score": state.get("motion_score"),
        "blockage_risk": state.get("blockage_risk"),
        "cca_idle_energy_mean": idle_energy_mean,
        "cca_idle_energy_max": idle_energy_max,
    }


def _active_fp_slot(status: Dict[str, Any]) -> Dict[str, Any]:
    fp = status.get("fastpath") or {}
    slots = [x for x in (fp.get("slots") or []) if not x.get("flushing")]
    return slots[0] if slots else {}


def _safe_diff(a: Any, b: Any, mask: Optional[int] = None) -> int:
    try:
        av, bv = int(a or 0), int(b or 0)
    except (TypeError, ValueError):
        return 0
    if mask is not None:
        return (av - bv) & mask
    return max(0, av - bv)


def compute_telemetry_delta(
    before_status: Dict[str, Any],
    after_status: Dict[str, Any],
    before_mmio: Dict[str, Any],
    after_mmio: Dict[str, Any],
    after_stations: Dict[str, Any],
    before_cpu: Optional[Dict[str, int]] = None,
    after_cpu: Optional[Dict[str, int]] = None,
    sleep_log_events: int = 0,
) -> Dict[str, Any]:
    """Compute exact before/after boundary telemetry deltas."""
    b_stats = before_status.get("stats") or {}
    a_stats = after_status.get("stats") or {}
    b_fp = before_status.get("fastpath") or {}
    a_fp = after_status.get("fastpath") or {}

    bs = _active_fp_slot(before_status)
    aslot = _active_fp_slot(after_status)
    btr = bs.get("traffic") or {}
    atr = aslot.get("traffic") or {}
    same_gen = bool(
        aslot and bs
        and aslot.get("generation") == bs.get("generation")
        and int(atr.get("samples", 0)) >= int(btr.get("samples", 0))
    )
    if same_gen:
        da = _safe_diff(atr.get("dl_ampdus"), btr.get("dl_ampdus"))
        dp = _safe_diff(atr.get("dl_new_mpdus"), btr.get("dl_new_mpdus"))
        dr = _safe_diff(atr.get("dl_retry_marks"), btr.get("dl_retry_marks"))
        dto = _safe_diff(atr.get("dl_ba_timeouts"), btr.get("dl_ba_timeouts"))
        dbrx = _safe_diff(atr.get("dl_ba_rx"), btr.get("dl_ba_rx"))
    else:
        da = int(atr.get("dl_ampdus") or 0)
        dp = int(atr.get("dl_new_mpdus") or 0)
        dr = int(atr.get("dl_retry_marks") or 0)
        dto = int(atr.get("dl_ba_timeouts") or 0)
        dbrx = int(atr.get("dl_ba_rx") or 0)

    g_da = _safe_diff(a_fp.get("dl_ampdu_tx_cnt"), b_fp.get("dl_ampdu_tx_cnt"))
    g_pkts = _safe_diff(a_fp.get("dl_offload_pkts"), b_fp.get("dl_offload_pkts"))
    mpdu = round(dp / da, 1) if da else (round(g_pkts / g_da, 1) if g_da else None)
    retx_pct = round(100.0 * dr / max(1, dp + dr), 2) if (dp + dr) else None
    bato_pct = round(100.0 * dto / (dto + dbrx), 2) if (dto + dbrx) else None

    sta0 = ((after_stations.get("stations") or [{}])[0]) if isinstance(after_stations, dict) else {}
    cur_rate = sta0.get("current_rate") or {}
    rssi_map = sta0.get("rssi_dbm") or {}
    sta_sleeping = bool(sta0.get("sleeping", False))

    d_ps_buffered = _safe_diff(a_stats.get("ps_buffered"), b_stats.get("ps_buffered"))
    b_ni = b_fp.get("not_installed") or {}
    a_ni = a_fp.get("not_installed") or {}
    d_station_ineligible = _safe_diff(a_ni.get("station_ineligible"), b_ni.get("station_ineligible"))

    # Count Link 0 / STA sleep events honestly from logs + PS buffering + station sleeping flag
    l0_sleep_events = int(sleep_log_events)
    if l0_sleep_events == 0:
        if d_ps_buffered > 0:
            l0_sleep_events += 1
        if sta_sleeping:
            l0_sleep_events += 1

    sys_cpu = sw_cpu = None
    if before_cpu and after_cpu and after_cpu.get("tot", 0) > before_cpu.get("tot", 0):
        dt_cpu = after_cpu["tot"] - before_cpu["tot"]
        sys_cpu = round(100.0 * (1.0 - (after_cpu["idle"] - before_cpu["idle"]) / dt_cpu), 1)
        sw_cpu = round(400.0 * (after_cpu["swifi"] - before_cpu["swifi"]) / dt_cpu, 1)

    b_eth = before_mmio.get("eth_csr") or {}
    a_eth = after_mmio.get("eth_csr") or {}
    b_mlo = before_mmio.get("mlo_status_decoded") or {}
    a_mlo = after_mmio.get("mlo_status_decoded") or {}
    a_rfdc = after_mmio.get("rfdc") or {}

    return {
        "fp_mcs": aslot.get("mcs"),
        "fp_gi": aslot.get("gi_idx"),
        "fp_agg": aslot.get("max_agg_bytes"),
        "fp_da": da or g_da,
        "fp_mpdu": mpdu,
        "fp_retx_pct": retx_pct,
        "fp_bato_pct": bato_pct,
        "l1_enabled": aslot.get("link1_en"),
        "ba_links": (aslot.get("stats") or {}).get("ba_links"),
        "cur_l0_mcs": (cur_rate.get("0") or {}).get("eht_mcs"),
        "cur_l1_mcs": (cur_rate.get("1") or {}).get("eht_mcs"),
        "rssi_l0_dbm": rssi_map.get("0"),
        "rssi_l1_dbm": rssi_map.get("1"),
        "sta_sleeping": sta_sleeping,
        "active_links": sta0.get("active_links") or [],
        "mld_mac": sta0.get("mld_mac"),
        "tx_l0": _safe_diff(a_stats.get("tx_packets_l0"), b_stats.get("tx_packets_l0")),
        "tx_l1": _safe_diff(a_stats.get("tx_packets_l1"), b_stats.get("tx_packets_l1")),
        "ba_acked": _safe_diff(a_stats.get("ba_acked_mpdus"), b_stats.get("ba_acked_mpdus")),
        "l1_hw_acks": _safe_diff(a_mlo.get("l1_hw_acks"), b_mlo.get("l1_hw_acks"), mask=0xFF),
        "cmac_drops": _safe_diff(a_eth.get("rx_drops"), b_eth.get("rx_drops")),
        "d_ps_buffered": d_ps_buffered,
        "d_station_ineligible": d_station_ineligible,
        "l0_sleep_events": l0_sleep_events,
        "dma_err": _safe_diff(a_stats.get("tx_dma_err"), b_stats.get("tx_dma_err")),
        "mic_fail": _safe_diff(a_stats.get("rx_mic_fail"), b_stats.get("rx_mic_fail")),
        "rx_replay": _safe_diff(a_stats.get("rx_replay"), b_stats.get("rx_replay")),
        "ba_stalls": _safe_diff(a_fp.get("ba_stall_recoveries"), b_fp.get("ba_stall_recoveries")),
        "vop_l0": a_rfdc.get("vop_l0"),
        "vop_l1": a_rfdc.get("vop_l1"),
        "qmc_l0": a_rfdc.get("qmc_l0"),
        "qmc_l1": a_rfdc.get("qmc_l1"),
        "sys_cpu_pct": sys_cpu,
        "swifi_cpu_pct": sw_cpu,
    }


def detect_mlo_doze(
    mlo_mode: str,
    direction: str,
    mbps: float,
    telem: Dict[str, Any],
) -> Tuple[bool, str]:
    """Detect WCN7851 PM=1 Link 0 Doze / PL Data Plane SW fallback during MLO runs."""
    if mlo_mode not in ("stripe", "steer") or direction != "dl":
        return False, ""
    reasons: List[str] = []
    tx_l0 = int(telem.get("tx_l0") or 0)
    tx_l1 = int(telem.get("tx_l1") or 0)
    ba_links = telem.get("ba_links")
    l1_en = telem.get("l1_enabled")
    sleep_ev = int(telem.get("l0_sleep_events") or 0)
    d_si = int(telem.get("d_station_ineligible") or 0)

    if sleep_ev > 0:
        reasons.append(f"l0_sleep_events={sleep_ev}")
    if tx_l1 > tx_l0 and (tx_l0 + tx_l1) > 1000:
        reasons.append(f"l1_dominated_sw_fallback(txL0={tx_l0},txL1={tx_l1})")
    if ba_links is not None and (int(ba_links) & 0x1) == 0 and (tx_l0 + tx_l1) > 1000:
        reasons.append(f"ba_links_missing_l0(ba_links={ba_links})")
    if l1_en is False and mlo_mode == "stripe" and len(telem.get("active_links") or []) >= 2:
        reasons.append("fp_link1_disabled_with_2_links")
    if d_si > 50 and mbps < 200.0:
        reasons.append(f"station_ineligible={d_si}_low_tput={mbps:.1f}")
    return bool(reasons), "; ".join(reasons)


def evaluate_overhead_ab(
    baseline_mbps: Sequence[float],
    telemetry_mbps: Sequence[float],
    threshold_pct: float = 0.5,
) -> Dict[str, Any]:
    """Evaluate A/B telemetry overhead self-test against `< threshold_pct` criterion."""
    b_vals = [float(x) for x in baseline_mbps]
    t_vals = [float(x) for x in telemetry_mbps]
    if not b_vals or not t_vals:
        return {"passed": False, "error": "empty A/B samples", "threshold_pct": threshold_pct}
    b_mean = statistics.mean(b_vals)
    t_mean = statistics.mean(t_vals)
    delta_mbps = t_mean - b_mean
    delta_pct = (100.0 * delta_mbps / b_mean) if b_mean > 0 else 0.0
    # Overhead means telemetry reduced throughput, or drifted beyond +-threshold_pct
    passed = abs(delta_pct) < threshold_pct
    return {
        "n_pairs": min(len(b_vals), len(t_vals)),
        "baseline_samples_mbps": [round(x, 2) for x in b_vals],
        "telemetry_samples_mbps": [round(x, 2) for x in t_vals],
        "baseline_mean_mbps": round(b_mean, 2),
        "telemetry_mean_mbps": round(t_mean, 2),
        "baseline_stdev_mbps": round(statistics.stdev(b_vals), 2) if len(b_vals) > 1 else 0.0,
        "telemetry_stdev_mbps": round(statistics.stdev(t_vals), 2) if len(t_vals) > 1 else 0.0,
        "delta_mbps": round(delta_mbps, 2),
        "delta_pct": round(delta_pct, 3),
        "threshold_pct": threshold_pct,
        "passed": passed,
    }


# ---------------------------------------------------------------------------
# Strict Credential Hygiene & Scrubber
# ---------------------------------------------------------------------------

class SecretScrubber:
    """Scrubs known secrets and credential patterns from all text/JSON/CSV outputs."""

    _PATTERNS: List[Tuple[re.Pattern[str], str]] = [
        (re.compile(r"(WIFI:T:[^;]*;S:[^;]*;P:)([^;]*)(;)"), r"\1<REDACTED>\3"),
        (re.compile(r'("?(?:passphrase|psk|password|wifi_psk|swifi_psk)"?\s*[:=]\s*"?)([^"\s,}]+)("?)', re.IGNORECASE), r"\1<REDACTED>\3"),
        (re.compile(r"(connect-network\s+\S+\s+wpa[23]\s+)(\S+)"), r"\1<REDACTED>"),
        (re.compile(r"(SWIFI_PSK=)(\S+)"), r"\1<REDACTED>"),
    ]

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._secrets: List[str] = []
        for s in secrets:
            self.add(s)

    def add(self, secret: Optional[str]) -> None:
        if secret and len(secret) >= 4 and secret not in self._secrets:
            self._secrets.append(secret)
            self._secrets.sort(key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        out = text
        for sec in self._secrets:
            out = out.replace(sec, "<REDACTED>")
        for pat, repl in self._PATTERNS:
            out = pat.sub(repl, out)
        return out

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            res: Dict[Any, Any] = {}
            for k, v in obj.items():
                if isinstance(k, str) and k.lower() in ("passphrase", "psk", "password", "wifi_psk", "swifi_psk"):
                    res[k] = "<REDACTED>" if v else v
                else:
                    res[k] = self.scrub_obj(v)
            return res
        if isinstance(obj, list):
            return [self.scrub_obj(x) for x in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub_obj(x) for x in obj)
        return obj


def load_passphrase(
    psk_env: str = "SWIFI_PSK",
    psk_file: Optional[str] = None,
    rfsoc_host: Optional[str] = None,
    allow_rfsoc_read: bool = False,
) -> str:
    """Load Wi-Fi passphrase securely without ever hardcoding or logging it."""
    if psk_file:
        val = Path(psk_file).read_text(encoding="utf-8").strip()
        if not val:
            raise RuntimeError(f"Passphrase file {psk_file!r} is empty")
        return val
    env_val = os.environ.get(psk_env, "").strip()
    if env_val:
        return env_val
    if allow_rfsoc_read and rfsoc_host:
        p = subprocess.run(
            [
                "ssh", "-o", "BatchMode=yes", rfsoc_host,
                'sudo python3 -c \'import json; print(json.load(open("/etc/swifi/router_config.json"))["security"]["passphrase"])\'',
            ],
            capture_output=True, text=True, timeout=10, check=True,
        )
        val = p.stdout.strip()
        if val:
            return val
    raise RuntimeError(
        f"Wi-Fi passphrase not found. Set ${psk_env}, pass --psk-file <path>, "
        "or pass --psk-from-rfsoc (live runs only)."
    )


# ---------------------------------------------------------------------------
# Declarative Suite Plan Builder (Single Source of Truth for Live & --dry-run)
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class BenchStep:
    kind: str
    stage: str
    tag: str
    params: Dict[str, Any] = dataclasses.field(default_factory=dict)
    est_sec: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _l0_radio(args: argparse.Namespace, bw_mhz: int, max_eht_mcs: int = 12, enabled: bool = True) -> Dict[str, Any]:
    if not enabled:
        return {"enabled": False, "ssid": args.ssid}
    eff_bw = min(bw_mhz, max_legal_5g_bw(args.channel))
    return {
        "enabled": True,
        "ssid": args.ssid,
        "band": "5g",
        "bw_mhz": eff_bw,
        "channel": args.channel,
        "auto_channel": False,
        "max_eht_mcs": max_eht_mcs,
        "tx_vop_ua": args.vop_l0,
        "tx_qmc_gain": args.qmc_l0,
        "sifs_us": 0.0,
    }


def _l1_radio(args: argparse.Namespace, bw_mhz: int = 20, max_eht_mcs: int = 10, enabled: bool = False) -> Dict[str, Any]:
    if not enabled:
        return {"enabled": False, "ssid": args.ssid}
    return {
        "enabled": True,
        "ssid": args.ssid,
        "band": "2g4",
        "bw_mhz": bw_mhz,
        "channel": args.l1_channel,
        "auto_channel": False,
        "max_eht_mcs": max_eht_mcs,
        "tx_vop_ua": args.vop_l1,
        "tx_qmc_gain": args.qmc_l1,
        "sifs_us": 0.0,
    }


def _cfg_patch(
    args: argparse.Namespace,
    l0_bw: Optional[int],
    l1_bw: Optional[int],
    sec: str,
    mlo_mode: str,
    l0_max_mcs: int = 12,
    l1_max_mcs: int = 13,
    hw_fastpath: bool = True,
    hw_dedup: bool = False,
    max_ampdu_bytes: int = 395264,
) -> Dict[str, Any]:
    return {
        "radios": {
            "link0": _l0_radio(args, l0_bw or 160, max_eht_mcs=l0_max_mcs, enabled=(l0_bw is not None)),
            "link1": _l1_radio(args, l1_bw or 20, max_eht_mcs=l1_max_mcs, enabled=(l1_bw is not None)),
        },
        "security": {
            "mode": sec,
            "pmf": "required" if sec == "wpa3" else "disabled",
            "hw_crypto_offload": True,
        },
        "mlo": {
            "mlo_mode": mlo_mode,
            "max_ampdu_bytes": max_ampdu_bytes,
            "rx_max_ampdu_bytes": 65535,
            "hw_fastpath_offload": hw_fastpath,
            "hw_dedup": hw_dedup,
            "csi_en": True,
        },
    }


def build_suite_plan(args: argparse.Namespace) -> List[BenchStep]:
    """Build exact deterministic test plan shared by `--dry-run` and live execution."""
    steps: List[BenchStep] = []
    dur = args.duration_sec
    omit = args.warmup_sec
    pre = args.prewarm_sec
    max_bw = max_legal_5g_bw(args.channel)
    bw_top = min(160, max_bw)
    rtt_cnt = args.rtt_count
    rtt_est = round(rtt_cnt * args.rtt_interval_s + 3.0, 1)

    def add_connect(stage: str, tag: str, sec: str, bssid: str, patch: Dict[str, Any], bw_mhz: int, mlo_mode: str) -> None:
        steps.append(BenchStep(
            kind="connect", stage=stage, tag=tag,
            params={"sec": sec, "bssid": bssid, "patch": patch, "bw_mhz": bw_mhz, "mlo_mode": mlo_mode},
            est_sec=12.0,
        ))

    def add_iperf(
        stage: str, tag: str, bw_mhz: int, sec: str, proto: str, direction: str,
        arf_mode: str, forced_mcs: Optional[int], max_eht_mcs: int = 12,
        streams: int = 1, udp_mbps: Optional[int] = None, udp_len: int = 1472,
        sock_win: str = "4M", prewarm: bool = False, mlo_mode: str = "link0",
        mlo_keepalive: bool = False, step_dur: Optional[int] = None,
    ) -> None:
        d = step_dur or dur
        est = d + omit + (pre + 1.0 if prewarm else 0.0) + 1.5
        steps.append(BenchStep(
            kind="iperf", stage=stage, tag=tag,
            params={
                "bw_mhz": bw_mhz, "sec": sec, "proto": proto, "direction": direction,
                "arf_mode": arf_mode, "forced_mcs": forced_mcs, "max_eht_mcs": max_eht_mcs,
                "streams": streams, "udp_mbps": udp_mbps, "udp_len": udp_len,
                "sock_win": sock_win, "dur": d, "omit": omit, "prewarm": prewarm,
                "mlo_mode": mlo_mode, "mlo_keepalive": mlo_keepalive,
            },
            est_sec=est,
        ))

    if args.check_telemetry_overhead:
        add_connect(
            "OVERHEAD", f"connect_{bw_top}m_wpa3", "wpa3", args.l0_bssid,
            _cfg_patch(args, bw_top, None, "wpa3", "link0", l0_max_mcs=12), bw_top, "link0",
        )
        steps.append(BenchStep(
            kind="overhead_check", stage="OVERHEAD", tag="ab_telemetry_overhead_check",
            params={
                "bw_mhz": bw_top, "pairs": args.overhead_pairs, "dur": dur, "omit": omit,
                "forced_mcs": 11, "udp_mbps": 1500 if bw_top == 160 else 750,
            },
            est_sec=args.overhead_pairs * 2 * (dur + omit + 2.0) + 5.0,
        ))
        return steps

    # ----------------------- SUITE: QUICK (~90 s) -----------------------
    if args.suite == "quick":
        add_connect(
            "QUICK", f"connect_{bw_top}m_wpa3", "wpa3", args.l0_bssid,
            _cfg_patch(args, bw_top, None, "wpa3", "link0", l0_max_mcs=12), bw_top, "link0",
        )
        steps.append(BenchStep("baseline", "QUICK", "channel_baseline", {"bw_mhz": bw_top}, est_sec=2.0))
        udp_cap = 1500 if bw_top == 160 else 750
        add_iperf("QUICK", f"wpa3_{bw_top}m_arf_cap12_udp_dl", bw_top, "wpa3", "udp", "dl",
                  "arf_cap12", None, max_eht_mcs=12, udp_mbps=udp_cap, prewarm=True)
        add_iperf("QUICK", f"wpa3_{bw_top}m_mcs11_udp_dl", bw_top, "wpa3", "udp", "dl",
                  "fixed", 11, max_eht_mcs=12, udp_mbps=udp_cap, prewarm=True)
        add_iperf("QUICK", f"wpa3_{bw_top}m_mcs12_udp_dl", bw_top, "wpa3", "udp", "dl",
                  "fixed", 12, max_eht_mcs=12, udp_mbps=udp_cap, prewarm=True)
        add_iperf("QUICK", f"wpa3_{bw_top}m_mcs11_tcp_dl_p1", bw_top, "wpa3", "tcp", "dl",
                  "fixed", 11, max_eht_mcs=12, streams=1, prewarm=False)
        add_iperf("QUICK", f"wpa3_{bw_top}m_udp_ul", bw_top, "wpa3", "udp", "ul",
                  "arf_cap12", None, max_eht_mcs=12, udp_mbps=380, prewarm=False)
        steps.append(BenchStep("rtt_idle", "QUICK", f"rtt_idle_{bw_top}m_wpa3", {"count": rtt_cnt}, est_sec=rtt_est))
        steps.append(BenchStep("isac_snapshot", "QUICK", "isac_live_snapshot", {"window_s": 2.0}, est_sec=2.5))
        return steps

    # ----------------------- SUITE: FULL - OPEN 160M PARITY -----------------------
    if args.suite == "full":
        udp_cap = 1500 if bw_top == 160 else 750
        add_connect(
            "B1_OPEN", f"connect_{bw_top}m_open", "open", args.l0_bssid,
            _cfg_patch(args, bw_top, None, "open", "link0", l0_max_mcs=12), bw_top, "link0",
        )
        add_iperf("B1_OPEN", f"open_{bw_top}m_arf_cap12_udp_l1472", bw_top, "open", "udp", "dl",
                  "arf_cap12", None, max_eht_mcs=12, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
        add_iperf("B1_OPEN", f"open_{bw_top}m_arf_uncapped_udp_l1472", bw_top, "open", "udp", "dl",
                  "arf_uncapped", None, max_eht_mcs=13, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
        for mcs in (11, 12):
            add_iperf("B1_OPEN", f"open_{bw_top}m_mcs{mcs}_udp_l1472", bw_top, "open", "udp", "dl",
                      "fixed", mcs, max_eht_mcs=13, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
            add_iperf("B1_OPEN", f"open_{bw_top}m_mcs{mcs}_udp_l1400", bw_top, "open", "udp", "dl",
                      "fixed", mcs, max_eht_mcs=13, udp_mbps=udp_cap, udp_len=1400, prewarm=False)
        add_iperf("B1_OPEN", f"open_{bw_top}m_mcs11_tcp_dl_p1", bw_top, "open", "tcp", "dl",
                  "fixed", 11, max_eht_mcs=12, streams=1, prewarm=False)
        add_iperf("B1_OPEN", f"open_{bw_top}m_mcs11_tcp_dl_p4", bw_top, "open", "tcp", "dl",
                  "fixed", 11, max_eht_mcs=12, streams=4, prewarm=False)
        add_iperf("B1_OPEN", f"open_{bw_top}m_udp_ul_450m", bw_top, "open", "udp", "ul",
                  "fixed", 11, max_eht_mcs=12, udp_mbps=450, prewarm=False)
        add_iperf("B1_OPEN", f"open_{bw_top}m_tcp_ul_p1", bw_top, "open", "tcp", "ul",
                  "fixed", 11, max_eht_mcs=12, streams=1, sock_win="2M", prewarm=False)
        add_iperf("B1_OPEN", f"open_{bw_top}m_tcp_ul_p4", bw_top, "open", "tcp", "ul",
                  "fixed", 11, max_eht_mcs=12, streams=4, sock_win="2M", prewarm=False)

    # ----------------------- CORE LOCATION BLOCK (used by `location` & `full`) -----------------------
    udp_cap = 1500 if bw_top == 160 else 750
    add_connect(
        "B1_WPA3", f"connect_{bw_top}m_wpa3", "wpa3", args.l0_bssid,
        _cfg_patch(args, bw_top, None, "wpa3", "link0", l0_max_mcs=12), bw_top, "link0",
    )
    steps.append(BenchStep("baseline", "B1_WPA3", "channel_baseline", {"bw_mhz": bw_top}, est_sec=2.0))

    # Explicit ARF modes: arf_cap12 vs arf_uncapped
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_arf_cap12_udp_l1472", bw_top, "wpa3", "udp", "dl",
              "arf_cap12", None, max_eht_mcs=12, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_arf_uncapped_udp_l1472", bw_top, "wpa3", "udp", "dl",
              "arf_uncapped", None, max_eht_mcs=13, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
    # Fixed best MCS (11 & 12)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_mcs11_udp_l1472", bw_top, "wpa3", "udp", "dl",
              "fixed", 11, max_eht_mcs=12, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_mcs12_udp_l1472", bw_top, "wpa3", "udp", "dl",
              "fixed", 12, max_eht_mcs=12, udp_mbps=udp_cap, udp_len=1472, prewarm=True)
    if args.suite == "full":
        add_iperf("B1_WPA3", f"wpa3_{bw_top}m_mcs11_udp_l1400", bw_top, "wpa3", "udp", "dl",
                  "fixed", 11, max_eht_mcs=12, udp_mbps=udp_cap, udp_len=1400, prewarm=False)
        add_iperf("B1_WPA3", f"wpa3_{bw_top}m_mcs12_udp_l1400", bw_top, "wpa3", "udp", "dl",
                  "fixed", 12, max_eht_mcs=12, udp_mbps=udp_cap, udp_len=1400, prewarm=False)
    # TCP DL (-P 1 & -P 4), UDP UL, TCP UL (-P 1 & -P 4)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_arf_cap12_tcp_dl_p1", bw_top, "wpa3", "tcp", "dl",
              "arf_cap12", None, max_eht_mcs=12, streams=1, prewarm=True)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_arf_cap12_tcp_dl_p4", bw_top, "wpa3", "tcp", "dl",
              "arf_cap12", None, max_eht_mcs=12, streams=4, prewarm=False)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_udp_ul_380m", bw_top, "wpa3", "udp", "ul",
              "arf_cap12", None, max_eht_mcs=12, udp_mbps=380, prewarm=False)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_tcp_ul_p1", bw_top, "wpa3", "tcp", "ul",
              "arf_cap12", None, max_eht_mcs=12, streams=1, sock_win="2M", prewarm=False)
    add_iperf("B1_WPA3", f"wpa3_{bw_top}m_tcp_ul_p4", bw_top, "wpa3", "tcp", "ul",
              "arf_cap12", None, max_eht_mcs=12, streams=4, sock_win="2M", prewarm=False)

    # RTT CDF (Wire + Idle + Loaded AC_VO -Q 0xc0) + Live ISAC snapshot
    steps.append(BenchStep("rtt_wire", "B4_RTT", "rtt_wire_100gbe", {"count": rtt_cnt}, est_sec=rtt_est))
    steps.append(BenchStep("rtt_idle", "B4_RTT", f"rtt_idle_{bw_top}m_wpa3", {"count": rtt_cnt}, est_sec=rtt_est))
    load_lo, load_hi = (500, 800) if bw_top >= 160 else ((250, 400) if bw_top >= 80 else (40, 75))
    steps.append(BenchStep(
        "rtt_loaded", "B4_RTT", f"rtt_load_udp{load_lo}_acvo",
        {"count": rtt_cnt, "tos": AC_VO_TOS, "bg_proto": "udp", "bg_udp_mbps": load_lo, "bw_mhz": bw_top},
        est_sec=max(12.0, rtt_est + 4.0),
    ))
    steps.append(BenchStep(
        "rtt_loaded", "B4_RTT", f"rtt_load_udp{load_hi}_acvo",
        {"count": rtt_cnt, "tos": AC_VO_TOS, "bg_proto": "udp", "bg_udp_mbps": load_hi, "bw_mhz": bw_top},
        est_sec=max(12.0, rtt_est + 4.0),
    ))
    if args.suite == "full":
        steps.append(BenchStep(
            "rtt_loaded", "B4_RTT", "rtt_load_tcp_p1_acvo",
            {"count": rtt_cnt, "tos": AC_VO_TOS, "bg_proto": "tcp", "bg_streams": 1, "bw_mhz": bw_top},
            est_sec=max(12.0, rtt_est + 4.0),
        ))
    steps.append(BenchStep("isac_snapshot", "B4_ISAC", "isac_live_snapshot", {"window_s": 3.0}, est_sec=3.5))

    # ----------------------- FULL-ONLY: MCS 7..13 & BW 20/40/80 SWEEPS -----------------------
    if args.suite == "full":
        for mcs in range(7, 14):
            pr = phy_rate_mbps(bw_top, mcs) or 1000.0
            tcap = min(1500, int(math.ceil(pr * 1.12 / 50.0) * 50))
            add_iperf("B2_MCS", f"mcs_sweep_{bw_top}m_mcs{mcs}", bw_top, "wpa3", "udp", "dl",
                      "fixed", mcs, max_eht_mcs=13, udp_mbps=tcap, prewarm=True)

        for bw, cap in [(20, 220), (40, 420), (80, 750)]:
            if bw > max_bw:
                continue
            add_connect(
                "B2_BW", f"connect_{bw}m_wpa3", "wpa3", args.l0_bssid,
                _cfg_patch(args, bw, None, "wpa3", "link0", l0_max_mcs=12), bw, "link0",
            )
            add_iperf("B2_BW", f"bw_{bw}m_wpa3_arf_cap12_udp", bw, "wpa3", "udp", "dl",
                      "arf_cap12", None, max_eht_mcs=12, udp_mbps=cap, prewarm=True)
            add_iperf("B2_BW", f"bw_{bw}m_wpa3_mcs11_udp", bw, "wpa3", "udp", "dl",
                      "fixed", 11, max_eht_mcs=12, udp_mbps=cap, prewarm=True)
            add_iperf("B2_BW", f"bw_{bw}m_wpa3_mcs12_udp", bw, "wpa3", "udp", "dl",
                      "fixed", 12, max_eht_mcs=12, udp_mbps=cap, prewarm=True)

        # Standalone Link 1 2.4 GHz (20 & 40 MHz, Open & WPA3)
        for bw, max_m, sec in [(20, 13, "open"), (20, 13, "wpa3"), (40, 13, "open"), (40, 13, "wpa3")]:
            add_connect(
                f"B3_L1_{bw}M", f"connect_l1_{bw}m_{sec}", sec, args.l1_bssid,
                _cfg_patch(args, None, bw, sec, "link1", l1_max_mcs=max_m, hw_fastpath=False, max_ampdu_bytes=32768),
                bw, "link1",
            )
            add_iperf(f"B3_L1_{bw}M", f"l1_{bw}m_{sec}_arf_udp", bw, sec, "udp", "dl",
                      "arf_uncapped" if max_m == 13 else "arf_cap12", None, max_eht_mcs=max_m,
                      udp_mbps=300, prewarm=True, mlo_mode="link1")
            add_iperf(f"B3_L1_{bw}M", f"l1_{bw}m_{sec}_arf_tcp_p4", bw, sec, "tcp", "dl",
                      "arf_uncapped" if max_m == 13 else "arf_cap12", None, max_eht_mcs=max_m,
                      streams=4, prewarm=False, mlo_mode="link1")

    # ----------------------- 80+20 MHz STR MLO (both `location` & `full`) -----------------------
    bw_mlo_l0 = min(80, max_bw)
    add_connect(
        "B3_MLO_80_20", f"connect_mlo_{bw_mlo_l0}_20_wpa3", "wpa3", args.l0_bssid,
        _cfg_patch(args, bw_mlo_l0, 20, "wpa3", "stripe", l0_max_mcs=12, l1_max_mcs=13),
        bw_mlo_l0, "stripe",
    )
    add_iperf("B3_MLO_80_20", "mlo_80_20_wpa3_stripe_arf_tcp_p4", bw_mlo_l0, "wpa3", "tcp", "dl",
              "arf_cap12", None, max_eht_mcs=12, streams=4, prewarm=True, mlo_mode="stripe")
    add_iperf("B3_MLO_80_20", "mlo_80_20_wpa3_stripe_arf_udp_guarded", bw_mlo_l0, "wpa3", "udp", "dl",
              "arf_cap12", None, max_eht_mcs=12, udp_mbps=800, prewarm=True,
              mlo_mode="stripe", mlo_keepalive=True)
    add_iperf("B3_MLO_80_20", "mlo_80_20_wpa3_stripe_mcs11_udp_guarded", bw_mlo_l0, "wpa3", "udp", "dl",
              "fixed", 11, max_eht_mcs=12, udp_mbps=800, prewarm=True,
              mlo_mode="stripe", mlo_keepalive=True)
    steps.append(BenchStep(
        "config", "B3_MLO_80_20", "switch_l0_only",
        {"patch": {"mlo": {"mlo_mode": "link0"}}}, est_sec=2.0,
    ))
    add_iperf("B3_MLO_80_20", "mlo_80_20_same_sess_l0only_tcp_p4", bw_mlo_l0, "wpa3", "tcp", "dl",
              "arf_cap12", None, max_eht_mcs=12, streams=4, prewarm=False, mlo_mode="link0")

    # ----------------------- FULL-ONLY: UHR-DUP + 80+40 STR MLO -----------------------
    if args.suite == "full":
        steps.append(BenchStep(
            "config", "B4_DUP", "enable_uhr_dup",
            {"patch": {"mlo": {"mlo_mode": "dup", "hw_fastpath_offload": True, "hw_dedup": True}}},
            est_sec=2.0,
        ))
        add_iperf("B4_DUP", "uhr_dup_tcp_p1", bw_mlo_l0, "wpa3", "tcp", "dl",
                  "arf_cap12", None, max_eht_mcs=12, streams=1, prewarm=True, mlo_mode="dup")
        add_iperf("B4_DUP", "uhr_dup_udp100m", bw_mlo_l0, "wpa3", "udp", "dl",
                  "arf_cap12", None, max_eht_mcs=12, udp_mbps=100, udp_len=1400, prewarm=False,
                  mlo_mode="dup", mlo_keepalive=True)
        steps.append(BenchStep(
            "config", "B4_DUP", "post_dup_steer_recovery",
            {"patch": {"mlo": {"mlo_mode": "steer", "hw_fastpath_offload": True, "hw_dedup": False}}},
            est_sec=2.0,
        ))
        add_iperf("B4_DUP", "post_dup_steer_tcp_p4", bw_mlo_l0, "wpa3", "tcp", "dl",
                  "arf_cap12", None, max_eht_mcs=12, streams=4, prewarm=True, mlo_mode="steer")

        # 80+40 MHz STR MLO
        add_connect(
            "B3_MLO_80_40", f"connect_mlo_{bw_mlo_l0}_40_wpa3", "wpa3", args.l0_bssid,
            _cfg_patch(args, bw_mlo_l0, 40, "wpa3", "stripe", l0_max_mcs=12, l1_max_mcs=13),
            bw_mlo_l0, "stripe",
        )
        add_iperf("B3_MLO_80_40", "mlo_80_40_wpa3_stripe_arf_tcp_p4", bw_mlo_l0, "wpa3", "tcp", "dl",
                  "arf_cap12", None, max_eht_mcs=12, streams=4, prewarm=True, mlo_mode="stripe")
        steps.append(BenchStep(
            "config", "B3_MLO_80_40", "set_l1_mcs9",
            {"patch": {"radios": {"link1": {"max_eht_mcs": 9}}}}, est_sec=1.5,
        ))
        add_iperf("B3_MLO_80_40", "mlo_80_40_wpa3_stripe_m11_l1m9_udp_guarded", bw_mlo_l0, "wpa3", "udp", "dl",
                  "fixed", 11, max_eht_mcs=12, udp_mbps=900, prewarm=True,
                  mlo_mode="stripe", mlo_keepalive=True)
        steps.append(BenchStep(
            "config", "B3_MLO_80_40", "set_l1_mcs10",
            {"patch": {"radios": {"link1": {"max_eht_mcs": 10}}}}, est_sec=1.5,
        ))
        add_iperf("B3_MLO_80_40", "mlo_80_40_wpa3_stripe_m10_l1m10_udp_guarded", bw_mlo_l0, "wpa3", "udp", "dl",
                  "fixed", 10, max_eht_mcs=12, udp_mbps=900, prewarm=True,
                  mlo_mode="stripe", mlo_keepalive=True)

    return steps


def format_dry_run_plan(args: argparse.Namespace, steps: Sequence[BenchStep]) -> str:
    """Format a human-readable dry-run plan table without touching hardware."""
    total_est = sum(s.est_sec for s in steps)
    lines = [
        "=== SWiFi Formal Benchmark DRY-RUN Plan ===",
        f"  Location     : {args.location} (env={args.environment}, dist={args.distance_m} m)",
        f"  Channels     : Link 0 = 5 GHz Ch {args.channel} (max legal BW {max_legal_5g_bw(args.channel)} MHz), Link 1 = 2.4 GHz Ch {args.l1_channel}",
        f"  Suite        : {args.suite} | dur={args.duration_sec}s | warmup(-O)={args.warmup_sec}s | prewarm={args.prewarm_sec}s",
        f"  Telemetry    : {args.telemetry} | mlo_keepalive={args.mlo_keepalive_hz} Hz (AC_VO {AC_VO_TOS})",
        f"  Overhead A/B : {args.check_telemetry_overhead} (pairs={args.overhead_pairs})",
        f"  Output Dir   : {args.out_dir}/<YYYYMMDD_HHMMSS>_{sanitize_tag(args.location)}/",
        f"  Total Steps  : {len(steps)} | Estimated Duration: {total_est:.0f} s ({total_est / 60.0:.1f} min)",
        "",
        f"  {'#':>3s}  {'Kind':<14s}  {'Stage':<13s}  {'Tag':<42s}  {'Details'}",
        f"  {'-'*3}  {'-'*14}  {'-'*13}  {'-'*42}  {'-'*36}",
    ]
    for i, st in enumerate(steps, 1):
        p = st.params
        if st.kind == "iperf":
            det = (
                f"{p['proto'].upper()} {p['direction'].upper()} {p['bw_mhz']}M {p['sec']} "
                f"mode={p['arf_mode']} f_mcs={p['forced_mcs']} max_mcs={p['max_eht_mcs']} "
                f"prewarm={p['prewarm']} keepalive={p['mlo_keepalive']}"
            )
        elif st.kind == "connect":
            det = f"sec={p['sec']} bw={p['bw_mhz']}M mlo={p['mlo_mode']} bssid={p['bssid']}"
        elif st.kind == "rtt_loaded":
            det = f"n={p['count']} tos={p['tos']} bg={p['bg_proto']}({p.get('bg_udp_mbps') or p.get('bg_streams')})"
        elif st.kind == "overhead_check":
            det = f"pairs={p['pairs']} dur={p['dur']}s mcs={p['forced_mcs']} bw={p['bw_mhz']}M"
        else:
            det = ", ".join(f"{k}={v}" for k, v in p.items() if k != "patch")
        lines.append(f"  {i:3d}  {st.kind:<14s}  {st.stage:<13s}  {st.tag:<42s}  {det}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Hardware Control & Unidirectional MLO Doze Guard
# ---------------------------------------------------------------------------

class MloKeepaliveGuard:
    """Lightweight AC_VO (-Q 0xc0, TID 6) 5-10 Hz keepalive during UDP MLO tests.

    Runs `sudo ping -Q 0xc0 -i <interval> <phone_ip>` from the RFSoC host, which
    sends AC_VO (TID 6) ICMP Echo Requests isolated from PL Data Plane TID 0
    while prompting immediate UL Echo Replies from Qualcomm WCN7851 so 5 GHz
    Link 0 stays awake (PM=0) instead of entering Power-Save Doze.
    """

    def __init__(self, rfsoc_host: str, target_ip: Optional[str], hz: float = 8.0, enabled: bool = True) -> None:
        self.rfsoc_host = rfsoc_host
        self.target_ip = target_ip
        self.hz = max(1.0, min(20.0, float(hz)))
        self.enabled = bool(enabled and target_ip)
        self._proc: Optional[subprocess.Popen[str]] = None

    def build_command(self) -> List[str]:
        interval = round(1.0 / self.hz, 3)
        remote = f"sudo ping -Q {AC_VO_TOS} -i {interval} {shlex.quote(self.target_ip or '')} >/dev/null 2>&1"
        return ["ssh", "-n", "-o", "BatchMode=yes", self.rfsoc_host, remote]

    def __enter__(self) -> "MloKeepaliveGuard":
        if not self.enabled:
            return self
        self._proc = subprocess.Popen(
            self.build_command(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        time.sleep(0.35)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
        if self.enabled:
            try:
                subprocess.run(
                    [
                        "ssh", "-n", "-o", "BatchMode=yes", self.rfsoc_host,
                        f"sudo pkill -f 'ping -Q {AC_VO_TOS}' 2>/dev/null || true",
                    ],
                    capture_output=True, text=True, timeout=6, check=False,
                )
            except Exception:
                pass


class SwifiBenchRunner:
    """Executes benchmark plan against live RFSoC 4x2 + 100GbE peer + commercial Wi-Fi 7 STA."""

    def __init__(self, args: argparse.Namespace, psk: str, scrubber: SecretScrubber) -> None:
        self.args = args
        self._psk = psk
        self.scrubber = scrubber
        self.api = args.api.rstrip("/")
        self.rows: List[Dict[str, Any]] = []
        self.rtt_results: Dict[str, Dict[str, Any]] = {}
        self.isac_snapshot: Dict[str, Any] = {}
        self.isac_summary: Dict[str, Any] = {}
        self.overhead_result: Optional[Dict[str, Any]] = None
        self.metadata: Dict[str, Any] = {}
        self._initial_config_patch: Optional[Dict[str, Any]] = None
        self._last_log_seq: int = 0

    def log(self, msg: str) -> None:
        print(self.scrubber.scrub_text(msg), flush=True)

    # --- REST API ---
    def api_get(self, path: str, timeout: int = 15) -> Any:
        with urllib.request.urlopen(self.api + path, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def api_patch(self, path: str, payload: Dict[str, Any], timeout: int = 25) -> Tuple[int, Any]:
        req = urllib.request.Request(
            self.api + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))

    def api_post(self, path: str, payload: Optional[Dict[str, Any]] = None, timeout: int = 25) -> Tuple[int, Any]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else b""
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        req = urllib.request.Request(self.api + path, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8")
            return r.status, (json.loads(raw) if raw.strip().startswith("{") else raw)

    def apply_cfg(self, patch: Dict[str, Any]) -> Tuple[int, Any]:
        ts0 = float((self.api_get("/api/v1/status").get("rfdc_tuning") or {}).get("updated_at") or 0.0)
        code, resp = self.api_patch("/api/v1/config", patch)
        for _ in range(50):
            rt = self.api_get("/api/v1/status").get("rfdc_tuning") or {}
            if (
                code != 202
                or float(rt.get("updated_at") or 0.0) > ts0
                or rt.get("state") == "applying"
            ) and rt.get("state") in ("ok", "idle", "error"):
                break
            time.sleep(0.3)
        time.sleep(0.5)
        return code, resp

    def set_force_mcs(self, mcs: Optional[int]) -> None:
        stas = self.api_get("/api/v1/stations").get("stations") or []
        if not stas:
            return
        mac_q = urllib.parse.quote(stas[0]["mac"], safe="")
        self.api_patch(
            f"/api/v1/stations/{mac_q}",
            {"pin_link": "auto", "force_mcs": mcs, "force_nonht": False},
        )
        time.sleep(0.25)

    def configure_arf_mode(self, mlo_mode: str, max_eht_mcs: int, forced_mcs: Optional[int]) -> None:
        radio_key = "link1" if mlo_mode == "link1" else "link0"
        self.apply_cfg({"radios": {radio_key: {"max_eht_mcs": max_eht_mcs}}})
        self.set_force_mcs(forced_mcs)

    # --- ADB / Phone ---
    def adb(self, cmd: str, timeout: int = 50) -> Tuple[int, str, str]:
        p = subprocess.run(
            ["adb", "-s", self.args.adb_serial, "shell", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()

    def get_phone_ip(self) -> Optional[str]:
        _, out, _ = self.adb("ip -4 -br addr show wlan0", timeout=10)
        m = re.search(r"(192\.168\.88\.\d+)", out)
        return m.group(1) if m else None

    def get_phone_info(self) -> Dict[str, Any]:
        info: Dict[str, Any] = {"adb_serial": self.args.adb_serial}
        for key, prop in [
            ("model", "ro.product.model"),
            ("manufacturer", "ro.product.manufacturer"),
            ("android_release", "ro.build.version.release"),
        ]:
            try:
                _, out, _ = self.adb(f"getprop {prop}", timeout=6)
                info[key] = out
            except Exception:
                info[key] = None
        return info

    def forget_all_swifi(self) -> None:
        _, out, _ = self.adb("cmd wifi list-networks", timeout=10)
        for ln in out.splitlines():
            if self.args.ssid in ln or "Siderix" in ln or "SWiFi" in ln:
                parts = ln.strip().split()
                if parts and parts[0].isdigit():
                    self.adb(f"cmd wifi forget-network {parts[0]}", timeout=10)

    def clean_connect(self, sec: str, patch: Dict[str, Any], bssid: str, retries: int = 2) -> float:
        for attempt in range(retries):
            self.adb("cmd wifi set-wifi-enabled disabled")
            time.sleep(0.9)
            for s in (self.api_get("/api/v1/stations").get("stations") or []):
                try:
                    self.api_post("/api/v1/stations/" + urllib.parse.quote(s["mac"], safe="") + "/kick")
                except Exception:
                    pass
            time.sleep(0.3)
            mlo_p = patch.get("mlo") or {}
            if mlo_p.get("hw_fastpath_offload") is True and mlo_p.get("max_ampdu_bytes", 0) > 65532:
                self.apply_cfg({"mlo": {"hw_fastpath_offload": True}})
            self.apply_cfg(patch)
            time.sleep(0.9)
            self.adb("cmd wifi set-wifi-enabled enabled")
            time.sleep(2.5)
            self.forget_all_swifi()
            self.adb("cmd wifi start-scan")
            time.sleep(2.2)
            barg = f" -b {bssid}" if bssid else ""
            if sec == "open":
                self.adb(f"cmd wifi connect-network {shlex.quote(self.args.ssid)} open{barg}")
            else:
                # Passphrase passed directly to adb shell, never logged
                self.adb(f"cmd wifi connect-network {shlex.quote(self.args.ssid)} wpa3 {shlex.quote(self._psk)}{barg}")
            t0 = time.time()
            while time.time() - t0 < 24:
                _, ipout, _ = self.adb("ip -4 -br addr show wlan0")
                if "192.168.88." in ipout:
                    _, po, _ = self.adb("ping -c 2 -W 1 192.168.88.1")
                    if "1 received" in po or "2 received" in po:
                        time.sleep(0.8)
                        return round(time.time() - t0, 2)
                time.sleep(0.9)
            self.log(f"    connect attempt {attempt + 1}/{retries} timed out, retrying...")
        return -1.0

    # --- Host/RFSoC Telemetry (strictly boundary) ---
    def read_rfsoc_cpu(self) -> Optional[Dict[str, int]]:
        cmd = (
            "head -n 1 /proc/stat; "
            "P=$(pidof swifi | awk '{print $1}'); "
            '[ -n "$P" ] && awk \'{print $14,$15}\' /proc/$P/stat || echo 0 0'
        )
        try:
            p = subprocess.run(
                ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", self.args.rfsoc_host, cmd],
                capture_output=True, text=True, timeout=6,
            )
            lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
            if len(lines) >= 2 and lines[0].startswith("cpu "):
                parts = [int(x) for x in lines[0].split()[1:]]
                tot = sum(parts)
                idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
                sp = [int(x) for x in lines[1].split()[:2]]
                return {"tot": tot, "idle": idle, "swifi": sp[0] + sp[1]}
        except Exception:
            pass
        return None

    def poll_sleep_log_events(self) -> int:
        """Count any newly logged STA Power-Save / Doze events since last boundary read."""
        try:
            data = self.api_get(f"/api/v1/logs?limit=200&since_seq={self._last_log_seq}", timeout=8)
            entries = data.get("entries") or data.get("logs") or []
            cnt = 0
            for ent in entries:
                seq = int(ent.get("seq") or 0)
                if seq > self._last_log_seq:
                    self._last_log_seq = seq
                msg = str(ent.get("msg") or ent.get("message") or "").lower()
                if "sleep" in msg or "doze" in msg or "pm=1" in msg:
                    cnt += 1
            return cnt
        except Exception:
            return 0

    def capture_isac_snapshot(self, window_s: float = 2.0) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        t0 = time.time()
        s0 = self.api_get("/api/v1/isac/state")
        f0 = int(s0.get("frames_processed") or s0.get("total_frames") or 0)
        if window_s > 0:
            time.sleep(window_s)
        dt_s = max(0.05, time.time() - t0)
        snap: Dict[str, Any] = {}
        for k, ep in [
            ("state", "/api/v1/isac/state"),
            ("cir", "/api/v1/isac/cir"),
            ("doppler", "/api/v1/isac/doppler"),
            ("csi_latest", "/api/v1/research/csi/latest"),
            ("phy_stats", "/api/v1/research/phy_stats"),
        ]:
            try:
                snap[k] = self.api_get(ep)
            except Exception as e:
                snap[k] = {"error": str(e)}
        summary = compute_isac_summary(snap, frames_before=f0, dt_s=dt_s)
        return snap, summary

    # --- iperf3 & Ping ---
    def restart_iperf_server(self) -> None:
        subprocess.run(["pkill", "-x", "iperf3"], check=False)
        try:
            self.adb("killall iperf3 2>/dev/null || true", timeout=5)
        except Exception:
            pass
        time.sleep(0.25)
        subprocess.Popen(
            ["iperf3", "-s", "-B", self.args.iperf_host, "-p", str(self.args.iperf_port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        time.sleep(0.35)

    def run_iperf(
        self,
        dur: int = 10,
        omit: int = 2,
        streams: int = 1,
        reverse: bool = True,
        udp_mbps: Optional[int] = None,
        udp_len: int = 1472,
        sock_win: str = "4M",
    ) -> Dict[str, Any]:
        cmd = (
            f"/data/local/tmp/iperf3 -c {self.args.iperf_host} -p {self.args.iperf_port} "
            f"--connect-timeout 4000 -t {dur} -O {omit} -P {streams} -w {sock_win} -J"
        )
        if reverse:
            cmd += " -R"
        if udp_mbps is not None:
            cmd += f" -u -b {udp_mbps}M -l {udp_len}"
        for att in range(2):
            try:
                _, out, err = self.adb(cmd, timeout=dur + omit + 25)
            except subprocess.TimeoutExpired:
                self.restart_iperf_server()
                if att == 0:
                    continue
                return {"mbps": 0.0, "peak_1s": 0.0, "ivs": [], "err": "timeout"}
            idx = out.find("{")
            if idx < 0:
                self.restart_iperf_server()
                if att == 0:
                    continue
                return {"mbps": 0.0, "peak_1s": 0.0, "ivs": [], "err": (err or out)[:120]}
            d = json.loads(out[idx:])
            if "error" in d:
                self.restart_iperf_server()
                if att == 0:
                    continue
                return {"mbps": 0.0, "peak_1s": 0.0, "ivs": [], "err": str(d["error"])[:120]}
            ivs = [
                round(iv["sum"]["bits_per_second"] / 1e6, 2)
                for iv in d.get("intervals", [])
                if not iv.get("sum", {}).get("omitted")
            ]
            pk = max(ivs) if ivs else 0.0
            end = d.get("end") or {}
            if udp_mbps is not None:
                sr = end.get("sum_received") or end.get("sum") or {}
                ss = end.get("sum_sent") or {}
                res = {
                    "mbps": round(sr.get("bits_per_second", 0) / 1e6, 2),
                    "sender_mbps": round(ss.get("bits_per_second", 0) / 1e6, 2),
                    "peak_1s": pk,
                    "loss_pct": round(float(sr.get("lost_percent", 0)), 2),
                    "jitter_ms": round(float(sr.get("jitter_ms", 0)), 3),
                    "ivs": ivs,
                }
                if res["mbps"] < 1.0:
                    self.restart_iperf_server()
                return res
            sr = end.get("sum_received") or {}
            st = end.get("sum_sent") or {}
            return {
                "mbps": round(sr.get("bits_per_second", 0) / 1e6, 2),
                "peak_1s": pk,
                "retr": int(st.get("retransmits", 0)),
                "ivs": ivs,
            }
        return {"mbps": 0.0, "peak_1s": 0.0, "ivs": [], "err": "fail"}

    def run_ping_cdf(
        self, target_ip: str, count: int = 500, interval: float = 0.005, tos: Optional[str] = None,
        bg_mbps: Optional[float] = None,
    ) -> Dict[str, Any]:
        qarg = f"-Q {tos} " if tos else ""
        cmd = f"sudo ping {qarg}-i {interval} -c {count} -W 2 {shlex.quote(target_ip)}"
        p = subprocess.run(
            ["ssh", "-n", "-o", "BatchMode=yes", self.args.rfsoc_host, cmd],
            capture_output=True, text=True,
            timeout=max(30, int(count * interval * 5) + 25),
        )
        out = p.stdout
        rtts = [float(m.group(1)) for m in re.finditer(r"time=([0-9.]+)\s*ms", out)]
        tx, rx = count, len(rtts)
        m_stat = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received", out)
        if m_stat:
            tx, rx = int(m_stat.group(1)), int(m_stat.group(2))
        return compute_rtt_stats(rtts, tx=tx, rx=rx, target=target_ip, tos=tos, bg_mbps=bg_mbps)

    # --- Measured Step Execution ---
    def execute_iperf_step(
        self,
        step: BenchStep,
        telemetry_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        p = step.params
        telem_mode = telemetry_override or self.args.telemetry
        self.configure_arf_mode(p["mlo_mode"], p["max_eht_mcs"], p["forced_mcs"])

        # Artifact 1 Fix: pre-warm burst after radio/MCS/BW change so measured window is steady-state
        if p.get("prewarm") and self.args.prewarm_sec > 0:
            if p["mlo_mode"] in ("stripe", "steer") and p["proto"] == "udp":
                # Brief bidirectional TCP warm-up wakes both MLO links cleanly before UDP stripe
                self.run_iperf(dur=max(2, self.args.prewarm_sec), omit=0, streams=4, reverse=True)
            else:
                self.run_iperf(
                    dur=self.args.prewarm_sec, omit=0,
                    streams=p["streams"], reverse=(p["direction"] == "dl"),
                    udp_mbps=p["udp_mbps"], udp_len=p["udp_len"], sock_win=p["sock_win"],
                )

        # Boundary BEFORE telemetry (zero traffic perturbation)
        b_st: Dict[str, Any] = {}
        b_mm: Dict[str, Any] = {}
        b_cpu: Optional[Dict[str, int]] = None
        if telem_mode == "boundary":
            self.poll_sleep_log_events()
            b_st = self.api_get("/api/v1/status")
            b_mm = self.api_get("/api/v1/hardware/mmio")
            b_cpu = self.read_rfsoc_cpu()

        # Artifact 2 Fix: AC_VO keepalive guard during unidirectional UDP MLO tests
        keepalive_ip = self.get_phone_ip() if p.get("mlo_keepalive") else None
        with MloKeepaliveGuard(
            self.args.rfsoc_host, keepalive_ip, hz=self.args.mlo_keepalive_hz, enabled=bool(p.get("mlo_keepalive"))
        ):
            r = self.run_iperf(
                dur=p["dur"], omit=p["omit"], streams=p["streams"],
                reverse=(p["direction"] == "dl"),
                udp_mbps=p["udp_mbps"], udp_len=p["udp_len"], sock_win=p["sock_win"],
            )

        # Boundary AFTER telemetry
        telem: Dict[str, Any] = {}
        if telem_mode == "boundary":
            a_st = self.api_get("/api/v1/status")
            a_mm = self.api_get("/api/v1/hardware/mmio")
            a_stas = self.api_get("/api/v1/stations")
            a_cpu = self.read_rfsoc_cpu()
            sleep_ev = self.poll_sleep_log_events()
            telem = compute_telemetry_delta(b_st, a_st, b_mm, a_mm, a_stas, b_cpu, a_cpu, sleep_ev)

        active_mcs = telem.get("fp_mcs")
        if active_mcs is None:
            active_mcs = telem.get("cur_l1_mcs") if p["mlo_mode"] == "link1" else telem.get("cur_l0_mcs")
        gi_idx = telem.get("fp_gi") if telem.get("fp_gi") is not None else 0
        prate = phy_rate_mbps(p["bw_mhz"], active_mcs, gi_idx=gi_idx) if active_mcs is not None else None
        eff = mac_efficiency_pct(r.get("mbps"), p["bw_mhz"], active_mcs, gi_idx=gi_idx)
        first_ratio, dip_flag = detect_cold_start_dip(r.get("ivs"))
        doze_flag, doze_reason = detect_mlo_doze(p["mlo_mode"], p["direction"], r.get("mbps", 0.0), telem)

        rec: Dict[str, Any] = {
            "location": self.args.location,
            "distance_m": self.args.distance_m,
            "environment": self.args.environment,
            "channel": self.args.channel,
            "l1_channel": self.args.l1_channel,
            "stage": step.stage,
            "tag": step.tag,
            "proto": p["proto"],
            "direction": p["direction"],
            "streams": p["streams"],
            "bw_mhz": p["bw_mhz"],
            "sec": p["sec"],
            "mlo_mode": p["mlo_mode"],
            "arf_mode": p["arf_mode"],
            "max_eht_mcs": p["max_eht_mcs"],
            "forced_mcs": p["forced_mcs"],
            "active_mcs": active_mcs,
            "cur_l0_mcs": telem.get("cur_l0_mcs"),
            "cur_l1_mcs": telem.get("cur_l1_mcs"),
            "mbps": r.get("mbps", 0.0),
            "peak_1s_mbps": r.get("peak_1s", 0.0),
            "first_sec_ratio": first_ratio,
            "cold_start_dip": dip_flag,
            "phy_mbps": prate,
            "mac_eff_pct": eff,
            "loss_pct": r.get("loss_pct"),
            "jitter_ms": r.get("jitter_ms"),
            "tcp_retr": r.get("retr"),
            "ivs": r.get("ivs"),
            "fp_mpdu": telem.get("fp_mpdu"),
            "fp_retx_pct": telem.get("fp_retx_pct"),
            "fp_bato_pct": telem.get("fp_bato_pct"),
            "rssi_l0_dbm": telem.get("rssi_l0_dbm"),
            "rssi_l1_dbm": telem.get("rssi_l1_dbm"),
            "tx_l0": telem.get("tx_l0"),
            "tx_l1": telem.get("tx_l1"),
            "l1_hw_acks": telem.get("l1_hw_acks"),
            "l1_enabled": telem.get("l1_enabled"),
            "ba_links": telem.get("ba_links"),
            "l0_sleep_events": telem.get("l0_sleep_events"),
            "mlo_doze_flagged": doze_flag,
            "mlo_doze_reason": doze_reason,
            "dma_err": telem.get("dma_err"),
            "mic_fail": telem.get("mic_fail"),
            "rx_replay": telem.get("rx_replay"),
            "ba_stalls": telem.get("ba_stalls"),
            "sys_cpu_pct": telem.get("sys_cpu_pct"),
            "swifi_cpu_pct": telem.get("swifi_cpu_pct"),
            "err": r.get("err"),
        }
        doze_s = f" | DOZE[{doze_reason}]" if doze_flag else ""
        self.log(
            f"  [{step.stage:12s}] {step.tag:38s} | {rec['mbps']:7.2f} Mbps (pk {rec['peak_1s_mbps']:7.2f}, "
            f"eff {str(rec['mac_eff_pct']):>5s}%) | mcs={rec['active_mcs']} rssi={rec['rssi_l0_dbm']} "
            f"retx={rec['fp_retx_pct']}% | dma={rec['dma_err']} mic={rec['mic_fail']} st={rec['ba_stalls']}{doze_s}"
        )
        time.sleep(0.3)
        return rec

    def execute_overhead_check(self, step: BenchStep) -> Dict[str, Any]:
        """Run matched A/B/B/A pairs (telemetry off vs boundary) to verify < 0.5% delta."""
        p = step.params
        pairs = max(1, int(p["pairs"]))
        base_vals: List[float] = []
        telem_vals: List[float] = []
        probe_step = BenchStep(
            kind="iperf", stage="OVERHEAD", tag="overhead_probe",
            params={
                "bw_mhz": p["bw_mhz"], "sec": "wpa3", "proto": "udp", "direction": "dl",
                "arf_mode": "fixed", "forced_mcs": p["forced_mcs"], "max_eht_mcs": 12,
                "streams": 1, "udp_mbps": p["udp_mbps"], "udp_len": 1472, "sock_win": "4M",
                "dur": p["dur"], "omit": p["omit"], "prewarm": False,
                "mlo_mode": "link0", "mlo_keepalive": False,
            },
        )
        # Pre-warm once before A/B pairs
        self.configure_arf_mode("link0", 12, p["forced_mcs"])
        self.run_iperf(dur=3, omit=0, reverse=True, udp_mbps=p["udp_mbps"])
        # Interleave A/B then B/A to cancel drift
        order = [("A", "B") if i % 2 == 0 else ("B", "A") for i in range(pairs)]
        for pair_idx, seq in enumerate(order, 1):
            for mode in seq:
                if mode == "A":
                    probe_step.tag = f"overhead_pair{pair_idx}_none"
                    rec = self.execute_iperf_step(probe_step, telemetry_override="none")
                    base_vals.append(rec["mbps"])
                else:
                    probe_step.tag = f"overhead_pair{pair_idx}_boundary"
                    rec = self.execute_iperf_step(probe_step, telemetry_override="boundary")
                    telem_vals.append(rec["mbps"])
                self.rows.append(rec)
        res = evaluate_overhead_ab(base_vals, telem_vals, threshold_pct=0.5)
        self.log(
            f"  [OVERHEAD A/B] baseline={res['baseline_mean_mbps']} Mbps vs telemetry={res['telemetry_mean_mbps']} Mbps "
            f"| delta={res['delta_pct']:+.3f}% (< {res['threshold_pct']}%: {'PASS' if res['passed'] else 'FAIL'})"
        )
        return res

    def run(self, steps: Sequence[BenchStep]) -> Dict[str, Any]:
        t0 = time.time()
        st0 = self.api_get("/api/v1/status")
        mm0 = self.api_get("/api/v1/hardware/mmio")
        self._initial_config_patch = _cfg_patch(
            self.args, min(160, max_legal_5g_bw(self.args.channel)), None, "wpa3", "link0", l0_max_mcs=13
        )
        self.metadata = {
            "schema_version": SCHEMA_VERSION,
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "location": self.args.location,
            "distance_m": self.args.distance_m,
            "environment": self.args.environment,
            "channel": self.args.channel,
            "l1_channel": self.args.l1_channel,
            "notes": self.args.notes,
            "suite": self.args.suite,
            "telemetry_mode": self.args.telemetry,
            "warmup_sec": self.args.warmup_sec,
            "prewarm_sec": self.args.prewarm_sec,
            "duration_sec": self.args.duration_sec,
            "mlo_keepalive_hz": self.args.mlo_keepalive_hz,
            "swifi_version": st0.get("version"),
            "swifi_build": st0.get("build"),
            "bitstream_sha256": (st0.get("operating_set") or {}).get("bitstream_sha256"),
            "operating_set": st0.get("operating_set"),
            "rfdc_initial": mm0.get("rfdc"),
            "sta_info": self.get_phone_info(),
            "channel_baseline": {},
        }
        self.restart_iperf_server()
        self.log(f"=== SWiFi Formal Benchmark ({self.args.suite}) @ {self.args.location} (build={st0.get('build')}) ===")

        try:
            for step in steps:
                if step.kind == "connect":
                    p = step.params
                    self.log(f"\n--- [{step.stage}] Connect {step.tag} (sec={p['sec']}, bw={p['bw_mhz']}M, mlo={p['mlo_mode']}) ---")
                    t_assoc = self.clean_connect(p["sec"], p["patch"], p["bssid"])
                    ip = self.get_phone_ip()
                    self.log(f"  Associated in {t_assoc}s (ip={ip})")
                elif step.kind == "config":
                    self.apply_cfg(step.params["patch"])
                elif step.kind == "baseline":
                    st = self.api_get("/api/v1/status")
                    mm = self.api_get("/api/v1/hardware/mmio")
                    stas = self.api_get("/api/v1/stations")
                    snap, isum = self.capture_isac_snapshot(window_s=1.0)
                    sta0 = (stas.get("stations") or [{}])[0]
                    self.metadata["sta_info"].update({
                        "hostname": sta0.get("hostname"),
                        "mac": sta0.get("mac"),
                        "mld_mac": sta0.get("mld_mac"),
                        "ip": sta0.get("ip"),
                        "phy_mode": sta0.get("phy_mode"),
                        "active_links": sta0.get("active_links"),
                    })
                    self.metadata["channel_baseline"] = {
                        "rssi_dbm": sta0.get("rssi_dbm"),
                        "cca_l0": mm.get("cca_l0"),
                        "cca_l1": mm.get("cca_l1"),
                        "cca_idle_energy_mean": isum.get("cca_idle_energy_mean"),
                        "cca_idle_energy_max": isum.get("cca_idle_energy_max"),
                        "cir_snr_db": isum.get("cir_snr_db"),
                        "delay_spread_ns": isum.get("delay_spread_ns"),
                        "rfdc": mm.get("rfdc"),
                        "wan_link_up": (mm.get("eth_csr") or {}).get("link_up"),
                        "phy_abi_rev": (st.get("hardware") or {}).get("phy_abi_rev"),
                    }
                    self.log(
                        f"  [BASELINE] RSSI={sta0.get('rssi_dbm')} CCA_L0={mm.get('cca_l0')} "
                        f"idleE={isum.get('cca_idle_energy_mean')} CIR_SNR={isum.get('cir_snr_db')} dB"
                    )
                elif step.kind == "iperf":
                    rec = self.execute_iperf_step(step)
                    self.rows.append(rec)
                elif step.kind == "rtt_wire":
                    res = self.run_ping_cdf(self.args.iperf_host, count=step.params["count"], interval=self.args.rtt_interval_s)
                    self.rtt_results[step.tag] = res
                    self.log(f"  [RTT WIRE] p50={res['p50_ms']} p99={res['p99_ms']} ms loss={res['loss_pct']}%")
                elif step.kind == "rtt_idle":
                    phone_ip = self.get_phone_ip()
                    if phone_ip:
                        time.sleep(1.0)
                        res = self.run_ping_cdf(phone_ip, count=step.params["count"], interval=self.args.rtt_interval_s)
                        self.rtt_results[step.tag] = res
                        self.log(f"  [RTT IDLE] p50={res['p50_ms']} p99={res['p99_ms']} ms loss={res['loss_pct']}%")
                elif step.kind == "rtt_loaded":
                    phone_ip = self.get_phone_ip()
                    if phone_ip:
                        p = step.params
                        self.configure_arf_mode("link0", 12, 11)
                        bg: Dict[str, Any] = {}

                        def _bg_load() -> None:
                            if p["bg_proto"] == "udp":
                                bg["res"] = self.run_iperf(dur=10, omit=1, reverse=True, udp_mbps=p["bg_udp_mbps"])
                            else:
                                bg["res"] = self.run_iperf(dur=10, omit=1, streams=p.get("bg_streams", 1), reverse=True)

                        th = threading.Thread(target=_bg_load, daemon=True)
                        th.start()
                        time.sleep(2.0)
                        res = self.run_ping_cdf(
                            phone_ip, count=p["count"], interval=self.args.rtt_interval_s, tos=p["tos"]
                        )
                        th.join(timeout=30)
                        res["bg_mbps"] = (bg.get("res") or {}).get("mbps")
                        self.rtt_results[step.tag] = res
                        self.log(
                            f"  [RTT LOAD {step.tag}] bg={res['bg_mbps']} Mbps | "
                            f"p50={res['p50_ms']} p99={res['p99_ms']} ms loss={res['loss_pct']}%"
                        )
                elif step.kind == "isac_snapshot":
                    snap, isum = self.capture_isac_snapshot(window_s=step.params["window_s"])
                    self.isac_snapshot = snap
                    self.isac_summary = isum
                    self.log(
                        f"  [ISAC] frames={isum['total_frames']} rate={isum['measured_rate_hz']} Hz "
                        f"tones={isum['n_subcarriers']} CIR_SNR={isum['cir_snr_db']} dB spread={isum['delay_spread_ns']} ns"
                    )
                elif step.kind == "overhead_check":
                    self.overhead_result = self.execute_overhead_check(step)

            st_end = self.api_get("/api/v1/status")
            mm_end = self.api_get("/api/v1/hardware/mmio")
            cum_health = {
                "uptime_s": st_end.get("uptime_s"),
                "tx_dma_err": (st_end.get("stats") or {}).get("tx_dma_err"),
                "rx_mic_fail": (st_end.get("stats") or {}).get("rx_mic_fail"),
                "rx_replay": (st_end.get("stats") or {}).get("rx_replay"),
                "ba_stall_recoveries": (st_end.get("fastpath") or {}).get("ba_stall_recoveries"),
                "eth_link_up": (mm_end.get("eth_csr") or {}).get("link_up"),
            }
            return {
                "elapsed_s": round(time.time() - t0, 1),
                "metadata": self.metadata,
                "rows": self.rows,
                "rtt_cdf": {k: {rk: rv for rk, rv in v.items() if rk != "samples_ms"} for k, v in self.rtt_results.items()},
                "isac_summary": self.isac_summary,
                "overhead_check": self.overhead_result,
                "cumulative_health": cum_health,
            }
        finally:
            self.teardown()

    def teardown(self) -> None:
        """Always stop iperf3/keepalives and restore standing router config cleanly."""
        subprocess.run(["pkill", "-x", "iperf3"], check=False)
        try:
            self.adb("killall iperf3 2>/dev/null || true", timeout=5)
            subprocess.run(
                [
                    "ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", self.args.rfsoc_host,
                    f"sudo pkill -f 'ping -Q {AC_VO_TOS}' 2>/dev/null || true",
                ],
                capture_output=True, text=True, timeout=6, check=False,
            )
        except Exception:
            pass
        if not self.args.no_restore and self._initial_config_patch:
            try:
                self.set_force_mcs(None)
                self.apply_cfg(self._initial_config_patch)
            except Exception as e:
                self.log(f"  [TEARDOWN] Note: config restore skipped ({e})")


# ---------------------------------------------------------------------------
# Bundle Writer (JSON / CSV / Markdown with Strict Secret Scrubbing)
# ---------------------------------------------------------------------------

def render_summary_markdown(bundle: Dict[str, Any]) -> str:
    """Render clean human/paper-ready Markdown report from a benchmark bundle."""
    meta = bundle.get("metadata") or {}
    rows = bundle.get("rows") or []
    rtts = bundle.get("rtt_cdf") or {}
    isac = bundle.get("isac_summary") or {}
    health = bundle.get("cumulative_health") or {}
    overhead = bundle.get("overhead_check")
    base = meta.get("channel_baseline") or {}

    lines = [
        f"# SWiFi Benchmark Report — `{meta.get('location', 'unknown')}`",
        "",
        f"- **Timestamp (UTC):** `{meta.get('timestamp_utc', '')}` | **Suite:** `{meta.get('suite', '')}` | **Elapsed:** `{bundle.get('elapsed_s', 0)} s`",
        f"- **Location / Environment:** `{meta.get('location')}` (`{meta.get('environment')}`, distance `{meta.get('distance_m')} m`)",
        f"- **Channels:** Link 0 = 5 GHz Ch `{meta.get('channel')}`, Link 1 = 2.4 GHz Ch `{meta.get('l1_channel')}`",
        f"- **Software / Bitstream:** `swifi {meta.get('swifi_version')} ({meta.get('swifi_build')})` | bit SHA-256 `{(meta.get('bitstream_sha256') or '')[:16]}...`",
        f"- **Channel Baseline:** RSSI `{base.get('rssi_dbm')}` dBm | CCA L0 `{base.get('cca_l0')}` | Idle Energy `{base.get('cca_idle_energy_mean')}` | CIR SNR `{base.get('cir_snr_db')}` dB",
    ]
    if meta.get("notes"):
        lines.append(f"- **Notes:** {meta['notes']}")

    if rows:
        lines += [
            "",
            "## Throughput & Hardware Telemetry",
            "",
            "| Stage | Tag | Mode | BW | Sec | ARF / MCS | Goodput (Mbps) | 1s Peak | Eff % | Retx % | RSSI | Health (dma/mic/st) | Flags |",
            "|---|---|---|---:|---|---|---:|---:|---:|---:|---:|---|---|",
        ]
        for r in rows:
            mcs_str = f"{r.get('arf_mode')} (M{r.get('active_mcs')})"
            flag = "DOZE" if r.get("mlo_doze_flagged") else ("COLD_DIP" if r.get("cold_start_dip") else "OK")
            if r.get("err"):
                flag = f"ERR:{r['err'][:20]}"
            lines.append(
                f"| `{r.get('stage')}` | `{r.get('tag')}` | {str(r.get('proto', '')).upper()} {str(r.get('direction', '')).upper()} "
                f"| {r.get('bw_mhz')}M | {r.get('sec')} | {mcs_str} "
                f"| **{r.get('mbps', 0.0):.2f}** | {r.get('peak_1s_mbps', 0.0):.2f} "
                f"| {r.get('mac_eff_pct') if r.get('mac_eff_pct') is not None else '—'} "
                f"| {r.get('fp_retx_pct') if r.get('fp_retx_pct') is not None else '—'} "
                f"| {r.get('rssi_l0_dbm') if r.get('rssi_l0_dbm') is not None else '—'} "
                f"| `{r.get('dma_err')}/{r.get('mic_fail')}/{r.get('ba_stalls')}` | {flag} |"
            )

    if rtts:
        lines += [
            "",
            "## Latency / RTT CDF",
            "",
            "| Condition | TOS | BG Load (Mbps) | Loss % | Min | p50 | p95 | p99 | Max | Jitter (ms) |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for k, v in rtts.items():
            lines.append(
                f"| `{k}` | `{v.get('tos') or 'BE'}` | {v.get('bg_mbps') if v.get('bg_mbps') is not None else '—'} "
                f"| {v.get('loss_pct')}% | {v.get('min_ms')} | **{v.get('p50_ms')}** | {v.get('p95_ms')} "
                f"| **{v.get('p99_ms')}** | {v.get('max_ms')} | {v.get('jitter_ms')} |"
            )

    if isac:
        lines += [
            "",
            "## Live IEEE 802.11bf ISAC Snapshot",
            "",
            f"- **CSI Frames:** `{isac.get('total_frames')}` (`{isac.get('measured_rate_hz')} Hz`) | **Subcarriers:** `{isac.get('n_subcarriers')}` (`{isac.get('csi_fmt')} {isac.get('csi_bw_mhz')} MHz`)",
            f"- **CIR SNR:** `{isac.get('cir_snr_db')} dB` (dyn range `{isac.get('cir_dyn_range_db')} dB`) | **Dominant Delay:** `{isac.get('dominant_delay_ns')} ns` | **Delay Spread:** `{isac.get('delay_spread_ns')} ns`",
            f"- **Doppler:** `{isac.get('doppler_hz')} Hz` (fs=`{isac.get('doppler_fs_hz')} Hz`) | **Presence:** `{isac.get('presence')}` | **Blockage Risk:** `{isac.get('blockage_risk')}`",
        ]

    if overhead:
        verdict = "PASS" if overhead.get("passed") else "FAIL"
        lines += [
            "",
            "## Telemetry Overhead Self-Test (A/B)",
            "",
            f"- **Verdict:** **{verdict}** (`delta = {overhead.get('delta_pct'):+.3f}%`, threshold `< {overhead.get('threshold_pct')}%`)",
            f"- Baseline (`telemetry=none`): `{overhead.get('baseline_mean_mbps')} Mbps` vs Active (`boundary`): `{overhead.get('telemetry_mean_mbps')} Mbps`",
        ]

    if health:
        lines += [
            "",
            "## Cumulative Silicon Health",
            "",
            f"- `tx_dma_err={health.get('tx_dma_err')}` | `rx_mic_fail={health.get('rx_mic_fail')}` | "
            f"`rx_replay={health.get('rx_replay')}` | `ba_stall_recoveries={health.get('ba_stall_recoveries')}` | "
            f"`eth_link_up={health.get('eth_link_up')}`",
        ]
    return "\n".join(lines) + "\n"


def write_run_bundle(
    out_root: Path,
    bundle: Dict[str, Any],
    rtt_raw: Dict[str, Any],
    isac_raw: Dict[str, Any],
    scrubber: SecretScrubber,
    ts_str: Optional[str] = None,
) -> Path:
    """Write all 6 scrubbed output files into `<out_root>/<YYYYMMDD_HHMMSS>_<location>/`."""
    meta = bundle.get("metadata") or {}
    stamp = ts_str or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    run_dir = out_root / f"{stamp}_{sanitize_tag(str(meta.get('location', 'run')))}"
    run_dir.mkdir(parents=True, exist_ok=True)

    def _wjson(name: str, obj: Any) -> None:
        clean = scrubber.scrub_obj(obj)
        text = scrubber.scrub_text(json.dumps(clean, indent=2, sort_keys=False) + "\n")
        (run_dir / name).write_text(text, encoding="utf-8")

    _wjson("metadata.json", meta)
    _wjson("results.json", bundle)
    _wjson("rtt_cdf.json", rtt_raw)
    _wjson("isac_snapshot.json", {"summary": bundle.get("isac_summary") or {}, "raw": isac_raw})

    # summary.csv
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for row in (bundle.get("rows") or []):
        writer.writerow(scrubber.scrub_obj(row))
    (run_dir / "summary.csv").write_text(scrubber.scrub_text(buf.getvalue()), encoding="utf-8")

    # summary.md
    md = render_summary_markdown(scrubber.scrub_obj(bundle))
    (run_dir / "summary.md").write_text(scrubber.scrub_text(md), encoding="utf-8")
    return run_dir


# ---------------------------------------------------------------------------
# Cross-Location Aggregator (`--compare`)
# ---------------------------------------------------------------------------

def _load_run_bundle(path_str: str) -> Tuple[str, Dict[str, Any]]:
    p = Path(path_str)
    res_path = p / "results.json" if p.is_dir() else p
    if not res_path.exists():
        raise FileNotFoundError(f"Cannot find results.json at {res_path}")
    data = json.loads(res_path.read_text(encoding="utf-8"))
    run_id = p.name if p.is_dir() else p.parent.name
    # Merge standalone metadata/rtt if missing from results.json
    if p.is_dir():
        for fname, key in [
            ("metadata.json", "metadata"),
            ("rtt_cdf.json", "rtt_cdf"),
        ]:
            fp = p / fname
            if key not in data and fp.exists():
                data[key] = json.loads(fp.read_text(encoding="utf-8"))
    return run_id, data


def extract_comparison_row(run_id: str, bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Extract standardized side-by-side headline metrics from one completed run."""
    meta = bundle.get("metadata") or {}
    base = meta.get("channel_baseline") or {}
    rows = bundle.get("rows") or []
    rtts = bundle.get("rtt_cdf") or {}
    isac = bundle.get("isac_summary") or {}
    health = bundle.get("cumulative_health") or {}

    def _best(pred: Any) -> Optional[Dict[str, Any]]:
        cand = [r for r in rows if pred(r) and r.get("mbps") is not None]
        return max(cand, key=lambda r: float(r["mbps"])) if cand else None

    udp_dl_wpa3 = _best(lambda r: r.get("proto") == "udp" and r.get("direction") == "dl" and r.get("sec") == "wpa3" and r.get("mlo_mode", "link0") == "link0")
    if not udp_dl_wpa3:
        udp_dl_wpa3 = _best(lambda r: r.get("proto") == "udp" and r.get("direction") == "dl")
    arf12 = _best(lambda r: r.get("proto") == "udp" and r.get("direction") == "dl" and r.get("arf_mode") == "arf_cap12" and r.get("mlo_mode", "link0") == "link0")
    tcp_p1 = _best(lambda r: r.get("proto") == "tcp" and r.get("direction") == "dl" and (r.get("streams") == 1 or "_p1" in str(r.get("tag", ""))) and r.get("mlo_mode", "link0") == "link0" and r.get("sec") == "wpa3")
    tcp_p4 = _best(lambda r: r.get("proto") == "tcp" and r.get("direction") == "dl" and (r.get("streams") == 4 or "_p4" in str(r.get("tag", ""))) and r.get("mlo_mode", "link0") == "link0" and r.get("sec") == "wpa3")
    udp_ul = _best(lambda r: r.get("proto") == "udp" and r.get("direction") == "ul" and r.get("sec") == "wpa3")
    mlo_tcp = _best(lambda r: r.get("proto") == "tcp" and r.get("direction") == "dl" and r.get("mlo_mode") in ("stripe", "steer"))

    # RSSI from baseline or best UDP row
    rssi_l0 = (base.get("rssi_dbm") or {}).get("0") if isinstance(base.get("rssi_dbm"), dict) else None
    if rssi_l0 is None and udp_dl_wpa3:
        rssi_l0 = udp_dl_wpa3.get("rssi_l0_dbm")

    # Idle & Loaded RTT
    idle_rtt = next((v for k, v in rtts.items() if "idle" in k), None)
    load_rtts = [(k, v) for k, v in rtts.items() if "load" in k]
    load_rtt = load_rtts[-1][1] if load_rtts else None

    h_err = sum(int(health.get(k) or 0) for k in ("tx_dma_err", "rx_mic_fail", "ba_stall_recoveries"))
    doze_cnt = sum(1 for r in rows if r.get("mlo_doze_flagged"))

    return {
        "run_id": run_id,
        "location": meta.get("location", run_id),
        "distance_m": meta.get("distance_m"),
        "environment": meta.get("environment"),
        "channel": meta.get("channel"),
        "l1_channel": meta.get("l1_channel"),
        "rssi_l0_dbm": rssi_l0,
        "peak_udp_dl_mbps": udp_dl_wpa3.get("mbps") if udp_dl_wpa3 else None,
        "peak_udp_mcs": udp_dl_wpa3.get("active_mcs") if udp_dl_wpa3 else None,
        "peak_udp_retx_pct": udp_dl_wpa3.get("fp_retx_pct") if udp_dl_wpa3 else None,
        "arf_cap12_udp_mbps": arf12.get("mbps") if arf12 else None,
        "tcp_dl_p1_mbps": tcp_p1.get("mbps") if tcp_p1 else None,
        "tcp_dl_p4_mbps": tcp_p4.get("mbps") if tcp_p4 else None,
        "udp_ul_mbps": udp_ul.get("mbps") if udp_ul else None,
        "mlo_tcp_p4_mbps": mlo_tcp.get("mbps") if mlo_tcp else None,
        "idle_rtt_p50_ms": idle_rtt.get("p50_ms") if idle_rtt else None,
        "idle_rtt_p99_ms": idle_rtt.get("p99_ms") if idle_rtt else None,
        "load_rtt_p50_ms": load_rtt.get("p50_ms") if load_rtt else None,
        "load_rtt_p99_ms": load_rtt.get("p99_ms") if load_rtt else None,
        "cir_snr_db": isac.get("cir_snr_db") if isac.get("cir_snr_db") is not None else base.get("cir_snr_db"),
        "delay_spread_ns": isac.get("delay_spread_ns") if isac.get("delay_spread_ns") is not None else base.get("delay_spread_ns"),
        "health_errors": h_err,
        "doze_flags": doze_cnt,
    }


def render_comparison_markdown(comp_rows: Sequence[Dict[str, Any]]) -> str:
    """Render side-by-side cross-location Markdown table."""
    lines = [
        "# SWiFi Cross-Location / Channel Benchmark Comparison",
        "",
        "| Location | Dist (m) | Env | Ch (L0/L1) | RSSI (dBm) | Peak UDP DL (Mbps) | MCS | Retx % | ARF12 UDP | TCP (-P 1) / (-P 4) | UDP UL | MLO TCP (-P 4) | Idle RTT p50/p99 | Load RTT p50/p99 | CIR SNR (dB) | Health Err / Doze |",
        "|---|---:|---|---|---:|---:|---:|---:|---:|---|---:|---:|---|---|---:|---|",
    ]

    def _f(v: Any, fmt: str = ".2f") -> str:
        if v is None:
            return "—"
        try:
            return format(float(v), fmt)
        except (TypeError, ValueError):
            return str(v)

    for r in comp_rows:
        ch = f"{r['channel']}/{r['l1_channel']}"
        tcp_pair = f"{_f(r['tcp_dl_p1_mbps'], '.1f')} / {_f(r['tcp_dl_p4_mbps'], '.1f')}"
        idle_pair = f"{_f(r['idle_rtt_p50_ms'], '.2f')} / {_f(r['idle_rtt_p99_ms'], '.2f')}"
        load_pair = f"{_f(r['load_rtt_p50_ms'], '.2f')} / {_f(r['load_rtt_p99_ms'], '.2f')}"
        lines.append(
            f"| `{r['location']}` | {_f(r['distance_m'], '.1f')} | {r['environment'] or '—'} | `{ch}` "
            f"| {_f(r['rssi_l0_dbm'], '.0f')} | **{_f(r['peak_udp_dl_mbps'])}** | {r['peak_udp_mcs'] if r['peak_udp_mcs'] is not None else '—'} "
            f"| {_f(r['peak_udp_retx_pct'])} | {_f(r['arf_cap12_udp_mbps'])} | {tcp_pair} "
            f"| {_f(r['udp_ul_mbps'])} | {_f(r['mlo_tcp_p4_mbps'])} | {idle_pair} | {load_pair} "
            f"| {_f(r['cir_snr_db'], '.1f')} "
            f"| `{r['health_errors']} / {r['doze_flags']}` |"
        )
    return "\n".join(lines) + "\n"


def compare_runs(
    run_paths: Sequence[str],
    out_dir: Optional[Path] = None,
    scrubber: Optional[SecretScrubber] = None,
) -> Tuple[List[Dict[str, Any]], str, str]:
    """Aggregate multiple completed run bundles into CSV + Markdown comparison tables."""
    scrub = scrubber or SecretScrubber()
    comp_rows: List[Dict[str, Any]] = []
    for rp in run_paths:
        run_id, bundle = _load_run_bundle(rp)
        comp_rows.append(extract_comparison_row(run_id, bundle))

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COMPARE_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for row in comp_rows:
        writer.writerow(scrub.scrub_obj(row))
    csv_text = scrub.scrub_text(buf.getvalue())
    md_text = scrub.scrub_text(render_comparison_markdown(comp_rows))

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "comparison.csv").write_text(csv_text, encoding="utf-8")
        (out_dir / "comparison.md").write_text(md_text, encoding="utf-8")
    return comp_rows, csv_text, md_text


# ---------------------------------------------------------------------------
# CLI Argument Parser & Entry Point
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="swifi_bench.py",
        description="SWiFi Formal Multi-Location / Multi-Channel OTA Benchmark Harness",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    # Campaign / location metadata
    g_meta = p.add_argument_group("Location & Channel Campaign Metadata")
    g_meta.add_argument("--location", default="bench_los_1m", help="Location/campaign tag (e.g. los_1m, nlos_office_8m, ch149_clean)")
    g_meta.add_argument("--distance-m", type=float, default=1.0, help="AP-to-STA physical distance in meters")
    g_meta.add_argument("--environment", choices=VALID_ENVIRONMENTS, default="los", help="Propagation environment class")
    g_meta.add_argument("--channel", type=int, default=36, help="Link 0 5 GHz primary channel")
    g_meta.add_argument("--l1-channel", type=int, default=6, help="Link 1 2.4 GHz primary channel")
    g_meta.add_argument("--notes", default="", help="Free-form campaign notes")
    g_meta.add_argument("--out-dir", type=Path, default=Path("swifi_bench_runs"), help="Root output directory for run bundles")

    # Suite & execution controls
    g_suite = p.add_argument_group("Suite, Steady-State & Telemetry Controls")
    g_suite.add_argument("--suite", choices=VALID_SUITES, default="location", help="Benchmark suite to execute")
    g_suite.add_argument("--duration-sec", type=int, default=10, help="Measured iperf3 window duration (seconds)")
    g_suite.add_argument("--warmup-sec", type=int, default=2, help="iperf3 omit warmup window (-O) in seconds")
    g_suite.add_argument("--prewarm-sec", type=int, default=2, help="Short pre-warm burst after config/MCS/BW change (0 to disable)")
    g_suite.add_argument("--mlo-keepalive-hz", type=float, default=8.0, help="AC_VO (-Q 0xc0) keepalive rate during UDP MLO tests (Hz)")
    g_suite.add_argument("--telemetry", choices=VALID_TELEMETRY_MODES, default="boundary", help="Telemetry mode (boundary = 0% overhead)")
    g_suite.add_argument("--check-telemetry-overhead", action="store_true", help="Run matched A/B overhead self-test (< 0.5% delta check)")
    g_suite.add_argument("--overhead-pairs", type=int, default=2, help="Number of interleaved A/B pairs for --check-telemetry-overhead")
    g_suite.add_argument("--rtt-count", type=int, default=500, help="ICMP packets per RTT CDF condition")
    g_suite.add_argument("--rtt-interval-s", type=float, default=0.005, help="ICMP pacing interval in seconds")
    g_suite.add_argument("--dry-run", action="store_true", help="Validate args and print exact test plan without touching hardware")
    g_suite.add_argument("--no-restore", action="store_true", help="Skip restoring standing router config on teardown")

    # Cross-location comparison
    g_cmp = p.add_argument_group("Cross-Location Aggregator")
    g_cmp.add_argument("--compare", nargs="+", metavar="RUN_DIR", help="Compare two or more completed run dirs / results.json files")
    g_cmp.add_argument("--compare-out", type=Path, default=None, help="Directory to write comparison.csv and comparison.md")

    # Testbed endpoints & credentials
    g_hw = p.add_argument_group("Testbed Endpoints & Credentials")
    g_hw.add_argument("--api", default=os.environ.get("SWIFI_API_URL", "http://10.100.0.2:8080"), help="SWiFi AP REST API base URL")
    g_hw.add_argument("--rfsoc-host", default=os.environ.get("SWIFI_RFSOC_HOST", "rfsoc"), help="SSH host for RFSoC 4x2 (CPU/ping)")
    g_hw.add_argument("--iperf-host", default=os.environ.get("SWIFI_IPERF_HOST", "10.100.0.1"), help="100GbE peer iperf3 server bind IP")
    g_hw.add_argument("--iperf-port", type=int, default=5201, help="iperf3 TCP/UDP port")
    g_hw.add_argument("--adb-serial", default=os.environ.get("SWIFI_ADB_SERIAL", ""), help="ADB device serial for smartphone STA (or set $SWIFI_ADB_SERIAL)")
    g_hw.add_argument("--ssid", default="SWiFi", help="AP SSID")
    g_hw.add_argument("--l0-bssid", default="02:53:44:58:01:08", help="Link 0 5 GHz BSSID")
    g_hw.add_argument("--l1-bssid", default="02:53:44:58:01:09", help="Link 1 2.4 GHz BSSID")
    g_hw.add_argument("--vop-l0", type=int, default=40500, help="Link 0 RF-DAC VOP (uA)")
    g_hw.add_argument("--vop-l1", type=int, default=40500, help="Link 1 RF-DAC VOP (uA)")
    g_hw.add_argument("--qmc-l0", type=float, default=2.0, help="Link 0 TX QMC gain")
    g_hw.add_argument("--qmc-l1", type=float, default=2.0, help="Link 1 TX QMC gain")
    g_hw.add_argument("--psk-env", default="SWIFI_PSK", help="Environment variable holding WPA3 passphrase")
    g_hw.add_argument("--psk-file", default=None, help="File path containing WPA3 passphrase (never logged)")
    g_hw.add_argument("--psk-from-rfsoc", action="store_true", help="Fallback to reading passphrase from RFSoC router_config.json")
    return p


def validate_args(args: argparse.Namespace) -> None:
    if args.channel not in VALID_5G_CHANNELS:
        raise ValueError(f"Invalid 5 GHz channel {args.channel}; valid: {sorted(VALID_5G_CHANNELS)}")
    if args.l1_channel not in VALID_2G4_CHANNELS:
        raise ValueError(f"Invalid 2.4 GHz channel {args.l1_channel}; valid: 1..13")
    if args.distance_m < 0:
        raise ValueError("--distance-m must be >= 0")
    if args.duration_sec < 1:
        raise ValueError("--duration-sec must be >= 1")
    if args.warmup_sec < 0 or args.prewarm_sec < 0:
        raise ValueError("--warmup-sec and --prewarm-sec must be >= 0")
    if not (1.0 <= args.mlo_keepalive_hz <= 20.0):
        raise ValueError("--mlo-keepalive-hz must be in [1.0, 20.0]")
    if args.rtt_count < 1 or args.rtt_interval_s <= 0:
        raise ValueError("--rtt-count must be >= 1 and --rtt-interval-s > 0")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.compare:
        comp_rows, _, md_text = compare_runs(args.compare, out_dir=args.compare_out)
        print(md_text, end="")
        if args.compare_out:
            print(f"\nWrote comparison.csv and comparison.md ({len(comp_rows)} runs) to {args.compare_out}")
        return 0

    try:
        validate_args(args)
    except ValueError as e:
        parser.error(str(e))

    steps = build_suite_plan(args)
    if args.dry_run:
        print(format_dry_run_plan(args, steps))
        return 0

    psk = load_passphrase(
        psk_env=args.psk_env,
        psk_file=args.psk_file,
        rfsoc_host=args.rfsoc_host,
        allow_rfsoc_read=args.psk_from_rfsoc,
    )
    scrubber = SecretScrubber([psk])
    runner = SwifiBenchRunner(args, psk=psk, scrubber=scrubber)
    bundle = runner.run(steps)
    run_dir = write_run_bundle(
        args.out_dir, bundle, runner.rtt_results, runner.isac_snapshot, scrubber
    )
    runner.log(f"\nBenchmark bundle saved cleanly to {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
