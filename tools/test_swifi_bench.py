#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 SWiFi Contributors @ UCSD
"""Offline unit tests for swifi_bench.py (zero hardware / SSH / ADB dependencies)."""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import swifi_bench as sb  # noqa: E402


class TestCliAndDryRun(unittest.TestCase):
    def _run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sb.main(argv)
        return rc, buf.getvalue()

    def test_dry_run_all_suites(self):
        for suite, min_steps in [("quick", 8), ("location", 18), ("full", 45)]:
            rc, out = self._run_cli([
                "--suite", suite,
                "--location", f"test_{suite}",
                "--distance-m", "3.5",
                "--environment", "nlos",
                "--channel", "36",
                "--l1-channel", "6",
                "--dry-run",
            ])
            self.assertEqual(rc, 0)
            self.assertIn("DRY-RUN Plan", out)
            self.assertIn(f"Suite        : {suite}", out)
            self.assertNotIn("tcp_dl_1x", out)
            self.assertNotIn("tcp_dl_4x", out)
            parser = sb.build_arg_parser()
            args = parser.parse_args(["--suite", suite, "--channel", "36"])
            steps = sb.build_suite_plan(args)
            self.assertGreaterEqual(len(steps), min_steps)

    def test_dry_run_channel_149_clamps_to_80mhz(self):
        parser = sb.build_arg_parser()
        args = parser.parse_args(["--suite", "location", "--channel", "149", "--location", "ch149_clean"])
        sb.validate_args(args)
        self.assertEqual(sb.max_legal_5g_bw(149), 80)
        steps = sb.build_suite_plan(args)
        iperf_bws = {s.params["bw_mhz"] for s in steps if s.kind == "iperf"}
        self.assertTrue(all(bw <= 80 for bw in iperf_bws))
        loaded_rates = [s.params["bg_udp_mbps"] for s in steps if s.kind == "rtt_loaded"]
        self.assertEqual(loaded_rates, [250, 400])

    def test_mlo_keepalive_guard_command(self):
        g = sb.MloKeepaliveGuard("rfsoc", "192.168.88.51", hz=8.0, enabled=True)
        cmd = g.build_command()
        self.assertEqual(cmd[:4], ["ssh", "-n", "-o", "BatchMode=yes"])
        self.assertIn("sudo ping -Q 0xc0 -i 0.125 192.168.88.51", cmd[-1])
        # Disabled guard is a no-op context manager
        with sb.MloKeepaliveGuard("rfsoc", None, hz=8.0, enabled=True) as g_off:
            self.assertFalse(g_off.enabled)

    def test_dry_run_overhead_check_plan(self):
        rc, out = self._run_cli(["--check-telemetry-overhead", "--overhead-pairs", "3", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("ab_telemetry_overhead_check", out)
        self.assertIn("pairs=3", out)

    def test_explicit_arf_modes_in_location_plan(self):
        args = sb.build_arg_parser().parse_args(["--suite", "location"])
        steps = sb.build_suite_plan(args)
        arf_modes = {s.params.get("arf_mode") for s in steps if s.kind == "iperf"}
        self.assertIn("arf_cap12", arf_modes)
        self.assertIn("arf_uncapped", arf_modes)
        self.assertIn("fixed", arf_modes)
        # Verify loaded RTT CDF always specifies AC_VO (-Q 0xc0)
        loaded_rtts = [s for s in steps if s.kind == "rtt_loaded"]
        self.assertGreaterEqual(len(loaded_rtts), 2)
        for s in loaded_rtts:
            self.assertEqual(s.params["tos"], "0xc0")
        # Verify unidirectional UDP MLO tests enable keepalive guard
        mlo_udps = [
            s for s in steps
            if s.kind == "iperf" and s.params["mlo_mode"] == "stripe" and s.params["proto"] == "udp"
        ]
        self.assertGreaterEqual(len(mlo_udps), 2)
        for s in mlo_udps:
            self.assertTrue(s.params["mlo_keepalive"])

    def test_invalid_args_rejected(self):
        args = sb.build_arg_parser().parse_args(["--channel", "99"])
        with self.assertRaises(ValueError):
            sb.validate_args(args)
        args2 = sb.build_arg_parser().parse_args(["--l1-channel", "15"])
        with self.assertRaises(ValueError):
            sb.validate_args(args2)
        args3 = sb.build_arg_parser().parse_args(["--mlo-keepalive-hz", "50"])
        with self.assertRaises(ValueError):
            sb.validate_args(args3)


class TestSecretScrubberAndCredentials(unittest.TestCase):
    def test_scrubber_redacts_all_outputs(self):
        secret = "SuperSecretSWiFiPass987!"
        scrubber = sb.SecretScrubber([secret])

        raw_bundle = {
            "elapsed_s": 12.3,
            "metadata": {
                "location": "lab_los_1m",
                "distance_m": 1.0,
                "environment": "los",
                "channel": 36,
                "l1_channel": 6,
                "notes": f"connect-network SWiFi wpa3 {secret} WIFI:T:WPA3;S:SWiFi;P:{secret};;",
                "passphrase": secret,
            },
            "rows": [
                {
                    "location": "lab_los_1m", "distance_m": 1.0, "environment": "los",
                    "channel": 36, "l1_channel": 6, "stage": "QUICK", "tag": "t1",
                    "proto": "udp", "direction": "dl", "streams": 1, "bw_mhz": 160,
                    "sec": "wpa3", "arf_mode": "fixed", "max_eht_mcs": 12,
                    "forced_mcs": 11, "active_mcs": 11, "mbps": 1040.0, "peak_1s_mbps": 1050.0,
                    "err": f"SWIFI_PSK={secret}",
                }
            ],
            "rtt_cdf": {},
            "isac_summary": {},
            "cumulative_health": {},
        }
        with tempfile.TemporaryDirectory() as td:
            run_dir = sb.write_run_bundle(Path(td), raw_bundle, {}, {}, scrubber, ts_str="20261224_120000")
            expected_files = {
                "metadata.json", "results.json", "summary.csv", "summary.md",
                "rtt_cdf.json", "isac_snapshot.json",
            }
            self.assertEqual({p.name for p in run_dir.iterdir()}, expected_files)
            for fname in expected_files:
                text = (run_dir / fname).read_text(encoding="utf-8")
                self.assertNotIn(secret, text, f"Secret leaked in {fname}")

    def test_load_passphrase_env_and_file(self):
        with tempfile.TemporaryDirectory() as td:
            pf = Path(td) / "psk.txt"
            pf.write_text("file_secret_val\n", encoding="utf-8")
            self.assertEqual(sb.load_passphrase(psk_file=str(pf)), "file_secret_val")

        old = os.environ.get("TEST_SWIFI_PSK_ENV")
        try:
            os.environ["TEST_SWIFI_PSK_ENV"] = "env_secret_val"
            self.assertEqual(sb.load_passphrase(psk_env="TEST_SWIFI_PSK_ENV"), "env_secret_val")
            del os.environ["TEST_SWIFI_PSK_ENV"]
            with self.assertRaises(RuntimeError):
                sb.load_passphrase(psk_env="TEST_SWIFI_PSK_ENV", allow_rfsoc_read=False)
        finally:
            if old is not None:
                os.environ["TEST_SWIFI_PSK_ENV"] = old


class TestPhyRateAndRttMath(unittest.TestCase):
    def test_ieee_80211be_1ss_phy_rates(self):
        # Exact IEEE 802.11be 1-SS 0.8 us GI (T_sym = 13.6 us)
        self.assertEqual(sb.phy_rate_mbps(20, 11), 143.38)
        self.assertEqual(sb.phy_rate_mbps(20, 12), 154.85)
        self.assertEqual(sb.phy_rate_mbps(20, 13), 172.06)
        self.assertEqual(sb.phy_rate_mbps(40, 11), 286.76)
        self.assertEqual(sb.phy_rate_mbps(80, 11), 600.49)
        self.assertEqual(sb.phy_rate_mbps(160, 7), 720.59)
        self.assertEqual(sb.phy_rate_mbps(160, 11), 1200.98)
        self.assertEqual(sb.phy_rate_mbps(160, 12), 1297.06)
        self.assertEqual(sb.phy_rate_mbps(160, 13), 1441.18)
        self.assertIsNone(sb.phy_rate_mbps(160, 14))
        # MAC efficiency matching Wave G report: 1043.71 / 1200.98 = 86.90%
        self.assertAlmostEqual(sb.mac_efficiency_pct(1043.71, 160, 11), 86.90, places=1)

    def test_rtt_cdf_percentiles_and_jitter(self):
        samples = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        res = sb.compute_rtt_stats(samples, tx=10, rx=10, target="192.168.88.51", tos="0xc0", bg_mbps=800.0)
        self.assertEqual(res["min_ms"], 1.0)
        self.assertEqual(res["p50_ms"], 5.5)
        self.assertEqual(res["p90_ms"], 9.1)
        self.assertEqual(res["p99_ms"], 9.91)
        self.assertEqual(res["max_ms"], 10.0)
        self.assertEqual(res["jitter_ms"], 1.0)
        self.assertEqual(res["loss_pct"], 0.0)
        self.assertEqual(res["tos"], "0xc0")

        res_loss = sb.compute_rtt_stats([2.0, 5.0], tx=10, rx=2)
        self.assertEqual(res_loss["loss_pct"], 80.0)
        self.assertEqual(res_loss["jitter_ms"], 3.0)


class TestTelemetryDeltaAndAnomalies(unittest.TestCase):
    def test_telemetry_delta_and_mlo_doze_detector(self):
        b_st = {
            "stats": {"tx_packets_l0": 1000, "tx_packets_l1": 100, "ba_acked_mpdus": 500, "ps_buffered": 10, "tx_dma_err": 0, "rx_mic_fail": 0, "rx_replay": 0},
            "fastpath": {
                "dl_ampdu_tx_cnt": 100, "dl_offload_pkts": 10000, "ba_stall_recoveries": 0,
                "not_installed": {"station_ineligible": 5},
                "slots": [{"generation": 7, "flushing": False, "mcs": 11, "gi_idx": 0, "max_agg_bytes": 395264, "link1_en": True, "stats": {"ba_links": 3}, "traffic": {"samples": 10, "dl_ampdus": 100, "dl_new_mpdus": 10000, "dl_retry_marks": 50, "dl_ba_timeouts": 1, "dl_ba_rx": 99}}],
            },
        }
        a_st = {
            "stats": {"tx_packets_l0": 51000, "tx_packets_l1": 6100, "ba_acked_mpdus": 30500, "ps_buffered": 10, "tx_dma_err": 0, "rx_mic_fail": 0, "rx_replay": 1},
            "fastpath": {
                "dl_ampdu_tx_cnt": 300, "dl_offload_pkts": 70000, "ba_stall_recoveries": 0,
                "not_installed": {"station_ineligible": 5},
                "slots": [{"generation": 7, "flushing": False, "mcs": 11, "gi_idx": 0, "max_agg_bytes": 395264, "link1_en": True, "stats": {"ba_links": 3}, "traffic": {"samples": 20, "dl_ampdus": 300, "dl_new_mpdus": 70000, "dl_retry_marks": 650, "dl_ba_timeouts": 3, "dl_ba_rx": 297}}],
            },
        }
        b_mm = {"eth_csr": {"rx_drops": 100}, "mlo_status_decoded": {"l1_hw_acks": 250}, "rfdc": {"vop_l0": 40500, "vop_l1": 40500, "qmc_l0": 2.0, "qmc_l1": 2.0}}
        a_mm = {"eth_csr": {"rx_drops": 110}, "mlo_status_decoded": {"l1_hw_acks": 14}, "rfdc": {"vop_l0": 40500, "vop_l1": 40500, "qmc_l0": 2.0, "qmc_l1": 2.0}}
        a_stas = {"stations": [{"current_rate": {"0": {"eht_mcs": 11}, "1": {"eht_mcs": 10}}, "rssi_dbm": {"0": -42, "1": -39}, "sleeping": False, "active_links": [0, 1]}]}

        delta = sb.compute_telemetry_delta(b_st, a_st, b_mm, a_mm, a_stas)
        self.assertEqual(delta["tx_l0"], 50000)
        self.assertEqual(delta["tx_l1"], 6000)
        self.assertEqual(delta["l1_hw_acks"], 20)  # 8-bit wrap: (14 - 250) & 0xFF == 20
        self.assertEqual(delta["fp_mpdu"], 300.0)
        self.assertAlmostEqual(delta["fp_retx_pct"], 0.99, places=2)
        self.assertEqual(delta["l0_sleep_events"], 0)
        flagged, reason = sb.detect_mlo_doze("stripe", "dl", 410.0, delta)
        self.assertFalse(flagged, reason)

        # Simulate WCN7851 PM=1 Link 0 Doze fallback: tx_l1 > tx_l0, ps_buffered jumped, ba_links=2
        doze_telem = dict(delta, tx_l0=22000, tx_l1=214000, ba_links=2, l0_sleep_events=2, d_station_ineligible=120)
        flagged2, reason2 = sb.detect_mlo_doze("stripe", "dl", 86.8, doze_telem)
        self.assertTrue(flagged2)
        self.assertIn("l0_sleep_events=2", reason2)
        self.assertIn("l1_dominated_sw_fallback", reason2)

    def test_cold_start_dip_and_overhead_ab(self):
        ratio_ok, dip_ok = sb.detect_cold_start_dip([1030.0, 1040.0, 1042.0, 1038.0])
        self.assertFalse(dip_ok)
        self.assertGreater(ratio_ok, 0.95)

        ratio_bad, dip_bad = sb.detect_cold_start_dip([506.0, 1040.0, 1042.0, 1038.0])
        self.assertTrue(dip_bad)
        self.assertLess(ratio_bad, 0.6)

        ov_pass = sb.evaluate_overhead_ab([1040.0, 1042.0], [1039.5, 1041.0], threshold_pct=0.5)
        self.assertTrue(ov_pass["passed"])
        ov_fail = sb.evaluate_overhead_ab([1040.0, 1042.0], [1010.0, 1012.0], threshold_pct=0.5)
        self.assertFalse(ov_fail["passed"])

    def test_isac_summary_extraction(self):
        snap = {
            "state": {"frames_processed": 1000, "presence": True, "motion_score": 0.4, "blockage_risk": 0.1},
            "cir": {"peak_delay_ns": 210.0, "delay_spread_ns": 25.5, "power_db": [0.0, -22.5, -24.0, -33.0]},
            "doppler": {"dominant_hz": -12.5, "fs_hz": 1600.0},
            "csi_latest": {"csi": {"n_tones": 1992, "fmt_name": "EHT-MU", "bw_mhz": 160, "cfo_hz": 1100.0, "mag_db": [70.0, 74.0]}},
            "phy_stats": {"idle": {"subchannels": [{"energy": 4}, {"energy": 8}]}},
        }
        s = sb.compute_isac_summary(snap, frames_before=900, dt_s=2.0)
        self.assertEqual(s["measured_rate_hz"], 50.0)
        self.assertEqual(s["n_subcarriers"], 1992)
        self.assertEqual(s["csi_mean_mag_db"], 72.0)
        self.assertEqual(s["cir_snr_db"], 23.25)
        self.assertEqual(s["cir_dyn_range_db"], 33.0)
        self.assertEqual(s["cca_idle_energy_mean"], 6.0)


class TestCrossLocationCompare(unittest.TestCase):
    def _make_bundle(self, loc, dist, env, ch, rssi, udp_mbps, mcs, retx, tcp_p1, tcp_p4, mlo_tcp, idle_p50, load_p99, cir_snr):
        return {
            "elapsed_s": 280.0,
            "metadata": {
                "location": loc, "distance_m": dist, "environment": env,
                "channel": ch, "l1_channel": 6, "suite": "location",
                "channel_baseline": {"rssi_dbm": {"0": rssi}, "cir_snr_db": cir_snr, "delay_spread_ns": 24.5},
            },
            "rows": [
                {"stage": "B1_WPA3", "tag": "wpa3_160m_mcs11_udp_l1472", "proto": "udp", "direction": "dl", "streams": 1, "sec": "wpa3", "mlo_mode": "link0", "arf_mode": "fixed", "active_mcs": mcs, "mbps": udp_mbps, "fp_retx_pct": retx, "rssi_l0_dbm": rssi, "mlo_doze_flagged": False},
                {"stage": "B1_WPA3", "tag": "wpa3_160m_arf_cap12_udp_l1472", "proto": "udp", "direction": "dl", "streams": 1, "sec": "wpa3", "mlo_mode": "link0", "arf_mode": "arf_cap12", "active_mcs": mcs, "mbps": udp_mbps - 30.0, "fp_retx_pct": retx, "rssi_l0_dbm": rssi, "mlo_doze_flagged": False},
                {"stage": "B1_WPA3", "tag": "wpa3_160m_arf_cap12_tcp_dl_p1", "proto": "tcp", "direction": "dl", "streams": 1, "sec": "wpa3", "mlo_mode": "link0", "arf_mode": "arf_cap12", "active_mcs": mcs, "mbps": tcp_p1, "mlo_doze_flagged": False},
                {"stage": "B1_WPA3", "tag": "wpa3_160m_arf_cap12_tcp_dl_p4", "proto": "tcp", "direction": "dl", "streams": 4, "sec": "wpa3", "mlo_mode": "link0", "arf_mode": "arf_cap12", "active_mcs": mcs, "mbps": tcp_p4, "mlo_doze_flagged": False},
                {"stage": "B1_WPA3", "tag": "wpa3_160m_udp_ul_380m", "proto": "udp", "direction": "ul", "streams": 1, "sec": "wpa3", "mlo_mode": "link0", "arf_mode": "arf_cap12", "active_mcs": mcs, "mbps": 310.0, "mlo_doze_flagged": False},
                {"stage": "B3_MLO_80_20", "tag": "mlo_80_20_wpa3_stripe_arf_tcp_p4", "proto": "tcp", "direction": "dl", "streams": 4, "sec": "wpa3", "mlo_mode": "stripe", "arf_mode": "arf_cap12", "active_mcs": mcs, "mbps": mlo_tcp, "mlo_doze_flagged": False},
            ],
            "rtt_cdf": {
                "rtt_idle_160m_wpa3": {"p50_ms": idle_p50, "p99_ms": idle_p50 * 8.0},
                "rtt_load_udp800_acvo": {"p50_ms": idle_p50 + 0.8, "p99_ms": load_p99},
            },
            "isac_summary": {"cir_snr_db": cir_snr, "delay_spread_ns": 24.5},
            "cumulative_health": {"tx_dma_err": 0, "rx_mic_fail": 0, "ba_stall_recoveries": 0},
        }

    def test_compare_multiple_locations_csv_and_markdown(self):
        scrubber = sb.SecretScrubber()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            b1 = self._make_bundle("los_1m", 1.0, "los", 36, -42, 1043.7, 11, 0.44, 591.0, 572.0, 381.0, 2.35, 9.65, 22.5)
            b2 = self._make_bundle("nlos_office_8m", 8.0, "nlos", 36, -64, 612.4, 8, 3.20, 410.0, 435.0, 290.0, 3.10, 18.40, 14.2)
            d1 = sb.write_run_bundle(root, b1, {}, {}, scrubber, ts_str="20261224_130000")
            d2 = sb.write_run_bundle(root, b2, {}, {}, scrubber, ts_str="20261224_131500")
            cmp_out = root / "cmp"

            comp_rows, csv_text, md_text = sb.compare_runs([str(d1), str(d2)], out_dir=cmp_out)
            self.assertEqual(len(comp_rows), 2)
            self.assertEqual(comp_rows[0]["location"], "los_1m")
            self.assertEqual(comp_rows[1]["location"], "nlos_office_8m")
            self.assertEqual(comp_rows[0]["tcp_dl_p1_mbps"], 591.0)
            self.assertEqual(comp_rows[0]["tcp_dl_p4_mbps"], 572.0)
            self.assertEqual(comp_rows[1]["cir_snr_db"], 14.2)

            # Validate CSV parses cleanly with expected columns
            parsed = list(csv.DictReader(io.StringIO(csv_text)))
            self.assertEqual(len(parsed), 2)
            self.assertEqual(list(parsed[0].keys()), sb.COMPARE_COLUMNS)
            self.assertEqual(parsed[1]["rssi_l0_dbm"], "-64")

            # Validate Markdown table and saved files
            self.assertIn("TCP (-P 1) / (-P 4)", md_text)
            self.assertIn("MLO TCP (-P 4)", md_text)
            self.assertIn("`los_1m`", md_text)
            self.assertIn("`nlos_office_8m`", md_text)
            self.assertTrue((cmp_out / "comparison.csv").exists())
            self.assertTrue((cmp_out / "comparison.md").exists())


if __name__ == "__main__":
    unittest.main()
