# SWiFi Formal OTA Benchmark Suite (`swifi_bench.py`)

Self-contained Python 3 (stdlib-only) harness for running reproducible Wi-Fi 7/8 over-the-air benchmark campaigns across physical locations, distances, propagation environments, and RF channels without throughput perturbation or script artifacts.

## Architectural Guarantees
1. **Warm-up & Steady-State Guard:** Runs a short pre-warm burst (`--prewarm-sec 2`) after any radio/MCS/BW change plus `iperf3 -O 2` (`--warmup-sec 2`) so the first measured second is always steady-state. Flags any cold-start dip via `first_sec_ratio`.
2. **Unidirectional MLO Doze Guard (`WCN7851 PM=1`):** Maintains a lightweight `AC_VO` (`-Q 0xc0`, TID 6) 8 Hz keepalive (`--mlo-keepalive-hz`) during unidirectional UDP MLO tests to keep 5 GHz Link 0 awake without flushing PL Data Plane `TID 0`, while still recording `l0_sleep_events`, `l1_enabled`, `ba_links`, `tx_l0`, `tx_l1`, and flagging any STA Doze honestly.
3. **Explicit ARF Modes:** Separates `arf_cap12` (`max_eht_mcs=12`, avoiding futile MCS 13 probing above SNR ceiling) from `arf_uncapped` (`max_eht_mcs=13`) and `fixed` MCS sweeps.
4. **Zero-Perturbation Telemetry + A/B Self-Test:** Default `--telemetry boundary` reads `/api/v1/status`, `/api/v1/stations`, `/api/v1/hardware/mmio`, and ISAC endpoints strictly **before and after** each measured window (0% throughput overhead). Loaded RTT CDFs always use `AC_VO` (`-Q 0xc0`).
5. **Credential Hygiene & Clean Teardown:** Passphrases are never hardcoded or logged (`SWIFI_PSK` env var or `--psk-file`, scrubbed from all outputs). `try/finally` always cleans up `iperf3`, keepalives, and restores the standing router config.

## Selectable Suites (`--suite`)
- **`quick` (~90 s):** Channel baseline (RSSI/CCA/CIR SNR), 160 MHz WPA3 UDP DL (`arf_cap12`, MCS 11, MCS 12), TCP DL (`-P 1`), UDP UL, idle RTT CDF, and live ISAC snapshot.
- **`location` (~5 min, recommended per physical spot / channel):** Channel baseline, 160 MHz WPA3 UDP DL (`arf_cap12`, `arf_uncapped`, MCS 11 & MCS 12), TCP DL (`-P 1` & `-P 4`), UDP UL, TCP UL (`-P 1` & `-P 4`), RTT CDF (100GbE wire, idle, loaded 500M & 800M `AC_VO`), live ISAC CSI/CIR/Doppler snapshot, and 80+20 MHz STR MLO (TCP `-P 4` & Doze-guarded UDP + same-session Link 0 baseline).
- **`full` (~15–20 min):** Complete paper matrix (`location` + Open 160 MHz parity + MCS 7–13 sweep + 20/40/80/160 MHz BW sweep + standalone Link 1 20/40 MHz + Wi-Fi 8 UHR-DUP + 80+40 MHz STR MLO).

## Quick Start

### 1. Offline Dry-Run Verification (Zero Hardware Touched)
```bash
python3 tools/swifi_bench.py \
  --suite location \
  --location nlos_office_8m \
  --distance-m 8.0 \
  --environment nlos \
  --channel 36 \
  --dry-run
```

### 2. Run a Multi-Location / Multi-Channel Campaign
Export the WPA3 passphrase in your shell (never pass it on the command line):
```bash
export SWIFI_PSK="<your-wpa3-passphrase>"
# Or store it in a chmod 600 file and pass --psk-file ~/.swifi_psk

# Spot 1: 1 m Line-of-Sight on Ch 36 (160 MHz)
python3 tools/swifi_bench.py \
  --suite location \
  --location los_1m \
  --distance-m 1.0 \
  --environment los \
  --channel 36 \
  --out-dir ./campaign_runs

# Spot 2: 8 m NLOS Office on Ch 36
python3 tools/swifi_bench.py \
  --suite location \
  --location nlos_office_8m \
  --distance-m 8.0 \
  --environment nlos \
  --channel 36 \
  --notes "Behind drywall partition" \
  --out-dir ./campaign_runs

# Spot 3: Clean UNII-3 Ch 149 (automatically clamps Link 0 max BW to legal 80 MHz)
python3 tools/swifi_bench.py \
  --suite location \
  --location ch149_clean \
  --distance-m 3.0 \
  --environment los \
  --channel 149 \
  --out-dir ./campaign_runs
```

### 3. Verify Zero Telemetry Overhead (Matched A/B Self-Test)
```bash
python3 tools/swifi_bench.py \
  --check-telemetry-overhead \
  --overhead-pairs 2 \
  --location overhead_check \
  --out-dir ./campaign_runs
```
Runs interleaved A/B/B/A 10 s tests (`--telemetry none` vs `--telemetry boundary`) and checks that `|delta| < 0.5%`.

### 4. Compare Multiple Locations Side-by-Side
```bash
python3 tools/swifi_bench.py \
  --compare ./campaign_runs/*_los_1m ./campaign_runs/*_nlos_office_8m ./campaign_runs/*_ch149_clean \
  --compare-out ./campaign_runs/comparison
```
Prints a Markdown comparison table to stdout and writes `comparison.csv` and `comparison.md`.

## Output Bundle Layout
Each run writes `<out-dir>/<YYYYMMDD_HHMMSS>_<location>/`:
- `metadata.json` — location, distance, environment, channel, bitstream SHA-256, `swifi` version/build, RFDC VOP/QMC, STA info, and initial RSSI/CCA/CIR SNR baseline.
- `results.json` — full structured per-test metrics, per-second intervals, boundary telemetry deltas, Doze flags, RTT percentiles, ISAC summary, and cumulative health.
- `summary.csv` — flat analysis-ready CSV table.
- `summary.md` — clean paper-ready Markdown summary.
- `rtt_cdf.json` — raw RTT samples and CDF percentiles (`min`, `p50`, `p90`, `p95`, `p99`, `max`, `jitter_ms`).
- `isac_snapshot.json` — live CSI/CIR/Doppler/CCA snapshot and derived sensing metrics.

## Offline Unit Tests
```bash
python3 -m unittest discover -s tools -p 'test_swifi_bench.py' -v
```
