# SWiFi Verification & Live Evaluation Summary

Complete experimental methodology and analysis are presented in the accompanying [arXiv paper](https://arxiv.org/abs/2612.44380) ([hosted PDF](https://siderix.github.io/swifi/swifi-paper.pdf)).

![SWiFi Live Over-the-Air Evaluation Results on AMD RFSoC 4x2](assets/swifi_eval.png)

## 1. Pre-Silicon Hardware Verification

- **Algorithmic & Fixed-Point Conformance (L1/L2):** Verified against 13 golden waveforms from MATLAB R2026b WLAN Toolbox 26.2 and AMD's SD-FEC C model across 802.11a/g/n/ax/be and draft P802.11bn (`2×LDPC`, `dRU-106`, UHR-ELR): `-72.38` to `-68.07 dB` digital TX EVM at `20 MHz` (`-66.0` to `-57.1 dB` at `160 MHz` MCS 8–13) and bit-exact decoding in 1–2 SD-FEC iterations; `AES-128-CCMP` and `AES-256-GCMP` match OpenSSL byte-for-byte.
- **Cycle-Accurate Real-IP Co-Simulation (L3/L4):** `40/40` isolated Verilator and Vivado 2025.2 XSim tests pass with `0` byte errors and on-time SIFS turnaround alongside real AMD FFT/IFFT and `500 MHz` SD-FEC IP models. Coupled bidirectional 40-MPDU (`61.8 kB`) co-simulation confirms cut-through `AES-128-CCMP` improves throughput by `+49.2%` DL (`-0.8%` gap vs. open) and `+71.9%` UL while cutting post-air decryption tail by `70.2%`.

## 2. RFSoC 4x2 Post-Route Implementation (`250 MHz`, Vivado 2025.2)

Targeting `xczu48dr-ffvg1517-2-e` with timing closed (`0` failing endpoints across `918,877` endpoints, `0` DRC errors, `0` unsafe CDCs):

| Resource (Available) | Siderix Core (`swifi`) | Full SoC |
| :--- | ---: | ---: |
| CLB LUTs (`425,280`) | `233,273` (`54.9%`) | `266,907` (`62.8%`) |
| CLB FFs (`850,560`) | `210,101` (`24.7%`) | `272,018` (`32.0%`) |
| BRAM Tiles (`1,080`) | `234.5` (`21.7%`) | `422.0` (`39.1%`) |
| URAM288 (`80`) | `53` (`66.3%`) | `55` (`68.8%`) |
| DSP48E2 (`4,272`) | `1,032` (`24.2%`) | `1,650` (`38.6%`) |
| Hardened SD-FEC (`8`) | N/A | `2` (`25.0%`) |

## 3. Live Over-the-Air Results (RF Anechoic Chamber)

Measured on the single timing-closed RFSoC 4x2 bitstream above against an unmodified commercial OnePlus 13 (Qualcomm FastConnect 7900, Android 15) with an NVIDIA Jetson AGX Orin WAN endpoint over `100 GbE` QSFP28:

- **Single-Link `5 GHz` Scaling (`20`–`160 MHz`, WPA3-SAE):** Sustained `10 s` `160 MHz` 4096-QAM downlink reaches **`1125.6 Mb/s`** UDP at MCS 12 (`86.8%` of `1297.1 Mb/s` 1-SS PHY ceiling; `1114.0 Mb/s` at MCS 13; `0.67%` overhead vs. `1133.2 Mb/s` open) and **`667.3 Mb/s`** TCP (`-P 1`, `660.8 Mb/s` `-P 4`), while `64 KiB` uplink aggregation sustains **`439.2 Mb/s`** open and **`365.8 Mb/s`** WPA3 UDP at `0.0%` loss. Across bandwidths, LOS UDP scales `7.4×` (`151.5` to `1125.6 Mb/s`) and deep NLOS (`25`–`30 dB` below LOS) scales `8.9×` UDP (`38.1` to `339.4 Mb/s`) and `7.4×` TCP (`35.4` to `261.8 Mb/s`).
- **PL Data Plane vs. PS Software Path:** Hardware offload boosts `160 MHz` WPA3 throughput by **`5.6×`** DL UDP (`1125.6` vs. `201.0 Mb/s`), **`4.8×`** DL TCP, and **`2.5×`** UL UDP while keeping ARM CPU usage below `39%`.
- **Same-Hardware vs. OpenWiFi (`20 MHz` & Full Platform):** Against our [openwifi-rfsoc](https://github.com/Teddy-van-Jerry/openwifi-rfsoc) port on the exact same RFSoC 4x2 board, SWiFi achieves **`3.0×` UDP / `3.9×` TCP** at `2.4 GHz 20 MHz` LOS (`118.2 / 84.7` vs. `39.7 / 21.8 Mb/s`), associates cleanly on `5 GHz` where OpenWiFi fails to complete association with the handset, and scales to **`28×` UDP / `25×`–`30×` TCP** across the full `160 MHz` PL data plane (OpenWiFi saturates CPU 0 at `6.3k–6.8k` hardware IRQs/s).
- **Dual-Band STR MLO & Wi-Fi 8 UHR-DUP (`80+20 MHz`, WPA3):** STR striping adds **`+20.7%`** LOS TCP (`458.7 Mb/s`) and **`+67.3%`** NLOS TCP (`201.9 Mb/s`; `+37.8%` NLOS UDP). Under controlled `5 GHz` fading to complete mute (`70 Mb/s` UDP), hardware PL UHR-DUP maintains **`0.0 s`** blackout and `1.2%` total loss (`0` hardware drops) versus `2.4 s` blackout (`36.4%` loss) for single-link `5 GHz` and `0.4 s` (`3.6%` loss) for Wi-Fi 7 reactive steering.
- **Loaded RTT (`AC_VO`, `2,000` probes):** `3.15 ms` median / `7.05 ms` p99 under `800 Mb/s` UDP load (`0%` loss); `2.89 ms` median under `60 Mb/s` PL UHR-DUP (`24.0×` lower p99 RTT than reactive steering).
- **Concurrent `160 MHz` ISAC & Multi-Client Stability:** `1,992`-tone CSI (`33.2 dB` dynamic range) sharpens CIR delay resolution by **`7.5×`** over a `20 MHz` slice (`9.5 ns` vs. `70.9 ns` mainlobe) across `1.36M` live snapshots with zero datapath stalls. Continuous single-boot operation moved **`75.6 GB`** (`48.2M` frames) with zero DMA/MIC/stall errors, and concurrent interoperability was verified serving 4 unmodified devices simultaneously (OnePlus 13, Apple iPhone 16 Pro, Apple Watch, and a Windows laptop with Intel Wireless-AC 9560).
