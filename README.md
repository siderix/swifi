# SWiFi: An Open-Source Wi-Fi 8 System Compiled with Siderix

<p align="center">
  <a href="https://arxiv.org/abs/2612.44380"><img src="https://img.shields.io/badge/arXiv-2612.44380-B31B1B.svg" alt="arXiv:2612.44380"></a>
  <a href="https://siderix.github.io/swifi/swifi-paper.pdf"><img src="https://img.shields.io/badge/Paper-PDF-B31B1B.svg" alt="Paper PDF"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/HW_Lic-CERN--OHL--S_v2-blue.svg" alt="HW License: CERN-OHL-S-2.0"></a>
  <a href="LICENSES/GPL-3.0-or-later.txt"><img src="https://img.shields.io/badge/SW_Lic-GPLv3%2B-blue.svg" alt="SW License: GPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/IEEE_Std-802.11a%2Fb%2Fg%2Fn%2Fax%2Fbe_(Wi--Fi_7)-0072B2.svg" alt="IEEE Std 802.11a/b/g/n/ax/be (Wi-Fi 7)">
  <img src="https://img.shields.io/badge/IEEE_Std-P802.11bn_(Wi--Fi_8)-009E73.svg" alt="IEEE Std P802.11bn (Wi-Fi 8)">
  <img src="https://img.shields.io/badge/IEEE_Std-802.11bf_(ISAC)-CC79A7.svg" alt="IEEE Std 802.11bf (ISAC)">
  <img src="https://img.shields.io/badge/Board-RFSoC_4x2-D55E00.svg" alt="Board: RFSoC 4x2">
  <img src="https://img.shields.io/badge/Vivado-2025.2-56B4E9.svg" alt="Vivado 2025.2">
  <a href="https://siderix.io"><img src="https://img.shields.io/badge/Compiled_with-Siderix-black.svg" alt="Compiled with Siderix"></a>
</p>

![SWiFi Standalone Wi-Fi 8 System Overview](docs/assets/swifi_teaser.png)

**SWiFi** is an open-source, standalone **Dual-Band (2.4 GHz and 5 GHz) Simultaneous Transmit and Receive (STR) Multi-Link Operation (MLO) Wi-Fi 8 system** compiled from single-source Rust onto a single **AMD RFSoC 4x2 (`xczu48dr`)** with [Siderix](https://siderix.io), paired with an external sub-6 GHz direct-RF front-end.

One persistent Siderix-compiled FPGA fabric (`swifi`) integrates multi-generation IEEE 802.11a/b/g/n/ax/be (Wi-Fi 7) and draft P802.11bn (Wi-Fi 8 UHR) PHYs, deadline-compliant hardware CSMA/CA and autonomous SIFS replies, a **CPU-bypass 100 GbE PL data plane** with hardware A-MPDU aggregation, 256-bit BlockAck, and dual-band STR MLO striping, **line-rate cut-through inline encryption** (`AES-128-CCMP` / `AES-256-GCMP`), and strictly non-blocking **IEEE 802.11bf CSI export**. On the embedded ARM Cortex-A53 Linux processor, a single statically linked `swifi` runtime handles High-MAC/MLD, WPA3-SAE, DHCPv4, on-device ISAC DSP, an interactive web control dashboard, and compatibility routing for the onboard 1 GbE RJ45 port.

In live over-the-air evaluation on AMD RFSoC 4x2 against an unmodified commercial Wi-Fi 7 smartphone (OnePlus 13), SWiFi's single **160 MHz 5 GHz link** sustains **1000+ Mbps** encrypted throughput (**`1125.6 Mb/s`** WPA3-SAE 4096-QAM UDP, **`667.3 Mb/s`** TCP) with **`3.15 ms`** loaded RTT, zero-blackout dual-band **UHR-DUP** failover, and concurrent **160 MHz IEEE 802.11bf ISAC** across **`75.6 GB`** of continuous traffic with zero hardware drops. See the **[SWiFi Paper](https://arxiv.org/abs/2612.44380)** ([hosted PDF](https://siderix.github.io/swifi/swifi-paper.pdf)) for full technical and evaluation details, or browse the concise documentation under [docs/](docs/architecture.md) and the compiled module hierarchy ([module_hierarchy.pdf](https://siderix.github.io/swifi/module_hierarchy.pdf)).

---

## Live Evaluation Highlights

All over-the-air results below are measured on a single timing-closed **250 MHz** RFSoC 4x2 bitstream (`62.8%` CLB LUTs, `32.0%` FFs, `39.1%` BRAM, `68.8%` URAM, `38.6%` DSP, `2/8` hardened SD-FEC; `0` DRC and `0` unsafe CDC violations) serving an unmodified commercial Wi-Fi 7 smartphone (OnePlus 13, Qualcomm FastConnect 7900) inside an RF anechoic chamber.

![SWiFi Live Over-the-Air Evaluation Results on AMD RFSoC 4x2](docs/assets/swifi_eval.png)

Offloading steady-state forwarding, `395.3 kB` URAM A-MPDU aggregation, and cut-through inline WPA3 encryption into FPGA programmable logic scales **5 GHz** downlink linearly across `20`–`160 MHz` (`7.4×` UDP, `5.3×` TCP) to **`1125.6 Mb/s`** UDP and **`667.3 Mb/s`** TCP with under `0.7%` encryption overhead and `< 39%` ARM CPU load, delivering **`3.0×`–`3.9×`** higher throughput than OpenWiFi at `20 MHz` and **`28×` UDP / `25×`–`30×` TCP** across the full platform on identical RFSoC 4x2 hardware. In dual-band **`80+20 MHz`** MLO, STR striping delivers **`+67.3%`** NLOS TCP gain (`+20.7%` LOS) while hardware **PL UHR-DUP** eliminates fade blackouts (**`0.0 s`** blackout vs. `2.4 s` single-link and `0.4 s` Wi-Fi 7 reactive steering), all while exporting **160 MHz** IEEE 802.11bf CSI (`7.5×` sharper CIR) with zero datapath stalls.

| Metric | Measured Live Result | Notes |
| :--- | :--- | :--- |
| **160 MHz 5 GHz Downlink (WPA3-SAE)** | **`1125.6 Mb/s`** UDP (`1114.0` MCS 13) · **`667.3 Mb/s`** TCP | `86.8%` of `1297.1 Mb/s` 1-SS PHY ceiling; `< 0.7%` encryption overhead vs. `1133.2 Mb/s` open; `< 39%` ARM CPU load |
| **160 MHz 5 GHz Uplink** | **`439.2 Mb/s`** open · **`365.8 Mb/s`** WPA3 UDP (`0.0%` loss) | `64 KiB` UL aggregation; `305.8` / `296.9 Mb/s` TCP (`-P 4`) |
| **PL Data Plane vs. PS Software Routing** | **`5.6×`** DL UDP · **`4.8×`** DL TCP · **`2.5×`** UL UDP | Same RFSoC 4x2 bitstream (`1125.6` vs. `201.0 Mb/s` DL UDP) |
| **Same-Hardware vs. OpenWiFi (RFSoC 4x2)** | **`3.0×`** UDP / **`3.9×`** TCP @ `20 MHz` · **`28×`** UDP / **`25×`–`30×`** TCP full platform | Measured against our [openwifi-rfsoc](https://github.com/Teddy-van-Jerry/openwifi-rfsoc) port on the exact same RFSoC 4x2 board (`118.2/84.7` vs. `39.7/21.8 Mb/s` at `2.4 GHz 20 MHz`) |
| **Dual-Band STR MLO (`80+20 MHz`, WPA3)** | **`+67.3%`** NLOS TCP (`201.9 Mb/s`) · **`+20.7%`** LOS TCP (`458.7 Mb/s`) | STR striping over `5 + 2.4 GHz`; `+37.8%` NLOS UDP |
| **Wi-Fi 8 PL UHR-DUP Fade Resilience** | **`0.0 s`** blackout (`1.2%` loss, `0` HW drops) | Controlled 5 GHz fade to complete mute (`70 Mb/s` UDP) vs. `2.4 s` single-link (`36.4%` loss) and `0.4 s` Wi-Fi 7 reactive steer |
| **Loaded End-to-End RTT (`AC_VO`)** | **`3.15 ms`** median / **`7.05 ms`** p99 @ `800 Mb/s` UDP (`0%` loss) | `2.89 ms` median under `60 Mb/s` PL UHR-DUP (`24.0×` lower p99 RTT than reactive steering) |
| **Concurrent IEEE 802.11bf ISAC (`160 MHz`)** | **`1,992` tones** · **`33.2 dB`** dynamic range · **`7.5×`** sharper CIR | `9.5 ns` vs. `70.9 ns` mainlobe (20 MHz slice), `1.36M` live CSI snapshots with zero datapath stalls |
| **Stability & Multi-Client Interop** | **`75.6 GB`** / `48.2M` frames (`0` DMA/MIC/stall errors) | Verified serving 4 unmodified clients concurrently (OnePlus 13, iPhone 16 Pro, Apple Watch, Windows Intel Wireless-AC 9560) |

---

## System Architecture

SWiFi partitions its Wi-Fi 7/8 stack cleanly across the RFSoC 4x2 hardware–software boundary. One persistent **250 MHz** Siderix-compiled FPGA fabric (`rtl/core/swifi.v`) executes every microsecond-critical datapath in programmable logic: concurrent **Link 0** (`5 GHz`, `20`–`160 MHz`) and **Link 1** (`2.4/5 GHz`, `20`–`80 MHz` + parallel 802.11b DSSS RX) PHYs wired to two hardened `500 MHz` SD-FEC decoders, deadline-compliant CSMA/CA and autonomous SIFS replies, a **CPU-bypass 100 GbE PL data plane** with URAM A-MPDU aggregation and cut-through inline WPA3 encryption, unified STR MLO / UHR-DUP dispatch and deduplication, and a zero-backpressure CSI tap. The embedded ARM Cortex-A53 Linux runtime (`sw/swifi/`) attaches over dual 64-bit AXI DMAs to manage association, WPA3-SAE, rate adaptation, DHCPv4, on-device ISAC DSP, the web control console, and `1 GbE` compatibility routing.

![SWiFi System Architecture on AMD RFSoC 4x2](docs/assets/swifi_architecture.png)

---

## Key Features

| Category | Capability |
| :--- | :--- |
| **Standards** | IEEE 802.11a/b/g/n/ax/be (Wi-Fi 7), draft IEEE P802.11bn (Wi-Fi 8 UHR), and IEEE 802.11bf (ISAC) |
| **Dual-Band STR MLO** | **Link 0:** 5 GHz, 20–160 MHz OFDM (up to 4096-QAM, 1-SS)<br>**Link 1:** 2.4 / 5 GHz, 20–80 MHz OFDM + parallel IEEE 802.11b DSSS RX |
| **Wi-Fi 8 (UHR) Features** | `2×LDPC` (`L = 3888`), distributed RU (`dRU-106`), UHR-ELR, UHR-DUP redundant dual-link duplication with hardware MLD deduplication, 8-subchannel NPCA energy sensing, preamble puncturing, Dynamic Sub-Band Operation (DSO), Coordinated Spatial Reuse (Co-SR) backoff, and low-latency TX preemption |
| **100 GbE PL Data Plane** | CPU-bypass hardware data plane bridging `100 GbE` QSFP28 CMAC directly to the wireless modem: hardware flow/NAT switch, on-chip URAM ring A-MPDU aggregation, 256-bit EHT BlockAck snooping & selective hardware retry, uplink A-MPDU unwrapping, and dual-link STR MLO striping |
| **Real-Time Low-MAC** | Hardware CSMA/CA with virtual NAV, prioritized TX arbitration, autonomous SIFS Normal ACK / CTS / Compressed BlockAck, and fail-safe per-link TDD T/R switch control |
| **Inline Encryption** | Line-rate cut-through hardware `AES-128-CCMP` and `AES-256-GCMP` with 48-bit monotonic PN replay protection in hardware |
| **IEEE 802.11bf CSI & ISAC** | Strictly non-blocking per-subcarrier CSI tap feeding on-device phase-sanitized CIR, micro-Doppler, respiration sensing, proactive MLO blockage steering, and `.sxc` / `.jsonl` dataset export |
| **ARM Linux Runtime** | Single statically linked `aarch64-musl` Rust binary (`swifi`): High-MAC/MLD, ARF, WPA2/WPA3-SAE + 802.11w PMF, RFC 2131 DHCPv4, NAT, OpenAPI 3.0 REST/SSE server, embedded web dashboard, and `1 GbE` RJ45 (`eth0`) compatibility routing |
| **RF Front-End & Sync** | Direct-RF converters on RFSoC 4x2 paired with an external sub-6 GHz TDD RF front-end as used in [SORU](https://github.com/siderix/soru) ([Houdini-sdr/pcb_sub6RFE_txrxboard](https://github.com/Houdini-sdr/pcb_sub6RFE_txrxboard)); optional external 10 MHz ClockMatrix / GPSDO synchronization |

---

## On-Device Control Dashboard

SWiFi embeds an offline-capable web control dashboard and OpenAPI 3.0 REST/SSE server inside the `swifi` ARM Linux binary:

![SWiFi On-Device Control Dashboard Overview](docs/assets/dashboard_overview.png)

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| [rtl/core/swifi.v](rtl/core/swifi.v) | Siderix-compiled persistent `swifi` dual-band Wi-Fi 7/8 + 100GbE PL data-plane RTL (`CERN-OHL-S-2.0`) |
| [rtl/adapters/](rtl/adapters/) | Board-level RFDC, FIR saturation, 100GbE CMAC bring-up/framing/CSR, 1PPS, and SyncE RTL adapters (`CERN-OHL-S-2.0`) |
| [constraints/](constraints/) | RFSoC 4x2 pinout, complementary TDD PMOD0, ClockMatrix PMOD1, QSFP28 100GbE, and CDC XDC constraints |
| [scripts/](scripts/) | Self-contained Vivado 2025.2 SoC build scripts (`run_build.sh`, `build_bitstream.tcl`, `create_bd.tcl`) and automated audit gate (`check_repo.py`) |
| [deploy/](deploy/) | RFSoC 4x2 deployment guide ([deploy/README.md](deploy/README.md)), 601-tap TX/RX FIR `.coe` files, 16-code QC-LDPC table, operating set, and `systemd` service |
| [sw/swifi/](sw/swifi/) | Standalone Rust ARM Linux system runtime, High-MAC/MLD, WPA3-SAE, ISAC DSP, and embedded web console (`GPL-3.0-or-later`) |
| [tools/](tools/) | Formal zero-perturbation OTA benchmark suite and unit tests ([tools/README_BENCH.md](tools/README_BENCH.md)) |
| [sim/](sim/) | Lightweight Verilog primitive stubs for offline `iverilog` syntax and hierarchy verification |
| [docs/](docs/) | Technical paper ([arXiv](https://arxiv.org/abs/2612.44380) · [hosted PDF](https://siderix.github.io/swifi/swifi-paper.pdf)), concise [architecture](docs/architecture.md), [evaluation](docs/evaluation.md), and [build/verification](docs/build-and-verification.md) guides, and Siderix hardware call hierarchy ([module_hierarchy.pdf](https://siderix.github.io/swifi/module_hierarchy.pdf)) |

---

## Quick Start

```bash
# 1. Verify repository hygiene, SPDX headers, Verilog syntax, and offline tests
./scripts/check_repo.py

# 2. Build the RFSoC 4x2 bitstream & hardware handoff (requires local Vivado 2025.2)
./scripts/run_build.sh bitstream

# 3. Build & test the standalone system runtime (cross-compile with --target aarch64-unknown-linux-musl)
(cd sw/swifi && cargo test && cargo build --release)
```

See [deploy/README.md](deploy/README.md) for RFSoC 4x2 board deployment instructions and [SECURITY.md](SECURITY.md) for credential rotation and RF operational guidelines.

---

## Licensing & Contributions

- **Hardware, RTL, Constraints & SoC Integration (`CERN-OHL-S-2.0`):** Distributed under the **CERN Open Hardware Licence Version 2 — Strongly Reciprocal** ([LICENSE](LICENSE)). This strongly reciprocal open-hardware license applies to FPGA bitstreams, modified RTL, and **fabricated ASICs / mask works** derived from SWiFi.
- **Userspace Software & Dashboard (`GPL-3.0-or-later`):** The `swifi` ARM Linux control runtime, web dashboard, and host tooling are distributed under **[GPL-3.0-or-later](LICENSES/GPL-3.0-or-later.txt)**. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for the complete component license matrix and AMD/Xilinx Vivado catalog IP notice.
- **Inbound Contributions (Apache-2.0-Based CLA):** External contributions are accepted under an **Apache-2.0-based Contributor License Agreement** ([CLA.md](CLA.md)) and DCO 1.1 (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Commercial Licensing:** Organizations seeking to incorporate SWiFi into proprietary FPGAs, ASICs, or closed-source products without copyleft obligations may contact the authors for commercial licensing.

---

## Citation & Acknowledgments

If you use SWiFi in academic or industrial work, please cite the accompanying **[arXiv paper](https://arxiv.org/abs/2612.44380)** ([hosted PDF](https://siderix.github.io/swifi/swifi-paper.pdf); see [CITATION.cff](CITATION.cff)):

```bibtex
@article{zhao2026swifi,
  title         = {{SWiFi}: An Open-Source {Wi-Fi 8} System Compiled with {Siderix}},
  author        = {Zhao, Wuqiong and Zhang, Xinyu},
  journal       = {arXiv preprint arXiv:2612.44380},
  year          = {2026},
  eprint        = {2612.44380},
  archivePrefix = {arXiv},
  doi           = {10.48550/arXiv.2612.44380},
  url           = {https://arxiv.org/abs/2612.44380}
}
```

SWiFi is developed at the **University of California San Diego** by **[Wuqiong Zhao](https://wqzhao.org)** and **[Xinyu Zhang](https://xyzhang.ucsd.edu)**, supported in part by **NSF under Grant CNS-2346550**, and compiled with **[Siderix](https://siderix.io)**.
