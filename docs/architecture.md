# SWiFi System Architecture

SWiFi implements a standalone dual-band Simultaneous Transmit and Receive (STR) Multi-Link Operation (MLO) Wi-Fi 7/8 system on a single **AMD RFSoC 4x2 (`xczu48dr`)** by partitioning hard real-time signal processing and gigabit packet forwarding into FPGA programmable logic (PL) while keeping control, security handshakes, and sensing DSP in an embedded ARM Linux runtime (`sw/swifi/`).

![SWiFi System Architecture on AMD RFSoC 4x2](assets/swifi_architecture.png)

## 1. Hardware–Software Partitioning

| Domain | Clock / Interface | Responsibilities |
| :--- | :--- | :--- |
| **FPGA PL Fabric (`rtl/core/swifi.v`)** | `250 MHz` single core clock (`500 MHz` SD-FEC) | Dual-band Link 0 + Link 1 OFDM/DSSS PHYs, 16 QC-LDPC codes on 2× SD-FEC, CSMA/CA, autonomous `16.0 us` OFDM / `10.0 us` DSSS SIFS replies, CPU-bypass `100 GbE` PL data plane, URAM A-MPDU aggregation (`395.3 kB` DL / `64 KiB` UL), cut-through inline WPA3 AEAD, STR MLO / UHR-DUP dispatch & deduplication, and zero-backpressure CSI export |
| **ARM Cortex-A53 Linux (`sw/swifi/`)** | Dual 64-bit AXI DMA (`HP0` / `HP1`), AXI-Lite CSRs | IEEE 802.11 High-MAC & MLD management, WPA2/WPA3-SAE + 802.11w PMF, ARF rate adaptation, airtime-bounded TCP pacing, RFC 2131 DHCPv4, ARP/NAT, `1 GbE` (`eth0`) compatibility routing, IEEE 802.11bf CIR/Doppler/respiration DSP, and embedded OpenAPI 3.0 web dashboard |

See [module_hierarchy.pdf](https://siderix.github.io/swifi/module_hierarchy.pdf) for the full Siderix compiler-emitted hardware call graph (`63` functions, `76` modules, `77` instances) and per-submodule resource footprint, and the [SWiFi technical paper](https://arxiv.org/abs/2612.44380) ([hosted PDF](https://siderix.github.io/swifi/swifi-paper.pdf)) for complete protocol details.

## 2. Dual-Band Multi-Generation PHY

- **Link 0 (`5 GHz`, `160 MS/s`, `20`–`160 MHz`):** Supports IEEE 802.11a/n/ax/be and draft P802.11bn (BPSK through 4096-QAM, up to `1441.2 Mb/s` 1-SS PHY at `0.8 us` GI) using `N = 512` legacy/SIG and `N = 2048` data AMD streaming FFT/IFFT cores.
- **Link 1 (`2.4 GHz` `20`–`40 MHz` or `5 GHz` `20`–`80 MHz`, `80 MS/s`):** Supports up to `720.6 Mb/s` OFDM (`N = 256 / 1024`) alongside a parallel 1 and `2 Mb/s` IEEE 802.11b Barker-11 DSSS receiver with CCA energy squelch and peak-to-mean qualification for legacy client discovery.
- **Hardened FEC & Wi-Fi 8 Extensions:** Two `500 MHz` SD-FEC blocks pre-load all 16 Wi-Fi 4–8 QC-LDPC matrices (including Wi-Fi 8 `2×LDPC`, `L = 3888`). Table-driven RU mapping supports distributed `dRU-106`, `4×52`-tone UHR-ELR repetition, `160 MHz` preamble puncturing, 8-subchannel NPCA energy sensing, DSO, and Co-SR power backoff.
- **Direct-RF Front-End:** Both chains attach through four 601-tap equiripple Remez fractional resamplers (`5:4` TX, `4:5` RX; `deploy/coefficients/`) to the on-chip RFDC and an external sub-6 GHz TDD front-end with fail-safe complementary PMOD0 T/R switch control (defaulting to RX on reset).

## 3. CPU-Bypass `100 GbE` Data Plane, Inline AEAD & MLO

- **On-Chip URAM Aggregation:** Inbound `100 GbE` QSFP28 frames are classified into up to `64` active hardware flows and buffered in on-chip URAM rings (`768 KiB` / `512` slots per client, `1.5 MiB` across two concurrent clients), forming downlink A-MPDUs up to `395.3 kB` (`256` MPDUs) while unwrapping uplink A-MPDUs up to `64 KiB`.
- **Cut-Through Inline Encryption:** Shared AES-CTR/CBC-MAC and `GF(2^128)` GHASH pipelines encrypt/decrypt frames on the fly at `1.60 Gb/s` (`AES-128-CCMP`) and `2.29 Gb/s` (`AES-256-GCMP`) with hardware 48-bit monotonic PN replay checks, eliminating store-and-forward encryption stalls.
- **Unified MLO Policies:** Over one shared 256-bit MLD scoreboard, SWiFi supports *802.11be MLO Steer* (primary Link 0 with failover/overflow to Link 1), *802.11be MLO Stripe* (concurrent dual-band striping with `64 KiB` FIFO pacing), and *802.11bn UHR-DUP* (same-SN/PN dual-link mirroring with hardware sliding-window MLD deduplication).
- **Zero-Backpressure CSI Tap:** A lower-priority collector exports `52`–`1,992`-tone subcarrier CSI snapshots (`4 ns` timestamps) over `HP0` without ever stalling demodulation or SIFS replies.
