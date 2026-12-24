# Third-Party Notices & Component Licensing

**SWiFi** (*Siderix Wi-Fi*) uses a dual-license open-source model separating
hardware from userspace software:

- **Hardware, RTL, Constraints, Simulation Stubs & SoC Build Scripts (`CERN-OHL-S-2.0`):**
  Distributed under the **CERN Open Hardware Licence Version 2 — Strongly Reciprocal**
  ([LICENSE](LICENSE)).
- **Userspace Router Runtime, Dashboard & Benchmark Tools (`GPL-3.0-or-later`):**
  Distributed under the **GNU General Public License, version 3 or later**
  ([LICENSES/GPL-3.0-or-later.txt](LICENSES/GPL-3.0-or-later.txt)).

## License Matrix

| Path / Component | License (SPDX) | Copyright / Origin |
| :--- | :--- | :--- |
| `rtl/core/`, `rtl/adapters/`, `constraints/`, `sim/`, `deploy/coefficients/` | `CERN-OHL-S-2.0` | Copyright (c) 2026 SWiFi Contributors @ UCSD |
| `scripts/*.tcl`, `scripts/run_build.sh` | `CERN-OHL-S-2.0` | Copyright (c) 2026 SWiFi Contributors @ UCSD |
| `scripts/check_repo.py` | `GPL-3.0-or-later` | Copyright (c) 2026 SWiFi Contributors @ UCSD |
| `sw/swifi/`, `tools/`, `deploy/swifi.service`, `deploy/swifi_rfsoc4x2.opset.toml` | `GPL-3.0-or-later` | Copyright (c) 2026 SWiFi Contributors @ UCSD |

---

## 1. Rust Crate Dependencies (`sw/swifi/Cargo.lock`)

The standalone `swifi` ARM Linux router runtime (`sw/swifi/`) depends only on
permissive Rust crates fetched by Cargo at build time (`MIT` / `Apache-2.0`,
both compatible with `GPL-3.0-or-later`):

- `base64` (`MIT OR Apache-2.0`)
- `clap` (`MIT OR Apache-2.0`)
- `libc` (`MIT OR Apache-2.0`)
- `serde`, `serde_json` (`MIT OR Apache-2.0`)
- `toml` (`MIT OR Apache-2.0`)

No third-party Rust crates are vendored in this repository; Cargo resolves them
from `crates.io` using the pinned lockfile `sw/swifi/Cargo.lock`.

---

## 2. AMD/Xilinx Vivado Catalog IP Cores (Not Redistributed)

No proprietary AMD/Xilinx IP source files, encrypted netlists, `.xci` outputs,
generated IP wrappers, or precompiled FPGA bitstreams are redistributed in this
repository:

- Running `scripts/run_build.sh` (or `scripts/build_bitstream.tcl`) invokes your
  local AMD Vivado installation (verified on **Vivado 2025.2**) to instantiate
  standard Vivado catalog IP cores under your AMD/Xilinx license agreement,
  including:
  - `xilinx.com:ip:xfft:9.1` (Fast Fourier Transform, N=1024/2048 streaming)
  - `xilinx.com:ip:sd_fec:1.1` (Hardened XCZU48DR SD-FEC LDPC decoder)
  - `xilinx.com:ip:cmac_usplus:3.1` (100GbE UltraScale+ CMAC with RS-FEC)
  - `xilinx.com:ip:usp_rf_data_converter:2.6` (RFSoC Direct-RF Data Converter)
  - `xilinx.com:ip:fir_compiler:7.2` (5:4 / 4:5 fractional resampling FIR)
  - `xilinx.com:ip:zynq_ultra_ps_e:3.5`, `axi_dma:7.1`, `axi_fifo_mm_s:4.3`,
    `axi_gpio:2.0`, `axi_iic:2.1`, `axis_data_fifo:2.0`,
    `axis_dwidth_converter:1.1`, `smartconnect:1.0`, `clk_wiz:6.0`,
    `proc_sys_reset:5.0`, `c_counter_binary:12.0`, `xlconstant:1.1`,
    `xlslice:1.0`, `xpm_cdc_gen:1.0`, and Xilinx Parameterized Macros
    (`XPM_CDC`, `XPM_FIFO`, `XPM_MEMORY`).
- Top-level block-design wrappers (`swifi_soc_wrapper.v`) are generated locally
  by Vivado (`make_wrapper`) during synthesis.
- Lightweight simulation-only stubs in `sim/xilinx_stubs.v` contain solely
  empty port declarations for offline `iverilog` syntax and hierarchy checks.
- Note on distributing compiled FPGA bitstreams: if you distribute precompiled
  bitstreams combining `CERN-OHL-S-2.0` SWiFi RTL with AMD/Xilinx Vivado IP
  cores, ensure compliance with both `CERN-OHL-S-2.0` and your AMD/Xilinx tool
  and IP license terms.
