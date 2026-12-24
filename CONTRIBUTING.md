# Contributing to SWiFi

Thank you for your interest in contributing to **SWiFi** (*Siderix Wi-Fi*).

## Licensing Model

SWiFi separates **outbound** strongly reciprocal open licenses from an **Apache-2.0-based inbound CLA**:

- **Hardware, RTL, Constraints & SoC Scripts (Outbound):** Distributed under **`CERN-OHL-S-2.0`** (*CERN Open Hardware Licence Version 2 — Strongly Reciprocal*; see [LICENSE](LICENSE) and [LICENSES/CERN-OHL-S-2.0.txt](LICENSES/CERN-OHL-S-2.0.txt)). This strongly reciprocal hardware license explicitly covers FPGA bitstreams, ASIC tapeouts, mask works, and fabricated silicon derived from SWiFi hardware sources.
- **Userspace Software & Dashboard (Outbound):** Host/embedded ARM Linux software (`swifi` control runtime, embedded web console, and deployment tooling) is distributed under **`GPL-3.0-or-later`** (see [LICENSES/GPL-3.0-or-later.txt](LICENSES/GPL-3.0-or-later.txt)).
- **Inbound External Contributions (Apache-2.0-Based CLA + DCO 1.1):**
  - All external contributors (anyone other than project maintainers Wuqiong Zhao and Xinyu Zhang) must include a [DCO 1.1](https://developercertificate.org/) `Signed-off-by` trailer (`git commit -s`) and accept the Apache-2.0-based **[Contributor License Agreement](CLA.md)**.
  - Contributors retain copyright in their submissions while granting perpetual, irrevocable copyright and patent rights (under Apache-2.0 grant & patent-retaliation terms) so SWiFi can be distributed under both its open-source licenses (`CERN-OHL-S-2.0` / `GPL-3.0-or-later`) and commercial licensing terms (e.g., proprietary ASIC or FPGA IP deployments).

## File Headers & Repository Hygiene

- Every newly added SWiFi-authored file should include an `SPDX-License-Identifier` header (`CERN-OHL-S-2.0` for hardware/RTL/constraints/SoC scripts; `GPL-3.0-or-later` for software) and copyright line (`Copyright (c) 2026 SWiFi Contributors`).
- **Never commit** proprietary AMD/Xilinx IP netlists or generated wrappers, Vivado license files, private signing keys, or Wi-Fi passphrases/credentials.
