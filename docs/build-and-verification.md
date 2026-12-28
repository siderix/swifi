# Build, Verification & Benchmarking Guide

## 1. Offline Repository & Syntax Verification

Run the automated audit script from the repository root to check SPDX headers, broken links, forbidden artifacts, offline Verilog syntax (`iverilog` / `xvlog` with `sim/xilinx_stubs.v`), and Python benchmark unit tests:

```bash
./scripts/check_repo.py
```

## 2. Vivado 2025.2 FPGA Bitstream Build (RFSoC 4x2)

Building the full `xczu48dr-ffvg1517-2-e` SoC bitstream requires a local **AMD Vivado 2025.2** installation with standard catalog IP access (no proprietary AMD/Xilinx IP netlists or bitstreams are redistributed in Git; see [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)):

```bash
# Validate block design only
./scripts/run_build.sh validate

# Run synthesis only
./scripts/run_build.sh synth

# Full synthesis, implementation, timing sign-off, and bitstream (.bit + .hwh)
./scripts/run_build.sh bitstream
```

Optional environment variables:
- `VIVADO_BIN`: path to `vivado` executable (default: `vivado`)
- `SWIFI_THREADS`: Vivado thread count (default: `8`)
- `SWIFI_IP_CACHE`: optional OOC IP cache directory

## 3. Building the Standalone ARM Linux Runtime (`sw/swifi/`)

```bash
# Host unit tests
(cd sw/swifi && cargo test)

# Release build (cross-compile for RFSoC 4x2 Cortex-A53 Linux)
(cd sw/swifi && cargo build --release --target aarch64-unknown-linux-musl)
```

For RFSoC 4x2 board provisioning, bitstream loading, `systemd` setup, and external RF front-end cabling, follow [deploy/README.md](../deploy/README.md).

## 4. Reproducing Over-the-Air Benchmarks

The zero-perturbation OTA benchmark suite lives in [tools/swifi_bench.py](../tools/swifi_bench.py) (see [tools/README_BENCH.md](../tools/README_BENCH.md) for all modes and flags):

```bash
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

Always pass WPA3 passphrases via `SWIFI_PSK` or a `chmod 0600` `--psk-file`, and observe local spectrum regulations and conducted/anechoic-chamber safety rules as outlined in [SECURITY.md](../SECURITY.md).
