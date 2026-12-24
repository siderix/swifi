# RFSoC 4x2 Deployment Package

This directory contains the board-level configuration assets required to build
and deploy **SWiFi** on an **AMD RFSoC 4x2 (`xczu48dr-ffvg1517-2-e`)**:

| File | Description |
| :--- | :--- |
| `coefficients/tx.coe` | 601-tap 5:4 Remez interpolation FIR coefficients (18-bit signed, Q17) |
| `coefficients/rx.coe` | 601-tap 4:5 Remez decimation FIR coefficients (18-bit signed, Q17) |
| `coefficients/wifi8_decode.txt` | All 16 IEEE 802.11n/ax/be/bn QC-LDPC base graphs (`L = 648/1296/1944/3888`) for the hardened XCZU48DR `sd_fec:1.1` blocks |
| `swifi_rfsoc4x2.opset.toml` | Radio operating-set table (`abi_rev = 3`, 234 rows across Link 0 20–160 MHz and Link 1 20–80 MHz) |
| `swifi.service` | Reference `systemd` unit for autonomous boot on RFSoC 4x2 ARM Linux |

## 1. Build the Bitstream & Hardware Handoff (Vivado 2025.2)

From the repository root:

```bash
./scripts/run_build.sh bitstream
```

This generates `build/artifacts/swifi_rfsoc4x2.bit`,
`build/artifacts/swifi_rfsoc4x2.hwh`, and a SHA-256-matched
`build/artifacts/swifi_rfsoc4x2.opset.toml` (plus post-route utilization,
timing, DRC, and CDC sign-off reports).

## 2. Cross-Compile the Static ARM64 Runtime (`swifi`)

```bash
cd sw/swifi
cargo build --release --target aarch64-unknown-linux-musl
```

## 3. Deploy to RFSoC 4x2

Copy the generated bitstream, hardware handoff, operating set, and static binary
to `/opt/swifi/` on the RFSoC 4x2 board:

```bash
sudo mkdir -p /opt/swifi /etc/swifi
sudo install -m 0755 target/aarch64-unknown-linux-musl/release/swifi /usr/local/bin/swifi
sudo install -m 0644 build/artifacts/swifi_rfsoc4x2.bit /opt/swifi/swifi_rfsoc4x2.bit
sudo install -m 0644 build/artifacts/swifi_rfsoc4x2.hwh /opt/swifi/swifi_rfsoc4x2.hwh
sudo install -m 0644 build/artifacts/swifi_rfsoc4x2.opset.toml /opt/swifi/swifi_rfsoc4x2.opset.toml
sudo install -m 0644 deploy/swifi.service /etc/systemd/system/swifi.service
sudo systemctl daemon-reload
sudo systemctl enable --now swifi.service
```

Run `swifi preflight --bitstream /opt/swifi/swifi_rfsoc4x2.bit --hwh /opt/swifi/swifi_rfsoc4x2.hwh`
to verify HWH MMIO alignment prior to launching the router daemon. Update the
initial Wi-Fi passphrase and set `SWIFI_API_TOKEN` per [SECURITY.md](../SECURITY.md).
