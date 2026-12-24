#!/usr/bin/env bash
# SPDX-License-Identifier: CERN-OHL-S-2.0
# Copyright (c) 2026 SWiFi Contributors @ UCSD
#
# Self-contained Vivado 2025.2 build entry point for SWiFi on AMD RFSoC 4x2.
#
# Usage:
#   ./scripts/run_build.sh [validate|synth|bitstream] [build_dir]
#
# Environment variables:
#   VIVADO_BIN      Path to vivado executable (default: vivado)
#   SWIFI_THREADS   Vivado thread count (default: 8)
#   SWIFI_IP_CACHE  Optional Vivado OOC IP cache directory

set -euo pipefail

STAGE="${1:-bitstream}"
case "$STAGE" in
    validate|synth|bitstream) ;;
    *)
        echo "Usage: $0 [validate|synth|bitstream] [build_dir]" >&2
        exit 2
        ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${2:-${REPO_ROOT}/build}"
VIVADO_BIN="${VIVADO_BIN:-vivado}"

mkdir -p "$BUILD_DIR"

echo "=== SWiFi Open-Source Vivado 2025.2 Build ==="
echo "  Repository : $REPO_ROOT"
echo "  Build dir  : $BUILD_DIR"
echo "  Stage      : $STAGE"
echo "  Threads    : ${SWIFI_THREADS:-8}"

exec "$VIVADO_BIN" \
    -mode batch \
    -nojournal \
    -log "${BUILD_DIR}/vivado_${STAGE}.log" \
    -source "${REPO_ROOT}/scripts/build_bitstream.tcl" \
    -tclargs "$REPO_ROOT" "$BUILD_DIR" "$STAGE"
