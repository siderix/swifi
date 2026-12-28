#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 SWiFi Contributors @ UCSD
"""Repository hygiene, licensing, Verilog syntax, link, and unit-test audit gate for SWiFi."""

from __future__ import annotations

import json
import os
from pathlib import Path
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent

EXPECTED_COPYRIGHT = "Copyright (c) 2026 SWiFi Contributors @ UCSD"
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
HTML_SRC_RE = re.compile(r"""(?:src|href)=["']([^"']+)["']""")

# Disallowed personal paths, secrets, legacy naming, and unmeasured metrics
BAD_PATTERNS = [
    ("personal/scratch path", re.compile(r"(/home/[a-zA-Z0-9_.-]+|/Users/[a-zA-Z0-9_.-]+|/mnt/data/|/eda/|siderix-scratch|takeover-\d+|siderix-dev)", re.I)),
    ("private key / license", re.compile(r"(BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|INCREMENT\s+\w+\s+xilinxd)", re.I)),
    ("legacy workspace dep", re.compile(r"\.\./\.\./\.\./forge/rust", re.I)),
    ("legacy naming", re.compile(r"\bPL Fastpath\b|\bPL fastpath\b|Siderix Wi-Fi 8|rfsoc4x2-nr")),
    ("unmeasured power metric", re.compile(r"\bINA220\b|nJ/bit|Mbps/W", re.I)),
]

FORBIDDEN_EXTS = {".bit", ".hwh", ".xsa", ".dcp", ".xci", ".xcix", ".elf", ".so", ".a", ".o"}
BINARY_SKIP_EXTS = {".jpg", ".jpeg", ".png", ".pdf", ".coe"}

HW_SPDX_PATHS = ("rtl/", "constraints/", "sim/")
HW_SPDX_SCRIPTS = {"scripts/build_bitstream.tcl", "scripts/create_bd.tcl", "scripts/create_project.tcl",
                   "scripts/package_ip.tcl", "scripts/vendor_xfft.tcl", "scripts/board_ports.tcl",
                   "scripts/run_build.sh"}
SW_SPDX_SCRIPTS = {"scripts/check_repo.py"}


def iter_files() -> list[Path]:
    out: list[Path] = []
    for dp, dn, fn in os.walk(ROOT):
        for skip in (".git", "target", "build"):
            if skip in dn:
                dn.remove(skip)
        for name in sorted(fn):
            out.append(Path(dp) / name)
    return out


def main() -> int:
    errors: list[str] = []
    files = iter_files()

    # 1. Required root files & docs
    for req in (
        "LICENSE",
        "LICENSES/GPL-3.0-or-later.txt",
        "THIRD-PARTY-NOTICES.md",
        "SECURITY.md",
        "README.md",
        "CITATION.cff",
        "CONTRIBUTING.md",
        "CLA.md",
        "rtl/core/swifi.v",
        ".github/workflows/pages.yml",
        "docs/pages/index.html",
        "docs/assets/dashboard_overview.png",
        "docs/assets/module_hierarchy.pdf",
        "docs/assets/swifi-paper.pdf",
        "docs/architecture.md",
        "docs/evaluation.md",
        "docs/build-and-verification.md",
        "deploy/swifi_rfsoc4x2.opset.toml",
        "deploy/swifi.service",
        "deploy/coefficients/tx.coe",
        "deploy/coefficients/rx.coe",
        "deploy/coefficients/wifi8_decode.txt",
        "scripts/run_build.sh",
        "scripts/build_bitstream.tcl",
        "scripts/create_bd.tcl",
        "sw/swifi/Cargo.toml",
        "tools/swifi_bench.py",
    ):
        if not (ROOT / req).is_file():
            errors.append(f"Missing required file: {req}")

    if "CERN Open Hardware Licence Version 2 - Strongly Reciprocal" not in (ROOT / "LICENSE").read_text(encoding="utf-8")[:400]:
        errors.append("LICENSE does not contain verbatim CERN-OHL-S v2 header")

    py_files: list[Path] = []
    sh_files: list[Path] = []
    hw_checked = 0
    sw_checked = 0

    for p in files:
        rel = p.relative_to(ROOT).as_posix()

        # 2. Forbidden binary/Xilinx/cache files
        if "__pycache__" in p.parts or p.suffix in (".pyc", ".pyo"):
            errors.append(f"Python cache artifact present: {rel}")
            continue
        if p.suffix.lower() in FORBIDDEN_EXTS:
            errors.append(f"Forbidden binary/proprietary IP file: {rel}")
            continue

        mode = p.stat().st_mode
        if mode & stat.S_IWOTH:
            errors.append(f"World-writable file: {rel}")
        if p.suffix == ".sh" and not (mode & stat.S_IXUSR):
            errors.append(f"Shell script missing executable bit: {rel}")

        if p.suffix.lower() in BINARY_SKIP_EXTS:
            # Scan PDF ASCII metadata strings so embedded TeX/cropper paths never leak.
            if p.suffix.lower() == ".pdf":
                ascii_chunks = "\n".join(m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{6,}", p.read_bytes()))
                for label, rx in BAD_PATTERNS[:2]:
                    m = rx.search(ascii_chunks)
                    if m:
                        errors.append(f"Disallowed {label} {m.group(0)!r} in PDF metadata of {rel}")
            continue

        txt = p.read_text(encoding="utf-8", errors="replace")
        head = "\n".join(txt.splitlines()[:8])

        # 3. SPDX & copyright header verification
        if rel.startswith(HW_SPDX_PATHS) and p.suffix in (".v", ".sv", ".vh", ".xdc"):
            hw_checked += 1
            if "SPDX-License-Identifier: CERN-OHL-S-2.0" not in head:
                errors.append(f"Missing CERN-OHL-S-2.0 SPDX header: {rel}")
            if EXPECTED_COPYRIGHT not in head:
                errors.append(f"Missing '{EXPECTED_COPYRIGHT}' header: {rel}")
        elif rel in HW_SPDX_SCRIPTS:
            hw_checked += 1
            if "SPDX-License-Identifier: CERN-OHL-S-2.0" not in head:
                errors.append(f"Missing CERN-OHL-S-2.0 SPDX header: {rel}")
            if EXPECTED_COPYRIGHT not in head:
                errors.append(f"Missing '{EXPECTED_COPYRIGHT}' header: {rel}")
        elif (rel in SW_SPDX_SCRIPTS or rel.startswith(("sw/swifi/", "tools/"))) and p.suffix in (".rs", ".py"):
            sw_checked += 1
            if "SPDX-License-Identifier: GPL-3.0-or-later" not in head:
                errors.append(f"Missing GPL-3.0-or-later SPDX header: {rel}")
            if EXPECTED_COPYRIGHT not in head:
                errors.append(f"Missing '{EXPECTED_COPYRIGHT}' header: {rel}")

        # 4. Hygiene / leak / secret scan (skip check_repo.py itself and verbatim LICENSES)
        if rel != "scripts/check_repo.py" and not rel.startswith("LICENSES/") and rel != "LICENSE":
            for label, rx in BAD_PATTERNS:
                m = rx.search(txt)
                if m:
                    errors.append(f"Disallowed {label} {m.group(0)!r} in {rel}")
            if "all rights reserved" in txt.lower() and rel not in ("THIRD-PARTY-NOTICES.md", "CLA.md"):
                errors.append(f"Unexpected 'All Rights Reserved' boilerplate in {rel}")

        # 5. Verilog audit: no MARK_DEBUG in rtl/
        if rel.startswith("rtl/") and p.suffix in (".v", ".sv"):
            if re.search(r"MARK_DEBUG", txt, re.I):
                errors.append(f"MARK_DEBUG leftover in {rel}")

        # 6. Markdown relative link & image checks
        if p.suffix == ".md":
            for regex in (LINK_RE, HTML_SRC_RE):
                for m in regex.finditer(txt):
                    raw = m.group(1).strip()
                    target = raw.split("#", 1)[0].strip()
                    if not target or target.startswith(("http://", "https://", "mailto:")):
                        continue
                    resolved = (p.parent / target).resolve()
                    if not resolved.exists():
                        errors.append(f"Broken link in {rel}: {raw}")

        # 7. JSON syntax check
        if p.suffix == ".json":
            try:
                json.loads(txt)
            except json.JSONDecodeError as exc:
                errors.append(f"Invalid JSON in {rel}: {exc}")

        if p.suffix == ".py":
            py_files.append(p)
        elif p.suffix == ".sh":
            sh_files.append(p)

    # 8. Python syntax check (into tempdir so no __pycache__ is created)
    with tempfile.TemporaryDirectory() as tmp:
        for idx, p in enumerate(py_files):
            try:
                py_compile.compile(str(p), cfile=os.path.join(tmp, f"m{idx}.pyc"), doraise=True)
            except py_compile.PyCompileError as exc:
                errors.append(f"Python syntax error in {p.relative_to(ROOT)}: {exc}")

    # 9. Shell syntax check
    for p in sh_files:
        res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
        if res.returncode != 0:
            errors.append(f"Shell syntax error in {p.relative_to(ROOT)}: {res.stderr.strip()}")

    # 10. Verilog / SystemVerilog syntax & elaboration audit
    rtl_core = ROOT / "rtl/core/swifi.v"
    stubs = ROOT / "sim/xilinx_stubs.v"
    adapters = sorted((ROOT / "rtl/adapters").glob("*.v"))
    iverilog = shutil.which("iverilog")
    xvlog = shutil.which("xvlog")
    if iverilog and stubs.is_file() and adapters:
        res = subprocess.run(
            [iverilog, "-g2012", "-tnull", str(stubs), *(str(a) for a in adapters)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            errors.append(f"iverilog adapters failed:\n{res.stderr.strip()[:600]}")
    elif not iverilog:
        errors.append("iverilog not found in PATH; cannot verify rtl/adapters/*.v syntax")

    if xvlog and rtl_core.is_file() and stubs.is_file():
        with tempfile.TemporaryDirectory() as tmp:
            for tag, cmd in [
                ("adapters", [xvlog, "-sv", str(stubs), *(str(a) for a in adapters)]),
                ("core", [xvlog, "-sv", str(stubs), str(rtl_core)]),
            ]:
                res = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
                if res.returncode != 0:
                    errors.append(f"xvlog {tag} failed:\n{(res.stdout + res.stderr).strip()[:600]}")
        sv_check = "xvlog PASS"
    else:
        sv_check = "iverilog PASS (set Vivado PATH for full xvlog core audit)"

    # 11. Offline benchmark suite unit tests
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    res = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tools"), "-p", "test_swifi_bench.py"],
        capture_output=True,
        text=True,
        env=env,
    )
    if res.returncode != 0:
        errors.append(f"tools/test_swifi_bench.py failed:\n{res.stderr.strip()[:600]}")

    if errors:
        print(f"FAIL: {len(errors)} issue(s) found:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(
        f"PASS check_repo: {len(files)} files checked | "
        f"{hw_checked} CERN-OHL-S-2.0 HW files | {sw_checked} GPL-3.0-or-later SW files | "
        f"{len(py_files)} Python | {len(sh_files)} shell | {sv_check} | unittest PASS | 0 errors"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
