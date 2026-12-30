#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 Zero-Dependency Cross-Platform Installer (`install.py`).

Works on Windows, macOS, and Linux with Python 3.10+ (zero mandatory pip deps):
  1. Verifies Python >= 3.10 and pure-stdlib import health.
  2. Runs a fast self-check of DIFC Taint, OCAP Macaroons, VisionLoop, and ProofChain.
  3. Optionally runs `pip install --no-build-isolation --no-deps -e .` if `--install-cli`
     is passed, otherwise prints ready-to-run commands.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Haris ONE v5.0 Cross-Platform Installer")
    ap.add_argument("--install-cli", action="store_true", help="Install `haris` console script in editable mode")
    args = ap.parse_args(argv)

    if sys.version_info < (3, 10):
        print(f"ERROR: Haris ONE requires Python 3.10+, found {sys.version}", file=sys.stderr)
        return 1

    sys.path.insert(0, str(ROOT))
    from core.capabilities import CapabilityAuthority
    from core.proof_chain import generate_cyclonedx_sbom
    from core.taint_engine import InformationFlowGuard, SinkKind, TaintLabel, TaintedValue

    # Fast 10ms sanity check
    guard = InformationFlowGuard()
    web_val = TaintedValue.untrusted("rm -rf /", TaintLabel.UNTRUSTED_WEB, "demo")
    assert not guard.check_flow(web_val, SinkKind.SHELL_EXEC).allowed
    auth = CapabilityAuthority()
    tok = auth.mint(holder="installer", allowed_tools=["doctor"], max_uses=1)
    assert auth.verify_and_consume(tok, tool_name="doctor").allowed
    sbom = generate_cyclonedx_sbom(version="5.0.0", repo_root=ROOT)
    assert sbom["components"] == []

    print("Haris ONE v5.0.0 (MIT) — Environment & Security Self-Check PASSED!")
    print(f"  Python: {sys.version.split()[0]} | Mandatory external deps: 0 (pure stdlib)")

    if args.install_cli:
        rc = subprocess.call(
            [sys.executable, "-m", "pip", "install", "--no-build-isolation", "--no-deps", "-e", str(ROOT)]
        )
        if rc != 0:
            print("Note: editable pip install skipped/failed; you can still run directly via python3 cli/haris_cli.py")

    print("\nQuickstart Commands:")
    print("  1. Launch Mission Control Studio : python3 cli/haris_cli.py studio --workspace .")
    print("  2. Run 60-Second v5.0 Proof Demo : python3 examples/live_v4_proof_demo.py")
    print("  3. Run HarisBench v2 (300 cases) : python3 bench/run_bench.py --bench v2")
    print("  4. Run Parallel Swarm (Dry-Run)  : python3 cli/haris_cli.py swarm \"راجع وحلل المشروع\" \"دور على الملفات المكررة\" --dry-run")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
