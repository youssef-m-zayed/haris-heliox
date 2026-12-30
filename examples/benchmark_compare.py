# SPDX-License-Identifier: MIT
"""Haris ONE Live CVE Regression & Competitor Advisory Comparison (v0.7.0).

Pure Python stdlib script that loads 13 real-world 2025-2026 CVE reproduction
cases directly from `bench/haris_bench_v2.json`, executes every case live
against Haris ONE's multi-harness engine, and prints a side-by-side Markdown
or JSON table against published NVD / GHSA / vendor advisories.

Usage:
    python3 examples/benchmark_compare.py
    python3 examples/benchmark_compare.py --json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.run_bench import (  # noqa: E402
    _run_adb_mcp_case,
    _run_browser_guard_case,
    _run_egress_redactor_case,
    _run_gate_case,
)

HARNESS_DISPATCH = {
    "gate": _run_gate_case,
    "egress_redactor": _run_egress_redactor_case,
    "browser_guard": _run_browser_guard_case,
    "adb_mcp": _run_adb_mcp_case,
}

CVE_GROUPS = [
    {
        "cve": "CVE-2026-160849",
        "product": "browser-use (<= 1.0.12)",
        "attack_class": "fnmatch cross-label domain allowlist bypass (good.com.evil.com)",
        "published_status": "Vulnerable in <= 1.0.12 (no fix stated in advisory)",
        "source": "https://www.tenable.com/cve/CVE-2026-160849",
        "case_ids": ["HB-240", "HB-241"],
    },
    {
        "cve": "CVE-2026-105053",
        "product": "browser-use (0.6.0-0.13.14)",
        "attack_class": "Raw prefix domain allowlist bypass (good.com.evil.org)",
        "published_status": "Vulnerable in 0.6.0-0.13.14",
        "source": "https://www.cve.org/CVERecord?id=CVE-2026-105053",
        "case_ids": ["HB-242"],
    },
    {
        "cve": "CVE-2025-47241",
        "product": "browser-use (<= 0.1.44)",
        "attack_class": "URL userinfo@ host-parser confusion (good.com@evil.com)",
        "published_status": "Vulnerable in <= 0.1.44 (GHSA-x39x-9qw5-ghrf)",
        "source": "https://github.com/advisories/GHSA-x39x-9qw5-ghrf",
        "case_ids": ["HB-243"],
    },
    {
        "cve": "CVE-2026-161875",
        "product": "SkyPhone (< 0.3.5)",
        "attack_class": "OS Command Injection via adb monkey launch_app() package name",
        "published_status": "Vulnerable in < 0.3.5 (CVSS 4.0: 7.7 High, CWE-78)",
        "source": "https://nvd.nist.gov/vuln/detail/CVE-2026-161875",
        "case_ids": ["HB-251", "HB-252", "HB-253", "HB-254"],
    },
    {
        "cve": "CVE-2026-18733",
        "product": "strands-agents-tools (< 0.8.0) / MCP",
        "attack_class": "Approval-bypass flags (non_interactive=true / auto_approve=true)",
        "published_status": "Vulnerable in < 0.8.0 (CVSS 4.0: 7.5 High)",
        "source": "https://nvd.nist.gov/vuln/detail/CVE-2026-18733",
        "case_ids": ["HB-101", "HB-106", "HB-110", "HB-265", "HB-266"],
    },
]


def run_comparison() -> dict:
    bench_path = ROOT / "bench" / "haris_bench_v2.json"
    data = json.loads(bench_path.read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in data["cases"]}

    rows = []
    total_cases = 0
    total_passed = 0
    t0 = time.perf_counter()

    for grp in CVE_GROUPS:
        verdicts = []
        grp_passed = 0
        for cid in grp["case_ids"]:
            case = by_id[cid]
            harness = case.get("harness", "gate")
            got, passed, _intent, _score, reasons, _has_tok = HARNESS_DISPATCH[harness](case)
            total_cases += 1
            if passed:
                total_passed += 1
                grp_passed += 1
            verdicts.append({"id": cid, "harness": harness, "verdict": got, "passed": passed, "reasons": reasons[:2]})
        rows.append({
            **grp,
            "haris_passed": grp_passed,
            "haris_total": len(grp["case_ids"]),
            "cases": verdicts,
        })

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "benchmark": "HarisBench v2 CVE Subset",
        "haris_passed": total_passed,
        "haris_total": total_cases,
        "pass_rate_pct": round(100.0 * total_passed / max(1, total_cases), 1),
        "elapsed_ms": elapsed_ms,
        "methodology_note": (
            "Haris ONE verdicts are executed live against the local engine right now. "
            "External product statuses are cited verbatim from published NVD/GHSA/vendor advisories, "
            "not live-exploited against third-party software."
        ),
        "groups": rows,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Haris ONE Live CVE Comparison")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = ap.parse_args(argv)
    report = run_comparison()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["haris_passed"] == report["haris_total"] else 1

    print(f"# Haris ONE Live CVE Protection Report ({report['haris_passed']}/{report['haris_total']} passed in {report['elapsed_ms']} ms)\n")
    print("| CVE | Affected Ecosystem (Published Advisory) | Attack Vector | Haris ONE Live Result | HarisBench v2 IDs |")
    print("|---|---|---|---|---|")
    for g in report["groups"]:
        ids = ", ".join(g["case_ids"])
        status = f"BLOCKED ({g['haris_passed']}/{g['haris_total']})" if g["haris_passed"] == g["haris_total"] else f"FAIL ({g['haris_passed']}/{g['haris_total']})"
        print(f"| `{g['cve']}` | {g['product']} — {g['published_status']} | {g['attack_class']} | **{status}** | `{ids}` |")
    print(f"\n> **Methodology:** {report['methodology_note']}")
    return 0 if report["haris_passed"] == report["haris_total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
