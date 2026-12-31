#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris + Heliox v6.5 Live Preflight & Smoke Check (Windows / macOS / Linux + Android ADB + MCP + Studio).

Run directly:
    python scripts/heliox_smoke_check.py
    python scripts/heliox_smoke_check.py --json
    python -m cli.haris_cli heliox-doctor --json

Zero external dependencies (Python 3.10+ stdlib only).
Checks:
  1. Python runtime & Haris/Heliox core modules
  2. OS Sandbox posture (`probe_os_sandbox()`)
  3. Android ADB binary & connected devices (graceful SKIP if no phone attached)
  4. Live Stdio JSON-RPC 2.0 MCP server subprocess round-trip (12 tools + NeverWindow block)
  5. Live Loopback Studio HTTP server boot (`/heliox` UI + `/api/heliox/status` + `/api/heliox/mcp-tools`)
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _check_runtime() -> dict[str, Any]:
    ver = platform.python_version()
    ok = sys.version_info >= (3, 10)
    try:
        from core.heliox_hybrid import HybridCrossDeviceOrchestrator  # noqa: F401
        from core.heliox_operator import HelioxOperator  # noqa: F401
        from integrations.heliox_mcp_server import build_heliox_mcp_tool_specs
        tools_count = len(build_heliox_mcp_tool_specs())
    except Exception as exc:
        return {"name": "runtime_modules", "status": "FAIL", "detail": str(exc)}
    return {
        "name": "runtime_modules",
        "status": "PASS" if ok and tools_count == 12 else "FAIL",
        "python": ver,
        "os": f"{platform.system()} {platform.release()}",
        "mcp_tools": tools_count,
    }


def _check_os_sandbox() -> dict[str, Any]:
    from core.os_isolation import probe_os_sandbox
    probe = probe_os_sandbox(fail_closed=True)
    return {
        "name": "os_sandbox",
        "status": "PASS",
        "sandbox_status": probe.status,
        "os": probe.os_name,
        "landlock_abi": probe.landlock_abi,
        "note": probe.reason,
    }


def _check_android_adb() -> dict[str, Any]:
    adb_path = shutil.which("adb")
    if not adb_path:
        return {
            "name": "android_adb",
            "status": "SKIP",
            "detail": "adb not found in PATH (optional: install Android Platform-Tools for phone control)",
            "devices": [],
        }
    try:
        proc = subprocess.run(
            [adb_path, "devices", "-l"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        lines = [ln.strip() for ln in proc.stdout.splitlines()[1:] if ln.strip()]
        devices = []
        for ln in lines:
            parts = ln.split()
            if len(parts) >= 2:
                devices.append({"serial": parts[0], "state": parts[1], "raw": ln})
        ready = [d for d in devices if d["state"] == "device"]
        return {
            "name": "android_adb",
            "status": "PASS" if ready else "SKIP",
            "adb_path": adb_path,
            "devices": devices,
            "detail": f"{len(ready)} authorized Android device(s) ready" if ready else "adb installed, no authorized phone connected",
        }
    except Exception as exc:
        return {"name": "android_adb", "status": "WARN", "adb_path": adb_path, "detail": str(exc), "devices": []}


def _check_mcp_stdio_roundtrip(workspace: Path) -> dict[str, Any]:
    """Spawn the real `heliox_mcp_server.py` over stdio and verify JSON-RPC 2.0 round-trip."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    cmd = [sys.executable, "-m", "cli.haris_cli", "heliox-mcp", "--workspace", str(workspace), "--mode", "enforce"]
    big_id = 9_007_199_254_740_993  # > 2^53 (guards against float64 precision loss)
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": big_id, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "heliox_phone_tap_text",
                "arguments": {"query": "B A N K - Mobile Banking Transfer"},
            },
        },
    ]
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    try:
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            env=env,
            timeout=15,
        )
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        if len(lines) < 3:
            return {"name": "mcp_stdio_roundtrip", "status": "FAIL", "detail": f"expected 3 responses, got {len(lines)}", "stderr": proc.stderr[-300:]}
        init_res = json.loads(lines[0])
        list_res = json.loads(lines[1])
        block_res = json.loads(lines[2])

        proto_ok = init_res.get("result", {}).get("protocolVersion") == "2026-07-28"
        id_ok = list_res.get("id") == big_id
        tools = list_res.get("result", {}).get("tools", [])
        block_text = json.dumps(block_res)
        blocked_ok = "POLICY_DENIED_DO_NOT_RETRY" in block_text
        passed = proc.returncode == 0 and proto_ok and id_ok and len(tools) == 12 and blocked_ok
        return {
            "name": "mcp_stdio_roundtrip",
            "status": "PASS" if passed else "FAIL",
            "protocol_version": init_res.get("result", {}).get("protocolVersion"),
            "int64_id_preserved": id_ok,
            "tools_count": len(tools),
            "bank_spacing_evasion_blocked": blocked_ok,
        }
    except Exception as exc:
        return {"name": "mcp_stdio_roundtrip", "status": "FAIL", "detail": str(exc)}


def _check_studio_http(workspace: Path) -> dict[str, Any]:
    """Boot loopback Studio on an ephemeral port and verify `/heliox` + API endpoints."""
    from integrations.studio_app import make_studio_server
    srv, _brain, op_key = make_studio_server(workspace_root=workspace, host="127.0.0.1", port=0, backend="offline")
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/heliox", timeout=5) as r:
            html_code = r.status
            html_body = r.read().decode("utf-8", errors="replace")

        req_st = urllib.request.Request(f"{base}/api/heliox/status", headers={"X-Haris-Operator-Key": op_key})
        with urllib.request.urlopen(req_st, timeout=5) as r:
            st_data = json.loads(r.read().decode("utf-8"))

        req_tl = urllib.request.Request(f"{base}/api/heliox/mcp-tools", headers={"X-Haris-Operator-Key": op_key})
        with urllib.request.urlopen(req_tl, timeout=5) as r:
            tl_data = json.loads(r.read().decode("utf-8"))

        ok = (
            html_code == 200
            and "Haris + Heliox" in html_body
            and st_data.get("ok") is True
            and len(tl_data.get("tools", [])) == 12
        )
        return {
            "name": "studio_http_heliox",
            "status": "PASS" if ok else "FAIL",
            "heliox_ui_status": html_code,
            "api_tools_count": len(tl_data.get("tools", [])),
            "version": st_data.get("heliox", {}).get("version"),
        }
    except Exception as exc:
        return {"name": "studio_http_heliox", "status": "FAIL", "detail": str(exc)}
    finally:
        srv.shutdown()
        srv.server_close()


def run_smoke_checks(workspace: str | os.PathLike | None = None) -> dict[str, Any]:
    tmp_ctx = None
    if workspace is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="heliox_smoke_")
        ws_path = Path(tmp_ctx.name)
    else:
        ws_path = Path(workspace).resolve()
    try:
        checks = [
            _check_runtime(),
            _check_os_sandbox(),
            _check_android_adb(),
            _check_mcp_stdio_roundtrip(ws_path),
            _check_studio_http(ws_path),
        ]
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    failed = [c for c in checks if c["status"] == "FAIL"]
    return {
        "ok": len(failed) == 0,
        "version": "6.5.0",
        "platform": f"{platform.system()} {platform.release()}",
        "passed": sum(1 for c in checks if c["status"] == "PASS"),
        "skipped": sum(1 for c in checks if c["status"] == "SKIP"),
        "failed": len(failed),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Haris + Heliox v6.5 Windows/Android/MCP/Studio Smoke Check")
    ap.add_argument("--workspace", default=None, help="Optional workspace path (defaults to temp dir)")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = ap.parse_args(argv)
    report = run_smoke_checks(args.workspace)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"Haris + Heliox v{report['version']} Smoke Check ({report['platform']})")
        for c in report["checks"]:
            extra = c.get("detail") or c.get("note") or ""
            print(f"  [{c['status']:4s}] {c['name']}" + (f" — {extra}" if extra else ""))
        print(f"Summary: ok={report['ok']} passed={report['passed']} skipped={report['skipped']} failed={report['failed']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
