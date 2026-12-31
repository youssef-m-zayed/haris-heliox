# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.x — Live Interactive Loopback Control Plane Server (`haris control-plane`).

Strictly binds to loopback (`127.0.0.1` / `localhost` / `::1`) fail-closed and enforces:
- Loopback Host + Origin header verification (DNS-rebinding & CSRF defense)
- Constant-time `X-Haris-Operator-Key` authentication on `/api/snapshot`, `/api/evaluate`,
  `/api/approvals/resolve`, `/api/replay/fork`, and `/api/bench`
- Strict Content-Security-Policy with per-request nonce (no `unsafe-inline`)
- Body draining on early 403 rejections (prevents Winsock RST on Windows)
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from bench.run_v6_bench import run_benchmark
from core.haris_v6 import HarisRuntimeV6
from integrations.control_plane_ui import render_control_plane_html


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_REQUEST_BYTES = 65_536


def _is_valid_loopback_host(host_header: Optional[str]) -> bool:
    if not host_header or any(c.isspace() for c in host_header):
        return False
    try:
        hostname = (urllib.parse.urlsplit("//" + host_header).hostname or "").lower()
    except ValueError:
        return False
    return hostname in LOOPBACK_HOSTS


def _is_valid_loopback_origin(origin_header: Optional[str]) -> bool:
    if not origin_header:
        return True
    try:
        parsed = urllib.parse.urlsplit(origin_header)
        return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in LOOPBACK_HOSTS
    except ValueError:
        return False


class ControlPlaneServer:
    """Live loopback HTTP server for HarisRuntimeV6 inspection, approvals, and time-travel forking."""

    def __init__(
        self,
        runtime: HarisRuntimeV6,
        *,
        host: str = "127.0.0.1",
        port: int = 8788,
        operator_key: Optional[str] = None,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise PermissionError(f"Refusing non-loopback Control Plane bind: {host}")
        self.runtime = runtime
        self.host = host
        self.port = port
        raw_key = operator_key if operator_key is not None else (os.environ.get("HARIS_OPERATOR_KEY") or secrets.token_hex(24))
        self.operator_key = raw_key.strip()
        if not self.operator_key:
            raise ValueError("operator_key must not be empty")
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def _check_operator_key(self, provided: Optional[str]) -> bool:
        if not isinstance(provided, str) or not provided.strip():
            return False
        return hmac.compare_digest(
            provided.strip().encode("utf-8"),
            self.operator_key.encode("utf-8"),
        )

    def _make_handler(self):
        runtime = self.runtime
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _drain_body(self) -> None:
                raw_cl = (self.headers.get("Content-Length") or "0").strip()
                if raw_cl.isascii() and raw_cl.isdigit():
                    cl = min(int(raw_cl, 10), MAX_REQUEST_BYTES)
                    if cl > 0:
                        try:
                            self.rfile.read(cl)
                        except OSError:
                            pass
                self.close_connection = True

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _check_security(self, *, require_auth: bool = True) -> bool:
                if not _is_valid_loopback_host(self.headers.get("Host")):
                    self._drain_body()
                    self._send_json(403, {"ok": False, "error": "invalid_host_header"})
                    return False
                if not _is_valid_loopback_origin(self.headers.get("Origin")):
                    self._drain_body()
                    self._send_json(403, {"ok": False, "error": "invalid_origin_header"})
                    return False
                if require_auth and not server_ref._check_operator_key(self.headers.get("X-Haris-Operator-Key")):
                    self._drain_body()
                    self._send_json(403, {"ok": False, "error": "invalid_or_missing_operator_key"})
                    return False
                return True

            def _read_json(self) -> Dict[str, Any]:
                raw_cl = (self.headers.get("Content-Length") or "0").strip()
                if not raw_cl.isascii() or not raw_cl.isdigit():
                    raise ValueError("Invalid Content-Length")
                length = int(raw_cl, 10)
                if length > MAX_REQUEST_BYTES:
                    raise ValueError("Request body exceeds 64 KiB limit")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON body must be an object")
                return data

            def do_GET(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                if not self._check_security(require_auth=False):
                    return
                if path in ("/", "/index.html"):
                    nonce = secrets.token_urlsafe(16)
                    html = render_control_plane_html(
                        snapshot=runtime.snapshot(),
                        benchmark=run_benchmark(),
                        csp_nonce=nonce,
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header(
                        "Content-Security-Policy",
                        f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'",
                    )
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return

                if path == "/api/health":
                    self._send_json(200, {"ok": True, "live": True, "principal": runtime.principal})
                    return

                if not server_ref._check_operator_key(self.headers.get("X-Haris-Operator-Key")):
                    self._send_json(403, {"ok": False, "error": "invalid_or_missing_operator_key"})
                    return

                if path == "/api/snapshot":
                    pending = [
                        {
                            "request_id": r.request_id,
                            "agent_id": r.agent_id,
                            "action": r.action,
                            "target": r.target,
                            "risk_level": r.risk_level,
                            "status": r.status,
                        }
                        for r in runtime.approvals._requests.values()
                    ]
                    runs = {
                        rid: len(entries)
                        for rid, entries in runtime.journal._entries.items()
                    }
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "snapshot": runtime.snapshot(),
                            "approvals": pending,
                            "journal_runs": runs,
                        },
                    )
                    return

                if path == "/api/bench":
                    self._send_json(200, {"ok": True, "benchmark": run_benchmark()})
                    return

                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                if not self._check_security(require_auth=True):
                    return
                try:
                    body = self._read_json()
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"bad_json:{exc}"})
                    return

                if path == "/api/evaluate":
                    pol = runtime.policy.evaluate(
                        principal=str(body.get("principal", runtime.principal)),
                        action=str(body.get("action", "")),
                        resource=str(body.get("resource", "")),
                        context=body.get("context") or {},
                    )
                    egress_res = None
                    if body.get("egress_host"):
                        eg = runtime.egress.evaluate(
                            str(body["egress_host"]), int(body.get("egress_port", 443))
                        )
                        egress_res = {"allowed": eg.allowed, "reason": eg.reason}
                    route_res = None
                    if body.get("prompt"):
                        rt = runtime.router.route(str(body["prompt"]))
                        route_res = {"tier": rt.tier, "savings_pct": rt.savings_pct}
                    self._send_json(
                        200,
                        {"ok": True, "cedar": pol, "egress": egress_res, "routing": route_res},
                    )
                    return

                if path == "/api/approvals/resolve":
                    try:
                        req = runtime.approvals.resolve(
                            str(body["request_id"]),
                            decision=str(body["decision"]),
                            signature_prefix=str(body["signature_prefix"]),
                            approver=str(body.get("approver", "control-plane-operator")),
                        )
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "request_id": req.request_id,
                                "status": req.status,
                                "decided_by": req.decided_by,
                            },
                        )
                    except Exception as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    return

                if path == "/api/replay/fork":
                    try:
                        copied = runtime.journal.fork_run(
                            str(body["source_run_id"]),
                            str(body["new_run_id"]),
                            int(body["up_to_step"]),
                        )
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "new_run_id": str(body["new_run_id"]),
                                "copied_steps": len(copied),
                            },
                        )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                self._send_json(404, {"ok": False, "error": "not_found"})

        return Handler

    def start_background(self) -> Tuple[str, int]:
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._make_handler())
        bound_host, bound_port = self._httpd.server_address[:2]
        self.host, self.port = str(bound_host), int(bound_port)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread:
            self._thread.join(timeout=1.5)


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Haris ONE v6.x Control Plane Server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8788)
    ap.add_argument("--pack", choices=["dev", "clinic", "office", "law", "finance", "home", "school"], default=None)
    args = ap.parse_args(argv)
    rt = HarisRuntimeV6(pack=args.pack)
    srv = ControlPlaneServer(rt, host=args.host, port=args.port)
    host, port = srv.start_background()
    print(f"Haris ONE Control Plane live at http://{host}:{port}/")
    print(f"Operator Key: {srv.operator_key}")
    try:
        while True:
            threading.Event().wait(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
