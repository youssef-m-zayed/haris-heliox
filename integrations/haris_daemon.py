# SPDX-License-Identifier: MIT
"""Haris ONE Local Security Proxy Daemon (N3). Pure Python stdlib, loopback-only, fail-closed.

Serves HarisClient.http("http://127.0.0.1:8765") directly over core.Gate + core.intent + AuditLog.

Run:
    python3 integrations/haris_daemon.py --port 8765

Security guarantees:
  - Loopback-only binding (127.0.0.1 / localhost / ::1); refuses 0.0.0.0 or remote hosts.
  - Strict body cap (64 KiB) and JSON validation; any error returns fail-closed blocked JSON.
  - One-time action-hash + actor bound approval tokens; TOCTOU re-evaluated on redemption.
  - Optional X-Haris-Operator-Key header protects /api/kill and /api/resume when configured.
  - Signed hash-chained audit log + live latency telemetry.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import statistics
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, ".."))
for p in (REPO_ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

from core.engine_compat import CoreGateEngine  # noqa: E402

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_BODY_BYTES = 65_536


class HarisDaemonState:
    """Thread-safe runtime state for the local Haris ONE HTTP daemon."""

    def __init__(self, *, pack: str | None = None, operator_key: str | None = None):
        self.engine = CoreGateEngine(pack=pack)
        self.operator_key = operator_key
        self.started_at = time.time()
        self._lock = threading.RLock()
        self._latencies_ms: list[float] = []
        self._counts = {"allowed": 0, "needs_approval": 0, "blocked": 0}

    def record(self, verdict: str, elapsed_ms: float) -> None:
        with self._lock:
            if verdict in self._counts:
                self._counts[verdict] += 1
            self._latencies_ms.append(elapsed_ms)
            if len(self._latencies_ms) > 2000:
                self._latencies_ms = self._latencies_ms[-1000:]

    def check_operator(self, provided: str | None) -> bool:
        if not self.operator_key:
            return True
        if not isinstance(provided, str):
            return False
        return hmac.compare_digest(provided, self.operator_key)

    def status(self) -> dict:
        with self._lock:
            lats = list(self._latencies_ms)
            med = round(statistics.median(lats), 3) if lats else 0.0
            p95 = round(sorted(lats)[int(0.95 * (len(lats) - 1))], 3) if lats else 0.0
            return {
                "live": True,
                "killed": self.engine.killed,
                "transport": "http",
                "version": "1.0",
                "uptime_s": round(time.time() - self.started_at, 2),
                "counts": dict(self._counts),
                "latency_ms": {"median": med, "p95": p95},
            }


def _blocked(reason: str) -> dict:
    return {
        "verdict": "blocked",
        "risk": 100,
        "level": "critical",
        "reasons": [reason],
        "reason": reason,
    }


def make_handler(state: HarisDaemonState):
    class HarisHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if code >= 400:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> tuple[dict | None, str | None, int]:
            cl = self.headers.get("Content-Length")
            if cl is None:
                return {}, None, 200
            try:
                length = int(cl)
            except ValueError:
                self.close_connection = True
                return None, "invalid_content_length", 400
            if length < 0 or length > MAX_BODY_BYTES:
                # Drain bounded excess (<= 256 KiB) so Windows TCP does not RST before client reads 413.
                if 0 < length <= 4 * MAX_BODY_BYTES:
                    try:
                        self.rfile.read(length)
                    except OSError:
                        pass
                self.close_connection = True
                return None, "payload_too_large", 413
            if length == 0:
                return {}, None, 200
            raw = self.rfile.read(length)
            try:
                obj = json.loads(raw.decode("utf-8"))
            except Exception:
                return None, "invalid_json", 400
            if not isinstance(obj, dict):
                return None, "body_must_be_object", 400
            return obj, None, 200

        def do_GET(self) -> None:
            if self.path == "/api/status":
                self._send(200, state.status())
                return
            self._send(404, _blocked("unknown_endpoint"))

        def do_POST(self) -> None:
            body, err, code = self._read_json()
            if err:
                self._send(code, _blocked(err))
                return
            actor = self.headers.get("X-Haris-Actor", "http_agent")

            if self.path == "/api/action":
                t0 = time.perf_counter()
                try:
                    res = state.engine.decide(body, actor=actor)
                except Exception as exc:
                    res = _blocked(f"internal_error_fail_closed:{type(exc).__name__}")
                state.record(res.get("verdict", "blocked"), (time.perf_counter() - t0) * 1000.0)
                self._send(200, res)
                return

            if self.path == "/api/approve":
                token = body.get("token", "")
                action = body.get("action", {})
                try:
                    res = state.engine.approve(token, action, actor=actor)
                except Exception as exc:
                    res = _blocked(f"approve_error_fail_closed:{type(exc).__name__}")
                self._send(200, res)
                return

            if self.path == "/api/kill":
                if not state.check_operator(self.headers.get("X-Haris-Operator-Key")):
                    self._send(403, _blocked("unauthorized_operator"))
                    return
                self._send(200, state.engine.kill())
                return

            if self.path == "/api/resume":
                if not state.check_operator(self.headers.get("X-Haris-Operator-Key")):
                    self._send(403, _blocked("unauthorized_operator"))
                    return
                self._send(200, state.engine.resume())
                return

            if self.path == "/api/audit":
                limit = body.get("limit", 50)
                limit = limit if isinstance(limit, int) and not isinstance(limit, bool) else 50
                limit = max(1, min(limit, 500))
                self._send(200, {
                    "valid": state.engine.verify_audit(),
                    "rows": state.engine.audit[-limit:],
                })
                return

            self._send(404, _blocked("unknown_endpoint"))

        def log_message(self, fmt: str, *args) -> None:
            pass  # quiet by default; audit log records decisions

    return HarisHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    pack: str | None = None,
    operator_key: str | None = None,
) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"Haris daemon MUST bind to loopback only, refused host={host!r}")
    state = HarisDaemonState(pack=pack, operator_key=operator_key)
    srv = ThreadingHTTPServer((host, port), make_handler(state))
    srv.haris_state = state  # type: ignore[attr-defined]
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Haris ONE local loopback HTTP security daemon")
    ap.add_argument("--host", default="127.0.0.1", help="loopback bind host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765, help="port (default: 8765)")
    ap.add_argument("--pack", choices=["dev", "clinic", "office", "law", "finance", "home", "school"], default=None)
    ap.add_argument("--operator-key", default=os.environ.get("HARIS_OPERATOR_KEY"))
    args = ap.parse_args(argv)
    srv = create_server(args.host, args.port, pack=args.pack, operator_key=args.operator_key)
    print(f"haris-one daemon listening on http://{args.host}:{srv.server_port} (loopback-only)", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
