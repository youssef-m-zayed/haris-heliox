# SPDX-License-Identifier: MIT
"""Haris ONE Out-of-Band Loopback Approval & Ed25519 Receipt Console (N13).

Pure Python stdlib, loopback-only (`127.0.0.1` / `localhost` / `::1`) web
console that gives humans a real Out-of-Band trust channel separate from
any AI agent:
  - Displays pending actions with exact Unified Diff preview (from
    ReversibleFSHand.dry_run), risk score, semantic intent, and actor.
  - Every sensitive read & state-changing endpoint (`/api/pending`,
    `/api/receipts`, approve / deny / kill / resume) requires
    `X-Haris-Operator-Key` (UTF-8 constant-time `hmac.compare_digest`).
  - Strict loopback `Host` header validation prevents DNS-rebinding attacks.
  - Emits & displays RFC 8032 Ed25519 signed execution receipts.
  - Zero external CDN assets; strict per-request nonce CSP (no `unsafe-inline`).
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.engine_compat import CoreGateEngine  # noqa: E402

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY_BYTES = 65_536
MAX_PENDING_ITEMS = 500
MAX_RECEIPT_ITEMS = 1000

_CONSOLE_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Haris ONE — Out-of-Band Guardian Console</title>
<style nonce="__CSP_NONCE__">
  :root { --bg:#0b0f17; --card:#131a26; --border:#243044; --text:#e6edf7; --muted:#8fa1b9; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; background:var(--bg); color:var(--text); padding:20px; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:20px; }
  h1 { margin:0; font-size:18px; letter-spacing:0.5px; }
  .pill { padding:4px 10px; border-radius:999px; font-size:12px; border:1px solid var(--border); }
  .pill.live { color:var(--ok); border-color:var(--ok); }
  .pill.killed { color:var(--bad); border-color:var(--bad); }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  @media (max-width:900px){ .grid { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .card h2 { margin:0 0 12px; font-size:14px; color:var(--accent); text-transform:uppercase; }
  .item { border:1px solid var(--border); border-radius:8px; padding:12px; margin-bottom:10px; background:#0e141f; }
  .diff { white-space:pre-wrap; font-size:12px; background:#070a10; padding:10px; border-radius:6px; border:1px solid var(--border); overflow-x:auto; margin:8px 0; color:#cbd5e1; }
  .row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  button { cursor:pointer; border:1px solid var(--border); background:#1c2638; color:var(--text); padding:6px 12px; border-radius:6px; font-family:inherit; font-size:12px; }
  button.approve { border-color:var(--ok); color:var(--ok); }
  button.deny, button.kill { border-color:var(--bad); color:var(--bad); }
  input { background:#070a10; border:1px solid var(--border); color:var(--text); padding:6px 10px; border-radius:6px; font-family:inherit; font-size:12px; width:260px; }
  .muted { color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>HARIS ONE // OUT-OF-BAND GUARDIAN CONSOLE</h1>
    <div id="pubkey" class="muted">Ed25519 PubKey: loading...</div>
  </div>
  <div class="row">
    <input id="opkey" type="password" placeholder="Operator Key (X-Haris-Operator-Key)" />
    <span id="status-pill" class="pill live">LIVE</span>
    <button id="btn-kill" class="kill">KILL SWITCH</button>
    <button id="btn-resume">RESUME</button>
  </div>
</header>
<div class="grid">
  <section class="card">
    <h2>Pending Out-of-Band Approvals</h2>
    <div id="pending-list" class="muted">Enter Operator Key to view pending actions.</div>
  </section>
  <section class="card">
    <h2>Signed Ed25519 Execution Receipts</h2>
    <div id="receipt-list" class="muted">Enter Operator Key to view signed receipts.</div>
  </section>
</div>
<script nonce="__CSP_NONCE__">
const $ = (id) => document.getElementById(id);
function hdrs() {
  const k = $("opkey").value.trim();
  return k ? { "Content-Type": "application/json", "X-Haris-Operator-Key": k } : { "Content-Type": "application/json" };
}
async function actPending(id, verb) {
  await fetch(`/api/pending/${encodeURIComponent(id)}/${verb}`, { method: "POST", headers: hdrs(), body: "{}" });
  refresh();
}
$("btn-kill").onclick = async () => { await fetch("/api/kill", { method: "POST", headers: hdrs(), body: "{}" }); refresh(); };
$("btn-resume").onclick = async () => { await fetch("/api/resume", { method: "POST", headers: hdrs(), body: "{}" }); refresh(); };
$("opkey").addEventListener("input", () => refresh());

async function refresh() {
  const st = await (await fetch("/api/status")).json();
  $("pubkey").textContent = "Ed25519 PubKey: " + st.receipt_public_key_hex;
  $("status-pill").textContent = st.killed ? "KILLED" : "LIVE";
  $("status-pill").className = "pill " + (st.killed ? "killed" : "live");

  const pRes = await fetch("/api/pending", { headers: hdrs() });
  const pBox = $("pending-list");
  pBox.textContent = "";
  if (pRes.status === 403) {
    pBox.textContent = "Locked — enter Operator Key above to inspect pending actions.";
  } else {
    const pend = await pRes.json();
    if (!pend.items.length) {
      pBox.textContent = "No pending actions.";
    } else {
      for (const it of pend.items) {
        const div = document.createElement("div"); div.className = "item";
        const meta = document.createElement("div");
        meta.textContent = `[${it.status.toUpperCase()}] actor=${it.actor} | risk=${it.decision.risk} | intent=${it.decision.intent}`;
        div.appendChild(meta);
        const act = document.createElement("div"); act.className = "muted";
        act.textContent = JSON.stringify(it.action);
        div.appendChild(act);
        if (it.diff_preview) {
          const pre = document.createElement("pre"); pre.className = "diff";
          pre.textContent = it.diff_preview;
          div.appendChild(pre);
        }
        if (it.status === "pending") {
          const row = document.createElement("div"); row.className = "row";
          const bA = document.createElement("button"); bA.className = "approve"; bA.textContent = "Approve";
          bA.onclick = () => actPending(it.id, "approve");
          const bD = document.createElement("button"); bD.className = "deny"; bD.textContent = "Deny";
          bD.onclick = () => actPending(it.id, "deny");
          row.appendChild(bA); row.appendChild(bD); div.appendChild(row);
        }
        pBox.appendChild(div);
      }
    }
  }

  const rRes = await fetch("/api/receipts", { headers: hdrs() });
  const rBox = $("receipt-list");
  rBox.textContent = "";
  if (rRes.status === 403) {
    rBox.textContent = "Locked — enter Operator Key above to inspect signed receipts.";
  } else {
    const rcpts = await rRes.json();
    if (!rcpts.items.length) {
      rBox.textContent = "No receipts yet.";
    } else {
      for (const r of rcpts.items.slice().reverse()) {
        const div = document.createElement("div"); div.className = "item";
        div.textContent = `${r.decision.toUpperCase()} | actor=${r.actor} | hash=${r.action_hash.slice(0,12)}... | sig=${r.signature.slice(0,12)}...`;
        rBox.appendChild(div);
      }
    }
  }
}
refresh();
setInterval(refresh, 2500);
</script>
</body>
</html>
"""


class ApprovalConsoleState:
    """Thread-safe backing state for the Out-of-Band Approval Console."""

    def __init__(
        self,
        *,
        pack: str | None = None,
        operator_key: str | None = None,
        agent_key: str | None = None,
    ):
        self.engine = CoreGateEngine(pack=pack, sign_receipts=True)
        raw_key = operator_key if operator_key is not None else (os.environ.get("HARIS_OPERATOR_KEY") or secrets.token_hex(24))
        self.operator_key = raw_key.strip()
        if not self.operator_key:
            raise ValueError("operator_key must not be empty")
        raw_agent = agent_key if agent_key is not None else os.environ.get("HARIS_AGENT_KEY")
        self.agent_key = raw_agent.strip() if isinstance(raw_agent, str) and raw_agent.strip() else None
        self._lock = threading.RLock()
        self._pending: dict[str, dict] = {}
        self._receipts: deque[dict] = deque(maxlen=MAX_RECEIPT_ITEMS)

    def check_operator_key(self, provided: str | None) -> bool:
        if not isinstance(provided, str) or not provided.strip():
            return False
        return hmac.compare_digest(
            provided.strip().encode("utf-8"),
            self.operator_key.encode("utf-8"),
        )

    def check_agent_key(self, provided: str | None) -> bool:
        if self.agent_key is None:
            return True
        if not isinstance(provided, str) or not provided.strip():
            return False
        return hmac.compare_digest(
            provided.strip().encode("utf-8"),
            self.agent_key.encode("utf-8"),
        )

    def _evict_pending_if_needed(self) -> None:
        while len(self._pending) >= MAX_PENDING_ITEMS:
            # Prefer evicting oldest resolved item first, else oldest pending
            resolved_key = next((k for k, v in self._pending.items() if v["status"] != "pending"), None)
            victim = resolved_key if resolved_key is not None else next(iter(self._pending))
            self._pending.pop(victim, None)

    def submit_action(self, actor: str, action: dict, *, diff_preview: str = "") -> dict:
        with self._lock:
            dec = self.engine.decide(action, actor=actor)
            if "receipt" in dec:
                self._receipts.append(dec["receipt"])
            if dec.get("verdict") == "needs_approval" and dec.get("approval_token"):
                self._evict_pending_if_needed()
                pid = dec["approval_token"]
                self._pending[pid] = {
                    "id": pid,
                    "actor": actor,
                    "action": action,
                    "diff_preview": diff_preview,
                    "decision": dec,
                    "status": "pending",
                    "created_at": time.time(),
                }
            return dec

    def resolve_pending(self, pid: str, *, approve: bool) -> dict:
        with self._lock:
            item = self._pending.get(pid)
            if not item or item["status"] != "pending":
                return {"ok": False, "verdict": "blocked", "reason": "unknown_or_resolved_pending_id"}
            if not approve:
                item["status"] = "denied"
                return {"ok": True, "verdict": "blocked", "status": "denied", "id": pid}
            res = self.engine.approve(pid, item["action"], actor=item["actor"])
            if "receipt" in res:
                self._receipts.append(res["receipt"])
            item["status"] = "approved" if res.get("verdict") == "allowed" else "blocked"
            return {"ok": res.get("verdict") == "allowed", **res, "id": pid}

    def list_pending(self) -> list[dict]:
        with self._lock:
            return list(self._pending.values())

    def list_receipts(self) -> list[dict]:
        with self._lock:
            return list(self._receipts)


def _is_valid_loopback_host_header(host_header: str | None) -> bool:
    """Reject DNS-rebinding requests with non-loopback Host headers."""
    if not host_header or any(c.isspace() for c in host_header):
        return False
    try:
        parsed = urllib.parse.urlsplit("//" + host_header)
        hostname = (parsed.hostname or "").lower()
    except ValueError:
        return False
    return hostname in LOOPBACK_HOSTS


def make_console_server(
    host: str = "127.0.0.1",
    port: int = 8766,
    *,
    pack: str | None = None,
    operator_key: str | None = None,
    agent_key: str | None = None,
) -> tuple[ThreadingHTTPServer, ApprovalConsoleState]:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback bind host '{host}'. Allowed: {sorted(LOOPBACK_HOSTS)}")
    state = ApprovalConsoleState(pack=pack, operator_key=operator_key, agent_key=agent_key)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send_json(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self) -> None:
            nonce = secrets.token_urlsafe(16)
            html = _CONSOLE_HTML_TEMPLATE.replace("__CSP_NONCE__", nonce)
            raw = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _drain_body(self) -> None:
            raw_cl = (self.headers.get("Content-Length") or "0").strip()
            if raw_cl.isascii() and raw_cl.isdigit():
                cl = min(int(raw_cl, 10), MAX_BODY_BYTES)
                if cl > 0:
                    try:
                        self.rfile.read(cl)
                    except OSError:
                        pass
            self.close_connection = True

        def _check_host(self) -> bool:
            if not _is_valid_loopback_host_header(self.headers.get("Host")):
                self._drain_body()
                self._send_json(403, {"ok": False, "verdict": "blocked", "reason": "invalid_host_header"})
                return False
            # Muse court (v0.7.0): Host check alone does not stop a
            # cross-origin browser POST (CSRF) carrying a loopback Host.
            # A present Origin must itself be loopback; absent Origin
            # (non-browser agent clients) stays allowed.
            origin = self.headers.get("Origin")
            if origin:
                try:
                    o_host = (urllib.parse.urlsplit(origin).hostname or "").lower()
                except ValueError:
                    o_host = ""
                if o_host not in LOOPBACK_HOSTS:
                    self._drain_body()
                    self._send_json(403, {"ok": False, "verdict": "blocked", "reason": "invalid_origin_header"})
                    return False
            return True

        def _read_json(self) -> dict | None:
            raw_cl = (self.headers.get("Content-Length") or "0").strip()
            if not raw_cl.isascii() or not raw_cl.isdigit():
                return None
            try:
                cl = int(raw_cl, 10)
            except ValueError:
                return None
            if cl < 0 or cl > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(cl) if cl else b"{}"
            try:
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None

        def do_GET(self) -> None:
            if not self._check_host():
                return
            path = urllib.parse.urlsplit(self.path).path
            if path == "/":
                self._send_html()
                return
            if path == "/api/status":
                self._send_json(200, {
                    "live": True,
                    "killed": state.engine.killed,
                    "receipt_public_key_hex": state.engine.receipt_public_key_hex,
                    "pending_count": sum(1 for x in state.list_pending() if x["status"] == "pending"),
                    "receipt_count": len(state.list_receipts()),
                })
                return
            if path in ("/api/pending", "/api/receipts"):
                if not state.check_operator_key(self.headers.get("X-Haris-Operator-Key")):
                    self._send_json(403, {"ok": False, "verdict": "blocked", "reason": "invalid_or_missing_operator_key"})
                    return
                if path == "/api/pending":
                    self._send_json(200, {"items": state.list_pending()})
                else:
                    self._send_json(200, {"items": state.list_receipts()})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if not self._check_host():
                return
            path = urllib.parse.urlsplit(self.path).path
            body = self._read_json()
            if body is None:
                self._send_json(400, {"verdict": "blocked", "reason": "malformed_or_oversized_json"})
                return

            if path == "/api/submit":
                if not state.check_agent_key(self.headers.get("X-Haris-Agent-Key")):
                    self._send_json(403, {"ok": False, "verdict": "blocked", "reason": "invalid_or_missing_agent_key"})
                    return
                actor = body.get("actor", "agent")
                diff_preview = body.get("diff_preview", "")
                action = body.get("action")
                if not isinstance(actor, str) or not actor.strip() or not isinstance(diff_preview, str):
                    self._send_json(400, {"verdict": "blocked", "reason": "invalid_submit_field_types"})
                    return
                if not isinstance(action, dict):
                    self._send_json(400, {"verdict": "blocked", "reason": "missing_action_dict"})
                    return
                res = state.submit_action(actor.strip(), action, diff_preview=diff_preview)
                self._send_json(200, res)
                return

            # Operator-key gated human endpoints (Out-of-Band separation!)
            if not state.check_operator_key(self.headers.get("X-Haris-Operator-Key")):
                self._send_json(403, {"ok": False, "verdict": "blocked", "reason": "invalid_or_missing_operator_key"})
                return

            if path == "/api/kill":
                self._send_json(200, state.engine.kill())
                return
            if path == "/api/resume":
                self._send_json(200, state.engine.resume())
                return
            if path.startswith("/api/pending/") and path.endswith(("/approve", "/deny")):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    pid = urllib.parse.unquote(parts[2])
                    approve = parts[3] == "approve"
                    self._send_json(200, state.resolve_pending(pid, approve=approve))
                    return
            self._send_json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    return srv, state


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Haris ONE Out-of-Band Loopback Approval Console")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--pack", choices=["dev", "clinic", "office", "law", "finance", "home", "school"], default=None)
    args = ap.parse_args(argv)
    srv, state = make_console_server(args.host, args.port, pack=args.pack)
    print(f"Haris ONE Approval Console live at http://{args.host}:{args.port}/")
    print(f"Operator Key: {state.operator_key}")
    print(f"Ed25519 PubKey: {state.engine.receipt_public_key_hex}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
