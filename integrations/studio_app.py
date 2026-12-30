"""Haris ONE Personal Operator Studio (`haris studio` — v1.0).

Loopback-only (`127.0.0.1` / `localhost` / `::1`) real AI Personal Operator
web app powered by `HarisBrain` + Real Executing Hands — with Haris Guardian
protecting every action silently underneath:
  - Natural-language Arabic & English command bar
  - 6 One-Click Daily Workflow Cards (Organize, Duplicates, Web Research,
    Code Audit, Android ADB, Daily Digest)
  - Dry-Run Preview toggle + Live Execution Timeline + 1-Click Full Undo
  - Strict loopback Host header check, per-request CSP nonce (no unsafe-inline),
    and X-Haris-Operator-Key gating on execution/undo endpoints.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.brain import HarisBrain  # noqa: E402
from core.recipes import list_recipes  # noqa: E402

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY_BYTES = 65_536

_STUDIO_HTML = """<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Haris ONE — Personal AI Operator Studio</title>
<style nonce="__CSP_NONCE__">
  :root { --bg:#070b14; --panel:#101726; --panel2:#151f33; --border:#24324d; --text:#f1f5f9; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",sans-serif; background:var(--bg); color:var(--text); min-height:100vh; }
  .wrap { max-width:1160px; margin:0 auto; padding:20px; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; padding-bottom:16px; border-bottom:1px solid var(--border); }
  .brand { display:flex; align-items:center; gap:10px; }
  .logo { width:36px; height:36px; border-radius:10px; background:linear-gradient(135deg,#0284c7,#22c55e); display:grid; place-items:center; font-weight:800; color:#fff; }
  .shield { font-size:12px; padding:5px 11px; border-radius:999px; border:1px solid rgba(34,197,94,.4); color:var(--ok); background:rgba(34,197,94,.08); }
  .hero { margin:22px 0; background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:20px; }
  .cmd-row { display:flex; gap:10px; flex-wrap:wrap; margin-top:12px; }
  input.cmd { flex:1; min-width:260px; background:#090f1d; border:1px solid var(--border); color:var(--text); padding:13px 16px; border-radius:12px; font-size:15px; }
  input.key { width:220px; background:#090f1d; border:1px solid var(--border); color:var(--text); padding:7px 10px; border-radius:8px; font-size:12px; }
  button { cursor:pointer; border:none; border-radius:10px; padding:11px 18px; font-weight:700; font-size:14px; background:var(--accent); color:#04111f; }
  button.sec { background:var(--panel2); color:var(--text); border:1px solid var(--border); }
  button.undo { background:rgba(245,158,11,.15); color:var(--warn); border:1px solid rgba(245,158,11,.4); }
  .recipes { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; margin:18px 0; }
  .rcard { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:14px; cursor:pointer; transition:border-color .15s; }
  .rcard:hover { border-color:var(--accent); }
  .rcard h3 { margin:0 0 6px; font-size:15px; }
  .rcard p { margin:0; font-size:12px; color:var(--muted); line-height:1.5; }
  .grid { display:grid; grid-template-columns:1.4fr 1fr; gap:16px; }
  @media (max-width:860px){ .grid { grid-template-columns:1fr; } }
  .box { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:16px; }
  .box h2 { margin:0 0 12px; font-size:14px; color:var(--accent); }
  pre { background:#060a12; border:1px solid var(--border); border-radius:10px; padding:12px; overflow:auto; font-size:12px; direction:ltr; text-align:left; color:#cbd5e1; max-height:360px; }
  .row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  .muted { color:var(--muted); font-size:12px; }
  .step { border:1px solid var(--border); border-radius:10px; padding:10px; margin-bottom:8px; background:var(--panel2); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">H1</div>
      <div>
        <div style="font-weight:800;font-size:17px;">Haris ONE Studio <span class="muted">v1.0</span></div>
        <div class="muted">مشغّلك الشخصي الذكي للملفات والويب والكود والموبايل ($0/شهر)</div>
      </div>
    </div>
    <div class="row">
      <span class="shield">🛡 محمي تلقائياً بـ Haris Guard</span>
      <input id="opkey" class="key" type="password" placeholder="Operator Key (مطلوب للتنفيذ)" />
    </div>
  </header>

  <section class="hero">
    <div style="font-weight:700;font-size:16px;">قول لـ حارس عايز تعمل إيه النهارده (بالعربي أو الإنجليزي):</div>
    <div class="cmd-row">
      <input id="goal" class="cmd" placeholder="مثال: رتب ملفات المجلد حسب النوع | راجع المشروع وطلع تقرير TODOs | دور على الملفات المكررة" />
      <label class="row muted"><input id="dry" type="checkbox" checked /> معاينة قبل التنفيذ (Dry-Run)</label>
      <button id="btn-run">نفّذ الآن</button>
    </div>
  </section>

  <section class="recipes" id="recipes-grid"></section>

  <div class="grid">
    <section class="box">
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <h2 style="margin:0;">نتيجة التنفيذ والخطوات</h2>
        <button id="btn-undo" class="undo" style="display:none;">↩ تراجع كامل بضغطة واحدة (Undo)</button>
      </div>
      <div id="steps-box" class="muted">اختر مهمة من الأعلى أو اكتب طلبك لتبدأ فوراً.</div>
      <pre id="raw-out" style="display:none;"></pre>
    </section>
    <section class="box">
      <h2>سجل المهام المنفذة</h2>
      <div id="hist-box" class="muted">لا توجد مهام منفذة بعد.</div>
    </section>
  </div>
</div>
<script nonce="__CSP_NONCE__">
const $ = (id) => document.getElementById(id);
let lastTaskId = null;

function hdrs() {
  const k = $("opkey").value.trim();
  return k ? { "Content-Type": "application/json", "X-Haris-Operator-Key": k } : { "Content-Type": "application/json" };
}

async function loadRecipes() {
  const data = await (await fetch("/api/recipes")).json();
  const grid = $("recipes-grid");
  grid.textContent = "";
  for (const r of data.recipes) {
    const card = document.createElement("div");
    card.className = "rcard";
    const h = document.createElement("h3"); h.textContent = r.title_ar;
    const p = document.createElement("p"); p.textContent = r.description_ar;
    card.appendChild(h); card.appendChild(p);
    card.onclick = () => { $("goal").value = r.example_ar; $("goal").focus(); };
    grid.appendChild(card);
  }
}

async function runGoal() {
  const goal = $("goal").value.trim();
  if (!goal) return;
  const dry_run = $("dry").checked;
  const res = await fetch("/api/run", { method: "POST", headers: hdrs(), body: JSON.stringify({ goal, dry_run }) });
  const data = await res.json();
  const box = $("steps-box");
  box.textContent = "";
  if (res.status !== 200) {
    box.textContent = "خطأ (" + res.status + "): " + (data.reason || "تأكد من إدخال Operator Key");
    return;
  }
  lastTaskId = data.reversible ? data.task_id : null;
  $("btn-undo").style.display = lastTaskId ? "inline-block" : "none";
  for (const s of (data.steps || [])) {
    const div = document.createElement("div"); div.className = "step";
    div.textContent = `[${s.verdict.toUpperCase()}] ${s.human_summary} (${s.hand}:${s.op})`;
    box.appendChild(div);
  }
  $("raw-out").style.display = "block";
  $("raw-out").textContent = JSON.stringify(data, null, 2);
  loadHistory();
}

async function undoLast() {
  if (!lastTaskId) return;
  const res = await fetch("/api/undo", { method: "POST", headers: hdrs(), body: JSON.stringify({ task_id: lastTaskId }) });
  const data = await res.json();
  $("raw-out").textContent = JSON.stringify(data, null, 2);
  if (data.ok) { $("btn-undo").style.display = "none"; lastTaskId = null; }
  loadHistory();
}

async function loadHistory() {
  const res = await fetch("/api/history", { headers: hdrs() });
  const box = $("hist-box");
  if (res.status === 403) { box.textContent = "أدخل Operator Key لعرض سجل المهام."; return; }
  const data = await res.json();
  box.textContent = "";
  if (!data.items.length) { box.textContent = "لا توجد مهام بعد."; return; }
  for (const it of data.items.slice(0, 10)) {
    const div = document.createElement("div"); div.className = "step";
    div.textContent = `[${it.status}] ${it.goal} (${it.elapsed_ms} ms)`;
    box.appendChild(div);
  }
}

$("btn-run").onclick = runGoal;
$("btn-undo").onclick = undoLast;
$("goal").addEventListener("keydown", (e) => { if (e.key === "Enter") runGoal(); });
loadRecipes();
</script>
</body>
</html>
"""


def _is_valid_loopback_host(host_header: str | None) -> bool:
    if not host_header or any(c.isspace() for c in host_header):
        return False
    try:
        hostname = (urllib.parse.urlsplit("//" + host_header).hostname or "").lower()
    except ValueError:
        return False
    return hostname in LOOPBACK_HOSTS


def _is_valid_origin(origin_header: str | None) -> bool:
    # Court fix (v1.0): loopback Host alone does not stop a cross-origin
    # browser POST (CSRF) carrying a loopback Host. A present Origin must
    # itself be loopback; absent Origin (non-browser clients) stays allowed.
    if not origin_header:
        return True
    try:
        o_host = (urllib.parse.urlsplit(origin_header).hostname or "").lower()
    except ValueError:
        return False
    return o_host in LOOPBACK_HOSTS


def make_studio_server(
    workspace_root: str | os.PathLike = ".",
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    operator_key: str | None = None,
    backend: str = "auto",
) -> tuple[ThreadingHTTPServer, HarisBrain, str]:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback bind host '{host}'")
    brain = HarisBrain(workspace_root=workspace_root, backend=backend)
    op_key = (operator_key or os.environ.get("HARIS_OPERATOR_KEY") or secrets.token_hex(24)).strip()

    def _check_key(provided: str | None) -> bool:
        if not isinstance(provided, str) or not provided.strip():
            return False
        return hmac.compare_digest(provided.strip().encode("utf-8"), op_key.encode("utf-8"))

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
            raw = _STUDIO_HTML.replace("__CSP_NONCE__", nonce).encode("utf-8")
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

        def _read_json(self) -> dict | None:
            raw_cl = (self.headers.get("Content-Length") or "0").strip()
            if not raw_cl.isascii() or not raw_cl.isdigit():
                return None
            cl = int(raw_cl, 10)
            if cl < 0 or cl > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(cl) if cl else b"{}"
            try:
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else None
            except Exception:
                return None

        def do_GET(self) -> None:
            if not _is_valid_loopback_host(self.headers.get("Host")):
                self._send_json(403, {"ok": False, "reason": "invalid_host_header"})
                return
            if not _is_valid_origin(self.headers.get("Origin")):
                self._send_json(403, {"ok": False, "reason": "invalid_origin_header"})
                return
            path = urllib.parse.urlsplit(self.path).path
            if path == "/":
                self._send_html()
                return
            if path == "/api/recipes":
                self._send_json(200, {"recipes": list_recipes()})
                return
            if path == "/api/history":
                if not _check_key(self.headers.get("X-Haris-Operator-Key")):
                    self._send_json(403, {"ok": False, "reason": "invalid_or_missing_operator_key"})
                    return
                self._send_json(200, {"items": brain.history(limit=20)})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if not _is_valid_loopback_host(self.headers.get("Host")):
                self._send_json(403, {"ok": False, "reason": "invalid_host_header"})
                return
            if not _is_valid_origin(self.headers.get("Origin")):
                self._send_json(403, {"ok": False, "reason": "invalid_origin_header"})
                return
            if not _check_key(self.headers.get("X-Haris-Operator-Key")):
                self._send_json(403, {"ok": False, "reason": "invalid_or_missing_operator_key"})
                return
            body = self._read_json()
            if body is None:
                self._send_json(400, {"ok": False, "reason": "malformed_or_oversized_json"})
                return
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/run":
                goal = body.get("goal")
                if not isinstance(goal, str) or not goal.strip():
                    self._send_json(400, {"ok": False, "reason": "missing_goal_string"})
                    return
                res = brain.run(goal, dry_run=bool(body.get("dry_run", False)))
                self._send_json(200, res.to_dict())
                return
            if path == "/api/undo":
                tid = body.get("task_id")
                if tid is not None and not isinstance(tid, str):
                    self._send_json(400, {"ok": False, "reason": "invalid_task_id"})
                    return
                self._send_json(200, brain.undo(tid))
                return
            self._send_json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    return srv, brain, op_key


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Haris ONE Personal Operator Studio")
    ap.add_argument("--workspace", default=".")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--backend", choices=["auto", "offline", "ollama", "gemini", "openai"], default="auto")
    args = ap.parse_args(argv)
    srv, _brain, op_key = make_studio_server(args.workspace, args.host, args.port, backend=args.backend)
    print(f"Haris ONE Studio live at http://{args.host}:{args.port}/")
    print(f"Workspace: {Path(args.workspace).resolve()}")
    print(f"Operator Key: {op_key}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
