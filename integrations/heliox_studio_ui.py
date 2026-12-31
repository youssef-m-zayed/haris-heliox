# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Heliox Live Operator Console HTML (served by Studio at `/heliox`).

Zero external CDN dependencies, CSP-nonce compatible, pure `textContent` DOM
rendering (no `innerHTML` on untrusted data), RTL Arabic + English technical
labels, instant Human Preempt (Takeover), SHA-256 Undo, 12-Tool MCP Registry,
and RFC 8785/9162 Merkle ProofChain tail viewer.
"""
from __future__ import annotations

HELIOX_CONSOLE_HTML = """<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Haris + Heliox v7.0 — Live PC &amp; Android Operator Console</title>
<style nonce="__CSP_NONCE__">
  :root {
    --bg: #060a12;
    --panel: #0e1625;
    --panel2: #142036;
    --border: #233352;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
  }
  .wrap { max-width: 1240px; margin: 0 auto; padding: 20px; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 42px; height: 42px; border-radius: 11px;
    background: linear-gradient(135deg, #0284c7, #22c55e);
    display: grid; place-items: center; font-weight: 800; color: #fff; font-size: 16px;
  }
  .title { font-weight: 800; font-size: 18px; }
  .muted { color: var(--muted); font-size: 12px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .pill {
    font-size: 12px; font-weight: 700; padding: 5px 12px; border-radius: 999px;
    border: 1px solid var(--border); background: var(--panel2); color: var(--text);
  }
  .pill.ok { border-color: rgba(34,197,94,.45); color: var(--ok); background: rgba(34,197,94,.08); }
  .pill.danger { border-color: rgba(239,68,68,.55); color: var(--danger); background: rgba(239,68,68,.12); }
  input.key, input.cmd, select.cmd {
    background: #080e1a; border: 1px solid var(--border); color: var(--text);
    padding: 9px 12px; border-radius: 10px; font-size: 13px;
  }
  input.key { width: 240px; }
  input.cmd { flex: 1; min-width: 240px; }
  button.voice-live {
    background: linear-gradient(135deg, #22c55e, #0ea5e9); color: #04111f;
    font-size: 15px; padding: 12px 22px;
  }
  button.voice-rec {
    background: #ef4444; color: #fff; font-size: 15px; padding: 12px 22px;
  }
  button {
    cursor: pointer; border: none; border-radius: 10px; padding: 10px 16px;
    font-weight: 700; font-size: 13px; background: var(--accent); color: #04111f;
  }
  button.sec { background: var(--panel2); color: var(--text); border: 1px solid var(--border); }
  button.danger { background: rgba(239,68,68,.16); color: var(--danger); border: 1px solid rgba(239,68,68,.5); }
  button.warn { background: rgba(245,158,11,.15); color: var(--warn); border: 1px solid rgba(245,158,11,.45); }
  button.ok { background: rgba(34,197,94,.16); color: var(--ok); border: 1px solid rgba(34,197,94,.45); }
  .cards {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px; margin: 16px 0;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 14px;
  }
  .card .label { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .card .val { font-size: 18px; font-weight: 800; }
  .controls {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 16px; margin-bottom: 16px;
  }
  .grid { display: grid; grid-template-columns: 1.15fr 1fr; gap: 16px; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
  .box {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 16px;
  }
  .box h2 { margin: 0 0 12px; font-size: 14px; color: var(--accent); }
  .tool-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .tool-item {
    background: var(--panel2); border: 1px solid var(--border);
    border-radius: 10px; padding: 10px; direction: ltr; text-align: left;
  }
  .tool-name { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; font-weight: 700; color: var(--accent); }
  .tool-desc { font-size: 11px; color: var(--muted); margin-top: 4px; line-height: 1.4; }
  pre {
    background: #050810; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; overflow: auto; font-size: 12px; direction: ltr; text-align: left;
    color: #cbd5e1; max-height: 360px; margin: 0;
  }
  a.nav { color: var(--accent); text-decoration: none; font-size: 13px; font-weight: 700; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">HX</div>
      <div>
        <div class="title">Haris + Heliox v7.0 <span class="muted">Live Operator Console</span></div>
        <div class="muted">مشغّل الكمبيوتر والموبايل المفتوح ($0/mo • MIT) محمي بنواة Haris الحتمية</div>
      </div>
    </div>
    <div class="row">
      <a class="nav" href="/">↩ Studio الرئيسي</a>
      <span id="state-pill" class="pill ok">IDLE — جاهز</span>
      <input id="opkey" class="key" type="password" placeholder="Operator Key (X-Haris-Operator-Key)" />
      <button id="btn-refresh" class="sec">تحديث</button>
    </div>
  </header>

  <section class="cards">
    <div class="card">
      <div class="label">حالة Heliox</div>
      <div id="val-status" class="val">—</div>
    </div>
    <div class="card">
      <div class="label">عزل النظام (OS Sandbox)</div>
      <div id="val-sandbox" class="val">—</div>
    </div>
    <div class="card">
      <div class="label">أدوات MCP المحمية</div>
      <div id="val-tools" class="val">12</div>
    </div>
    <div class="card">
      <div class="label">سجل Merkle ProofChain</div>
      <div id="val-proof" class="val">—</div>
    </div>
  </section>

  <section class="controls">
    <div class="row" style="justify-content:space-between;margin-bottom:12px;">
      <div style="font-weight:700;font-size:14px;">المشغّل الصوتي والتفاعلي (Voice-First + Human Takeover &amp; Undo)</div>
      <div class="row">
        <button id="btn-preempt" class="danger">⏹ إيقاف فوري (Preempt)</button>
        <button id="btn-resume" class="ok">▶ استئناف (Resume)</button>
        <button id="btn-undo" class="warn">↩ تراجع SHA-256 (Undo)</button>
      </div>
    </div>
    <div class="row" style="margin-bottom:10px;">
      <button id="btn-voice" class="voice-live">🎤 تكلّم الآن (نفّذ بالصوت)</button>
      <select id="voice-lang" class="cmd" style="flex:0 0 auto;min-width:130px;">
        <option value="ar-EG" selected>العربية (مصر)</option>
        <option value="en-US">English (US)</option>
      </select>
      <select id="exec-surface" class="cmd" style="flex:0 0 auto;min-width:165px;">
        <option value="auto" selected>توجيه تلقائي (شاشة + ملفات)</option>
        <option value="desktop">سطح المكتب (Skydive)</option>
        <option value="workspace">الملفات والمشروع</option>
      </select>
      <label class="muted" style="display:flex;align-items:center;gap:6px;"><input id="exec-dry" type="checkbox" /> معاينة فقط (Dry-Run)</label>
      <span id="voice-status" class="muted">اضغط المايك واتكلم مباشرة.</span>
    </div>
    <div class="row">
      <input id="dry-query" class="cmd" placeholder="أو اكتب هنا / هيظهر كلامك هنا ويتنفّذ تلقائياً..." />
      <button id="btn-exec">▶ نفّذ فوراً</button>
      <button id="btn-dry" class="sec">فحص Dry-Run</button>
      <button id="btn-camel" class="sec">🧬 فحص CaMeL Provenance</button>
    </div>
  </section>

  <div class="grid">
    <section class="box">
      <h2>أدوات Heliox MCP المحمية بنواة Haris (PC + Android + Workspace)</h2>
      <div id="tools-grid" class="tool-list">
        <div class="muted">أدخل Operator Key واضغط تحديث لعرض الأدوات.</div>
      </div>
    </section>

    <section class="box">
      <h2>ذيل سلسلة الإثبات التشفيري (RFC 9162 ProofChain Tail)</h2>
      <pre id="proof-out">{}</pre>
    </section>
  </div>
</div>

<script nonce="__CSP_NONCE__">
const $ = (id) => document.getElementById(id);

function hdrs() {
  const k = $("opkey").value.trim();
  return k
    ? { "Content-Type": "application/json", "X-Haris-Operator-Key": k }
    : { "Content-Type": "application/json" };
}

async function refreshAll() {
  const h = hdrs();
  const [stResp, toolsResp, proofResp] = await Promise.all([
    fetch("/api/heliox/status", { headers: h }),
    fetch("/api/heliox/mcp-tools", { headers: h }),
    fetch("/api/heliox/proof-tail", { headers: h }),
  ]);
  if (stResp.ok) {
    const st = await stResp.json();
    const hx = st.heliox || {};
    const sb = st.os_sandbox || {};
    $("val-status").textContent = hx.preempted ? "PREEMPTED" : (hx.last_status || "idle");
    $("val-sandbox").textContent = (sb.os || "unknown") + " (" + (sb.status || "n/a") + (sb.backend ? " · " + sb.backend : "") + ")";
    const pill = $("state-pill");
    pill.textContent = hx.preempted ? "PREEMPTED — تحكم بشري" : "ACTIVE — محمي بـ Haris";
    pill.className = hx.preempted ? "pill danger" : "pill ok";
  }
  if (toolsResp.ok) {
    const td = await toolsResp.json();
    const list = td.tools || [];
    $("val-tools").textContent = String(list.length);
    const grid = $("tools-grid");
    grid.textContent = "";
    for (const t of list) {
      const card = document.createElement("div");
      card.className = "tool-item";
      const nm = document.createElement("div");
      nm.className = "tool-name";
      nm.textContent = t.name || "";
      const ds = document.createElement("div");
      ds.className = "tool-desc";
      ds.textContent = t.description || "";
      card.appendChild(nm);
      card.appendChild(ds);
      grid.appendChild(card);
    }
  }
  if (proofResp.ok) {
    const pd = await proofResp.json();
    $("val-proof").textContent = (pd.valid ? "VALID" : "CHECK") + " (" + String(pd.count || 0) + ")";
    $("proof-out").textContent = JSON.stringify(pd, null, 2);
  }
}

$("btn-refresh").onclick = refreshAll;
$("btn-preempt").onclick = async () => {
  await fetch("/api/heliox/preempt", { method: "POST", headers: hdrs(), body: JSON.stringify({ preempted: true }) });
  await refreshAll();
};
$("btn-resume").onclick = async () => {
  await fetch("/api/heliox/preempt", { method: "POST", headers: hdrs(), body: JSON.stringify({ preempted: false }) });
  await refreshAll();
};
$("btn-undo").onclick = async () => {
  const resp = await fetch("/api/heliox/undo", { method: "POST", headers: hdrs(), body: JSON.stringify({}) });
  $("proof-out").textContent = JSON.stringify(await resp.json(), null, 2);
  await refreshAll();
};
$("btn-dry").onclick = async () => {
  const q = $("dry-query").value.trim() || "Workspace Overview";
  const resp = await fetch("/api/heliox/dry-run", { method: "POST", headers: hdrs(), body: JSON.stringify({ query: q }) });
  $("proof-out").textContent = JSON.stringify(await resp.json(), null, 2);
  await refreshAll();
};
$("btn-camel").onclick = async () => {
  const q = $("dry-query").value.trim() || "Summarize inbox and reply to bob@company.com";
  const resp = await fetch("/api/heliox/provenance", { method: "POST", headers: hdrs(), body: JSON.stringify({ user_query: q }) });
  $("proof-out").textContent = JSON.stringify(await resp.json(), null, 2);
  await refreshAll();
};

function speakBack(text, lang) {
  try {
    if (!("speechSynthesis" in window) || !text) return;
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(String(text).slice(0, 260));
    u.lang = lang || "ar-EG";
    window.speechSynthesis.speak(u);
  } catch (_e) {}
}

async function runVoiceGoal(goalText) {
  const q = (goalText || $("dry-query").value).trim();
  if (!q) return;
  $("voice-status").textContent = "جاري التنفيذ: " + q;
  try {
    const resp = await fetch("/api/heliox/execute", {
      method: "POST",
      headers: hdrs(),
      body: JSON.stringify({
        goal: q,
        surface: $("exec-surface").value,
        dry_run: $("exec-dry").checked,
        provider: "auto",
      }),
    });
    const rawText = await resp.text();
    let data = {};
    try { data = JSON.parse(rawText); } catch (_e) { data = { ok: false, reason: "http_" + resp.status, raw: rawText.slice(0, 200) }; }
    $("proof-out").textContent = JSON.stringify(data, null, 2);
    if (!resp.ok) {
      $("voice-status").textContent = "⛔ خطأ سيرفر (" + resp.status + "): " + (data.reason || data.error || "تأكد من إغلاق أي نسخة قديمة على 8787");
      return;
    }
    const msg = data.summary || data.reason || data.status || "تم التنفيذ";
    $("voice-status").textContent = (data.ok ? "✅ " : "⛔ ") + msg;
    speakBack(msg, $("voice-lang").value);
    await refreshAll();
  } catch (err) {
    $("voice-status").textContent = "⛔ تعذر الاتصال بالسيرفر: " + String(err);
  }
}

$("btn-exec").onclick = () => runVoiceGoal();

const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
let activeRec = null;
$("btn-voice").onclick = () => {
  if (!SpeechRec) {
    $("voice-status").textContent = "المتصفح لا يدعم Web Speech — افتح عبر START-HARIS-VOICE.bat (Microsoft Edge).";
    return;
  }
  if (activeRec) {
    try { activeRec.stop(); } catch (_e) {}
    return;
  }
  const rec = new SpeechRec();
  activeRec = rec;
  rec.lang = $("voice-lang").value;
  rec.interimResults = true;
  rec.maxAlternatives = 1;
  $("btn-voice").className = "voice-rec";
  $("btn-voice").textContent = "🔴 بسمعك دلوقتي... اتكلم";
  $("voice-status").textContent = "استمع الآن...";
  rec.onresult = (ev) => {
    let txt = "";
    let isFinal = false;
    for (let i = ev.resultIndex; i < ev.results.length; i++) {
      txt += ev.results[i][0].transcript;
      if (ev.results[i].isFinal) isFinal = true;
    }
    $("dry-query").value = txt.trim();
    if (isFinal && txt.trim()) {
      runVoiceGoal(txt.trim());
    }
  };
  rec.onerror = (ev) => {
    $("voice-status").textContent = "تعذر التقاط الصوت: " + (ev.error || "unknown");
  };
  rec.onend = () => {
    activeRec = null;
    $("btn-voice").className = "voice-live";
    $("btn-voice").textContent = "🎤 تكلّم الآن (نفّذ بالصوت)";
  };
  rec.start();
};

(function bootstrapHashKey() {
  try {
    const h = window.location.hash || "";
    if (h.startsWith("#key=")) {
      const k = decodeURIComponent(h.slice(5)).trim();
      if (k) {
        $("opkey").value = k;
        window.history.replaceState(null, "", window.location.pathname);
        refreshAll();
      }
    }
  } catch (_e) {}
})();
</script>
</body>
</html>
"""
