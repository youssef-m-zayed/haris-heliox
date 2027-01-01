# SPDX-License-Identifier: MIT
"""Haris ONE + Heliox desktop application.

A native window on the device — no browser page. Type or speak a goal in
Arabic or English; Haris executes it under the guardian:
- named apps open instantly (allowlisted),
- everything else is routed by the local LLM (Ollama qwen3),
- workspace goals run through HarisBrain with proof receipts and Undo.
Run:  pyw HARIS_APP.py     (or double-click the HARIS desktop shortcut)
"""
from __future__ import annotations

import os
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import scrolledtext, ttk

ROOT = Path(__file__).resolve().parent
if not (ROOT / "core").exists():
    for _cand in (Path.home() / "haris-heliox-v7", Path.home() / "haris-heliox"):
        if (_cand / "core").exists():
            ROOT = _cand
            break
sys.path.insert(0, str(ROOT))
os.environ.setdefault("HARIS_OLLAMA_MODEL", "qwen3:8b")
CONFIG = ROOT / "haris_config.json"
MODELS = ["Gemini (مجاني سحابي)", "Qwen3 8B (محلي)", "Qwen3 14B (محلي أقوى)",
          "OpenAI", "Anthropic Claude"]


def load_config() -> dict:
    try:
        import json
        cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    except Exception:
        cfg = {}
    if cfg.get("gemini_key"):
        os.environ["GEMINI_API_KEY"] = cfg["gemini_key"]
    if cfg.get("openai_key"):
        os.environ["OPENAI_API_KEY"] = cfg["openai_key"]
    if cfg.get("anthropic_key"):
        os.environ["ANTHROPIC_API_KEY"] = cfg["anthropic_key"]
    if "14B" in str(cfg.get("model", "")):
        os.environ["HARIS_OLLAMA_MODEL"] = "qwen3:14b"
    return cfg


def save_config(cfg: dict) -> None:
    import json
    CONFIG.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    load_config()


def execute_goal(goal: str, log) -> str:
    goal = (goal or "").strip()
    if not goal:
        return "اكتب هدف الأول."
    # 0) AGENT ORCHESTRATOR: model plans multi-step tool sequences,
    #    remembered locally, dangerous steps pause for approval.
    try:
        from integrations.agent_memory import AgentMemory
        from integrations.orchestrator import Orchestrator, ToolRegistry
        _orch = Orchestrator(
            ToolRegistry(workspace=ROOT, log=log),
            memory=AgentMemory(ROOT / "haris_memory.json"), log=log)
        _run = _orch.run(goal)
        if _run["status"] != "no_model":
            _lines = [f"{s['tool']}: {s['status']}" for s in _run["steps"]]
            return _run["reply"] + ("\n" + "\n".join(_lines) if _lines else "")
    except Exception:
        pass
    # 0b) LIVE MODEL FIRST: understands any phrasing, decides, replies.
    #    Memorized words below are only an offline fallback.
    import core.brain  # noqa: F401
    try:
        from integrations.live_brain import think
        decision = think(goal)
    except Exception:
        decision = None
    if decision:
        reply = str(decision.get("reply") or "").strip()
        action = str(decision.get("action") or "answer")
        target = str(decision.get("target") or "").strip()
        log(f"🤖 {reply}")
        if action == "answer":
            return reply
        if action == "open" and target:
            from integrations.real_hands import DesktopControlHand as _H
            res = _H().launch_app(target)
            if res.ok:
                return f"✅ {reply}"
            if target.startswith("http") and os.name == "nt":
                os.startfile(target)
                return f"✅ {reply}"
            from integrations.screen_eye import run_screen_goal
            return run_screen_goal(goal, log)
        if action == "screen":
            from integrations.screen_eye import run_screen_goal
            return run_screen_goal(goal, log)
        if action == "workspace":
            from core.brain import HarisBrain
            result = HarisBrain(workspace_root=str(ROOT), backend="auto").run(goal).to_dict()
            return f"{reply} — الحالة: {result.get('status')}"
    # 1) Instant: named allowlisted app opens now, no LLM wait.
    import core.brain  # noqa: F401  (import order avoids a circular import)
    from integrations.real_hands import DesktopControlHand
    fast = DesktopControlHand().launch_app(goal)
    if fast.ok:
        return f"✅ اتفتح: {fast.data.get('app')}"
    if fast.reason.startswith("app_not_found"):
        return f"⚠️ البرنامج مش موجود على الجهاز: {fast.reason}"
    # 2) LLM routes everything else, any phrasing/language.
    surface, app = "workspace", ""
    try:
        from core.heliox_hybrid import HelioxLLMDecider
        prov = "gemini" if os.environ.get("GEMINI_API_KEY") else (
            "openai" if os.environ.get("OPENAI_API_KEY") else "ollama")
        cls = HelioxLLMDecider(provider=prov).classify_goal(goal)
        surface = cls.get("surface") or surface
        app = cls.get("app") or ""
        log(f"النموذج وجّه الهدف إلى: {surface}" + (f" / {app}" if app else ""))
    except Exception as exc:  # model unavailable -> workspace fallback
        log(f"النموذج مش متاح ({type(exc).__name})، هنفذ كمهام ملفات.")
    if surface == "desktop" and app:
        res = DesktopControlHand().launch_app(app)
        return f"✅ اتفتح: {res.data.get('app')}" if res.ok else f"⚠️ {res.reason}"
    if surface == "desktop":
        from integrations.screen_eye import run_screen_goal
        return run_screen_goal(goal, log)
    if surface == "phone":
        return "📱 هدف موبايل: وصّل الموبايل بـUSB وفعّل تصحيح الأخطاء، وبعدين كرر الهدف."
    # 3) Workspace goal through the guarded brain.
    from core.brain import HarisBrain
    brain = HarisBrain(workspace_root=str(ROOT), backend="auto")
    result = brain.run(goal).to_dict()
    status = result.get("status")
    steps = result.get("steps") or []
    lines = [f"الحالة: {status} — {len(steps)} خطوة"]
    for s in steps:
        lines.append(f"• {s.get('human_summary') or s.get('op')}: {s.get('verdict')}")
    if status == "needs_clarification":
        lines.append("مش فاهم الهدف كفاية، وضّحه أكتر.")
    return "\n".join(lines)


class HarisApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Haris + Heliox — التطبيق")
        self.geometry("760x560")
        self.configure(bg="#0b1220")
        tk.Label(self, text="Haris + Heliox", font=("Segoe UI", 20, "bold"),
                 fg="#ffffff", bg="#0b1220").pack(pady=(16, 0))
        tk.Label(self, text="كلّمني أو اكتب هدفك بالعربي أو الإنجليزي، وأنا أنفذه تحت الحماية",
                 font=("Segoe UI", 11), fg="#9fb3c8", bg="#0b1220").pack(pady=(0, 12))
        self.cfg = load_config()
        bar = tk.Frame(self, bg="#0b1220")
        bar.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(bar, text="النموذج:", fg="#9fb3c8", bg="#0b1220",
                 font=("Segoe UI", 11)).pack(side="left")
        self.model_box = ttk.Combobox(bar, values=MODELS, state="readonly", width=24)
        self.model_box.set(self.cfg.get("model") or MODELS[0])
        self.model_box.pack(side="left", padx=(4, 10))
        tk.Label(bar, text="مفتاح API:", fg="#9fb3c8", bg="#0b1220",
                 font=("Segoe UI", 11)).pack(side="left")
        self.key_entry = tk.Entry(bar, show="•", width=26)
        self.key_entry.insert(0, self.cfg.get("gemini_key", ""))
        self.key_entry.pack(side="left", padx=(4, 6))
        ttk.Button(bar, text="لصق المفتاح", command=self.paste_key).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text="حفظ", command=self.save_settings).pack(side="left")
        tk.Label(bar, text="🔴 LIVE", fg="#ff5555", bg="#0b1220",
                 font=("Segoe UI", 11, "bold")).pack(side="right")
        self.tts = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="🔊 انطق الرد", variable=self.tts).pack(side="right", padx=(0, 10))
        try:
            from integrations.skills_registry import skills_text
            tools = skills_text()
        except Exception:
            tools = "🛠 فتح فوري • عين شاشة • مهام ملفات مع Undo • حماية • صوت"
        self.skills_label = tk.Label(self, text=tools, fg="#7fd4a8", bg="#0b1220",
                 font=("Segoe UI", 9), justify="left", anchor="w")
        self.skills_label.pack(fill="x", padx=16, pady=(0, 8))
        row = tk.Frame(self, bg="#0b1220")
        row.pack(fill="x", padx=16)
        self.entry = tk.Entry(row, font=("Segoe UI", 13))
        self.entry.pack(side="left", fill="x", expand=True, ipady=6)
        self.entry.bind("<Return>", lambda _e: self.run_goal())
        ttk.Button(row, text="نفّذ ▶", command=self.run_goal).pack(side="left", padx=(8, 0))
        ttk.Button(row, text="🎙 اتكلم", command=self.listen).pack(side="left", padx=(8, 0))
        ttk.Button(row, text="⏹ وقف", command=self.stop_live).pack(side="left", padx=(8, 0))
        self.status = tk.Label(self, text="جاهز", fg="#9fb3c8", bg="#0b1220",
                               font=("Segoe UI", 10))
        self.status.pack(anchor="w", padx=16, pady=(6, 0))
        self.log_box = scrolledtext.ScrolledText(
            self, font=("Segoe UI", 11), bg="#101a2e", fg="#e6eef7", height=18)
        self.log_box.pack(fill="both", expand=True, padx=16, pady=14)
        self.live = True
        self.log("🔴 LIVE — شغال على طول. قول أو اكتب: افتح كروم / افتح الواتس / روح يوتيوب")
        self.entry.focus_set()
        threading.Thread(target=self._warm_model, daemon=True).start()
        threading.Thread(target=self._live_listen, daemon=True).start()

    def _warm_model(self) -> None:
        """Keep the local model loaded so replies start in the same second,
        the way Skydive keeps its model streaming instead of cold-starting."""
        import time
        import urllib.request
        import json as _json
        while self.live:
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:11434/api/generate",
                    data=_json.dumps({"model": os.environ.get("HARIS_OLLAMA_MODEL", "qwen3:8b"),
                                      "prompt": "", "keep_alive": "24h"}).encode(),
                    headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=120).read()
            except Exception:
                pass
            time.sleep(600)

    def _live_listen(self) -> None:
        """Continuous listening, zero installs: Windows mic + Gemini ears."""
        self.after(0, self.log, "🎙 بسمعك على طول، اتكلم في أي وقت.")
        while self.live:
            try:
                from integrations.voice_in import listen_once
                text = listen_once(4)
                if text.strip():
                    self.after(0, lambda tx=text: (self.entry.insert(0, tx), self.run_goal()))
            except Exception as exc:
                import time as _t
                _t.sleep(30 if "429" in str(exc) else 2)

    def paste_key(self) -> None:
        try:
            text = self.clipboard_get().strip()
        except Exception:
            text = ""
        if text:
            self.key_entry.delete(0, "end")
            self.key_entry.insert(0, text)
            self.save_settings()
        else:
            self.log("⚠️ الحافظة فاضية، انسخ المفتاح الأول وبعدين دوس لصق المفتاح.")

    def save_settings(self) -> None:
        model = self.model_box.get()
        key = self.key_entry.get().strip()
        cfg = dict(self.cfg)
        cfg["model"] = model
        if key:
            if model.startswith("OpenAI"):
                cfg["openai_key"] = key
            elif model.startswith("Anthropic"):
                cfg["anthropic_key"] = key
            else:
                cfg["gemini_key"] = key
        self.cfg = cfg
        save_config(cfg)
        self.log(f"💾 اتحفظ: {model}" + (" + المفتاح" if key else ""))

    def log(self, text: str) -> None:
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")

    def run_goal(self) -> None:
        goal = self.entry.get().strip()
        if not goal:
            return
        self.entry.delete(0, "end")
        self.log(f"\n🧑 {goal}")
        self.log("جاري التنفيذ…")

        def work() -> None:
            try:
                out = execute_goal(goal, lambda m: self.after(0, self.log, m))
            except Exception as exc:
                out = f"❌ خطأ: {type(exc).__name__}: {exc}"
            self.after(0, self.log, out)
            self.after(0, lambda: self.status.configure(text="جاهز"))
            if self.tts.get():
                def _speak() -> None:
                    try:
                        from integrations.voice_out import speak
                        speak(out)
                    except Exception:
                        pass
                threading.Thread(target=_speak, daemon=True).start()

        self.status.configure(text="⏳ بينفذ…")
        threading.Thread(target=work, daemon=True).start()

    def stop_live(self) -> None:
        self.live = False
        self.status.configure(text="⏹ وقف الاستماع المستمر، الكتابة لسه شغالة")
        self.log("⏹ وقفت وضع LIVE المستمر.")

    def listen(self) -> None:
        self.log("🎙 بسمعك… اتكلم دلوقتي ")

        def work() -> None:
            try:
                from integrations.voice_in import listen_once
                text = listen_once(4)
            except Exception as exc:
                text = ""
                self.after(0, self.log, f"⚠️ الميكروفون: {exc}")
            if text:
                self.after(0, lambda: (self.entry.insert(0, text), self.run_goal()))
            else:
                self.after(0, self.log, "⚠️ مسمعتش حاجة، قرّب من الميكروفون وجرّب تاني.")

        threading.Thread(target=work, daemon=True).start()


if __name__ == "__main__":
    import sys as _sys
    _app = HarisApp()
    if "--background" in _sys.argv:
        _app.iconify()  # live in background, listening, no window needed
    _app.mainloop()
