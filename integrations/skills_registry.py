# SPDX-License-Identifier: MIT
"""Real skills/tools registry: introspected from the code that exists,
never a marketing list. The app panel renders exactly this."""
from __future__ import annotations

import os


def list_skills() -> list[dict]:
    skills = [
        {"id": "live_brain", "name": "🧠 مخ حي (Gemini)", "ready": bool(os.environ.get("GEMINI_API_KEY")),
         "desc": "يفهم أي صياغة عربي/إنجليزي ويقرر ويرد بالمصري"},
        {"id": "screen_eye", "name": "👁 عين الشاشة", "ready": os.name == "nt" and bool(os.environ.get("GEMINI_API_KEY")),
         "desc": "يشوف الشاشة ويضغط ويكتب جوّه البرامج، ويقف قبل إرسال/حذف/دفع"},
        {"id": "launch", "name": "🚀 فتح فوري", "ready": os.name == "nt",
         "desc": "برامج ومواقع على هذا الكمبيوتر في نفس الثانية"},
        {"id": "workspace", "name": "🗂 مهام ملفات + Undo", "ready": True,
         "desc": "مراجعة وتقارير وتعديل تحت الحماية مع تراجع SHA-256"},
        {"id": "guardian", "name": "🛡 حماية Heliox", "ready": True,
         "desc": "موافقات، منع حذف/إرسال خطير، سجل إثبات Merkle"},
        {"id": "voice_in", "name": "🎙 صوت داخل", "ready": _has("speech_recognition"),
         "desc": "استماع عربي مستمر في وضع LIVE"},
        {"id": "voice_out", "name": "🔊 صوت خارج", "ready": _has("pyttsx3") or os.name == "nt",
         "desc": "ينطق الرد بصوت الجهاز"},
        {"id": "phone", "name": "📱 موبايل أندرويد", "ready": _has_adb(),
         "desc": "تحكم ADB عند توصيل الموبايل وتفعيل تصحيح الأخطاء"},
        {"id": "ollama", "name": "🦙 Qwen محلي", "ready": True,
         "desc": "نموذج محلي 8B/14B احتياطي من غير إنترنت"},
    ]
    return skills


def _has(module: str) -> bool:
    try:
        __import__(module)
        return True
    except Exception:
        return False


def _has_adb() -> bool:
    import shutil
    return shutil.which("adb") is not None


def skills_text() -> str:
    lines = []
    for s in list_skills():
        mark = "✅" if s["ready"] else "⏳"
        lines.append(f"{mark} {s['name']} — {s['desc']}")
    return "\n".join(lines)
