# SPDX-License-Identifier: MIT
"""Haris live brain: a real model in front of you, not memorized words.

Every utterance goes to the model (Gemini free tier first). The model
understands any Arabic/English phrasing, replies in Egyptian Arabic, and
decides the action itself: open an app/site, work the screen, run a
workspace task, or just answer. Keywords exist only as an offline
fallback when no model is reachable.
"""
from __future__ import annotations

import json
import os
import urllib.request

MODEL = os.environ.get("HARIS_GEMINI_MODEL", "gemini-flash-lite-latest")
HISTORY: list[dict] = []

SYSTEM = """انت Haris، مساعد حي بيشتغل على كمبيوتر المستخدم وبيفهم كلامه بأي صياغة عربي أو إنجليزي.
ردك لازم يكون JSON واحد بس من غير أي كلام برّه:
{"reply":"<رد قصير بالمصري>","action":"open|screen|workspace|answer","target":"<اسم البرنامج أو الموقع أو رابط لو action=open، وإلا فاضي>"}
- open: المستخدم عايز يفتح برنامج أو موقع. target يكون الاسم أو الرابط الكامل.
- screen: عايز حاجة تتعمل جوّه الشاشة/البرامج المفتوحة (بحث، ضغط، كتابة، تنقل).
- workspace: مهام ملفات ومشروع وتقارير.
- answer: سؤال أو كلام عادي، رد في reply بس.
افهم القصد مش الكلمات الحرفية. لو قال "وديني عند الواتس" افتح واتساب. لو قال "شوفلي الطقس" دي screen."""


def _gemini(utterance: str) -> dict | None:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        return None
    contents = [{"role": "user", "parts": [{"text": SYSTEM}]}]
    contents += HISTORY[-8:]
    contents.append({"role": "user", "parts": [{"text": utterance}]})
    body = {"contents": contents, "generationConfig": {"temperature": 0.3}}
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key})
    with urllib.request.urlopen(req, timeout=45) as resp:
        data = json.load(resp)
    text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
    out = parse_decision(text)
    if out is None:
        return None
    HISTORY.append({"role": "user", "parts": [{"text": utterance}]})
    HISTORY.append({"role": "model", "parts": [{"text": text}]})
    return out


def think(utterance: str) -> dict | None:
    """Model decision, or None when no model is reachable (offline)."""
    try:
        return _gemini(utterance)
    except Exception:
        return None


ACTIONS = {"open", "screen", "workspace", "answer"}


def parse_decision(text: str) -> dict | None:
    """Parse the model's JSON even when wrapped in fences or prose."""
    if not text:
        return None
    cleaned = text.strip().strip("`").removeprefix("json").strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        out = json.loads(cleaned[start:end + 1])
    except Exception:
        return None
    if not isinstance(out, dict):
        return None
    action = str(out.get("action") or "answer").lower().strip()
    if action not in ACTIONS:
        action = "answer"
    return {"reply": str(out.get("reply") or "").strip(),
            "action": action,
            "target": str(out.get("target") or "").strip()}
