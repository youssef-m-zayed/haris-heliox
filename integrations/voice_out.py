# SPDX-License-Identifier: MIT
"""Haris voice out: speak the reply with the device voice.

Windows SAPI via pywin32 when present, else pyttsx3, else honest no-op.
Never blocks the UI: callers run it in a thread. No shell, no PowerShell.
"""
from __future__ import annotations

import re


def clean_for_speech(text: str) -> str:
    text = re.sub(r"[\U0001F000-\U0001FAFF☀-➿✅⚠️❌⏸🔑]", " ", text or "")
    text = re.sub(r"https?://\S+", "رابط", text)
    return re.sub(r"\s+", " ", text).strip()[:400]


def speak(text: str) -> bool:
    """Speak text; return True if a voice engine actually spoke."""
    spoken = clean_for_speech(text)
    if not spoken:
        return False
    try:  # Windows SAPI, native voice, zero extra UI
        import win32com.client  # type: ignore
        voice = win32com.client.Dispatch("SAPI.SpVoice")
        voice.Rate = 0
        voice.Speak(spoken)
        return True
    except Exception:
        pass
    try:
        import pyttsx3  # type: ignore
        engine = pyttsx3.init()
        engine.say(spoken)
        engine.runAndWait()
        return True
    except Exception:
        return False
