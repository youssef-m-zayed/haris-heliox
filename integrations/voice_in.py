# SPDX-License-Identifier: MIT
"""Voice input with zero installs: record via Windows MCI, transcribe
with the free Gemini model. No SpeechRecognition/PyAudio needed."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import urllib.request

MODEL = os.environ.get("HARIS_GEMINI_MODEL", "gemini-flash-lite-latest")


def record_wav(seconds: int = 6) -> str:
    if os.name != "nt":
        raise RuntimeError("voice_requires_windows")
    import ctypes
    winmm = ctypes.windll.winmm
    path = os.path.join(tempfile.gettempdir(), "haris_voice.wav")
    def mci(cmd: str) -> None:
        winmm.mciSendStringW(cmd, None, 0, None)
    mci("close harisrec")
    mci("open new type waveaudio alias harisrec")
    mci("set harisrec channels 1 samplespersec 16000 bitspersample 16")
    mci("record harisrec")
    time.sleep(seconds)
    mci(f'save harisrec "{path}"')
    mci("close harisrec")
    if not os.path.exists(path) or os.path.getsize(path) < 1000:
        raise RuntimeError("الميكروفون مسجلش صوت، اتأكد إنه شغال ومسموح للتطبيقات")
    return path


def transcribe(path: str) -> str:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        return ""
    with open(path, "rb") as fh:
        audio = base64.b64encode(fh.read()).decode()
    body = {"contents": [{"parts": [
        {"text": "اكتب الكلام اللي في الصوت ده بالعربي زي ما اتقال بالظبط، من غير أي شرح."},
        {"inline_data": {"mime_type": "audio/wav", "data": audio}},
    ]}]}
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    return data["candidates"][0]["content"]["parts"][0]["text"].strip()


def _has_speech(path: str) -> bool:
    import struct
    data = open(path, "rb").read()[44:]
    if len(data) < 2000:
        return False
    samples = struct.unpack(f"<{len(data)//2}h", data[: len(data) // 2 * 2])
    rms = (sum(s * s for s in samples) / max(len(samples), 1)) ** 0.5
    return rms > 250


def listen_once(seconds: int = 4) -> str:
    path = record_wav(seconds)
    if not _has_speech(path):
        return ""  # silence: never burn API quota
    return transcribe(path)
