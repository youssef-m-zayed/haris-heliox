# SPDX-License-Identifier: MIT
"""Haris screen eye: see the live screen, decide, click/type, repeat.

The Skydive-style loop, local-first with a free cloud brain:
screenshot (Windows GDI, no extra packages) -> Gemini free-tier vision
model returns ONE action as JSON -> DesktopControlHand executes it under
the guardian -> screenshot again, until done or the step cap.

Needs GEMINI_API_KEY (free from https://aistudio.google.com/apikey).
Without a key it reports honestly instead of pretending to see.
"""
from __future__ import annotations

import base64
import io
import json
import os
import struct
import urllib.request
import zlib

GEMINI_MODEL = os.environ.get("HARIS_GEMINI_MODEL", "gemini-flash-lite-latest")


def _png_from_bgra(width: int, height: int, bgra: bytes) -> bytes:
    """Encode raw BGRA pixels as PNG with only the standard library."""
    rows = []
    stride = width * 4
    for y in range(height):
        row = bgra[y * stride:(y + 1) * stride]
        rgb = bytearray(width * 3)
        rgb[0::3] = row[2::4]
        rgb[1::3] = row[1::4]
        rgb[2::3] = row[0::4]
        rows.append(b"\x00" + bytes(rgb))
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 6)) + chunk(b"IEND", b""))


def screenshot_png() -> tuple[bytes, int, int]:
    """Capture the primary screen on Windows via GDI. Returns (png, w, h)."""
    if os.name != "nt":
        raise RuntimeError("screen_eye_requires_windows")
    import ctypes
    from ctypes import wintypes
    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32
    width = user32.GetSystemMetrics(0)
    height = user32.GetSystemMetrics(1)
    hdc = user32.GetDC(0)
    mem = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, width, height)
    gdi32.SelectObject(mem, bmp)
    gdi32.BitBlt(mem, 0, 0, width, height, hdc, 0, 0, 0x00CC0020)

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                    ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                    ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                    ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                    ("biClrImportant", wintypes.DWORD)]
    info = BITMAPINFOHEADER()
    info.biSize = ctypes.sizeof(info)
    info.biWidth, info.biHeight = width, -height
    info.biPlanes, info.biBitCount = 1, 32
    buf = ctypes.create_string_buffer(width * height * 4)
    gdi32.GetDIBits(mem, bmp, 0, height, buf, ctypes.byref(info), 0)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mem)
    user32.ReleaseDC(0, hdc)
    return _png_from_bgra(width, height, buf.raw), width, height


def _gemini_action(goal: str, png: bytes, width: int, height: int, history: list[str]) -> dict:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        return {"action": "need_key"}
    prompt = (
        f"You operate a Windows computer. Screen is {width}x{height}. "
        f"Goal (Arabic or English): {goal}\n"
        f"Steps already done: {history or 'none'}\n"
        "Look at the screenshot and return ONLY one JSON object, no prose:\n"
        '{"action":"click","x":<int>,"y":<int>,"why":"<short>"} or '
        '{"action":"type","text":"<text>","why":"<short>"} or '
        '{"action":"key","key":"enter|tab|esc","why":"<short>"} or '
        '{"action":"done","why":"<what was achieved>"} or '
        '{"action":"blocked","why":"<what blocks you>"}\n'
        "Coordinates are absolute pixels. Never click send/delete/pay "
        "buttons; return blocked instead so the human approves."
    )
    body = {"contents": [{"parts": [
        {"text": prompt},
        {"inline_data": {"mime_type": "image/png",
                         "data": base64.b64encode(png).decode()}},
    ]}], "generationConfig": {"temperature": 0.1}}
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
    return parse_action(text)


def run_screen_goal(goal: str, log, max_steps: int = 12) -> str:
    """Live loop: see -> decide -> act, until done/blocked/cap."""
    import core.brain  # noqa: F401  (import order)
    from integrations.real_hands import DesktopControlHand
    hand = DesktopControlHand()
    history: list[str] = []
    for step in range(1, max_steps + 1):
        try:
            png, width, height = screenshot_png()
        except Exception as exc:
            return f"⚠️ مش قادر أشوف الشاشة: {exc}"
        try:
            act = _gemini_action(goal, png, width, height, history)
        except Exception as exc:
            return f"⚠️ نموذج الرؤية وقف: {type(exc).__name__}: {exc}"
        kind = act.get("action")
        why = act.get("why", "")
        log(f"👁 خطوة {step}: {kind} — {why}")
        if kind == "need_key":
            return ("🔑 محتاج مفتاح Gemini المجاني عشان أشوف الشاشة: "
                    "افتح aistudio.google.com/apikey، اعمل مفتاح، وحطه في "
                    "متغير GEMINI_API_KEY، وبعدين كرر الهدف.")
        if kind == "done":
            return f"✅ خلص: {why}"
        if kind == "blocked":
            return f"⏸ وقفت لموافقتك: {why}"
        if kind == "click":
            res = hand.click(int(act["x"]), int(act["y"]))
            history.append(f"click({act['x']},{act['y']}) {why} -> {res.reason}")
            if not res.ok:
                return f"⚠️ الضغطة اتمنعت بالحماية: {res.reason}"
        elif kind == "type":
            res = hand.type_text(str(act.get("text", "")))
            history.append(f"type {why} -> {res.reason}")
            if not res.ok:
                return f"⚠️ الكتابة اتمنعت بالحماية: {res.reason}"
        elif kind == "key":
            res = hand.hotkey(str(act.get("key", "enter")))
            history.append(f"key {why} -> {res.reason}")
        else:
            return f"⚠️ رد غير مفهوم من النموذج: {act}"
    return f"⏸ وصلت لحد {max_steps} خطوة، كرر الهدف عشان أكمل."


def parse_action(text: str) -> dict:
    """Parse one screen action; invalid output becomes blocked, never a click."""
    cleaned = (text or "").strip().strip("`").removeprefix("json").strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start < 0 or end <= start:
        return {"action": "blocked", "why": "رد النموذج غير مفهوم"}
    try:
        out = json.loads(cleaned[start:end + 1])
    except Exception:
        return {"action": "blocked", "why": "رد النموذج غير مفهوم"}
    if out.get("action") not in {"click", "type", "key", "done", "blocked"}:
        return {"action": "blocked", "why": "إجراء غير مسموح"}
    if out["action"] == "click" and not (isinstance(out.get("x"), (int, float))
                                         and isinstance(out.get("y"), (int, float))):
        return {"action": "blocked", "why": "إحداثيات ناقصة"}
    return out
