# SPDX-License-Identifier: MIT
"""Model fallback chain: flash-lite -> flash -> local Qwen (Ollama).

Free-tier 429s must never kill the live agent. Each provider is tried in
order; a 429/404/timeout moves to the next. The last resort is the local
model on the device, which has no quota. Transport is injectable so the
chain is fully testable offline with mocks.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

GEMINI_MODELS = ["gemini-flash-lite-latest", "gemini-flash-latest"]
OLLAMA_URL = os.environ.get("HARIS_OLLAMA_URL", "http://127.0.0.1:11434")


def _post(url: str, body: dict, headers: dict, timeout: int = 45) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def gemini_text(prompt: str, model: str, transport=_post) -> str:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        raise RuntimeError("no_gemini_key")
    data = transport(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        {"contents": [{"parts": [{"text": prompt}]}],
         "generationConfig": {"temperature": 0.2}},
        {"Content-Type": "application/json", "x-goog-api-key": key})
    return data["candidates"][0]["content"]["parts"][0]["text"]


def qwen_text(prompt: str, transport=_post) -> str:
    model = os.environ.get("HARIS_OLLAMA_MODEL", "qwen3:8b")
    data = transport(f"{OLLAMA_URL}/api/generate",
                     {"model": model, "prompt": prompt, "stream": False},
                     {"Content-Type": "application/json"}, timeout=120)
    return data.get("response", "")


def is_quota_error(exc: Exception) -> bool:
    return isinstance(exc, urllib.error.HTTPError) and exc.code in (429, 404, 503) \
        or "429" in str(exc)


def ask(prompt: str, transport=_post, log=lambda m: None) -> tuple[str, str] | None:
    """Returns (text, provider) or None when every model is unavailable."""
    for model in GEMINI_MODELS:
        try:
            return gemini_text(prompt, model, transport), model
        except Exception as exc:
            log(f"⚠️ {model}: {type(exc).__name__}، بجرب اللي بعده")
            continue
    try:
        return qwen_text(prompt, transport), "qwen-local"
    except Exception as exc:
        log(f"⚠️ Qwen المحلي: {type(exc).__name__}")
        return None
