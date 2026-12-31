# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.0 — Zero-Dependency Multi-Provider LLM Gateway.

Bridges CascadingModelRouter + Prompt-Cache Canonicalizer + Zero-DNS Egress Policy
to real LLM providers using pure Python stdlib (`urllib.request`):
- Local Ollama (`http://127.0.0.1:11434/api/chat`) — allowed on loopback.
- OpenAI (`https://api.openai.com/v1/chat/completions`)
- Anthropic (`https://api.anthropic.com/v1/messages`)
- Google Gemini (`https://generativelanguage.googleapis.com/v1beta/models/...`)

Features:
- Automatic tier-to-provider routing (`fast`, `balanced`, `frontier`).
- Automatic cascade escalation if a cheaper tier fails or returns low-confidence output.
- Secret redaction before outbound transmission + strict Zero-DNS egress verification.
- Pluggable `transport_fn` for 100% deterministic offline testing.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.egress_proxy import ZeroDnsEgressPolicy
from core.model_router import CascadingModelRouter, RoutingDecision, canonicalize_prompt_prefix


_SECRET_PATTERNS = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})"
)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def redact_secrets(text: str) -> Tuple[str, int]:
    """Redact common API keys/tokens before sending prompts to external LLM providers."""
    count = 0

    def _sub(_m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[REDACTED_SECRET]"

    return _SECRET_PATTERNS.sub(_sub, text), count


@dataclass(frozen=True)
class ProviderEndpoint:
    provider: str  # "ollama" | "openai" | "anthropic" | "gemini"
    model: str
    url: str
    api_key_env: Optional[str] = None


DEFAULT_TIER_ENDPOINTS: Dict[str, ProviderEndpoint] = {
    "fast": ProviderEndpoint("ollama", "llama3.2:3b", "http://127.0.0.1:11434/api/chat", None),
    "balanced": ProviderEndpoint("openai", "gpt-4.1-mini", "https://api.openai.com/v1/chat/completions", "OPENAI_API_KEY"),
    "frontier": ProviderEndpoint("anthropic", "claude-sonnet-4-6", "https://api.anthropic.com/v1/messages", "ANTHROPIC_API_KEY"),
}


@dataclass
class GatewayResponse:
    ok: bool
    provider: str
    model: str
    tier: str
    content: str
    routing: RoutingDecision
    escalated: bool
    secrets_redacted: int
    raw_status: int = 200
    error: Optional[str] = None


TransportFn = Callable[[str, Dict[str, str], bytes, float], Tuple[int, bytes]]


def _default_http_transport(url: str, headers: Dict[str, str], body: bytes, timeout: float) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(65_536)


class HarisLlmGateway:
    """Governed multi-provider LLM gateway with cascading failover and Zero-DNS egress enforcement."""

    def __init__(
        self,
        *,
        router: Optional[CascadingModelRouter] = None,
        endpoints: Optional[Dict[str, ProviderEndpoint]] = None,
        egress_policy: Optional[ZeroDnsEgressPolicy] = None,
        transport_fn: Optional[TransportFn] = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.router = router or CascadingModelRouter()
        self.endpoints = dict(endpoints or DEFAULT_TIER_ENDPOINTS)
        self.egress = egress_policy or ZeroDnsEgressPolicy(
            [
                "api.openai.com",
                "api.anthropic.com",
                "generativelanguage.googleapis.com",
            ],
            allowed_ports=(443, 80, 11434),
        )
        self._transport = transport_fn or _default_http_transport
        self.timeout_seconds = timeout_seconds

    def _check_endpoint_egress(self, url: str) -> None:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host in LOOPBACK_HOSTS:
            return
        dec = self.egress.evaluate(host, port)
        if not dec.allowed:
            raise PermissionError(f"LLM Gateway egress blocked for {host}:{port}: {dec.reason}")

    def _build_request(
        self,
        ep: ProviderEndpoint,
        system_prompt: str,
        user_prompt: str,
    ) -> Tuple[str, Dict[str, str], bytes]:
        api_key = os.environ.get(ep.api_key_env, "") if ep.api_key_env else ""
        headers: Dict[str, str] = {"Content-Type": "application/json"}

        if ep.provider == "ollama":
            payload = {
                "model": ep.model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            return ep.url, headers, json.dumps(payload).encode("utf-8")

        if ep.provider == "openai":
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            payload = {
                "model": ep.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            return ep.url, headers, json.dumps(payload).encode("utf-8")

        if ep.provider == "anthropic":
            if api_key:
                headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
            payload = {
                "model": ep.model,
                "max_tokens": 1024,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
            return ep.url, headers, json.dumps(payload).encode("utf-8")

        if ep.provider == "gemini":
            url = ep.url
            if api_key and "key=" not in url:
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}key={urllib.parse.quote(api_key)}"
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            }
            return url, headers, json.dumps(payload).encode("utf-8")

        raise ValueError(f"Unsupported provider: {ep.provider}")

    @staticmethod
    def _extract_content(provider: str, raw: bytes) -> str:
        data = json.loads(raw.decode("utf-8"))
        if provider == "ollama":
            return str(data.get("message", {}).get("content", ""))
        if provider == "openai":
            choices = data.get("choices", [])
            return str(choices[0]["message"]["content"]) if choices else ""
        if provider == "anthropic":
            blocks = data.get("content", [])
            return "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict))
        if provider == "gemini":
            cands = data.get("candidates", [])
            parts = cands[0].get("content", {}).get("parts", []) if cands else []
            return "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        return ""

    def complete(
        self,
        prompt: str,
        *,
        system_prompt: str = "You are Haris ONE governed operator.",
        tools: Optional[Sequence[Dict[str, Any]]] = None,
        risk_level: str = "low",
        requires_code_exec: bool = False,
        auto_escalate: bool = True,
    ) -> GatewayResponse:
        safe_prompt, red_p = redact_secrets(prompt)
        safe_sys, red_s = redact_secrets(system_prompt)
        total_redacted = red_p + red_s

        canonical_prefix, _ = canonicalize_prompt_prefix(safe_sys, tools)
        decision = self.router.route(
            safe_prompt,
            system_prompt=canonical_prefix,
            tools=tools,
            risk_level=risk_level,
            requires_code_exec=requires_code_exec,
        )

        escalated = False
        for attempt in range(2):
            ep = self.endpoints[decision.tier]
            self._check_endpoint_egress(ep.url)
            url, headers, body = self._build_request(ep, safe_sys, safe_prompt)
            try:
                status, resp_bytes = self._transport(url, headers, body, self.timeout_seconds)
                if 200 <= status < 300:
                    text = self._extract_content(ep.provider, resp_bytes)
                    return GatewayResponse(
                        ok=True,
                        provider=ep.provider,
                        model=ep.model,
                        tier=decision.tier,
                        content=text,
                        routing=decision,
                        escalated=escalated,
                        secrets_redacted=total_redacted,
                        raw_status=status,
                    )
                err_msg = f"HTTP {status}"
            except Exception as exc:
                status = 502
                err_msg = str(exc)

            if auto_escalate and attempt == 0 and decision.tier != "frontier":
                decision = self.router.escalate(decision, reason=f"provider_error:{err_msg}")
                escalated = True
                continue

            return GatewayResponse(
                ok=False,
                provider=ep.provider,
                model=ep.model,
                tier=decision.tier,
                content="",
                routing=decision,
                escalated=escalated,
                secrets_redacted=total_redacted,
                raw_status=status,
                error=err_msg,
            )

        raise RuntimeError("Unreachable gateway state")
