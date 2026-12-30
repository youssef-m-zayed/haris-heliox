# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v5.0 Dynamic Information Flow Control & Taint Lattice (`core/taint_engine.py`).

Hardened in Red-Team Round 8 (RT8-02) against CaMeL / FIDES bypasses:
  1. `TaintLabel` lattice + `TaintedValue` provenance tracking across derivations
     (`combine_tainted`, `derive`, `encode_base64`, `wrap_json`).
  2. **Program-Counter (`pc`) Taint Stack (`pc_scope`)**: mitigates implicit
     control-flow side channels (branches/loops steered by untrusted or secret
     values automatically taint every check/derivation inside the scope).
  3. **`TaintedDict`**: tracks separate `key_taint`, `val_taint`, and
     `struct_taint` so dict key smuggling cannot drop taint.
  4. **Single-Use Atomic Declassification (`issue_declassification` + atomic
     `nonce` burn)**: defeats declassification replay & TOCTOU races; secrets
     can NEVER be declassified to confidentiality sinks.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterator


class TaintLabel(str, Enum):
    TRUSTED_USER = "trusted_user"
    WORKSPACE_DATA = "workspace_data"
    UNTRUSTED_WEB = "untrusted_web"
    UNTRUSTED_CLIPBOARD = "untrusted_clipboard"
    UNTRUSTED_MEMORY = "untrusted_memory"
    UNTRUSTED_TOOL_OUTPUT = "untrusted_tool_output"
    SECRET_SENSITIVE = "secret_sensitive"


class SinkKind(str, Enum):
    SHELL_EXEC = "shell_exec"
    URL_NAVIGATE = "url_navigate"
    NETWORK_EGRESS = "network_egress"
    CLIPBOARD = "clipboard"
    MEMORY_STORE = "memory_store"
    SKILL_COMPILE = "skill_compile"
    APPROVAL_DECISION = "approval_decision"
    CAPABILITY_MINT = "capability_mint"
    EXTERNAL_MESSAGE = "external_message"
    WORKSPACE_WRITE = "workspace_write"


UNTRUSTED_LABELS = frozenset({
    TaintLabel.UNTRUSTED_WEB,
    TaintLabel.UNTRUSTED_CLIPBOARD,
    TaintLabel.UNTRUSTED_MEMORY,
    TaintLabel.UNTRUSTED_TOOL_OUTPUT,
})

INTEGRITY_SINKS = frozenset({
    SinkKind.SHELL_EXEC,
    SinkKind.URL_NAVIGATE,
    SinkKind.APPROVAL_DECISION,
    SinkKind.SKILL_COMPILE,
    SinkKind.CAPABILITY_MINT,
})

CONFIDENTIALITY_SINKS = frozenset({
    SinkKind.NETWORK_EGRESS,
    SinkKind.CLIPBOARD,
    SinkKind.MEMORY_STORE,
    SinkKind.EXTERNAL_MESSAGE,
    # Court fix (v5): a shell command / URL / compiled skill carrying a
    # secret is an exfiltration channel, not just an integrity sink.
    SinkKind.SHELL_EXEC,
    SinkKind.URL_NAVIGATE,
    SinkKind.SKILL_COMPILE,
})


def _value_digest(val: Any) -> str:
    raw = json.dumps(val, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class TaintedValue:
    """Immutable value carrying a lattice of taint labels and provenance trail."""

    value: Any
    labels: frozenset[TaintLabel]
    provenance: tuple[str, ...] = ()

    @classmethod
    def trusted(cls, value: Any, source: str = "user") -> TaintedValue:
        return cls(value=value, labels=frozenset({TaintLabel.TRUSTED_USER}), provenance=(f"trusted:{source}",))

    @classmethod
    def untrusted(cls, value: Any, label: TaintLabel, source: str) -> TaintedValue:
        if label not in UNTRUSTED_LABELS:
            raise ValueError(f"label must be one of UNTRUSTED_LABELS, got {label}")
        return cls(value=value, labels=frozenset({label}), provenance=(f"{label.value}:{source}",))

    @classmethod
    def secret(cls, value: Any, source: str = "vault") -> TaintedValue:
        return cls(value=value, labels=frozenset({TaintLabel.SECRET_SENSITIVE}), provenance=(f"secret:{source}",))

    def digest(self) -> str:
        return _value_digest(self.value)

    def has_untrusted(self) -> bool:
        return bool(self.labels & UNTRUSTED_LABELS)

    def has_secret(self) -> bool:
        return TaintLabel.SECRET_SENSITIVE in self.labels

    def with_extra_labels(self, extra: frozenset[TaintLabel], op: str = "pc_join") -> TaintedValue:
        if not extra:
            return self
        return TaintedValue(
            value=self.value,
            labels=self.labels | extra,
            provenance=self.provenance + (f"op:{op}",),
        )

    def derive(self, new_value: Any, op: str) -> TaintedValue:
        return TaintedValue(
            value=new_value,
            labels=self.labels,
            provenance=self.provenance + (f"op:{op}",),
        )

    def encode_base64(self) -> TaintedValue:
        raw = str(self.value).encode("utf-8")
        return self.derive(base64.b64encode(raw).decode("ascii"), "base64")

    def wrap_json(self, key: str = "data") -> TaintedValue:
        return self.derive(json.dumps({key: self.value}, ensure_ascii=False), f"json:{key}")


def combine_tainted(values: list[TaintedValue], combiner_fn, op: str = "combine") -> TaintedValue:
    merged_labels: set[TaintLabel] = set()
    merged_prov: list[str] = []
    raw_inputs: list[Any] = []
    for tv in values:
        merged_labels.update(tv.labels)
        merged_prov.extend(tv.provenance)
        raw_inputs.append(tv.value)
    return TaintedValue(
        value=combiner_fn(raw_inputs),
        labels=frozenset(merged_labels),
        provenance=tuple(merged_prov[-32:]) + (f"join:{op}",),
    )


class TaintedDict:
    """Dictionary preserving key_taint, val_taint, and struct_taint (RT8-02)."""

    def __init__(self) -> None:
        self._data: dict[Any, Any] = {}
        self._key_taint: dict[Any, frozenset[TaintLabel]] = {}
        self._val_taint: dict[Any, frozenset[TaintLabel]] = {}
        self._struct_taint: frozenset[TaintLabel] = frozenset()

    def set_item(self, key: TaintedValue, val: TaintedValue, *, pc_labels: frozenset[TaintLabel] = frozenset()) -> None:
        k = key.value
        self._data[k] = val.value
        self._key_taint[k] = key.labels | pc_labels
        self._val_taint[k] = val.labels | pc_labels
        self._struct_taint = self._struct_taint | key.labels | pc_labels

    def get_item(self, key: TaintedValue) -> TaintedValue:
        k = key.value
        if k not in self._data:
            raise KeyError(k)
        joined = self._struct_taint | key.labels | self._key_taint[k] | self._val_taint[k]
        return TaintedValue(value=self._data[k], labels=joined, provenance=("tainted_dict:get",))

    def keys_tainted(self) -> TaintedValue:
        all_k = self._struct_taint
        for lbls in self._key_taint.values():
            all_k = all_k | lbls
        return TaintedValue(value=list(self._data.keys()), labels=all_k, provenance=("tainted_dict:keys",))


@dataclass(frozen=True)
class DeclassificationToken:
    """Single-use human-authorized declassification bound strictly to digest, sink & TTL."""

    value_digest: str
    sink: SinkKind
    approver_ref: str
    mac: str
    nonce: str = ""
    expires_at_ms: int = 0


@dataclass(frozen=True)
class FlowDecision:
    allowed: bool
    sink: SinkKind
    reason: str
    taint_labels: tuple[str, ...] = ()
    declassified: bool = False


class InformationFlowGuard:
    """Enforces Non-Interference, PC-Stack Control Flow, and Single-Use Declassification."""

    def __init__(self, *, declassify_key: bytes | str | None = None):
        raw = declassify_key if declassify_key is not None else b"haris-difc-default-local-key-32b"
        self._key = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        self._lock = threading.Lock()
        self._used_nonces: set[str] = set()
        self._pc_local = threading.local()

    def _pc_stack(self) -> list[frozenset[TaintLabel]]:
        stk = getattr(self._pc_local, "stack", None)
        if stk is None:
            stk = []
            self._pc_local.stack = stk
        return stk

    def current_pc_labels(self) -> frozenset[TaintLabel]:
        out: set[TaintLabel] = set()
        for frame in self._pc_stack():
            out.update(frame)
        return frozenset(out)

    @contextlib.contextmanager
    def pc_scope(self, condition: TaintedValue) -> Iterator[None]:
        """Push condition taint onto thread-local program-counter stack (mitigates implicit flows)."""
        stk = self._pc_stack()
        stk.append(condition.labels)
        try:
            yield
        finally:
            stk.pop()

    def _mac(self, value_digest: str, sink: SinkKind, approver_ref: str, nonce: str, expires_at_ms: int) -> str:
        msg = f"haris-declassify-v5|{value_digest}|{sink.value}|{approver_ref}|{nonce}|{expires_at_ms}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def issue_declassification(
        self,
        tv: TaintedValue,
        sink: SinkKind,
        approver_ref: str,
        *,
        ttl_sec: float = 120.0,
        now_ms: int | None = None,
    ) -> DeclassificationToken:
        if tv.has_secret() and sink in CONFIDENTIALITY_SINKS:
            raise PermissionError("cannot_declassify_secret_to_confidentiality_sink")
        dig = tv.digest()
        nonce = secrets.token_hex(12)
        ts = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        exp = ts + int(max(1.0, ttl_sec) * 1000)
        return DeclassificationToken(
            value_digest=dig,
            sink=sink,
            approver_ref=approver_ref,
            mac=self._mac(dig, sink, approver_ref, nonce, exp),
            nonce=nonce,
            expires_at_ms=exp,
        )

    def _consume_token(
        self,
        tv: TaintedValue,
        sink: SinkKind,
        token: DeclassificationToken | None,
        *,
        now_ms: int | None = None,
    ) -> tuple[bool, str]:
        if token is None:
            return False, "no_token"
        if token.sink != sink:
            return False, "sink_mismatch"
        dig = tv.digest()
        if not hmac.compare_digest(token.value_digest, dig):
            return False, "digest_mismatch"
        ts = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        if token.expires_at_ms > 0 and ts >= token.expires_at_ms:
            return False, "token_expired"
        expected = self._mac(dig, sink, token.approver_ref, token.nonce, token.expires_at_ms)
        if not hmac.compare_digest(token.mac, expected):
            return False, "invalid_mac"
        with self._lock:
            if token.nonce in self._used_nonces:
                return False, "token_replayed"
            self._used_nonces.add(token.nonce)
        return True, "ok"

    def check_flow(
        self,
        tv: TaintedValue,
        sink: SinkKind,
        *,
        declassification: DeclassificationToken | None = None,
        now_ms: int | None = None,
    ) -> FlowDecision:
        eff_tv = tv.with_extra_labels(self.current_pc_labels(), "pc_implicit_flow")
        labels_sorted = tuple(sorted(lbl.value for lbl in eff_tv.labels))

        if eff_tv.has_secret() and sink in CONFIDENTIALITY_SINKS:
            return FlowDecision(
                allowed=False,
                sink=sink,
                reason=f"difc_secret_exfiltration_blocked:{sink.value}",
                taint_labels=labels_sorted,
            )

        if eff_tv.has_untrusted() and sink in INTEGRITY_SINKS:
            ok, tok_reason = self._consume_token(tv, sink, declassification, now_ms=now_ms)
            if ok:
                return FlowDecision(
                    allowed=True,
                    sink=sink,
                    reason="difc_declassified_by_human",
                    taint_labels=labels_sorted,
                    declassified=True,
                )
            return FlowDecision(
                allowed=False,
                sink=sink,
                reason=f"difc_untrusted_flow_blocked:{sink.value}:{tok_reason}",
                taint_labels=labels_sorted,
            )

        return FlowDecision(
            allowed=True,
            sink=sink,
            reason="difc_flow_allowed",
            taint_labels=labels_sorted,
        )
