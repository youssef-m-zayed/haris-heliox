# ADR-0001: Hybrid Rust Core (`_haris_core`) with PEP 399 Pure-Python Fallback

- **Status:** Accepted (2026-12-31)
- **Deciders:** Youssef Zayed, Haris ONE Core Engineering

## Context
In-process Python audit hooks (PEP 578) explicitly warn that CPython cannot serve as an OS security sandbox, and pure-Python Ed25519 implementations are non-constant-time. At the same time, rewriting the entire AI agent runtime in Rust alone would alienate Python and TypeScript AI engineers.

## Decision
Build a hybrid architecture:
1. Move security- and latency-critical primitives (constant-time `ed25519-dalek`, Linux `landlock`, bundled `rusqlite` WAL, Cedar batch evaluation) into `rust/haris-core` (`_haris_core`), exposed to Python via PyO3 0.30 (`abi3-py310`) and to Node.js/TypeScript via `napi-rs` v3.9 (`rust/haris-napi`).
2. Enforce a **zero-dict `bytes` FFI contract** to avoid PyO3 Python-dict allocation overhead.
3. Follow **PEP 399** (`try: import _haris_core except ImportError: ...`) while transparently distinguishing `hardened-rust`, `native-ctypes-linux`, and `dev-python-fallback` in `haris sandbox-check`.

## Consequences
- Zero-dependency pure-Python `pip install` continues working everywhere for rapid onboarding.
- Production deployments get constant-time crypto and OS-level isolation with zero API changes.
