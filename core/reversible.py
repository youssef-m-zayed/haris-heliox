"""Haris ONE Reversible Hand & Speculative Dry-Run Engine (N9).

Pure Python stdlib, fail-closed transactional filesystem hand:
  - Confines all operations strictly inside an explicit workspace root
    (blocks `../` traversal, absolute escapes, and symlink escapes).
  - `dry_run(action)` computes exact unified diff + byte/line deltas
    WITHOUT touching disk, so Out-of-Band human approval shows the real
    impact rather than a vague prompt (directly countering 97% approval
    fatigue).
  - `execute(action)` captures an atomic SHA-256 verified snapshot before
    mutation and returns a `RollbackHandle` capable of byte-for-byte
    restoration with integrity verification.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class DryRunReport:
    op: str
    rel_path: str
    existed_before: bool
    bytes_before: int
    bytes_after: int
    unified_diff: str
    sha256_before: str | None
    sha256_after: str | None


@dataclass
class FileSnapshot:
    rel_path: str
    existed: bool
    content: bytes | None
    sha256: str | None


@dataclass
class RollbackHandle:
    tx_id: str
    root: Path
    snapshots: list[FileSnapshot] = field(default_factory=list)
    rolled_back: bool = False

    def rollback(self) -> dict:
        """Restore all snapshotted files byte-for-byte and verify SHA-256."""
        if self.rolled_back:
            return {"ok": False, "reason": "already_rolled_back", "tx_id": self.tx_id}
        restored: list[str] = []
        for snap in reversed(self.snapshots):
            target = (self.root / snap.rel_path).resolve()
            if not _is_within(self.root, target):
                raise PermissionError(f"rollback path escape blocked: {snap.rel_path}")
            if not snap.existed:
                if target.exists() or target.is_symlink():
                    target.unlink()
                restored.append(f"removed:{snap.rel_path}")
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                data = snap.content if snap.content is not None else b""
                target.write_bytes(data)
                if _sha256_bytes(target.read_bytes()) != snap.sha256:
                    raise IOError(f"rollback sha256 verification failed: {snap.rel_path}")
                restored.append(f"restored:{snap.rel_path}")
        self.rolled_back = True
        return {"ok": True, "tx_id": self.tx_id, "restored": restored}


def _is_within(root: Path, target: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        return False


class ReversibleFSHand:
    """Sandboxed, dry-runnable, reversible filesystem Hand."""

    ALLOWED_OPS = frozenset({"write", "replace", "delete"})

    def __init__(self, workspace_root: str | os.PathLike, *, max_bytes: int = 2 * 1024 * 1024):
        self.root = Path(workspace_root).resolve()
        if not self.root.is_dir():
            raise ValueError(f"workspace_root must be an existing directory: {self.root}")
        self.max_bytes = max_bytes

    def _resolve_safe(self, rel_path: str) -> tuple[Path, str]:
        if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
            raise PermissionError("invalid path")
        raw = Path(rel_path)
        if raw.is_absolute():
            raise PermissionError("absolute paths are forbidden inside ReversibleFSHand")
        candidate = self.root / raw
        # Check every existing ancestor for symlink escape
        for part in [candidate, *candidate.parents]:
            if part == self.root:
                break
            if part.is_symlink():
                resolved_link = part.resolve()
                if not _is_within(self.root, resolved_link):
                    raise PermissionError(f"symlink escape blocked: {rel_path}")
        resolved = candidate.resolve()
        if not _is_within(self.root, resolved) or resolved == self.root:
            raise PermissionError(f"path traversal escape blocked: {rel_path}")
        return resolved, str(resolved.relative_to(self.root))

    def _compute_new_bytes(self, op: str, existing: bytes | None, action: dict) -> bytes | None:
        if op == "delete":
            return None
        if op == "write":
            content = action.get("content", "")
            if not isinstance(content, str):
                raise ValueError("write content must be str")
            out = content.encode("utf-8")
            if len(out) > self.max_bytes:
                raise ValueError("content exceeds max_bytes")
            return out
        if op == "replace":
            if existing is None:
                raise FileNotFoundError("cannot replace non-existent file")
            old = action.get("old", "")
            new = action.get("new", "")
            if not isinstance(old, str) or not isinstance(new, str) or not old:
                raise ValueError("replace requires non-empty string 'old' and string 'new'")
            text = existing.decode("utf-8", errors="strict")
            if old not in text:
                raise ValueError("target substring not found for replace")
            out = text.replace(old, new, 1).encode("utf-8")
            if len(out) > self.max_bytes:
                raise ValueError("replaced content exceeds max_bytes")
            return out
        raise PermissionError(f"unsupported op: {op}")

    def dry_run(self, action: dict) -> DryRunReport:
        """Preview exact diff and byte deltas without mutating disk."""
        op = str(action.get("op", "")).lower().strip()
        if op not in self.ALLOWED_OPS:
            raise PermissionError(f"unsupported op: {op}")
        target, rel = self._resolve_safe(action.get("path", ""))
        existed = target.exists() and target.is_file()
        old_bytes = target.read_bytes() if existed else None
        new_bytes = self._compute_new_bytes(op, old_bytes, action)

        old_lines = (old_bytes or b"").decode("utf-8", errors="replace").splitlines(keepends=True)
        new_lines = (new_bytes or b"").decode("utf-8", errors="replace").splitlines(keepends=True)
        diff = "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel}" if existed else "/dev/null",
                tofile=f"b/{rel}" if new_bytes is not None else "/dev/null",
            )
        )
        return DryRunReport(
            op=op,
            rel_path=rel,
            existed_before=existed,
            bytes_before=len(old_bytes) if old_bytes is not None else 0,
            bytes_after=len(new_bytes) if new_bytes is not None else 0,
            unified_diff=diff,
            sha256_before=_sha256_bytes(old_bytes) if old_bytes is not None else None,
            sha256_after=_sha256_bytes(new_bytes) if new_bytes is not None else None,
        )

    def execute(self, action: dict) -> tuple[DryRunReport, RollbackHandle]:
        """Snapshot, apply mutation atomically, and return (DryRunReport, RollbackHandle)."""
        report = self.dry_run(action)
        target, rel = self._resolve_safe(action.get("path", ""))
        existed = target.exists() and target.is_file()
        old_bytes = target.read_bytes() if existed else None
        new_bytes = self._compute_new_bytes(report.op, old_bytes, action)

        snap = FileSnapshot(
            rel_path=rel,
            existed=existed,
            content=old_bytes,
            sha256=_sha256_bytes(old_bytes) if old_bytes is not None else None,
        )
        handle = RollbackHandle(tx_id=secrets.token_hex(8), root=self.root, snapshots=[snap])

        if new_bytes is None:
            if target.exists():
                target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.parent / f".haris_tmp_{handle.tx_id}"
            tmp.write_bytes(new_bytes)
            os.replace(tmp, target)

        return report, handle
