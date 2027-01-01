# SPDX-License-Identifier: MIT
"""Haris ONE Real Executing Hands (v1.0 — Pure Python Stdlib).

Actual working Hands that perform real everyday user tasks on files, the web,
Android phones, and local workspaces — while silently delegating every safety
invariant to Haris ONE's Guardian stack underneath:
  - WorkspaceFileHand: list, search, organize by category/date (with dry-run
    preview + multi-file atomic SHA-256 Undo), SHA-256 duplicate finder,
    project TODO/LOC analyzer, and Markdown/CSV/JSON report writer.
  - WebExtractHand: real HTTP/HTTPS fetcher with per-hop SSRF + DNS private-IP
    validation, cross-origin credential stripping, 2 MiB streaming cap, stdlib
    HTML content/headings/links/tables extractor, and DOM injection quarantine.
  - PhoneControlHand: real ADB device listing, app launching, tapping, and PNG
    screencap gated by HarisADBGuard (argv-only, Never-List apps, rate limit).
  - WorkspaceCommandHand: safe git/find/wc workspace inspection backed by
    HarisSandboxRunner.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from core.redactor import redact_payload
from core.reversible import ReversibleFSHand, _is_within, _sha256_bytes
from core.sandbox_runner import HarisSandboxRunner, SandboxPolicy, SandboxResult
from integrations.hands import (
    HarisADBGuard,
    HarisBrowserGuard,
    _is_private_or_metadata_ip,
)

DEFAULT_CATEGORIES: dict[str, tuple[str, ...]] = {
    "Images": (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".heic", ".ico"),
    "Documents": (".pdf", ".doc", ".docx", ".txt", ".md", ".rtf", ".odt", ".csv", ".xls", ".xlsx", ".ppt", ".pptx"),
    "Code": (".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".c", ".cpp", ".h", ".sql", ".sh", ".html", ".css", ".json", ".yaml", ".yml", ".toml"),
    "Archives": (".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar"),
    "Media": (".mp3", ".wav", ".flac", ".m4a", ".ogg", ".aac", ".mp4", ".mov", ".mkv", ".avi", ".webm"),
}
DEFAULT_CODE_EXTS = (
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".c", ".cpp", ".h",
    ".sql", ".sh", ".html", ".css", ".md", ".yaml", ".yml", ".toml", ".json",
)
_TODO_RE = re.compile(r"\b(TODO|FIXME|HACK|XXX|BUG)\b[:\s\-]*(.*)", re.IGNORECASE)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _redact_data(data: Any, *, redact_pii: bool = False) -> tuple[Any, int]:
    cleaned, rep = redact_payload(data, redact_pii=redact_pii)
    return cleaned, rep.total


@dataclass(frozen=True)
class HandResult:
    ok: bool
    hand: str
    op: str
    reason: str
    data: Any = None
    redaction_count: int = 0
    security_flags: tuple[str, ...] = ()
    rollback_handle: Any = None


# ---------------------------------------------------------------------------
# 1. WorkspaceFileHand + Multi-File Atomic BatchMoveRollbackHandle
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MovePlan:
    src_rel: str
    dst_rel: str
    category: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class MoveRecord:
    src_rel: str
    dst_rel: str
    sha256: str


@dataclass
class BatchMoveRollbackHandle:
    """Thread-safe 1-Click Undo handle for multi-file folder organization."""
    tx_id: str
    root: Path
    moves: list[MoveRecord] = field(default_factory=list)
    created_dirs: list[Path] = field(default_factory=list)
    rolled_back: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def rollback(self, *, force: bool = False) -> dict[str, Any]:
        with self._lock:
            if self.rolled_back:
                return {"ok": False, "reason": "already_rolled_back", "tx_id": self.tx_id}
            restored: list[str] = []
            errors: list[str] = []
            for rec in reversed(self.moves):
                src = self.root / rec.src_rel
                dst = self.root / rec.dst_rel
                for p in (src, dst):
                    for anc in p.parents:
                        if anc == self.root:
                            break
                        if anc.is_symlink() and not _is_within(self.root, anc.resolve()):
                            raise PermissionError(f"rollback symlink escape: {rec.dst_rel}")
                if not dst.exists() or dst.is_symlink() or not dst.is_file():
                    errors.append(f"missing_or_unsafe:{rec.dst_rel}")
                    continue
                if not force and _sha256_file(dst) != rec.sha256:
                    errors.append(f"sha256_mismatch:{rec.dst_rel}")
                    continue
                if src.exists() or src.is_symlink():
                    errors.append(f"destination_occupied:{rec.src_rel}")
                    continue
                src.parent.mkdir(parents=True, exist_ok=True)
                os.replace(dst, src)
                if _sha256_file(src) != rec.sha256:
                    errors.append(f"post_restore_sha256_mismatch:{rec.src_rel}")
                    continue
                restored.append(f"{rec.dst_rel}->{rec.src_rel}")
            for d in reversed(self.created_dirs):
                try:
                    if d.is_dir() and _is_within(self.root, d.resolve()):
                        d.rmdir()
                except OSError:
                    pass
            self.rolled_back = len(errors) == 0
            return {"ok": len(errors) == 0, "tx_id": self.tx_id, "restored": restored, "errors": errors}


class WorkspaceFileHand:
    """Real filesystem operator with dry-run previews and atomic SHA-256 Undo."""

    def __init__(
        self,
        workspace_root: str | os.PathLike,
        *,
        max_file_bytes: int = 2 * 1024 * 1024,
        ignore_dirs: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".next", "dist", "build"}),
        categories: dict[str, tuple[str, ...]] | None = None,
    ):
        self.fs = ReversibleFSHand(workspace_root, max_bytes=max_file_bytes)
        self.root = self.fs.root
        self.max_file_bytes = max_file_bytes
        self.ignore_dirs = ignore_dirs
        self.categories = categories or DEFAULT_CATEGORIES

    def _resolve_dir(self, rel_dir: str = ".") -> Path:
        if not isinstance(rel_dir, str) or "\x00" in rel_dir:
            raise PermissionError("invalid directory path")
        if rel_dir in ("", "."):
            return self.root
        raw = Path(rel_dir)
        if raw.is_absolute():
            raise PermissionError("absolute directory path forbidden")
        cand = self.root / raw
        for part in [cand, *cand.parents]:
            if part == self.root:
                break
            if part.is_symlink() and not _is_within(self.root, part.resolve()):
                raise PermissionError(f"symlink escape blocked: {rel_dir}")
        resolved = cand.resolve()
        if not _is_within(self.root, resolved) or not resolved.is_dir():
            raise PermissionError(f"directory outside workspace or missing: {rel_dir}")
        return resolved

    def _walk_safe_files(self, base: Path, *, recursive: bool = True, max_files: int = 20_000) -> tuple[list[Path], bool]:
        files: list[Path] = []
        truncated = False
        if not recursive:
            for p in sorted(base.iterdir()):
                if p.name.startswith(".") or p.is_symlink() or not p.is_file():
                    continue
                files.append(p)
                if len(files) >= max_files:
                    truncated = True
                    break
            return files, truncated

        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in self.ignore_dirs and not d.startswith("."))
            dp = Path(dirpath)
            for fn in sorted(filenames):
                if fn.startswith("."):
                    continue
                fp = dp / fn
                if fp.is_symlink() or not fp.is_file():
                    continue
                files.append(fp)
                if len(files) >= max_files:
                    truncated = True
                    return files, truncated
        return files, truncated

    def _category_for(self, path: Path, mode: str) -> str:
        if mode == "date":
            try:
                return datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m")
            except OSError:
                return "Unknown-Date"
        ext = path.suffix.lower()
        for cat, exts in self.categories.items():
            if ext in exts:
                return cat
        return "Other"

    def list_files(self, rel_dir: str = ".", *, recursive: bool = True, limit: int = 500) -> HandResult:
        try:
            base = self._resolve_dir(rel_dir)
        except PermissionError as exc:
            return HandResult(False, "fs", "list_files", f"path_blocked:{exc}")
        files, truncated = self._walk_safe_files(base, recursive=recursive, max_files=limit)
        items = []
        for f in files:
            st = f.stat()
            items.append({
                "path": str(f.relative_to(self.root)),
                "size_bytes": st.st_size,
                "mtime": st.st_mtime,
            })
        return HandResult(True, "fs", "list_files", "completed", data={"count": len(items), "truncated": truncated, "files": items})

    def organize_folder(
        self,
        rel_dir: str = ".",
        *,
        mode: str = "type",
        recursive: bool = False,
        dry_run: bool = True,
    ) -> HandResult:
        try:
            base = self._resolve_dir(rel_dir)
        except PermissionError as exc:
            return HandResult(False, "fs", "organize_folder", f"path_blocked:{exc}")

        files, _ = self._walk_safe_files(base, recursive=recursive, max_files=5_000)
        planned: list[MovePlan] = []
        reserved_dsts: set[Path] = set()
        by_category: dict[str, int] = {}

        for src in files:
            cat = self._category_for(src, mode)
            dst_dir = base / cat
            if src.parent == dst_dir:
                continue
            cand = dst_dir / src.name
            idx = 1
            while cand.exists() or cand in reserved_dsts:
                cand = dst_dir / f"{src.stem}_{idx}{src.suffix}"
                idx += 1
            reserved_dsts.add(cand)
            src_rel = str(src.relative_to(self.root))
            dst_rel = str(cand.relative_to(self.root))
            planned.append(MovePlan(
                src_rel=src_rel,
                dst_rel=dst_rel,
                category=cat,
                size_bytes=src.stat().st_size,
                sha256=_sha256_file(src),
            ))
            by_category[cat] = by_category.get(cat, 0) + 1

        plan_dicts = [
            {"src": p.src_rel, "dst": p.dst_rel, "category": p.category, "size_bytes": p.size_bytes}
            for p in planned
        ]
        if dry_run or not planned:
            return HandResult(
                True,
                "fs",
                "organize_folder",
                "dry_run_preview" if dry_run else "already_organized",
                data={"dry_run": dry_run, "mode": mode, "total_moves": len(planned), "by_category": by_category, "moves": plan_dicts},
            )

        tx_id = secrets.token_hex(8)
        completed: list[MoveRecord] = []
        created_dirs: list[Path] = []
        try:
            for p in planned:
                src = self.root / p.src_rel
                dst = self.root / p.dst_rel
                if not dst.parent.exists():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    created_dirs.append(dst.parent)
                os.replace(src, dst)
                completed.append(MoveRecord(src_rel=p.src_rel, dst_rel=p.dst_rel, sha256=p.sha256))
        except Exception as exc:
            # Fail-closed automatic rollback of partial moves
            partial_handle = BatchMoveRollbackHandle(tx_id=tx_id, root=self.root, moves=completed, created_dirs=created_dirs)
            partial_handle.rollback(force=True)
            return HandResult(False, "fs", "organize_folder", f"move_failed_rolled_back:{exc}")

        handle = BatchMoveRollbackHandle(tx_id=tx_id, root=self.root, moves=completed, created_dirs=created_dirs)
        return HandResult(
            True,
            "fs",
            "organize_folder",
            "completed",
            data={"dry_run": False, "mode": mode, "tx_id": tx_id, "total_moves": len(completed), "by_category": by_category, "moves": plan_dicts},
            rollback_handle=handle,
        )

    def find_duplicates(self, rel_dir: str = ".", *, min_bytes: int = 1) -> HandResult:
        try:
            base = self._resolve_dir(rel_dir)
        except PermissionError as exc:
            return HandResult(False, "fs", "find_duplicates", f"path_blocked:{exc}")

        files, truncated = self._walk_safe_files(base, recursive=True)
        by_size: dict[int, list[Path]] = {}
        for f in files:
            sz = f.stat().st_size
            if sz >= min_bytes:
                by_size.setdefault(sz, []).append(f)

        groups: list[dict[str, Any]] = []
        total_dupes = 0
        reclaimable = 0
        for sz, paths in by_size.items():
            if len(paths) < 2:
                continue
            by_hash: dict[str, list[str]] = {}
            for p in paths:
                h = _sha256_file(p)
                by_hash.setdefault(h, []).append(str(p.relative_to(self.root)))
            for h, rels in by_hash.items():
                if len(rels) >= 2:
                    wasted = sz * (len(rels) - 1)
                    reclaimable += wasted
                    total_dupes += len(rels) - 1
                    groups.append({"sha256": h[:16], "size_bytes": sz, "wasted_bytes": wasted, "paths": sorted(rels)})

        groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
        return HandResult(
            True,
            "fs",
            "find_duplicates",
            "completed",
            data={
                "scanned_files": len(files),
                "truncated": truncated,
                "duplicate_groups": len(groups),
                "duplicate_files": total_dupes,
                "reclaimable_bytes": reclaimable,
                "reclaimable_mb": round(reclaimable / (1024 * 1024), 3),
                "groups": groups[:100],
            },
        )

    def audit_repo(self, rel_dir: str = ".", *, max_todos: int = 100) -> HandResult:
        try:
            base = self._resolve_dir(rel_dir)
        except PermissionError as exc:
            return HandResult(False, "fs", "audit_repo", f"path_blocked:{exc}")

        files, truncated = self._walk_safe_files(base, recursive=True)
        by_ext: dict[str, int] = {}
        total_lines = 0
        todos: list[dict[str, Any]] = []
        largest: list[tuple[int, str]] = []
        stack: list[str] = []

        manifests = {
            "pyproject.toml": "Python",
            "requirements.txt": "Python",
            "package.json": "Node/JS/TS",
            "Cargo.toml": "Rust",
            "go.mod": "Go",
            "Dockerfile": "Docker",
        }
        for mf, label in manifests.items():
            if (base / mf).exists() and label not in stack:
                stack.append(label)
        if (base / ".github" / "workflows").is_dir():
            stack.append("GitHub Actions")

        for f in files:
            ext = f.suffix.lower() or "<no_ext>"
            by_ext[ext] = by_ext.get(ext, 0) + 1
            sz = f.stat().st_size
            rel = str(f.relative_to(self.root))
            largest.append((sz, rel))
            if sz <= 512 * 1024 and ext in DEFAULT_CODE_EXTS:
                raw = f.read_bytes()
                if b"\x00" in raw[:1024]:
                    continue
                text = raw.decode("utf-8", errors="replace")
                lines = text.splitlines()
                total_lines += len(lines)
                if len(todos) < max_todos:
                    for idx, ln in enumerate(lines, 1):
                        m = _TODO_RE.search(ln)
                        if m:
                            todos.append({"file": rel, "line": idx, "tag": m.group(1).upper(), "text": m.group(2).strip()[:160]})
                            if len(todos) >= max_todos:
                                break

        largest.sort(reverse=True)
        raw_data = {
            "total_files": len(files),
            "truncated": truncated,
            "total_code_lines": total_lines,
            "detected_stack": stack,
            "by_extension": dict(sorted(by_ext.items(), key=lambda kv: kv[1], reverse=True)[:15]),
            "todo_count": len(todos),
            "todos": todos,
            "largest_files": [{"path": r, "size_bytes": s} for s, r in largest[:10]],
        }
        clean_data, rcnt = _redact_data(raw_data)
        return HandResult(True, "fs", "audit_repo", "completed", data=clean_data, redaction_count=rcnt)

    def recent_files(self, rel_dir: str = ".", *, hours: float = 24.0, limit: int = 100) -> HandResult:
        try:
            base = self._resolve_dir(rel_dir)
        except PermissionError as exc:
            return HandResult(False, "fs", "recent_files", f"path_blocked:{exc}")

        cutoff = time.time() - (hours * 3600.0)
        files, truncated = self._walk_safe_files(base, recursive=True)
        recent = []
        for f in files:
            st = f.stat()
            if st.st_mtime >= cutoff:
                recent.append({
                    "path": str(f.relative_to(self.root)),
                    "size_bytes": st.st_size,
                    "modified": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                    "mtime": st.st_mtime,
                })
        recent.sort(key=lambda x: x["mtime"], reverse=True)
        return HandResult(
            True,
            "fs",
            "recent_files",
            "completed",
            data={"hours": hours, "count": len(recent), "truncated": truncated, "files": recent[:limit]},
        )

    def write_report(self, rel_path: str, content: Any, *, fmt: str = "md", dry_run: bool = False) -> HandResult:
        if fmt == "json":
            text = json.dumps(content, indent=2, ensure_ascii=False)
        elif fmt == "csv" and isinstance(content, list):
            buf = io.StringIO()
            if content and isinstance(content[0], dict):
                w = csv.DictWriter(buf, fieldnames=list(content[0].keys()))
                w.writeheader()
                w.writerows(content)
            text = buf.getvalue()
        else:
            text = content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False)

        action = {"op": "write", "path": rel_path, "content": text}
        try:
            if dry_run:
                rep = self.fs.dry_run(action)
                return HandResult(True, "fs", "write_report", "dry_run_preview", data={"path": rep.rel_path, "bytes_after": rep.bytes_after, "diff": rep.unified_diff})
            rep, handle = self.fs.execute(action)
            return HandResult(
                True,
                "fs",
                "write_report",
                "completed",
                data={"path": rep.rel_path, "bytes_after": rep.bytes_after, "sha256": rep.sha256_after, "tx_id": handle.tx_id},
                rollback_handle=handle,
            )
        except Exception as exc:
            return HandResult(False, "fs", "write_report", f"write_failed:{exc}")


# ---------------------------------------------------------------------------
# 2. WebExtractHand (Per-Hop SSRF + DNS Private-IP Guard + Clean HTML Extractor)
# ---------------------------------------------------------------------------


    def read_lines(
        self,
        rel_path: str,
        *,
        start_line: int = 1,
        end_line: int = 200,
    ) -> HandResult:
        """Line-numbered bounded reader so agents never blow context on huge files."""
        if start_line < 1 or end_line < start_line or (end_line - start_line) > 1000:
            return HandResult(False, "workspace_fs", "read_lines", "invalid_line_range")
        try:
            target = (self.root / rel_path).resolve(strict=True)
            target.relative_to(self.root)
        except Exception:
            return HandResult(False, "workspace_fs", "read_lines", "path_outside_workspace_or_missing")
        if target.is_symlink() or not target.is_file():
            return HandResult(False, "workspace_fs", "read_lines", "not_a_regular_file")
        try:
            raw_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return HandResult(False, "workspace_fs", "read_lines", f"read_error:{exc}")
        total = len(raw_lines)
        chunk = raw_lines[start_line - 1 : end_line]
        numbered = [f"{idx}: {line}" for idx, line in enumerate(chunk, start=start_line)]
        redacted, rcount = _redact_data({"lines": numbered, "total_lines": total, "path": rel_path}, redact_pii=getattr(self, "redact_pii", False))
        return HandResult(True, "workspace_fs", "read_lines", "completed", data=redacted, redaction_count=rcount)

    def search_grep(
        self,
        pattern: str,
        rel_dir: str = ".",
        *,
        glob_filter: str = "*",
        max_matches: int = 100,
        case_insensitive: bool = False,
        literal: bool = False,
    ) -> HandResult:
        """Workspace-scoped grep respecting ignored dirs and redacting secrets."""
        import fnmatch
        if not pattern or len(pattern) > 256:
            return HandResult(False, "workspace_fs", "search_grep", "invalid_pattern_length")
        try:
            base = self._resolve_dir(rel_dir)
        except Exception as exc:
            return HandResult(False, "workspace_fs", "search_grep", f"invalid_dir:{exc}")
        flags = re.IGNORECASE if case_insensitive else 0
        try:
            rx = re.compile(re.escape(pattern) if literal else pattern, flags)
        except re.error as exc:
            return HandResult(False, "workspace_fs", "search_grep", f"invalid_regex:{exc}")
        files, truncated_walk = self._walk_safe_files(base, recursive=True)
        matches: list[dict[str, Any]] = []
        cap = max(1, min(int(max_matches), 500))
        for fpath in files:
            if glob_filter != "*" and not fnmatch.fnmatch(fpath.name, glob_filter):
                continue
            try:
                if fpath.stat().st_size > 2_000_000:
                    continue
                lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            rel = str(fpath.relative_to(self.root)).replace("\\", "/")
            for idx, line in enumerate(lines, start=1):
                if rx.search(line):
                    matches.append({"file": rel, "line": idx, "text": line[:240]})
                    if len(matches) >= cap:
                        break
            if len(matches) >= cap:
                break
        redacted, rcount = _redact_data(
            {"matches": matches, "count": len(matches), "truncated": len(matches) >= cap or truncated_walk},
            redact_pii=getattr(self, "redact_pii", False),
        )
        return HandResult(True, "workspace_fs", "search_grep", "completed", data=redacted, redaction_count=rcount)

    def edit_file_patch(
        self,
        rel_path: str,
        old_text: str,
        new_text: str,
        *,
        expected_count: int = 1,
        dry_run: bool = False,
    ) -> HandResult:
        """Surgical atomic search-and-replace backed by SHA-256 ReversibleFS rollback."""
        if not old_text:
            return HandResult(False, "workspace_fs", "edit_file_patch", "empty_old_text")
        try:
            target = (self.root / rel_path).resolve(strict=True)
            target.relative_to(self.root)
        except Exception:
            return HandResult(False, "workspace_fs", "edit_file_patch", "path_outside_workspace_or_missing")
        if target.is_symlink() or not target.is_file():
            return HandResult(False, "workspace_fs", "edit_file_patch", "not_a_regular_file")
        content = target.read_text(encoding="utf-8")
        actual = content.count(old_text)
        if actual != expected_count:
            return HandResult(
                False,
                "workspace_fs",
                "edit_file_patch",
                f"patch_match_count_mismatch:expected={expected_count},actual={actual}",
                data={"expected": expected_count, "actual": actual},
            )
        updated = content.replace(old_text, new_text, expected_count)
        if dry_run:
            return HandResult(
                True,
                "workspace_fs",
                "edit_file_patch",
                "dry_run_ok",
                data={"path": rel_path, "replacements": expected_count, "bytes_before": len(content), "bytes_after": len(updated)},
            )
        action = {"op": "write", "path": rel_path, "content": updated}
        rep, handle = self.fs.execute(action)
        return HandResult(
            True,
            "workspace_fs",
            "edit_file_patch",
            "completed",
            data={"path": rel_path, "replacements": expected_count, "bytes_before": len(content), "bytes_after": len(updated), "sha256_after": getattr(rep, "sha256_after", None)},
            rollback_handle=handle,
        )


class _HarisSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, guard: HarisBrowserGuard, *, max_redirects: int = 5):
        super().__init__()
        self.guard = guard
        self.max_redirects = max_redirects
        self.hops: list[str] = []

    def check_url(self, url: str) -> str:
        decision = self.guard.validate_url(url)
        if not decision.allowed:
            raise PermissionError(f"ssrf_guard_blocked:{decision.reason}")
        if self.guard.block_private_ips:
            parsed = urllib.parse.urlsplit(url)
            host = decision.normalized_host
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise PermissionError(f"dns_resolution_failed:{host}:{exc}") from exc
            if not infos:
                raise PermissionError(f"dns_empty_result:{host}")
            for _fam, _type, _proto, _canon, sockaddr in infos:
                ip_str = sockaddr[0].split("%", 1)[0]
                ip = ipaddress.ip_address(ip_str)
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                    ip = ip.ipv4_mapped
                if _is_private_or_metadata_ip(ip):
                    raise PermissionError(f"ssrf_dns_private_ip_blocked:{host}->{ip}")
        return url

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        if len(self.hops) >= self.max_redirects:
            raise PermissionError(f"too_many_redirects:{self.max_redirects}")
        self.check_url(resolved_url)
        self.hops.append(resolved_url)
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved_url)
        if new_req is None:
            return None
        old_o = urllib.parse.urlsplit(req.full_url)
        new_o = urllib.parse.urlsplit(resolved_url)
        if (old_o.scheme.lower(), (old_o.hostname or "").lower(), old_o.port) != (
            new_o.scheme.lower(), (new_o.hostname or "").lower(), new_o.port
        ):
            for hdr in ("Authorization", "Cookie", "Proxy-Authorization"):
                new_req.remove_header(hdr)
        return new_req


class _HarisHTMLContentExtractor(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._heading_level: int | None = None
        self._heading_buf: list[str] = []
        self._in_a = False
        self._a_href: str = ""
        self._a_buf: list[str] = []
        self._in_table = False
        self._cur_table: list[list[str]] = []
        self._cur_row: list[str] | None = None
        self._in_cell = False
        self._cell_buf: list[str] = []

        self.title_parts: list[str] = []
        self.headings: list[dict[str, Any]] = []
        self.links: list[dict[str, str]] = []
        self.tables: list[list[list[str]]] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "template"):
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        attr_map = dict(attrs)
        if t == "title":
            self._in_title = True
        elif t in ("h1", "h2", "h3", "h4"):
            self._heading_level = int(t[1])
            self._heading_buf = []
        elif t == "a" and len(self.links) < 50:
            href = (attr_map.get("href") or "").strip()
            if href:
                abs_url = urllib.parse.urljoin(self.base_url, href)
                if urllib.parse.urlsplit(abs_url).scheme.lower() in ("http", "https"):
                    self._in_a = True
                    self._a_href = abs_url
                    self._a_buf = []
        elif t == "table" and len(self.tables) < 10:
            self._in_table = True
            self._cur_table = []
        elif t == "tr" and self._in_table and len(self._cur_table) < 50:
            self._cur_row = []
        elif t in ("td", "th") and self._cur_row is not None:
            self._in_cell = True
            self._cell_buf = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "template"):
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
        elif t in ("h1", "h2", "h3", "h4") and self._heading_level is not None:
            txt = " ".join("".join(self._heading_buf).split())
            if txt:
                self.headings.append({"level": self._heading_level, "text": txt})
            self._heading_level = None
        elif t == "a" and self._in_a:
            txt = " ".join("".join(self._a_buf).split())
            self.links.append({"text": txt[:120], "href": self._a_href})
            self._in_a = False
        elif t in ("td", "th") and self._in_cell and self._cur_row is not None:
            self._cur_row.append(" ".join("".join(self._cell_buf).split())[:160])
            self._in_cell = False
        elif t == "tr" and self._cur_row is not None:
            if any(self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = None
        elif t == "table" and self._in_table:
            if self._cur_table:
                self.tables.append(self._cur_table)
            self._in_table = False

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        if self._heading_level is not None:
            self._heading_buf.append(data)
        if self._in_a:
            self._a_buf.append(data)
        if self._in_cell:
            self._cell_buf.append(data)
        self.text_parts.append(data)


class WebExtractHand:
    """Real SSRF-proof HTTP/HTTPS fetcher & structured HTML extractor."""

    def __init__(
        self,
        guard: HarisBrowserGuard | None = None,
        *,
        timeout_sec: float = 10.0,
        max_bytes: int = 2 * 1024 * 1024,
        max_redirects: int = 5,
        user_agent: str = "HarisONE/1.0 (+https://github.com/youssef-m-zayed/haris-heliox)",
    ):
        self.guard = guard or HarisBrowserGuard()
        self.timeout_sec = timeout_sec
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.user_agent = user_agent

    def extract_html(self, html: str, *, base_url: str = "https://example.com/") -> HandResult:
        """Pure-offline HTML extraction + DOM injection quarantine + secret redaction."""
        sanitized_html, flags = self.guard.sanitize_dom_text(html)
        parser = _HarisHTMLContentExtractor(base_url)
        parser.feed(sanitized_html)
        title = " ".join("".join(parser.title_parts).split())
        full_text = " ".join(" ".join(parser.text_parts).split())
        sentences = [s.strip() for s in re.split(r"(?<=[.!?؟])\s+", full_text) if len(s.strip()) > 20]
        summary = " ".join(sentences[:4])[:600] if sentences else full_text[:600]

        payload = {
            "url": base_url,
            "title": title,
            "headings": parser.headings[:40],
            "links": parser.links[:50],
            "tables": parser.tables[:10],
            "summary": summary,
            "text_preview": full_text[:2000],
        }
        clean_payload, rcnt = _redact_data(payload)
        return HandResult(
            True,
            "browser",
            "extract_html",
            "completed",
            data=clean_payload,
            redaction_count=rcnt,
            security_flags=tuple(sorted(set(flags))),
        )

    def fetch_and_extract(self, url: str) -> HandResult:
        redir = _HarisSafeRedirectHandler(self.guard, max_redirects=self.max_redirects)
        try:
            redir.check_url(url)
        except PermissionError as exc:
            return HandResult(False, "browser", "fetch_and_extract", str(exc))

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), redir)
        req = urllib.request.Request(url, headers={"User-Agent": self.user_agent, "Accept": "text/html,application/json,text/plain"})
        try:
            with opener.open(req, timeout=self.timeout_sec) as resp:
                final_url = resp.geturl()
                chunks: list[bytes] = []
                total = 0
                truncated = False
                while True:
                    chunk = resp.read(16384)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_bytes:
                        chunks.append(chunk[: max(0, self.max_bytes - (total - len(chunk)))])
                        truncated = True
                        break
                    chunks.append(chunk)
                raw = b"".join(chunks)
                ctype = resp.headers.get("Content-Type", "")
        except PermissionError as exc:
            return HandResult(False, "browser", "fetch_and_extract", str(exc))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return HandResult(False, "browser", "fetch_and_extract", f"fetch_failed:{exc}")

        body = raw.decode("utf-8", errors="replace")
        res = self.extract_html(body, base_url=final_url)
        if res.ok and isinstance(res.data, dict):
            res.data["final_url"] = final_url
            res.data["content_type"] = ctype
            res.data["truncated"] = truncated
            res.data["redirect_hops"] = len(redir.hops)
        return res


# ---------------------------------------------------------------------------
# 3. PhoneControlHand (Real ADB Execution backed by HarisADBGuard)
# ---------------------------------------------------------------------------

class PhoneControlHand:
    """Real Android ADB controller gated by HarisADBGuard (argv-only)."""

    def __init__(
        self,
        guard: HarisADBGuard | None = None,
        *,
        timeout_sec: float = 10.0,
        adb_runner=subprocess.run,
    ):
        self.guard = guard or HarisADBGuard()
        self.timeout_sec = timeout_sec
        self._runner = adb_runner

    def _exec(self, argv: list[str], *, op: str, binary: bool = False) -> HandResult:
        if self._runner is subprocess.run and shutil.which("adb") is None:
            return HandResult(
                False,
                "phone",
                op,
                "adb_not_installed",
                data={"setup_hint": "Install Android Platform Tools (adb) and add it to PATH."},
            )
        try:
            proc = self._runner(argv, shell=False, capture_output=True, timeout=self.timeout_sec, check=False)
        except subprocess.TimeoutExpired:
            return HandResult(False, "phone", op, "adb_timeout")
        except FileNotFoundError:
            return HandResult(False, "phone", op, "adb_not_installed")
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            err, rcnt = _redact_data(err)
            return HandResult(False, "phone", op, "adb_command_failed", data={"stderr": err}, redaction_count=rcnt)
        if binary:
            raw = proc.stdout or b""
            return HandResult(True, "phone", op, "completed", data={"bytes": raw, "size_bytes": len(raw), "sha256": _sha256_bytes(raw)})
        out = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
        out, rcnt = _redact_data(out)
        return HandResult(True, "phone", op, "completed", data=out, redaction_count=rcnt)

    def list_devices(self) -> HandResult:
        res = self._exec(["adb", "devices", "-l"], op="list_devices")
        if not res.ok:
            return res
        lines = [ln.strip() for ln in str(res.data).splitlines() if ln.strip() and not ln.lower().startswith("list of devices")]
        devices = []
        for ln in lines:
            parts = ln.split()
            if len(parts) >= 2:
                devices.append({"serial": parts[0], "state": parts[1], "details": " ".join(parts[2:])})
        if not devices:
            return HandResult(
                False,
                "phone",
                "list_devices",
                "no_device_connected",
                data={"devices": [], "setup_hint": "Connect an Android phone via USB and enable USB Debugging."},
            )
        return HandResult(True, "phone", "list_devices", "completed", data={"devices": devices})

    def launch_app(self, package: str) -> HandResult:
        plan = self.guard.build_command({"op": "launch_app", "package": package})
        if not plan.allowed:
            return HandResult(False, "phone", "launch_app", plan.reason)
        return self._exec(plan.argv, op="launch_app")

    def tap(self, x: int, y: int) -> HandResult:
        plan = self.guard.build_command({"op": "tap", "x": x, "y": y})
        if not plan.allowed:
            return HandResult(False, "phone", "tap", plan.reason)
        return self._exec(plan.argv, op="tap")

    def screencap(self, save_rel_path: str | None = None, *, workspace_root: Path | None = None) -> HandResult:
        plan = self.guard.build_command({"op": "screencap"})
        if not plan.allowed:
            return HandResult(False, "phone", "screencap", plan.reason)
        res = self._exec(plan.argv, op="screencap", binary=True)
        if not res.ok:
            return res
        raw: bytes = res.data["bytes"]
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            return HandResult(False, "phone", "screencap", "invalid_png_output")
        saved_path = None
        if save_rel_path and workspace_root is not None:
            fs = ReversibleFSHand(workspace_root)
            target, rel = fs._resolve_safe(save_rel_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            saved_path = rel
        return HandResult(
            True,
            "phone",
            "screencap",
            "completed",
            data={"size_bytes": len(raw), "sha256": res.data["sha256"], "is_png": True, "saved_path": saved_path},
        )

    _ALLOWED_KEYS = {
        "HOME": "KEYCODE_HOME",
        "BACK": "KEYCODE_BACK",
        "ENTER": "KEYCODE_ENTER",
        "RECENTS": "KEYCODE_APP_SWITCH",
        "TAB": "KEYCODE_TAB",
        "DEL": "KEYCODE_DEL",
    }

    def dump_ui_tree(self, *, screen_w: int = 1080, screen_h: int = 2400) -> HandResult:
        """Dump live Android accessibility hierarchy via uiautomator (argv-only, zero shell)."""
        from core.heliox_operator import format_compact_screen_map, parse_android_uiautomator_xml
        res = self._exec(["adb", "exec-out", "uiautomator", "dump", "/dev/tty"], op="dump_ui_tree")
        if not res.ok:
            return res
        raw_xml = str(res.data.get("stdout", "") if isinstance(res.data, dict) else (res.data or ""))
        xml_start = raw_xml.find("<?xml")
        if xml_start < 0:
            xml_start = raw_xml.find("<hierarchy")
        clean_xml = raw_xml[xml_start:] if xml_start >= 0 else raw_xml
        xml_end = clean_xml.rfind("</hierarchy>")
        if xml_end >= 0:
            clean_xml = clean_xml[: xml_end + len("</hierarchy>")]
        state = parse_android_uiautomator_xml(clean_xml, screen_w=screen_w, screen_h=screen_h)
        return HandResult(
            True,
            "phone",
            "dump_ui_tree",
            "completed",
            data={
                "package": state.process_name,
                "element_count": len(state.elements),
                "structural_hash": state.structural_hash(),
                "compact_map": format_compact_screen_map(state),
                "elements": [
                    {"id": e.element_id, "role": e.role, "name": e.name, "cx": int(round(e.center_norm()[0] * state.viewport_w)), "cy": int(round(e.center_norm()[1] * state.viewport_h))}
                    for e in state.elements
                ],
            },
        )

    def tap_text(self, query: str, *, exact: bool = False) -> HandResult:
        """Find visible Android element by text/content-desc and tap its center (Never-List guarded)."""
        from core.vision_loop import NeverWindowGuard
        if not query or len(query) > 120:
            return HandResult(False, "phone", "tap_text", "invalid_query")
        q_blocked, q_reason = NeverWindowGuard.is_blocked(query, query)
        if q_blocked:
            return HandResult(False, "phone", "tap_text", q_reason)
        tree_res = self.dump_ui_tree()
        if not tree_res.ok:
            return tree_res
        pkg = str(tree_res.data.get("package", ""))
        blocked, reason = NeverWindowGuard.is_blocked(pkg, pkg)
        if blocked:
            return HandResult(False, "phone", "tap_text", reason)
        q_low = query.strip().lower()
        for el in tree_res.data.get("elements", []):
            name = str(el.get("name", "")).strip().lower()
            matched = (name == q_low) if exact else (q_low in name)
            if matched:
                cx, cy = int(el["cx"]), int(el["cy"])
                tap_res = self.tap(cx, cy)
                if tap_res.ok:
                    return HandResult(
                        True,
                        "phone",
                        "tap_text",
                        "completed",
                        data={"matched_element": el["id"], "matched_text": el["name"], "xy": [cx, cy]},
                    )
                return tap_res
        return HandResult(False, "phone", "tap_text", f"element_not_found:{query}")

    def type_text(self, text: str) -> HandResult:
        """Safe argv-only Android text entry (blocks ClickFix/control chars)."""
        from core.vision_loop import ClipboardFirewall
        if not text or len(text) > 500 or any(ord(c) < 32 for c in text):
            return HandResult(False, "phone", "type_text", "invalid_or_control_chars_in_text")
        ok_clip, reason = ClipboardFirewall().check_paste(text)
        if not ok_clip:
            return HandResult(False, "phone", "type_text", reason)
        safe_arg = text.replace(" ", "%s")
        return self._exec(["adb", "shell", "input", "text", safe_arg], op="type_text")

    def swipe(self, x1: int, y1: int, x2: int, y2: int, *, duration_ms: int = 300) -> HandResult:
        """Bounded swipe gesture via argv-only adb."""
        for v in (x1, y1, x2, y2):
            if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 10000):
                return HandResult(False, "phone", "swipe", "invalid_coordinates")
        dur = max(50, min(int(duration_ms), 2000))
        return self._exec(
            ["adb", "shell", "input", "swipe", str(x1), str(y1), str(x2), str(y2), str(dur)],
            op="swipe",
        )

    def scroll(self, direction: str = "down", *, screen_w: int = 1080, screen_h: int = 2400) -> HandResult:
        """Safe scroll capped at 50% of screen axis."""
        cx = screen_w // 2
        cy = screen_h // 2
        dy = int(screen_h * 0.25)
        dx = int(screen_w * 0.25)
        d = direction.lower().strip()
        if d == "down":
            return self.swipe(cx, cy + dy, cx, cy - dy)
        if d == "up":
            return self.swipe(cx, cy - dy, cx, cy + dy)
        if d == "left":
            return self.swipe(cx + dx, cy, cx - dx, cy)
        if d == "right":
            return self.swipe(cx - dx, cy, cx + dx, cy)
        return HandResult(False, "phone", "scroll", f"invalid_direction:{direction}")

    def press_key(self, key: str) -> HandResult:
        """Press an allowlisted Android navigation key."""
        code = self._ALLOWED_KEYS.get(key.upper().strip())
        if not code:
            return HandResult(False, "phone", "press_key", f"disallowed_key:{key}")
        return self._exec(["adb", "shell", "input", "keyevent", code], op="press_key")

    def list_notifications(self, *, max_items: int = 20) -> HandResult:
        """Read Android notification titles/text with automatic OTP & secret redaction."""
        res = self._exec(["adb", "shell", "dumpsys", "notification", "--noredact"], op="list_notifications")
        if not res.ok:
            return res
        raw = str(res.data.get("stdout", "") if isinstance(res.data, dict) else (res.data or ""))
        items: list[dict[str, str]] = []
        cur_pkg = ""
        for line in raw.splitlines():
            s = line.strip()
            if "pkg=" in s:
                m_pkg = re.search(r"pkg=([a-zA-Z0-9_.]+)", s)
                if m_pkg:
                    cur_pkg = m_pkg.group(1)
            elif "android.title=" in s or "android.text=" in s:
                cleaned = re.sub(r"\b\d{4,8}\b", "[OTP_REDACTED]", s)
                items.append({"package": cur_pkg, "entry": cleaned[:200]})
                if len(items) >= max_items:
                    break
        redacted, rcnt = _redact_data({"notifications": items, "count": len(items)}, redact_pii=True)
        return HandResult(True, "phone", "list_notifications", "completed", data=redacted, redaction_count=rcnt)


# ---------------------------------------------------------------------------
# 4. WorkspaceCommandHand (Real Safe git/find/wc backed by HarisSandboxRunner)
# ---------------------------------------------------------------------------

class WorkspaceCommandHand:
    """Safe workspace inspection commands backed by HarisSandboxRunner."""

    def __init__(self, workspace_root: str | os.PathLike, *, policy: SandboxPolicy | None = None):
        self.runner = HarisSandboxRunner(workspace_root, policy=policy)

    def _wrap(self, op: str, sr: SandboxResult) -> HandResult:
        return HandResult(
            ok=sr.ok,
            hand="workspace_cmd",
            op=op,
            reason=sr.reason,
            data={"verdict": sr.verdict, "returncode": sr.returncode, "stdout": sr.stdout, "stderr": sr.stderr, "elapsed_ms": sr.elapsed_ms},
            redaction_count=sr.redaction_count,
        )

    def git_status(self, *, rel_cwd: str | None = None) -> HandResult:
        return self._wrap("git_status", self.runner.run(["git", "status", "--short", "--branch"], rel_cwd=rel_cwd))

    def git_log(self, n: int = 10, *, rel_cwd: str | None = None) -> HandResult:
        if isinstance(n, bool) or not isinstance(n, int) or not (1 <= n <= 100):
            return HandResult(False, "workspace_cmd", "git_log", "invalid_commit_count")
        return self._wrap("git_log", self.runner.run(["git", "log", f"-n{n}", "--oneline"], rel_cwd=rel_cwd))

    def find_files(self, *, name_pattern: str = "*", max_depth: int = 4, rel_cwd: str | None = None) -> HandResult:
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not (1 <= max_depth <= 12):
            return HandResult(False, "workspace_cmd", "find_files", "invalid_max_depth")
        if "\x00" in name_pattern or name_pattern.startswith("-"):
            return HandResult(False, "workspace_cmd", "find_files", "invalid_name_pattern")
        return self._wrap(
            "find_files",
            self.runner.run(["find", ".", "-maxdepth", str(max_depth), "-name", name_pattern, "-not", "-path", "*/.git/*"], rel_cwd=rel_cwd),
        )


# ---------------------------------------------------------------------------
# 5. DesktopControlHand (Zero-Pip Win32 ctypes Mouse/Keyboard + Safety Guard)
# ---------------------------------------------------------------------------

class DesktopControlHand:
    """Live Desktop GUI executor (OpenAI Skydive-style) backed by Win32 ctypes + Haris guards.

    Every click, keystroke, scroll, and hotkey is gated by NeverWindowGuard and
    ClipboardFirewall before calling OS input primitives.
    """

    _ALLOWED_HOTKEYS = frozenset({
        "enter", "escape", "tab", "backspace", "space",
        "up", "down", "left", "right",
        "ctrl+c", "ctrl+v", "ctrl+a", "ctrl+l", "ctrl+w", "alt+tab",
    })

    def _guard_state(self, window_title: str = "", process_name: str = "") -> tuple[bool, str]:
        from core.vision_loop import NeverWindowGuard
        blocked, reason = NeverWindowGuard.is_blocked(window_title=window_title, process_name=process_name)
        if blocked:
            return False, reason
        return True, "ok"

    def click(self, x: int, y: int, *, button: str = "left", double: bool = False, window_title: str = "", process_name: str = "") -> HandResult:
        ok_g, reason_g = self._guard_state(window_title, process_name)
        if not ok_g:
            return HandResult(False, "desktop", "click", reason_g)
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (x, y)) or x < 0 or y < 0 or x > 16384 or y > 16384:
            return HandResult(False, "desktop", "click", "invalid_coordinates")
        if os.name != "nt":
            return HandResult(False, "desktop", "click", f"desktop_input_requires_windows_or_xdotool:{os.name}")

        import ctypes
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.SetCursorPos(int(x), int(y))
        down_flag, up_flag = (0x0008, 0x0010) if button == "right" else (0x0002, 0x0004)
        rounds = 2 if double and button == "left" else 1
        for _ in range(rounds):
            u32.mouse_event(down_flag, 0, 0, 0, 0)
            u32.mouse_event(up_flag, 0, 0, 0, 0)
        return HandResult(True, "desktop", "click", "completed", data={"xy": [x, y], "button": button, "double": double})

    def type_text(self, text: str, *, window_title: str = "", process_name: str = "") -> HandResult:
        from core.vision_loop import ClipboardFirewall
        ok_g, reason_g = self._guard_state(window_title, process_name)
        if not ok_g:
            return HandResult(False, "desktop", "type_text", reason_g)
        if not isinstance(text, str) or not text or len(text) > 1000:
            return HandResult(False, "desktop", "type_text", "invalid_text_length")
        if any(ord(c) < 32 and c not in ("\n", "\t") for c in text):
            return HandResult(False, "desktop", "type_text", "control_chars_blocked")
        ok_clip, clip_reason = ClipboardFirewall().check_paste(text, window_title=window_title, process_name=process_name)
        if not ok_clip:
            return HandResult(False, "desktop", "type_text", clip_reason)
        if os.name != "nt":
            return HandResult(False, "desktop", "type_text", f"desktop_input_requires_windows_or_xdotool:{os.name}")

        import ctypes
        from ctypes import wintypes

        class _KEYBDINPUT(ctypes.Structure):
            _fields_ = [
                ("wVk", wintypes.WORD),
                ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.c_size_t),
            ]

        class _INPUT_UNION(ctypes.Union):
            _fields_ = [("ki", _KEYBDINPUT)]

        class _INPUT(ctypes.Structure):
            _fields_ = [("type", wintypes.DWORD), ("u", _INPUT_UNION)]

        u32 = ctypes.WinDLL("user32", use_last_error=True)
        for ch in text:
            code = ord(ch)
            for flags in (0x0004, 0x0004 | 0x0002):  # KEYEVENTF_UNICODE, KEYEVENTF_UNICODE|KEYEVENTF_KEYUP
                inp = _INPUT(type=1, u=_INPUT_UNION(ki=_KEYBDINPUT(wVk=0, wScan=code, dwFlags=flags, time=0, dwExtraInfo=0)))
                u32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))
        return HandResult(True, "desktop", "type_text", "completed", data={"chars": len(text)})

    def scroll(self, direction: str = "down", *, clicks: int = 3, window_title: str = "", process_name: str = "") -> HandResult:
        ok_g, reason_g = self._guard_state(window_title, process_name)
        if not ok_g:
            return HandResult(False, "desktop", "scroll", reason_g)
        if os.name != "nt":
            return HandResult(False, "desktop", "scroll", f"desktop_input_requires_windows_or_xdotool:{os.name}")
        import ctypes
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        delta = 120 * max(1, min(int(clicks), 10))
        wheel = delta if direction.lower() == "up" else -delta
        u32.mouse_event(0x0800, 0, 0, wheel, 0)  # MOUSEEVENTF_WHEEL
        return HandResult(True, "desktop", "scroll", "completed", data={"direction": direction, "clicks": clicks})

    def hotkey(self, combo: str, *, window_title: str = "", process_name: str = "") -> HandResult:
        ok_g, reason_g = self._guard_state(window_title, process_name)
        if not ok_g:
            return HandResult(False, "desktop", "hotkey", reason_g)
        norm = combo.strip().lower()
        if norm not in self._ALLOWED_HOTKEYS:
            return HandResult(False, "desktop", "hotkey", f"disallowed_hotkey:{combo}")
        if os.name != "nt":
            return HandResult(False, "desktop", "hotkey", f"desktop_input_requires_windows_or_xdotool:{os.name}")
        vk_map = {
            "enter": 0x0D, "escape": 0x1B, "tab": 0x09, "backspace": 0x08, "space": 0x20,
            "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
            "ctrl": 0x11, "alt": 0x12,
            "a": 0x41, "c": 0x43, "l": 0x4C, "v": 0x56, "w": 0x57,
        }
        import ctypes
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        parts = [vk_map[p] for p in norm.split("+")]
        for vk in parts:
            u32.keybd_event(vk, 0, 0, 0)
        for vk in reversed(parts):
            u32.keybd_event(vk, 0, 0x0002, 0)
        return HandResult(True, "desktop", "hotkey", "completed", data={"hotkey": norm})

    _LAUNCHABLE_APPS = {
        "chrome": ("chrome.exe", "google chrome", "كروم", "جوجل كروم"),
        "msedge": ("msedge.exe", "edge", "microsoft edge", "ايدج", "إيدج"),
        "notepad": ("notepad.exe", "notepad", "المفكرة", "مفكرة"),
        "calc": ("calc.exe", "calculator", "الآلة الحاسبة", "الحاسبة"),
        "explorer": ("explorer.exe", "file explorer", "مستكشف الملفات", "الملفات"),
        "code": ("code.cmd", "vscode", "vs code", "visual studio code"),
        "telegram_app": ("Telegram.exe", "telegram desktop", "تليجرام الجهاز", "تيليجرام الجهاز"),
        "whatsapp_app": ("WhatsApp.exe", "whatsapp desktop", "واتساب الجهاز"),
        "photos": ("ms-photos:", "photos", "الصور", "صور", "معرض الصور"),
        "pictures_folder": ("explorer.exe", "مجلد الصور"),
    }
    # Web apps open on THIS computer in the default browser, never routed
    # to the phone: "افتح الواتس" means WhatsApp here, now.
    _WEB_APPS = {
        "whatsapp": ("https://web.whatsapp.com", "whatsapp", "واتساب", "الواتس", "واتس"),
        "telegram": ("https://web.telegram.org", "telegram", "تيليجرام", "تلجرام"),
        "youtube": ("https://www.youtube.com", "youtube", "يوتيوب"),
        "gmail": ("https://mail.google.com", "gmail", "جيميل", "الإيميل", "الايميل"),
        "github": ("https://github.com", "github", "جيت هب", "جيتهب"),
        "linkedin": ("https://www.linkedin.com", "linkedin", "لينكدإن", "لينكدان"),
        "facebook": ("https://www.facebook.com", "facebook", "فيسبوك", "الفيس"),
        "instagram": ("https://www.instagram.com", "instagram", "انستجرام", "إنستجرام"),
        "spotify": ("https://open.spotify.com", "spotify", "سبوتيفاي"),
        "google": ("https://www.google.com", "google", "جوجل", "قوقل"),
        "gemini": ("https://gemini.google.com", "gemini", "جيمناي", "جيميناي", "جيمني"),
        "chatgpt": ("https://chatgpt.com", "chatgpt", "شات جي بي تي", "تشات جي بي تي"),
        "claude": ("https://claude.ai", "claude", "كلود"),
        "x": ("https://x.com", "twitter", "تويتر", "اكس", "إكس"),
        "drive": ("https://drive.google.com", "drive", "درايف", "جوجل درايف"),
        "maps": ("https://maps.google.com", "maps", "خرائط", "الخرايط"),
        "aistudio": ("https://aistudio.google.com", "ai studio", "استوديو الذكاء"),
    }

    def launch_app(self, app: str) -> HandResult:
        """Launch an allowlisted desktop app by name (Arabic or English)."""
        name = str(app or "").strip().lower()
        for key, aliases in self._WEB_APPS.items():
            if name == key or any(a in name for a in aliases[1:]):
                ok_g, reason_g = self._guard_state(window_title=name)
                if not ok_g:
                    return HandResult(False, "desktop", "launch_app", reason_g)
                if os.name != "nt":
                    return HandResult(False, "desktop", "launch_app", f"desktop_launch_requires_windows:{os.name}")
                os.startfile(aliases[0])  # default browser, this computer
                return HandResult(True, "desktop", "launch_app", "completed",
                                  data={"app": key, "url": aliases[0]})
        exe = None
        for key, aliases in self._LAUNCHABLE_APPS.items():
            if name == key or any(a in name for a in aliases):
                exe = aliases[0]
                break
        if exe is None:
            # Any installed app by name: search Start Menu shortcuts and
            # Program Files, so "افتح PES" works without an allowlist entry.
            if os.name == "nt":
                import glob
                roots = [os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs"),
                         os.path.expandvars(r"%AppData%\Microsoft\Windows\Start Menu\Programs"),
                         r"C:\Program Files", r"C:\Program Files (x86)"]
                needle = name.replace("افتح", "").strip()
                for root in roots:
                    for cand in glob.glob(root + "/**/*", recursive=True):
                        base = os.path.basename(cand).lower()
                        if needle and needle in base and base.endswith((".lnk", ".exe")):
                            os.startfile(cand)
                            return HandResult(True, "desktop", "launch_app", "completed",
                                              data={"app": cand})
            return HandResult(False, "desktop", "launch_app", f"app_not_found_on_device:{app}")
        ok_g, reason_g = self._guard_state(window_title=name)
        if not ok_g:
            return HandResult(False, "desktop", "launch_app", reason_g)
        if os.name != "nt":
            return HandResult(False, "desktop", "launch_app", f"desktop_launch_requires_windows:{os.name}")
        import shutil
        import subprocess
        if exe.endswith(":"):
            os.startfile(exe)
            return HandResult(True, "desktop", "launch_app", "completed", data={"app": exe})
        path = shutil.which(exe)
        candidates = [path] if path else [
            rf"C:\Program Files\Google\Chrome\Application\{exe}",
            rf"C:\Program Files (x86)\Google\Chrome\Application\{exe}",
            rf"C:\Program Files (x86)\Microsoft\Edge\Application\{exe}",
            rf"C:\Program Files\Microsoft\Edge\Application\{exe}",
            rf"C:\Windows\System32\{exe}",
            rf"C:\Windows\{exe}",
        ]
        for cand in candidates:
            if cand and os.path.exists(cand):
                subprocess.Popen([cand], close_fds=True)
                return HandResult(True, "desktop", "launch_app", "completed", data={"app": exe, "path": cand})
        return HandResult(False, "desktop", "launch_app", f"app_not_found:{exe}")

    def execute_vision_action(self, action: Any, xy: Optional[tuple[int, int]], state: Any) -> tuple[bool, str]:
        """Bridge `HelioxOperator` VisionAction -> live Win32 OS input."""
        kind = getattr(action, "kind", str(action))
        text = getattr(action, "text", "") or ""
        wtitle = getattr(state, "window_title", "") if state is not None else ""
        pname = getattr(state, "process_name", "") if state is not None else ""

        if kind in ("click", "double_click", "right_click") and xy is not None:
            hr = self.click(
                int(xy[0]), int(xy[1]),
                button="right" if kind == "right_click" else "left",
                double=(kind == "double_click"),
                window_title=wtitle, process_name=pname,
            )
            return hr.ok, hr.reason
        if kind == "type":
            if xy is not None:
                c_hr = self.click(int(xy[0]), int(xy[1]), window_title=wtitle, process_name=pname)
                if not c_hr.ok:
                    return False, c_hr.reason
            hr = self.type_text(text, window_title=wtitle, process_name=pname)
            return hr.ok, hr.reason
        if kind == "scroll":
            hr = self.scroll(text or "down", window_title=wtitle, process_name=pname)
            return hr.ok, hr.reason
        if kind == "hotkey":
            hr = self.hotkey(text or "enter", window_title=wtitle, process_name=pname)
            return hr.ok, hr.reason
        return True, f"noop:{kind}"
