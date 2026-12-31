# SPDX-FileCopyrightText: 2026 Youssef Zayed
# SPDX-License-Identifier: MIT
"""Haris ONE v6.2 — Pure-Stdlib AST & Multi-Language Structural Repo Mapper (`core/repo_map.py`).

Inspired by Aider's Tree-sitter RepoMap, implemented in 100% pure Python stdlib:
- Parses Python files cleanly via `ast` (classes, methods, functions, signatures, imports).
- Extracts Rust, TypeScript/JavaScript, and Go symbols via deterministic patterns.
- Computes cross-file reference centrality scores so the most architecturally important
  files & symbols rank highest inside a strict token budget.
- Blocks symlink escapes and respects standard ignored directories.
"""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core.reversible import _is_within

DEFAULT_IGNORE_DIRS = frozenset({
    ".git", "__pycache__", ".venv", "venv", "node_modules", ".next",
    "dist", "build", "target", ".pytest_cache", ".mypy_cache",
})

_TS_SYMBOL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(function|class|interface|type|const)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_RUST_SYMBOL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_GO_SYMBOL_RE = re.compile(
    r"^\s*(?:func(?:\s*\([^)]+\))?\s+|type\s+)([A-Za-z_][A-Za-z0-9_]*)"
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b")


@dataclass
class SymbolDef:
    name: str
    kind: str  # "class" | "function" | "method" | "struct" | "trait" | "interface"
    line: int
    signature: str = ""


@dataclass
class FileSummary:
    rel_path: str
    language: str
    lines: int
    symbols: List[SymbolDef] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    rank_score: float = 0.0


def _parse_python_file(path: Path) -> Tuple[List[SymbolDef], List[str], int]:
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], [], 0
    lines = src.splitlines()
    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError:
        return [], [], len(lines)

    symbols: List[SymbolDef] = []
    imports: List[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
        elif isinstance(node, ast.ClassDef):
            bases = [ast.unparse(b) if hasattr(ast, "unparse") else "" for b in node.bases]
            base_str = f"({', '.join(b for b in bases if b)})" if any(bases) else ""
            symbols.append(SymbolDef(node.name, "class", node.lineno, f"class {node.name}{base_str}"))
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = [a.arg for a in sub.args.args[:5]]
                    sig = f"def {sub.name}({', '.join(args)})"
                    symbols.append(SymbolDef(f"{node.name}.{sub.name}", "method", sub.lineno, sig))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [a.arg for a in node.args.args[:6]]
            sig = f"def {node.name}({', '.join(args)})"
            symbols.append(SymbolDef(node.name, "function", node.lineno, sig))

    return symbols, imports, len(lines)


def _parse_regex_file(path: Path, lang: str) -> Tuple[List[SymbolDef], List[str], int]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [], [], 0
    symbols: List[SymbolDef] = []
    rx = _RUST_SYMBOL_RE if lang == "rust" else (_GO_SYMBOL_RE if lang == "go" else _TS_SYMBOL_RE)
    for idx, line in enumerate(lines, start=1):
        m = rx.match(line)
        if not m:
            continue
        if lang == "go":
            symbols.append(SymbolDef(m.group(1), "symbol", idx, line.strip()[:80]))
        else:
            symbols.append(SymbolDef(m.group(2), m.group(1), idx, line.strip()[:80]))
    return symbols, [], len(lines)


def build_repo_map(
    workspace_root: str | os.PathLike,
    *,
    max_tokens: int = 1500,
    max_files: int = 200,
    focus_terms: Sequence[str] = (),
    ignore_dirs: frozenset[str] = DEFAULT_IGNORE_DIRS,
) -> Dict[str, Any]:
    """Build a ranked, token-budgeted structural RepoMap of a workspace."""
    root = Path(workspace_root).resolve()
    if not root.is_dir():
        raise ValueError(f"workspace_root must be a directory: {root}")

    ext_lang = {
        ".py": "python",
        ".rs": "rust",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".js": "javascript",
        ".jsx": "javascript",
        ".go": "go",
    }

    parsed_files: List[FileSummary] = []
    raw_texts: Dict[str, str] = {}
    symbol_owners: Dict[str, List[str]] = {}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore_dirs and not d.startswith("."))
        dp = Path(dirpath)
        for fn in sorted(filenames):
            if fn.startswith("."):
                continue
            fp = dp / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            resolved = fp.resolve()
            if not _is_within(root, resolved):
                continue
            lang = ext_lang.get(fp.suffix.lower())
            if not lang:
                continue
            rel = str(fp.relative_to(root)).replace("\\", "/")
            if lang == "python":
                syms, imps, nlines = _parse_python_file(fp)
            else:
                syms, imps, nlines = _parse_regex_file(fp, lang)
            try:
                raw_texts[rel] = fp.read_text(encoding="utf-8", errors="ignore")[:100_000]
            except OSError:
                raw_texts[rel] = ""
            fs = FileSummary(rel_path=rel, language=lang, lines=nlines, symbols=syms, imports=imps)
            parsed_files.append(fs)
            for s in syms:
                short = s.name.split(".")[-1]
                if len(short) >= 3:
                    symbol_owners.setdefault(short, []).append(rel)
            if len(parsed_files) >= max_files:
                break
        if len(parsed_files) >= max_files:
            break

    # Cross-file reference centrality + optional focus term boost
    ref_counts: Dict[str, int] = {fs.rel_path: 0 for fs in parsed_files}
    for src_rel, text in raw_texts.items():
        idents = set(_IDENT_RE.findall(text))
        for sym_name, owners in symbol_owners.items():
            if sym_name in idents:
                for owner in owners:
                    if owner != src_rel:
                        ref_counts[owner] = ref_counts.get(owner, 0) + 1

    focus_low = [t.lower().strip() for t in focus_terms if t.strip()]
    for fs in parsed_files:
        base_score = 1.0 + len(fs.symbols) * 0.25 + ref_counts.get(fs.rel_path, 0) * 1.5
        if focus_low:
            hay = (fs.rel_path + " " + " ".join(s.name for s in fs.symbols)).lower()
            hits = sum(1 for ft in focus_low if ft in hay)
            base_score += hits * 4.0
        # Slight penalty for test files when ranking core architecture
        if "/tests/" in fs.rel_path or fs.rel_path.startswith("test_") or "/test_" in fs.rel_path:
            base_score *= 0.65
        fs.rank_score = round(base_score, 2)

    parsed_files.sort(key=lambda f: f.rank_score, reverse=True)

    # Render compact map within token budget (~4 chars/token)
    char_budget = max(400, int(max_tokens) * 4)
    lines_out: List[str] = []
    used_chars = 0
    included_files = 0

    for fs in parsed_files:
        header = f"{fs.rel_path} ({fs.language}, {fs.lines}L, rank={fs.rank_score})"
        sym_lines = [f"  - L{s.line}: {s.signature}" for s in fs.symbols[:18]]
        block = header + ("\n" + "\n".join(sym_lines) if sym_lines else "")
        if used_chars + len(block) + 1 > char_budget and included_files >= 3:
            break
        lines_out.append(block)
        used_chars += len(block) + 1
        included_files += 1

    rendered = "\n".join(lines_out)
    return {
        "total_files_indexed": len(parsed_files),
        "included_files": included_files,
        "estimated_tokens": max(1, len(rendered) // 4),
        "top_files": [
            {
                "path": fs.rel_path,
                "language": fs.language,
                "lines": fs.lines,
                "rank_score": fs.rank_score,
                "symbol_count": len(fs.symbols),
            }
            for fs in parsed_files[:20]
        ],
        "repo_map": rendered,
    }
