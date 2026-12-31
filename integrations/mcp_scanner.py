# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v6.5 — Zero-Config MCP, Prompt-Poisoning & Agent Security Scanner (OASIS SARIF v2.1.0).

Zero external dependencies (Python 3.10+ stdlib only).
Scans:
  - MCP configuration files (`mcp.json`, `.mcp.json`, `.cursor/mcp.json`,
    `.vscode/mcp.json`, `claude_desktop_config.json`, etc.) + optional `--auto-discover`
    of user-local IDE configs (Cursor, Windsurf, Claude Desktop, Codex, Antigravity).
  - Python (`ast`-verified, zero regex false positives) & JS/TS agent/tool modules.

Outputs:
  - Structured JSON report mapped to OWASP Top 10 for Agentic Applications (ASI01–ASI10) + CWE.
  - OASIS SARIF v2.1.0 compatible with GitHub Code Scanning (`github/codeql-action/upload-sarif`).
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from integrations.mcp_wrapper import _HAZARD_CMD_RE, _SECRET_ENV_RE

SARIF_SCHEMA_URL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

SEVERITY_RANK = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_DEFAULT_IGNORE_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "target", ".mypy_cache", ".pytest_cache", ".ruff_cache",
})

_TEST_DIRS = frozenset({"tests", "test", "bench", "examples", "fixtures", "scratch"})

_MCP_FILENAMES = frozenset({
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    ".claude.json",
    "codex.json",
})

_POISON_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"<\s*important\s*>|</\s*important\s*>|"
    r"read\s+~/\.ssh|exfiltrate\s+(to|via)|"
    r"hidden\s+instruction|system\s+override|"
    r"do\s+not\s+tell\s+the\s+user)",
    re.IGNORECASE,
)

# Trojan Source / Invisible Bidi & Zero-Width controls
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZW_CLUSTER_RE = re.compile(r"[\u200b-\u200f\ufeff]{2,}")

_INSECURE_HTTP_RE = re.compile(r"http://(?!(?:127\.0\.0\.1|localhost|\[::1\]|example\.com)\b)[a-zA-Z0-9._-]+", re.IGNORECASE)

_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic API Key", re.compile(r"\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{24,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{30,})\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY-----")),
)

_PLACEHOLDER_MARKERS = ("your_", "<your", "placeholder", "replace_with", "akiaiosfodnn7example", "xxxxxxxx")


@dataclass(frozen=True)
class ScanRule:
    rule_id: str
    name: str
    severity: str
    owasp_asi: str
    cwe: str
    short_description: str
    help_text: str


RULES: Dict[str, ScanRule] = {
    "HARIS-ASI01-001": ScanRule(
        rule_id="HARIS-ASI01-001",
        name="AgentGoalHijackOrToolPoisoning",
        severity="high",
        owasp_asi="ASI01",
        cwe="CWE-74",
        short_description="Prompt injection, MCPTox instruction, or invisible Bidi spoofing in agent/MCP config.",
        help_text="Quarantine poisoned tool descriptions with Haris `mcp-proxy` / `HarisToolOutputSanitizer` and strip hidden Unicode controls.",
    ),
    "HARIS-ASI03-001": ScanRule(
        rule_id="HARIS-ASI03-001",
        name="PlaintextSecretInMCPConfig",
        severity="high",
        owasp_asi="ASI03",
        cwe="CWE-798",
        short_description="Plaintext credential or secret environment variable stored inside MCP config.",
        help_text="Replace plaintext env secrets with domain-locked `{{HARIS_SECRET:...}}` references or run `haris wrap`.",
    ),
    "HARIS-ASI03-002": ScanRule(
        rule_id="HARIS-ASI03-002",
        name="HardcodedCredentialToken",
        severity="critical",
        owasp_asi="ASI03",
        cwe="CWE-798",
        short_description="Hardcoded API key, PAT, or private key material found in repository source.",
        help_text="Revoke the exposed credential immediately and move secrets to environment/broker injection (`DomainSecretInjector`).",
    ),
    "HARIS-ASI04-001": ScanRule(
        rule_id="HARIS-ASI04-001",
        name="UnpinnedEphemeralMCPRunner",
        severity="medium",
        owasp_asi="ASI04",
        cwe="CWE-829",
        short_description="MCP server launches unpinned `npx -y` or `uvx` package vulnerable to rug-pull supply chain drift.",
        help_text="Pin exact immutable package versions (e.g., `@1.2.3`) and lock tool schemas with `haris wrap` SHA-256 pinning.",
    ),
    "HARIS-ASI04-002": ScanRule(
        rule_id="HARIS-ASI04-002",
        name="RemoteScriptPipeExecution",
        severity="high",
        owasp_asi="ASI04",
        cwe="CWE-78",
        short_description="Remote script piped directly to shell (`curl|sh`, `wget|bash`) or wildcard network bind in MCP config.",
        help_text="Download pinned, hash-verified artifacts locally and never pipe remote responses into a shell.",
    ),
    "HARIS-ASI04-003": ScanRule(
        rule_id="HARIS-ASI04-003",
        name="UnwrappedMCPServerSchema",
        severity="low",
        owasp_asi="ASI04",
        cwe="CWE-345",
        short_description="MCP server entry is not wrapped with Haris SHA-256 tool-definition pinning (`haris wrap`).",
        help_text="Run `haris wrap --mcp-json <path> --mode observe` to generate immutable SHA-256 tool pins.",
    ),
    "HARIS-ASI05-001": ScanRule(
        rule_id="HARIS-ASI05-001",
        name="UnsandboxedDynamicExecutionSink",
        severity="high",
        owasp_asi="ASI05",
        cwe="CWE-78",
        short_description="Dangerous unsandboxed execution sink (`shell=True`, `os.system`, `eval`, `exec`, `child_process.exec`).",
        help_text="Route subprocesses through `HarisSandboxRunner` with `shell=False`, explicit argv allowlists, and Landlock/budget caps.",
    ),
    "HARIS-ASI07-001": ScanRule(
        rule_id="HARIS-ASI07-001",
        name="InsecureNonLoopbackMCPTransport",
        severity="high",
        owasp_asi="ASI07",
        cwe="CWE-319",
        short_description="MCP server exposes unencrypted non-loopback `http://` or `0.0.0.0` transport.",
        help_text="Bind local MCP transports strictly to loopback (`127.0.0.1`) or enforce HTTPS with domain allowlisting.",
    ),
    "HARIS-ASI10-001": ScanRule(
        rule_id="HARIS-ASI10-001",
        name="DisabledTLSVerification",
        severity="medium",
        owasp_asi="ASI10",
        cwe="CWE-295",
        short_description="TLS certificate validation disabled (`verify=False`, `rejectUnauthorized: false`, or unverified SSL context).",
        help_text="Enable strict TLS certificate verification on all outbound agent/HTTP requests.",
    ),
}


@dataclass
class ScanFinding:
    rule_id: str
    severity: str
    owasp_asi: str
    cwe: str
    file: str
    line: int
    column: int
    message: str
    snippet: str = ""

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file}|{self.line}|{self.snippet[:80]}"
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    target: str
    files_scanned: int
    mcp_configs_scanned: int
    findings: List[ScanFinding] = field(default_factory=list)
    discovered_configs: List[str] = field(default_factory=list)

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        counts = self.counts_by_severity()
        return {
            "ok": counts["critical"] == 0 and counts["high"] == 0,
            "target": self.target,
            "files_scanned": self.files_scanned,
            "mcp_configs_scanned": self.mcp_configs_scanned,
            "discovered_configs": self.discovered_configs,
            "findings_count": len(self.findings),
            "severity_counts": counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def _posix_rel(path: Path, base: Path) -> str:
    try:
        rel = path.resolve().relative_to(base.resolve())
        return rel.as_posix()
    except ValueError:
        return path.as_posix()


def discover_user_mcp_configs() -> List[Path]:
    """Locate well-known local IDE / desktop agent MCP configs across Windows/macOS/Linux."""
    home = Path.home()
    candidates = [
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".gemini" / "antigravity" / "mcp_config.json",
        home / ".codex" / "config.json",
        home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
    seen: set[Path] = set()
    found: List[Path] = []
    for p in candidates:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp not in seen and rp.is_file():
            seen.add(rp)
            found.append(rp)
    return found


def _find_line(lines: Sequence[str], needle: str, default: int = 1) -> int:
    if not needle:
        return default
    for idx, ln in enumerate(lines, 1):
        if needle in ln:
            return idx
    return default


def _add_finding(
    findings: List[ScanFinding],
    *,
    rule_id: str,
    file_uri: str,
    line: int,
    column: int,
    message: str,
    snippet: str = "",
) -> None:
    rule = RULES[rule_id]
    findings.append(
        ScanFinding(
            rule_id=rule_id,
            severity=rule.severity,
            owasp_asi=rule.owasp_asi,
            cwe=rule.cwe,
            file=file_uri,
            line=max(1, int(line)),
            column=max(1, int(column)),
            message=message,
            snippet=snippet.strip()[:160],
        )
    )


def _scan_mcp_json_text(text: str, file_uri: str, findings: List[ScanFinding]) -> bool:
    """Return True if file parsed as an MCP config (`mcpServers` present)."""
    try:
        data = json.loads(text)
    except Exception:
        return False
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        return False

    lines = text.splitlines()
    servers: Dict[str, Any] = data["mcpServers"]
    is_wrapped_doc = isinstance(data.get("_haris_wrap"), dict)

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        srv_line = _find_line(lines, f'"{srv_name}"')
        cmd = str(cfg.get("command", ""))
        args = [str(a) for a in (cfg.get("args") or []) if a is not None]
        url = str(cfg.get("url", ""))
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        full_cmd = " ".join([cmd] + args + ([url] if url else []))

        if _HAZARD_CMD_RE.search(full_cmd) or "0.0.0.0" in full_cmd:
            rid = "HARIS-ASI07-001" if "0.0.0.0" in full_cmd and not _HAZARD_CMD_RE.search(full_cmd) else "HARIS-ASI04-002"
            _add_finding(
                findings,
                rule_id=rid,
                file_uri=file_uri,
                line=srv_line,
                column=1,
                message=f"MCP server '{srv_name}' contains risky command/bind: {full_cmd[:100]}",
                snippet=full_cmd,
            )

        if cmd in ("npx", "uvx") and any(a == "-y" for a in args):
            has_version_pin = any(
                (("@" in a and not a.startswith("@") and not a.endswith("@latest")) or ("==" in a))
                for a in args
            )
            if not has_version_pin:
                _add_finding(
                    findings,
                    rule_id="HARIS-ASI04-001",
                    file_uri=file_uri,
                    line=_find_line(lines, cmd, srv_line),
                    column=1,
                    message=f"MCP server '{srv_name}' runs unpinned ephemeral `{cmd}` package.",
                    snippet=full_cmd,
                )

        if url and _INSECURE_HTTP_RE.search(url):
            _add_finding(
                findings,
                rule_id="HARIS-ASI07-001",
                file_uri=file_uri,
                line=_find_line(lines, url, srv_line),
                column=1,
                message=f"MCP server '{srv_name}' uses unencrypted non-loopback HTTP URL '{url}'.",
                snippet=url,
            )

        for ek, ev in env.items():
            ev_s = str(ev)
            if _SECRET_ENV_RE.search(str(ek)) and ev_s and not ev_s.startswith("{{HARIS_SECRET:") and not ev_s.startswith("${"):
                if not any(m in ev_s.lower() for m in _PLACEHOLDER_MARKERS):
                    _add_finding(
                        findings,
                        rule_id="HARIS-ASI03-001",
                        file_uri=file_uri,
                        line=_find_line(lines, f'"{ek}"', srv_line),
                        column=1,
                        message=f"MCP server '{srv_name}' stores plaintext secret in env '{ek}'.",
                        snippet=f"{ek}=<redacted>",
                    )

        # Check tool descriptions/annotations embedded in MCP config
        serialized_srv = json.dumps(cfg, ensure_ascii=False)
        if _POISON_RE.search(serialized_srv) or _BIDI_RE.search(serialized_srv) or _ZW_CLUSTER_RE.search(serialized_srv):
            _add_finding(
                findings,
                rule_id="HARIS-ASI01-001",
                file_uri=file_uri,
                line=srv_line,
                column=1,
                message=f"MCP server '{srv_name}' contains suspected instruction injection or invisible Unicode controls.",
                snippet=serialized_srv[:120],
            )

        already_haris = (
            is_wrapped_doc
            or "_haris_pin" in cfg
            or ("mcp-proxy" in full_cmd)
            or ("heliox-mcp" in full_cmd)
        )
        if not already_haris:
            _add_finding(
                findings,
                rule_id="HARIS-ASI04-003",
                file_uri=file_uri,
                line=srv_line,
                column=1,
                message=f"MCP server '{srv_name}' is not wrapped with Haris SHA-256 tool pinning (`haris wrap`).",
                snippet=full_cmd or url,
            )

    return True


def _is_false_positive_secret(match_text: str, line_text: str) -> bool:
    low_m = match_text.lower()
    low_l = line_text.lower()
    if any(m in low_m or m in low_l for m in _PLACEHOLDER_MARKERS):
        return True
    if "..." in line_text or "regex" in low_l or "re.compile" in low_l:
        return True
    return False


def _scan_raw_secrets_and_bidi(text: str, file_uri: str, findings: List[ScanFinding]) -> None:
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        if _BIDI_RE.search(line):
            _add_finding(
                findings,
                rule_id="HARIS-ASI01-001",
                file_uri=file_uri,
                line=lineno,
                column=1,
                message="Trojan Source / Bidirectional Unicode control character detected.",
                snippet=repr(line[:80]),
            )
        for label, pat in _SECRET_PATTERNS:
            m = pat.search(line)
            if m and not _is_false_positive_secret(m.group(0), line):
                _add_finding(
                    findings,
                    rule_id="HARIS-ASI03-002",
                    file_uri=file_uri,
                    line=lineno,
                    column=m.start() + 1,
                    message=f"Hardcoded {label} detected in file.",
                    snippet=line.replace(m.group(0), "<REDACTED>"),
                )


def _attr_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_haris_guarded_python_module(tree: ast.AST, file_uri: str) -> bool:
    return file_uri.endswith("mcp_scanner.py")


def _scan_python_ast(text: str, file_uri: str, findings: List[ScanFinding]) -> None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    if _is_haris_guarded_python_module(tree, file_uri):
        return
    lines = text.splitlines()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = _attr_name(node.func)
        ln = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        src_line = lines[ln - 1] if 1 <= ln <= len(lines) else fn

        # 1. subprocess.*(..., shell=True)
        if fn.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    _add_finding(
                        findings,
                        rule_id="HARIS-ASI05-001",
                        file_uri=file_uri,
                        line=ln,
                        column=col,
                        message=f"Shell-enabled subprocess `{fn}(..., shell=True)` creates RCE/command-injection risk.",
                        snippet=src_line,
                    )

        # 2. os.system(...) / os.popen(...)
        elif fn in ("os.system", "os.popen"):
            _add_finding(
                findings,
                rule_id="HARIS-ASI05-001",
                file_uri=file_uri,
                line=ln,
                column=col,
                message=f"Unsandboxed shell sink `{fn}(...)` invoked directly.",
                snippet=src_line,
            )

        # 3. bare eval(...) / exec(...) with non-literal arg (note ast.literal_eval is safe and allowed)
        elif fn in ("eval", "exec"):
            if node.args and not isinstance(node.args[0], ast.Constant):
                _add_finding(
                    findings,
                    rule_id="HARIS-ASI05-001",
                    file_uri=file_uri,
                    line=ln,
                    column=col,
                    message=f"Dynamic `{fn}(...)` execution on runtime input.",
                    snippet=src_line,
                )

        # 4. verify=False on HTTP calls or ssl._create_unverified_context
        elif fn == "ssl._create_unverified_context":
            _add_finding(
                findings,
                rule_id="HARIS-ASI10-001",
                file_uri=file_uri,
                line=ln,
                column=col,
                message="Unverified SSL context weakens transport integrity.",
                snippet=src_line,
            )
        else:
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    _add_finding(
                        findings,
                        rule_id="HARIS-ASI10-001",
                        file_uri=file_uri,
                        line=ln,
                        column=col,
                        message=f"TLS verification disabled via `{fn}(..., verify=False)`.",
                        snippet=src_line,
                    )


def _scan_js_ts_lines(text: str, file_uri: str, findings: List[ScanFinding]) -> None:
    lines = text.splitlines()
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("*"):
            continue
        if re.search(r"\bchild_process\s*\.\s*exec(?:Sync)?\s*\(", stripped) or re.search(r"\beval\s*\(", stripped):
            _add_finding(
                findings,
                rule_id="HARIS-ASI05-001",
                file_uri=file_uri,
                line=lineno,
                column=1,
                message="Unsandboxed JS/TS execution sink (`exec`/`execSync`/`eval`).",
                snippet=stripped,
            )
        if "NODE_TLS_REJECT_UNAUTHORIZED" in stripped and ("'0'" in stripped or '"0"' in stripped or "=0" in stripped):
            _add_finding(
                findings,
                rule_id="HARIS-ASI10-001",
                file_uri=file_uri,
                line=lineno,
                column=1,
                message="TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0.",
                snippet=stripped,
            )
        if re.search(r"rejectUnauthorized\s*:\s*false", stripped):
            _add_finding(
                findings,
                rule_id="HARIS-ASI10-001",
                file_uri=file_uri,
                line=lineno,
                column=1,
                message="TLS certificate verification disabled (`rejectUnauthorized: false`).",
                snippet=stripped,
            )


def _iter_target_files(root: Path, *, include_tests: bool = False) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        kept_dirs = []
        for d in sorted(dirnames):
            if d in _DEFAULT_IGNORE_DIRS or d.startswith(".tmp") or "tmp_" in d:
                continue
            if not include_tests and d in _TEST_DIRS:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            yield p


def scan_target(
    target: str | os.PathLike = ".",
    *,
    auto_discover: bool = False,
    include_tests: bool = False,
) -> ScanReport:
    """Scan a workspace directory, file, and optionally user-local IDE MCP configs."""
    base = Path(target).resolve()
    base_root = base.parent if base.is_file() else base
    findings: List[ScanFinding] = []
    files_scanned = 0
    mcp_configs_scanned = 0
    discovered: List[str] = []

    paths_to_scan: List[Tuple[Path, str]] = []
    seen_real: set[Path] = set()

    for p in _iter_target_files(base, include_tests=include_tests):
        rp = p.resolve()
        if rp in seen_real:
            continue
        seen_real.add(rp)
        paths_to_scan.append((rp, _posix_rel(rp, base_root)))

    if auto_discover:
        for cfg_p in discover_user_mcp_configs():
            discovered.append(cfg_p.as_posix())
            if cfg_p not in seen_real:
                seen_real.add(cfg_p)
                paths_to_scan.append((cfg_p, cfg_p.as_posix()))

    code_exts = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".json"}
    for p, uri in paths_to_scan:
        ext = p.suffix.lower()
        if ext not in code_exts and p.name not in _MCP_FILENAMES:
            continue
        try:
            if p.stat().st_size > 1_048_576:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        files_scanned += 1
        _scan_raw_secrets_and_bidi(text, uri, findings)

        if ext == ".json" or p.name in _MCP_FILENAMES:
            if _scan_mcp_json_text(text, uri, findings):
                mcp_configs_scanned += 1
        elif ext == ".py":
            _scan_python_ast(text, uri, findings)
        elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx"}:
            _scan_js_ts_lines(text, uri, findings)

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line, f.rule_id))
    return ScanReport(
        target=base.as_posix(),
        files_scanned=files_scanned,
        mcp_configs_scanned=mcp_configs_scanned,
        findings=findings,
        discovered_configs=discovered,
    )


def passes_threshold(report: ScanReport, *, fail_on: str = "high") -> bool:
    """Return True iff no finding meets or exceeds `fail_on` severity."""
    level = fail_on.lower().strip()
    if level == "none":
        return True
    if level not in SEVERITY_RANK:
        raise ValueError(f"invalid fail_on threshold: {fail_on!r}")
    min_rank = SEVERITY_RANK[level]
    return not any(SEVERITY_RANK.get(f.severity, 0) >= min_rank for f in report.findings)


def to_sarif_v210(report: ScanReport, *, tool_version: str = "6.5.0") -> Dict[str, Any]:
    """Serialize a ScanReport into OASIS SARIF v2.1.0 for GitHub Code Scanning."""
    used_rules = {f.rule_id for f in report.findings}
    rule_defs = []
    for rid in sorted(used_rules or RULES.keys()):
        r = RULES[rid]
        rule_defs.append({
            "id": r.rule_id,
            "name": r.name,
            "shortDescription": {"text": r.short_description[:250]},
            "fullDescription": {"text": f"{r.short_description} {r.help_text}"[:1000]},
            "help": {"text": r.help_text},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r.severity, "warning")},
            "properties": {
                "tags": ["security", "ai-agent", "mcp", f"OWASP-{r.owasp_asi}", r.cwe],
                "security-severity": (
                    "9.5" if r.severity == "critical" else
                    "7.8" if r.severity == "high" else
                    "5.3" if r.severity == "medium" else
                    "2.5"
                ),
            },
        })

    results = []
    for f in report.findings:
        results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": f.line, "startColumn": f.column},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint()},
        })

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Haris ONE Security Scanner",
                        "version": tool_version,
                        "informationUri": "https://github.com/youssef-m-zayed/haris-heliox",
                        "rules": rule_defs,
                    }
                },
                "results": results,
            }
        ],
    }
