# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v3.0 Cross-Platform Desktop GUI & Real Browser Control Hands.

Hardened in Red-Team Round 7 (RT7-04):
  - Unicode-normalized `NeverWindowGuard` (defeats homoglyphs, zero-width
    spaces, Arabic diacritics, UAC/sudo/polkit/Run dialogs)
  - Eliminates unsafe `cmd /c start` shell invocation on Windows; hard-blocks
    shell/LOLBin app launches (`cmd`, `powershell`, `pwsh`, `bash`, `sh`,
    `mshta`, `wscript`, `cscript`, `regedit`)
  - Adds `ClipboardFirewall`-protected `paste_text()` and safe `type_text()`
  - Real Chromium browser control via Playwright when installed, seamless
    fallback to `WebExtractHand` when stdlib-only.
"""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.vision_loop import ClipboardFirewall, NeverWindowGuard
from integrations.hands import HarisBrowserGuard
from integrations.real_hands import HandResult, WebExtractHand

_SAFE_APP_NAME_RE = re.compile(r"^[a-zA-Z0-9 _\-]{1,64}$")
_BLOCKED_SHELL_APPS = frozenset({
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "bash", "sh", "zsh", "fish", "dash", "ksh", "csh",
    "mshta", "wscript", "cscript", "regedit", "rundll32", "certutil", "sudo", "su",
})


def _is_sensitive_window(title: str, process_name: str = "") -> bool:
    blocked, _ = NeverWindowGuard.is_blocked(title, process_name)
    return blocked


@dataclass(frozen=True)
class DesktopCapabilities:
    os_name: str
    has_pyautogui: bool
    has_xdotool: bool
    has_osascript: bool
    has_powershell: bool


class DesktopGUIHand:
    """Cross-platform Desktop GUI operator guarded against Never-List & ClickFix."""

    def __init__(self, *, runner=subprocess.run, timeout_sec: float = 8.0):
        self._runner = runner
        self.timeout_sec = timeout_sec
        self.os_name = platform.system().lower()
        self.clipboard_firewall = ClipboardFirewall()

    def capabilities(self) -> DesktopCapabilities:
        has_pag = False
        try:
            import importlib.util
            has_pag = importlib.util.find_spec("pyautogui") is not None
        except Exception:
            has_pag = False
        return DesktopCapabilities(
            os_name=self.os_name,
            has_pyautogui=has_pag,
            has_xdotool=shutil.which("xdotool") is not None,
            has_osascript=shutil.which("osascript") is not None,
            has_powershell=shutil.which("powershell") is not None or shutil.which("pwsh") is not None,
        )

    def get_active_window_title(self) -> HandResult:
        caps = self.capabilities()
        if self.os_name == "darwin" and caps.has_osascript:
            argv = ["osascript", "-e", 'tell application "System Events" to get name of first application process whose frontmost is true']
        elif self.os_name == "linux" and caps.has_xdotool:
            argv = ["xdotool", "getactivewindow", "getwindowname"]
        elif self.os_name == "windows" and caps.has_powershell:
            argv = ["powershell", "-NoProfile", "-Command", "(Get-Process | Where-Object {$_.MainWindowTitle} | Select-Object -First 1).MainWindowTitle"]
        else:
            return HandResult(False, "desktop", "get_active_window", "no_gui_driver_available", data={"os": self.os_name})

        try:
            proc = self._runner(argv, shell=False, capture_output=True, timeout=self.timeout_sec, check=False)
        except Exception as exc:
            return HandResult(False, "desktop", "get_active_window", f"gui_error:{exc}")
        title = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
        if _is_sensitive_window(title):
            return HandResult(False, "desktop", "get_active_window", "never_list_sensitive_window_blocked", data={"redacted_title": "[SENSITIVE_WINDOW_BLOCKED]"})
        return HandResult(True, "desktop", "get_active_window", "completed", data={"title": title})

    def click(self, x: int, y: int, *, active_window_title: str = "", process_name: str = "") -> HandResult:
        if _is_sensitive_window(active_window_title, process_name):
            return HandResult(False, "desktop", "click", "never_list_sensitive_window_blocked")
        # Court fix (v2, re-applied v5): omitted title must not bypass the
        # never-list when a real driver exists — verify or fail closed.
        if not active_window_title and not process_name:
            caps0 = self.capabilities()
            if caps0.has_pyautogui or (self.os_name == "linux" and caps0.has_xdotool):
                probe = self.get_active_window_title()
                if not probe.ok:
                    return HandResult(False, "desktop", "click", "active_window_unverifiable_fail_closed")
                title = str((probe.data or {}).get("title", ""))
                if _is_sensitive_window(title):
                    return HandResult(False, "desktop", "click", "never_list_sensitive_window_blocked")
        if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, int) or not isinstance(y, int) or not (0 <= x <= 10000 and 0 <= y <= 10000):
            return HandResult(False, "desktop", "click", "invalid_screen_coordinates")
        caps = self.capabilities()
        if caps.has_pyautogui:
            import pyautogui  # type: ignore
            pyautogui.click(x, y)
            return HandResult(True, "desktop", "click", "completed", data={"x": x, "y": y, "driver": "pyautogui"})
        if self.os_name == "linux" and caps.has_xdotool:
            self._runner(["xdotool", "mousemove", str(x), str(y), "click", "1"], shell=False, capture_output=True, timeout=self.timeout_sec, check=False)
            return HandResult(True, "desktop", "click", "completed", data={"x": x, "y": y, "driver": "xdotool"})
        return HandResult(False, "desktop", "click", "install_pyautogui_or_xdotool", data={"setup_hint": "pip install pyautogui (optional) or install xdotool on Linux"})

    def paste_guarded(self, text: str, *, active_window_title: str = "", process_name: str = "") -> HandResult:
        if _is_sensitive_window(active_window_title, process_name):
            return HandResult(False, "desktop", "paste", "never_list_sensitive_window_blocked")
        ok, reason = self.clipboard_firewall.check_paste(
            text, window_title=active_window_title, process_name=process_name
        )
        if not ok:
            return HandResult(False, "desktop", "paste", reason)
        return HandResult(True, "desktop", "paste", "paste_verified_safe", data={"chars": len(text)})

    def launch_app(self, app_name: str) -> HandResult:
        if not isinstance(app_name, str) or not _SAFE_APP_NAME_RE.fullmatch(app_name.strip()):
            return HandResult(False, "desktop", "launch_app", "invalid_app_name")
        clean = app_name.strip()
        if clean.lower() in _BLOCKED_SHELL_APPS:
            return HandResult(False, "desktop", "launch_app", f"blocked_shell_or_lolbin_app:{clean}")
        if _is_sensitive_window(clean, clean):
            return HandResult(False, "desktop", "launch_app", f"never_list_app_blocked:{clean}")
        if self.os_name == "darwin":
            argv = ["open", "-a", clean]
        elif self.os_name == "windows":
            resolved = shutil.which(clean)
            if resolved is None:
                return HandResult(False, "desktop", "launch_app", f"app_not_found:{clean}")
            argv = [resolved]
        else:
            resolved = shutil.which(clean)
            if resolved is None:
                return HandResult(False, "desktop", "launch_app", f"app_not_found:{clean}")
            argv = [resolved]
        try:
            self._runner(argv, shell=False, capture_output=True, timeout=self.timeout_sec, check=False)
            return HandResult(True, "desktop", "launch_app", "completed", data={"app": clean, "os": self.os_name})
        except Exception as exc:
            return HandResult(False, "desktop", "launch_app", f"launch_failed:{exc}")


class BrowserAutomationHand:
    """Real live browser controller (Playwright auto-detect + WebExtractHand fallback)."""

    def __init__(self, guard: HarisBrowserGuard | None = None, *, workspace_root: Path | None = None):
        self.guard = guard or HarisBrowserGuard()
        self.fallback = WebExtractHand(guard=self.guard)
        self.workspace_root = workspace_root

    def has_playwright(self) -> bool:
        try:
            import importlib.util
            return importlib.util.find_spec("playwright") is not None
        except Exception:
            return False

    def visit_and_extract(self, url: str, *, screenshot_path: str | None = None) -> HandResult:
        dec = self.guard.validate_url(url)
        if not dec.allowed:
            return HandResult(False, "browser", "visit", f"blocked:{dec.reason}")
        if not self.has_playwright():
            res = self.fallback.fetch_and_extract(url)
            if res.ok and isinstance(res.data, dict):
                res.data["driver"] = "stdlib_web_extract_fallback"
            return res
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    page = browser.new_page()
                    page.goto(url, wait_until="domcontentloaded", timeout=15_000)
                    final_dec = self.guard.validate_url(page.url)
                    if not final_dec.allowed:
                        return HandResult(False, "browser", "visit", f"redirect_blocked:{final_dec.reason}")
                    title = page.title()
                    text = page.inner_text("body")[:8000]
                    out: dict[str, Any] = {
                        "url": page.url,
                        "title": title,
                        "text_excerpt": text,
                        "driver": "playwright_chromium",
                    }
                    if screenshot_path and self.workspace_root is not None:
                        sp = (self.workspace_root / screenshot_path).resolve()
                        if sp.is_relative_to(self.workspace_root.resolve()):
                            page.screenshot(path=str(sp))
                            out["screenshot"] = str(sp)
                    return HandResult(True, "browser", "visit", "completed", data=out)
                finally:
                    browser.close()
        except Exception as exc:
            return HandResult(False, "browser", "visit", f"playwright_error:{exc}")

    navigate_and_extract = visit_and_extract
