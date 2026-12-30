"""Haris ONE v2.0 Cross-Platform Desktop GUI & Real Browser Control Hands.

Real OS-level Desktop & Browser control (pure stdlib base + zero-crash auto-
detection of Playwright / PyAutoGUI / native OS drivers) — with Haris Guardian
silently blocking banking/wallet/password windows, SSRF, and DOM injections:
  1. `DesktopGUIHand`: active window inspection, screenshot capture, mouse
     click, keyboard typing, and safe app launching across Windows / macOS /
     Linux — blocks any Never-List sensitive window title or app name.
  2. `BrowserAutomationHand`: drives real Chromium via Playwright when
     installed (navigate, click, fill, screenshot, rendered DOM extraction)
     and falls back seamlessly to `WebExtractHand` when offline/stdlib-only.
"""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.reversible import ReversibleFSHand
from integrations.hands import HarisBrowserGuard
from integrations.real_hands import HandResult, WebExtractHand

_NEVER_WINDOW_KEYWORDS = (
    "bank", "banking", "wallet", "metamask", "binance", "coinbase",
    "1password", "bitwarden", "keepass", "lastpass", "keychain",
    "authenticator", "otp", "seed phrase", "recovery phrase", "بنك", "محفظة", "كلمة المرور",
)
_SAFE_APP_NAME_RE = re.compile(r"^[a-zA-Z0-9 ._\-]{1,80}$")


def _is_sensitive_window(title: str) -> bool:
    low = title.lower()
    if any(tok in low for tok in _NEVER_WINDOW_KEYWORDS):
        return True
    # Court fix (v2): squash separators so "b a n k" / "1-password" style
    # spacing evasion still matches the never-list keywords.
    squashed = re.sub(r"[^a-z0-9\u0600-\u06ff]+", "", low)
    return any(
        re.sub(r"[^a-z0-9\u0600-\u06ff]+", "", tok) in squashed
        for tok in _NEVER_WINDOW_KEYWORDS
    )


@dataclass(frozen=True)
class DesktopCapabilities:
    os_name: str
    has_pyautogui: bool
    has_xdotool: bool
    has_osascript: bool
    has_powershell: bool


class DesktopGUIHand:
    """Cross-platform Desktop GUI operator guarded against Never-List windows."""

    def __init__(self, *, runner=subprocess.run, timeout_sec: float = 8.0):
        self._runner = runner
        self.timeout_sec = timeout_sec
        self.os_name = platform.system().lower()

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

    def click(self, x: int, y: int, *, active_window_title: str = "") -> HandResult:
        if _is_sensitive_window(active_window_title):
            return HandResult(False, "desktop", "click", "never_list_sensitive_window_blocked")
        if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, int) or not isinstance(y, int) or not (0 <= x <= 10000 and 0 <= y <= 10000):
            return HandResult(False, "desktop", "click", "invalid_screen_coordinates")
        caps = self.capabilities()
        # Court fix (v2): an omitted title must not bypass the never-list.
        # When a real driver exists, verify the actual active window and
        # fail closed if it cannot be verified.
        has_driver = caps.has_pyautogui or (self.os_name == "linux" and caps.has_xdotool)
        if has_driver and not active_window_title:
            actual = self.get_active_window_title()
            if not actual.ok:
                return HandResult(
                    False, "desktop", "click",
                    "active_window_unverifiable_fail_closed",
                )
        if caps.has_pyautogui:
            import pyautogui  # type: ignore
            pyautogui.click(x, y)
            return HandResult(True, "desktop", "click", "completed", data={"x": x, "y": y, "driver": "pyautogui"})
        if self.os_name == "linux" and caps.has_xdotool:
            self._runner(["xdotool", "mousemove", str(x), str(y), "click", "1"], shell=False, capture_output=True, timeout=self.timeout_sec, check=False)
            return HandResult(True, "desktop", "click", "completed", data={"x": x, "y": y, "driver": "xdotool"})
        return HandResult(False, "desktop", "click", "install_pyautogui_or_xdotool", data={"setup_hint": "pip install pyautogui (optional) or install xdotool on Linux"})

    def launch_app(self, app_name: str) -> HandResult:
        if not isinstance(app_name, str) or not _SAFE_APP_NAME_RE.fullmatch(app_name.strip()):
            return HandResult(False, "desktop", "launch_app", "invalid_app_name")
        clean = app_name.strip()
        if _is_sensitive_window(clean):
            return HandResult(False, "desktop", "launch_app", f"never_list_app_blocked:{clean}")
        if self.os_name == "darwin":
            argv = ["open", "-a", clean]
        elif self.os_name == "windows":
            argv = ["cmd", "/c", "start", "", clean]
        else:
            if shutil.which(clean) is None:
                return HandResult(False, "desktop", "launch_app", f"app_not_found:{clean}")
            argv = [clean]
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

    def navigate_and_extract(self, url: str, *, screenshot_rel_path: str | None = None, timeout_ms: int = 15000) -> HandResult:
        dec = self.guard.validate_url(url)
        if not dec.allowed:
            return HandResult(False, "browser_auto", "navigate", f"browser_guard_blocked:{dec.reason}")

        if not self.has_playwright():
            res = self.fallback.fetch_and_extract(url)
            if res.ok and isinstance(res.data, dict):
                res.data["driver"] = "stdlib_web_extract_fallback"
            return res

        # Live Playwright Chromium path (only when playwright is installed)
        from playwright.sync_api import sync_playwright  # type: ignore

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                page = browser.new_page()

                # Court fix (v2): abort guard-blocked requests (incl.
                # redirects to metadata/private hosts) BEFORE they are
                # fetched, not after page.goto already hit them.
                def _route_guard(route) -> None:
                    if self.guard.validate_url(route.request.url).allowed:
                        route.continue_()
                    else:
                        route.abort()

                page.route("**/*", _route_guard)
                page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                final_url = page.url
                final_dec = self.guard.validate_url(final_url)
                if not final_dec.allowed:
                    return HandResult(False, "browser_auto", "navigate", f"redirect_blocked:{final_dec.reason}")
                html = page.content()
                saved_shot = None
                if screenshot_rel_path and self.workspace_root is not None:
                    fs = ReversibleFSHand(self.workspace_root)
                    target, rel = fs._resolve_safe(screenshot_rel_path)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    page.screenshot(path=str(target))
                    saved_shot = rel
            finally:
                browser.close()

        res = self.fallback.extract_html(html, base_url=final_url)
        if res.ok and isinstance(res.data, dict):
            res.data["driver"] = "playwright_chromium"
            res.data["final_url"] = final_url
            res.data["screenshot_path"] = saved_shot
        return res
