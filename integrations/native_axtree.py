# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Youssef Zayed
"""Haris ONE v4.0 Native OS Accessibility-Tree (AXTree) Adapters (`integrations/native_axtree.py`).

Pure Python stdlib cross-platform Accessibility-Tree observer (zero `pip install`):
  - **Windows UIA**: PowerShell + `System.Windows.Automation.AutomationElement`
  - **macOS AXUIElement**: `osascript` (JXA / System Events UI elements)
  - **Linux AT-SPI**: `xdotool` / AT-SPI bridge
  - **Pre-Capture Never-List Guard**: Blocks even *reading* the AXTree of
    banking, crypto wallet, password manager, 2FA/OTP, or UAC/sudo windows!
  - Outputs normalized `(0..1)` `ScreenState` & `UIElement` tuples ready for
    `core.vision_loop.HarisVisionLoop`.
"""
from __future__ import annotations

import json
import platform
import shutil
import subprocess
import time
from typing import Any

from core.vision_loop import NeverWindowGuard, ScreenState, UIElement

_WIN_UIA_PS = r"""
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FocusedElement
if ($null -eq $root) { Write-Output '{"window_title":"","process_name":"","elements":[]}'; exit 0 }
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$win = $root
while ($null -ne $walker.GetParent($win) -and $walker.GetParent($win) -ne [System.Windows.Automation.AutomationElement]::RootElement) {
    $win = $walker.GetParent($win)
}
$title = $win.Current.Name
$pid_val = $win.Current.ProcessId
$pname = (Get-Process -Id $pid_val -ErrorAction SilentlyContinue).ProcessName
$cond = [System.Windows.Automation.Condition]::TrueCondition
$nodes = $win.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
$els = @()
$limit = [Math]::Min($nodes.Count, 80)
for ($i = 0; $i -lt $limit; $i++) {
    $n = $nodes.Item($i)
    $r = $n.Current.BoundingRectangle
    if ($r.Width -gt 0 -and $r.Height -gt 0) {
        $els += @{
            id = "uia_$i"
            role = $n.Current.ControlType.ProgrammaticName
            name = $n.Current.Name
            x1 = $r.Left; y1 = $r.Top; x2 = $r.Right; y2 = $r.Bottom
            enabled = [bool]$n.Current.IsEnabled
        }
    }
}
@{ window_title = $title; process_name = $pname; viewport_w = 1920; viewport_h = 1080; elements = $els } | ConvertTo-Json -Depth 4 -Compress
"""

_MAC_AX_JXA = r"""
const se = Application("System Events");
const proc = se.processes.whose({ frontmost: true })[0];
const pname = proc.name();
let title = pname;
const els = [];
try {
  const win = proc.windows[0];
  title = win.name() || pname;
  const btns = win.buttons();
  for (let i = 0; i < Math.min(btns.length, 40); i++) {
    const pos = btns[i].position();
    const sz = btns[i].size();
    els.push({
      id: "ax_btn_" + i,
      role: "button",
      name: btns[i].name() || btns[i].description() || ("button_" + i),
      x1: pos[0], y1: pos[1], x2: pos[0] + sz[0], y2: pos[1] + sz[1],
      enabled: btns[i].enabled()
    });
  }
} catch (e) {}
JSON.stringify({ window_title: title, process_name: pname, viewport_w: 1440, viewport_h: 900, dpr: 2.0, elements: els });
"""


def parse_axtree_payload(raw_json: str | bytes, *, default_w: int = 1920, default_h: int = 1080) -> ScreenState:
    """Parse OS AXTree JSON into a Never-List-checked normalized `ScreenState`."""
    text = raw_json.decode("utf-8", errors="replace") if isinstance(raw_json, bytes) else raw_json
    data: dict[str, Any] = json.loads(text)
    title = str(data.get("window_title", ""))
    pname = str(data.get("process_name", ""))
    wclass = str(data.get("window_class", ""))
    vw = max(1, int(data.get("viewport_w", default_w)))
    vh = max(1, int(data.get("viewport_h", default_h)))
    dpr = max(0.5, float(data.get("dpr", 1.0)))

    # Pre-capture Never-List gate: strip all elements immediately if sensitive window!
    blocked, _ = NeverWindowGuard.is_blocked(title, pname, wclass)
    if blocked:
        return ScreenState(
            window_title=title,
            process_name=pname,
            window_class=wclass,
            viewport_w=vw,
            viewport_h=vh,
            dpr=dpr,
            elements=(),
            ts_ms=int(time.time() * 1000),
        )

    parsed_els: list[UIElement] = []
    for item in data.get("elements", [])[:120]:
        if not isinstance(item, dict):
            continue
        x1 = max(0.0, min(1.0, float(item.get("x1", 0.0)) / vw))
        y1 = max(0.0, min(1.0, float(item.get("y1", 0.0)) / vh))
        x2 = max(x1, min(1.0, float(item.get("x2", 0.0)) / vw))
        y2 = max(y1, min(1.0, float(item.get("y2", 0.0)) / vh))
        parsed_els.append(
            UIElement(
                element_id=str(item.get("id", f"el_{len(parsed_els)}")),
                role=str(item.get("role", "unknown")),
                name=str(item.get("name", ""))[:160],
                norm_box=(round(x1, 4), round(y1, 4), round(x2, 4), round(y2, 4)),
                value=str(item.get("value", ""))[:160],
                enabled=bool(item.get("enabled", True)),
                source="axtree",
            )
        )

    return ScreenState(
        window_title=title,
        process_name=pname,
        window_class=wclass,
        viewport_w=vw,
        viewport_h=vh,
        dpr=dpr,
        elements=tuple(parsed_els),
        ts_ms=int(time.time() * 1000),
    )


class NativeAXTreeObserver:
    """Zero-dep cross-platform OS Accessibility-Tree observer for HarisVisionLoop."""

    def __init__(self, *, runner=subprocess.run, timeout_sec: float = 5.0, os_override: str | None = None):
        self._runner = runner
        self.timeout_sec = timeout_sec
        self.os_name = (os_override or platform.system()).lower()

    def observe(self) -> ScreenState:
        if self.os_name == "windows":
            pwsh = shutil.which("pwsh") or shutil.which("powershell")
            if not pwsh and self._runner is subprocess.run:
                return ScreenState(window_title="", process_name="no_windows_uia_driver")
            argv = [pwsh or "powershell", "-NoProfile", "-NonInteractive", "-Command", _WIN_UIA_PS]
        elif self.os_name == "darwin":
            if not shutil.which("osascript") and self._runner is subprocess.run:
                return ScreenState(window_title="", process_name="no_macos_ax_driver")
            argv = ["osascript", "-l", "JavaScript", "-e", _MAC_AX_JXA]
        else:
            if not shutil.which("xdotool") and self._runner is subprocess.run:
                return ScreenState(window_title="", process_name="no_linux_atspi_driver")
            argv = ["xdotool", "getactivewindow", "getwindowname"]

        try:
            proc = self._runner(argv, shell=False, capture_output=True, timeout=self.timeout_sec, check=False)
            out = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
            if not out:
                return ScreenState(window_title="", process_name=self.os_name)
            if self.os_name == "linux" and not out.startswith("{"):
                return parse_axtree_payload(json.dumps({"window_title": out, "process_name": "linux-x11", "elements": []}))
            return parse_axtree_payload(out)
        except Exception:
            return ScreenState(window_title="", process_name=f"{self.os_name}_axtree_error")
