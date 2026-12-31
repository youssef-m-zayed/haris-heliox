# SPDX-License-Identifier: MIT
"""browser-use actions through Haris. No browser-use install/key: gate the
action dicts before your controller executes them.
Run: python examples/browser_use.py"""
import os, sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from adapters import BrowserUseAdapter

def executor(action):            # <- your existing runner, unchanged
    print("  EXECUTED:", action); return True

def ask_human(decision):         # <- your UI prompt; demo auto-yes
    print(f"  approval? risk={decision.risk} {decision.reason}")
    return True                  # real UI must ask a human

def show(gate, actions):
    for a in actions:
        print("-", a)
        try:
            gate.execute(a)
        except Exception as e:
            print("  NOT executed:", e)

gate = BrowserUseAdapter(executor=executor, approve=ask_human)
show(gate, [
    {"go_to_url": {"url": "https://example.com"}},
    {"input_text": {"index": 2, "text": "haris"}},
    {"click_element_by_index": {"index": 5, "target": "Delete"}},
    {"eval_js": {"code": "alert(1)"}},              # unknown -> blocked
])
