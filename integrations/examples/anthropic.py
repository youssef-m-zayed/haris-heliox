# SPDX-License-Identifier: MIT
"""Anthropic computer-use + bash tool inputs through Haris. No Anthropic
SDK/key: gate the tool inputs your loop already receives.
Run: python examples/anthropic.py"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from adapters import AnthropicAdapter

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

gate = AnthropicAdapter(executor=executor, approve=ask_human)
show(gate, [
    {"action": "left_click", "coordinate": [120, 40]},
    {"action": "type", "text": "hello"},
    {"command": "ls -la"},                          # bash tool
    {"command": "rm -rf /"},                        # hard-blocked
])
