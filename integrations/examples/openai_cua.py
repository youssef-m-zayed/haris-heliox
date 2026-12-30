# SPDX-License-Identifier: MIT
"""OpenAI CUA actions through Haris. No OpenAI SDK/key: gate the action
dicts your CUA loop already produces. Run: python examples/openai_cua.py"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from adapters import OpenAICUAAdapter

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

gate = OpenAICUAAdapter(executor=executor, approve=ask_human)
show(gate, [
    {"type": "click", "x": 120, "y": 40},
    {"type": "type", "text": "hello from the agent"},
    {"type": "click", "x": 900, "y": 20, "target": "Delete account"},
    {"type": "teleport", "x": 1, "y": 1},          # unknown -> blocked
])
