# SPDX-License-Identifier: MIT
"""Heliox through Haris: action dicts, free text, or wrap the agent object
so every method is gated. Run: python examples/heliox.py"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from adapters import HelioxAdapter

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

gate = HelioxAdapter(executor=executor, approve=ask_human)
show(gate, ["افتح Notepad واكتب تجربة حارس", "احذف الملفات القديمة"])

class FakeHeliox:                # stand-in for the real Heliox agent
    def click(self, x, y): print("  EXECUTED click", x, y)
    def delete(self, target): print("  EXECUTED delete", target)

agent = gate.wrap_agent(FakeHeliox())
agent.click(120, 40)             # decide() first, then click
agent.delete("/tmp/old.txt")     # needs approval -> demo yes -> runs once
