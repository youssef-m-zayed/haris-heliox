# SPDX-License-Identifier: MIT
"""ANY existing tool through Haris in <10 lines. Run: python examples/any_tool.py"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from adapters import GenericAdapter, HarisError

gate = GenericAdapter(executor=lambda a: print("  EXECUTED:", a),
                      approve=lambda d: True)   # demo yes; ask a human for real
for action in [{"kind": "open", "app": "Notepad"},
               {"kind": "pay", "amount": 500, "currency": "EGP", "to": "Ahmed"},
               {"kind": "exec", "command": "rm -rf /"}]:
    print("-", action)
    try:
        gate.execute(action)
    except HarisError as e:
        print("  NOT executed:", e)
print("audit valid:", gate.audit()["valid"])
