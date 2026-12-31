# SPDX-License-Identifier: MIT
"""Haris ONE integrations tests — stdlib unittest, no keys, no network
(loopback HTTP test binds 127.0.0.1 ephemeral port only).

Run: python tests/test_integrations.py   (or: python -m unittest discover tests)
"""
import io, json, os, subprocess, sys, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from adapters import (ADAPTERS, AnthropicAdapter, BrowserUseAdapter,  # noqa: E402
                      GenericAdapter, HelioxAdapter, OpenAICUAAdapter)
from haris_sdk import (HarisBlocked, HarisClient, HarisError,  # noqa: E402
                       HarisNeedsApproval)
from mcp_server import HarisMCPServer  # noqa: E402
from schema import CORE_KINDS, normalize  # noqa: E402

SAFE = {"kind": "open", "app": "Notepad"}
PAY = {"kind": "pay", "amount": 500, "currency": "EGP", "to": "Ahmed"}
NUKE = {"kind": "exec", "command": "rm -rf /"}


class FakeTransport:
    """Scripted transport: proves SDK fail-closed without the engine."""
    def __init__(self, replies): self.replies, self.calls = list(replies), []
    def post(self, path, body):
        self.calls.append((path, body))
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r
    def status(self): return {"live": False}


def client_with(*replies):
    return HarisClient(FakeTransport(replies))


class TestSchema(unittest.TestCase):
    def test_core_kinds_normalize(self):
        cases = [{"kind": "click", "x": 1, "y": 2},
                 {"kind": "click", "selector": "#del"},
                 {"kind": "type", "text": "hi"},
                 {"kind": "open", "url": "https://example.com"},
                 {"kind": "exec", "command": ["ls", "-la"]},
                 {"kind": "send", "to": "Ahmed", "body": "hi"},
                 {"kind": "delete", "target": "/tmp/x"},
                 PAY]
        self.assertEqual({c["kind"] for c in cases}, set(CORE_KINDS))
        for c in cases:
            gate = normalize(c)
            self.assertEqual(gate["kind"], c["kind"])
            self.assertTrue(gate["text"])          # engine sees full payload

    def test_type_alias_and_payload_in_text(self):
        gate = normalize({"type": "pay", "amount": 9, "currency": "USD", "to": "Bob"})
        self.assertIn("9", gate["text"]); self.assertIn("Bob", gate["text"])

    def test_malformed_blocked(self):
        bad = [{}, None, "x", {"kind": "teleport"}, {"kind": "click"},
               {"kind": "click", "x": "1", "y": 2}, {"kind": "type", "text": ""},
               {"kind": "open"}, {"kind": "exec", "command": []},
               {"kind": "send", "to": "Ahmed"}, {"kind": "delete"},
               {"kind": "pay", "amount": 0}, {"kind": "pay", "amount": -5},
               {"kind": "pay", "amount": True}]
        for b in bad:
            with self.assertRaises(HarisBlocked, msg=repr(b)):
                normalize(b)


class TestSDKFailClosed(unittest.TestCase):
    def test_allowed_runs_executor_once(self):
        ran = []
        out = client_with({"verdict": "allowed"}).guard(
            SAFE, lambda a: ran.append(a) or "ok")
        self.assertEqual((out, len(ran)), ("ok", 1))

    def test_blocked_never_runs(self):
        ran = []
        with self.assertRaises(HarisBlocked):
            client_with({"verdict": "blocked", "reason": "no"}).guard(
                NUKE, lambda a: ran.append(a))
        self.assertEqual(ran, [])

    def test_needs_approval_paths(self):
        needs = {"verdict": "needs_approval", "approval_token": "tok", "risk": 90}
        for approve in (None, lambda d: False,
                        lambda d: (_ for _ in ()).throw(RuntimeError())):
            ran = []
            with self.assertRaises(HarisNeedsApproval):
                client_with(dict(needs)).guard(PAY, lambda a: ran.append(a),
                                               approve=approve)
            self.assertEqual(ran, [])
        ran = []  # consent + token redeem -> runs
        client_with(dict(needs), {"verdict": "allowed"}).guard(
            PAY, lambda a: ran.append(a), approve=lambda d: True)
        self.assertEqual(len(ran), 1)

    def test_transport_down_and_malformed_verdict(self):
        for reply in (ConnectionError("down"), {"verdict": "maybe"}, {}, None, "ok"):
            ran = []
            with self.assertRaises(HarisError):
                client_with(reply).guard(SAFE, lambda a: ran.append(a))
            self.assertEqual(ran, [])

    def test_snapshot_immune_to_mutation(self):
        action = {"kind": "open", "app": "Notepad"}
        seen = []
        def executor(snap):
            seen.append(snap["app"])
        c = client_with({"verdict": "allowed"})
        # mutate after check starts: executor must get checked snapshot
        orig_post = c._t.post
        def post(path, body):
            action["app"] = "Bank"
            return orig_post(path, body)
        c._t.post = post
        c.guard(action, executor)
        self.assertEqual(seen, ["Notepad"])

    def test_action_validation(self):
        c = client_with()
        for bad in ({}, [], {"x": object()}, {"kind": "type", "text": "y" * 20000}):
            with self.assertRaises(HarisError):
                c.guard(bad, lambda a: None)

    def test_http_loopback_only(self):
        for url in ("http://example.com:8765", "https://127.0.0.1:8765",
                    "http://192.168.1.5:8765"):
            with self.assertRaises(HarisError):
                HarisClient.http(url)
        HarisClient.http("http://127.0.0.1:8765")  # ok, no connection made

    def test_http_roundtrip_and_down(self):
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                out = ({"verdict": "allowed"} if self.path == "/api/action"
                       else {"valid": True, "rows": []})
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers(); self.wfile.write(data)
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = HarisClient.http(f"http://127.0.0.1:{srv.server_port}", timeout=2)
            self.assertTrue(c.check(SAFE).allowed)
        finally:
            srv.shutdown(); srv.server_close()
        down = HarisClient.http(f"http://127.0.0.1:{srv.server_port}", timeout=1)
        ran = []
        with self.assertRaises(HarisError):
            down.guard(SAFE, lambda a: ran.append(a))
        self.assertEqual(ran, [])

    def test_real_engine_local_and_kill(self):
        c = HarisClient.local(actor="test")
        self.assertTrue(c.check({"kind": "open", "text": "open Notepad"}).allowed)
        c.kill()
        with self.assertRaises(HarisBlocked):
            c.guard({"kind": "open", "text": "open Notepad"}, lambda a: None)
        c.resume()
        self.assertTrue(c.audit()["valid"])


class TestAdapters(unittest.TestCase):
    def gate(self, cls, approve=None):
        self.ran = []
        return cls(executor=lambda a: self.ran.append(a) or "ran",
                   approve=approve)

    def test_all_adapters_same_interface(self):
        for cls in ADAPTERS.values():
            for m in ("execute", "run_many", "wrap_agent", "wrap_executor",
                      "check", "kill", "resume", "audit", "status"):
                self.assertTrue(callable(getattr(cls, m)), f"{cls.__name__}.{m}")

    def test_generic_allowed_approval_blocked(self):
        g = self.gate(GenericAdapter, approve=lambda d: True)
        self.assertEqual(g.execute(SAFE), "ran")
        self.assertEqual(g.execute(PAY), "ran")            # approved once
        with self.assertRaises(HarisBlocked):
            g.execute(NUKE)
        self.assertEqual(len(self.ran), 2)                 # nuke never ran
        g2 = self.gate(GenericAdapter)                     # no approver
        with self.assertRaises(HarisNeedsApproval):
            g2.execute(PAY)
        self.assertEqual(self.ran, [])

    def test_vendor_shapes(self):
        cases = [
            (OpenAICUAAdapter, {"type": "click", "x": 1, "y": 2}),
            (OpenAICUAAdapter, {"type": "computer_call",
                                "action": {"type": "type", "text": "hi"}}),
            (AnthropicAdapter, {"action": "left_click", "coordinate": [1, 2]}),
            (AnthropicAdapter, {"command": "ls -la"}),
            (BrowserUseAdapter, {"go_to_url": {"url": "https://example.com"}}),
            (BrowserUseAdapter, {"input_text": {"index": 1, "text": "hi"}}),
            (HelioxAdapter, "افتح Notepad"),
            (HelioxAdapter, {"type": "task", "text": "افتح Notepad"}),
        ]
        for cls, action in cases:
            g = self.gate(cls)
            self.assertEqual(g.execute(action), "ran", f"{cls.__name__} {action}")
            self.assertEqual(self.ran, [action])  # original shape preserved

    def test_vendor_unknown_blocked(self):
        for cls, action in [(OpenAICUAAdapter, {"type": "teleport"}),
                            (AnthropicAdapter, {"action": "eval", "text": "x"}),
                            (BrowserUseAdapter, {"eval_js": {"code": "x"}}),
                            (GenericAdapter, {"kind": "pay", "amount": -1})]:
            g = self.gate(cls, approve=lambda d: True)
            with self.assertRaises(HarisBlocked, msg=f"{cls.__name__} {action}"):
                g.execute(action)
            self.assertEqual(self.ran, [])

    def test_run_many_halts_on_block(self):
        g = self.gate(GenericAdapter)
        out = g.run_many([SAFE, NUKE, SAFE])
        self.assertEqual(len(out), 2)
        self.assertIsInstance(out[1][1], HarisBlocked)

    def test_wrap_agent_gates_every_callable(self):
        class Tool:
            name = "tool"
            def click(self, x, y): return ("click", x, y)
            def pay(self, amount, currency, to): return ("pay", amount)
            def delete(self, target): return ("delete", target)
            def frobnicate(self, x): return ("frob", x)   # unknown -> task gate
            def harmless(self): return "free"
        g = self.gate(GenericAdapter)                     # no approver
        agent = g.wrap_agent(Tool(), passthrough=("harmless",))
        self.assertEqual(agent.name, "tool")              # non-callable passes
        self.assertEqual(agent.harmless(), "free")        # explicit passthrough
        self.assertEqual(agent.click(1, 2), ("click", 1, 2))
        with self.assertRaises(HarisNeedsApproval):
            agent.pay(500, "EGP", "Ahmed")
        with self.assertRaises(HarisNeedsApproval):
            agent.delete("/tmp/x")

    def test_wrap_executor_and_no_executor(self):
        g = GenericAdapter()
        with self.assertRaises(HarisError):
            g.execute(SAFE)                               # nothing configured
        gated = g.wrap_executor(lambda a: "ran")
        self.assertEqual(gated(SAFE), "ran")


class TestMCP(unittest.TestCase):
    def setUp(self):
        self.srv = HarisMCPServer()

    def call(self, name, args, mid=1):
        r = self.srv.handle({"jsonrpc": "2.0", "id": mid, "method": "tools/call",
                             "params": {"name": name, "arguments": args}})
        return r["result"]["structuredContent"]

    def test_initialize_list_ping_notification(self):
        r = self.srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                             "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(r["result"]["serverInfo"]["name"], "haris-one")
        tools = self.srv.handle({"jsonrpc": "2.0", "id": 2,
                                 "method": "tools/list"})["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["decide", "approve", "audit", "schema"])
        self.assertIsNone(self.srv.handle(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        err = self.srv.handle({"jsonrpc": "2.0", "id": 3, "method": "nope"})
        self.assertEqual(err["error"]["code"], -32601)

    def test_decide_approve_flow_and_token_binding(self):
        d = self.call("decide", {"action": PAY})
        self.assertEqual(d["verdict"], "needs_approval")
        changed = dict(PAY, amount=9999)                  # tamper after approval
        self.assertEqual(self.call("approve", {"token": d["approval_token"],
                                               "action": changed})["verdict"],
                         "blocked")
        d2 = self.call("decide", {"action": PAY})
        ok = self.call("approve", {"token": d2["approval_token"], "action": PAY})
        self.assertEqual(ok["verdict"], "allowed")
        again = self.call("approve", {"token": d2["approval_token"], "action": PAY})
        self.assertEqual(again["verdict"], "blocked")     # one-time only

    def test_decide_vendor_source_and_malformed(self):
        d = self.call("decide", {"source": "anthropic",
                                 "action": {"command": "rm -rf /"}})
        self.assertEqual(d["verdict"], "blocked")
        for args in ({"action": {"kind": "teleport"}}, {"action": {}},
                     {"source": "nope", "action": SAFE}, {}):
            self.assertEqual(self.call("decide", args)["verdict"], "blocked")

    def test_audit_schema_unknown_tool(self):
        self.call("decide", {"action": SAFE})
        audit = self.call("audit", {"limit": 5})
        self.assertTrue(audit["valid"]); self.assertTrue(audit["rows"])
        self.assertIn("pay", self.call("schema", {})["schema"]["properties"]
                      ["kind"]["enum"])
        r = self.srv.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                             "params": {"name": "nope", "arguments": {}}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_serve_stdio_parse_error_fail_closed(self):
        inp = io.StringIO('not json\n{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        out = io.StringIO()
        self.srv.serve(stdin=inp, stdout=out)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["result"], {})


class TestExamples(unittest.TestCase):
    def test_all_examples_run_offline(self):
        here = os.path.join(os.path.dirname(__file__), "..", "examples")
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        for name in sorted(os.listdir(here)):
            if name.endswith(".py"):
                r = subprocess.run([sys.executable, os.path.join(here, name)],
                                   capture_output=True, text=True, encoding="utf-8",
                                   errors="replace", env=env, timeout=60)
                self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")
                self.assertIn("EXECUTED", r.stdout, name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
