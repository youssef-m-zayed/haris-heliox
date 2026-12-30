"""Court test (v1.0): Studio must reject cross-origin browser requests.

Loopback Host alone does not stop a cross-origin POST (CSRF) carrying a
loopback Host; a present Origin must itself be loopback, even when the
operator key is valid. Absent Origin (non-browser clients) stays allowed.
"""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("HARIS_HOME", tempfile.mkdtemp(prefix="haris-court-"))

from integrations.studio_app import make_studio_server  # noqa: E402


class StudioOriginCourtTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.srv, _brain, _key = make_studio_server(
            self._td.name, port=0, operator_key="testkey123", backend="offline"
        )
        self.port = self.srv.server_address[1]
        self._t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self._t.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self._td.cleanup()

    def _post_run(self, headers):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/run",
            data=json.dumps({"goal": "organize folder by type", "dry_run": True}).encode(),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    def test_evil_origin_with_valid_key_blocked(self):
        code = self._post_run(
            {"X-Haris-Operator-Key": "testkey123", "Origin": "https://evil.com"}
        )
        self.assertEqual(code, 403)

    def test_loopback_origin_with_valid_key_allowed(self):
        code = self._post_run(
            {
                "X-Haris-Operator-Key": "testkey123",
                "Origin": f"http://127.0.0.1:{self.port}",
            }
        )
        self.assertEqual(code, 200)

    def test_absent_origin_with_valid_key_allowed(self):
        code = self._post_run({"X-Haris-Operator-Key": "testkey123"})
        self.assertEqual(code, 200)

    def test_no_key_blocked(self):
        self.assertEqual(self._post_run({}), 403)


if __name__ == "__main__":
    unittest.main()
