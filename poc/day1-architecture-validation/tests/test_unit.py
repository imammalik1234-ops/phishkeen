import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from browser import HOST, ORIGIN, Security
from protocol import receive, send


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.left, self.right = socket.socketpair()
        self.addCleanup(self.left.close); self.addCleanup(self.right.close)

    def test_roundtrip(self):
        send(self.left, {"safe": True})
        self.assertEqual(receive(self.right), {"safe": True})

    def test_truncated(self):
        self.left.sendall(b"\x00"); self.left.shutdown(socket.SHUT_WR)
        with self.assertRaises(EOFError): receive(self.right)

    def test_size_before_allocation(self):
        self.left.sendall(struct.pack("!I", 2**32 - 1))
        with self.assertRaises(ValueError): receive(self.right)

    def test_absolute_slow_frame_deadline(self):
        def drip():
            try:
                for byte in struct.pack("!I", 20) + b"x" * 20:
                    self.left.sendall(bytes([byte])); time.sleep(0.1)
            except OSError:
                pass
        thread = threading.Thread(target=drip, daemon=True); thread.start()
        start = time.monotonic()
        with self.assertRaises(TimeoutError): receive(self.right)
        self.assertLess(time.monotonic() - start, 1.1)

    def test_blocked_write_deadline(self):
        self.left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
        self.left.settimeout(0.1)
        with self.assertRaises(TimeoutError): self.left.sendall(b"x" * 1024 * 1024)


class BrowserTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.guard = Security(lambda: self.now)
        self.headers = {"Host": HOST, "Origin": ORIGIN}

    def call(self, method="POST", path="/pair", headers=None, body="synthetic-poc-code"):
        return self.guard.check(method, path, self.headers if headers is None else headers, body)

    def login(self):
        code, headers, csrf = self.call()
        self.assertEqual(code, 200)
        return self.headers | {"Cookie": headers["Set-Cookie"].split(";")[0], "X-CSRF-Token": csrf}

    def test_pair_single_use(self):
        self.login(); self.assertEqual(self.call()[0], 403)

    def test_pair_expiration(self):
        self.now = 301; self.assertEqual(self.call()[0], 403)

    def test_hosts(self):
        for host in ("evil.test", HOST + ".evil.test", "127.0.0.1:18765", "localhost", ""):
            with self.subTest(host=host):
                self.assertEqual(self.call(headers=self.headers | {"Host": host})[0], 403)

    def test_origin_missing_null_and_other(self):
        for origin in (None, "null", "http://evil.test", "http://localhost:9999"):
            headers = {"Host": HOST}
            if origin is not None: headers["Origin"] = origin
            self.assertEqual(self.call(headers=headers)[0], 403)

    def test_csrf_and_session(self):
        headers = self.login()
        self.assertEqual(self.call(path="/mutate", headers=headers)[0], 200)
        self.assertEqual(self.call(path="/mutate", headers=headers | {"X-CSRF-Token": "bad"})[0], 403)
        self.assertEqual(self.call(path="/mutate")[0], 401)
        self.now = 61
        self.assertEqual(self.call(path="/mutate", headers=headers)[0], 401)

    def test_logout_reuse(self):
        headers = self.login()
        self.assertEqual(self.call(path="/logout", headers=headers)[0], 200)
        self.assertEqual(self.call(path="/mutate", headers=headers)[0], 401)

    def test_forwarding_and_get(self):
        self.assertEqual(self.call(headers=self.headers | {"X-Forwarded-Host": HOST})[0], 403)
        self.assertEqual(self.call(method="GET", path="/mutate")[0], 405)

    def test_inert_headers_and_content(self):
        code, _, body = self.call(method="GET", path="/", body='<img onerror="evil()">')
        self.assertEqual(code, 200)
        self.assertNotIn("<img", body)
        self.assertIn("&lt;img", body)
        self.assertIn("hxxps://example[.]test", body)
        self.assertIn("frame-ancestors 'none'", self.guard.headers()["Content-Security-Policy"])
        self.assertNotIn("Access-Control-Allow-Origin", self.guard.headers())


if __name__ == "__main__": unittest.main()
