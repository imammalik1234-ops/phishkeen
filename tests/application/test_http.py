from pathlib import Path
import re
import tempfile
import unittest

from starlette.testclient import TestClient
from phishkeen_app.application import create_app
from phishkeen_app.config import Config
from phishkeen_contracts.validation import ContractError


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pk-http-", dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        key = root / "control.key"
        key.write_bytes(bytes(range(32))); key.chmod(0o600)
        self.config = Config(root / "state", "sha256:" + "a" * 64, http_socket=str(root / "http.sock"),
            worker_socket=str(root / "worker.sock"), control_socket=str(root / "controller.sock"), control_key=key)
        self.app = create_app(self.config)
        self.client = self.enterContext(TestClient(self.app, base_url=self.config.origin))

    def pair(self):
        response = self.client.get("/pair")
        token = re.search(r'<meta name="csrf" content="([^"]+)"', response.text)[1]
        response = self.client.post("/pair", json={"code": self.app.state.sessions.code, "csrf": token}, headers={"Origin": self.config.origin})
        self.assertEqual(response.status_code, 200)
        self.csrf = self.client.get("/session").json()["csrf"]
        return {"Origin": self.config.origin, "X-CSRF-Token": self.csrf}

    def test_unauthorized_and_host_origin_fetch_metadata(self):
        self.assertEqual(self.client.get("/api/v1/capabilities").status_code, 401)
        self.assertEqual(self.client.get("/health", headers={"Host": "evil.test"}).status_code, 403)
        self.assertEqual(self.client.get("/health", headers={"Origin": "https://evil.test"}).status_code, 403)
        self.assertEqual(self.client.get("/health", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 403)
        self.assertEqual(self.client.get("/health", headers={"X-Forwarded-Host": self.config.host}).status_code, 400)

    def test_pairing_csrf_single_use_cookie_and_security_headers(self):
        page = self.client.get("/pair")
        token = re.search(r'<meta name="csrf" content="([^"]+)"', page.text)[1]
        code = self.app.state.sessions.code
        invalid = self.client.post("/pair", json={"code": code, "csrf": "incorrect"}, headers={"Origin": self.config.origin})
        self.assertEqual(invalid.status_code, 403)
        response = self.client.post("/pair", json={"code": code, "csrf": token}, headers={"Origin": self.config.origin})
        self.assertEqual(response.status_code, 200)
        cookie = response.headers.get_list("set-cookie")[0]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=strict", cookie)
        self.assertNotIn("Domain=", cookie)
        self.assertIsNone(self.app.state.sessions.code)
        self.assertFalse((self.config.state / "pairing.code").exists())
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.client.post("/pair", json={"code": code, "csrf": token}, headers={"Origin": self.config.origin}).status_code, 403)

    def test_closed_create_contract_lifecycle_and_cancel(self):
        headers = self.pair()
        request = {"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False, "profile_id": "static-mime-v1"}
        self.assertEqual(self.client.post("/api/v1/investigations", json=request, headers={"Origin": self.config.origin}).status_code, 403)
        bad = self.client.post("/api/v1/investigations", json=request | {"trust": "verified"}, headers=headers)
        self.assertEqual(bad.status_code, 400)
        created = self.client.post("/api/v1/investigations", json=request, headers=headers)
        self.assertEqual(created.status_code, 201)
        run_id = created.json()["data"]["current_run_id"]
        run = self.client.get("/api/v1/runs/" + run_id)
        self.assertEqual(run.json()["data"]["state"], "awaiting_input")
        cancelled = self.client.post("/api/v1/runs/" + run_id + "/cancel", json={}, headers=headers)
        self.assertEqual(cancelled.status_code, 202)
        self.assertEqual(cancelled.json()["data"]["state"], "cancelled")
        self.assertEqual(self.client.post("/api/v1/runs/" + run_id + "/cancel", json={}, headers=headers).status_code, 202)
        self.assertEqual(self.client.get("/api/v1/runs/not-an-id").status_code, 400)
        self.assertEqual(self.client.get("/api/v1/history?limit=1&limit=2").status_code, 400)

    def test_settings_preservation_and_strict_upload_metadata(self):
        headers = self.pair()
        patch = {"schema_version": "1.0.0", "expected_revision": 0, "default_preserve_evidence": True}
        self.assertEqual(self.client.patch("/api/v1/settings", json=patch, headers=headers).status_code, 400)
        request = {"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False, "profile_id": "static-mime-v1"}
        created = self.client.post("/api/v1/investigations", json=request, headers=headers).json()["data"]
        url = "/api/v1/investigations/" + created["id"] + "/input"
        self.assertEqual(self.client.put(url, content=b"fixture", headers=headers | {"Content-Type": "text/plain"}).status_code, 415)
        self.assertEqual(self.client.put(url, content=b"fixture", headers=headers | {"Content-Type": "application/octet-stream", "Content-Encoding": "gzip"}).status_code, 415)
        self.assertEqual(self.client.put(url, content=b"", headers=headers | {"Content-Type": "application/octet-stream", "Content-Length": "4194305"}).status_code, 413)

    def test_browser_pages_logout_and_session_revocation(self):
        headers = self.pair()
        for path in ("/", "/new", "/history", "/settings", "/diagnostics"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertIn("PhishKeen", response.text)
        self.assertEqual(self.client.post("/logout", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/capabilities").status_code, 401)

    def test_remote_host_and_unbounded_queue_configuration_rejected(self):
        for changes in ({"host":"0.0.0.0:18766"}, {"queue_size":0}, {"queue_size":10}, {"upload_ms":0}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                Config(self.config.state,self.config.image,**changes)
