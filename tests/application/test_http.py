from pathlib import Path
import re
import tempfile
import time
import unittest
from unittest.mock import patch

from starlette.testclient import TestClient
from phishkeen_app.application import create_app
from phishkeen_app.config import Config
from phishkeen_contracts.validation import ContractError


class HTTPTests(unittest.TestCase):
    def test_consumer_examples_and_guidance_do_not_create_real_investigations(self):
        self.pair()
        before = self.app.state.manager.store.history()
        for path, content in [('/url','NOT A DETECTION SERVICE'),('/examples','FIXED SYNTHETIC'),('/examples/account-pressure','SYNTHETIC DEMONSTRATION'),('/learn','Verify through another channel')]:
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertIn(content, response.text)
            self.assertIn("connect-src 'self'", response.headers['content-security-policy'])
        self.assertEqual(self.app.state.manager.store.history(), before)
        self.assertEqual(self.client.get('/examples/unregistered-example').status_code,404)

    def test_product_pages_navigation_errors_assets_and_empty_filters(self):
        self.pair()
        for path, text in [('/', 'No investigations yet'), ('/new', 'Choose what stays'), ('/history', 'No investigations yet'), ('/settings', 'Disconnect this browser'), ('/diagnostics', 'Analyzer availability')]:
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertIn(text, response.text)
            self.assertIn('Skip to content', response.text)
            self.assertIn('aria-label="Main"', response.text)
        response = self.client.get('/missing-view', headers={'Accept': 'text/html'})
        self.assertEqual(response.status_code, 404)
        self.assertIn('This view is unavailable', response.text)
        self.assertIn("frame-ancestors 'none'", response.headers['content-security-policy'])
        asset = self.client.get('/assets/mark.svg')
        self.assertEqual(asset.status_code, 200)
        self.assertIn('image/svg+xml', asset.headers['content-type'])
        self.assertEqual(self.client.get('/assets/unapproved.svg').status_code, 404)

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
        self.app.state.sessions.issue_code()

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

    def test_another_pairing_page_and_redirect_do_not_invalidate_displayed_form(self):
        first = self.client.get("/pair")
        token = re.search(r'<meta name="csrf" content="([^"]+)"', first.text)[1]
        cookie = self.client.cookies.get("pk_bootstrap")
        deadline = self.app.state.sessions.bootstraps[cookie]
        for path in ("/pair", "/", "/pair"):
            page = self.client.get(path, headers={"Accept": "text/html"})
            self.assertEqual(self.client.cookies.get("pk_bootstrap"), cookie)
            self.assertIn('content="' + token + '"', page.text)
            self.assertEqual(self.app.state.sessions.bootstraps[cookie], deadline)
        response = self.client.post("/pair", json={"code": self.app.state.sessions.code, "csrf": token}, headers={"Origin": self.config.origin})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertIn("Investigations", self.client.get("/").text)

    def test_unknown_expired_and_restarted_bootstraps_are_not_adopted(self):
        sessions = self.app.state.sessions
        cookie, token = sessions.bootstrap("client-selected-nonce")
        self.assertNotEqual(cookie, "client-selected-nonce")
        deadline = sessions.bootstraps[cookie]
        with patch("phishkeen_app.security.time.monotonic", return_value=deadline + 1):
            replacement, _ = sessions.bootstrap(cookie)
        self.assertNotEqual(replacement, cookie)
        with self.assertRaisesRegex(ContractError, "CSRF_FAILED"):
            sessions.pair(cookie, token, sessions.code)
        # A new application has different in-memory authority, even with the
        # same persistent directory and browser-supplied cookie/token.
        from phishkeen_app.security import Sessions
        restarted = Sessions(self.config.state)
        replacement, _ = restarted.bootstrap(cookie)
        self.assertNotEqual(replacement, cookie)
        with self.assertRaisesRegex(ContractError, "CSRF_FAILED"):
            restarted.pair(cookie, token, restarted.code)

    def test_pairing_still_requires_matching_cookie_token_origin_and_fetch_site(self):
        page = self.client.get("/pair")
        token = re.search(r'<meta name="csrf" content="([^"]+)"', page.text)[1]
        code = self.app.state.sessions.code
        headers = {"Origin": self.config.origin}
        # A second independent cookie cannot authenticate another browser's form.
        other, _ = self.app.state.sessions.bootstrap()
        response = self.client.post("/pair", json={"code": code, "csrf": token}, headers=headers | {"Cookie": "pk_bootstrap=" + other})
        self.assertEqual(response.status_code, 403)
        for changed in ({}, {"Origin": "https://example.invalid"}, headers | {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(self.client.post("/pair", json={"code": code, "csrf": token}, headers=changed).status_code, 403)
        response = self.client.post("/pair", json={"code": code, "csrf": token}, headers=headers | {"Cookie": ""})
        self.assertEqual(response.status_code, 403)
        response = self.client.post("/pair", json={"code": code, "csrf": token}, headers=headers)
        self.assertEqual(response.status_code, 200)

    def test_pairing_error_identifiers_resolve_to_bounded_content_free_diagnostics(self):
        self.client.get("/pair")
        response = self.client.post("/pair", json={"code": self.app.state.sessions.code, "csrf": "wrong"}, headers={"Origin": self.config.origin})
        diagnostic = response.json()["error"]["diagnostic_id"]
        repeated = self.client.post("/pair", json={"code": "wrong", "csrf": "wrong"}, headers={"Origin": self.config.origin})
        self.assertEqual(repeated.json()["error"]["diagnostic_id"], diagnostic)
        guard = self.client.post("/pair", json={}, headers={"Origin": "https://example.invalid"})
        rows = dict(self.app.state.manager.store.db.execute("SELECT id,code FROM diagnostics"))
        self.assertEqual(rows[diagnostic], "PAIR_FORM_TOKEN_MISMATCH")
        self.assertEqual(rows[guard.json()["error"]["diagnostic_id"]], "PAIR_GUARD_BROWSER_ORIGIN")
        self.assertEqual(len(rows), 2)

    def test_expired_code_reports_exact_reason_and_operator_recovers_without_restart(self):
        from phishkeen_app.operator import request
        page=self.client.get("/pair")
        token=re.search(r'<meta name="csrf" content="([^"]+)"',page.text)[1]
        code=self.app.state.sessions.code
        self.app.state.sessions.code_deadline=time.monotonic()-1
        denied=self.client.post("/pair",json={"code":code,"csrf":token},headers={"Origin":self.config.origin})
        self.assertEqual(denied.status_code,401)
        self.assertIn("expired",denied.json()["error"]["message"])
        self.assertIn("pair-code",denied.json()["error"]["message"])
        diagnostic=denied.json()["error"]["diagnostic_id"]
        row=self.app.state.manager.store.db.execute("SELECT code FROM diagnostics WHERE id=?",(diagnostic,)).fetchone()
        self.assertEqual(row[0],"PAIR_FORM_CODE_EXPIRED")
        fresh=request(self.config.state/"pairing.sock","code")["data"]["code"]
        self.assertTrue(fresh!=code)
        self.assertEqual(self.client.post("/pair",json={"code":fresh,"csrf":token},headers={"Origin":self.config.origin}).status_code,200)

    def test_already_connected_browser_pair_page_returns_dashboard(self):
        self.pair()
        response=self.client.get("/pair",follow_redirects=False)
        self.assertEqual(response.status_code,303)
        self.assertEqual(response.headers["location"],"/")
        self.assertIn("Investigations",self.client.get("/pair").text)

    def test_unissued_code_has_operator_instructions_and_no_bearer_endpoint(self):
        self.app.state.sessions.code=None
        self.app.state.sessions.code_state="unissued"
        page=self.client.get("/pair")
        token=re.search(r'<meta name="csrf" content="([^"]+)"',page.text)[1]
        response=self.client.post("/pair",json={"code":"wrong","csrf":token},headers={"Origin":self.config.origin})
        self.assertEqual(response.status_code,401)
        self.assertIn("pair-code",response.json()["error"]["message"])
        self.assertEqual(self.client.get("/state/pairing.sock").status_code,401)

    def test_closed_create_contract_lifecycle_and_cancel(self):
        headers = self.pair()
        request = {"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False, "profile_id": "static-threat-v1"}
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
        request = {"schema_version": "1.0.0", "input_kind": "eml", "preserve_evidence": False, "profile_id": "static-threat-v1"}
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
