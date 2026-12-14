"""Synthetic HTTP security harness. Not the production session implementation."""
import html
import secrets
import time
from http.cookies import SimpleCookie

HOST = "localhost:18765"
ORIGIN = "http://" + HOST
CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"


class Security:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.paired = False
        self.pair_expiry = clock() + 300
        self.sessions = {}

    def headers(self):
        return {"Content-Security-Policy": CSP, "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer"}

    def check(self, method, path, headers, body):
        if headers.get("Host") != HOST or any(k.lower().startswith("x-forwarded-")
                                              or k.lower() == "forwarded" for k in headers):
            return 403, {}, "rejected host/forwarding"
        if path.startswith(("http:", "https:", "//")) or not path.startswith("/"):
            return 400, {}, "request target"
        if method not in ("GET", "POST"):
            return 405, {}, "method"
        if method == "POST" and headers.get("Origin") != ORIGIN:
            return 403, {}, "origin"
        if method == "GET":
            if path != "/":
                return 405, {}, "no mutating GET"
            return 200, {}, "<pre>" + html.escape(body or '<img src="https://example.test/pixel" onerror="alert(1)">') + "</pre><code>hxxps://example[.]test/login</code>"
        if path == "/pair":
            if self.paired or self.clock() >= self.pair_expiry or body != "synthetic-poc-code":
                return 403, {}, "pairing rejected"
            self.paired = True
            token, csrf = secrets.token_hex(24), secrets.token_hex(24)
            self.sessions[token] = (csrf, self.clock() + 60)
            # HTTP-only demonstration: Secure-cookie/HTTPS decision stays OPEN.
            return 200, {"Set-Cookie": f"poc_session={token}; HttpOnly; SameSite=Strict; Path=/"}, csrf
        cookies = SimpleCookie()
        try:
            cookies.load(headers.get("Cookie", ""))
            token = cookies["poc_session"].value
            csrf, expiry = self.sessions[token]
        except (KeyError, ValueError):
            return 401, {}, "session"
        if self.clock() >= expiry:
            self.sessions.pop(token, None)
            return 401, {}, "expired"
        if not secrets.compare_digest(headers.get("X-CSRF-Token", ""), csrf):
            return 403, {}, "csrf"
        if path == "/logout":
            self.sessions.pop(token, None)
            return 200, {"Set-Cookie": "poc_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"}, "logged out"
        if path == "/mutate":
            return 200, {}, "synthetic mutation accepted"
        return 404, {}, "route"
