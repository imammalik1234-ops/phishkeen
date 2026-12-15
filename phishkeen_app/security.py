"""Loopback-only browser session authority and pure ASGI request guards."""
import hashlib
import hmac
from http.cookies import SimpleCookie
import os
import secrets
import threading
import time

from starlette.responses import JSONResponse, RedirectResponse
from phishkeen_contracts.validation import ContractError, ROUTES, public_error, require

PAIRING_MESSAGES = {
    "CODE_NOT_ISSUED": "Get a current code by running tools/phishkeen.py pair-code in your WSL terminal, then paste only the code here.",
    "CODE_EXPIRED": "This pairing code expired. Run tools/phishkeen.py pair-code again for a fresh code; you do not need to restart PhishKeen.",
    "CODE_CONSUMED": "This one-use code has already been used. Run tools/phishkeen.py pair-code again to connect another browser.",
    "CODE_MISMATCH": "This code is not current. Run tools/phishkeen.py pair-code again and paste only the code from its latest output.",
    "RATE_LIMITED": "Too many pairing attempts. Wait one minute, then run tools/phishkeen.py pair-code again before retrying.",
    "BOOTSTRAP_UNKNOWN": "This pairing page is no longer valid, or PhishKeen restarted. Reload this page, then obtain a current code with tools/phishkeen.py pair-code.",
    "BOOTSTRAP_EXPIRED": "This pairing page expired. Reload this page, then obtain a current code with tools/phishkeen.py pair-code.",
    "TOKEN_MISMATCH": "This pairing page could not be verified. Reload this page before entering a current code.",
    "BROWSER_ORIGIN": "Open http://127.0.0.1:18766/pair directly, reload it, and try again from that page.",
    "SESSION_CAPACITY": "Too many browsers are connected. Sign out of an existing browser or restart PhishKeen, then obtain a new pairing code.",
}


class PairingError(ContractError):
    def __init__(self, code, reason):
        require(reason in PAIRING_MESSAGES, "INVALID_REQUEST")
        super().__init__(code)
        self.reason = reason


def safe_equal(value, expected):
    return isinstance(value, str) and value.isascii() and len(value) <= 128 and hmac.compare_digest(value, expected)

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class Sessions:
    def __init__(self, root):
        self.key = secrets.token_bytes(32)
        # The live authority issues a code only when the local operator asks.
        self.code, self.code_deadline, self.code_state = None, 0, "unissued"
        self.records, self.bootstraps = {}, {}
        self.pairing_denials = {}
        self.attempts = []
        self.lock = threading.RLock()
        self.path = root / "pairing.code"
        if self.path.exists():
            require(not self.path.is_symlink() and self.path.is_file(), "STATE_PERMISSIONS")
            self.path.unlink()

    def _refresh(self, now):
        self.attempts = [t for t in self.attempts if now - t < 60]
        self.records = {k:v for k,v in self.records.items() if v["expires"] > now and now - v["used"] < 3600}
        if self.code_state == "active" and now >= self.code_deadline:
            self.code, self.code_state = None, "expired"

    def pairing_status(self):
        with self.lock:
            now = time.monotonic()
            self._refresh(now)
            return {"state": self.code_state, "expires_in_seconds": max(0, int(self.code_deadline - now)) if self.code else 0,
                    "rate_limited": len(self.attempts) >= 5}

    def issue_code(self):
        with self.lock:
            now = time.monotonic()
            self._refresh(now)
            if len(self.attempts) >= 5: raise PairingError("UNAUTHORIZED", "RATE_LIMITED")
            if len(self.records) >= 64: raise PairingError("QUEUE_BUSY", "SESSION_CAPACITY")
            # Repeated retrievals preserve an adequately fresh live code. Never
            # advertise an almost-expired, consumed or pre-restart credential.
            issued = self.code is None or self.code_deadline - now < 120
            if issued:
                self.code = secrets.token_urlsafe(24)
                self.code_deadline, self.code_state = now + 600, "active"
            return {"code": self.code, "expires_in_seconds": int(self.code_deadline - now), "issued": issued}

    def bootstrap(self, existing=None):
        with self.lock:
            now = time.monotonic()
            self.bootstraps = {k:v for k,v in self.bootstraps.items() if v > now}
            # Cookies are shared by tabs. Replacing a live nonce on every GET
            # invalidates the token in every previously displayed pairing form.
            # Reuse only a nonce already issued by this process; never adopt a
            # client-selected value or extend its original five-minute deadline.
            if isinstance(existing, str) and existing in self.bootstraps:
                return existing, hmac.new(self.key, existing.encode(), hashlib.sha256).hexdigest()
            require(len(self.bootstraps) < 64, "QUEUE_BUSY")
            cookie = secrets.token_urlsafe(32)
            self.bootstraps[cookie] = now + 300
            return cookie, hmac.new(self.key, cookie.encode(), hashlib.sha256).hexdigest()

    def pairing_diagnostic(self, code, stage, record, reason=None):
        require(code in ROUTES["error_status"] and stage in {"FORM", "GUARD"}, "INVALID_REQUEST")
        require(reason is None or reason in PAIRING_MESSAGES, "INVALID_REQUEST")
        category = "PAIR_" + stage + "_" + (reason or code)
        with self.lock:
            now = time.monotonic()
            previous = self.pairing_denials.get(category)
            # Bound unauthenticated diagnostic writes to one per category/minute.
            # The response ID always identifies a durable category record.
            if previous is not None and now - previous[0] < 60:
                return previous[1]
            diagnostic = record(category)
            self.pairing_denials[category] = (now, diagnostic)
            return diagnostic

    def pair(self, cookie, token, code):
        with self.lock:
            now = time.monotonic()
            self._refresh(now)
            if len(self.attempts) >= 5: raise PairingError("UNAUTHORIZED", "RATE_LIMITED")
            self.attempts.append(now)
            if not isinstance(cookie, str) or cookie not in self.bootstraps:
                raise PairingError("CSRF_FAILED", "BOOTSTRAP_UNKNOWN")
            if self.bootstraps[cookie] <= now: raise PairingError("CSRF_FAILED", "BOOTSTRAP_EXPIRED")
            if not safe_equal(token, hmac.new(self.key, cookie.encode(), hashlib.sha256).hexdigest()):
                raise PairingError("CSRF_FAILED", "TOKEN_MISMATCH")
            if self.code is None:
                raise PairingError("UNAUTHORIZED", {"expired":"CODE_EXPIRED", "consumed":"CODE_CONSUMED"}.get(self.code_state,"CODE_NOT_ISSUED"))
            if not safe_equal(code, self.code): raise PairingError("UNAUTHORIZED", "CODE_MISMATCH")
            if len(self.records) >= 64: raise PairingError("QUEUE_BUSY", "SESSION_CAPACITY")
            self.bootstraps.pop(cookie)
            self.code, self.code_state = None, "consumed"
            session = secrets.token_urlsafe(32)
            self.records[session] = {"csrf": secrets.token_urlsafe(32), "expires": now + 28800, "used": now}
            return session

    def session(self, cookie):
        with self.lock:
            record = self.records.get(cookie)
            now = time.monotonic()
            require(record is not None and record["expires"] > now and now - record["used"] < 3600, "UNAUTHORIZED")
            record["used"] = now
            return record


def cookies(raw):
    require(len(raw) <= 4096, "INVALID_REQUEST")
    cookie = SimpleCookie()
    cookie.load(raw)
    for name in ("pk_session", "pk_bootstrap"):
        require(sum(item.strip().startswith(name + "=") for item in raw.split(";")) <= 1, "INVALID_REQUEST")
    return {k:v.value for k,v in cookie.items()}


class SecurityMiddleware:
    def __init__(self, app, *, config, sessions, diagnostic=None):
        self.app, self.config, self.sessions = app, config, sessions
        self.diagnostic = diagnostic

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            return await self.app(scope, receive, send)
        async def secured_send(message):
            if message["type"] == "http.response.start":
                message = dict(message, headers=list(message.get("headers", [])) + [(k.lower().encode(), v.encode()) for k,v in HEADERS.items()])
            await send(message)
        try:
            headers = {}
            for name, value in scope["headers"]:
                name = name.decode("ascii").lower()
                require(name not in headers or name not in {"host", "origin", "cookie", "content-length", "content-type", "x-csrf-token", "sec-fetch-site"}, "INVALID_REQUEST")
                require(name != "forwarded" and not name.startswith("x-forwarded-") and name not in {"transfer-encoding", "upgrade"}, "INVALID_REQUEST")
                headers[name] = value.decode("latin-1")
            require(headers.get("host") == self.config.host, "FORBIDDEN")
            if (headers.get("origin", self.config.origin) != self.config.origin
                    or headers.get("sec-fetch-site", "none") not in {"same-origin", "none"}):
                raise PairingError("CSRF_FAILED", "BROWSER_ORIGIN")
            method, path = scope["method"], scope["path"]
            require(method in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}, "INVALID_REQUEST")
            if method not in {"GET", "HEAD"}:
                if headers.get("origin") != self.config.origin: raise PairingError("CSRF_FAILED", "BROWSER_ORIGIN")
            value = cookies(headers.get("cookie", ""))
            scope.setdefault("state", {})["cookies"] = value
            public = path in {"/pair", "/health"} or path.startswith("/assets/")
            if not public:
                record = self.sessions.session(value.get("pk_session"))
                scope["state"]["session"] = record
                if method not in {"GET", "HEAD"}:
                    require(safe_equal(headers.get("x-csrf-token", ""), record["csrf"]), "CSRF_FAILED")
        except Exception as error:
            code = getattr(error, "code", "INVALID_REQUEST")
            if code not in ROUTES["error_status"]: code = "INVALID_REQUEST"
            if code == "UNAUTHORIZED" and scope["method"] == "GET" and b"text/html" in dict(scope["headers"]).get(b"accept", b""):
                response = RedirectResponse("/pair", status_code=303)
            else:
                envelope = public_error(code)
                if scope["path"] == "/pair" and self.diagnostic is not None:
                    reason = getattr(error,"reason",None)
                    envelope["error"]["diagnostic_id"] = self.sessions.pairing_diagnostic(code, "GUARD", self.diagnostic, reason)
                    if reason: envelope["error"]["message"] = PAIRING_MESSAGES[reason]
                response = JSONResponse(envelope, status_code=ROUTES["error_status"][code])
            return await response(scope, receive, secured_send)
        await self.app(scope, receive, secured_send)
