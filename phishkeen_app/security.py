"""Loopback-only browser session authority and pure ASGI request guards."""
import hashlib
import hmac
from http.cookies import SimpleCookie
import os
import secrets
import threading
import time

from starlette.responses import JSONResponse, RedirectResponse
from phishkeen_contracts.validation import ROUTES, public_error, require

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class Sessions:
    def __init__(self, root):
        self.key = secrets.token_bytes(32)
        self.code = secrets.token_urlsafe(24)
        self.code_deadline = time.monotonic() + 600
        self.records, self.bootstraps = {}, {}
        self.pairing_denials = {}
        self.attempts = []
        self.lock = threading.RLock()
        self.path = root / "pairing.code"
        if self.path.exists():
            require(not self.path.is_symlink() and self.path.is_file(), "STATE_PERMISSIONS")
            self.path.unlink()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(self.code)
            stream.flush()
            os.fsync(stream.fileno())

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

    def pairing_diagnostic(self, code, stage, record):
        require(code in ROUTES["error_status"] and stage in {"FORM", "GUARD"}, "INVALID_REQUEST")
        category = "PAIR_" + stage + "_" + code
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
            self.attempts = [t for t in self.attempts if now - t < 60]
            require(len(self.attempts) < 5, "UNAUTHORIZED")
            self.attempts.append(now)
            require(isinstance(cookie, str) and self.bootstraps.get(cookie, 0) > now
                    and isinstance(token, str) and hmac.compare_digest(hmac.new(self.key, cookie.encode(), hashlib.sha256).hexdigest(), token), "CSRF_FAILED")
            require(self.code is not None and now < self.code_deadline and isinstance(code, str)
                    and hmac.compare_digest(code, self.code), "UNAUTHORIZED")
            self.bootstraps.pop(cookie)
            self.code = None
            self.path.unlink(missing_ok=True)
            self.records = {k:v for k,v in self.records.items() if v["expires"] > now}
            require(len(self.records) < 64, "QUEUE_BUSY")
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
            require(headers.get("origin", self.config.origin) == self.config.origin, "CSRF_FAILED")
            require(headers.get("sec-fetch-site", "none") in {"same-origin", "none"}, "CSRF_FAILED")
            method, path = scope["method"], scope["path"]
            require(method in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}, "INVALID_REQUEST")
            if method not in {"GET", "HEAD"}:
                require(headers.get("origin") == self.config.origin, "CSRF_FAILED")
            value = cookies(headers.get("cookie", ""))
            scope.setdefault("state", {})["cookies"] = value
            public = path in {"/pair", "/health"} or path.startswith("/assets/")
            if not public:
                record = self.sessions.session(value.get("pk_session"))
                scope["state"]["session"] = record
                if method not in {"GET", "HEAD"}:
                    require(hmac.compare_digest(headers.get("x-csrf-token", ""), record["csrf"]), "CSRF_FAILED")
        except Exception as error:
            code = getattr(error, "code", "INVALID_REQUEST")
            if code not in ROUTES["error_status"]: code = "INVALID_REQUEST"
            if code == "UNAUTHORIZED" and scope["method"] == "GET" and b"text/html" in dict(scope["headers"]).get(b"accept", b""):
                response = RedirectResponse("/pair", status_code=303)
            else:
                envelope = public_error(code)
                if scope["path"] == "/pair" and self.diagnostic is not None:
                    envelope["error"]["diagnostic_id"] = self.sessions.pairing_diagnostic(code, "GUARD", self.diagnostic)
                response = JSONResponse(envelope, status_code=ROUTES["error_status"][code])
            return await response(scope, receive, secured_send)
        await self.app(scope, receive, secured_send)
