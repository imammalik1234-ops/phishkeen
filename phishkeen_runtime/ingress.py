"""Fixed-upstream loopback ingress. No general forward proxy or request logging."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import signal
import socket
import threading
import time
import uuid

HOST = "127.0.0.1:18766"
MAXIMUM = 4194304


class Upstream(http.client.HTTPConnection):
    def __init__(self): super().__init__("fixed-unix-upstream", timeout=60)
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/http/app.sock")


class Ingress(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = ""
    sys_version = ""

    def log_message(self, *args): pass
    def handle_expect_100(self):
        self.failure(400, "INVALID_REQUEST")
        return False

    def failure(self, status, code):
        raw = json.dumps({"schema_version": "1.0.0", "error": {"code": code,
            "message": "The request could not be completed. See the diagnostic identifier.",
            "retryable": code in {"WORKER_UNAVAILABLE", "UPLOAD_TIMEOUT"}, "diagnostic_id": "diag_" + str(uuid.uuid4())}}).encode()
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def dispatch(self):
        sent = False
        upstream = Upstream()
        try:
            names = [k.lower() for k in self.headers.keys()]
            if len(names) != len(set(names)) or len(names) > 64 or sum(len(k)+len(v) for k,v in self.headers.items()) > 16384:
                return self.failure(400, "INVALID_REQUEST")
            if self.headers.get("Host") != HOST: return self.failure(403, "FORBIDDEN")
            if self.command not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}: return self.failure(400, "INVALID_REQUEST")
            if not self.path.startswith("/") or self.path.startswith("//") or len(self.path) > 2048 or any(c in self.path for c in "\r\n\x00"):
                return self.failure(400, "INVALID_REQUEST")
            if any(k in names for k in ("transfer-encoding", "upgrade", "forwarded", "proxy-authorization", "proxy-connection")) or any(k.startswith("x-forwarded-") for k in names):
                return self.failure(400, "INVALID_REQUEST")
            length = self.headers.get("Content-Length", "0")
            if not length.isascii() or not length.isdecimal() or len(length) > 10: return self.failure(400, "INVALID_REQUEST")
            length = int(length)
            upload = self.command == "PUT" and re.fullmatch(r"/api/v1/investigations/inv_[a-f0-9-]+/input", self.path)
            if length > (MAXIMUM if upload else 8192): return self.failure(413, "UPLOAD_TOO_LARGE")
            if self.command in {"GET", "HEAD", "DELETE"} and length: return self.failure(400, "INVALID_REQUEST")
            upstream.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            allowed = {"host", "cookie", "origin", "content-type", "content-encoding", "x-csrf-token", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "accept"}
            for name, value in self.headers.items():
                if name.lower() in allowed: upstream.putheader(name, value)
            upstream.putheader("Content-Length", str(length))
            upstream.putheader("Connection", "close")
            upstream.endheaders()
            deadline = time.monotonic() + 120
            remaining = length
            while remaining:
                seconds = min(10, deadline - time.monotonic())
                if seconds <= 0: raise TimeoutError()
                self.connection.settimeout(seconds)
                raw = self.rfile.read(min(65536, remaining))
                if not raw: raise EOFError()
                upstream.send(raw)
                remaining -= len(raw)
            response = upstream.getresponse()
            if response.getheader("Transfer-Encoding") is not None: raise ValueError("UPSTREAM_FRAMING")
            size = int(response.getheader("Content-Length", "-1"))
            if not 0 <= size <= 8388608: raise ValueError("UPSTREAM_LIMIT")
            self.send_response_only(response.status)
            for name, value in response.getheaders():
                if name.lower() not in {"connection", "server", "date", "transfer-encoding"}: self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            sent = True
            remaining = 0 if self.command == "HEAD" else size
            deadline = time.monotonic() + 60
            while remaining:
                upstream.sock.settimeout(max(0.01, deadline - time.monotonic())) if upstream.sock else None
                if time.monotonic() >= deadline: raise TimeoutError()
                raw = response.read(min(65536, remaining))
                if not raw: raise EOFError()
                self.wfile.write(raw)
                remaining -= len(raw)
        except (TimeoutError, socket.timeout):
            if not sent: self.failure(408, "UPLOAD_TIMEOUT")
        except EOFError:
            if not sent: self.failure(400, "UPLOAD_INCOMPLETE")
        except Exception:
            if not sent: self.failure(503, "WORKER_UNAVAILABLE")
        finally:
            upstream.close()
            self.close_connection = True

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_CONNECT = dispatch


class Server(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, *args):
        self.capacity = threading.BoundedSemaphore(16)
        super().__init__(*args)
    def process_request(self, request, client_address):
        request.settimeout(10)
        if not self.capacity.acquire(blocking=False):
            request.close()
            return
        try: super().process_request(request, client_address)
        except BaseException:
            self.capacity.release(); raise
    def process_request_thread(self, request, client_address):
        try: super().process_request_thread(request, client_address)
        finally: self.capacity.release()
    def handle_error(self, *args): pass


if __name__ == "__main__":
    server = Server(("0.0.0.0", 8080), Ingress)
    def shutdown(*args):
        threading.Thread(target=server.shutdown,daemon=True).start()
    for event in (signal.SIGTERM,signal.SIGINT):signal.signal(event,shutdown)
    try:server.serve_forever()
    finally:server.server_close()
