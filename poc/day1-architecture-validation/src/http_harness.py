import http.client
import http.server
import socket
import socketserver
import threading
from browser import Security
from protocol import OwnedEndpoint


class BoundedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # Avoid HTTPServer's reverse-DNS lookup: the harness needs no DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]

    def __init__(self, address, handler, unix=False):
        if unix:
            self.address_family = socket.AF_UNIX
        self.slots = threading.BoundedSemaphore(8)
        if unix:
            self.endpoint = OwnedEndpoint(address, 20001)
            super().__init__(address, handler, bind_and_activate=False)
            self.socket.close()
            self.socket = self.endpoint.socket
            self.server_name, self.server_port = "localhost", 0
        else:
            super().__init__(address, handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def parse_request(self):
        valid = super().parse_request()
        # BaseHTTPRequestHandler normalizes // before routing; inspect original.
        pieces = self.raw_requestline.split()
        if valid and len(pieces) > 1 and pieces[1].startswith(b"//"):
            self.send_error(400, "invalid target")
            return False
        return valid

    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, *_):
        pass

    def respond(self, status, headers, body):
        body = body.encode()
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def payload(self):
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
            raise ValueError("framing")
        if len(self.headers.get_all("Host", [])) != 1:
            raise ValueError("host count")
        if any(len(self.headers.get_all(k, [])) > 1 for k in ("Origin", "Cookie", "X-CSRF-Token")):
            raise ValueError("duplicate header")
        count = int(self.headers.get("Content-Length", "0"))
        if not 0 <= count <= 4096:
            raise ValueError("body bound")
        value = self.rfile.read(count)
        if len(value) != count:
            raise ValueError("incomplete")
        return value.decode("utf-8")

    def do_CONNECT(self):
        self.respond(405, {}, "no proxy")

    def do_OPTIONS(self):
        self.respond(405, {}, "no CORS")


class AppHandler(Handler):
    security = Security()
    guard = threading.Lock()

    def route(self):
        try:
            body = self.payload()
        except (ValueError, OSError):
            self.respond(400, {}, "invalid request")
            return
        with self.guard:
            status, extra, value = self.security.check(self.command, self.path, dict(self.headers), body)
        self.respond(status, self.security.headers() | extra, value)

    do_GET = route
    do_POST = route


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(2)
        self.sock.connect("/http/app.sock")


class IngressHandler(Handler):
    def route(self):
        if (not self.path.startswith("/") or self.path.startswith("//")
                or self.headers.get("Upgrade") or self.headers.get("Proxy-Connection")
                or self.headers.get("Connection", "").lower() == "upgrade"):
            self.respond(400, {}, "no proxy or tunnel")
            return
        try:
            body = self.payload()
            upstream = UnixConnection("fixed-unix-upstream", timeout=2)
            upstream.request(self.command, self.path, body.encode(), dict(self.headers))
            response = upstream.getresponse()
            value = response.read(16385)
            if len(value) > 16384:
                raise ValueError("upstream bound")
            extra = {k: v for k, v in response.getheaders()
                     if k.lower() not in ("content-length", "content-type", "server", "date", "connection")}
            self.respond(response.status, extra, value.decode())
        except (OSError, ValueError, http.client.HTTPException):
            self.respond(502, {}, "fixed upstream unavailable")
        finally:
            if "upstream" in locals():
                upstream.close()

    do_GET = route
    do_POST = route
