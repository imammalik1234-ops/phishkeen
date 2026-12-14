"""Actual HTTP-to-Unix forwarding of pairing security headers and cookies."""
import http.client
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socket
import socketserver
import tempfile
import threading
import unittest
from unittest.mock import patch

from phishkeen_runtime.ingress import HOST, Ingress, Server, Upstream


class IngressTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory(prefix="pk-ingress-", dir="/tmp"))
        self.received = []
        received = self.received

        class Application(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                received.append((dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
                body = b'{"connected":true}'
                self.send_response_only(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Set-Cookie", "pk_session=synthetic-session; HttpOnly; Path=/; SameSite=strict")
                self.send_header("Set-Cookie", "pk_bootstrap=; Max-Age=0; HttpOnly; Path=/; SameSite=strict")
                self.end_headers()
                self.wfile.write(body)

        upstream = socketserver.UnixStreamServer(str(Path(temporary) / "upstream.sock"), Application)
        self.run_server(upstream)

        def connect(connection):
            connection.sock = socket.socket(socket.AF_UNIX)
            connection.sock.settimeout(connection.timeout)
            connection.sock.connect(upstream.server_address)

        self.enterContext(patch.object(Upstream, "connect", connect))
        self.server = Server(("127.0.0.1", 0), Ingress)
        self.run_server(self.server)

    def run_server(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.addCleanup(close)

    def test_pairing_headers_body_and_separate_set_cookie_fields_preserved(self):
        body = json.dumps({"code": "synthetic-code", "csrf": "synthetic-token"}).encode()
        headers = {"Host": HOST, "Origin": "http://" + HOST, "Sec-Fetch-Site": "same-origin",
                   "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Content-Type": "application/json",
                   "Cookie": "pk_bootstrap=synthetic-bootstrap", "X-CSRF-Token": "synthetic-token"}
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        self.addCleanup(connection.close)
        connection.request("POST", "/pair", body=body, headers=headers)
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read()), {"connected": True})
        self.assertEqual(len([v for k,v in response.getheaders() if k.lower() == "set-cookie"]), 2)
        forwarded, actual = self.received[0]
        for name, value in headers.items():
            self.assertEqual(forwarded[name], value, name)
        self.assertEqual(actual, body)

    def test_forwarded_and_duplicate_host_are_rejected_before_upstream(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                connection = http.client.HTTPConnection(*self.server.server_address, timeout=5)
                self.addCleanup(connection.close)
                connection.putrequest("POST", "/pair", skip_host=True)
                connection.putheader("Host", HOST)
                connection.putheader("Host" if duplicate else "X-Forwarded-Host", HOST)
                connection.putheader("Content-Length", "0")
                connection.endheaders()
                response = connection.getresponse()
                self.assertEqual(response.status, 400)
                response.read()
        self.assertEqual(self.received, [])
