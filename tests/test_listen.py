#!/usr/bin/env python3
# Copyright (c) 2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for the web interface's request handler (modules/listen.py):
HTTPS tried on the plain HTTP port isn't logged, other bad requests are. Runs
without root:

    python3 tests/test_listen.py
"""

import socket
import threading
import unittest

import support  # noqa: F401

from werkzeug.serving import make_server

from modules import listen


def hello(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"hello"]


class RequestLog(unittest.TestCase):
    def setUp(self):
        self.srv = make_server("127.0.0.1", 0, hello, request_handler=listen.RequestHandler)
        thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.srv.shutdown)

    def send(self, data):
        with socket.create_connection(("127.0.0.1", self.srv.server_port), timeout=10) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            return b"".join(iter(lambda: s.recv(4096), b""))

    def test_https_on_the_http_port_not_logged(self):
        # Random bytes decide how http.server reads a handshake: as one word,
        # a bad version (the message has only the last word) or HTTP/0.9
        for data in (b"\x16\x03\x01\x05\xf8\x01\n", b"\x16\x03\x01 a b\n", b"\x16\x03\x01 a\n"):
            with self.subTest(data), self.assertNoLogs("werkzeug", "ERROR"):
                self.assertIn(b"400", self.send(data))

    def test_other_bad_requests_logged(self):
        with self.assertLogs("werkzeug", "ERROR") as log:
            self.assertIn(b"400", self.send(b"nonsense\n"))
        self.assertIn("Bad request syntax ('nonsense')", log.output[0])

    def test_requests_answered(self):
        self.assertTrue(self.send(b"GET / HTTP/1.0\r\n\r\n").endswith(b"hello"))


if __name__ == "__main__":
    unittest.main()
