"""Buffered SSL files do not own their TLS connection."""

import io

from M2Crypto import SSL, httpslib
from tests import loopback, unittest
from tests.test_proxy import trusted_context


class SSLMakefileTests(unittest.TestCase):
    body = b"one\ntwo\n"
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n"

    def test_https_keepalive(self):
        for name, answer in (
            ("content-length", [self.head, self.body[:3], self.body[3:]]),
            (
                "chunked",
                [loopback.CHUNKED_HEAD, b"3\r\none\r\n", b"5\r\n\ntwo\n\r\n0\r\n\r\n"],
            ),
        ):
            with self.subTest(framing=name):
                ctx = trusted_context()
                try:
                    with loopback.ScriptedHTTPSServer([answer] * 3) as server:
                        conn = httpslib.HTTPSConnection(
                            "localhost", server.port, ssl_context=ctx, timeout=3
                        )
                        sock = None
                        try:
                            for index in range(3):
                                conn.request("GET", "/%d" % index)
                                if sock is None:
                                    sock = conn.sock
                                self.assertIs(conn.sock, sock)
                                response = conn.getresponse()
                                self.assertEqual(response.read(), self.body)
                                response.close()
                                response.close()
                                self.assertFalse(sock.closed)
                        finally:
                            if conn.sock is not None:
                                conn.sock.close()
                        server.thread.join(4)
                    self.assertEqual(len(server.requests), 3)
                    self.assertEqual(server.closed, [True])
                finally:
                    ctx.close()

    def connect(self, ctx, server):
        conn = SSL.Connection(ctx)
        conn.host = "localhost"
        conn.set_tlsext_host_name("localhost")
        conn.settimeout(3)
        conn.connect(("127.0.0.1", server.port))
        return conn

    def read_response(self, file):
        self.assertEqual(file.readline(), b"HTTP/1.1 200 OK\r\n")
        self.assertEqual(file.readline(), b"Content-Length: 8\r\n")
        self.assertEqual(file.readline(), b"\r\n")
        self.assertEqual(file.read(3), self.body[:3])
        self.assertEqual(file.read(5), self.body[3:])

    def test_binary_modes(self):
        for mode, expected in (
            ("rb", io.BufferedReader),
            ("wb", io.BufferedWriter),
            ("rwb", io.BufferedRWPair),
            ("wrb", io.BufferedRWPair),
        ):
            with self.subTest(mode=mode):
                ctx = trusted_context()
                try:
                    with loopback.ScriptedHTTPSServer(
                        [[self.head, self.body]]
                    ) as server:
                        conn = self.connect(ctx, server)
                        file = conn.makefile(mode)
                        try:
                            self.assertIsInstance(file, expected)
                            request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
                            if "w" in mode:
                                file.write(request)
                                file.flush()
                            else:
                                conn.send(request)
                            if "r" in mode:
                                self.read_response(file)
                            else:
                                file.close()
                                self.assertFalse(conn.closed)
                                reader = conn.makefile("rb")
                                try:
                                    self.read_response(reader)
                                finally:
                                    reader.close()
                            file.close()
                            file.close()
                            self.assertFalse(conn.closed)
                        finally:
                            conn.close()
                            file.close()
                        self.assertEqual(conn.socket.fileno(), -1)
                        server.thread.join(4)
                    self.assertEqual(server.closed, [True])
                finally:
                    ctx.close()

    def test_multiple_files_and_explicit_connection_close(self):
        ctx = trusted_context()
        try:
            with loopback.ScriptedHTTPSServer([[self.head, self.body]]) as server:
                conn = self.connect(ctx, server)
                reader = conn.makefile("rb")
                other = conn.makefile("rb")
                writer = conn.makefile("wb")
                try:
                    writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    writer.close()
                    self.assertFalse(conn.closed)
                    self.read_response(reader)
                    reader.close()
                    self.assertFalse(conn.closed)
                    self.assertFalse(other.closed)
                    conn.close()
                    self.assertEqual(conn.socket.fileno(), -1)
                finally:
                    conn.close()
                    reader.close()
                    writer.close()
                    other.close()
                server.thread.join(4)
            self.assertEqual(server.closed, [True])
        finally:
            ctx.close()

    def test_connection_close_response_stays_readable(self):
        ctx = trusted_context()
        try:
            with loopback.HTTPSServer(body=self.body) as server:
                conn = httpslib.HTTPSConnection(
                    "localhost", server.port, ssl_context=ctx, timeout=3
                )
                try:
                    conn.request("GET", "/")
                    response = conn.getresponse()
                    self.assertTrue(response.will_close)
                    self.assertEqual(response.read(), self.body)
                    response.close()
                finally:
                    if conn.sock is not None:
                        conn.sock.close()
        finally:
            ctx.close()

    def test_abandoned_response_and_explicit_close(self):
        ctx = trusted_context()
        try:
            with loopback.ScriptedHTTPSServer([[self.head, self.body]]) as server:
                conn = httpslib.HTTPSConnection(
                    "localhost", server.port, ssl_context=ctx, timeout=3
                )
                try:
                    conn.request("GET", "/")
                    response = conn.getresponse()
                    self.assertEqual(response.read(3), self.body[:3])
                    response.close()
                    self.assertFalse(conn.sock.closed)
                finally:
                    if conn.sock is not None:
                        conn.sock.close()
                server.thread.join(4)
            self.assertEqual(server.closed, [True])
        finally:
            ctx.close()

    def test_invalid_arguments_leave_connection_open(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            for mode in ("r", "w", "b", "", "r+b", "rrb", "garbage"):
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        conn.makefile(mode)
                    self.assertFalse(conn.closed)
            with self.assertRaises(ValueError):
                conn.makefile("rb", 0)
            self.assertFalse(conn.closed)
        finally:
            conn.close()
            ctx.close()
