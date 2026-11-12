"""Chunked HTTPS responses through m2urllib2 and httpslib over loopback.

m2urllib2 reads responses through RefCountingSSLConnection.makefile(),
whose file object must decrement the connection's reference count when
http.client finishes or abandons a body. These tests cover chunk
framing split across TLS records, every reading API, closing at each
point and failures, directly and through a CONNECT proxy.
"""

import http.client
import os
import socket
import time
import urllib.request

from M2Crypto import SSL, m2urllib2
from tests import loopback, unittest
from tests.loopback import CHUNKED_HEAD, chunked
from tests.test_proxy import NoProxyEnvironment, trusted_context

CHUNKS = (b"first chunk\n", b"x" * 3000, b"second line\n", b"last")
BODY = b"".join(CHUNKS)
ENCODED = chunked(*CHUNKS)


def byte_writes(data):
    return [data[i : i + 1] for i in range(len(data))]


class ChunkedResponseTests(NoProxyEnvironment):
    """Chunked bodies are decoded and the connection is released."""

    bound = 5.0

    def open(self, server, timeout=5):
        opener = m2urllib2.build_opener(
            trusted_context(), urllib.request.ProxyHandler({})
        )
        return opener.open("https://localhost:%d/" % server.port, timeout=timeout)

    def fetch(self, writes, read=lambda response: response.read(), **kwargs):
        with loopback.ScriptedHTTPSServer([writes], **kwargs) as server:
            response = self.open(server)
            try:
                data = read(response)
            finally:
                response.close()
            server.thread.join(server.close_limit + 2)
        return data, server

    def test_record_layouts(self):
        layouts = (
            ("one record", [CHUNKED_HEAD + ENCODED]),
            ("head then body", [CHUNKED_HEAD, ENCODED]),
            (
                "one record per chunk",
                [CHUNKED_HEAD] + [chunked(c)[:-5] for c in CHUNKS] + [b"0\r\n\r\n"],
            ),
            # Size lines, data and CRLFs split at awkward places.
            (
                "split framing",
                [CHUNKED_HEAD + b"c", b"\r", b"\nfirst ch", b"unk\n\r", b"\nbb8\r\n"]
                + [ENCODED[22:2000], ENCODED[2000:-3], ENCODED[-3:]],
            ),
            ("byte by byte", byte_writes(CHUNKED_HEAD + ENCODED)),
        )
        for name, writes in layouts:
            with self.subTest(layout=name):
                self.assertEqual(b"".join(writes), CHUNKED_HEAD + ENCODED)
                data, server = self.fetch(writes, delay=0.0005)
                self.assertEqual(data, BODY)
                # Finishing the body releases the TLS connection at once.
                self.assertEqual(server.closed, [True])

    def test_extensions_and_trailers(self):
        body = (
            b"5;name=value\r\nhello\r\n"
            b'6;quoted="x;y"\r\n world\r\n'
            b"0\r\nX-Checksum: abc\r\nX-Other: 1\r\n\r\n"
        )
        data, server = self.fetch([CHUNKED_HEAD, body])
        self.assertEqual(data, b"hello world")
        self.assertEqual(server.closed, [True])

    def test_large_body(self):
        chunks = [os.urandom(16384) for _ in range(64)]
        writes = [CHUNKED_HEAD] + [chunked(c)[:-5] for c in chunks] + [b"0\r\n\r\n"]
        data, server = self.fetch(writes, delay=0)
        self.assertEqual(data, b"".join(chunks))
        self.assertEqual(server.closed, [True])

    def test_reading_apis(self):
        def small_reads(response):
            parts = []
            while True:
                part = response.read(7)
                if not part:
                    return b"".join(parts)
                self.assertLessEqual(len(part), 7)
                parts.append(part)

        def lines(response):
            return b"".join(line for line in response)

        def readline(response):
            parts = []
            while True:
                line = response.readline()
                if not line:
                    return b"".join(parts)
                parts.append(line)

        def readinto(response):
            buf = bytearray(len(BODY) + 10)
            view = memoryview(buf)
            total = 0
            while True:
                n = response.readinto(view[total:])
                if not n:
                    return bytes(buf[:total])
                total += n

        def mixed(response):
            return response.read(5) + response.readline() + response.read()

        for name, read in (
            ("read(7)", small_reads),
            ("iteration", lines),
            ("readline", readline),
            ("readinto", readinto),
            ("mixed", mixed),
        ):
            with self.subTest(api=name):
                data, server = self.fetch(
                    [CHUNKED_HEAD, ENCODED[:40], ENCODED[40:]], read=read
                )
                self.assertEqual(data, BODY)
                self.assertEqual(server.closed, [True])

    def test_read_after_end(self):
        def read_twice(response):
            data = response.read()
            self.assertEqual(response.read(), b"")
            self.assertEqual(response.read(10), b"")
            return data

        data, server = self.fetch([CHUNKED_HEAD + ENCODED], read=read_twice)
        self.assertEqual(data, BODY)
        self.assertEqual(server.closed, [True])

    def test_close_before_end(self):
        # Closing a partly read response must release the connection,
        # not wait for garbage collection or the rest of the body.
        def partial(response):
            return response.read(5)

        data, server = self.fetch(
            [CHUNKED_HEAD + ENCODED[:30]], read=partial, close_limit=2
        )
        self.assertEqual(data, BODY[:5])
        self.assertEqual(server.closed, [True])

    def test_truncated_body(self):
        for ending in ("abrupt", "notify"):
            with self.subTest(ending=ending):
                with loopback.ScriptedHTTPSServer(
                    [[CHUNKED_HEAD, ENCODED[:100]]], ending=ending
                ) as server:
                    response = self.open(server)
                    started = time.monotonic()
                    try:
                        with self.assertRaises(
                            (http.client.IncompleteRead, SSL.SSLError, OSError)
                        ):
                            response.read()
                    finally:
                        response.close()
                    self.assertLess(time.monotonic() - started, self.bound)

    def test_malformed_chunk_size(self):
        with loopback.ScriptedHTTPSServer(
            [[CHUNKED_HEAD, b"zz\r\nhello\r\n0\r\n\r\n"]], close_limit=2
        ) as server:
            response = self.open(server)
            try:
                with self.assertRaises((http.client.HTTPException, ValueError)):
                    response.read()
            finally:
                response.close()
            server.thread.join(4)
        self.assertEqual(server.closed, [True])

    def test_stalled_chunk_times_out(self):
        with loopback.ScriptedHTTPSServer(
            [[CHUNKED_HEAD, ENCODED[:50]]], close_limit=3
        ) as server:
            response = self.open(server, timeout=0.5)
            started = time.monotonic()
            try:
                with self.assertRaises((socket.timeout, SSL.SSLError, OSError)):
                    response.read()
                self.assertLess(time.monotonic() - started, self.bound)
            finally:
                response.close()
            server.thread.join(5)
        self.assertEqual(server.closed, [True])

    def test_through_proxy(self):
        writes = [CHUNKED_HEAD] + byte_writes(ENCODED[:30]) + [ENCODED[30:]]
        with loopback.ConnectProxy(writes=writes) as proxy:
            opener = m2urllib2.build_opener(
                trusted_context(),
                urllib.request.ProxyHandler(
                    {"https": "http://127.0.0.1:%d" % proxy.port}
                ),
            )
            response = opener.open("https://localhost:4443/", timeout=5)
            try:
                self.assertEqual(response.read(), BODY)
            finally:
                response.close()
            proxy.thread.join(proxy.close_limit + 2)
        self.assertEqual(proxy.closed, [True])


if __name__ == "__main__":
    unittest.main()
