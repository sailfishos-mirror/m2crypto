"""End-to-end HTTPS proxy and timeout tests over loopback.

Nothing here mocks HTTPConnection.connect: every test talks to a real
socket, so the CONNECT request, the TLS handshake and the tunnelled
request are checked on the wire.
"""

import base64
import gc
import os
import socket
import time
import urllib.request
from unittest import mock

from M2Crypto import SSL, httpslib, m2urllib2
from tests import loopback, unittest

TARGET = "localhost:4443"  # the proxy terminates TLS as "localhost"


def trusted_context():
    ctx = SSL.Context()
    ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
    ctx.load_verify_locations(loopback.CA_CERT)
    return ctx


def headers(head):
    """Split a raw request head into its request line and header dict."""
    lines = head.decode("latin-1").split("\r\n")
    fields = {}
    for line in lines[1:]:
        if line:
            name, value = line.split(":", 1)
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return lines[0], fields


class NoProxyEnvironment(unittest.TestCase):
    """Keep the caller's proxy environment out of loopback tests."""

    def setUp(self):
        names = [
            name
            for name in os.environ
            if name.lower() in ("http_proxy", "https_proxy", "no_proxy", "all_proxy")
        ]
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in names:
            del os.environ[name]


class ProxyTunnelTests(NoProxyEnvironment):
    def test_direct_adapter(self):
        with loopback.ConnectProxy() as proxy:
            conn = httpslib.ProxyHTTPSConnection(
                "127.0.0.1",
                proxy.port,
                ssl_context=trusted_context(),
                username="proxy-user",
                password="proxy-secret",
                timeout=5,
            )
            conn.request(
                "GET",
                "https://%s/path?q=1#fragment" % TARGET,
                headers={"User-Agent": "m2-test", "Authorization": "Basic origin"},
            )
            response = conn.getresponse()
            self.assertEqual(response.read(), b"proxied-body")
            conn.sock.close()
        self.assertEqual(len(proxy.connects), 1)
        line, connect = headers(proxy.connects[0])
        self.assertEqual(line, "CONNECT %s HTTP/1.1" % TARGET)
        self.assertEqual(connect["host"], [TARGET])
        self.assertEqual(connect["user-agent"], ["m2-test"])
        expected = base64.b64encode(b"proxy-user:proxy-secret").decode()
        self.assertEqual(connect["proxy-authorization"], ["Basic " + expected])
        self.assertNotIn("authorization", connect)
        line, inner = headers(proxy.requests[0])
        self.assertEqual(line, "GET /path?q=1 HTTP/1.1")
        self.assertEqual(inner["host"], [TARGET])
        self.assertEqual(inner["authorization"], ["Basic origin"])
        self.assertNotIn("proxy-authorization", inner)

    def test_documented_usage(self):
        # doc/howto.ssl.md: putrequest() with an absolute URL, endheaders()
        # and getresponse(), relying on the default Host header.
        with loopback.ConnectProxy() as proxy:
            conn = httpslib.ProxyHTTPSConnection(
                "127.0.0.1", proxy.port, ssl_context=trusted_context(), timeout=5
            )
            conn.putrequest("GET", "https://localhost/")
            conn.endheaders()
            self.assertEqual(conn.getresponse().read(), b"proxied-body")
            conn.sock.close()
        line, connect = headers(proxy.connects[0])
        self.assertEqual(line, "CONNECT localhost:443 HTTP/1.1")
        line, inner = headers(proxy.requests[0])
        self.assertEqual(line, "GET / HTTP/1.1")
        # Default port: no port in the Host header, and never ":None".
        self.assertEqual(inner["host"], ["localhost"])

    def test_target_authority_formatting(self):
        for url, connect_line, host in (
            ("https://[::1]:4443/x", "CONNECT [::1]:4443 HTTP/1.1", "[::1]:4443"),
            ("https://[::1]/x", "CONNECT [::1]:443 HTTP/1.1", "[::1]"),
            ("https://user@target.example:8443/", None, "target.example:8443"),
        ):
            with self.subTest(url=url):
                conn = httpslib.ProxyHTTPSConnection("127.0.0.1", 9)
                conn.putrequest("GET", url)
                if connect_line is not None:
                    msg = conn._get_connect_msg().decode()
                    self.assertEqual(msg.split("\r\n")[0], connect_line)
                self.assertIn(("Host: %s" % host).encode(), b"\r\n".join(conn._buffer))
        for url in ("https://target.example:0/", "https://target.example:65536/"):
            with self.assertRaises(ValueError):
                httpslib.ProxyHTTPSConnection("127.0.0.1", 9).putrequest("GET", url)

    def test_urllib_proxy(self):
        with loopback.ConnectProxy() as proxy:
            opener = m2urllib2.build_opener(
                trusted_context(),
                urllib.request.ProxyHandler(
                    {"https": "http://user:pw@127.0.0.1:%d" % proxy.port}
                ),
            )
            response = opener.open("https://%s/p?x=1#frag" % TARGET, timeout=5)
            try:
                self.assertEqual(response.read(), b"proxied-body")
            finally:
                response.close()
        self.assertEqual(len(proxy.connects), 1)
        line, connect = headers(proxy.connects[0])
        self.assertEqual(line, "CONNECT %s HTTP/1.1" % TARGET)
        self.assertEqual(
            connect["proxy-authorization"],
            ["Basic " + base64.b64encode(b"user:pw").decode()],
        )
        line, inner = headers(proxy.requests[0])
        self.assertEqual(line, "GET /p?x=1 HTTP/1.1")
        self.assertEqual(inner["host"], [TARGET])
        self.assertNotIn("proxy-authorization", inner)

    def test_percent_encoded_host_is_not_proxied(self):
        # Proxy detection must not compare the URL netloc with req.host,
        # which urllib has already unquoted.
        with loopback.HTTPSServer() as server:
            opener = m2urllib2.build_opener(
                trusted_context(), urllib.request.ProxyHandler({})
            )
            url = "https://loc%%61lhost:%d/" % server.port
            response = opener.open(url, timeout=5)
            try:
                self.assertEqual(response.read(), b"loopback-body")
            finally:
                response.close()


class ProxyFailureTests(NoProxyEnvironment):
    """Failed tunnels close their socket at once and can be retried."""

    def assert_failure_closes(self, proxy, error_types, ctx=None):
        with proxy:
            conn = httpslib.ProxyHTTPSConnection(
                "127.0.0.1",
                proxy.port,
                ssl_context=ctx or trusted_context(),
                timeout=5,
            )
            with self.assertRaises(error_types) as cm:
                conn.request("GET", "https://%s/" % TARGET)
            # Keep the exception (and its traceback) alive: closing must
            # not depend on garbage collection.
            self.assertIsNotNone(cm.exception)
            self.assertIsNone(conn.sock)
            proxy.thread.join(proxy.close_limit + 2)
            self.assertEqual(proxy.closed, [True], proxy.errors)
        self.assertEqual(proxy.requests, [])
        return conn

    def test_rejected_connect(self):
        self.assert_failure_closes(
            loopback.ConnectProxy(status="407 Proxy Authentication Required"),
            socket.error,
        )

    def test_untrusted_tunnel_peer(self):
        untrusted = SSL.Context()
        untrusted.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
        self.assert_failure_closes(
            loopback.ConnectProxy(), (SSL.SSLError, socket.error), ctx=untrusted
        )

    def test_retry_sends_fresh_connect(self):
        with loopback.ConnectProxy(
            status="503 Service Unavailable", connections=2, close_limit=2
        ) as proxy:
            conn = httpslib.ProxyHTTPSConnection(
                "127.0.0.1", proxy.port, ssl_context=trusted_context(), timeout=5
            )
            with self.assertRaises(socket.error):
                conn.request("GET", "https://%s/" % TARGET)
            self.assertIsNone(conn.sock)
            # A manual retry must send a fresh CONNECT rather than reuse
            # the plain socket to the proxy.
            with self.assertRaises(socket.error):
                conn.connect()
            self.assertIsNone(conn.sock)
        self.assertEqual(len(proxy.connects), 2)
        self.assertEqual(proxy.closed, [True, True])


class TimeoutTests(NoProxyEnvironment):
    """open(timeout=...) bounds every stage of a proxied request."""

    timeout = 0.5
    bound = 4.0

    def open_through(self, proxy, timeout):
        opener = m2urllib2.build_opener(
            trusted_context(),
            urllib.request.ProxyHandler({"https": "http://127.0.0.1:%d" % proxy.port}),
        )
        return opener.open("https://%s/" % TARGET, timeout=timeout)

    def assert_bounded(self, stall):
        with loopback.ConnectProxy(stall=stall) as proxy:
            started = time.monotonic()
            with self.assertRaises((m2urllib2.URLError, socket.timeout, SSL.SSLError)):
                self.open_through(proxy, self.timeout)
            self.assertLess(time.monotonic() - started, self.bound)
            gc.collect()
        self.assertEqual(proxy.closed, [True])

    def test_silent_proxy_before_reply(self):
        self.assert_bounded("reply")

    def test_silent_tunnel_during_handshake(self):
        self.assert_bounded("handshake")

    def test_silent_target_after_request(self):
        self.assert_bounded("response")

    def test_silent_body(self):
        # open() returns once the headers arrive; the stalled body has to
        # time out in read().
        with loopback.ConnectProxy(stall="body") as proxy:
            response = self.open_through(proxy, self.timeout)
            started = time.monotonic()
            try:
                with self.assertRaises((socket.timeout, SSL.SSLError, OSError)):
                    response.read()
                self.assertLess(time.monotonic() - started, self.bound)
            finally:
                response.close()
        self.assertEqual(proxy.closed, [True])

    def test_default_timeout(self):
        previous = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.timeout)
        try:
            with loopback.ConnectProxy(stall="response") as proxy:
                started = time.monotonic()
                with self.assertRaises((m2urllib2.URLError, SSL.SSLError)):
                    opener = m2urllib2.build_opener(
                        trusted_context(),
                        urllib.request.ProxyHandler(
                            {"https": "http://127.0.0.1:%d" % proxy.port}
                        ),
                    )
                    opener.open("https://%s/" % TARGET)
                self.assertLess(time.monotonic() - started, self.bound)
        finally:
            socket.setdefaulttimeout(previous)

    def test_tunnel_socket_timeouts(self):
        previous = socket.getdefaulttimeout()
        try:
            for default, timeout, expected in (
                (None, None, None),
                (2.5, None, None),
                (2.5, socket._GLOBAL_DEFAULT_TIMEOUT, 2.5),
                (None, 1.5, 1.5),
            ):
                with self.subTest(default=default, timeout=timeout):
                    socket.setdefaulttimeout(default)
                    with loopback.ConnectProxy() as proxy:
                        conn = httpslib.ProxyHTTPSConnection(
                            "127.0.0.1",
                            proxy.port,
                            ssl_context=trusted_context(),
                            timeout=timeout,
                        )
                        conn.request("GET", "https://%s/" % TARGET)
                        self.assertEqual(conn.sock.socket.gettimeout(), expected)
                        self.assertEqual(conn.getresponse().read(), b"proxied-body")
                        conn.sock.close()
        finally:
            socket.setdefaulttimeout(previous)


class DirectConnectionTests(NoProxyEnvironment):
    def test_address_fallback_keeps_hostname(self):
        attempts = []

        class Recording(SSL.Connection):
            def connect(self, addr):
                attempts.append(addr)
                return SSL.Connection.connect(self, addr)

        with loopback.HTTPSServer() as server:
            dead = ("127.0.0.1", loopback.free_port())
            live = ("127.0.0.1", server.port)
            infos = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", dead),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", live),
            ]
            with mock.patch("socket.getaddrinfo", return_value=infos):
                conn = httpslib.HTTPSConnection(
                    "localhost",
                    server.port,
                    ssl_context=trusted_context(),
                    ssl_conn_cls=Recording,
                    timeout=5,
                )
                conn.request("GET", "/")
                self.assertEqual(conn.getresponse().read(), b"loopback-body")
                conn.sock.close()
        # Both resolved addresses were tried, and the certificate was
        # checked against "localhost", not the address.
        self.assertEqual(attempts, [dead, live])

    def test_body_split_across_reads(self):
        class Split(loopback.HTTPSServer):
            def serve_tls(self, tls):
                loopback.read_head(tls)
                tls.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
                    b"Connection: close\r\n\r\nhello"
                )
                time.sleep(0.2)
                tls.sendall(b"world")

        with Split() as server:
            opener = m2urllib2.build_opener(
                trusted_context(), urllib.request.ProxyHandler({})
            )
            response = opener.open("https://localhost:%d/" % server.port, timeout=5)
            try:
                self.assertEqual(response.read(), b"helloworld")
            finally:
                response.close()

    def test_refcounting_connection_close(self):
        conn = m2urllib2.RefCountingSSLConnection(SSL.Context())
        raw = conn.socket
        conn.close()
        self.assertEqual(raw.fileno(), -1)
        conn.close()


if __name__ == "__main__":
    unittest.main()
