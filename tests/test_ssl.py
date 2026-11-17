#!/usr/bin/env python

"""Unit tests for M2Crypto.SSL.

Copyright (c) 2000-2004 Ng Pheng Siong. All rights reserved.

Copyright (c) 2009-2010 Heikki Toivonen. All rights reserved.
"""

"""
TODO

Server tests:
- ???

Others:
- SSLServer
- ForkingSSLServer
- ThreadingSSLServer
"""
import gc
import http.client
import logging
import os
import os.path
import platform
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import warnings

from M2Crypto import (
    Err,
    Rand,
    SSL,
    X509,
    ftpslib,
    httpslib,
    m2,
    m2urllib2,
    m2xmlrpclib,
)
from M2Crypto.SSL.timeout import DEFAULT_TIMEOUT
from tests import unittest
from tests.fips import fips_mode

log = logging.getLogger("test_SSL")

IS_DEBIAN = os.path.exists("/etc/debian_version")

# FIXME
# It would be probably better if the port was randomly selected.
# https://fedorahosted.org/libuser/browser/tests/alloc_port.c
srv_host = "localhost"
srv_bind_host = "127.0.0.1"


def allocate_srv_port():
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((srv_host, 0))
        host, port = s.getsockname()
    finally:
        s.close()
    return port


def verify_cb_new_function(ok, store):
    err = store.get_error()
    # If err is X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE, then instead of
    # aborting, this callback is called to retrieve additional error
    # information.  In this case, ok might not be False.
    # See https://github.com/openssl/openssl/commit/2e06150e3928
    if err != m2.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
        assert not ok
    assert err in [
        m2.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
        m2.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
        m2.X509_V_ERR_CERT_UNTRUSTED,
        m2.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,
    ]
    assert store.get_error_depth() == 0
    app_data = m2.x509_store_ctx_get_ex_data(
        store.ctx, m2.ssl_get_ex_data_x509_store_ctx_idx()
    )
    assert app_data
    x509 = store.get_current_cert()
    assert x509
    stack = store.get1_chain()
    assert len(stack) == 1
    assert stack[0].as_pem() == x509.as_pem()
    return 1


class VerifyCB(object):
    def __call__(self, ok, store):
        return verify_cb_new_function(ok, store)


server_start_timeout = float(os.getenv("M2CRYPTO_TEST_SSL_TIMEOUT", "10"))
sleepTime = float(os.getenv("M2CRYPTO_TEST_SSL_SLEEP", "1.5"))


class BaseSSLClientTestCase(unittest.TestCase):
    # I would like to make it into a staticmethod, but apparently it
    # doesn't mesh with @property. Oh well.
    @property
    def _is_openssl_in_path(self):
        if os.name == "nt" or sys.platform == "cygwin":
            openssl = "openssl.exe"
        else:
            openssl = "openssl"

        plist = os.environ["PATH"].split(os.pathsep)
        for p in plist:
            try:
                dir = os.listdir(p)
                if openssl in dir:
                    return True
            except OSError:
                pass
        return False

    def start_server(self, args):
        if not self._is_openssl_in_path:
            raise RuntimeError("openssl command not in PATH")

        pid = subprocess.Popen(
            ["openssl"] + args,
            cwd="tests",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + server_start_timeout
        while time.monotonic() < deadline:
            if pid.poll() is not None:
                out, err = pid.communicate()
                raise RuntimeError(
                    "openssl s_server exited during startup: %s"
                    % err.decode(errors="replace")
                )
            try:
                with socket.create_connection(self.srv_bind_addr, timeout=0.1):
                    return pid
            except OSError:
                time.sleep(0.05)

        pid.terminate()
        out, err = pid.communicate()
        raise RuntimeError(
            "openssl s_server did not start listening on %s: %s"
            % (self.srv_bind_addr, err.decode(errors="replace"))
        )

    def stop_server(self, pid):
        pid.terminate()
        out, err = pid.communicate()
        return out.decode(), err.decode()

    def http_get(self, s):
        s.send(b"GET / HTTP/1.0\n\n")
        resp = b""
        while 1:
            try:
                r = s.recv(4096)
                if not r:
                    break
            except SSL.SSLError:  # s_server throws an 'unexpected eof'...
                break
            resp = resp + r
        return resp.decode()

    def setUp(self):
        self.srv_host = srv_host
        self.srv_port = allocate_srv_port()
        self.srv_addr = (srv_host, self.srv_port)
        self.srv_bind_addr = (srv_bind_host, self.srv_port)
        self.srv_url = "https://%s:%s/" % (srv_host, self.srv_port)
        self.args = [
            "s_server",
            "-www",
            "-cert",
            "server.pem",
            "-accept",
            "%s:%s" % (srv_bind_host, self.srv_port),
        ]
        self.test_output = "s_server -www"


class PassSSLClientTestCase(BaseSSLClientTestCase):
    def test_pass(self):
        pass


class HttpslibSSLClientTestCase(BaseSSLClientTestCase):
    def setUp(self):
        super(HttpslibSSLClientTestCase, self).setUp()
        self.ctx = SSL.Context()
        self.ctx.load_cert_chain(
            "tests/server_cert.pem", keyfile="tests/server_key.pem"
        )

    def tearDown(self):
        self.ctx.close()

    def test_HTTPSConnection(self):
        pid = self.start_server(self.args)
        try:
            c = httpslib.HTTPSConnection(
                srv_host, self.srv_port, {"ssl_context": self.ctx}
            )
            c.request("GET", "/")
            resp = c.getresponse()
            data = resp.read()
            c.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data.decode())

    @unittest.skip("Doesn't work with OpenSSL 1.1.1")
    def test_HTTPSConnection_resume_session(self):
        pid = self.start_server(self.args)
        try:
            self.ctx.load_verify_locations(cafile="tests/ca.pem")
            self.ctx.load_cert("tests/x509.pem")
            self.ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 1)
            self.ctx.set_session_cache_mode(m2.SSL_SESS_CACHE_CLIENT)
            c = httpslib.HTTPSConnection(srv_host, self.srv_port, ssl_context=self.ctx)
            c.request("GET", "/")
            ses = c.get_session()
            t = ses.as_text()
            data = c.getresponse().read()
            # Appearently closing connection here screws session; Ali Polatel?
            # c.close()

            ctx2 = SSL.Context()
            ctx2.load_verify_locations(cafile="tests/ca.pem")
            ctx2.load_cert("tests/x509.pem")
            ctx2.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 1)
            ctx2.set_session_cache_mode(m2.SSL_SESS_CACHE_CLIENT)
            c2 = httpslib.HTTPSConnection(srv_host, self.srv_port, ssl_context=ctx2)
            c2.set_session(ses)
            c2.request("GET", "/")
            ses2 = c2.get_session()
            t2 = ses2.as_text()
            data = c2.getresponse().read().decode()
            c.close()
            c2.close()
            self.assertEqual(
                t,
                t2,
                "Sessions did not match: t = %s, t2 = %s"
                % (
                    t,
                    t2,
                ),
            )
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_HTTPSConnection_secure_context(self):
        pid = self.start_server(self.args)
        try:
            self.ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            self.ctx.load_verify_locations("tests/ca.pem")
            c = httpslib.HTTPSConnection(srv_host, self.srv_port, ssl_context=self.ctx)
            c.request("GET", "/")
            data = c.getresponse().read().decode()
            c.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_HTTPSConnection_secure_context_fail(self):
        pid = self.start_server(self.args)
        try:
            self.ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            self.ctx.load_verify_locations("tests/server.pem")
            c = httpslib.HTTPSConnection(srv_host, self.srv_port, ssl_context=self.ctx)
            with self.assertRaises(SSL.SSLError):
                c.request("GET", "/")
            c.close()
        finally:
            self.stop_server(pid)

    def test_HTTPSConnection_illegalkeywordarg(self):
        with self.assertRaises(ValueError):
            httpslib.HTTPSConnection("example.org", badKeyword=True)


class ProxyHTTPSConnectionTestCase(unittest.TestCase):
    """Test case for ProxyHTTPSConnection with mocked connections.

    This tests the fix for the bug where ProxyHTTPSConnection.connect()
    would establish the proxy connection twice.
    See: https://codefloe.com/mcepl/m2crypto/issues/229
    """

    def setUp(self):
        self.ctx = SSL.Context()

    def tearDown(self):
        self.ctx.close()

    def test_proxy_connect_not_called_twice(self):
        """Test that connect() is not called twice on ProxyHTTPSConnection.

        This tests the fix for issue #229 where using ProxyHTTPSConnection
        would try to connect to the proxy twice.
        """
        from unittest.mock import patch, MagicMock

        conn = httpslib.ProxyHTTPSConnection(
            "proxy.example.com", 8080, ssl_context=self.ctx
        )

        # Set up the _real_host and _real_port that would normally
        # be set by putrequest()
        conn._real_host = "target.example.com"
        conn._real_port = 443

        # Create a mock for the SSL connection
        mock_ssl_conn = MagicMock()
        mock_ssl_conn.get_session.return_value = None
        mock_ssl_conn.handshake_on_existing_socket.return_value = 1

        # Track how many times HTTPConnection.connect is called
        http_connect_call_count = [0]

        def mock_http_connect(self_inner):
            http_connect_call_count[0] += 1
            # Set up a mock socket with a proper file-like interface for HTTPResponse
            mock_sock = MagicMock()
            # HTTPResponse expects to read status line first, then headers, then empty line
            mock_fp = MagicMock()
            mock_fp.readline.side_effect = [
                b"HTTP/1.1 200 Connection established\r\n",  # Status line
                b"\r\n",  # Empty line to end headers
            ]
            mock_sock.makefile.return_value = mock_fp
            self_inner.sock = mock_sock

        with patch.object(http.client.HTTPConnection, "connect", mock_http_connect):
            with patch.object(conn, "_ssl_conn_cls", return_value=mock_ssl_conn):
                with patch.object(
                    conn,
                    "_get_connect_msg",
                    return_value=b"CONNECT target.example.com:443 HTTP/1.1\r\n\r\n",
                ):
                    # Call connect() twice - this should only establish
                    # the connection once
                    conn.connect()
                    conn.connect()

        mock_ssl_conn.set1_host.assert_called_once_with("target.example.com")
        mock_ssl_conn.set_tlsext_host_name.assert_called_once_with("target.example.com")
        mock_ssl_conn.handshake_on_existing_socket.assert_called_once_with()

        # Verify that HTTPConnection.connect was only called once
        self.assertEqual(
            http_connect_call_count[0],
            1,
            "HTTPConnection.connect() should be called exactly once, not %d times"
            % http_connect_call_count[0],
        )

    def test_proxy_failed_connect_drops_socket(self):
        """Test that a failed connect() doesn't leave the plain socket behind.

        If the proxy refuses the CONNECT, the socket must be closed and
        self.sock reset to None. Otherwise the next connect() returns as
        if the tunnel was established and the request is sent to the
        proxy in cleartext.
        """
        from unittest.mock import patch, MagicMock

        conn = httpslib.ProxyHTTPSConnection(
            "proxy.example.com", 8080, ssl_context=self.ctx
        )
        conn._real_host = "target.example.com"
        conn._real_port = 443

        mock_socks = []

        def mock_http_connect(self_inner):
            mock_sock = MagicMock()
            mock_fp = MagicMock()
            mock_fp.readline.side_effect = [
                b"HTTP/1.1 503 Service Unavailable\r\n",
                b"Content-Length: 0\r\n",
                b"\r\n",
            ]
            mock_sock.makefile.return_value = mock_fp
            mock_socks.append(mock_sock)
            self_inner.sock = mock_sock

        with patch.object(http.client.HTTPConnection, "connect", mock_http_connect):
            # Every connect() must send a fresh CONNECT on a new socket
            # and raise; none may return on the leftover plain socket.
            for attempt in (1, 2):
                with self.assertRaises(socket.error):
                    conn.connect()
                self.assertIsNone(conn.sock)
                self.assertEqual(len(mock_socks), attempt)
                mock_socks[-1].close.assert_called_once_with()

    def test_proxy_special_headers_reject_line_breaks(self):
        for header in ("User-Agent", b"user-agent", "Proxy-Authorization"):
            for value in (
                "agent\r\nX-Injected: yes",
                b"agent\nX-Injected: yes",
                "agent\rvalue",
            ):
                conn = httpslib.ProxyHTTPSConnection(
                    "proxy.example.com", 8080, ssl_context=self.ctx
                )
                conn.putrequest("GET", "https://target.example.com/")
                with self.assertRaises(ValueError):
                    conn.putheader(header, value)
                with self.assertRaises(ValueError):
                    conn.putheader(header, "safe", value)

    def test_proxy_putrequest_rejects_invalid_target_host(self):
        conn = httpslib.ProxyHTTPSConnection(
            "proxy.example.com", 8080, ssl_context=self.ctx
        )
        for url in (
            "https://:443/",
            "https://internal:22 evil/",
            "https://a\x00b/",
            "https://a\x7fb/",
        ):
            with self.assertRaises(ValueError):
                conn.putrequest("GET", url)


@unittest.skipIf(sys.platform == "win32", "Test doesn't work on Windows")
class HttpslibSSLSNIClientTestCase(BaseSSLClientTestCase):
    def setUp(self):
        super(HttpslibSSLSNIClientTestCase, self).setUp()
        self.args = [
            "s_server",
            "-servername",
            srv_host,
            "-www",
            "-msg",
            "-cert",
            "server.pem",
            "-key",
            "server_key.pem",
            "-cert2",
            "server.pem",
            "-key2",
            "server_key.pem",
            "-accept",
            "%s:%s" % (srv_bind_host, self.srv_port),
        ]
        self.ctx = SSL.Context()

    def tearDown(self):
        self.ctx.close()

    @unittest.skipIf(
        "DISTROBOX_ENTER_PATH" in os.environ,
        "Don't run the test on local machine",
    )
    def test_SNI_support(self):
        pid = self.start_server(self.args)
        try:
            c = httpslib.HTTPSConnection(
                self.srv_host, self.srv_port, ssl_context=self.ctx
            )
            c.request("GET", "/")
            c.close()
        finally:
            # (openssl s_server) buffers its log output, and ends the TLS session
            # with the client (allowing the client to terminate) before flushing
            # the log; so, the client may get here and terminate the server
            # before it manages to log the output.
            # So, give the server hopefully enough time to flush the logs.
            time.sleep(sleepTime)
            out, _ = self.stop_server(pid)
        self.assertIn('Hostname in TLS extension: "%s"' % srv_host, out)

    @unittest.skipIf(
        "DISTROBOX_ENTER_PATH" in os.environ,
        "Don't run the test on local machine",
    )
    def test_IP_call(self):
        no_exception = True
        runs_counter = 0
        pid = self.start_server(self.args)

        for entry in socket.getaddrinfo(
            self.srv_host,
            self.srv_port,
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
        ):
            ipfamily, socktype, _, _, sockaddr = entry
            ip = sockaddr[0]

            sock = socket.socket(ipfamily, socktype)
            conn = SSL.Connection(self.ctx, sock=sock)
            conn.set_tlsext_host_name(self.srv_host)
            conn.set1_host(self.srv_host)

            runs_counter += 1
            try:
                conn.connect((ip, self.srv_port))
            except (SSL.SSLError, socket.error):
                log.exception("Failed to connect to %s:%s", ip, self.srv_port)
                no_exception = False
            finally:
                conn.close()

        out, _ = self.stop_server(pid)
        self.assertEqual(
            out.count('Hostname in TLS extension: "%s"' % self.srv_host),
            runs_counter,
        )

        self.assertTrue(no_exception)


class MiscSSLClientTestCase(BaseSSLClientTestCase):
    def test_no_connection(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            self.assertIsNone(conn.get_session())
        finally:
            conn.close()

    def test_get_session_outlives_connection(self):
        """A returned session survives destruction of its connection."""
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            conn = SSL.Connection(ctx)
            try:
                conn.connect(self.srv_addr)
                # Read the response so TLS 1.3 session tickets are processed.
                self.assertIn(self.test_output, self.http_get(conn))
                session = conn.get_session()
                self.assertIsNotNone(session)
                encoded = session.as_der()
            finally:
                conn.close()
            del conn
            gc.collect()
            self.assertEqual(session.as_der(), encoded)

            conn = SSL.Connection(ctx)
            try:
                conn.set_session(session)
                conn.connect(self.srv_addr)
                self.assertIn(self.test_output, self.http_get(conn))
            finally:
                conn.close()
        finally:
            self.stop_server(pid)

    def test_connection_outlives_session(self):
        """Dropping session wrappers must not release the live SSL's session."""
        pid = self.start_server(self.args)
        try:
            conn = SSL.Connection(SSL.Context())
            try:
                conn.connect(self.srv_addr)
                session = conn.get_session()
                self.assertIsNotNone(session)
                encoded = session.as_der()
                del session
                gc.collect()
                self.assertEqual(conn.get_session().as_der(), encoded)
                gc.collect()
                self.assertIn(self.test_output, self.http_get(conn))
            finally:
                conn.close()
        finally:
            self.stop_server(pid)

    def test_server_simple(self):
        pid = self.start_server(self.args)
        try:
            with self.assertRaises(ValueError):
                SSL.Context("tlsv5")
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.connect(self.srv_addr)
            with self.assertRaises(ValueError):
                s.read(0)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_server_simple_secure_context(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            s = SSL.Connection(ctx)
            s.connect(self.srv_addr)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_server_simple_secure_context_fail(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/server.pem")
            s = SSL.Connection(ctx)
            with self.assertRaises(SSL.SSLError):
                s.connect(self.srv_addr)
            s.close()
        finally:
            self.stop_server(pid)

    def test_server_simple_timeouts(self):
        pid = self.start_server(self.args)
        # Arbitrary value:
        test_timeout_sec = 909
        # Linux rounds microseconds in the timeouts up to the HZ kernel parameter.
        # Windows rounds down to milliseconds.
        # To avoid checking for rounded values, pick interval long enough
        # so that it is a whole number of ms and HZ for any reasonable HZ value.
        test_timeout_microsec = 500000

        try:
            with self.assertRaises(ValueError):
                SSL.Context("tlsv5")
            ctx = SSL.Context()
            s = SSL.Connection(ctx)

            r = s.get_socket_read_timeout()
            w = s.get_socket_write_timeout()
            self.assertEqual(r.sec, 0, r.sec)
            self.assertEqual(r.microsec, 0, r.microsec)
            self.assertEqual(w.sec, 0, w.sec)
            self.assertEqual(w.microsec, 0, w.microsec)

            s.set_socket_read_timeout(SSL.timeout())
            s.set_socket_write_timeout(
                SSL.timeout(test_timeout_sec, test_timeout_microsec)
            )
            r = s.get_socket_read_timeout()
            w = s.get_socket_write_timeout()
            self.assertEqual(r.sec, DEFAULT_TIMEOUT, r.sec)
            self.assertEqual(r.microsec, 0, r.microsec)
            self.assertEqual(w.sec, test_timeout_sec, w.sec)
            self.assertLess(
                abs(w.microsec - test_timeout_microsec),
                4000,
                w.microsec,
            )

            s.connect(self.srv_addr)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    # TLS is required in FIPS mode
    @unittest.skipIf(fips_mode, "Can't be run in FIPS mode")
    @unittest.skipIf(IS_DEBIAN, "Can't be run Debian-derived disrtribution")
    def test_tls1_nok(self):
        self.args.append("-no_tls1")
        pid = self.start_server(self.args)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx = SSL.Context("tlsv1")
            s = SSL.Connection(ctx)
            s.set_cipher_list("DEFAULT:@SECLEVEL=0")
            with self.assertRaisesRegex(SSL.SSLError, r"version|unexpected eof"):
                s.connect(self.srv_addr)
            s.close()
        finally:
            self.stop_server(pid)

    @unittest.skipIf(m2.OPENSSL_VERSION_NUMBER >= 0x30000000, "No TLS1 is allowed")
    def test_tls1_ok(self):
        self.args.append("-tls1")
        pid = self.start_server(self.args)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx = SSL.Context("tlsv1")
            s = SSL.Connection(ctx)
            s.connect(self.srv_addr)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        log.debug("data:\n%s", data)
        self.assertIn(self.test_output, data)

    def test_cipher_mismatch(self):
        self.args = self.args + ["-cipher", "AES256-SHA"]
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.set_cipher_list("AES128-SHA")
            s.close()
        finally:
            self.stop_server(pid)

    def test_no_such_cipher(self):
        self.args = self.args + ["-cipher", "AES128-SHA"]
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.set_cipher_list("EXP-RC2-MD5")
            s.close()
        finally:
            self.stop_server(pid)

    def test_cipher_ok(self):
        TCIPHER = "TLS_AES_256_GCM_SHA384"
        self.args = self.args + ["-ciphersuites", TCIPHER]

        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.set_cipher_list(TCIPHER)
            s.connect(self.srv_addr)
            data = self.http_get(s)

            self.assertEqual(s.get_cipher().name(), TCIPHER, s.get_cipher().name())

            cipher_stack = s.get_ciphers()
            self.assertEqual(
                cipher_stack[0].name(),
                TCIPHER,
                cipher_stack[0].name(),
            )

            # For some reason there are 2 entries in the stack
            # self.assertEqual(len(cipher_stack), 1, len(cipher_stack))
            self.assertEqual(s.get_cipher_list(), TCIPHER, s.get_cipher_list())

            # Test Cipher_Stack iterator
            i = 0
            for cipher in cipher_stack:
                i += 1
            # For some reason there are 2 entries in the stack
            # self.assertEqual(i, 1, i)
            self.assertEqual(i, len(cipher_stack))

            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_cipher_stack_lifetime(self):
        # OpenSSL frees the underlying STACK_OF(SSL_CIPHER) when the
        # cipher list is replaced and when the connection is freed; the
        # Cipher_Stack must stay usable after both.
        s = SSL.Connection(SSL.Context())
        s.set_cipher_list("HIGH")
        cipher_stack = s.get_ciphers()
        names = [cipher.name() for cipher in cipher_stack]
        self.assertGreater(len(names), 1)

        s.set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256")
        self.assertEqual([c.name() for c in cipher_stack], names)

        cipher_stack = s.get_ciphers()
        names = [cipher.name() for cipher in cipher_stack]
        s.close()
        del s
        self.assertEqual(len(cipher_stack), len(names))
        self.assertEqual([c.name() for c in cipher_stack], names)
        with self.assertRaises(IndexError):
            cipher_stack[len(names)]

    def verify_cb_new(self, ok, store):
        return verify_cb_new_function(ok, store)

    def test_verify_cb_new(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                self.verify_cb_new,
            )
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_cb_new_class(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                VerifyCB(),
            )
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                log.exception(e)
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_cb_new_function(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                verify_cb_new_function,
            )
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_cb_lambda(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                lambda ok, store: 1,
            )
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def verify_cb_exception(self, ok, store):
        self.fail("We should fail verification")

    def test_verify_cb_exception(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                self.verify_cb_exception,
            )
            s = SSL.Connection(ctx)
            with self.assertRaises(AssertionError) as cm:
                s.connect(self.srv_addr)
            self.assertIn("We should fail verification", str(cm.exception))
            s.close()
        finally:
            self.stop_server(pid)

    def test_verify_cb_not_callable(self):
        ctx = SSL.Context()
        with self.assertRaises(TypeError):
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                1,
            )

    def test_verify_cb_wrong_callable(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                lambda _: "",
            )
            s = SSL.Connection(ctx)
            with self.assertRaises(TypeError):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    s.connect(self.srv_addr)
            s.close()
        finally:
            self.stop_server(pid)

    def verify_cb_old(self, ctx_ptr, x509_ptr, err, depth, ok):
        try:
            # If err is X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE, then instead of
            # aborting, this callback is called to retrieve additional error
            # information.  In this case, ok might not be False.
            # See https://github.com/openssl/openssl/commit/2e06150e3928daa06d5ff70c32bffad8088ebe58
            if err != m2.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
                self.assertFalse(ok)
            self.assertIn(
                err,
                [
                    m2.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
                    m2.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                    m2.X509_V_ERR_CERT_UNTRUSTED,
                    m2.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,
                ],
            )
            self.assertTrue(m2.ssl_ctx_get_cert_store(ctx_ptr))
            self.assertTrue(X509.X509(x509_ptr).as_pem())
        except AssertionError:
            # If we let exceptions propagate from here the
            # caller may see strange errors. This is cleaner.
            return 0
        return 1

    def test_verify_cb_old(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = self.start_server(self.args)
            try:
                ctx = SSL.Context()
                ctx.set_verify(
                    SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                    9,
                    self.verify_cb_old,
                )
                s = SSL.Connection(ctx)
                try:
                    s.connect(self.srv_addr)
                except SSL.SSLError as e:
                    self.fail(e)
                data = self.http_get(s)
                s.close()
            finally:
                self.stop_server(pid)
            self.assertIn(self.test_output, data)

    def test_verify_allow_unknown_old(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                SSL.cb.ssl_verify_callback_allow_unknown_ca,
            )
            ctx.set_allow_unknown_ca(1)
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError:
                log.error("Failed to connect to %s", self.srv_addr)
                raise
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_allow_unknown_new(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(
                SSL.verify_peer | SSL.verify_fail_if_no_peer_cert,
                9,
                SSL.cb.ssl_verify_callback_allow_unknown_ca,
            )
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_cert(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_get_peer_cert_chain_outlives_session(self):
        # s_server sends TLS 1.3 session tickets after the handshake;
        # the client processes them during the first read(), which
        # replaces the SSL_SESSION (and the STACK_OF(X509) it owns) the
        # chain was taken from.
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            chain = s.get_peer_cert_chain()
            self.assertIsNotNone(chain)
            expected = [x.as_der() for x in chain]
            der_before = chain.as_der()
            data = self.http_get(s)
            der_after = chain.as_der()
            s.close()
            del s
            del ctx
            gc.collect()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)
        self.assertEqual(der_after, der_before)
        self.assertEqual([x.as_der() for x in chain], expected)
        self.assertEqual(chain.as_der(), der_before)
        self.assertEqual(chain[0].get_subject().CN, "localhost")

    def test_verify_cert_fail(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/server.pem")
            s = SSL.Connection(ctx)
            with self.assertRaises(SSL.SSLError):
                s.connect(self.srv_addr)
            s.close()
        finally:
            self.stop_server(pid)

    def test_verify_cert_mutual_auth(self):
        self.args.extend(["-Verify", "2", "-CAfile", "ca.pem"])
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            ctx.load_cert("tests/x509.pem")
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_cert_mutual_auth_servernbio(self):
        self.args.extend(["-Verify", "2", "-CAfile", "ca.pem", "-nbio"])
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            ctx.load_cert("tests/x509.pem")
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_verify_cert_mutual_auth_fail(self):
        self.args.extend(["-Verify", "2", "-CAfile", "ca.pem"])
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            s = SSL.Connection(ctx)
            s.close()
        finally:
            self.stop_server(pid)

    def test_verify_nocert_fail(self):
        self.args.extend(["-nocert"])
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")
            s = SSL.Connection(ctx)
            with self.assertRaises(SSL.SSLError):
                s.connect(self.srv_addr)
            s.close()
        finally:
            self.stop_server(pid)

    def test_blocking0(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.setblocking(0)
            with self.assertRaises(Exception):
                s.connect(self.srv_addr)
            s.close()
        finally:
            self.stop_server(pid)

    def test_blocking1(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.setblocking(1)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    @unittest.skip("Doesn't work with modern s_server, which checks HTTPS protocol.")
    def test_makefile(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            bio = s.makefile("rwb")
            # s.close()  # XXX bug 6628?
            bio.write(b"GET / HTTP/1.0\n\n")
            bio.flush()
            data = bio.read()
            bio.close()
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output.encode(), data)

    def test_makefile_err(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            try:
                s.connect(self.srv_addr)
            except SSL.SSLError as e:
                self.fail(e)
            f = s.makefile()
            data = self.http_get(s)
            s.close()
            del f
            del s
            err_code = Err.peek_error_code()
            self.assertEqual(err_code, 0, "Unexpected error: %s" % err_code)
            err = Err.get_error()
            self.assertIsNone(err, "Unexpected error: %s" % err)
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_info_callback(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_info_callback()
            s = SSL.Connection(ctx)
            s.connect(self.srv_addr)
            data = self.http_get(s)
            s.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)

    def test_ssl_connection_free(self):
        pid = self.start_server(self.args)
        orig_m2_ssl_free = SSL.Connection.m2_ssl_free

        def _m2_ssl_free(ssl):
            orig_m2_ssl_free(ssl)
            _m2_ssl_free.called = True

        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.m2_ssl_free = _m2_ssl_free
            s.connect(self.srv_addr)
            data = self.http_get(s)
            s.close()
            self.assertFalse(hasattr(_m2_ssl_free, "called"))
            # keep fingers crossed that SSL.Connection.__del__ is called
            # by the python interpreter
            del s
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output, data)
        self.assertTrue(getattr(_m2_ssl_free, "called", False))

    def test_ssl_connection_no_free(self):
        pid = self.start_server(self.args)
        orig_m2_ssl_free = SSL.Connection.m2_ssl_free
        external_ssl = None
        s = None

        def _m2_ssl_free(ssl):
            _m2_ssl_free.called = True
            orig_m2_ssl_free(ssl)

        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            s.m2_ssl_free = _m2_ssl_free
            s.set_ssl_close_flag(m2.bio_close)
            external_ssl = s.ssl
            s.connect(self.srv_addr)
            data = self.http_get(s)
            s.close()
            self.assertFalse(hasattr(_m2_ssl_free, "called"))
            s = None
            self.assertFalse(hasattr(_m2_ssl_free, "called"))
        finally:
            try:
                if s is not None:
                    s.close()
            finally:
                try:
                    # bio_close opts out of Connection ownership. The
                    # test is the external owner of this SSL reference.
                    if external_ssl is not None:
                        orig_m2_ssl_free(external_ssl)
                finally:
                    self.stop_server(pid)
        self.assertIn(self.test_output, data)
        self.assertFalse(hasattr(_m2_ssl_free, "called"))


class Urllib2SSLClientTestCase(BaseSSLClientTestCase):
    def test_urllib2(self):
        pid = self.start_server(self.args)
        try:
            opener = m2urllib2.build_opener()
            opener.addheaders = [("Connection", "close")]
            u = opener.open("https://%s:%s/" % (srv_host, self.srv_port))
            data = u.read()
            u.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output.encode(), data)

    def test_urllib2_secure_context(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/ca.pem")

            opener = m2urllib2.build_opener(ctx)
            opener.addheaders = [("Connection", "close")]
            u = opener.open("https://%s:%s/" % (srv_host, self.srv_port))
            data = u.read()
            u.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output.encode(), data)

    def test_urllib2_secure_context_fail(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
            ctx.load_verify_locations("tests/server.pem")

            opener = m2urllib2.build_opener(ctx)
            opener.addheaders = [("Connection", "close")]
            with self.assertRaises(m2urllib2.URLError):
                opener.open("https://%s:%s/" % (srv_host, self.srv_port))
        finally:
            self.stop_server(pid)

    def test_z_urllib2_opener(self):
        from urllib import request as urllib_request

        # install_opener changes stdlib global state; do not retain this
        # test's SSL context until interpreter teardown.
        self.addCleanup(urllib_request.install_opener, urllib_request._opener)
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()

            opener = m2urllib2.build_opener(ctx, m2urllib2.HTTPBasicAuthHandler())
            m2urllib2.install_opener(opener)
            req = m2urllib2.Request("https://%s:%s/" % (srv_host, self.srv_port))
            u = m2urllib2.urlopen(req)
            data = u.read()
            u.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output.encode(), data)

    def test_urllib2_opener_handlers(self):
        ctx = SSL.Context()

        m2urllib2.build_opener(ctx, m2urllib2.HTTPBasicAuthHandler())

    def test_urllib2_no_sock_leak(self):
        pid = self.start_server(self.args)
        try:
            o = m2urllib2.build_opener()
            r = o.open("https://%s:%s/" % (srv_host, self.srv_port))

            # The SSL.Connection object is now attached directly to the
            # HTTPResponse object (r.fp) as the 'ssl' attribute.
            ssl_conn = r.fp.ssl

            # Keep a reference to the connection object in 's' for the leak check.
            s = [ssl_conn]

            self.assertFalse(ssl_conn._closed)
            r.close()
            self.assertTrue(ssl_conn._closed)

            # TODO This should be assertEqual 1, but we leak sock
            # somewhere. Not sure how to fix it.
            # Python 3.6 does not necessarily collect the response cycle
            # before this check, so collect it explicitly.
            gc.collect()
            log.debug("get_referrers = %d", len(gc.get_referrers(s[0])))
            self.assertLessEqual(len(gc.get_referrers(s[0])), 4)
        finally:
            self.stop_server(pid)


import ssl
import socket
import threading


class ChunkedHTTPSServer(threading.Thread):
    """Simple HTTPS server that sends a chunked response."""

    def __init__(self, host, port, certfile, keyfile, response_delay=0):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.certfile = certfile
        self.keyfile = keyfile
        self.response_delay = response_delay
        self.ready = threading.Event()
        self.stop_event = threading.Event()

        # Create and bind the socket
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.port = self.server_socket.getsockname()[1]
        self.server_socket.listen(1)
        self.server_socket.settimeout(0.5)

    def run(self):
        self.ready.set()

        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.load_cert_chain(self.certfile, self.keyfile)

        while not self.stop_event.is_set():
            try:
                conn, addr = self.server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                ssl_conn = ssl_context.wrap_socket(conn, server_side=True)

                # Read the request
                request = ssl_conn.recv(4096)

                if self.response_delay:
                    time.sleep(self.response_delay)

                # Send properly formatted chunked response
                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"\r\n"
                    b"4\r\n"  # Chunk size: 4 bytes
                    b"foo\n\r\n"  # Data: "foo\n"
                    b"7\r\n"  # Chunk size: 7 bytes
                    b"foobar\n\r\n"  # Data: "foobar\n"
                    b"0\r\n"  # Last chunk (size 0)
                    b"\r\n"  # Final CRLF
                )
                ssl_conn.sendall(response)
                ssl_conn.close()
            except Exception as e:
                log.debug("ChunkedHTTPSServer error: %s", e)
            finally:
                if conn:
                    try:
                        conn.close()
                    except:
                        pass

    def stop(self):
        self.stop_event.set()
        try:
            self.server_socket.close()
        except:
            pass


class SSLReadTimeoutTestCase(unittest.TestCase):
    """Test SSL reads which must wait for the socket to become ready."""

    def setUp(self):
        self.server = ChunkedHTTPSServer(
            srv_bind_host,
            0,
            certfile="tests/server.pem",
            keyfile="tests/server_key.pem",
            response_delay=0.2,
        )
        self.server.start()
        if not self.server.ready.wait(timeout=5):
            self.fail("HTTPS server failed to start")

    def tearDown(self):
        self.server.stop()
        self.server.join(timeout=2)

    def test_read_retries_after_socket_becomes_ready(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            conn.connect((srv_host, self.server.port))
            conn.write(b"GET / HTTP/1.0\r\n\r\n")
            conn.settimeout(2.0)

            self.assertEqual(conn.read(1), b"H")
        finally:
            conn.close()
            ctx.close()


class HttpsClientTimeoutTestCase(unittest.TestCase):
    """HTTPS clients must honour the timeout supplied by the caller."""

    def setUp(self):
        self.server = socket.socket()
        self.server.bind((srv_bind_host, 0))
        self.server.listen(1)
        self.ctx = SSL.Context()

    def tearDown(self):
        self.ctx.close()
        self.server.close()

    def test_urllib2_timeout(self):
        opener = m2urllib2.build_opener(self.ctx)
        url = "https://%s:%d/" % (srv_bind_host, self.server.getsockname()[1])
        with self.assertRaises(m2urllib2.URLError) as exc:
            opener.open(url, timeout=0.2)
        self.assertIsInstance(exc.exception.reason, SSL.SSLTimeoutError)


class SSLSocketTimeoutConnectTestCase(unittest.TestCase):
    """Socket-level read timeouts must not report an unfinished handshake as success."""

    def test_read_timeout_during_handshake_raises(self):
        listener = socket.socket()
        listener.bind((srv_bind_host, 0))
        listener.listen(1)
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            conn.set_socket_read_timeout(SSL.timeout(1))
            with self.assertRaises(SSL.SSLTimeoutError):
                conn.connect(listener.getsockname())
        finally:
            conn.close()
            ctx.close()
            listener.close()


class Urllib2TEChunkedSSLClientTestCase(BaseSSLClientTestCase):
    """Test a response with "Transfer-Encoding: chunked"."""

    def setUp(self):
        # Don't call parent setUp - we manage our own server
        self.srv_host = srv_host
        self.srv_port = allocate_srv_port()

        # Start our custom chunked server
        self.server = ChunkedHTTPSServer(
            self.srv_host,
            self.srv_port,
            certfile="tests/server.pem",
            keyfile="tests/server_key.pem",
        )
        self.server.start()

        # Wait for server to be ready
        if not self.server.ready.wait(timeout=5):
            self.fail("Chunked HTTPS server failed to start")

    def tearDown(self):
        self.server.stop()
        self.server.join(timeout=2)

    def test_transfer_encoding_chunked(self):
        """Test that chunked transfer encoding is handled correctly."""
        url = "https://%s:%s/" % (self.srv_host, self.srv_port)
        o = m2urllib2.build_opener()
        u = o.open(url)
        data = u.read()
        u.close()

        self.assertEqual(b"foo\nfoobar\n", data)


@unittest.skip("Twisted integration has been temporarily switched off.")
class TwistedSSLClientTestCase(BaseSSLClientTestCase):
    def test_timeout(self):
        pid = self.start_server(self.args)
        try:
            ctx = SSL.Context()
            s = SSL.Connection(ctx)
            # Just a really small number so we can timeout
            s.settimeout(0.000000000000000000000000000001)

            # TODO: Figure out which exception should be raised for timeout.
            # The following assertion originally expected only a
            # SSL.SSLTimeoutError exception, but what is raised is actually a
            # socket.timeout exception. As a temporary circumvention to this
            # issue, both exceptions are now tolerated. A final fix would need
            # to figure out which of these two exceptions is supposed to be
            # raised by SSL.Connection.connect() and possibly other methods
            # to indicate a timeout.
            with self.assertRaises((SSL.SSLTimeoutError, socket.timeout)):
                s.connect(self.srv_addr)

            s.close()
        finally:
            self.stop_server(pid)

    def test_makefile_timeout(self):
        # httpslib uses makefile to read the response
        pid = self.start_server(self.args)
        try:
            c = httpslib.HTTPSConnection(srv_host, self.srv_port)
            c.putrequest("GET", "/")
            c.putheader("Accept", "text/html")
            c.putheader("Accept", "text/plain")
            c.endheaders()
            c.sock.settimeout(100)
            resp = c.getresponse()
            self.assertEqual(resp.status, 200, resp.reason)
            data = resp.read()
            c.close()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output.encode(), data)

    @unittest.skipIf(sys.platform == "win32", "os.mkfifo not available on Windows")
    def test_makefile_timeout_fires(self):
        # This is convoluted because (openssl s_server -www) starts
        # writing the response as soon as it receives the first line of
        # the request, so it's possible for it to send the response
        # before the request is sent and there would be no timeout.  So,
        # let the server spend time reading from an empty pipe
        FIFO_NAME = "test_makefile_timeout_fires_fifo"  # noqa
        os.mkfifo("tests/" + FIFO_NAME)
        pipe_pid = os.fork()
        try:
            if pipe_pid == 0:
                try:
                    with open("tests/" + FIFO_NAME, "w") as f:
                        time.sleep(sleepTime + 1)
                        f.write("Content\n")
                finally:
                    os._exit(0)
            self.args[self.args.index("-www")] = "-WWW"
            pid = self.start_server(self.args)
            try:
                c = httpslib.HTTPSConnection(srv_host, self.srv_port)
                c.putrequest("GET", "/" + FIFO_NAME)
                c.putheader("Accept", "text/html")
                c.putheader("Accept", "text/plain")
                c.endheaders()
                c.sock.settimeout(0.0000000001)
                with self.assertRaises(socket.timeout):
                    c.getresponse()
                c.close()
            finally:
                self.stop_server(pid)
        finally:
            os.kill(pipe_pid, signal.SIGTERM)
            os.waitpid(pipe_pid, 0)
            os.unlink("tests/" + FIFO_NAME)

    def test_twisted_wrapper(self):
        # Test only when twisted and ZopeInterfaces are present
        try:
            from twisted.internet.protocol import ClientFactory
            from twisted.protocols.basic import LineReceiver
            from twisted.internet import reactor
            import M2Crypto.SSL.TwistedProtocolWrapper as wrapper
        except ImportError:
            warnings.warn("Skipping twisted wrapper test because twisted not found")
            return

        # TODO Class must implement all abstract methods
        class EchoClient(LineReceiver):
            def connectionMade(self):
                self.sendLine(b"GET / HTTP/1.0\n\n")

            def lineReceived(self, line):
                global twisted_data
                twisted_data += line

        class EchoClientFactory(ClientFactory):
            protocol = EchoClient

            def clientConnectionFailed(self, connector, reason):
                reactor.stop()
                self.fail(reason)

            def clientConnectionLost(self, connector, reason):
                reactor.stop()

        pid = self.start_server(self.args)

        class ContextFactory(object):
            def getContext(self):
                return SSL.Context()

        try:
            global twisted_data
            twisted_data = b""

            context_factory = ContextFactory()
            factory = EchoClientFactory()
            wrapper.connectSSL(srv_host, self.srv_port, factory, context_factory)
            # This will block until reactor.stop() is called
            reactor.run()
        finally:
            self.stop_server(pid)
        self.assertIn(self.test_output.encode(), twisted_data)


twisted_data = ""


class XmlRpcLibTestCase(unittest.TestCase):
    def test_lib(self):
        m2xmlrpclib.SSL_Transport()
        # XXX need server to test against


class FtpsLibTestCase(unittest.TestCase):
    def test_lib(self):
        ftpslib.FTP_TLS()
        # XXX need server to test against

    def test_26_compat(self):
        f = ftpslib.FTP_TLS()
        # 2.6 used to raise AttributeError:
        with self.assertRaises(
            (
                socket.gaierror,
                socket.error,
            )
        ):
            f.connect("no-such-host-dfgHJK56789", 990)


class HandshakeCloseNotifyTestCase(unittest.TestCase):
    """A close_notify alert before Finished is a handshake failure."""

    def _handshake(self, server_side, peer_sends=b""):
        ctx = SSL.Context()
        ctx.load_cert("tests/server.pem")
        sock, peer = socket.socketpair()
        conn = SSL.Connection(ctx, sock)
        try:
            peer.sendall(peer_sends + b"\x15\x03\x03\x00\x02\x01\x00")
            with self.assertRaisesRegex(SSL.SSLError, "closed by peer"):
                conn.handshake_on_existing_socket(server_side=server_side)
            self.assertFalse(m2.ssl_is_init_finished(conn.ssl))
        finally:
            conn.close()
            peer.close()
            ctx.close()

    def test_client_rejects_close_notify_before_finished(self):
        self._handshake(server_side=False)

    def test_server_rejects_close_notify_before_finished(self):
        client_hello = ssl.MemoryBIO()
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
            ssl.MemoryBIO(), client_hello, server_hostname=srv_host
        )
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        self._handshake(server_side=True, peer_sends=client_hello.read())


class SessionTestCase(unittest.TestCase):
    def test_session_load_bad(self):
        with self.assertRaises(SSL.SSLError):
            SSL.Session.load_session("tests/signer.pem")

    def test_add_session_to_two_contexts(self):
        # OpenSSL allows an SSL_SESSION in the cache of one SSL_CTX only,
        # so every context has to cache its own copy.
        ses = SSL.Session.load_session("tests/session.pem")
        ctx1 = SSL.Context()
        ctx2 = SSL.Context()
        self.assertEqual(ctx1.add_session(ses), 1)
        # a copy replaces the cached one, it is not refused as identical
        self.assertEqual(ctx1.add_session(ses), 1)
        self.assertEqual(ctx2.add_session(ses), 1)
        for ctx in (ctx1, ctx2):
            self.assertEqual(ctx.remove_session(ses), 1)
            self.assertEqual(ctx.remove_session(ses), 0)


def suite():
    suite = unittest.TestSuite()
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(HandshakeCloseNotifyTestCase)
    )
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(SessionTestCase))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(XmlRpcLibTestCase))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(FtpsLibTestCase))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(PassSSLClientTestCase))
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(HttpslibSSLClientTestCase)
    )
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(ProxyHTTPSConnectionTestCase)
    )
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(HttpslibSSLSNIClientTestCase)
    )
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(Urllib2SSLClientTestCase))
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(Urllib2TEChunkedSSLClientTestCase)
    )
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(MiscSSLClientTestCase))
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(SSLSocketTimeoutConnectTestCase)
    )
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(HttpsClientTimeoutTestCase)
    )
    try:
        import M2Crypto.SSL.TwistedProtocolWrapper as wrapper  # noqa

        suite.addTest(
            unittest.TestLoader().loadTestsFromTestCase(TwistedSSLClientTestCase)
        )
    except ImportError:
        pass
    return suite


def zap_servers():
    s = "s_server"
    fn = tempfile.mktemp()
    cmd = "ps | egrep %s > %s" % (s, fn)
    os.system(cmd)
    with open(fn) as f:
        while 1:
            ps = f.readline()
            if not ps:
                break
            chunk = ps.split()
            pid, cmd = chunk[0], chunk[4]
            if cmd == s:
                os.kill(int(pid), signal.SIGTERM)
    os.unlink(fn)


if __name__ == "__main__":
    report_leaks = 0

    if report_leaks:
        gc.enable()
        gc.set_debug(gc.DEBUG_LEAK & ~gc.DEBUG_SAVEALL)

    try:
        Rand.load_file("randpool.dat", -1)
        unittest.TextTestRunner().run(suite())
        Rand.save_file("randpool.dat")
    finally:
        zap_servers()

    if report_leaks:
        from tests import dump_garbage

        dump_garbage()
        pass
