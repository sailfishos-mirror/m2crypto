"""End-to-end TLS regressions that the mocked tests cannot show.

Each test runs a real handshake over a socket pair or a loopback
listener, with the standard library's ssl module on the other side.
Only Python 3.6 APIs are used; the openSUSE CI job runs Python 3.6.
"""

import gc
import socket
import ssl
import threading
import warnings

from M2Crypto import DH, SSL, X509, m2
from tests import unittest

# Generous bounds: both peers run in this process, under Valgrind too.
TIMEOUT = 30

# SSL_OP_NO_TLSv1_3; the ssl module of Python 3.6 may not export it.
OP_NO_TLSv1_3 = getattr(ssl, "OP_NO_TLSv1_3", 0x20000000)


def stdlib_client_context(certfile=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if certfile:
        ctx.load_cert_chain(certfile)
    return ctx


def stdlib_server_context(options=0, ciphers="DEFAULT:@SECLEVEL=0"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers(ciphers)
    with warnings.catch_warnings():
        # The OP_NO_* options are deprecated, but Python 3.6 has nothing else.
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.options |= options
    ctx.load_cert_chain("tests/server.pem")
    return ctx


class Peer(object):
    """Run fn(sock) in a thread and keep its result or exception."""

    def __init__(self, fn, sock):
        self.result = None
        self.error = None
        self.thread = threading.Thread(target=self._run, args=(fn, sock))
        self.thread.daemon = True
        self.thread.start()

    def _run(self, fn, sock):
        try:
            self.result = fn(sock)
        except BaseException as exc:  # recorded for the test to inspect
            self.error = exc
        finally:
            sock.close()

    def join(self, test, allow_error=False):
        self.thread.join(TIMEOUT * 2)
        test.assertFalse(self.thread.is_alive(), "peer thread did not finish")
        if not allow_error and self.error is not None:
            raise self.error
        return self.result


def socket_pair():
    a, b = socket.socketpair()
    a.settimeout(TIMEOUT)
    b.settimeout(TIMEOUT)
    return a, b


def m2_client(sock, ctx=None):
    conn = SSL.Connection(ctx or SSL.Context(), sock)
    conn.postConnectionCheck = None
    conn.setup_ssl()
    conn.set_connect_state()
    return conn


class CloseTests(unittest.TestCase):
    """close() after the peer has gone leaves no error queued."""

    def test_close_after_peer_reset(self):
        for _ in range(3):
            server_sock, client_sock = socket_pair()

            def serve(sock):
                tls = stdlib_server_context().wrap_socket(sock, server_side=True)
                tls.sendall(b"x")
                # The ssl module closes without sending close_notify.
                tls.close()

            peer = Peer(serve, server_sock)
            conn = m2_client(client_sock)
            self.assertEqual(conn.connect_ssl(), 1)
            self.assertEqual(conn.read(1), b"x")
            peer.join(self)
            conn.close()
            self.assertEqual(m2.err_peek_error(), 0)


class StarttlsHostTests(unittest.TestCase):
    """A STARTTLS upgrade to the wrong host fails before any data (#3)."""

    def upgrade(self, expected_host):
        """Return the client's exception (or None) and what the server got."""
        server_sock, client_sock = socket_pair()

        def serve(sock):
            sock.sendall(b"220 ready\r\n")
            with stdlib_server_context().wrap_socket(sock, server_side=True) as tls:
                received = b""
                try:
                    while True:
                        chunk = tls.recv(64)
                        if not chunk:
                            break
                        if not received:
                            tls.sendall(b"250 ok\r\n")
                        received += chunk
                except (OSError, ssl.SSLError):
                    pass
                return received

        peer = Peer(serve, server_sock)
        self.assertEqual(client_sock.recv(64), b"220 ready\r\n")
        ctx = SSL.Context()
        ctx.load_verify_locations("tests/ca.pem")
        ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
        conn = SSL.Connection(ctx, client_sock)
        conn.set1_host(expected_host)
        error = None
        try:
            conn.handshake_on_existing_socket()
            conn.write(b"EHLO client\r\n")
            # Read the reply, and with it the TLS 1.3 session tickets,
            # before closing. On Windows socketpair() is TCP, and closing
            # with unread data sends RST, which aborts the server.
            self.assertEqual(conn.read(64), b"250 ok\r\n")
        except SSL.SSLError as exc:
            error = exc
        finally:
            conn.close()
        # The server's handshake fails too when the client rejects it.
        received = peer.join(self, allow_error=error is not None)
        return error, received

    def test_expected_host(self):
        self.assertEqual(self.upgrade("localhost"), (None, b"EHLO client\r\n"))

    def test_wrong_host(self):
        for _ in range(2):
            error, received = self.upgrade("wrong.example")
            self.assertIsInstance(error, SSL.SSLError)
            self.assertIn(received, (b"", None))
            self.assertEqual(m2.err_peek_error(), 0)


class ServerAcceptTests(unittest.TestCase):
    """SSL.Connection.accept() runs the post-connection check (#9)."""

    def setUp(self):
        self.ctx = SSL.Context()
        self.ctx.load_cert("tests/server.pem")
        self.ctx.load_verify_locations("tests/ca.pem")
        self.ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
        self.addCleanup(self.ctx.close)

    def accept_one(self, verdict):
        seen = []

        def check(cert, host):
            seen.append((cert.get_subject().CN, host))
            return verdict

        listener = SSL.Connection(self.ctx)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.set_post_connection_check_callback(check)

        def client(sock):
            sock.connect(listener.socket.getsockname())
            tls = stdlib_client_context("tests/x509.pem").wrap_socket(
                sock, suppress_ragged_eofs=False
            )
            try:
                return tls.recv(16)
            except (OSError, ssl.SSLError):
                return None
            finally:
                tls.close()

        raw = socket.socket()
        raw.settimeout(TIMEOUT)
        peer = Peer(client, raw)
        return listener, peer, seen

    def test_rejecting_check_closes_before_application_data(self):
        listener, peer, seen = self.accept_one(False)
        with self.assertRaises(SSL.Checker.SSLVerificationError):
            listener.accept()
        self.assertIn(peer.join(self), (b"", None))
        self.assertEqual(seen, [("X509", "127.0.0.1")])

    def test_accepting_check_returns_connection(self):
        listener, peer, seen = self.accept_one(True)
        conn, addr = listener.accept()
        try:
            self.assertEqual(addr[0], "127.0.0.1")
            self.assertEqual(conn.get_peer_cert().get_subject().CN, "X509")
            conn.write(b"accepted")
        finally:
            conn.close()
        self.assertEqual(peer.join(self), b"accepted")
        self.assertEqual(seen, [("X509", "127.0.0.1")])


class ClientCAListTests(unittest.TestCase):
    """Repeated anonymous clients with a context CA list (#40)."""

    def test_repeated_anonymous_clients(self):
        ctx = SSL.Context()
        ctx.load_cert("tests/server.pem")
        ctx.set_client_CA_list_from_file("tests/ca.pem")
        # Ask for a certificate but accept clients without one.
        ctx.set_verify(SSL.verify_peer, 9, lambda ok, store: 1)

        def client(sock):
            with stdlib_client_context().wrap_socket(sock) as tls:
                tls.sendall(b"ping")
                return tls.recv(4)

        conns = []
        for _ in range(5):
            server_sock, client_sock = socket_pair()
            peer = Peer(client, client_sock)
            conn = SSL.Connection(ctx, server_sock)
            conn.postConnectionCheck = None
            conn.set_client_CA_list_from_context()
            self.assertEqual(conn.handshake_on_existing_socket(server_side=True), 1)
            self.assertIsNone(conn.get_peer_cert())
            self.assertEqual(conn.read(4), b"ping")
            conn.write(b"pong")
            self.assertEqual(peer.join(self), b"pong")
            conns.append(conn)

        # Context first, then the connections that still use its list.
        del ctx
        gc.collect()
        for conn in conns:
            conn.close()
        del conns
        gc.collect()
        self.assertEqual(m2.err_peek_error(), 0)


class SmallRecordTests(unittest.TestCase):
    """Many tiny records into a large buffer (#56)."""

    COUNT = 300

    def serve_tiny_records(self, sock):
        with stdlib_server_context().wrap_socket(sock, server_side=True) as tls:
            for i in range(self.COUNT):
                tls.sendall(bytes([i % 256]))
            tls.unwrap()

    def expected(self):
        return bytes(i % 256 for i in range(self.COUNT))

    def test_recv_into_memoryview_leaves_tail(self):
        server_sock, client_sock = socket_pair()
        peer = Peer(self.serve_tiny_records, server_sock)
        conn = m2_client(client_sock)
        try:
            self.assertEqual(conn.connect_ssl(), 1)
            backing = bytearray(b"\xaa" * (1 << 20))
            view = memoryview(backing)
            received = b""
            while True:
                n = conn.recv_into(view)
                if n == 0:
                    break
                received += bytes(view[:n])
                # Nothing past the received bytes is touched.
                self.assertEqual(backing[n : n + 4096], b"\xaa" * 4096)
                self.assertEqual(backing[-1:], b"\xaa")
        finally:
            conn.close()
        peer.join(self)
        self.assertEqual(received, self.expected())

    def test_buffered_reader(self):
        server_sock, client_sock = socket_pair()
        peer = Peer(self.serve_tiny_records, server_sock)
        conn = m2_client(client_sock)
        try:
            self.assertEqual(conn.connect_ssl(), 1)
            reader = conn.makefile("rb")
            try:
                self.assertEqual(reader.read(), self.expected())
            finally:
                reader.close()
        finally:
            conn.close()
        peer.join(self)


class ProtocolVersionTests(unittest.TestCase):
    """Default contexts refuse TLS 1.0 and 1.1 on the wire (#73)."""

    def handshake(self, server_options, client_ctx):
        server_sock, client_sock = socket_pair()

        server_ctx = stdlib_server_context(server_options)
        # A TLS 1.3 server sends its session tickets after the client
        # considers the handshake complete. The client closes at once,
        # and Windows aborts the server's ticket write (WSAECONNABORTED)
        # inside do_handshake(). Python 3.6 has no num_tickets.
        if hasattr(server_ctx, "num_tickets"):
            server_ctx.num_tickets = 0

        def serve(sock):
            tls = server_ctx.wrap_socket(sock, server_side=True)
            version = tls.version()
            tls.close()
            return version

        peer = Peer(serve, server_sock)
        conn = m2_client(client_sock, client_ctx)
        try:
            ok = conn.connect_ssl() == 1
            version = conn.get_version() if ok else None
        except SSL.SSLError:
            version = None
        finally:
            conn.close()
        peer.join(self, allow_error=version is None)
        return version

    def legacy_server_works(self, options):
        """Negative control: can the server negotiate a legacy version?"""
        server_sock, client_sock = socket_pair()
        peer = Peer(
            lambda sock: stdlib_server_context(options)
            .wrap_socket(sock, server_side=True)
            .version(),
            server_sock,
        )
        client_ctx = stdlib_client_context()
        client_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            client_ctx.options &= ~(ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1)
            try:
                # Python 3.7+ also has a minimum version that may forbid it.
                client_ctx.minimum_version = ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
        try:
            with client_ctx.wrap_socket(client_sock) as tls:
                version = tls.version()
        except (OSError, ssl.SSLError):
            version = None
        peer.join(self, allow_error=version is None)
        return version is not None and version in ("TLSv1", "TLSv1.1")

    def test_legacy_versions_refused(self):
        modern = ssl.OP_NO_TLSv1_2 | OP_NO_TLSv1_3
        for name, options in (
            ("TLSv1.1", ssl.OP_NO_TLSv1 | modern),
            ("TLSv1", ssl.OP_NO_TLSv1_1 | modern),
        ):
            with self.subTest(version=name):
                if not self.legacy_server_works(options):
                    self.skipTest("this OpenSSL cannot negotiate %s at all" % name)
                for ctx in (SSL.Context(), SSL.Context(weak_crypto=False)):
                    self.assertIsNone(self.handshake(options, ctx))
                    self.assertEqual(m2.err_peek_error(), 0)

    def test_modern_versions_accepted(self):
        legacy = ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
        cases = [("TLSv1.2", legacy | OP_NO_TLSv1_3)]
        if getattr(ssl, "HAS_TLSv1_3", False):
            cases.append(("TLSv1.3", legacy | ssl.OP_NO_TLSv1_2))
        for name, options in cases:
            with self.subTest(version=name):
                self.assertEqual(self.handshake(options, SSL.Context()), name)


class StaleErrorTLSTests(unittest.TestCase):
    """Healthy TLS I/O after stale OpenSSL errors (#63, #75)."""

    @staticmethod
    def queue_stale_errors():
        # An unconnected shutdown and a failed DH key generation each
        # used to leave errors that the next TLS operation reported.
        orphan = SSL.Connection(SSL.Context())
        try:
            m2.ssl_shutdown(orphan.ssl)
        finally:
            orphan.close()
        try:
            DH.DH(m2.dh_new(), 1).gen_key()
        except DH.DHError:
            pass
        try:
            X509.load_cert_string(b"not a certificate")
        except X509.X509Error:
            pass

    def test_read_and_write_after_stale_errors(self):
        server_sock, client_sock = socket_pair()

        def echo(sock):
            with stdlib_server_context().wrap_socket(sock, server_side=True) as tls:
                for _ in range(3):
                    tls.sendall(tls.recv(16))
                tls.unwrap()

        peer = Peer(echo, server_sock)
        conn = m2_client(client_sock)
        try:
            self.assertEqual(conn.connect_ssl(), 1)
            for i in range(3):
                self.queue_stale_errors()
                message = b"message %d" % i
                self.assertEqual(conn.write(message), len(message))
                self.queue_stale_errors()
                self.assertEqual(conn.read(16), message)
            self.assertEqual(conn.read(16), b"")
        finally:
            conn.close()
        peer.join(self)


if __name__ == "__main__":
    unittest.main()
