#!/usr/bin/env python

"""Tests for M2Crypto SSL server shutdown behaviour."""

import errno
import socket
import ssl
import threading
from socketserver import BaseRequestHandler

from M2Crypto import Rand, SSL
from tests import unittest


class PongHandler(BaseRequestHandler):
    def handle(self):
        self.request.read(4)
        self.request.write(b"pong")


class RejectingSSLServer(SSL.ThreadingSSLServer):
    daemon_threads = True

    def verify_request(self, request, client_address):
        return False


class RejectFirstSSLServer(SSL.ThreadingSSLServer):
    daemon_threads = True
    seen = 0

    def verify_request(self, request, client_address):
        self.seen += 1
        return self.seen > 1


def tls_client(address, timeout=30):
    raw = socket.create_connection(address, timeout=timeout)
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE
    return client_ctx.wrap_socket(
        raw, server_hostname="localhost", suppress_ragged_eofs=False
    )


class SSLServerTestCase(unittest.TestCase):
    def setUp(self):
        self.ctx = SSL.Context()
        self.ctx.load_cert("tests/server.pem")

    def tearDown(self):
        self.ctx.close()

    def test_rejected_request_is_closed(self):
        server = RejectingSSLServer(("127.0.0.1", 0), BaseRequestHandler, self.ctx)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)

        raw = socket.create_connection(server.server_address, timeout=5)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        client = client_ctx.wrap_socket(
            raw, server_hostname="localhost", suppress_ragged_eofs=False
        )
        self.addCleanup(client.close)

        self.assertEqual(client.recv(1), b"")

    def test_silent_client_does_not_block_other_handshakes(self):
        server = SSL.ThreadingSSLServer(
            ("127.0.0.1", 0), PongHandler, self.ctx, handshake_timeout=1.0
        )
        server.handle_error = lambda *args: None
        self.addCleanup(server.server_close)
        serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
        serve_thread.start()
        self.addCleanup(serve_thread.join, 5)
        self.addCleanup(server.shutdown)

        silent = socket.create_connection(server.server_address, timeout=3)
        self.addCleanup(silent.close)

        raw = socket.create_connection(server.server_address, timeout=3)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        with client_ctx.wrap_socket(raw, server_hostname="localhost") as client:
            client.sendall(b"ping")
            self.assertEqual(client.recv(4), b"pong")

    def start(self, server):
        server.handle_error = lambda *args: None
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def test_client_after_rejected_request_is_served(self):
        server = self.start(
            RejectFirstSSLServer(
                ("127.0.0.1", 0), PongHandler, self.ctx, handshake_timeout=30.0
            )
        )
        rejected = tls_client(server.server_address)
        self.addCleanup(rejected.close)
        self.assertEqual(rejected.recv(1), b"")
        # Closing the rejected client again is harmless.
        rejected.close()
        rejected.close()

        for _ in range(2):
            with tls_client(server.server_address) as client:
                client.sendall(b"ping")
                self.assertEqual(client.recv(4), b"pong")

    def test_malformed_handshakes_do_not_stop_server(self):
        server = self.start(
            SSL.ThreadingSSLServer(
                ("127.0.0.1", 0), PongHandler, self.ctx, handshake_timeout=30.0
            )
        )
        for junk in (
            b"GET / HTTP/1.0\r\n\r\n",
            b"\x16\x03\x01\x00\x05hello",
            b"\x16\x03\x01\xff\xff" + b"\x00" * 64,
        ):
            with self.subTest(junk=junk):
                raw = socket.create_connection(server.server_address, timeout=30)
                try:
                    # The server answers with an alert or closes; it must
                    # not leave the connection open past its timeout.
                    # It may reject a bad record header before reading
                    # the rest, and closing with unread data sends RST,
                    # so any step here can find the connection gone.
                    try:
                        raw.sendall(junk)
                        raw.shutdown(socket.SHUT_WR)
                        while raw.recv(4096):
                            pass
                    except (ConnectionResetError, BrokenPipeError):
                        pass
                    except OSError as exc:
                        if exc.errno != errno.ENOTCONN:
                            raise
                finally:
                    raw.close()
                with tls_client(server.server_address) as client:
                    client.sendall(b"ping")
                    self.assertEqual(client.recv(4), b"pong")

    def test_close_does_not_wait_after_local_shutdown(self):
        server_sock, client_sock = socket.socketpair()
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        client = client_ctx.wrap_socket(client_sock, do_handshake_on_connect=False)
        self.addCleanup(client.close)
        handshake = threading.Thread(target=client.do_handshake, daemon=True)
        handshake.start()
        conn = SSL.Connection(self.ctx, server_sock)
        conn.postConnectionCheck = None
        self.addCleanup(conn.close)
        self.assertEqual(conn.handshake_on_existing_socket(server_side=True), 1)
        handshake.join(5)
        self.assertFalse(handshake.is_alive())

        conn.shutdown(socket.SHUT_WR)
        closing = threading.Thread(target=conn.close, daemon=True)
        closing.start()
        closing.join(5)
        self.assertFalse(closing.is_alive())
        client.close()


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(SSLServerTestCase)


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
