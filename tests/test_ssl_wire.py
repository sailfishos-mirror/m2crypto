"""End-to-end TLS regressions that the mocked tests cannot show.

Each test runs a real handshake over a socket pair or a loopback
listener, with the standard library's ssl module on the other side.
Only Python 3.6 APIs are used; the openSUSE CI job runs Python 3.6.
"""

import socket
import ssl
import threading
import warnings

from M2Crypto import SSL, m2
from tests import unittest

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
        self.thread.join(5)
        test.assertFalse(self.thread.is_alive(), "peer thread did not finish")
        if not allow_error and self.error is not None:
            raise self.error
        return self.result


def socket_pair():
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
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


if __name__ == "__main__":
    unittest.main()
