#!/usr/bin/env python

"""Unit tests for M2Crypto.BIO.File.

Copyright (c) 1999-2002 Ng Pheng Siong. All rights reserved."""

import socket
import threading
import weakref

from M2Crypto import BIO
from M2Crypto import SSL
from M2Crypto import Err
from M2Crypto import Rand
from M2Crypto import m2
from M2Crypto import threading as m2threading

from tests import unittest
from tests.test_ssl import srv_host, allocate_srv_port

# Timeout (seconds) for blocking socket operations in the handshake test.
# Prevents the test from hanging indefinitely if the handshake deadlocks.
_HANDSHAKE_TIMEOUT = 10


class HandshakeClient(threading.Thread):

    def __init__(self, host, port):
        threading.Thread.__init__(self)
        self.host = host
        self.port = port
        self.error = None

    def run(self):
        sock = socket.socket()
        try:
            ctx = SSL.Context()
            ctx.load_cert_chain("tests/server.pem")
            self.conn = SSL.Connection(ctx)
            sslbio = BIO.SSLBio()
            readbio = BIO.MemoryBuffer()
            writebio = BIO.MemoryBuffer()
            sslbio.set_ssl(self.conn)
            self.conn.set_bio(readbio, writebio)
            self.conn.set_connect_state()
            sock.settimeout(_HANDSHAKE_TIMEOUT)
            sock.connect((self.host, self.port))

            handshake_complete = False
            while not handshake_complete:
                ret = sslbio.do_handshake()
                output_token = writebio.read()
                if output_token:
                    sock.sendall(output_token)

                if ret > 0:
                    handshake_complete = True
                elif not sslbio.should_retry():
                    err_string = Err.get_error()
                    print(err_string)
                    self.error = "unrecoverable error in handshake - client"
                    return
                elif not output_token and sslbio.should_read():
                    input_token = sock.recv(1024)
                    if not input_token:
                        self.error = "connection closed during handshake - client"
                        return
                    readbio.write(input_token)
        except OSError as exc:
            self.error = str(exc)
        finally:
            sock.close()


class SSLTestCase(unittest.TestCase):

    def setUp(self):
        self.sslbio = BIO.SSLBio()

    def test_pass(self):  # XXX leaks 64/24 bytes
        pass

    def test_set_ssl(self):  # XXX leaks 64/1312 bytes
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        self.sslbio.set_ssl(conn)

    def test_set_ssl_ownership(self):
        # The Connection owns the SSL whatever the close flag; the BIO has
        # to keep it alive while using it and to let it go afterwards.
        for close_flag in (m2.bio_noclose, m2.bio_close):
            sslbio = BIO.SSLBio()
            conn = SSL.Connection(SSL.Context())
            conn.set_connect_state()
            writebio = BIO.MemoryBuffer()
            conn.set_bio(BIO.MemoryBuffer(), writebio)
            sslbio.set_ssl(conn, close_flag)
            self.assertEqual(conn.ssl_close_flag, m2.bio_noclose)
            conn_ref = weakref.ref(conn)
            del conn
            self.assertIsNotNone(conn_ref())
            sslbio.do_handshake()
            self.assertGreater(len(writebio), 0)
            sslbio.close()
            self.assertIsNone(conn_ref())

    def test_do_handshake_fail(self):  # XXX leaks 64/42066 bytes
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        conn.set_connect_state()
        self.sslbio.set_ssl(conn)
        ret = self.sslbio.do_handshake()
        self.assertIn(ret, (-1, 0))

    def test_should_retry_fail(self):  # XXX leaks 64/1312 bytes
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        self.sslbio.set_ssl(conn)
        ret = self.sslbio.do_handshake()
        self.assertIn(ret, (-1, 0))
        ret = self.sslbio.should_retry()
        self.assertEqual(ret, 0)

    def test_should_write_fail(self):  # XXX leaks 64/1312 bytes
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        self.sslbio.set_ssl(conn)
        ret = self.sslbio.do_handshake()
        self.assertIn(ret, (-1, 0))
        ret = self.sslbio.should_write()
        self.assertEqual(ret, 0)

    def test_should_read_fail(self):  # XXX leaks 64/1312 bytes
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        self.sslbio.set_ssl(conn)
        ret = self.sslbio.do_handshake()
        self.assertIn(ret, (-1, 0))
        ret = self.sslbio.should_read()
        self.assertEqual(ret, 0)

    def test_do_handshake_succeed(self):  # XXX leaks 196/26586 bytes
        ctx = SSL.Context()
        ctx.load_cert_chain("tests/server.pem")
        self.conn = SSL.Connection(ctx)
        self.sslbio.set_ssl(self.conn)
        readbio = BIO.MemoryBuffer()
        writebio = BIO.MemoryBuffer()
        self.conn.set_bio(readbio, writebio)
        self.conn.set_accept_state()
        handshake_complete = False
        srv_port = allocate_srv_port()
        sock = socket.socket()
        sock.settimeout(_HANDSHAKE_TIMEOUT)
        sock.bind((srv_host, srv_port))
        sock.listen(5)
        handshake_client = HandshakeClient(srv_host, srv_port)
        try:
            handshake_client.start()
            new_sock, _ = sock.accept()
            new_sock.settimeout(_HANDSHAKE_TIMEOUT)
            try:
                while not handshake_complete:
                    ret = self.sslbio.do_handshake()
                    output_token = writebio.read()
                    if output_token:
                        new_sock.sendall(output_token)

                    if ret > 0:
                        handshake_complete = True
                    elif not self.sslbio.should_retry():
                        self.fail("unrecoverable error in handshake - server")
                    elif not output_token and self.sslbio.should_read():
                        input_token = new_sock.recv(1024)
                        if not input_token:
                            self.fail("connection closed during handshake - server")
                        readbio.write(input_token)
            finally:
                new_sock.close()
        finally:
            sock.close()
            handshake_client.join(_HANDSHAKE_TIMEOUT)
        if handshake_client.is_alive():
            self.fail("client handshake thread did not finish")
        if handshake_client.error is not None:
            self.fail(handshake_client.error)

    def test_set_bio_outlives_connection(self):
        ctx = SSL.Context()
        readbio = BIO.MemoryBuffer()
        writebio = BIO.MemoryBuffer()
        conn = SSL.Connection(ctx)
        conn.set_bio(readbio, writebio)
        conn.settimeout(0)
        conn.set_connect_state()
        conn.connect_ssl()
        pending = len(writebio)
        self.assertGreater(pending, 0)
        del conn
        self.assertEqual(len(readbio), 0)
        self.assertGreaterEqual(len(writebio.read()), pending)

    def test_set_bio_replaced(self):
        ctx = SSL.Context()
        readbio = BIO.MemoryBuffer()
        writebio = BIO.MemoryBuffer()
        conn = SSL.Connection(ctx)
        conn.set_bio(readbio, writebio)
        conn.set_bio(BIO.MemoryBuffer(), BIO.MemoryBuffer())
        self.assertEqual(readbio.write(b"abc"), 3)
        self.assertEqual(writebio.write(b"abc"), 3)

    def test_set_bio_shared(self):
        ctx = SSL.Context()
        c2s = BIO.MemoryBuffer()
        s2c = BIO.MemoryBuffer()
        client = SSL.Connection(ctx)
        server = SSL.Connection(ctx)
        client.set_bio(s2c, c2s)
        server.set_bio(c2s, s2c)
        client.settimeout(0)
        client.set_connect_state()
        client.connect_ssl()
        del client
        self.assertGreater(len(c2s), 0)
        server.close()
        del server
        self.assertGreater(len(c2s), 0)


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(SSLTestCase)


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    m2threading.init()
    unittest.TextTestRunner().run(suite())
    m2threading.cleanup()
    Rand.save_file("randpool.dat")
