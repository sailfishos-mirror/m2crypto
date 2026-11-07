"""Unit tests for M2Crypto.SSL offline parts

Copyright (C) 2006 Open Source Applications Foundation. All Rights Reserved.

Copyright (C) 2009-2010 Heikki Toivonen. All Rights Reserved.
"""

from unittest.mock import patch

from M2Crypto import BIO, Err, Rand, SSL, X509, m2
from tests import unittest


class ContextTestCase(unittest.TestCase):
    def test_ctx_load_verify_locations(self):
        ctx = SSL.Context()
        with self.assertRaises(ValueError):
            ctx.load_verify_locations(None, None)

    def test_ctx_set_default_verify_paths(self):
        ctx = SSL.Context()
        ctx.set_default_verify_paths()
        # test will get here only if the previous won't fail

    def test_map(self):
        from M2Crypto.SSL.Context import ctxmap, _ctxmap

        self.assertIsInstance(ctxmap(), _ctxmap)
        ctx = SSL.Context()
        assert ctxmap()
        ctx.close()
        self.assertIs(ctxmap(), _ctxmap.singleton)

    def test_certstore(self):
        ctx = SSL.Context()
        ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
        ctx.load_verify_locations("tests/ca.pem")
        ctx.load_cert("tests/x509.pem")

        store = ctx.get_cert_store()
        self.assertIsInstance(store, X509.X509_Store)

    def test_default_options_disable_legacy_protocols(self):
        """Default Context() must disable SSLv2, SSLv3, TLS 1.0 and TLS 1.1.

        Regression test for the security-audit finding that TLS 1.0 / 1.1
        were enabled by default.
        """
        # set_options(0) returns the currently-set bitmask without
        # changing it (OR-ing in zero is a no-op).
        ctx = SSL.Context()
        opts = ctx.set_options(0)
        for flag_name in (
            "SSL_OP_NO_SSLv2",
            "SSL_OP_NO_SSLv3",
            "SSL_OP_NO_TLSv1",
            "SSL_OP_NO_TLSv1_1",
        ):
            flag = getattr(m2, flag_name)
            self.assertTrue(
                not flag or opts & flag,
                "Default Context() must have %s set (mask=0x%x)" % (flag_name, opts),
            )

    def test_weak_crypto_keeps_legacy_protocols(self):
        """Context(weak_crypto=1) preserves the legacy escape hatch."""
        ctx = SSL.Context(weak_crypto=1)
        opts = ctx.set_options(0)
        # weak_crypto=1 must not gratuitously set the NO_TLSv1* bits.
        self.assertFalse(opts & m2.SSL_OP_NO_TLSv1)
        self.assertFalse(opts & m2.SSL_OP_NO_TLSv1_1)

    def test_false_weak_crypto_disables_legacy_protocols(self):
        """False values do not opt in to legacy protocols."""
        default_opts = SSL.Context().set_options(0)
        for weak_crypto in (None, 0, False):
            opts = SSL.Context(weak_crypto=weak_crypto).set_options(0)
            self.assertEqual(opts, default_opts)
            self.assertTrue(opts & m2.SSL_OP_NO_TLSv1)
            self.assertTrue(opts & m2.SSL_OP_NO_TLSv1_1)


class ErrorQueueTestCase(unittest.TestCase):
    def setUp(self):
        m2.err_clear_error()
        self.addCleanup(m2.err_clear_error)

    def test_close_before_handshake_leaves_no_error(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        conn.close()
        self.assertEqual(Err.peek_error_code(), 0)
        ctx.close()

    def test_bio_read_ignores_stale_ssl_errors(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            with BIO.openfile("tests/ca.pem", "rb") as bio:
                self.assertIsNotNone(bio.read())
                self.assertFalse(bio.read())

                self.assertEqual(m2.ssl_shutdown(conn.ssl), -1)
                self.assertNotEqual(Err.peek_error_code(), 0)
                self.assertFalse(bio.read())
        finally:
            conn.close()
            ctx.close()


class ConnectionTestCase(unittest.TestCase):
    def test_nonblocking_io_reports_would_block(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        conn.setblocking(0)
        try:
            with patch.object(m2, "ssl_read", return_value=None):
                with self.assertRaises(BlockingIOError):
                    conn.read(1)
            with patch.object(m2, "ssl_write", return_value=-1):
                with self.assertRaises(BlockingIOError):
                    conn.write(b"data")
            with patch.object(m2, "ssl_read", return_value=None):
                with self.assertRaises(BlockingIOError):
                    conn.recv_into(bytearray(8))
        finally:
            conn.close()
            ctx.close()

    def test_recv_into_work_is_bounded_by_record(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            buff = bytearray(b"x" * 20000)
            with patch.object(m2, "ssl_read", return_value=b"abc") as ssl_read:
                self.assertEqual(conn.recv_into(memoryview(buff)), 3)
            self.assertEqual(buff, b"abc" + b"x" * 19997)
            self.assertEqual(ssl_read.call_args[0][1], 16384)

            buff = bytearray(20000)
            with patch.object(m2, "ssl_read", return_value=b"abc"):
                self.assertEqual(conn.recv_into(buff), 3)
            self.assertEqual(buff, b"abc")
        finally:
            conn.close()
            ctx.close()

    def test_set_client_CA_list_from_context(self):
        """Each Connection must get its own copy of the Context's CA list.

        Sharing the Context's list made every Connection free it again.
        """
        ctx = SSL.Context()
        ctx.set_client_CA_list_from_file("tests/ca.pem")
        for _ in range(2):
            conn = SSL.Connection(ctx)
            conn.set_client_CA_list_from_context()
            del conn
        # test will get here only if the previous won't crash


def suite():
    t_suite = unittest.TestSuite()
    t_suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ContextTestCase))
    t_suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ErrorQueueTestCase))
    t_suite.addTest(unittest.TestLoader().loadTestsFromTestCase(ConnectionTestCase))
    return t_suite


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
