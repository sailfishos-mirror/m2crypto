"""TLS session cache ownership and resumption regression tests."""

from unittest import TestCase

from M2Crypto import BIO, SSL, m2


class SessionCacheTests(TestCase):
    def server_context(self):
        ctx = SSL.Context()
        ctx.load_cert("tests/server.pem")
        ctx.set_options(m2.SSL_OP_NO_TLSv1_3 | m2.SSL_OP_NO_TICKET)
        ctx.set_session_id_ctx(b"cache-test")
        self.addCleanup(ctx.close)
        return ctx

    def handshake(self, client_ctx, server_ctx, session=None):
        client = SSL.Connection(client_ctx)
        server = SSL.Connection(server_ctx)
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        c2s, s2c = BIO.MemoryBuffer(), BIO.MemoryBuffer()
        client.set_bio(s2c, c2s)
        server.set_bio(c2s, s2c)
        client.settimeout(0)
        server.settimeout(0)
        client.set_connect_state()
        server.set_accept_state()
        if session is not None:
            client.set_session(session)
        for _ in range(20):
            client.connect_ssl()
            server.accept_ssl()
            if m2.ssl_is_init_finished(client.ssl) and m2.ssl_is_init_finished(
                server.ssl
            ):
                return client, server
        self.fail("memory-BIO TLS handshake did not finish")

    def test_copies_resume_in_separate_caches(self):
        client_ctx = SSL.Context()
        self.addCleanup(client_ctx.close)
        client_ctx.set_options(m2.SSL_OP_NO_TLSv1_3 | m2.SSL_OP_NO_TICKET)
        first = self.server_context()
        second = self.server_context()
        client, server = self.handshake(client_ctx, first)
        client_session = client.get_session()
        server_session = server.get_session()
        self.assertIsNotNone(client_session)
        self.assertIsNotNone(server_session)
        self.assertEqual(first.add_session(server_session), 1)
        self.assertEqual(second.add_session(server_session), 1)
        resumed, _ = self.handshake(client_ctx, second, client_session)
        self.assertEqual(m2.ssl_session_reused(resumed.ssl), 1)
        for ctx in (first, second):
            self.assertEqual(ctx.remove_session(server_session), 1)
            self.assertEqual(ctx.remove_session(server_session), 0)
