"""Certificate-chain loading with real separate key files and TLS use."""

import ast
import gc
import os
import ssl
import tempfile
import weakref
from unittest import mock

from M2Crypto import EVP, RSA, SSL, X509, httpslib, m2
from tests import loopback, unittest
from tests.test_proxy import trusted_context


class OwnerPassphraseCallback:
    def __init__(self, owner=None, error=None):
        self.owner = owner
        self.error = error
        self.calls = 0

    def __call__(self, *args):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return b"context-password"


class PassphraseCallbackLifetimeTests(unittest.TestCase):
    certfile = "tests/server_cert.pem"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.keyfile = os.path.join(directory.name, "encrypted.pem")
        key = EVP.load_key("tests/server_key.pem")
        key.save_key(self.keyfile, callback=lambda *args: b"context-password")
        self.encrypted_certfile = os.path.join(directory.name, "encrypted-cert.pem")
        with open(self.encrypted_certfile, "wb") as out:
            out.write(
                b"-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n"
                b"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"
                + b"A" * 64
                + b"\n-----END CERTIFICATE-----\n"
            )

    def test_legacy_certificate_callback_exception_is_cause(self):
        for loader in ("load_cert", "load_cert_chain"):
            ctx = SSL.Context()
            original = ValueError("certificate callback failure")
            callback = OwnerPassphraseCallback(ctx, original)
            with self.subTest(loader=loader):
                with self.assertRaises(SSL.SSLError) as cm:
                    getattr(ctx, loader)(self.encrypted_certfile, callback=callback)
                self.assertIs(cm.exception.__cause__, original)
                self.assertEqual(callback.calls, 1)
                self.assertEqual(m2.err_peek_error(), 0)

    def test_raw_legacy_certificate_callback_replacement(self):
        ctx = m2.ssl_ctx_new(m2.sslv23_method())
        try:
            original = ValueError("raw certificate callback failure")
            replacement = OwnerPassphraseCallback()
            calls = []

            class ReplacingCallback:
                def __call__(self, *args):
                    calls.append(args)
                    m2.ssl_ctx_passphrase_callback(ctx, replacement)
                    raise original

            callback = ReplacingCallback()
            m2.ssl_ctx_passphrase_callback(ctx, callback)
            del callback
            with self.assertRaises(SSL.SSLError) as cm:
                m2.ssl_ctx_use_cert(ctx, self.encrypted_certfile)
            self.assertIs(cm.exception.__cause__, original)
            self.assertEqual(len(calls), 1)
            self.assertEqual(m2.err_peek_error(), 0)
            # The replacement is still usable after the failed outer call.
            self.assertEqual(m2.ssl_ctx_use_privkey(ctx, self.keyfile), 1)
            self.assertGreater(replacement.calls, 0)
        finally:
            m2.ssl_ctx_free(ctx)

    def test_owner_capturing_callback_after_successful_load(self):
        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                ctx = SSL.Context()
                callback = OwnerPassphraseCallback(ctx)
                owner_ref = weakref.ref(ctx)
                callback_ref = weakref.ref(callback)
                getattr(ctx, loader)("tests/server.pem", callback=callback)
                self.assertEqual(callback.calls, 0)
                del callback, ctx
                gc.collect()
                self.assertIsNone(owner_ref())
                self.assertIsNone(callback_ref())

    def test_owner_capturing_callback_after_failed_certificate_load(self):
        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                ctx = SSL.Context()
                callback = OwnerPassphraseCallback(ctx)
                owner_ref = weakref.ref(ctx)
                callback_ref = weakref.ref(callback)
                with self.assertRaises(SSL.SSLError):
                    getattr(ctx, loader)(self.keyfile + ".missing", callback=callback)
                self.assertEqual(callback.calls, 0)
                self.assertEqual(m2.err_peek_error(), 0)
                del callback, ctx
                gc.collect()
                self.assertIsNone(owner_ref())
                self.assertIsNone(callback_ref())

    def test_owner_capturing_callback_after_encrypted_load(self):
        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                ctx = SSL.Context()
                callback = OwnerPassphraseCallback(ctx)
                owner_ref = weakref.ref(ctx)
                callback_ref = weakref.ref(callback)
                getattr(ctx, loader)(self.certfile, self.keyfile, callback=callback)
                self.assertGreater(callback.calls, 0)
                del callback, ctx
                gc.collect()
                self.assertIsNone(owner_ref())
                self.assertIsNone(callback_ref())

    def test_owner_capturing_callback_exception_cycle_is_collected(self):
        def load_and_discard(loader):
            ctx = SSL.Context()
            original = ValueError("passphrase failure")
            callback = OwnerPassphraseCallback(ctx, original)
            with self.assertRaises(SSL.SSLError) as cm:
                getattr(ctx, loader)(self.certfile, self.keyfile, callback=callback)
            self.assertIs(cm.exception.__cause__, original)
            self.assertEqual(callback.calls, 1)
            self.assertEqual(m2.err_peek_error(), 0)
            return weakref.ref(ctx), weakref.ref(callback)

        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                owner_ref, callback_ref = load_and_discard(loader)
                gc.collect()
                self.assertIsNone(owner_ref())
                self.assertIsNone(callback_ref())

    def test_callback_replacement_releases_original(self):
        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                ctx = SSL.Context()
                callback = OwnerPassphraseCallback(ctx)
                callback_ref = weakref.ref(callback)
                getattr(ctx, loader)(self.certfile, self.keyfile, callback=callback)
                del callback
                gc.collect()
                self.assertIsNotNone(callback_ref())
                replacement = OwnerPassphraseCallback(ctx)
                replacement_ref = weakref.ref(replacement)
                proxy = ctx._passphrase_callback_proxy
                getattr(ctx, loader)(self.certfile, self.keyfile, callback=replacement)
                self.assertIs(ctx._passphrase_callback_proxy, proxy)
                del replacement
                gc.collect()
                self.assertIsNone(callback_ref())
                self.assertIsNotNone(replacement_ref())
                self.assertEqual(m2.ssl_ctx_use_privkey(ctx.ctx, self.keyfile), 1)
                owner_ref = weakref.ref(ctx)
                del ctx
                gc.collect()
                self.assertIsNone(owner_ref())
                self.assertIsNone(replacement_ref())

    def test_registration_failure_preserves_callback(self):
        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                ctx = SSL.Context()
                callback = OwnerPassphraseCallback(ctx)
                getattr(ctx, loader)(self.certfile, self.keyfile, callback=callback)
                replacement = OwnerPassphraseCallback(ctx)
                replacement_ref = weakref.ref(replacement)
                original = MemoryError("callback registration failed")
                with mock.patch.object(
                    m2, "ssl_ctx_passphrase_callback", side_effect=original
                ):
                    with self.assertRaises(MemoryError) as cm:
                        getattr(ctx, loader)(
                            self.certfile, self.keyfile, callback=replacement
                        )
                self.assertIs(cm.exception, original)
                self.assertIs(ctx._passphrase_callback, callback)
                # Drop the mocked exception's traceback, which holds replacement.
                original.__traceback__ = None
                del replacement
                gc.collect()
                self.assertIsNone(replacement_ref())
                calls = callback.calls
                self.assertEqual(m2.ssl_ctx_use_privkey(ctx.ctx, self.keyfile), 1)
                self.assertGreater(callback.calls, calls)
                self.assertEqual(m2.err_peek_error(), 0)

    def test_noncallable_registration_preserves_callback(self):
        for loader in ("load_cert", "load_cert_chain"):
            with self.subTest(loader=loader):
                ctx = SSL.Context()
                callback = OwnerPassphraseCallback(ctx)
                getattr(ctx, loader)(self.certfile, self.keyfile, callback=callback)
                with self.assertRaises(TypeError):
                    getattr(ctx, loader)(self.certfile, self.keyfile, callback=None)
                self.assertIs(ctx._passphrase_callback, callback)
                calls = callback.calls
                self.assertEqual(m2.ssl_ctx_use_privkey(ctx.ctx, self.keyfile), 1)
                self.assertGreater(callback.calls, calls)

    def test_raw_callback_retained_until_replacement_and_free(self):
        ctx = m2.ssl_ctx_new(m2.sslv23_method())
        try:
            callback = OwnerPassphraseCallback()
            callback_ref = weakref.ref(callback)
            self.assertIsNone(m2.ssl_ctx_passphrase_callback(ctx, callback))
            del callback
            gc.collect()
            self.assertIsNotNone(callback_ref())
            # Re-registering the same object must not release it prematurely.
            self.assertIsNone(m2.ssl_ctx_passphrase_callback(ctx, callback_ref()))
            self.assertEqual(m2.ssl_ctx_use_privkey(ctx, self.keyfile), 1)
            self.assertGreater(callback_ref().calls, 0)
            replacement = OwnerPassphraseCallback()
            replacement_ref = weakref.ref(replacement)
            self.assertIsNone(m2.ssl_ctx_passphrase_callback(ctx, replacement))
            del replacement
            gc.collect()
            self.assertIsNone(callback_ref())
            self.assertIsNotNone(replacement_ref())
            self.assertEqual(m2.ssl_ctx_use_privkey(ctx, self.keyfile), 1)
        finally:
            m2.ssl_ctx_free(ctx)
        gc.collect()
        self.assertIsNone(replacement_ref())

    def test_raw_callback_retained_until_last_native_reference_is_freed(self):
        ctx = m2.ssl_ctx_new(m2.sslv23_method())
        callback = OwnerPassphraseCallback()
        callback_ref = weakref.ref(callback)
        m2.ssl_ctx_passphrase_callback(ctx, callback)
        native_ssl = m2.ssl_new(ctx)
        m2.ssl_ctx_free(ctx)
        try:
            del callback
            gc.collect()
            self.assertIsNotNone(callback_ref())
        finally:
            # This final SSL_CTX release happens with the GIL dropped.
            m2.ssl_free(native_ssl)
        gc.collect()
        self.assertIsNone(callback_ref())

    def test_raw_callback_replacement_during_key_load(self):
        for password in (b"context-password", b"wrong-password"):
            with self.subTest(password=password):
                ctx = m2.ssl_ctx_new(m2.sslv23_method())
                try:
                    replacement = OwnerPassphraseCallback()

                    class ReplacingCallback:
                        def __call__(self, *args):
                            m2.ssl_ctx_passphrase_callback(ctx, replacement)
                            return password

                    callback = ReplacingCallback()
                    callback_ref = weakref.ref(callback)
                    m2.ssl_ctx_passphrase_callback(ctx, callback)
                    del callback
                    if password == b"context-password":
                        self.assertEqual(m2.ssl_ctx_use_privkey(ctx, self.keyfile), 1)
                    else:
                        with self.assertRaises(SSL.SSLError):
                            m2.ssl_ctx_use_privkey(ctx, self.keyfile)
                    gc.collect()
                    self.assertIsNone(callback_ref())
                    self.assertEqual(m2.err_peek_error(), 0)
                    # The replacement remains registered after the outer load.
                    self.assertEqual(m2.ssl_ctx_use_privkey(ctx, self.keyfile), 1)
                    self.assertGreater(replacement.calls, 0)
                finally:
                    m2.ssl_ctx_free(ctx)

    def test_dead_owner_fails_closed_until_last_native_reference_is_freed(self):
        ctx = SSL.Context()
        callback = OwnerPassphraseCallback(ctx)
        ctx.load_cert(self.certfile, self.keyfile, callback=callback)
        owner_ref = weakref.ref(ctx)
        callback_ref = weakref.ref(callback)
        native_ctx = ctx.ctx
        native_ssl = m2.ssl_new(native_ctx)
        try:
            del callback, ctx
            gc.collect()
            self.assertIsNone(owner_ref())
            self.assertIsNone(callback_ref())
            for _ in range(3):
                with self.assertRaises(SSL.SSLError) as cm:
                    m2.ssl_ctx_use_privkey(native_ctx, self.keyfile)
                self.assertIsInstance(cm.exception.__cause__, RuntimeError)
                self.assertIn("no longer available", str(cm.exception.__cause__))
                self.assertEqual(m2.err_peek_error(), 0)
        finally:
            # ssl_free releases the last SSL_CTX reference with the GIL dropped.
            m2.ssl_free(native_ssl)


class ClientCertificateServer(loopback.HTTPSServer):
    def __init__(self):
        super(ClientCertificateServer, self).__init__()
        self.certificates = []
        self.tls.load_verify_locations(loopback.CA_CERT)
        self.tls.verify_mode = ssl.CERT_REQUIRED
        # These historical fixtures predate the modern strict X509 policy.
        self.tls.verify_flags = ssl.VERIFY_DEFAULT

    def serve_tls(self, tls):
        self.certificates.append(tls.getpeercert(binary_form=True))
        super(ClientCertificateServer, self).serve_tls(tls)


class CertificateChainTests(unittest.TestCase):
    certfile = "tests/server_cert.pem"
    keyfile = "tests/server_key.pem"

    def assert_used_certificate(self, ctx):
        with ClientCertificateServer() as server:
            conn = httpslib.HTTPSConnection(
                "localhost", server.port, ssl_context=ctx, timeout=3
            )
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                try:
                    self.assertEqual(response.read(), server.body)
                finally:
                    response.close()
            finally:
                if conn.sock is not None:
                    conn.sock.close()
        self.assertEqual(server.errors, [])
        self.assertEqual(server.certificates, [X509.load_cert(self.certfile).as_der()])

    def test_separate_paths(self):
        for cert_bytes in (False, True):
            for key_bytes in (False, True):
                with self.subTest(cert_bytes=cert_bytes, key_bytes=key_bytes):
                    ctx = trusted_context()
                    cert = os.fsencode(self.certfile) if cert_bytes else self.certfile
                    key = os.fsencode(self.keyfile) if key_bytes else self.keyfile
                    try:
                        ctx.load_cert_chain(cert, key)
                        self.assert_used_certificate(ctx)
                    finally:
                        ctx.close()

    def test_encrypted_separate_key(self):
        key = EVP.load_key(self.keyfile)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "encrypted.pem")
            key.save_key(path, callback=lambda *args: b"chain-password")
            calls = []

            def callback(*args):
                calls.append(args)
                return b"chain-password"

            ctx = trusted_context()
            try:
                ctx.load_cert_chain(self.certfile, path, callback=callback)
                self.assertTrue(calls)
                self.assert_used_certificate(ctx)
            finally:
                ctx.close()
            ctx = SSL.Context()
            try:
                with self.assertRaises(SSL.SSLError):
                    ctx.load_cert_chain(
                        self.certfile, path, callback=lambda *a: b"wrong-password"
                    )
                self.assertEqual(m2.err_peek_error(), 0)
            finally:
                ctx.close()

    def test_missing_explicit_key_is_not_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "missing.pem")
            for certfile in (self.certfile, "tests/server.pem"):
                ctx = SSL.Context()
                try:
                    with self.assertRaises(SSL.SSLError):
                        ctx.load_cert_chain(certfile, path)
                    self.assertEqual(m2.err_peek_error(), 0)
                finally:
                    ctx.close()

    def test_mismatched_key(self):
        key = RSA.gen_key(2048, 65537, callback=lambda *args: None)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "wrong.pem")
            key.save_key(path, cipher=None)
            for loader in ("load_cert", "load_cert_chain"):
                ctx = SSL.Context()
                try:
                    with self.assertRaises(SSL.SSLError) as cm:
                        getattr(ctx, loader)(self.certfile, path)
                    self.assertIn("mismatch", str(cm.exception))
                    self.assertEqual(m2.err_peek_error(), 0)
                finally:
                    ctx.close()

    def test_combined_file_fallback(self):
        ctx = trusted_context()
        try:
            ctx.load_cert_chain("tests/server.pem")
            self.assert_used_certificate(ctx)
        finally:
            ctx.close()

    def test_in_memory_howto_bindings(self):
        cert = X509.load_cert(self.certfile)
        key = EVP.load_key(self.keyfile)
        ctx = trusted_context()
        try:
            self.assertEqual(m2.ssl_ctx_use_x509(ctx.ctx, cert.x509), 1)
            self.assertEqual(m2.ssl_ctx_use_pkey_privkey(ctx.ctx, key.pkey), 1)
            self.assertEqual(m2.ssl_ctx_check_privkey(ctx.ctx), 1)
            self.assert_used_certificate(ctx)
        finally:
            ctx.close()

    def test_engine_proxy_example_syntax(self):
        with open("doc/howto.ssl.md", encoding="utf-8") as source:
            section = source.read().split("## HTTPS via Proxy with Engine Support", 1)[
                1
            ]
        example = section.split("```python\n", 1)[1].split("```", 1)[0]
        ast.parse(example)
