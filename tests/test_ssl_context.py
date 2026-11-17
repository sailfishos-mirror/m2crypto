"""Certificate-chain loading with real separate key files and TLS use."""

import ast
import os
import ssl
import tempfile

from M2Crypto import EVP, RSA, SSL, X509, httpslib, m2
from tests import loopback, unittest
from tests.test_proxy import trusted_context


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
