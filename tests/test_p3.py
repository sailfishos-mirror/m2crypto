"""Regression tests for private P3 error and ownership contracts."""

from unittest import TestCase
from unittest.mock import patch

from M2Crypto import BIO, DH, DSA, EC, EVP, Err, SMIME, SSL, X509, m2


class HostDiagnosticTests(TestCase):
    """Peer diagnostics must not replace hostname verification errors."""

    def test_non_ascii_common_names(self):
        from tests.test_ssl_checker import make_cert

        for value, kind in ((b"caf\xe9", 0x14), (b"caf\xc3\xa9", 0x0C), (b"", 0x0C)):
            cert = make_cert("placeholder")
            cert.get_subject()[0].set_data(value, kind)
            for host in ("other.example.com", "1.2.3.4"):
                with self.subTest(value=value, host=host):
                    with self.assertRaises(SSL.Checker.WrongHost) as error:
                        SSL.Checker.Checker()(cert, host)
                    str(error.exception)

    def test_non_utf8_san(self):
        from tests.test_ssl_checker import make_cert, dns_name, uri_name

        cert = make_cert(None, [dns_name(b"caf\xe9.example"), uri_name(b"x:\xff")])
        for host in ("other.example.com", "1.2.3.4"):
            with self.assertRaises(SSL.Checker.WrongHost) as error:
                SSL.Checker.Checker()(cert, host)
            self.assertIn(r"\xff", error.exception.actualHost)


class ExpectedHostTests(TestCase):
    """Empty high-level names must not clear peer identity policy."""

    def test_empty_host_preserves_policy(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            conn.set1_host("localhost")
            for name in ("", b"", None):
                with self.assertRaises(ValueError):
                    conn.set1_host(name)
                self.assertEqual(conn.host, "localhost")
            cert = X509.load_cert("tests/server.pem")
            with self.assertRaises(SSL.Checker.WrongHost):
                SSL.Checker.Checker(host="")(cert)
        finally:
            conn.close()
            ctx.close()


class ExtensionCleanupTests(TestCase):
    """The caller frees extension contexts exactly once on every path."""

    def test_context_cleanup(self):
        for name, value, error in (
            ("subjectAltName", "DNS:example.com", None),
            ("nonsense", "value", X509.X509Error),
            ("subjectAltName", "DNS:\udcff", (TypeError, UnicodeError)),
            ("\udcff", "value", (TypeError, UnicodeError)),
        ):
            with self.subTest(name=name, value=value):
                with patch.object(
                    m2, "x509v3_ctx_free", wraps=m2.x509v3_ctx_free
                ) as free:
                    if error is None:
                        X509.new_extension(name, value)
                    else:
                        with self.assertRaises(error):
                            X509.new_extension(name, value)
                    free.assert_called_once()

    def test_subject_key_identifier_with_pkey(self):
        key = EVP.load_key("tests/rsa.priv.pem")
        with patch.object(m2, "x509v3_ctx_free", wraps=m2.x509v3_ctx_free) as free:
            ext = X509.new_extension("subjectKeyIdentifier", "hash", pkey=key)
            self.assertTrue(ext.get_value())
            free.assert_called_once()


class SignerFailureTests(TestCase):
    """Missing signers must raise rather than produce an empty stack."""

    def test_missing_signer(self):
        smime = SMIME.SMIME()
        smime.load_key("tests/signer_key.pem", "tests/signer.pem")
        with BIO.MemoryBuffer(b"message") as bio:
            signed = smime.sign(bio, SMIME.PKCS7_NOCERTS)
        with self.assertRaises(SMIME.PKCS7_Error):
            signed.get0_signers(X509.X509_Stack())
        self.assertEqual(Err.peek_error_code(), 0)
        with self.assertRaises(SMIME.PKCS7_Error):
            SMIME.PKCS7().get0_signers(X509.X509_Stack())
        self.assertEqual(Err.peek_error_code(), 0)
        # A certificate-only bundle has certificates but no signers.
        certs = X509.X509_Stack()
        certs.push(X509.load_cert("tests/signer.pem"))
        bundle = BIO.MemoryBuffer()
        SMIME.create_degenerate(certs, bundle)
        degenerate = SMIME.load_pkcs7_bio_der(bundle)
        for _ in range(3):
            with self.assertRaises(SMIME.PKCS7_Error):
                degenerate.get0_signers(certs)
            self.assertEqual(Err.peek_error_code(), 0)
        with BIO.MemoryBuffer(b"healthy") as bio:
            self.assertEqual(bio.read(), b"healthy")


class KeyGenerationTests(TestCase):
    """High-level generators must report native failures immediately."""

    def test_generation_failure(self):
        keys = (
            (DH.DH(m2.dh_new(), 1), "dh_generate_key", DH.DHError),
            (DSA.DSA(m2.dsa_new(), 1), "dsa_gen_key", DSA.DSAError),
            (EC.EC(m2.ec_key_new(), 1), "ec_key_gen_key", EC.ECError),
        )
        for key, native, error in keys:
            with self.subTest(native=native):
                with patch.object(m2, native, return_value=0):
                    with self.assertRaises(error):
                        key.gen_key()
                self.assertEqual(Err.peek_error_code(), 0)
                with BIO.MemoryBuffer(b"healthy") as bio:
                    self.assertEqual(bio.read(), b"healthy")

    def test_unset_parameters(self):
        # Without the mock above: DH_generate_key() dereferenced a missing
        # prime, and DSA and EC must keep failing cleanly as well.
        keys = (
            (lambda: DH.DH(m2.dh_new(), 1), DH.DHError),
            (lambda: DSA.DSA(m2.dsa_new(), 1), DSA.DSAError),
            (lambda: EC.EC(m2.ec_key_new(), 1), EC.ECError),
        )
        for make, error in keys:
            key = make()
            for _ in range(4):
                with self.assertRaises(error) as cm:
                    key.gen_key()
                self.assertNotIsInstance(cm.exception, SystemError)
                self.assertEqual(Err.peek_error_code(), 0)
        raw = DH.DH(m2.dh_new(), 1)
        for _ in range(4):
            with self.assertRaisesRegex(DH.DHError, "parameters are unset"):
                m2.dh_generate_key(raw.dh)
        with BIO.MemoryBuffer(b"healthy") as bio:
            self.assertEqual(bio.read(), b"healthy")

    def test_native_dh_failure(self):
        raw = (2**10000 + 1).to_bytes(1251, "big")
        dh = DH.set_params(len(raw).to_bytes(4, "big") + raw, b"\x00\x00\x00\x01\x02")
        with self.assertRaises(DH.DHError):
            dh.gen_key()
        self.assertEqual(Err.peek_error_code(), 0)
