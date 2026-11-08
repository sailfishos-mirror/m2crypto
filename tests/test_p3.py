"""Regression tests for private P3 error and ownership contracts."""

from unittest import TestCase
from unittest.mock import patch

from M2Crypto import BIO, DH, DSA, EC, Err, SMIME, X509, m2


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

    def test_native_dh_failure(self):
        raw = (2**10000 + 1).to_bytes(1251, "big")
        dh = DH.set_params(len(raw).to_bytes(4, "big") + raw, b"\x00\x00\x00\x01\x02")
        with self.assertRaises(DH.DHError):
            dh.gen_key()
        self.assertEqual(Err.peek_error_code(), 0)
