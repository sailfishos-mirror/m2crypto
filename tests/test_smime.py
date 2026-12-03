#!/usr/bin/env python

"""Unit tests for M2Crypto.SMIME.

Copyright (C) 2006 Open Source Applications Foundation. All Rights Reserved.
"""

import base64
import os.path
import tempfile

from M2Crypto import BIO, EVP, Rand, SMIME, X509, m2
from tests import unittest


# Various callbacks to set by X509_Store.set_verify_cb() for
# testing with SMIME.verify() afterwards.
# NOTE: if the Python callback function contains compile-time or run-time
# errors, then SMIME.verify() can fail with a mysterious error which can be
# hard to trace back.
# Python exceptions in callbacks do *not* propagate to verify() call.
def verify_cb_dummy_function(ok, ctx):
    return ok


def verify_cb_rejects_cert_from_heikki_toivonen(ok, ctx):
    cert = ctx.get_current_cert()
    return "Heikki Toivonen" not in cert.get_issuer().as_text()


class NativeSigningFailureTests(unittest.TestCase):
    def test_failed_signing_then_valid_signing(self):
        cert = X509.load_cert("tests/server.pem")
        # A mismatched private key and a matching public-only key exercise
        # failures while adding/finalising a signer without leaking p7.
        keys = (EVP.load_key("tests/recipient_key.pem"), cert.get_pubkey())
        for key in keys:
            for _ in range(4):
                with BIO.MemoryBuffer(b"signing failure") as bio:
                    with self.assertRaises(SMIME.SMIME_Error):
                        m2.pkcs7_sign0(
                            cert.x509,
                            key.pkey,
                            bio._ptr(),
                            m2.sha256(),
                            SMIME.PKCS7_DETACHED,
                        )
                self.assertEqual(m2.err_peek_error(), 0)
        key = EVP.load_key("tests/server_key.pem")
        with BIO.MemoryBuffer(b"valid signing control") as bio:
            result = m2.pkcs7_sign0(
                cert.x509, key.pkey, bio._ptr(), m2.sha256(), SMIME.PKCS7_DETACHED
            )
        self.assertIsNotNone(result)
        m2.pkcs7_free(result)
        self.assertEqual(m2.err_peek_error(), 0)


class SMIMETestCase(unittest.TestCase):
    cleartext = b"some text to manipulate"

    def setUp(self):
        # XXX Ugly, but not sure what would be better
        self.signed = self.do_test_sign()
        self.encrypted = self.do_test_encrypt()

    def test_load_bad(self):
        s = SMIME.SMIME()
        with self.assertRaises(EVP.EVPError):
            s.load_key("tests/signer.pem", "tests/signer.pem")

        with self.assertRaises(BIO.BIOError):
            SMIME.load_pkcs7("nosuchfile-dfg456")
        with self.assertRaises(SMIME.PKCS7_Error):
            SMIME.load_pkcs7("tests/signer.pem")
        with self.assertRaises(SMIME.PKCS7_Error):
            SMIME.load_pkcs7_bio(BIO.MemoryBuffer(b"no pkcs7"))

        with self.assertRaises(BIO.BIOError):
            SMIME.load_pkcs7_der("nosuchfile-dfg456")
        with self.assertRaises(SMIME.PKCS7_Error):
            SMIME.load_pkcs7_der("tests/signer.pem")
        with self.assertRaises(SMIME.PKCS7_Error):
            SMIME.load_pkcs7_bio_der(BIO.MemoryBuffer(b"no pkcs7"))

        with self.assertRaises(SMIME.SMIME_Error):
            SMIME.smime_load_pkcs7("tests/signer.pem")
        with self.assertRaises(SMIME.SMIME_Error):
            SMIME.smime_load_pkcs7_bio(BIO.MemoryBuffer(b"no pkcs7"))

    def test_crlf(self):
        self.assertEqual(
            SMIME.text_crlf(b"foobar"),
            b"Content-Type: text/plain\r\n\r\nfoobar",
        )
        self.assertEqual(
            SMIME.text_crlf_bio(BIO.MemoryBuffer(b"foobar")).read(),
            b"Content-Type: text/plain\r\n\r\nfoobar",
        )

    def do_test_sign(self):
        buf = BIO.MemoryBuffer(self.cleartext)
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        p7 = s.sign(buf, SMIME.PKCS7_DETACHED)
        self.assertEqual(len(buf), 0)
        self.assertEqual(p7.type(), SMIME.PKCS7_SIGNED, p7.type())
        self.assertIsInstance(p7, SMIME.PKCS7, p7)
        out = BIO.MemoryBuffer()
        p7.write(out)

        buf = out.read()

        self.assertTrue(
            buf.startswith(b"-----BEGIN PKCS7-----"),
            "Expected PEM PKCS7 header",
        )
        buf = buf.strip()
        self.assertTrue(
            buf.endswith(b"-----END PKCS7-----"),
            "Expected PEM PKCS7 footer",
        )
        self.assertGreater(
            len(buf),
            len(b"-----END PKCS7-----") + len(b"-----BEGIN PKCS7-----"),
        )

        s.write(out, p7, BIO.MemoryBuffer(self.cleartext))
        return out

    def test_sign(self):
        self.do_test_sign()

    def test_sign_detached_text_smime_roundtrip(self):
        msg = b"line1\nline2\n"
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")

        p7 = s.sign(BIO.MemoryBuffer(msg), SMIME.PKCS7_DETACHED | SMIME.PKCS7_TEXT)

        out = BIO.MemoryBuffer()
        s.write(out, p7, BIO.MemoryBuffer(msg), SMIME.PKCS7_TEXT)
        smime = out.read()

        self.assertIn(b"Content-Type: multipart/signed", smime)
        self.assertIn(b"Content-Type: text/plain", smime)
        self.assertIn(b'protocol="application/x-pkcs7-signature"', smime)
        self.assertIn(b"Content-Type: application/x-pkcs7-signature", smime)

        p7_loaded, data = SMIME.smime_load_pkcs7_bio(BIO.MemoryBuffer(smime))

        sk = X509.X509_Stack()
        sk.push(X509.load_cert("tests/signer.pem"))
        s.set_x509_stack(sk)

        st = X509.X509_Store()
        st.load_info("tests/ca.pem")
        s.set_x509_store(st)

        verified = s.verify(p7_loaded, data)
        self.assertEqual(
            verified, b"Content-Type: text/plain\r\n\r\nline1\r\nline2\r\n"
        )

    def test_sign_unknown_digest(self):
        buf = BIO.MemoryBuffer(self.cleartext)
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        with self.assertRaises(SMIME.SMIME_Error):
            s.sign(buf, SMIME.PKCS7_DETACHED, "invalid digest name")

    def test_write_multi_not_detached(self):
        # multipart/signed output (write() with a data BIO) is only defined
        # for a detached signature; for any other PKCS7 OpenSSL would take
        # the output MemoryBuffer's storage as the PKCS7 content.
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        opaque = s.sign(BIO.MemoryBuffer(self.cleartext), 0)
        der = BIO.MemoryBuffer()
        opaque.write_der(der)

        # multipart/signed whose signature part carries its own content
        loaded, data = SMIME.smime_load_pkcs7_bio(
            BIO.MemoryBuffer(
                b"MIME-Version: 1.0\n"
                b"Content-Type: multipart/signed;"
                b' protocol="application/x-pkcs7-signature";'
                b' micalg="sha-256"; boundary="xx"\n\n'
                b"--xx\n" + self.cleartext + b"\n--xx\n"
                b"Content-Type: application/x-pkcs7-signature\n"
                b"Content-Transfer-Encoding: base64\n\n"
                + base64.encodebytes(der.read())
                + b"\n--xx--\n"
            )
        )
        self.assertIsInstance(data, BIO.BIO)
        enveloped, _ = SMIME.smime_load_pkcs7_bio(self.encrypted)

        for p7 in (opaque, loaded, enveloped):
            out = BIO.MemoryBuffer()
            with self.assertRaises(SMIME.SMIME_Error):
                s.write(out, p7, BIO.MemoryBuffer(self.cleartext))
            self.assertEqual(len(out), 0)
            self.assertEqual(out.write(b"still writable"), 14)

        # A file BIO takes the same check and gets nothing written.
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            for p7 in (opaque, loaded, enveloped):
                with BIO.openfile(path, "wb") as out:
                    with self.assertRaises(SMIME.SMIME_Error):
                        s.write(out, p7, BIO.MemoryBuffer(self.cleartext))
                    self.assertEqual(out.write(b"still writable"), 14)
                with open(path, "rb") as f:
                    self.assertEqual(f.read(), b"still writable")
            self.assertEqual(m2.err_peek_error(), 0)
        finally:
            os.remove(path)

        # a detached signature still round-trips
        out = BIO.MemoryBuffer()
        p7 = s.sign(BIO.MemoryBuffer(self.cleartext), SMIME.PKCS7_DETACHED)
        self.assertEqual(s.write(out, p7, BIO.MemoryBuffer(self.cleartext)), 1)
        self.assertIn(b"Content-Type: multipart/signed", out.read())

    def test_sign_nondefault_digest(self):
        buf = BIO.MemoryBuffer(self.cleartext)
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        p7 = s.sign(buf, flags=SMIME.PKCS7_DETACHED, algo="sha512")
        self.assertEqual(p7.type(), SMIME.PKCS7_SIGNED)

    def test_sign_with_stack(self):
        buf = BIO.MemoryBuffer(self.cleartext)
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        cert = X509.load_cert("tests/server.pem")
        stack = X509.X509_Stack()
        stack.push(cert)
        s.set_x509_stack(stack)
        p7 = s.sign(buf, flags=SMIME.PKCS7_DETACHED, algo="sha512")
        self.assertEqual(p7.type(), SMIME.PKCS7_SIGNED)

    def test_store_load_info(self):
        st = X509.X509_Store()
        with self.assertRaises(X509.X509Error):
            st.load_info("tests/ca.pem-typoname")
        self.assertEqual(st.load_info("tests/ca.pem"), 1)

    def test_verify(self):
        s = SMIME.SMIME()

        x509 = X509.load_cert("tests/signer.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        st = X509.X509_Store()
        st.load_info("tests/ca.pem")
        s.set_x509_store(st)

        p7, data = SMIME.smime_load_pkcs7_bio(self.signed)
        self.assertIsInstance(p7, SMIME.PKCS7, p7)

        v = s.verify(p7, data)
        self.assertEqual(v, self.cleartext)

        t = p7.get0_signers(sk)
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0].as_pem(), x509.as_pem(), t[0].as_text())

    def test_get0_signers_outlive_pkcs7(self):
        x509 = X509.load_cert("tests/signer.pem")
        p7, _ = SMIME.smime_load_pkcs7_bio(self.signed)

        # The signer comes either from the certs argument ...
        sk = X509.X509_Stack()
        sk.push(X509.load_cert("tests/signer.pem"))
        signer = p7.get0_signers(sk, SMIME.PKCS7_NOINTERN)[0]
        del sk
        self.assertEqual(signer.as_pem(), x509.as_pem())

        # ... or from the certificates embedded in the PKCS7.
        signer = p7.get0_signers(X509.X509_Stack())[0]
        del p7
        self.assertEqual(signer.as_pem(), x509.as_pem())

    def test_verify_with_static_callback(self):
        s = SMIME.SMIME()

        x509 = X509.load_cert("tests/signer.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        st = X509.X509_Store()
        st.load_info("tests/ca.pem")
        st.set_verify_cb(verify_cb_rejects_cert_from_heikki_toivonen)
        s.set_x509_store(st)

        p7, data = SMIME.smime_load_pkcs7_bio(self.signed)
        self.assertIsInstance(p7, SMIME.PKCS7, p7)

        # Should reject certificate issued by Heikki Toivonen:
        with self.assertRaises(SMIME.PKCS7_Error):
            s.verify(p7, data)

        data.seek(0)
        st.set_verify_cb(verify_cb_dummy_function)
        v = s.verify(p7, data)
        self.assertEqual(v, self.cleartext)

        data.seek(0)
        st.set_verify_cb()
        v = s.verify(p7, data)
        self.assertEqual(v, self.cleartext)

    def verify_cb_dummy_method(self, ok, store):
        return verify_cb_dummy_function(ok, store)

    def test_verify_with_method_callback(self):
        s = SMIME.SMIME()

        x509 = X509.load_cert("tests/signer.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        st = X509.X509_Store()
        st.load_info("tests/ca.pem")
        st.set_verify_cb(self.verify_cb_dummy_method)
        s.set_x509_store(st)

        p7, data = SMIME.smime_load_pkcs7_bio(self.signed)

        self.assertIsInstance(p7, SMIME.PKCS7, p7)
        v = s.verify(p7, data)
        self.assertEqual(v, self.cleartext)

    def test_verify_bad(self):
        s = SMIME.SMIME()

        x509 = X509.load_cert("tests/recipient.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        st = X509.X509_Store()
        st.load_info("tests/recipient.pem")
        s.set_x509_store(st)

        p7, data = SMIME.smime_load_pkcs7_bio(self.signed)
        self.assertIsInstance(p7, SMIME.PKCS7, p7)
        with self.assertRaises(SMIME.PKCS7_Error):
            s.verify(p7)  # Bad signer

    def do_test_encrypt(self):
        buf = BIO.MemoryBuffer(self.cleartext)
        s = SMIME.SMIME()

        x509 = X509.load_cert("tests/recipient.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        with self.assertRaises(ValueError):
            SMIME.Cipher("nosuchcipher")

        s.set_cipher(SMIME.Cipher("des_ede3_cbc"))
        p7 = s.encrypt(buf)

        self.assertEqual(len(buf), 0)
        self.assertEqual(p7.type(), SMIME.PKCS7_ENVELOPED, p7.type())
        self.assertIsInstance(p7, SMIME.PKCS7, p7)
        out = BIO.MemoryBuffer()
        p7.write(out)

        buf = out.read()

        self.assertTrue(buf.startswith(b"-----BEGIN PKCS7-----"))
        buf = buf.strip()
        self.assertTrue(buf.endswith(b"-----END PKCS7-----"))
        self.assertGreater(
            len(buf),
            len(b"-----END PKCS7-----") + len(b"-----BEGIN PKCS7-----"),
        )

        s.write(out, p7)
        return out

    def test_encrypt(self):
        self.do_test_encrypt()

    def test_decrypt(self):
        s = SMIME.SMIME()

        s.load_key("tests/recipient_key.pem", "tests/recipient.pem")

        p7, data = SMIME.smime_load_pkcs7_bio(self.encrypted)
        self.assertIsInstance(p7, SMIME.PKCS7, p7)
        with self.assertRaises(SMIME.SMIME_Error):
            s.verify(p7)  # No signer

        out = s.decrypt(p7)
        self.assertEqual(out, self.cleartext)

    def test_decryptBad(self):
        s = SMIME.SMIME()

        s.load_key("tests/signer_key.pem", "tests/signer.pem")

        p7, data = SMIME.smime_load_pkcs7_bio(self.encrypted)
        self.assertIsInstance(p7, SMIME.PKCS7, p7)
        with self.assertRaises(SMIME.SMIME_Error):
            s.verify(p7)  # No signer

        # Cannot decrypt: no recipient matches certificate
        with self.assertRaises(SMIME.PKCS7_Error):
            s.decrypt(p7)

    def test_invalid_mime_type_not_quoted(self):
        # The Content-Type line can be plaintext of an encrypted message,
        # it must not be repeated in the text of the exception.
        content = b"Content-Type: the vault code\xff\r\n\r\nis 1234\r\n"
        s = SMIME.SMIME()

        sk = X509.X509_Stack()
        sk.push(X509.load_cert("tests/recipient.pem"))
        s.set_x509_stack(sk)
        s.set_cipher(SMIME.Cipher("des_ede3_cbc"))
        p7 = s.encrypt(BIO.MemoryBuffer(content))
        s.load_key("tests/recipient_key.pem", "tests/recipient.pem")
        self.assertEqual(s.decrypt(p7), content)
        with self.assertRaises(SMIME.PKCS7_Error) as cm:
            s.decrypt(p7, SMIME.PKCS7_TEXT)
        self.assertIn("invalid mime type", str(cm.exception))
        self.assertNotIn("vault", str(cm.exception))

        with self.assertRaises(SMIME.SMIME_Error) as cm:
            SMIME.smime_load_pkcs7_bio(BIO.MemoryBuffer(content))
        self.assertIn("invalid mime type", str(cm.exception))
        self.assertNotIn("vault", str(cm.exception))

        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        p7 = s.sign(BIO.MemoryBuffer(content), SMIME.PKCS7_BINARY)
        sk = X509.X509_Stack()
        sk.push(X509.load_cert("tests/signer.pem"))
        s.set_x509_stack(sk)
        st = X509.X509_Store()
        st.load_info("tests/ca.pem")
        s.set_x509_store(st)
        self.assertEqual(s.verify(p7), content)
        with self.assertRaises(SMIME.PKCS7_Error) as cm:
            s.verify(p7, flags=SMIME.PKCS7_TEXT)
        self.assertIn("invalid mime type", str(cm.exception))
        self.assertNotIn("vault", str(cm.exception))

    def test_signEncryptDecryptVerify(self):
        # sign
        buf = BIO.MemoryBuffer(self.cleartext)
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        p7 = s.sign(buf)

        # encrypt
        x509 = X509.load_cert("tests/recipient.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        s.set_cipher(SMIME.Cipher("des_ede3_cbc"))

        tmp = BIO.MemoryBuffer()
        s.write(tmp, p7, BIO.MemoryBuffer(self.cleartext))

        p7 = s.encrypt(tmp)

        signedEncrypted = BIO.MemoryBuffer()
        s.write(signedEncrypted, p7)

        # decrypt
        s = SMIME.SMIME()

        s.load_key("tests/recipient_key.pem", "tests/recipient.pem")

        p7, data = SMIME.smime_load_pkcs7_bio(signedEncrypted)

        out = s.decrypt(p7)

        # verify
        x509 = X509.load_cert("tests/signer.pem")
        sk = X509.X509_Stack()
        sk.push(x509)
        s.set_x509_stack(sk)

        st = X509.X509_Store()
        st.load_info("tests/ca.pem")
        s.set_x509_store(st)

        p7_bio = BIO.MemoryBuffer(out)
        p7, data = SMIME.smime_load_pkcs7_bio(p7_bio)
        v = s.verify(p7, data)
        self.assertEqual(v, self.cleartext)


class WriteLoadTestCase(unittest.TestCase):
    def setUp(self):
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        p7 = s.sign(BIO.MemoryBuffer(b"some text"))
        self.filename = "tests/sig.p7"
        with BIO.openfile(self.filename, "wb") as f:
            self.assertEqual(p7.write(f), 1)
        self.filename_der = "tests/sig.p7.der"
        with BIO.openfile(self.filename_der, "wb") as f:
            self.assertEqual(p7.write_der(f), 1)

        p7 = s.sign(BIO.MemoryBuffer(b"some text"), SMIME.PKCS7_DETACHED)
        self.filenameSmime = "tests/sig.p7s"
        with BIO.openfile(self.filenameSmime, "wb") as f:
            self.assertEqual(s.write(f, p7, BIO.MemoryBuffer(b"some text")), 1)

    def tearDown(self):
        if os.path.exists(self.filename):
            os.unlink(self.filename)
        if os.path.exists(self.filename_der):
            os.unlink(self.filename_der)
        if os.path.exists(self.filenameSmime):
            os.unlink(self.filenameSmime)

    def test_load_pkcs7(self):
        self.assertEqual(SMIME.load_pkcs7(self.filename).type(), SMIME.PKCS7_SIGNED)

    def test_load_pkcs7_bio(self):
        with open(self.filename, "rb") as f:
            buf = BIO.MemoryBuffer(f.read())

        self.assertEqual(SMIME.load_pkcs7_bio(buf).type(), SMIME.PKCS7_SIGNED)

    def test_load_pkcs7_der(self):
        self.assertEqual(
            SMIME.load_pkcs7_der(self.filename_der).type(),
            SMIME.PKCS7_SIGNED,
        )

    def test_load_pkcs7_bio_der(self):
        with open(self.filename_der, "rb") as f:
            buf = BIO.MemoryBuffer(f.read())

        self.assertEqual(SMIME.load_pkcs7_bio_der(buf).type(), SMIME.PKCS7_SIGNED)

    def test_write_load_der_multi_algo(self):
        s = SMIME.SMIME()
        s.load_key("tests/signer_key.pem", "tests/signer.pem")
        for algo in ["sha1", "sha256", "sha512"]:
            with self.subTest(algo=algo):
                # Sign with specific algorithm
                try:
                    p7 = s.sign(BIO.MemoryBuffer(b"some text"), algo=algo)
                except SMIME.SMIME_Error as e:
                    if "invalid digest" in str(e):
                        self.skipTest(f"Algorithm {algo} forbidden by system policy")
                    raise

                # Verify DER round-trip
                buf = BIO.MemoryBuffer()
                self.assertEqual(p7.write_der(buf), 1)

                p7_loaded = SMIME.load_pkcs7_bio_der(buf)
                self.assertEqual(p7_loaded.type(), SMIME.PKCS7_SIGNED)

    def test_load_smime(self):
        a, b = SMIME.smime_load_pkcs7(self.filenameSmime)
        self.assertIsInstance(a, SMIME.PKCS7, a)
        self.assertIsInstance(b, BIO.BIO, b)
        self.assertEqual(a.type(), SMIME.PKCS7_SIGNED)

    def test_load_smime_bio(self):
        with open(self.filenameSmime, "rb") as f:
            buf = BIO.MemoryBuffer(f.read())

        a, b = SMIME.smime_load_pkcs7_bio(buf)
        self.assertIsInstance(a, SMIME.PKCS7, a)
        self.assertIsInstance(b, BIO.BIO, b)
        self.assertEqual(a.type(), SMIME.PKCS7_SIGNED)


class DegenerateTestCase(unittest.TestCase):
    def setUp(self):
        # Load test certificates
        self.cert1 = X509.load_cert("tests/signer.pem")
        self.cert2 = X509.load_cert("tests/server.pem")
        self.stack = X509.X509_Stack()
        self.stack.push(self.cert1)
        self.stack.push(self.cert2)
        self.test_filename = "tests/test_degenerate.p7c"

    def tearDown(self):
        # Clean up test files
        if os.path.exists(self.test_filename):
            os.unlink(self.test_filename)

    def test_create_degenerate_single_cert(self):
        """Test creating degenerate PKCS7 with single certificate."""
        single_stack = X509.X509_Stack()
        single_stack.push(self.cert1)

        bio = BIO.MemoryBuffer()
        ret = SMIME.create_degenerate(single_stack, bio)
        self.assertEqual(ret, 1)

        # Verify the output
        output = bio.read()
        self.assertTrue(len(output) > 0)
        # It's DER format
        # self.assertIn(b"-----BEGIN PKCS7-----", output)

    def test_create_degenerate_multiple_certs(self):
        """Test creating degenerate PKCS7 with multiple certificates."""
        bio = BIO.MemoryBuffer()
        ret = SMIME.create_degenerate(self.stack, bio)
        self.assertEqual(ret, 1)

        output = bio.read()
        self.assertTrue(len(output) > 0)

    def test_create_degenerate_empty_stack(self):
        """Test error handling for empty certificate stack."""
        empty_stack = X509.X509_Stack()
        bio = BIO.MemoryBuffer()

        with self.assertRaises(SMIME.SMIME_Error):
            SMIME.create_degenerate(empty_stack, bio)

    def test_save_degenerate_file(self):
        """Test file saving functionality."""
        ret = SMIME.save_degenerate(self.stack, self.test_filename)
        self.assertEqual(ret, 1)
        self.assertTrue(os.path.exists(self.test_filename))

        # Verify file contents
        # with open(self.test_filename, "rb") as f:
        #     content = f.read()
        # self.assertIn(b"-----BEGIN PKCS7-----", content)

    def test_load_certificates_roundtrip(self):
        """Test save/load cycle for degenerate PKCS7."""
        # Save first
        SMIME.save_degenerate(self.stack, self.test_filename)

        # Then load back
        loaded_stack = SMIME.load_certificates(self.test_filename)
        self.assertEqual(len(loaded_stack), len(self.stack))

        # Verify certificates match
        for i, cert in enumerate(self.stack):
            loaded_cert = loaded_stack[i]
            self.assertEqual(cert.as_pem(), loaded_cert.as_pem())

    def test_degenerate_type_detection(self):
        """Verify created object has correct PKCS7 type."""
        bio = BIO.MemoryBuffer()
        SMIME.create_degenerate(self.stack, bio)

        # Load back as PKCS7 to verify type
        p7_data = bio.read()
        p7_bio = BIO.MemoryBuffer(p7_data)
        p7 = SMIME.load_pkcs7_bio_der(p7_bio)
        self.assertEqual(p7.type(), SMIME.PKCS7_SIGNED)

    def test_invalid_parameters(self):
        """Test error handling for invalid parameters."""
        bio = BIO.MemoryBuffer()

        # Test invalid stack type
        with self.assertRaises(SMIME.SMIME_Error):
            SMIME.create_degenerate("not_a_stack", bio)

        # Test invalid bio type
        with self.assertRaises(SMIME.SMIME_Error):
            SMIME.create_degenerate(self.stack, "not_a_bio")


def suite():
    suite = unittest.TestSuite()
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(SMIMETestCase))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(WriteLoadTestCase))
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(DegenerateTestCase))
    return suite


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
