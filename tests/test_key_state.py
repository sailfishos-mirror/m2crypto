"""Incomplete key operations must fail identically with and without -O."""

import hashlib
import os
import subprocess
import sys
import tempfile

from M2Crypto import (
    BIO,
    DH,
    DSA,
    EC,
    EVP,
    RSA,
    httpslib,
    m2,
    m2urllib2,
    m2xmlrpclib,
    util,
)
from tests import unittest


class KeyStateCases(unittest.TestCase):
    digest = hashlib.sha256(b"key-state regression").digest()

    def assert_key_error(self, error, call):
        # Reuse one call site to catch CPython's specialised wrapper calls.
        for _ in range(4):
            with self.assertRaises(error) as cm:
                call()
            self.assertNotIsInstance(cm.exception, SystemError)
            self.assertEqual(m2.err_peek_error(), 0)
            with BIO.MemoryBuffer(b"healthy") as bio:
                self.assertEqual(bio.read(), b"healthy")

    def test_constructor_types(self):
        operations = (
            lambda: DH.DH("junk"),
            lambda: DSA.DSA("junk"),
            lambda: EC.EC("junk"),
            lambda: httpslib.HTTPSConnection("localhost", ssl_context=object()),
            lambda: m2urllib2.HTTPSHandler(object()),
            lambda: m2xmlrpclib.SSL_Transport(object()),
        )
        for call in operations:
            self.assert_key_error(TypeError, call)

    def test_dsa_missing_key(self):
        signer = DSA.load_key("tests/dsa.priv.pem")
        r, s = signer.sign(self.digest)
        signature = signer.sign_asn1(self.digest)
        for key in (DSA.load_params("tests/dsa.param.pem"), DSA.DSA(m2.dsa_new(), 1)):
            with BIO.MemoryBuffer() as bio:
                operations = (
                    ("sign", lambda: key.sign(self.digest)),
                    ("sign ASN.1", lambda: key.sign_asn1(self.digest)),
                    ("verify", lambda: key.verify(self.digest, r, s)),
                    ("verify ASN.1", lambda: key.verify_asn1(self.digest, signature)),
                    ("public save", lambda: key.save_pub_key_bio(bio)),
                    ("private save", lambda: key.save_key_bio(bio, cipher=None)),
                    (
                        "encrypted save",
                        lambda: key.save_key_bio(bio, callback=lambda *a: b"pw"),
                    ),
                    ("raw sign", lambda: m2.dsa_sign(key.dsa, self.digest)),
                    ("raw sign ASN.1", lambda: m2.dsa_sign_asn1(key.dsa, self.digest)),
                    ("raw verify", lambda: m2.dsa_verify(key.dsa, self.digest, r, s)),
                    (
                        "raw verify ASN.1",
                        lambda: m2.dsa_verify_asn1(key.dsa, self.digest, signature),
                    ),
                    (
                        "raw public save",
                        lambda: m2.dsa_write_pub_key_bio(key.dsa, bio._ptr()),
                    ),
                    (
                        "raw private save",
                        lambda: m2.dsa_write_key_bio_no_cipher(
                            key.dsa, bio._ptr(), util.no_passphrase_callback
                        ),
                    ),
                    (
                        "raw encrypted save",
                        lambda: m2.dsa_write_key_bio(
                            key.dsa, bio._ptr(), m2.aes_128_cbc(), lambda *a: b"pw"
                        ),
                    ),
                )
                for name, call in operations:
                    with self.subTest(operation=name):
                        self.assert_key_error(DSA.DSAError, call)
                self.assertEqual(len(bio), 0)
        empty = DSA.DSA(m2.dsa_new(), 1)
        with BIO.MemoryBuffer() as bio:
            self.assert_key_error(DSA.DSAError, lambda: empty.save_params_bio(bio))
            self.assert_key_error(
                DSA.DSAError, lambda: m2.dsa_write_params_bio(empty.dsa, bio._ptr())
            )
            self.assertEqual(len(bio), 0)

    def test_dsa_public_only_controls(self):
        signer = DSA.load_key("tests/dsa.priv.pem")
        pub = DSA.load_pub_key("tests/dsa.pub.pem")
        r, s = signer.sign(self.digest)
        self.assertEqual(pub.verify(self.digest, r, s), 1)
        self.assertEqual(pub.verify(self.digest, s, r), 0)
        self.assertEqual(pub.verify_asn1(self.digest, signer.sign_asn1(self.digest)), 1)
        for key in (pub, DSA.DSA(pub.dsa)):
            # A DSA wrapper with only a public key can verify too.
            self.assertEqual(key.verify(self.digest, r, s), 1)
            self.assert_key_error(DSA.DSAError, lambda: key.sign(self.digest))
            with BIO.MemoryBuffer() as bio:
                self.assertEqual(key.save_pub_key_bio(bio), 1)
                restored = DSA.load_pub_key_bio(bio)
                self.assertEqual(restored.verify(self.digest, r, s), 1)
        self.assertEqual(m2.err_peek_error(), 0)

    def test_dsa_parameterless_verification(self):
        pem = b"-----BEGIN PUBLIC KEY-----\nMBEwCQYHKoZIzjgEAQMEAAIBBQ==\n-----END PUBLIC KEY-----\n"
        with BIO.MemoryBuffer(pem) as bio:
            key = DSA.load_pub_key_bio(bio)
        signer = DSA.load_key("tests/dsa.priv.pem")
        r, s = signer.sign(self.digest)
        self.assert_key_error(DSA.DSAError, lambda: key.verify(self.digest, r, s))
        self.assert_key_error(
            DSA.DSAError,
            lambda: key.verify_asn1(self.digest, signer.sign_asn1(self.digest)),
        )
        # Parameterless SubjectPublicKeyInfo remains serialisable.
        with BIO.MemoryBuffer() as bio:
            self.assertEqual(key.save_pub_key_bio(bio), 1)

    def test_ec_missing_key(self):
        key = EC.gen_params(EC.NID_prime256v1)
        signer = EC.gen_params(EC.NID_prime256v1)
        signer.gen_key()
        r, s = signer.sign_dsa(self.digest)
        signature = signer.sign_dsa_asn1(self.digest)
        pub = key.pub()
        with BIO.MemoryBuffer() as bio:
            operations = (
                ("point export", pub.get_key),
                ("DER export", pub.get_der),
                ("ECDH missing private", lambda: key.compute_dh_key(signer.pub())),
                ("ECDH missing peer public", lambda: signer.compute_dh_key(pub)),
                ("sign", lambda: key.sign_dsa(self.digest)),
                ("sign ASN.1", lambda: key.sign_dsa_asn1(self.digest)),
                ("verify", lambda: key.verify_dsa(self.digest, r, s)),
                ("verify ASN.1", lambda: key.verify_dsa_asn1(self.digest, signature)),
                ("public save", lambda: key.save_pub_key_bio(bio)),
                ("private save", lambda: key.save_key_bio(bio, cipher=None)),
                (
                    "encrypted save",
                    lambda: key.save_key_bio(bio, callback=lambda *a: b"pw"),
                ),
                ("raw point export", lambda: m2.ec_key_get_public_key(key.ec)),
                ("raw DER export", lambda: m2.ec_key_get_public_der(key.ec)),
                ("raw ECDH", lambda: m2.ecdh_compute_key(key.ec, signer.ec)),
                ("raw public save", lambda: m2.ec_key_write_pubkey(key.ec, bio._ptr())),
                (
                    "raw private save",
                    lambda: m2.ec_key_write_bio_no_cipher(
                        key.ec, bio._ptr(), util.no_passphrase_callback
                    ),
                ),
            )
            for name, call in operations:
                with self.subTest(operation=name):
                    self.assert_key_error(EC.ECError, call)
            self.assertEqual(len(bio), 0)
        for _ in range(4):
            self.assertEqual(key.check_key(), 0)
            self.assertEqual(m2.err_peek_error(), 0)
        empty = EC.EC(m2.ec_key_new(), 1)
        self.assert_key_error(EC.ECError, lambda: len(empty))
        self.assert_key_error(EC.ECError, lambda: bool(empty))
        self.assert_key_error(EC.ECError, lambda: m2.ec_key_keylen(empty.ec))

    def test_ec_public_only_controls(self):
        signer = EC.gen_params(EC.NID_prime256v1)
        signer.gen_key()
        point = signer.pub().get_key()
        pub = EC.pub_key_from_params(EC.NID_prime256v1, point)
        self.assertEqual(pub.get_key(), point)
        self.assertEqual(pub.get_der(), signer.pub().get_der())
        r, s = signer.sign_dsa(self.digest)
        self.assertEqual(pub.verify_dsa(self.digest, r, s), 1)
        self.assertEqual(pub.verify_dsa(self.digest, s, r), 0)
        self.assertEqual(
            pub.verify_dsa_asn1(self.digest, signer.sign_dsa_asn1(self.digest)), 1
        )
        self.assert_key_error(EC.ECError, lambda: pub.sign_dsa(self.digest))
        self.assert_key_error(EC.ECError, lambda: pub.compute_dh_key(signer.pub()))
        with BIO.MemoryBuffer() as bio:
            self.assertEqual(pub.save_pub_key_bio(bio), 1)
            self.assertEqual(EC.load_pub_key_bio(bio).get_key(), point)
        self.assertEqual(m2.err_peek_error(), 0)

    def test_missing_keys_do_not_truncate_files(self):
        empty_dsa = DSA.DSA(m2.dsa_new(), 1)
        dsa_params = DSA.load_params("tests/dsa.param.pem")
        ec_params = EC.gen_params(EC.NID_prime256v1)
        savers = (
            (dsa_params.save_key, DSA.DSAError),
            (dsa_params.save_pub_key, DSA.DSAError),
            (empty_dsa.save_params, DSA.DSAError),
            (ec_params.save_key, EC.ECError),
            (ec_params.save_pub_key, EC.ECError),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "key.pem")
            for save, error in savers:
                with open(path, "wb") as out:
                    out.write(b"untouched")
                self.assert_key_error(error, lambda: save(path))
                with open(path, "rb") as source:
                    self.assertEqual(source.read(), b"untouched")
                os.unlink(path)
                self.assert_key_error(error, lambda: save(path))
                self.assertFalse(os.path.exists(path))

    def test_private_save_callback_errors(self):
        keys = (
            (DSA.load_key("tests/dsa.priv.pem"), DSA.DSAError),
            (EC.load_key("tests/ec.priv.pem"), EC.ECError),
        )
        for key, error in keys:
            original = RuntimeError("save callback failed")

            def callback(*args):
                raise original

            with BIO.MemoryBuffer() as bio:
                with self.assertRaises(error) as cm:
                    key.save_key_bio(bio, callback=callback)
                self.assertIs(cm.exception.__cause__, original)
                self.assertEqual(m2.err_peek_error(), 0)
            with BIO.MemoryBuffer() as bio:
                self.assertEqual(key.save_key_bio(bio, callback=lambda *a: b"pw"), 1)
                loader = (
                    DSA.load_key_bio if isinstance(key, DSA.DSA) else EC.load_key_bio
                )
                restored = loader(bio, callback=lambda *a: b"pw")
                self.assertEqual(restored.check_key(), 1)


@unittest.skipUnless(os.name == "posix", "Relies on POSIX file modes")
class PrivateKeyFileModeTests(unittest.TestCase):
    """Every private-key saver creates its file without group or other access."""

    def test_new_files_are_private(self):
        rsa = RSA.load_key("tests/rsa.priv.pem")
        dsa = DSA.load_key("tests/dsa.priv.pem")
        ec = EC.load_key("tests/ec.priv.pem")
        pkey = EVP.load_key("tests/rsa.priv.pem")
        password = lambda *args: b"pw"
        savers = (
            ("rsa-pem", lambda path: rsa.save_key(path, cipher=None)),
            ("rsa-pem-encrypted", lambda path: rsa.save_key(path, callback=password)),
            ("rsa-der", rsa.save_key_der),
            ("dsa-pem", lambda path: dsa.save_key(path, cipher=None)),
            ("dsa-pem-encrypted", lambda path: dsa.save_key(path, callback=password)),
            ("ec-pem", lambda path: ec.save_key(path, cipher=None)),
            ("ec-pem-encrypted", lambda path: ec.save_key(path, callback=password)),
            ("evp-pem", lambda path: pkey.save_key(path, cipher=None)),
            ("evp-pem-encrypted", lambda path: pkey.save_key(path, callback=password)),
        )
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                for name, save in savers:
                    with self.subTest(saver=name):
                        path = os.path.join(tmpdir, name)
                        self.assertEqual(save(path), 1)
                        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
                        self.assertGreater(os.path.getsize(path), 0)
        finally:
            os.umask(old_umask)

    def test_existing_files_and_symlinks_are_kept(self):
        # The documented compatibility contract: an existing file keeps
        # its mode, and a symbolic link is followed to its target.
        rsa = RSA.load_key("tests/rsa.priv.pem")
        with tempfile.TemporaryDirectory() as tmpdir:
            existing = os.path.join(tmpdir, "existing.pem")
            with open(existing, "wb"):
                pass
            os.chmod(existing, 0o644)
            self.assertEqual(rsa.save_key(existing, cipher=None), 1)
            self.assertEqual(os.stat(existing).st_mode & 0o777, 0o644)

            target = os.path.join(tmpdir, "target.pem")
            link = os.path.join(tmpdir, "link.pem")
            os.symlink(target, link)
            self.assertEqual(rsa.save_key(link, cipher=None), 1)
            self.assertTrue(os.path.islink(link))
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
            with open(target, "rb") as source:
                self.assertIn(b"PRIVATE KEY", source.read())


class KeyStateInterpreterTests(unittest.TestCase):
    def test_normal_and_optimised_children(self):
        for flags in ([], ["-O"]):
            env = dict(os.environ)
            env.pop("PYTHONOPTIMIZE", None)
            with self.subTest(flags=flags):
                child = subprocess.run(
                    [sys.executable]
                    + flags
                    + ["-m", "unittest", "tests.test_key_state.KeyStateCases"],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                    timeout=30,
                )
                self.assertEqual(child.returncode, 0, child.stdout + child.stderr)
