#!/usr/bin/env python
"""
Unit tests for M2Crypto.BIO.

Copyright (c) 1999-2003 Ng Pheng Siong. All rights reserved.

Copyright (c) 2006 Open Source Applications Foundation
Author: Heikki Toivonen
"""

import logging
import sys
import warnings

from M2Crypto import BIO, Rand, m2, util
from tests import unittest

log = logging.getLogger("test_bio")


def get_ciphers():
    # This is a list of all ciphers that have been supported by M2Crypto.
    # We check which ones are available in the current OpenSSL build.
    known_ciphers = [
        "des_ede_ecb",
        "des_ede_cbc",
        "des_ede_cfb",
        "des_ede_ofb",
        "des_ede3_ecb",
        "des_ede3_cbc",
        "des_ede3_cfb",
        "des_ede3_ofb",
        "aes_128_ecb",
        "aes_128_cbc",
        "aes_128_cfb",
        "aes_128_ofb",
        "aes_128_ctr",
        "aes_192_ecb",
        "aes_192_cbc",
        "aes_192_cfb",
        "aes_192_ofb",
        "aes_192_ctr",
        "aes_256_ecb",
        "aes_256_cbc",
        "aes_256_cfb",
        "aes_256_ofb",
        "aes_256_ctr",
        "bf_ecb",
        "bf_cbc",
        "bf_cfb",
        "bf_ofb",
        "cast5_ecb",
        "cast5_cbc",
        "cast5_cfb",
        "cast5_ofb",
        "des_ecb",
        "des_cbc",
        "des_cfb",
        "des_ofb",
        "rc4",
        "rc2_40_cbc",
    ]
    available_ciphers = []
    m2_attrs = dir(m2)
    for cipher_name in known_ciphers:
        if cipher_name in m2_attrs:
            try:
                mem = BIO.MemoryBuffer()
                cf = BIO.CipherStream(mem)
                # Use dummy key/iv. We only want to know if the cipher
                # can be initialized.
                cipher = getattr(m2, cipher_name)()
                cf.set_cipher(
                    cipher_name,
                    b"12345678901234567890123456789012"[: m2.cipher_key_length(cipher)],
                    b"1234567890123456"[: m2.cipher_iv_length(cipher)],
                    1,
                )
                available_ciphers.append(cipher_name)
            except BIO.BIOError:
                log.info("Cipher %s not available, skipping.", cipher_name)
    log.debug(f"available ciphers are:\n{available_ciphers}")
    return available_ciphers


class CipherStreamTestCase(unittest.TestCase):
    def try_algo(self, algo):
        data = b"123456789012345678901234"
        # Exactly the lengths the cipher uses; longer input is truncated
        # with a KeyTruncationWarning (see test_truncation_warning).
        cipher = getattr(m2, algo, None)
        my_key = 3 * 15 * b"key"
        my_IV = 3 * 16 * b"IV"
        if cipher is not None:
            my_key = my_key[: m2.cipher_key_length(cipher())]
            my_IV = my_IV[: m2.cipher_iv_length(cipher())]
        # Encrypt.
        mem = BIO.MemoryBuffer()
        cf = BIO.CipherStream(mem)
        cf.set_cipher(algo, my_key, my_IV, 1)
        cf.write(data)
        cf.flush()
        cf.write_close()
        cf.close()
        ciphertext = mem.read()

        # Decrypt.
        mem = BIO.MemoryBuffer(ciphertext)
        cf = BIO.CipherStream(mem)
        cf.set_cipher(algo, my_key, my_IV, 0)
        cf.write_close()
        data2 = cf.read()
        cf.close()
        self.assertFalse(cf.readable())

        with self.assertRaises(IOError):
            cf.read()
        with self.assertRaises(IOError):
            cf.readline()
        with self.assertRaises(IOError):
            cf.readlines()

        self.assertEqual(data, data2, "%s algorithm cipher test failed" % algo)

    def test_algo(self):
        ciphs = get_ciphers()
        for algo in ciphs:
            with self.subTest(algo=algo):
                self.try_algo(algo)

    def test_truncation_warning(self):
        key, iv = 32 * b"k", 32 * b"i"
        outputs = []
        for given_key, given_iv, warns in (
            (key[:16], iv[:16], 0),
            (key, iv[:16], 1),
            (key[:16], iv, 1),
            (key, iv, 2),
        ):
            mem = BIO.MemoryBuffer()
            cf = BIO.CipherStream(mem)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                cf.set_cipher("aes_128_cbc", given_key, given_iv, 1)
            self.assertEqual(
                [w.category for w in caught], [util.KeyTruncationWarning] * warns
            )
            cf.write(b"x" * 20)
            cf.flush()
            cf.close()
            outputs.append(mem.read())
        # Compatibility: the extra bytes are ignored, as before.
        self.assertEqual(len(set(outputs)), 1)
        # Invalid input raises without a warning first.
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaises(BIO.BIOError):
                BIO.CipherStream(BIO.MemoryBuffer()).set_cipher(
                    "aes_128_cbc", key[:5], iv, 1
                )
        self.assertEqual(caught, [])

    def test_flush_reports_failed_final(self):
        key, iv = 16 * b"k", 16 * b"i"
        mem = BIO.MemoryBuffer()
        cf = BIO.CipherStream(mem)
        cf.set_cipher("aes_128_cbc", key, iv, 1)
        cf.write(64 * b"x")
        self.assertEqual(cf.flush(), 1)
        cf.close()
        ciphertext = mem.read()

        # Decrypting by writing, flush() does the check of the padding.
        for damaged in (ciphertext[:-16], ciphertext[:-1]):
            with self.subTest(length=len(damaged)):
                cf = BIO.CipherStream(BIO.MemoryBuffer())
                cf.set_cipher("aes_128_cbc", key, iv, 0)
                cf.write(damaged)
                with self.assertRaises(BIO.BIOError):
                    cf.flush()
                cf.close()
                self.assertEqual(m2.err_peek_error(), 0)

        # A wrong key fails the padding check on flush(), not silently.
        # (These fixed inputs are known to give bad padding.)
        for wrong_key in (16 * b"K", 16 * b"j"):
            cf = BIO.CipherStream(BIO.MemoryBuffer())
            cf.set_cipher("aes_128_cbc", wrong_key, iv, 0)
            cf.write(ciphertext)
            with self.assertRaises(BIO.BIOError):
                cf.flush()
            cf.close()
            self.assertEqual(m2.err_peek_error(), 0)

        mem = BIO.MemoryBuffer()
        cf = BIO.CipherStream(mem)
        cf.set_cipher("aes_128_cbc", key, iv, 0)
        cf.write(ciphertext)
        self.assertEqual(cf.flush(), 1)
        cf.close()
        self.assertEqual(mem.read(), 64 * b"x")

    def test_nosuchalgo(self):
        with self.assertRaises(ValueError):
            self.try_algo("nosuchalgo4567")

    @unittest.skipIf(
        m2.OPENSSL_VERSION_NUMBER < 0x30000000,
        "BIO_set_cipher has no status before OpenSSL 3",
    )
    def test_native_cipher_failure_releases_buffers(self):
        # Do not change global providers just to induce a failure. Recent
        # OpenSSL builds expose legacy methods that cannot be initialised.
        for name in ("bf_cbc", "rc4", "des_cbc", "rc2_40_cbc"):
            factory = getattr(m2, name, None)
            if factory is None:
                continue
            native = m2.bio_new(m2.bio_f_cipher())
            key = bytearray(b"k" * 32)
            iv = bytearray(b"i" * 16)
            try:
                try:
                    m2.bio_set_cipher(native, factory(), key, iv, 1)
                except OSError:
                    # A leaked Py_buffer keeps each bytearray exported.
                    key.append(0)
                    iv.append(0)
                    self.assertEqual(m2.err_peek_error(), 0)
                    return
            finally:
                m2.bio_free(native)
                m2.err_clear_error()
        self.skipTest("no unavailable legacy cipher on this runtime")

    def test_native_write_failure_releases_buffer(self):
        for _ in range(4):
            native = m2.bio_new(m2.bio_s_mem())
            m2.bio_set_flags(native, m2.BIO_FLAGS_MEM_RDONLY)
            data = bytearray(b"read-only BIO")
            try:
                with self.assertRaises(BIO.BIOError):
                    m2.bio_write(native, data)
                data.append(0)
                self.assertEqual(m2.err_peek_error(), 0)
            finally:
                m2.bio_free(native)
                m2.err_clear_error()
        # Preserve a zero result when a backend queues no error.
        native = m2.bio_new_file("tests/server_cert.pem", "r")
        data = bytearray(b"read-only file BIO")
        try:
            self.assertEqual(m2.bio_write(native, data), 0)
            data.append(0)
            self.assertEqual(m2.err_peek_error(), 0)
        finally:
            m2.bio_free(native)
            m2.err_clear_error()
        with BIO.MemoryBuffer() as control:
            data = bytearray(b"healthy write")
            self.assertEqual(m2.bio_write(control._ptr(), data), len(data))
            data.append(0)
            self.assertEqual(control.read(), b"healthy write")

    @unittest.skipIf(sys.version_info < (3, 12), "needs Python buffer protocol hooks")
    def test_release_hook_cannot_erase_native_write_error(self):
        class DrainingBuffer:
            def __init__(self):
                self.data = bytearray(b"blocked")
                self.released = 0

            def __buffer__(self, flags):
                return memoryview(self.data)

            def __release_buffer__(self, view):
                self.released += 1
                m2.err_clear_error()

        for _ in range(4):
            value = DrainingBuffer()
            native = m2.bio_new(m2.bio_s_mem())
            m2.bio_set_flags(native, m2.BIO_FLAGS_MEM_RDONLY)
            try:
                with self.assertRaises(BIO.BIOError):
                    m2.bio_write(native, value)
                self.assertEqual(value.released, 1)
                value.data.append(0)
                self.assertEqual(m2.err_peek_error(), 0)
            finally:
                m2.bio_free(native)
                m2.err_clear_error()

    def test_short_key_iv(self):
        cf = BIO.CipherStream(BIO.MemoryBuffer())
        with self.assertRaises(BIO.BIOError):
            cf.set_cipher("aes_128_cbc", 16 * b"k", 4 * b"i", 1)
        with self.assertRaises(BIO.BIOError):
            cf.set_cipher("aes_256_cbc", 16 * b"k", 16 * b"i", 1)


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(CipherStreamTestCase)


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
