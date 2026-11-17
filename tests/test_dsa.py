#!/usr/bin/env python

"""Unit tests for M2Crypto.DSA.

Copyright (c) 2000 Ng Pheng Siong. All rights reserved."""

import hashlib

from M2Crypto import BIO, DSA, Rand, SSL, m2
from tests import unittest


class DSATestCase(unittest.TestCase):

    errkey = "tests/rsa.priv.pem"
    privkey = "tests/dsa.priv.pem"
    pubkey = "tests/dsa.pub.pem"
    param = "tests/dsa.param.pem"

    data = hashlib.sha256(b"Can you spell subliminal channel?").digest()
    different_data = hashlib.sha256(b"I can spell.").digest()

    def callback(self, *args):
        pass

    @staticmethod
    def _mpi(value):
        raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
        return len(raw).to_bytes(4, "big") + raw

    def test_factories_free_keys_after_malformed_mpi(self):
        valid = (self._mpi(23), self._mpi(11), self._mpi(2))
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            self.assertEqual(m2.ssl_shutdown(conn.ssl), -1)
            for index in range(3):
                values = list(valid)
                values[index] = b"\x00"
                with self.assertRaises((DSA.DSAError, SystemError)):
                    DSA.set_params(*values)
            with self.assertRaises((DSA.DSAError, SystemError)):
                DSA.pub_key_from_params(valid[0], valid[1], valid[2], b"\x00")
        finally:
            conn.close()
            ctx.close()

    def test_loadkey_junk(self):
        with self.assertRaises(DSA.DSAError):
            DSA.load_key(self.errkey)

    def test_loadkey(self):
        dsa = DSA.load_key(self.privkey)
        self.assertEqual(len(dsa), 1024)
        with self.assertRaises(AttributeError):
            getattr(dsa, "foobar")
        for k in ("p", "q", "g", "priv", "pub"):
            with self.assertRaises(DSA.DSAError):
                setattr(dsa, k, 1)

    def test_parameter_reader_does_not_prompt(self):
        pem = (
            b"-----BEGIN DSA PARAMETERS-----\n"
            b"Proc-Type: 4,ENCRYPTED\n"
            b"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"
            + b"A" * 64
            + b"\n-----END DSA PARAMETERS-----\n"
        )
        with BIO.MemoryBuffer(pem) as bio:
            with self.assertRaises(DSA.DSAError):
                DSA.load_params_bio(bio)

    def test_loadparam(self):
        with self.assertRaises(DSA.DSAError):
            DSA.load_key(self.param)
        dsa = DSA.load_params(self.param)
        self.assertFalse(dsa.check_key())
        self.assertEqual(len(dsa), 1024)

    def test_sign(self):
        dsa = DSA.load_key(self.privkey)
        self.assertTrue(dsa.check_key())
        r, s = dsa.sign(self.data)
        self.assertTrue(dsa.verify(self.data, r, s))
        self.assertFalse(dsa.verify(self.data, s, r))

    def test_sign_asn1(self):
        dsa = DSA.load_key(self.privkey)
        blob = dsa.sign_asn1(self.data)
        self.assertTrue(dsa.verify_asn1(self.data, blob))

    def test_sign_with_params_only(self):
        dsa = DSA.load_params(self.param)
        with self.assertRaises(DSA.DSAError):
            dsa.sign(self.data)
        with self.assertRaises(DSA.DSAError):
            dsa.sign_asn1(self.data)

    def test_pub_verify(self):
        dsa = DSA.load_key(self.privkey)
        r, s = dsa.sign(self.data)
        dsapub = DSA.load_pub_key(self.pubkey)
        self.assertTrue(dsapub.check_key())
        self.assertTrue(dsapub.verify(self.data, r, s))
        with self.assertRaises(DSA.DSAError):
            dsapub.sign()

    def test_verify_fail(self):
        dsa = DSA.load_key(self.privkey)
        r, s = dsa.sign(self.data)
        self.assertFalse(dsa.verify(self.different_data, r, s))

    def test_verify_fail2(self):
        dsa = DSA.load_key(self.privkey)
        r, s = dsa.sign(self.data)
        dsa2 = DSA.load_params(self.param)
        self.assertFalse(dsa2.check_key())
        with self.assertRaises(DSA.DSAError):
            dsa2.verify(self.data, r, s)

    def test_genparam_setparam_genkey(self):
        dsa = DSA.gen_params(1024, self.callback)
        self.assertEqual(len(dsa), 1024)
        p = dsa.p
        q = dsa.q
        g = dsa.g
        dsa2 = DSA.set_params(p, q, g)
        self.assertFalse(dsa2.check_key())
        dsa2.gen_key()
        self.assertTrue(dsa2.check_key())
        r, s = dsa2.sign(self.data)
        self.assertTrue(dsa2.verify(self.data, r, s))

    def test_pub_key_from_params(self):
        dsa = DSA.gen_params(1024, self.callback)
        dsa.gen_key()
        self.assertEqual(len(dsa), 1024)
        p = dsa.p
        q = dsa.q
        g = dsa.g
        pub = dsa.pub
        dsa2 = DSA.pub_key_from_params(p, q, g, pub)
        self.assertTrue(dsa2.check_key())
        r, s = dsa.sign(self.data)
        self.assertTrue(dsa2.verify(self.data, r, s))

    def test_pub_key_without_params(self):
        # SubjectPublicKeyInfo with omitted p, q and g (RFC 3279, 2.3.2)
        pem = (
            b"-----BEGIN PUBLIC KEY-----\n"
            b"MBEwCQYHKoZIzjgEAQMEAAIBBQ==\n"
            b"-----END PUBLIC KEY-----\n"
        )
        dsa = DSA.load_pub_key_bio(BIO.MemoryBuffer(pem))
        with self.assertRaises(DSA.DSAError):
            len(dsa)
        with self.assertRaises(DSA.DSAError):
            dsa.p


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(DSATestCase)


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
