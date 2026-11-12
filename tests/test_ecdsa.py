#!/usr/bin/env python

"""Unit tests for M2Crypto.EC, ECDSA part.

Copyright (c) 2000 Ng Pheng Siong. All rights reserved.
Portions copyright (c) 2005-2006 Vrije Universiteit Amsterdam. All
rights reserved.
"""

import hashlib
import logging
import os
import os.path

from M2Crypto import BIO, EC, Rand, m2

from tests import unittest
from tests.test_ec_curves import tested_curve

log = logging.getLogger(__name__)


class ECDSATestCase(unittest.TestCase):

    errkey = "tests/rsa.priv.pem"
    privkey = "tests/ec.priv.pem"
    pubkey = "tests/ec.pub.pem"

    data = hashlib.sha256(b"Can you spell subliminal channel?").digest()

    def setUp(self):
        assert os.path.exists(self.errkey) and os.access(
            self.errkey, os.R_OK
        ), "Cannot access errkey file {}".format(self.errkey)
        assert os.path.exists(self.privkey) and os.access(
            self.privkey, os.R_OK
        ), "Cannot access privkey file {}".format(self.privkey)
        assert os.path.exists(self.pubkey) and os.access(
            self.pubkey, os.R_OK
        ), "Cannot access pubkey file {}".format(self.pubkey)

    def callback(self, *args):
        pass

    def callback2(self):
        pass

    def test_loadkey_junk(self):
        with self.assertRaises(IOError):
            EC.load_key(self.errkey)

    def test_loadkey(self):
        ec = EC.load_key(self.privkey)
        self.assertEqual(len(ec), tested_curve[1])

    def test_loadpubkey(self):
        # XXX more work needed
        ec = EC.load_pub_key(self.pubkey)
        self.assertEqual(len(ec), tested_curve[1])
        with self.assertRaises(EC.ECError):
            EC.load_pub_key(self.errkey)

    def _test_sign_dsa(self):
        ec = EC.gen_params(tested_curve[0])
        # ec.gen_key()
        with self.assertRaises(EC.ECError):
            ec.sign_dsa(self.data)
        ec = EC.load_key(self.privkey)
        r, s = ec.sign_dsa(self.data)
        assert ec.verify_dsa(self.data, r, s)
        assert not ec.verify_dsa(self.data, s, r)

    def test_sign_dsa_asn1(self):
        ec = EC.load_key(self.privkey)
        blob = ec.sign_dsa_asn1(self.data)
        assert ec.verify_dsa_asn1(self.data, blob)
        with self.assertRaises(EC.ECError):
            ec.verify_dsa_asn1(blob, self.data)

    def test_verify_dsa(self):
        ec = EC.load_key(self.privkey)
        r, s = ec.sign_dsa(self.data)
        ec2 = EC.load_pub_key(self.pubkey)
        assert ec2.verify_dsa(self.data, r, s)
        assert not ec2.verify_dsa(self.data, s, r)

    def test_pub_outlives_key_pair(self):
        # The EC_pub returned by pub() shares the key pair's EC_KEY; it
        # must stay valid after the key pair itself has been dropped.
        ec = EC.load_key(self.privkey)
        r, s = ec.sign_dsa(self.data)
        ec_pub = ec.pub()
        del ec
        other = EC.gen_params(EC.NID_prime256v1)
        other.gen_key()
        assert ec_pub.check_key()
        self.assertEqual(ec_pub.get_der(), EC.load_pub_key(self.pubkey).get_der())
        assert ec_pub.verify_dsa(self.data, r, s)
        assert not ec_pub.verify_dsa_asn1(self.data, other.sign_dsa_asn1(self.data))

    def test_genparam(self):
        ec = EC.gen_params(tested_curve[0])
        self.assertEqual(len(ec), tested_curve[1])

    def test_pub_key_from_params(self):
        curve = EC.NID_prime256v1
        ec = EC.gen_params(curve)
        ec.gen_key()
        ec_pub = ec.pub()
        k = ec_pub.get_key()
        ec2 = EC.pub_key_from_params(curve, k)
        assert ec2.check_key()
        r, s = ec.sign_dsa(self.data)
        assert ec2.verify_dsa(self.data, r, s)

    def assert_clean_error(self, error_type, call, repeat=4):
        """Repeat call at one call site and require exactly error_type.

        Returning a value with an exception set does not always raise
        SystemError at the call: once CPython specialises the call site
        the exception can surface later or be replaced. Repeat the call
        and check that no exception remains pending afterwards.
        """
        for _ in range(repeat):
            with self.assertRaises(error_type) as cm:
                call()
            self.assertNotIsInstance(cm.exception, SystemError)
            self.assertEqual(m2.err_peek_error(), 0)

    def test_pub_key_from_params_invalid(self):
        curve = EC.NID_prime256v1
        ec = EC.gen_params(curve)
        ec.gen_key()
        k = bytearray(ec.pub().get_key())
        # unknown curve
        self.assert_clean_error(EC.ECError, lambda: EC.pub_key_from_params(0, k))
        self.assert_clean_error(
            EC.ECError, lambda: EC.pub_key_from_params(-1, bytes(k))
        )
        # point not on the curve
        k[-1] ^= 1
        self.assert_clean_error(EC.ECError, lambda: EC.pub_key_from_params(curve, k))
        # truncated and empty points
        for point in (bytes(k[:10]), b""):
            self.assert_clean_error(
                EC.ECError, lambda: EC.pub_key_from_params(curve, point)
            )
        # the buffer must have been released on every failure path,
        # otherwise the bytearray cannot be resized
        k.append(0)

    def test_pub_key_from_params_valid_after_failures(self):
        curve = EC.NID_prime256v1
        ec = EC.gen_params(curve)
        ec.gen_key()
        point = ec.pub().get_key()
        bad = point[:-1] + bytes([point[-1] ^ 1])
        for _ in range(4):
            with self.assertRaises(EC.ECError):
                EC.pub_key_from_params(curve, bad)
            pub = EC.pub_key_from_params(curve, point)
            self.assertEqual(pub.get_key(), point)

    def test_pub_key_wrong_buffer_type(self):
        self.assert_clean_error(
            TypeError, lambda: EC.pub_key_from_params(EC.NID_prime256v1, 5)
        )
        self.assert_clean_error(TypeError, lambda: EC.pub_key_from_der(5))

    def test_pub_key_from_der_invalid(self):
        der = bytearray(EC.load_pub_key(self.pubkey).get_der())
        for data in (b"\x30\x00", b"", der[:-1]):
            self.assert_clean_error(EC.ECError, lambda: EC.pub_key_from_der(data))
        der.append(0)

    def test_gen_params_unknown_curve(self):
        # No assert: this must also hold under python -O.
        for nid in (0, -1, 1):
            self.assert_clean_error(EC.ECError, lambda: EC.gen_params(nid))

    def test_raw_constructors_raise(self):
        point = EC.load_pub_key(self.pubkey).get_key()
        self.assert_clean_error(EC.ECError, lambda: m2.ec_key_new_by_curve_name(0))
        self.assert_clean_error(
            EC.ECError, lambda: m2.ec_key_from_pubkey_params(0, point)
        )
        self.assert_clean_error(EC.ECError, lambda: m2.ec_key_from_pubkey_der(b""))

    def test_pem_readers_keep_none_contract(self):
        # The raw PEM readers report a parse failure with None, which the
        # high-level loaders turn into their documented errors.
        for _ in range(4):
            bio = BIO.MemoryBuffer(b"not a key")
            self.assertIsNone(m2.ec_key_read_pubkey(bio._ptr()))
            m2.err_clear_error()
            with self.assertRaises(EC.ECError):
                EC.load_pub_key_bio(BIO.MemoryBuffer(b"not a key"))
            with self.assertRaises(IOError):
                EC.load_key_bio(BIO.MemoryBuffer(b"not a key"))
            m2.err_clear_error()


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(ECDSATestCase)


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
