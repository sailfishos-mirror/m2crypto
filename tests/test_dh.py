#!/usr/bin/env python

"""Unit tests for M2Crypto.DH.

Copyright (c) 2000 Ng Pheng Siong. All rights reserved."""

import ctypes
import os
import subprocess
import sys
import time
import threading
from unittest import mock

from M2Crypto import DH, BIO, Rand, SSL, _m2crypto, m2
from tests import unittest

# 1024-bit X9.42 parameters with an explicit 160-bit subgroup order q,
# generated with "openssl genpkey -genparam -algorithm DHX"; test use only.
DHX_PARAMS = b"""-----BEGIN X9.42 DH PARAMETERS-----
MIIBOwKBgQCLpSL/dIhbzO17j2ubFzaTJcEeytPMjezj33ESSzCERplEmLEC1uPr
gV00kuYqd1YtchvTLeTRAKC141y8/dQSZqdQscHpiQIL5lTJcWGmhMrpzkYDJQ2f
OB5oHafj4weRGxEK67+KTJ26wg6uE2ELrsM4ZolzZPZLjC/YpLpsywKBgHuGfgwQ
Y1iQYhNO97wSOpCOmcmiKI3PrCLr0SwnNpGSfW7tjmrKzp2SrxP2DmlHB2ErdHrp
iV3LkphMQ6+ZZOYF9fMUxkwnbAAp6RvAQddbMWEfUXFvxBnF/iAOlCROyKfPZr1r
XjXD7Pw8xjGqKqz52GyHkHgXNufr06YyYuo1AhUA2db+6q/GQtTpTv847/o4+zvx
0t8wGwMVAIlQcbNjFEZlvOErPtmmq/4LIsTbAgIDjw==
-----END X9.42 DH PARAMETERS-----
"""


class DHTestCase(unittest.TestCase):

    params = "tests/dhparam.pem"

    def genparam_callback(self, *args):
        pass

    def genparam_callback2(self):
        pass

    def test_set_params_invalid_mpi(self):
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            self.assertEqual(m2.ssl_shutdown(conn.ssl), -1)
            with self.assertRaises(DH.DHError):
                DH.set_params(b"\x00", b"\x00")
        finally:
            conn.close()
            ctx.close()

    def test_set_params_invalid_g_mpi(self):
        # A valid p reaches the separate conversion of g, again with a
        # stale OpenSSL error queued.
        p = DH.load_params("tests/dhparams.pem").p
        ctx = SSL.Context()
        conn = SSL.Connection(ctx)
        try:
            self.assertEqual(m2.ssl_shutdown(conn.ssl), -1)
            for _ in range(3):
                with self.assertRaises(DH.DHError) as cm:
                    DH.set_params(p, b"\x00")
                self.assertNotIsInstance(cm.exception, SystemError)
                self.assertEqual(m2.err_peek_error(), 0)
        finally:
            conn.close()
            ctx.close()

    def test_init_junk(self):
        with self.assertRaises(TypeError):
            DH.DH("junk")

    def test_gen_params(self):
        a = DH.gen_params(1024, 2, self.genparam_callback)
        self.assertEqual(a.check_params(), 0)

    def test_gen_params_bad_cb(self):
        a = DH.gen_params(1024, 2, self.genparam_callback2)
        self.assertEqual(a.check_params(), 0)

    def test_print_params(self):
        a = DH.gen_params(1024, 2, self.genparam_callback)
        bio = BIO.MemoryBuffer()
        a.print_params(bio)
        params = bio.read()
        self.assertTrue(params.find(b"(1024 bit)"))
        self.assertTrue(params.find(b"generator: 2 (0x2)"))

    def test_load_params(self):
        a = DH.load_params("tests/dhparams.pem")
        self.assertEqual(a.check_params(), 0)

    def test_compute_key_explicit_q_subgroup(self):
        # With an explicit q, an in-range peer value outside the order-q
        # subgroup is rejected: y * (p - 1) has order 2q.
        def mpi_int(mpi):
            return int.from_bytes(mpi[4:], "big")

        def int_mpi(n):
            raw = n.to_bytes(n.bit_length() // 8 + 1, "big")
            return len(raw).to_bytes(4, "big") + raw

        bio = BIO.MemoryBuffer(DHX_PARAMS)
        local = DH.load_params_bio(bio)
        local.gen_key()
        peer = DH.load_params_bio(BIO.MemoryBuffer(DHX_PARAMS))
        peer.gen_key()
        self.assertEqual(len(local.compute_key(peer.pub)), 128)

        p = mpi_int(local.p)
        outside = mpi_int(peer.pub) * (p - 1) % p
        for value in (outside, p - 1, 1, 0, p):
            for _ in range(2):
                with self.assertRaises(DH.DHError):
                    local.compute_key(int_mpi(value))
                self.assertEqual(m2.err_peek_error(), 0)

    def test_compute_key_releases_malformed_mpi_buffer(self):
        dh = DH.load_params("tests/dhparams.pem")
        peer = bytearray(b"\x00")
        with self.assertRaises(DH.DHError):
            dh.compute_key(peer)
        peer.append(0)

    def test_compute_key_native_failure(self):
        """Exercise the C result guard even when validation succeeds."""
        pointer = ctypes.c_void_p
        compute_type = ctypes.CFUNCTYPE(ctypes.c_int, pointer, pointer, pointer)
        # Resolve through the extension so these are its OpenSSL symbols,
        # not a possibly different libcrypto found on the system.
        try:
            lib = ctypes.CDLL(_m2crypto.__file__)
            signatures = (
                ("DH_get_default_method", pointer, []),
                ("DH_meth_dup", pointer, [pointer]),
                ("DH_meth_free", None, [pointer]),
                ("DH_meth_get_compute_key", pointer, [pointer]),
                ("DH_meth_set_compute_key", ctypes.c_int, [pointer, pointer]),
                ("DH_set_method", ctypes.c_int, [pointer, pointer]),
                ("BN_mpi2bn", pointer, [ctypes.c_char_p, ctypes.c_int, pointer]),
            )
            for name, result, arguments in signatures:
                function = getattr(lib, name)
                function.restype = result
                function.argtypes = arguments
        except (OSError, AttributeError) as error:
            self.skipTest("OpenSSL DH_METHOD symbols unavailable: {}".format(error))

        a = DH.load_params("tests/dhparams.pem")
        b = DH.set_params(a.p, a.g)
        b.gen_key()
        original = lib.DH_get_default_method()
        original_compute = lib.DH_meth_get_compute_key(original)
        method = lib.DH_meth_dup(original)
        self.assertTrue(method)
        calls = []
        parser_results = []

        @compute_type
        def fail_compute(output, peer, dh):
            calls.append(dh)
            if queue_error:
                # Queue a real native error without setting a Python exception.
                parser_results.append(lib.BN_mpi2bn(b"\x00", 1, None))
            return native_result

        try:
            self.assertEqual(
                lib.DH_meth_set_compute_key(method, ctypes.cast(fail_compute, pointer)),
                1,
            )
            # Install before key generation: DH_set_method frees cached
            # Montgomery state without resetting its pointer on OpenSSL 3.
            self.assertEqual(lib.DH_set_method(int(a.dh), method), 1)
            a.gen_key()
            expected = b.compute_key(a.pub)
            self.assertTrue(expected)
            for native_result in (0, -1):
                for queue_error in (False, True):
                    for raw in (False, True):
                        with self.subTest(
                            result=native_result, queued=queue_error, raw=raw
                        ):
                            m2.err_clear_error()  # Isolate cases if an earlier one failed.
                            calls.clear()
                            parser_results.clear()
                            for count in range(1, 5):
                                peer = bytearray(b.pub)
                                with self.assertRaises(DH.DHError) as raised:
                                    if raw:
                                        m2.dh_compute_key(a.dh, peer)
                                    else:
                                        a.compute_key(peer)
                                self.assertEqual(len(calls), count)
                                if queue_error:
                                    self.assertIn(
                                        "invalid length", str(raised.exception)
                                    )
                                    self.assertEqual(parser_results, [None] * count)
                                else:
                                    self.assertIn(
                                        "dh_compute_key", str(raised.exception)
                                    )
                                self.assertEqual(m2.err_peek_error(), 0)
                                peer.append(0)  # No native buffer export may remain.
                                with BIO.MemoryBuffer(b"healthy") as bio:
                                    self.assertEqual(bio.read(), b"healthy")
            self.assertEqual(lib.DH_meth_set_compute_key(method, original_compute), 1)
            self.assertEqual(a.compute_key(b.pub), expected)
            self.assertEqual(m2.err_peek_error(), 0)
        finally:
            # A DH_METHOD must outlive every DH object that uses it.
            a._pyfree = 0
            m2.dh_free(a.dh)
            lib.DH_meth_free(method)

    def test_compute_key_missing_private_key(self):
        a = DH.load_params("tests/dhparams.pem")
        b = DH.set_params(a.p, a.g)
        b.gen_key()
        for _ in range(4):
            peer = bytearray(b.pub)
            with self.assertRaises(DH.DHError):
                a.compute_key(peer)
            self.assertEqual(m2.err_peek_error(), 0)
            peer.append(0)
        a.gen_key()
        secret = a.compute_key(b.pub)
        self.assertTrue(secret)
        self.assertEqual(secret, b.compute_key(a.pub))

    def test_small_modulus(self):
        raw = (2**128 - 159).to_bytes(17, "big")
        dh = DH.set_params(len(raw).to_bytes(4, "big") + raw, b"\x00\x00\x00\x01\x02")
        with self.assertRaises(DH.DHError):
            dh.gen_key()
        self.assertEqual(m2.err_peek_error(), 0)
        for _ in range(4):
            with self.assertRaises(DH.DHError):
                dh.compute_key(b"\x00\x00\x00\x01\x02")
            self.assertEqual(m2.err_peek_error(), 0)

    def test_check_params_max_bits(self):
        def mpi(n):
            raw = n.to_bytes(n.bit_length() // 8 + 1, "big")
            return len(raw).to_bytes(4, "big") + raw

        def odd_multiple_of_3(bits):
            # Odd and divisible by 3, so OpenSSL's trial division rejects
            # it at once when DH_check() does run.
            n = 2 ** (bits - 1) + 1
            while n % 3:
                n += 2
            return n

        g = b"\x00\x00\x00\x01\x02"
        limit = m2.OPENSSL_DH_MAX_MODULUS_BITS
        self.assertEqual(DH.CHECK_MAX_BITS, limit)
        self.assertGreaterEqual(limit, 2048)
        at_limit = DH.set_params(mpi(odd_multiple_of_3(limit)), g)
        above_limit = DH.set_params(mpi(odd_multiple_of_3(limit + 1)), g)

        self.assertTrue(at_limit.check_params() & m2.dh_check_p_not_prime)
        with mock.patch.object(m2, "dh_check") as native:
            for _ in range(2):
                with self.assertRaisesRegex(
                    DH.DHError, "%d bits.*max_bits=%d" % (limit + 1, limit)
                ):
                    above_limit.check_params()
            with self.assertRaisesRegex(DH.DHError, "max_bits=1024"):
                at_limit.check_params(max_bits=1024)
        native.assert_not_called()
        for larger in (None, limit + 1, 32768):
            self.assertTrue(
                above_limit.check_params(max_bits=larger) & m2.dh_check_p_not_prime
            )

        params = DH.load_params("tests/dhparams.pem")
        self.assertEqual(params.check_params(max_bits=1024), 0)
        with self.assertRaises(DH.DHError):
            params.check_params(max_bits=1023)

        for bad, error in (
            (0, ValueError),
            (-1, ValueError),
            ("10", TypeError),
            (1.5, TypeError),
            (True, TypeError),
        ):
            with self.assertRaises(error):
                params.check_params(max_bits=bad)

        unset = DH.DH(m2.dh_new(), 1)
        for limit in (DH.CHECK_MAX_BITS, None):
            with self.assertRaisesRegex(DH.DHError, "parameters are unset"):
                unset.check_params(max_bits=limit)
        self.assertEqual(m2.err_peek_error(), 0)

    def test_check_params_releases_gil(self):
        """Run the GIL probe in an isolated, uninstrumented interpreter."""
        # Valgrind serialises native execution and can delay GIL handoff
        # until after DH_check returns. Test CPython scheduling outside
        # that instrumentation, not a timing verdict about Valgrind itself.
        # The child also isolates the process-wide switch interval change.
        child = subprocess.run(
            [
                sys.executable,
                "-m",
                "unittest",
                "tests.test_dh.DHTestCase._check_params_releases_gil",
            ],
            env=dict(os.environ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=90,
        )
        self.assertEqual(child.returncode, 0, child.stdout + child.stderr)

    def _check_params_releases_gil(self):
        """Observe native GIL release without periodic Python switching."""
        p = 2**2203 - 1
        raw_p = p.to_bytes((p.bit_length() + 8) // 8, "big")
        mpi_p = len(raw_p).to_bytes(4, "big") + raw_p
        mpi_g = b"\x00\x00\x00\x01\x02"
        dh = DH.set_params(mpi_p, mpi_g)
        ready = threading.Event()
        start = threading.Event()
        entered = threading.Event()
        done = threading.Event()
        observed = threading.Event()
        results = []
        errors = []

        def check():
            ready.set()
            if not start.wait(5):
                return
            deadline = time.monotonic() + 30
            entered.set()
            try:
                # No sleeps or waits here: the observer must get the GIL
                # from native DH checks, not from Python thread switching.
                while not observed.is_set() and time.monotonic() < deadline:
                    results.append(dh.check_params())
            except BaseException as error:
                errors.append(error)
            finally:
                done.set()

        checker = threading.Thread(target=check, daemon=True)
        interval = sys.getswitchinterval()
        try:
            # Keep the worker from yielding at Python bytecode boundaries.
            # Restore this process-wide setting even when the probe fails.
            sys.setswitchinterval(60)
            checker.start()
            self.assertTrue(ready.wait(5), "DH checker failed to start")
            start.set()
            self.assertTrue(entered.wait(40), "DH checker failed to enter")
            observed_progress = not done.is_set()
            observed.set()
            self.assertTrue(done.wait(40), "DH checker failed to finish")
            self.assertEqual(errors, [])
            self.assertTrue(results)
            self.assertTrue(observed_progress, "DH_check held the GIL")
        finally:
            observed.set()
            start.set()
            sys.setswitchinterval(interval)
            if checker.ident is not None:
                checker.join(1)

    def test_compute_key(self):
        a = DH.load_params("tests/dhparams.pem")
        b = DH.set_params(a.p, a.g)
        a.gen_key()
        b.gen_key()
        ak = a.compute_key(b.pub)
        bk = b.compute_key(a.pub)
        self.assertEqual(ak, bk)
        self.assertEqual(len(a), 128)

        with self.assertRaises(DH.DHError):
            setattr(a, "p", 1)
        with self.assertRaises(DH.DHError):
            setattr(a, "priv", 1)


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(DHTestCase)


if __name__ == "__main__":
    Rand.load_file("randpool.dat", -1)
    unittest.TextTestRunner().run(suite())
    Rand.save_file("randpool.dat")
