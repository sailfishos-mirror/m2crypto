#!/usr/bin/env python

"""Unit tests for M2Crypto.DH.

Copyright (c) 2000 Ng Pheng Siong. All rights reserved."""

import os
import subprocess
import sys
import time
import threading

from M2Crypto import DH, BIO, Rand, SSL, m2
from tests import unittest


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
            with self.assertRaises((DH.DHError, SystemError)):
                DH.set_params(b"\x00", b"\x00")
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

    def test_compute_key_releases_malformed_mpi_buffer(self):
        dh = DH.load_params("tests/dhparams.pem")
        peer = bytearray(b"\x00")
        with self.assertRaises((DH.DHError, SystemError)):
            dh.compute_key(peer)
        peer.append(0)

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
