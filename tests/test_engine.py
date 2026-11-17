#!/usr/bin/env python

"""Unit tests for M2Crypto.Engine."""

from M2Crypto import Engine, m2
from tests import unittest

if not m2.is_engine_available:
    raise unittest.SkipTest("Engine module is not available.")


class EngineTestCase(unittest.TestCase):

    privkey = "tests/rsa.priv.pem"
    bad_id = "1bea1edfeb97"

    def tearDown(self):
        Engine.cleanup()

    def test_by_id_junk(self):
        with self.assertRaises(ValueError):
            Engine.Engine(self.bad_id)
        with self.assertRaises(ValueError):
            Engine.Engine()

    def test_by_id_openssl(self):
        Engine.load_openssl()
        e = Engine.Engine("openssl")
        self.assertEqual(e.get_name(), "Software engine support")
        self.assertEqual(e.get_id(), "openssl")

    def test_by_id_dynamic(self):
        Engine.load_dynamic()
        Engine.Engine("dynamic")

    def test_engine_ctrl_cmd_string(self):
        Engine.load_dynamic()
        e = Engine.Engine("dynamic")
        e.ctrl_cmd_string("ID", "TESTID")

    def test_load_private(self):
        # Explicit use of `.init()` and `.finish()` can be avoided by
        # using `Engine.Engine()` as a context manager
        Engine.load_openssl()
        e = Engine.Engine("openssl")
        e.init()
        e.set_default()
        e.load_private_key(self.privkey)
        e.finish()

    def test_finish_without_init(self):
        # finish() must not give up the structural reference held
        # by the Engine object when init() obtained no functional one
        Engine.load_dynamic()
        e = Engine.Engine("dynamic")
        self.assertEqual(e.init(), 0)
        self.assertFalse(e.is_initialized())
        self.assertEqual(e.finish(), 0)
        del e
        Engine.Engine("dynamic")

    def test_finish_twice(self):
        Engine.load_openssl()
        e = Engine.Engine("openssl")
        self.assertTrue(e.init())
        self.assertTrue(e.init())
        self.assertTrue(e.finish())
        self.assertFalse(e.is_initialized())
        self.assertEqual(e.finish(), 0)
        del e
        Engine.Engine("openssl")

    def test_load_certificate(self):
        Engine.load_openssl()
        e = Engine.Engine("openssl")
        e.set_default()
        for call in (
            lambda: e.load_certificate("/dev/null"),
            lambda: m2.engine_load_certificate(e._ptr, "/dev/null"),
        ):
            for _ in range(4):
                with self.assertRaises(Engine.EngineError) as cm:
                    call()
                self.assertNotIsInstance(cm.exception, SystemError)
                self.assertEqual(m2.err_peek_error(), 0)


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(EngineTestCase)


if __name__ == "__main__":
    unittest.TextTestRunner().run(suite())
