"""Regression tests for the remaining private P1 findings."""

from unittest import mock
import urllib.request

from M2Crypto import BIO, DH, EC, EVP, SSL, X509, httpslib, m2, m2urllib2
from tests import unittest


class OpenerPolicyTests(unittest.TestCase):
    """Explicit HTTPS handlers must not be shadowed by a default."""

    def test_explicit_https_handlers(self):
        class Handler(m2urllib2.HTTPSHandler):
            pass

        context = SSL.Context()
        for supplied in (
            Handler,
            Handler(context),
            urllib.request.HTTPSHandler,
            urllib.request.HTTPSHandler(),
        ):
            opener = m2urllib2.build_opener(context, supplied)
            handlers = [
                h
                for h in opener.handlers
                if isinstance(h, (m2urllib2.HTTPSHandler, urllib.request.HTTPSHandler))
            ]
            self.assertEqual(len(handlers), 1)
            if not isinstance(supplied, type):
                self.assertIs(handlers[0], supplied)
        opener = m2urllib2.build_opener(context)
        self.assertIs(
            next(
                h for h in opener.handlers if isinstance(h, m2urllib2.HTTPSHandler)
            ).ctx,
            context,
        )
