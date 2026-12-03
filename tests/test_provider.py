#!/usr/bin/env python3
"""Test file for M2Crypto.Provider."""

import gc
import hashlib
import os
import platform
import shutil
import subprocess
import tempfile
import traceback
import unittest
from M2Crypto import EC, Provider, X509, m2

PIN = "123456"
SO_PIN = "12345678"

# Constants for PKCS#11 object identification
CERT_URI = "pkcs11:id=%01;type=cert"
PRIVKEY_URI = f"pkcs11:id=%01;type=private?pin-value={PIN}"
PUBKEY_URI = "pkcs11:id=%01;type=public"


class TestProviderErrorMessages(unittest.TestCase):
    """Provider failures raise ProviderError and never leak a PIN."""

    pin = "S3cret-PIN-7731"
    # %2D is "-": a decoded secret must not appear in either form
    encoded_pin = "S3cret%2DPIN%2D7731"

    def setUp(self):
        self.provider = Provider.Provider("default")
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir)
        m2.err_clear_error()

    def assert_clean_provider_error(self, call, repeat=4):
        """Require ProviderError exactly, repeatedly, with an empty queue.

        A wrapper returning None with an exception set raises SystemError
        only until CPython specialises the call site; afterwards the
        exception can escape into later code. Repeat the call.
        """
        errors = []
        for _ in range(repeat):
            with self.assertRaises(Provider.ProviderError) as cm:
                call()
            self.assertIs(type(cm.exception), Provider.ProviderError)
            self.assertEqual(m2.err_peek_error(), 0)
            errors.append(cm.exception)
        return errors

    def assert_secret_absent(self, text):
        self.assertNotIn(self.pin, text)
        self.assertNotIn(self.encoded_pin, text)

    def assert_exception_hides_pin(self, exc):
        formatted = "".join(
            traceback.format_exception(type(exc), exc, exc.__traceback__)
        )
        self.assert_secret_absent(formatted)
        while exc is not None:
            self.assert_secret_absent(str(exc))
            self.assert_secret_absent(repr(exc.args))
            exc = exc.__cause__ or exc.__context__

    def assert_next_error_hides_pin(self):
        # M2Crypto error messages include OpenSSL error data. Anything a
        # provider call leaves queued would be reported here.
        with self.assertRaises(EC.ECError) as cm:
            EC.pub_key_from_der(b"\x30\x00")
        self.assert_exception_hides_pin(cm.exception)

    def secret_uris(self, object_type):
        missing = os.path.join(self.tmpdir, "missing.pem")
        pin_file = os.path.join(self.tmpdir, self.pin)
        with open(pin_file, "w") as f:
            f.write(self.pin)
        return (
            "pkcs11:object=missing;type=%s?pin-value=%s" % (object_type, self.pin),
            "pkcs11:object=missing;type=%s?pin-value=%s"
            % (object_type, self.encoded_pin),
            "pkcs11:object=missing;type=%s?pin-source=file:%s"
            % (object_type, pin_file),
            # The file store quotes the whole path in its error data.
            "file:%s?pin-value=%s;type=%s" % (missing, self.pin, object_type),
        )

    def test_load_key_error_hides_pin(self):
        for uri in self.secret_uris("private"):
            with self.subTest(uri=uri):
                for exc in self.assert_clean_provider_error(
                    lambda: self.provider.load_key(uri)
                ):
                    self.assert_exception_hides_pin(exc)
                self.assert_next_error_hides_pin()

    def test_load_certificate_error_hides_pin(self):
        for uri in self.secret_uris("cert"):
            with self.subTest(uri=uri):
                for exc in self.assert_clean_provider_error(
                    lambda: self.provider.load_certificate(uri)
                ):
                    self.assert_exception_hides_pin(exc)
                self.assert_next_error_hides_pin()

    def test_missing_provider(self):
        self.assert_clean_provider_error(
            lambda: Provider.Provider("m2crypto-no-such-provider")
        )

    def test_invalid_generation_parameters(self):
        self.assert_clean_provider_error(
            lambda: self.provider.generate_ec_key_pair("m2crypto-no-such-curve")
        )

    def test_raw_bindings_raise(self):
        context = self.provider._context_ptr()
        self.assert_clean_provider_error(
            lambda: m2.provider_load_key(context, "pkcs11:object=x;type=private")
        )
        self.assert_clean_provider_error(
            lambda: m2.provider_load_certificate(context, "pkcs11:object=x")
        )
        self.assert_clean_provider_error(
            lambda: m2.provider_load(context, "m2crypto-no-such-provider")
        )

    def store(self, name, *sources):
        # The file store takes the whole URI as a path, so the
        # ";type=private" that load_key() requires is part of the name.
        path = os.path.join(self.tmpdir, name + ";type=private")
        with open(path, "w") as out:
            for source, marker in sources:
                with open(source) as f:
                    text = f.read()
                begin = text.index("-----BEGIN " + marker)
                end_marker = "-----END " + marker + "-----"
                end = text.index(end_marker, begin) + len(end_marker)
                out.write(text[begin:end] + "\n")
        return path

    def test_store_object_selection(self):
        key = ("tests/rsa.priv.pem", "PRIVATE KEY")
        other_key = ("tests/x509.pem", "RSA PRIVATE KEY")
        cert = ("tests/x509.pem", "CERTIFICATE")
        other_cert = ("tests/server.pem", "CERTIFICATE")
        for name, sources, loader in (
            ("key-cert", (key, cert), "key"),
            ("cert-key", (cert, key), "key"),
            ("key-cert-for-cert", (key, cert), "cert"),
        ):
            with self.subTest(store=name):
                path = self.store(name, *sources)
                for _ in range(3):
                    if loader == "key":
                        self.assertIsNotNone(self.provider.load_key(path).pkey)
                    else:
                        self.assertIsNotNone(self.provider.load_certificate(path).x509)
                    self.assertEqual(m2.err_peek_error(), 0)
        for name, sources, loader in (
            ("two-keys", (key, other_key), "key"),
            ("two-certs", (cert, other_cert), "cert"),
            ("cert-only", (cert,), "key"),
            ("key-only", (key,), "cert"),
            ("empty", (), "key"),
        ):
            with self.subTest(store=name):
                path = self.store(name, *sources)
                if loader == "key":
                    call = lambda: self.provider.load_key(path)
                else:
                    call = lambda: self.provider.load_certificate(path)
                self.assert_clean_provider_error(call)


@unittest.skipIf("BSD" in platform.system(), "Tests are broken on *BSD")
class TestM2CryptoProvider(unittest.TestCase):
    """
    Test suite for M2Crypto.Provider using a PKCS#11 device.

    Note: This is an integration test and requires a properly configured
    PKCS#11 provider with a certificate and corresponding private/public
    keys available at id=%01.
    """

    @classmethod
    def getenv(cls, name):
        value = os.getenv(name)
        if value:
            return value
        else:
            raise unittest.SkipTest(f"Could not get environment variable {name}")

    @classmethod
    def writeOpensslConf(
        cls, openssl_conf, openssl_module_pkcs11, pkcs11_module_path, pin_file
    ):
        with open("tests/provider-openssl.conf", "r") as fin:
            openssl_conf_str = fin.read()
        openssl_conf_str = openssl_conf_str.replace(
            "@OPENSSL_MODULE_PKCS11@", openssl_module_pkcs11
        )
        openssl_conf_str = openssl_conf_str.replace(
            "@PKCS11_MODULE_PATH@", pkcs11_module_path
        )
        openssl_conf_str = openssl_conf_str.replace("@PIN_FILE@", pin_file)
        with open(openssl_conf, "w") as fout:
            fout.write(openssl_conf_str)

    @classmethod
    def writeSoftHsmCConf(cls, softhsm_conf, tokens_dir):
        with open("tests/provider-softhsm2.conf", "r") as fin:
            softhsm_conf_str = fin.read()
        softhsm_conf_str = softhsm_conf_str.replace("@TOKENS_DIR@", tokens_dir)
        with open(softhsm_conf, "w") as fout:
            fout.write(softhsm_conf_str)

    @classmethod
    def setUpClass(cls):
        """
        Initialize the PKCS#11 provider and load cryptographic objects.
        """

        openssl_module_pkcs11 = cls.getenv("M2CRYPTO_OPENSSL_MODULE_PKCS11")
        pkcs11_module_path = cls.getenv("M2CRYPTO_PKCS11_MODULE_PATH")

        cls.original_environment = {
            name: os.environ.get(name)
            for name in (
                "OPENSSL_CONF",
                "OPENSSL_MODULES",
                "SOFTHSM2_CONF",
                "PKCS11_MODULE_PATH",
                "PKCS11_PIN",
            )
        }

        # Use mkdtemp + explicit cleanup for Python 3.6+ compatibility.
        cls.tempdir = tempfile.mkdtemp(prefix="m2crypto-provider-")
        openssl_conf = os.path.join(cls.tempdir, "openssl.conf")
        softhsm_conf = os.path.join(cls.tempdir, "softhsm2.conf")

        # M2Crypto loads providers by provider name (e.g. "pkcs11"), which in
        # many OpenSSL installations maps to a module file named "pkcs11.so".
        # Some platforms/package layouts ship the PKCS#11 provider module under
        # a different filename (e.g. "pkcs11prov.so"). Create a private module
        # directory for this test and provide both filenames.
        modules_dir = os.path.join(cls.tempdir, "ossl-modules")
        os.mkdir(modules_dir)
        local_pkcs11prov = os.path.join(modules_dir, "pkcs11prov.so")
        local_pkcs11 = os.path.join(modules_dir, "pkcs11.so")
        shutil.copy(openssl_module_pkcs11, local_pkcs11prov)
        shutil.copy(openssl_module_pkcs11, local_pkcs11)
        openssl_module_pkcs11 = local_pkcs11prov

        # Create necessary file and folder
        pin_file = os.path.join(cls.tempdir, "pin.txt")
        with open(pin_file, "w") as f:
            f.write(f"{PIN}\n")
        tokens_dir = os.path.join(cls.tempdir, "tokens")
        os.mkdir(tokens_dir)

        # Write configuration files
        cls.writeOpensslConf(
            openssl_conf, openssl_module_pkcs11, pkcs11_module_path, pin_file
        )
        cls.writeSoftHsmCConf(softhsm_conf, tokens_dir)

        # Basic debugging info to make CI failures actionable.
        print("PKCS#11 integration test configuration:")
        print(f"  OPENSSL_CONF={openssl_conf}")
        print(f"  SOFTHSM2_CONF={softhsm_conf}")
        print(f"  M2CRYPTO_OPENSSL_MODULE_PKCS11={openssl_module_pkcs11}")
        print(f"  M2CRYPTO_PKCS11_MODULE_PATH={pkcs11_module_path}")
        try:
            with open(openssl_conf, "r") as f:
                print("  --- openssl.conf ---")
                print(f.read())
                print("  --- end openssl.conf ---")
        except OSError as e:
            print(f"  Could not read openssl.conf: {e}")
        try:
            with open(softhsm_conf, "r") as f:
                print("  --- softhsm2.conf ---")
                print(f.read())
                print("  --- end softhsm2.conf ---")
        except OSError as e:
            print(f"  Could not read softhsm2.conf: {e}")

        # Set environment variables, these must be set before loading the provider
        os.environ["OPENSSL_CONF"] = openssl_conf
        os.environ["SOFTHSM2_CONF"] = softhsm_conf
        # pkcs11prov (libp11) also supports configuration via environment.
        # Using env vars keeps the provider-openssl.conf template portable.
        os.environ.setdefault("PKCS11_MODULE_PATH", pkcs11_module_path)
        os.environ.setdefault("PKCS11_PIN", PIN)
        # Ensure OpenSSL can discover the provider module.
        os.environ["OPENSSL_MODULES"] = modules_dir

        # Verify which OpenSSL providers are active (helps debug pkcs11 URI loading).
        subprocess.run(["openssl", "list", "-providers"], check=True)

        # Init HSM
        subprocess.run(
            [
                "softhsm2-util",
                "--init-token",
                "--slot",
                "0",
                "--label",
                "SoftHSM2_Token",
                "--so-pin",
                SO_PIN,
                "--pin",
                PIN,
            ],
            check=True,
        )

        # Generate key pair
        subprocess.run(
            [
                "pkcs11-tool",
                "--module",
                pkcs11_module_path,
                "--login",
                "--pin",
                PIN,
                "--keypairgen",
                "--key-type",
                "RSA:2048",
                "--id",
                "1",
            ],
            check=True,
        )

        # Show token contents after generating the key.
        subprocess.run(
            [
                "pkcs11-tool",
                "--module",
                pkcs11_module_path,
                "--login",
                "--pin",
                PIN,
                "--list-objects",
            ],
            check=True,
        )

        # Generate and import a certificate
        cert_der = os.path.join(cls.tempdir, "01_cert.der")
        # Generate a self-signed certificate using the PKCS#11 private key.
        # Capture output to provide useful diagnostics on failures.
        res = subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-days",
                "365",
                "-key",
                PRIVKEY_URI,
                "-sha256",
                "-subj",
                "/CN=01_cert/",
                "-out",
                cert_der,
                "-outform",
                "der",
            ],
            text=True,
            capture_output=True,
            env=os.environ,
        )
        if res.returncode != 0:
            print("openssl req failed")
            print(f"  returncode={res.returncode}")
            if res.stdout:
                print("  --- stdout ---")
                print(res.stdout)
            if res.stderr:
                print("  --- stderr ---")
                print(res.stderr)
            stderr_lower = res.stderr.lower()
            if (
                "unregistered scheme" in stderr_lower
                or "scheme=pkcs11" in stderr_lower
                or "module initialization failed" in stderr_lower
            ):
                openssl_version = subprocess.run(
                    ["openssl", "version"],
                    text=True,
                    capture_output=True,
                    env=os.environ,
                )
                raise unittest.SkipTest(
                    "OpenSSL CLI in this environment cannot use pkcs11: URIs "
                    f"for certificate generation ({openssl_version.stdout.strip()})"
                )
            res.check_returncode()

        subprocess.run(
            [
                "pkcs11-tool",
                "--module",
                pkcs11_module_path,
                "--login",
                "--pin",
                PIN,
                "--write-object",
                cert_der,
                "--type",
                "cert",
                "--id",
                "1",
            ],
            check=True,
        )

        try:
            cls.provider = Provider.Provider("pkcs11")
            cls.cert = cls.provider.load_certificate(CERT_URI)
            cls.privkey = cls.provider.load_key(PRIVKEY_URI)
            cls.pubkey = cls.provider.load_key(PUBKEY_URI)
        except Provider.ProviderError as e:
            # If the provider or keys can't be loaded, skip all tests in this class.
            raise unittest.SkipTest(
                f"Could not initialize PKCS#11 provider or load objects: {e}"
            )

    @classmethod
    def tearDownClass(cls):
        # Release provider-backed objects before unloading the provider and
        # removing the module, token, and configuration files they use.
        cls.privkey = None
        cls.pubkey = None
        cls.cert = None
        cls.provider = None
        gc.collect()

        for name, value in cls.original_environment.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

        # Best-effort cleanup; tests may create extra files under tempdir.
        if getattr(cls, "tempdir", None):
            shutil.rmtree(cls.tempdir, ignore_errors=True)
            cls.tempdir = None

    def test_public_key_der_comparison(self):
        """
        Ensures the public key from the certificate matches the loaded public key.
        """
        cert_pubkey = self.cert.get_pubkey()
        self.assertIsNotNone(
            cert_pubkey, "Failed to extract public key from certificate."
        )
        # Compare the full public keys in their DER format.
        self.assertEqual(
            cert_pubkey.as_der(),
            self.pubkey.as_der(),
            "Public key from certificate does not match the loaded public key.",
        )

    def test_public_key_modulus_comparison(self):
        """
        Ensures the modulus of the public key from the certificate matches
        the modulus of the loaded public key.
        """
        cert_pubkey = self.cert.get_pubkey()
        self.assertIsNotNone(
            cert_pubkey, "Failed to extract public key from certificate."
        )
        # Compare the modulus component of the public keys.
        self.assertEqual(
            cert_pubkey.get_modulus(),
            self.pubkey.get_modulus(),
            "Public key moduli do not match.",
        )

    def test_sign_and_verify(self):
        """
        Tests the complete sign-and-verify round-trip operation.
        """
        # 1. Create data to be signed
        random_data = os.urandom(32)
        hashed_data = hashlib.sha256(random_data).digest()

        # 2. Sign the hash with the private key
        self.privkey.sign_init()
        self.privkey.sign_update(hashed_data)
        signature = self.privkey.sign_final()
        self.assertIsNotNone(signature, "Signing operation returned None.")

        # 3. Verify the signature with the public key
        self.pubkey.verify_init()
        self.pubkey.verify_update(hashed_data)
        # The verify_final method returns 1 for a successful verification.
        verification_status = self.pubkey.verify_final(signature)
        self.assertEqual(verification_status, 1, "Signature verification failed.")


@unittest.skipIf(
    m2.OPENSSL_VERSION_NUMBER < 0x30000000, "Providers require OpenSSL >= 3.0"
)
class TestProviderContextLifetime(unittest.TestCase):
    """
    Objects created in a provider's private library context must stay
    usable after the Provider instance itself has been dropped.

    Uses the "default" provider and a file: URI, so no PKCS#11 token is
    needed.
    """

    # OpenSSL's file store requires an absolute path after an explicit
    # "file:" and recognises Windows drive letters only as "file:///C:/...".
    # It does not percent-decode, so pathlib's as_uri() is unsuitable.
    _CERT_PATH = os.path.abspath(os.path.join("tests", "x509.pem"))
    if os.name == "nt":
        CERT_URI = "file:///" + _CERT_PATH.replace("\\", "/")
    else:
        CERT_URI = "file:" + _CERT_PATH

    def test_pubkey_outlives_provider(self):
        provider = Provider.Provider("default")
        pubkey = provider.load_certificate(self.CERT_URI).get_pubkey()
        del provider
        gc.collect()
        expected = X509.load_cert("tests/x509.pem").get_pubkey()
        self.assertEqual(pubkey.get_modulus(), expected.get_modulus())
        self.assertEqual(pubkey.as_der(), expected.as_der())

    def test_rsa_outlives_provider(self):
        rsa = Provider.Provider("default").generate_rsa_key_pair().get_rsa()
        gc.collect()
        digest = hashlib.sha256(b"data").digest()
        signature = rsa.sign(digest, "sha256")
        self.assertEqual(rsa.verify(digest, signature, "sha256"), 1)

    def test_ec_outlives_provider(self):
        ec = Provider.Provider("default").generate_ec_key_pair().get_ec()
        gc.collect()
        digest = hashlib.sha256(b"data").digest()
        self.assertEqual(ec.verify_dsa_asn1(digest, ec.sign_dsa_asn1(digest)), 1)

    def test_request_outlives_provider(self):
        key = Provider.Provider("default").generate_rsa_key_pair()
        req = X509.Request()
        req.set_pubkey(key)
        req.sign(key, "sha256")
        del key
        gc.collect()
        self.assertEqual(req.verify(req.get_pubkey()), 1)

    def test_same_provider_shares_context(self):
        first = Provider.Provider("default")
        second = Provider.Provider("default")
        self.assertIs(first._context, second._context)

    def test_raw_contexts_freed_in_any_order(self):
        # The native list that keeps provider contexts reachable must drop
        # exactly the context freed, whatever the order, and leave the
        # retained provider contexts usable.
        kept = Provider.Provider("default")
        for order in ((0, 1, 2), (2, 1, 0), (1, 0, 2)):
            contexts = [m2.provider_context_new() for _ in range(3)]
            for index in order:
                m2.provider_context_free(contexts[index])
        self.assertIs(Provider.Provider("default")._context, kept._context)
        pkey = m2.provider_generate_ec_key_pair("prime256v1", kept._context, kept._ptr)
        m2.pkey_free(pkey)
        self.assertEqual(m2.err_peek_error(), 0)


def suite():
    suite = unittest.TestSuite()
    suite.addTest(unittest.TestLoader().loadTestsFromTestCase(TestM2CryptoProvider))
    suite.addTest(
        unittest.TestLoader().loadTestsFromTestCase(TestProviderContextLifetime)
    )
    return suite


if __name__ == "__main__":
    unittest.main()
