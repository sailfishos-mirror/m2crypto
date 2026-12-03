"""Regression tests for the remaining private P1 findings."""

from unittest import mock
import urllib.error
import urllib.request
import socket
import ssl
import threading
import gc
import weakref
import time

from M2Crypto import (
    ASN1,
    BIO,
    DH,
    EC,
    EVP,
    SSL,
    X509,
    ftpslib,
    httpslib,
    m2,
    m2urllib2,
)
from tests import loopback, unittest


class X509VerificationTests(unittest.TestCase):
    """Negative native results must never be truthy verification success."""

    def test_wrong_native_key_type(self):
        cert = X509.load_cert("tests/x509.pem")
        key = EVP.load_key_pubkey("tests/ec.pub.pem")
        with self.assertRaises(X509.X509Error):
            cert.verify(key)

    def test_wrong_native_key_type_request_and_crl(self):
        key = EVP.load_key_pubkey("tests/ec.pub.pem")
        rsa = EVP.load_key("tests/rsa.priv.pem")
        request = X509.Request()
        request.set_pubkey(rsa)
        request.sign(rsa, "sha256")
        crl = X509.load_crl("tests/crl_data/certs/revoking_crl.pem")
        ca_key = X509.load_cert("tests/crl_data/certs/revoking_ca.pem").get_pubkey()
        for _ in range(2):
            with self.assertRaises(X509.X509Error):
                request.verify(key)
            self.assertEqual(m2.err_peek_error(), 0)
            with self.assertRaises(X509.X509Error):
                crl.verify(key)
            self.assertEqual(m2.err_peek_error(), 0)
        self.assertEqual(request.verify(rsa), 1)
        self.assertEqual(crl.verify(ca_key), 1)

    def test_native_results(self):
        obj, key = mock.Mock(), mock.Mock()
        operations = (
            ("x509_verify", lambda: X509.X509.verify(obj, key)),
            ("x509_check_purpose", lambda: X509.X509.check_purpose(obj, 1, 0)),
            ("x509_verify_cert", lambda: X509.X509_Store_Context.verify_cert(obj)),
            ("x509_req_verify", lambda: X509.Request.verify(obj, key)),
            ("x509_crl_verify", lambda: X509.CRL.verify(obj, key)),
        )
        for name, verify in operations:
            with mock.patch.object(m2, name, return_value=-1):
                with self.assertRaises(X509.X509Error):
                    verify()
            for result in (0, 1):
                with mock.patch.object(m2, name, return_value=result):
                    self.assertEqual(verify(), result)


class TunnelPolicyTests(unittest.TestCase):
    """Unsupported tunnelling must fail before any connection or request."""

    def test_set_tunnel_rejected(self):
        conn = httpslib.HTTPSConnection("proxy.example")
        with mock.patch("socket.getaddrinfo") as resolve:
            with self.assertRaises(NotImplementedError):
                conn.set_tunnel(
                    "target.example", 443, {"Proxy-Authorization": "secret"}
                )
            resolve.assert_not_called()
        self.assertIsNone(conn._tunnel_host)


class CipherStreamPolicyTests(unittest.TestCase):
    """BIO cipher streams cannot exchange authenticated-encryption tags."""

    def test_aead_rejected(self):
        for op in (0, 1):
            output = BIO.MemoryBuffer()
            cipher = BIO.CipherStream(output)
            with self.assertRaises(BIO.BIOError):
                cipher.set_cipher("aes_128_gcm", b"k" * 16, b"i" * 12, op)
            cipher.close()
        output = BIO.MemoryBuffer()
        cipher = BIO.CipherStream(output)
        cipher.set_cipher("aes_128_cbc", b"k" * 16, b"i" * 16, 1)
        cipher.write(b"control")
        cipher.flush()
        self.assertTrue(output.read())
        cipher.close()


class GCMPolicyTests(unittest.TestCase):
    """An incoming tag cannot select a weaker authentication policy."""

    def test_gcm_iv_length(self):
        for iv in (b"i" * 11, b"i" * 12 + b"\x00" * 4, b"i" * 12 + b"\x01" * 4):
            with self.assertRaises(EVP.EVPError):
                EVP.Cipher("aes_128_gcm", b"k" * 16, iv, 1)
        cipher = EVP.Cipher("aes_128_gcm", b"k" * 16, b"i" * 12, 1)
        self.assertEqual(cipher.set_iv_len(12), 1)
        with self.assertRaises(ValueError):
            cipher.set_iv_len(16)
        # A tag control needs a buffer, never a NULL pointer with a length.
        with self.assertRaises(TypeError):
            m2.cipher_ctrl_set(cipher.ctx, 0x11, 16)

    def test_full_length_tags(self):
        key, iv, message = b"k" * 16, b"i" * 12, b"authenticated"
        enc = EVP.Cipher("aes_128_gcm", key, iv, 1)
        ciphertext = enc.update(message) + enc.final()
        tag = enc.get_tag()
        for length in (0, 1, 4, 12, 15, 17):
            dec = EVP.Cipher("aes_128_gcm", key, iv, 0)
            with self.assertRaises(ValueError):
                dec.set_tag(b"t" * length)
        dec = EVP.Cipher("aes_128_gcm", key, iv, 0)
        dec.set_tag(tag)
        self.assertEqual(dec.update(ciphertext) + dec.final(), message)
        dec = EVP.Cipher("aes_128_gcm", key, iv, 0)
        dec.update(ciphertext)
        with self.assertRaises(EVP.EVPError):
            dec.final()
        dec = EVP.Cipher("aes_128_gcm", key, iv, 0)
        dec.set_tag(bytes([tag[0] ^ 1]) + tag[1:])
        dec.update(ciphertext)
        with self.assertRaises(EVP.EVPError):
            dec.final()


def _mpi(value):
    """Encode a positive integer in OpenSSL MPI format."""
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return len(raw).to_bytes(4, "big") + raw


class DHPolicyTests(unittest.TestCase):
    """Parameter-check flags must reach the caller."""

    def test_peer_validation(self):
        a = DH.load_params("tests/dhparams.pem")
        b = DH.set_params(a.p, a.g)
        a.gen_key()
        b.gen_key()
        self.assertEqual(a.compute_key(b.pub), b.compute_key(a.pub))
        p = int.from_bytes(a.p[4:], "big")
        for peer in (0, 1, p - 1, p, p + 1):
            with self.assertRaises(DH.DHError):
                a.compute_key(_mpi(peer))
        unsafe = DH.set_params(_mpi(211), _mpi(2))
        with self.assertRaisesRegex(DH.DHError, "unsafe DH parameters"):
            unsafe.compute_key(_mpi(4))

    def test_check_flags(self):
        self.assertEqual(DH.load_params("tests/dhparams.pem").check_params(), 0)
        composite = DH.set_params(_mpi(15), _mpi(2))
        self.assertTrue(composite.check_params() & m2.dh_check_p_not_prime)
        empty = m2.dh_new()
        try:
            with self.assertRaises(DH.DHError):
                m2.dh_check(empty)
        finally:
            m2.dh_free(empty)


class ECDHPolicyTests(unittest.TestCase):
    """A public point must belong to the private key's actual group."""

    def test_group_validation(self):
        a = EC.gen_params(EC.NID_X9_62_prime256v1)
        b = EC.gen_params(EC.NID_X9_62_prime256v1)
        foreign = EC.gen_params(EC.NID_secp256k1)
        for key in (a, b, foreign):
            key.gen_key()
        self.assertEqual(a.compute_dh_key(b.pub()), b.compute_dh_key(a.pub()))
        with self.assertRaises(EC.ECError):
            a.compute_dh_key(foreign.pub())
        with self.assertRaises(EC.ECError):
            infinity = EC.pub_key_from_params(EC.NID_X9_62_prime256v1, b"\x00")
            a.compute_dh_key(infinity)

    def test_explicit_parameter_peers(self):
        # OpenSSL 3.0 still loads peer keys with explicit curve parameters
        # (newer releases may refuse some at load time). Such a peer may
        # only derive a secret when its curve is the private key's curve.
        p256 = dict(
            p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
            a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
            b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
            n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        )
        k1 = dict(
            p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
            a=0,
            b=7,
            gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
            gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
            n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        )

        def tlv(tag, body):
            if len(body) < 0x80:
                return bytes([tag, len(body)]) + body
            size = len(body).to_bytes(2, "big")
            return bytes([tag, 0x82]) + size + body

        def integer(value):
            return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))

        def point(x, y):
            return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")

        def explicit_der(curve, q, generator=None):
            field = tlv(0x30, bytes.fromhex("06072a8648ce3d0101") + integer(curve["p"]))
            coefficients = tlv(
                0x30,
                tlv(0x04, curve["a"].to_bytes(32, "big"))
                + tlv(0x04, curve["b"].to_bytes(32, "big")),
            )
            params = tlv(
                0x30,
                integer(1)
                + field
                + coefficients
                + tlv(0x04, generator or point(curve["gx"], curve["gy"]))
                + integer(curve["n"])
                + integer(1),
            )
            algorithm = tlv(0x30, bytes.fromhex("06072a8648ce3d0201") + params)
            return tlv(0x30, algorithm + tlv(0x03, b"\x00" + q))

        def point_on_other_curve(b):
            x = 2
            p, a = p256["p"], p256["a"]
            while True:
                rhs = (x * x * x + a * x + b) % p
                y = pow(rhs, (p + 1) // 4, p)  # p = 3 mod 4
                if y * y % p == rhs:
                    return point(x, y)
                x += 1

        def raw_point(key):
            return key.pub().get_der()[-65:]

        mine = EC.gen_params(EC.NID_X9_62_prime256v1)
        peer = EC.gen_params(EC.NID_X9_62_prime256v1)
        foreign = EC.gen_params(EC.NID_secp256k1)
        for key in (mine, peer, foreign):
            key.gen_key()

        # The same curve, encoded explicitly, derives the same secret.
        try:
            same = EC.pub_key_from_der(explicit_der(p256, raw_point(peer)))
        except EC.ECError:
            same = None  # refusing explicit parameters at all is acceptable
        if same is not None:
            self.assertEqual(mine.compute_dh_key(same), peer.compute_dh_key(mine.pub()))

        # A valid key of another named curve, or a point on another curve
        # over the same field, is refused when loaded or when used.
        other = point_on_other_curve(7)
        for der in (
            explicit_der(k1, raw_point(foreign)),
            # Its generator is the point itself, with P-256's (false) order.
            explicit_der(dict(p256, b=7), other, generator=other),
        ):
            for _ in range(2):
                with self.assertRaises(EC.ECError):
                    mine.compute_dh_key(EC.pub_key_from_der(der))
                self.assertEqual(m2.err_peek_error(), 0)


class TextPolicyTests(unittest.TestCase):
    """Embedded NULs must not truncate validated names or expected hosts."""

    def test_nul_names_and_hosts(self):
        name = X509.X509_Name()
        for field in ("CN", "O", "OU", "emailAddress"):
            with self.assertRaises(ValueError):
                setattr(name, field, "bank\x00.customer")
        with self.assertRaises(ValueError):
            m2.x509_name_set_by_nid(
                name._ptr(), m2.NID_commonName, b"bank\x00.customer"
            )
        cert = X509.load_cert("tests/x509.pem")
        conn = SSL.Connection(SSL.Context())
        try:
            for call in (
                lambda: conn.set1_host("localhost\x00.example"),
                lambda: conn.set_tlsext_host_name("localhost\x00.example"),
                lambda: m2.x509_check_host(cert.x509, "localhost\x00.example", 0),
                lambda: m2.x509_check_ip_asc(cert.x509, "127.0.0.1\x00x", 0),
            ):
                with self.assertRaises(ValueError):
                    call()
        finally:
            conn.close()

    def test_nul_getters_and_issuance(self):
        # Entry data is set with its length, so a NUL is kept rather than
        # truncating the name, and getters and issued certificates show
        # the whole value.
        pkey = EVP.load_key("tests/rsa.priv.pem")
        name = X509.X509_Name()
        name.CN = "placeholder"
        self.assertEqual(name[0].set_data(b"bank\x00.customer"), 1)
        self.assertEqual(name.CN, "bank\x00.customer")
        self.assertEqual(name.as_text(), "CN=bank\\x00.customer")

        cert = X509.X509()
        cert.set_serial_number(1)
        cert.set_subject(name)
        cert.set_issuer(name)
        cert.set_pubkey(pkey)
        for setter, when in ((cert.set_not_before, 0), (cert.set_not_after, 3600)):
            asn1_time = ASN1.ASN1_TIME()
            asn1_time.set_time(when)
            setter(asn1_time)
        cert.sign(pkey, "sha256")
        decoded = X509.load_cert_der_string(cert.as_der())
        for view in (decoded.get_subject(), decoded.get_issuer()):
            self.assertEqual(view.CN, "bank\x00.customer")
            self.assertEqual(view.as_der(), name.as_der())
        # The truncated name does not match the certificate.
        self.assertEqual(m2.x509_check_host(decoded.x509, "bank", 0), 0)


class SSLOptionTests(unittest.TestCase):
    """Options must use the current OpenSSL header values and full width."""

    def test_default_and_clear_options(self):
        ctx = SSL.Context()
        high_bit = 1 << 63
        self.assertTrue(ctx.set_options(high_bit) & high_bit)
        self.assertFalse(ctx.clear_options(high_bit) & high_bit)
        for name in (
            "SSL_OP_IGNORE_UNEXPECTED_EOF",
            "SSL_OP_NO_EXTENDED_MASTER_SECRET",
            "SSL_OP_ALLOW_NO_DHE_KEX",
        ):
            if hasattr(m2, name):
                flag = getattr(m2, name)
                if not flag:
                    continue
                self.assertFalse(ctx.set_options(0) & flag)
                self.assertTrue(ctx.set_options(flag) & flag)
                self.assertFalse(ctx.clear_options(flag) & flag)
        import ssl

        if ssl.OPENSSL_VERSION == m2.OPENSSL_VERSION_TEXT:
            self.assertEqual(
                m2.SSL_OP_ALL & ~m2.SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS,
                ssl.OP_ALL,
            )


class HandshakePolicyTests(unittest.TestCase):
    """STARTTLS must run the same policy as ordinary client connections."""

    def test_adapter_upgrade_policies(self):
        tls = mock.Mock()
        tls.handshake_on_existing_socket.side_effect = SSL.Checker.WrongHost(
            "target.example", "attacker.example"
        )
        ftp = ftpslib.FTP_TLS()
        ftp.host = "target.example"
        with mock.patch.object(SSL, "Connection", return_value=tls):
            with self.assertRaises(SSL.Checker.WrongHost):
                ftp._start_tls(mock.Mock())
        tls.set1_host.assert_called_once_with("target.example")
        tls.set_tlsext_host_name.assert_called_once_with("target.example")
        tls.close.assert_called_once()
        tls.reset_mock()
        proxy = httpslib.ProxyHTTPSConnection("proxy.example")
        proxy._real_host = "target.example"
        proxy.sock = mock.Mock()
        proxy._ssl_conn_cls = mock.Mock(return_value=tls)
        with self.assertRaises(SSL.Checker.WrongHost):
            proxy._start_ssl()
        tls.set1_host.assert_called_once_with("target.example")
        tls.set_tlsext_host_name.assert_called_once_with("target.example")
        tls.close.assert_called_once()
        self.assertIsNone(proxy.sock)

    def test_server_policy(self):
        for from_context in (False, True):
            callback = mock.Mock(return_value=False)
            ctx = SSL.Context(post_connection_check=callback if from_context else None)
            accepted = mock.Mock()
            accepted.gettimeout.return_value = None
            listener_socket = mock.Mock()
            listener_socket.gettimeout.return_value = None
            listener_socket.accept.return_value = (accepted, ("peer.example", 1234))
            listener = SSL.Connection(ctx, listener_socket)
            if not from_context:
                listener.set_post_connection_check_callback(callback)
            with mock.patch.object(SSL.Connection, "setup_ssl"), mock.patch.object(
                SSL.Connection, "accept_ssl", return_value=1
            ), mock.patch.object(SSL.Connection, "get_peer_cert", return_value=None):
                with self.assertRaises(SSL.Checker.SSLVerificationError):
                    listener.accept()
            callback.assert_called_once_with(None, "peer.example")
            accepted.close.assert_called()
            listener.close()

    def test_starttls_server_policy(self):
        sock = mock.Mock()
        sock.gettimeout.return_value = None
        sock.getpeername.return_value = ("peer.example", 1234)
        callback = mock.Mock(return_value=False)
        conn = SSL.Connection(SSL.Context(post_connection_check=callback), sock)
        with mock.patch.object(conn, "setup_ssl"), mock.patch.object(
            conn, "accept_ssl", return_value=1
        ), mock.patch.object(conn, "get_peer_cert", return_value=None):
            with self.assertRaises(SSL.Checker.SSLVerificationError):
                conn.handshake_on_existing_socket(server_side=True)
        callback.assert_called_once_with(None, "peer.example")
        self.assertTrue(conn.closed)

    def test_starttls_client_policy_and_retry(self):
        sock = mock.Mock()
        sock.gettimeout.return_value = None
        sock.getpeername.return_value = ("target.example", 443)
        conn = SSL.Connection(SSL.Context(), sock)
        callback = mock.Mock(return_value=False)
        conn.set_post_connection_check_callback(callback)
        with mock.patch.object(
            conn, "setup_ssl", side_effect=lambda: setattr(conn, "sslbio", None)
        ) as setup, mock.patch.object(
            conn, "set_connect_state"
        ) as state, mock.patch.object(
            conn, "connect_ssl", side_effect=[-1, 1]
        ), mock.patch.object(
            conn, "get_peer_cert", return_value=None
        ):
            self.assertEqual(conn.handshake_on_existing_socket(), -1)
            callback.assert_not_called()
            with self.assertRaises(SSL.Checker.SSLVerificationError):
                conn.handshake_on_existing_socket()
            callback.assert_called_once_with(None, "target.example")
            setup.assert_called_once()
            state.assert_called_once()
            self.assertTrue(conn.closed)


class TLSReadTests(unittest.TestCase):
    """Authenticated EOF must remain distinct from fatal alerts and truncation."""

    def test_eof_and_corrupt_records(self):
        for ending in ("clean", "abrupt", "corrupt"):
            with self.subTest(ending=ending):
                self._read_ending(ending)

    def test_peer_fatal_alert(self):
        # A TLS 1.3 client finishes its handshake before the server has
        # checked it, so a server requiring a certificate sends its fatal
        # certificate_required alert to the client's first read.
        if not getattr(ssl, "HAS_TLSv1_3", False):
            self.skipTest("the ssl module has no TLS 1.3")
        server_sock, client_sock = socket.socketpair()
        server_sock.settimeout(30)
        client_sock.settimeout(30)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Python 3.6 has no minimum_version.
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1 | ssl.OP_NO_TLSv1_2
        context.load_cert_chain("tests/server.pem")
        context.load_verify_locations("tests/ca.pem")
        context.verify_mode = ssl.CERT_REQUIRED
        errors = []

        def serve():
            try:
                context.wrap_socket(server_sock, server_side=True)
            except ssl.SSLError as exc:
                errors.append(exc)
            finally:
                server_sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        conn = SSL.Connection(SSL.Context(), client_sock)
        try:
            conn.setup_ssl()
            conn.set_connect_state()
            self.assertEqual(conn.connect_ssl(), 1)
            with self.assertRaisesRegex(SSL.SSLError, "certificate required"):
                conn.read()
            self.assertEqual(m2.err_peek_error(), 0)
            # OpenSSL reports later reads on the failed connection as
            # SSL_ERROR_ZERO_RETURN, as the ssl module does; no further
            # I/O is valid after a fatal error.
        finally:
            conn.close()
            thread.join(60)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)

    def _read_ending(self, ending):
        server_sock, client_sock = socket.socketpair()
        server_sock.settimeout(3)
        client_sock.settimeout(3)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.load_cert_chain("tests/x509.pem")
        errors = []

        def serve():
            try:
                with context.wrap_socket(server_sock, server_side=True) as tls:
                    tls.sendall(b"prefix")
                    if ending == "clean":
                        tls.unwrap().close()
                    else:
                        # On Windows a socket is not a C runtime file
                        # descriptor, so os.write()/os.close() fail with
                        # EBADF; use a plain socket object instead.
                        raw = socket.socket(
                            tls.family,
                            tls.type,
                            fileno=tls.detach(),
                        )
                        try:
                            if ending == "corrupt":
                                raw.sendall(b"\x17\x03\x03\x00\x10" + b"x" * 16)
                        finally:
                            raw.close()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        conn = SSL.Connection(SSL.Context(), client_sock)
        try:
            conn.setup_ssl()
            conn.set_connect_state()
            self.assertEqual(conn.connect_ssl(), 1)
            self.assertEqual(conn.read(), b"prefix")
            if ending == "clean":
                self.assertEqual(conn.read(), b"")
            else:
                with self.assertRaises((SSL.SSLError, OSError)):
                    conn.read()
        finally:
            conn.close()
            thread.join(4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])


class CallbackIsolationTests(unittest.TestCase):
    """Verification callbacks must remain local and have collectable owners."""

    def test_store_isolation_and_replacement(self):
        cert = X509.load_cert("tests/x509.pem")
        strict, permissive = X509.X509_Store(), X509.X509_Store()
        reject, allow = mock.Mock(return_value=0), mock.Mock(return_value=1)
        strict.set_verify_cb(reject)
        permissive.set_verify_cb(allow)
        verify = X509.X509_Store_Context()
        verify.init(strict, cert)
        self.assertEqual(verify.verify_cert(), 0)
        self.assertTrue(reject.called)
        allow.assert_not_called()
        strict.set_verify_cb(lambda ok, store: 1)
        verify.init(strict, cert)
        self.assertEqual(verify.verify_cert(), 1)

    def test_callback_cycles_collect(self):
        class Callback:
            def __init__(self, owner):
                self.owner = owner

            def __call__(self, ok, store):
                return ok

        for factory in (SSL.Context, X509.X509_Store):
            owner = factory()
            callback = Callback(owner)
            if isinstance(owner, SSL.Context):
                owner.set_verify(SSL.verify_peer, 9, callback)
            else:
                owner.set_verify_cb(callback)
            owner_ref, callback_ref = weakref.ref(owner), weakref.ref(callback)
            del callback, owner
            gc.collect()
            self.assertIsNone(owner_ref())
            self.assertIsNone(callback_ref())

    def test_store_context_is_invalidated_after_callback(self):
        store = X509.X509_Store()
        saved_contexts = []
        saved_certs = []

        def retain_context(ok, context):
            saved_contexts.append(context)
            cert = context.get_current_cert()
            if cert is not None:
                saved_certs.append(cert)
            return 1

        store.set_verify_cb(retain_context)
        verification = X509.X509_Store_Context()
        verification.init(store, X509.load_cert("tests/x509.pem"))
        self.assertEqual(verification.verify_cert(), 1)
        self.assertTrue(saved_contexts)
        for callback_context in saved_contexts:
            with self.assertRaises(X509.X509Error):
                callback_context.get_error()
        self.assertTrue(saved_certs)
        self.assertIsNotNone(saved_certs[0].get_subject())

    def test_store_context_invalidated_after_failing_callbacks(self):
        # Contexts kept by a rejecting or raising callback are invalidated
        # just like those kept by an accepting one.
        failure = RuntimeError("callback failed")
        for outcome in ("reject", "raise"):
            with self.subTest(outcome=outcome):
                store = X509.X509_Store()
                saved = []

                def keep(ok, context):
                    saved.append(context)
                    if outcome == "raise":
                        raise failure
                    return 0

                store.set_verify_cb(keep)
                verification = X509.X509_Store_Context()
                verification.init(store, X509.load_cert("tests/x509.pem"))
                if outcome == "raise":
                    with self.assertRaises(RuntimeError) as cm:
                        verification.verify_cert()
                    self.assertIs(cm.exception, failure)
                else:
                    self.assertEqual(verification.verify_cert(), 0)
                self.assertTrue(saved)
                for context in saved:
                    with self.assertRaises(X509.X509Error):
                        context.get_current_cert()
                self.assertEqual(m2.err_peek_error(), 0)

    def test_store_context_reinit_and_destruction_order(self):
        def store_with(ca_file):
            store = X509.X509_Store()
            store.add_x509(X509.load_cert(ca_file))
            return store

        # Re-initialising drops the first owners and keeps the new ones.
        context = X509.X509_Store_Context()
        first_store = store_with("tests/crl_data/certs/revoking_ca.pem")
        first_cert = X509.load_cert("tests/x509.pem")
        first_refs = (weakref.ref(first_store), weakref.ref(first_cert))
        context.init(first_store, first_cert)
        self.assertEqual(context.verify_cert(), 0)
        context.init(store_with("tests/ca.pem"), X509.load_cert("tests/x509.pem"))
        del first_store, first_cert
        gc.collect()
        self.assertEqual([ref() for ref in first_refs], [None, None])
        self.assertEqual(context.verify_cert(), 1)

        # A failed verification also keeps its arguments alive.
        context.init(
            store_with("tests/ca.pem"),
            X509.load_cert("tests/crl_data/certs/revoking_ca.pem"),
        )
        gc.collect()
        self.assertEqual(context.verify_cert(), 0)

        # Context released first, then its arguments, and the reverse.
        for context_first in (True, False):
            store = store_with("tests/ca.pem")
            cert = X509.load_cert("tests/x509.pem")
            context = X509.X509_Store_Context()
            context.init(store, cert)
            self.assertEqual(context.verify_cert(), 1)
            if context_first:
                del context
                gc.collect()
                self.assertEqual(cert.verify(cert.get_pubkey()), 0)
                del store, cert
            else:
                del store, cert
                gc.collect()
                self.assertEqual(context.get1_chain()[0].get_subject().CN, "X509")
                del context
            gc.collect()
        self.assertEqual(m2.err_peek_error(), 0)

    def test_borrowed_store_policy_lives_with_context(self):
        ctx = SSL.Context()
        callback = mock.Mock(return_value=0)
        ctx.get_cert_store().set_verify_cb(callback)
        gc.collect()
        verify = X509.X509_Store_Context()
        verify.init(ctx.get_cert_store(), X509.load_cert("tests/x509.pem"))
        self.assertEqual(verify.verify_cert(), 0)
        self.assertTrue(callback.called)

    def test_reentrant_replacement(self):
        store = X509.X509_Store()

        def replace(ok, context):
            store.set_verify_cb(lambda ok, context: 1)
            return 0

        store.set_verify_cb(replace)
        context = X509.X509_Store_Context()
        context.init(store, X509.load_cert("tests/x509.pem"))
        self.assertEqual(context.verify_cert(), 0)
        context.init(store, X509.load_cert("tests/x509.pem"))
        self.assertEqual(context.verify_cert(), 1)

    def test_raw_callback_released_on_reset(self):
        ctx = SSL.Context()
        callback = mock.Mock(return_value=1)
        callback_ref = weakref.ref(callback)
        m2.ssl_ctx_set_verify(ctx.ctx, SSL.verify_peer, callback)
        del callback
        gc.collect()
        self.assertIsNotNone(callback_ref())
        m2.ssl_ctx_set_verify_default(ctx.ctx, SSL.verify_peer)
        gc.collect()
        self.assertIsNone(callback_ref())

    def test_concurrent_stores(self):
        barrier = threading.Barrier(2, timeout=3)
        errors = []

        def verify(expected):
            try:
                store = X509.X509_Store()
                for _ in range(5):
                    store.set_verify_cb(lambda ok, context: expected)
                    barrier.wait()
                    context = X509.X509_Store_Context()
                    context.init(store, X509.load_cert("tests/x509.pem"))
                    self.assertEqual(context.verify_cert(), expected)
                    barrier.wait()
            except BaseException as exc:
                errors.append(exc)
                barrier.abort()

        threads = [
            threading.Thread(target=verify, args=(value,), daemon=True)
            for value in (0, 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])

    def test_invalid_callback_results_fail_closed(self):
        for invalid in (None, "yes", -1, 2):
            store = X509.X509_Store()
            store.set_verify_cb(lambda ok, context: invalid)
            verification = X509.X509_Store_Context()
            verification.init(store, X509.load_cert("tests/x509.pem"))
            error = (
                TypeError if invalid is None or isinstance(invalid, str) else ValueError
            )
            with self.assertRaises(error):
                verification.verify_cert()

            ctx = SSL.Context()
            ctx.set_verify(SSL.verify_peer, 9, lambda ok, context: invalid)
            try:
                with self.assertRaises(error):
                    self._handshake(ctx)
            finally:
                ctx.close()

    def test_callback_exceptions_keep_identity(self):
        for operation in ("connect", "read", "read_nbio", "write", "write_nbio"):
            ctx = SSL.Context()
            original = KeyError("verification callback failed")
            calls = []

            def callback(ok, context):
                calls.append(ok)
                raise original

            store = X509.X509_Store()
            store.set_verify_cb(callback)
            verification = X509.X509_Store_Context()
            verification.init(store, X509.load_cert("tests/x509.pem"))
            with self.assertRaises(KeyError) as cm:
                verification.verify_cert()
            self.assertIs(cm.exception, original)
            self.assertEqual(len(calls), 1)
            self.assertEqual(m2.err_peek_error(), 0)
            calls[:] = []
            ctx.set_verify(SSL.verify_peer, 9, callback)
            try:
                with self.subTest(operation=operation):
                    with self.assertRaises(KeyError) as cm:
                        self._handshake(ctx, operation)
                    self.assertIs(cm.exception, original)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(m2.err_peek_error(), 0)
            finally:
                ctx.close()

    def test_server_callback_exception_keeps_identity(self):
        server_sock, client_sock = socket.socketpair()
        server_sock.settimeout(3)
        client_sock.settimeout(3)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        client_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        client_ctx.load_cert_chain("tests/server.pem")
        ctx = SSL.Context()
        ctx.load_cert_chain("tests/server.pem")
        original = KeyError("server verification callback failed")
        calls = []

        def callback(ok, context):
            calls.append(ok)
            raise original

        ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9, callback)

        def client():
            try:
                with client_ctx.wrap_socket(client_sock, server_hostname="localhost"):
                    pass
            except (ssl.SSLError, OSError):
                client_sock.close()

        thread = threading.Thread(target=client, daemon=True)
        thread.start()
        conn = SSL.Connection(ctx, server_sock)
        try:
            conn.setup_ssl()
            conn.set_accept_state()
            with self.assertRaises(KeyError) as cm:
                conn.accept_ssl()
            self.assertIs(cm.exception, original)
            self.assertEqual(len(calls), 1)
            self.assertEqual(m2.err_peek_error(), 0)
        finally:
            conn.close()
            ctx.close()
            thread.join(4)
            self.assertFalse(thread.is_alive())

    def test_tls_context_isolation(self):
        strict, permissive = SSL.Context(), SSL.Context()
        reject, allow = mock.Mock(return_value=0), mock.Mock(return_value=1)
        strict.set_verify(SSL.verify_peer, 9, reject)
        permissive.set_verify(SSL.verify_peer, 9, allow)
        self.assertFalse(self._handshake(strict))
        self.assertTrue(reject.called)
        allow.assert_not_called()
        self.assertTrue(self._handshake(permissive))
        self.assertTrue(allow.called)

    def _handshake(self, ctx, operation="connect"):
        server_sock, client_sock = socket.socketpair()
        server_sock.settimeout(3)
        client_sock.settimeout(3)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        server_ctx.load_cert_chain("tests/x509.pem")

        def serve():
            try:
                with server_ctx.wrap_socket(server_sock, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                server_sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        conn = SSL.Connection(ctx, client_sock)
        try:
            conn.setup_ssl()
            conn.set_connect_state()
            try:
                if operation == "connect":
                    return conn.connect_ssl() == 1
                calls = {
                    "read": lambda: conn.read(64),
                    "read_nbio": lambda: m2.ssl_read_nbio(conn.ssl, 64),
                    "write": lambda: conn.write(b"probe"),
                    "write_nbio": lambda: m2.ssl_write_nbio(conn.ssl, b"probe"),
                }
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    result = calls[operation]()
                    if result is not None and result != -1:
                        return True
                    time.sleep(0.01)
                self.fail("implicit TLS handshake did not finish")
            except SSL.SSLError:
                return False
        finally:
            conn.close()
            thread.join(4)
            self.assertFalse(thread.is_alive())


def _verifying_context(cafile=None):
    ctx = SSL.Context()
    ctx.set_verify(SSL.verify_peer | SSL.verify_fail_if_no_peer_cert, 9)
    if cafile is not None:
        ctx.load_verify_locations(cafile)
    return ctx


class OpenerPolicyTests(unittest.TestCase):
    """Explicit HTTPS handlers must not be shadowed or lose a context."""

    @staticmethod
    def https_handlers(opener):
        return [
            h
            for h in opener.handlers
            if isinstance(h, (m2urllib2.HTTPSHandler, urllib.request.HTTPSHandler))
        ]

    def test_context_only(self):
        context = SSL.Context()
        handlers = self.https_handlers(m2urllib2.build_opener(context))
        self.assertEqual(len(handlers), 1)
        self.assertIs(handlers[0].ctx, context)

    def test_context_with_handler_class(self):
        class Handler(m2urllib2.HTTPSHandler):
            pass

        context = _verifying_context()
        for klass in (m2urllib2.HTTPSHandler, Handler):
            handlers = self.https_handlers(m2urllib2.build_opener(context, klass))
            self.assertEqual(len(handlers), 1)
            self.assertIsInstance(handlers[0], klass)
            self.assertIs(handlers[0].ctx, context)
            self.assertEqual(handlers[0].ctx.get_verify_mode() & SSL.verify_peer, 1)

    def test_handler_class_must_accept_context(self):
        context = SSL.Context()

        class NoContext(m2urllib2.HTTPSHandler):
            def __init__(self):
                m2urllib2.HTTPSHandler.__init__(self)

        class IgnoresContext(m2urllib2.HTTPSHandler):
            def __init__(self, ssl_context=None):
                m2urllib2.HTTPSHandler.__init__(self)

        with self.assertRaises(TypeError) as cm:
            m2urllib2.build_opener(context, NoContext)
        message = str(cm.exception)
        self.assertIn("NoContext(ssl_context=ssl_context)", message)
        self.assertIn("unexpected keyword argument", message)
        self.assertIn("pass the instance with ssl_context=None", message)
        self.assertIsInstance(cm.exception.__cause__, TypeError)
        with self.assertRaises(ValueError) as cm:
            m2urllib2.build_opener(context, IgnoresContext)
        message = str(cm.exception)
        self.assertIn("IgnoresContext(ssl_context=ssl_context) did not use", message)
        self.assertIn("pass the instance with ssl_context=None", message)

    def test_context_conflicts_rejected(self):
        context = SSL.Context()
        for supplied, expected in (
            (
                m2urllib2.HTTPSHandler(SSL.Context()),
                "an instance of M2Crypto.m2urllib2.HTTPSHandler, which "
                "already has its own SSL context",
            ),
            (
                m2urllib2.HTTPSHandler(context),
                "an instance of M2Crypto.m2urllib2.HTTPSHandler, which "
                "already has its own SSL context",
            ),
            (
                urllib.request.HTTPSHandler,
                "the class urllib.request.HTTPSHandler. That handler uses "
                "Python's ssl module",
            ),
            (
                urllib.request.HTTPSHandler(),
                "an instance of urllib.request.HTTPSHandler. That handler "
                "uses Python's ssl module",
            ),
        ):
            with self.subTest(supplied=supplied):
                with self.assertRaises(ValueError) as cm:
                    m2urllib2.build_opener(context, supplied)
                message = str(cm.exception)
                self.assertIn("given both ssl_context and " + expected, message)
                self.assertIn("ssl_context=None", message)

    def test_multiple_https_handlers_rejected(self):
        for ssl_context in (None, SSL.Context()):
            with self.assertRaisesRegex(ValueError, "given 2 HTTPS handlers"):
                m2urllib2.build_opener(
                    ssl_context, m2urllib2.HTTPSHandler, m2urllib2.HTTPSHandler
                )
        with self.assertRaises(ValueError) as cm:
            m2urllib2.build_opener(
                None,
                m2urllib2.HTTPSHandler(SSL.Context()),
                urllib.request.HTTPSHandler(),
            )
        self.assertIn(
            "(an instance of M2Crypto.m2urllib2.HTTPSHandler; an instance "
            "of urllib.request.HTTPSHandler)",
            str(cm.exception),
        )
        self.assertIn("Pass exactly one HTTPS handler", str(cm.exception))

    def test_explicit_handlers_without_context(self):
        class Handler(m2urllib2.HTTPSHandler):
            pass

        context = SSL.Context()
        instance = m2urllib2.HTTPSHandler(context)
        stdlib_instance = urllib.request.HTTPSHandler()
        for supplied in (
            Handler,
            instance,
            urllib.request.HTTPSHandler,
            stdlib_instance,
        ):
            handlers = self.https_handlers(m2urllib2.build_opener(None, supplied))
            self.assertEqual(len(handlers), 1)
            if isinstance(supplied, type):
                self.assertIsInstance(handlers[0], supplied)
            else:
                self.assertIs(handlers[0], supplied)
        opener = m2urllib2.build_opener(None, instance)
        self.assertIs(self.https_handlers(opener)[0].ctx, context)

    def test_repeated_default_handler_subclasses(self):
        # urllib.request.build_opener() accepts these; a list-based skip
        # used to remove ProxyHandler twice and raise ValueError.
        proxies = {"http": "http://127.0.0.1:9"}
        opener = m2urllib2.build_opener(
            None,
            urllib.request.ProxyHandler(proxies),
            urllib.request.ProxyHandler(proxies),
        )
        proxies = [
            h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)
        ]
        self.assertEqual(len(proxies), 2)

    def test_non_context_rejected(self):
        with self.assertRaisesRegex(
            TypeError, "must be an M2Crypto.SSL.Context or None, not object"
        ):
            m2urllib2.build_opener(object())


class OpenerVerificationTests(unittest.TestCase):
    """Every verifying handler form must verify on the wire."""

    def setUp(self):
        class Handler(m2urllib2.HTTPSHandler):
            pass

        self.Handler = Handler

    def forms(self, ctx):
        no_proxy = urllib.request.ProxyHandler({})
        return (
            ("context", lambda: m2urllib2.build_opener(ctx, no_proxy)),
            (
                "instance",
                lambda: m2urllib2.build_opener(
                    None, no_proxy, m2urllib2.HTTPSHandler(ctx)
                ),
            ),
            (
                "context+class",
                lambda: m2urllib2.build_opener(ctx, no_proxy, m2urllib2.HTTPSHandler),
            ),
            (
                "context+subclass",
                lambda: m2urllib2.build_opener(ctx, no_proxy, self.Handler),
            ),
            (
                "subclass instance",
                lambda: m2urllib2.build_opener(None, no_proxy, self.Handler(ctx)),
            ),
        )

    def fetch(self, build, host="localhost"):
        with loopback.HTTPSServer(timeout=3) as server:
            url = "https://%s:%d/" % (host, server.port)
            try:
                response = build().open(url, timeout=5)
                try:
                    return response.read(), server
                finally:
                    response.close()
            except (
                urllib.error.URLError,
                SSL.SSLError,
                SSL.Checker.SSLVerificationError,
            ) as err:
                return err, server

    def test_trusted_peer_accepted(self):
        for name, build in self.forms(_verifying_context(loopback.CA_CERT)):
            with self.subTest(form=name):
                result, server = self.fetch(build)
                self.assertEqual(result, b"loopback-body")
                self.assertEqual(len(server.requests), 1)

    def test_untrusted_peer_rejected(self):
        # The context verifies peers but trusts no CA.
        for name, build in self.forms(_verifying_context()):
            with self.subTest(form=name):
                result, server = self.fetch(build)
                self.assertIsInstance(result, Exception)
                self.assertEqual(server.requests, [])

    def test_wrong_host_rejected(self):
        # Trusted chain, but the certificate names localhost, not 127.0.0.1.
        for name, build in self.forms(_verifying_context(loopback.CA_CERT)):
            with self.subTest(form=name):
                result, server = self.fetch(build, host="127.0.0.1")
                self.assertIsInstance(result, Exception)
                self.assertEqual(server.requests, [])
