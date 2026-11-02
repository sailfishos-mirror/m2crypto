"""M2Crypto wrapper for OpenSSL S/MIME API.

Copyright (c) 1999-2003 Ng Pheng Siong. All rights reserved."""

from M2Crypto import BIO, EVP, Err, X509, m2, util, types as C
from typing import Callable, Optional, Tuple, Union  # noqa

PKCS7_TEXT: int = m2.PKCS7_TEXT
PKCS7_NOCERTS: int = m2.PKCS7_NOCERTS
PKCS7_NOSIGS: int = m2.PKCS7_NOSIGS
PKCS7_NOCHAIN: int = m2.PKCS7_NOCHAIN
PKCS7_NOINTERN: int = m2.PKCS7_NOINTERN
PKCS7_NOVERIFY: int = m2.PKCS7_NOVERIFY
PKCS7_DETACHED: int = m2.PKCS7_DETACHED
PKCS7_BINARY: int = m2.PKCS7_BINARY
PKCS7_NOATTR: int = m2.PKCS7_NOATTR
PKCS7_SIGNED: int = m2.PKCS7_SIGNED
PKCS7_ENVELOPED: int = m2.PKCS7_ENVELOPED
PKCS7_SIGNED_ENVELOPED: int = m2.PKCS7_SIGNED_ENVELOPED  # Deprecated
PKCS7_DATA: int = m2.PKCS7_DATA


class PKCS7_Error(Exception):
    pass


m2.pkcs7_init(PKCS7_Error)


class PKCS7(object):

    def __init__(self, pkcs7: Optional[C.PKCS7] = None, _pyfree: int = 0) -> None:
        """PKCS7 object.

        :param pkcs7: binary representation of
               the OpenSSL type PKCS7
        """
        if pkcs7 is not None:
            self.pkcs7 = pkcs7
            self._pyfree = _pyfree
        else:
            self.pkcs7 = m2.pkcs7_new()
            self._pyfree = 1

    @staticmethod
    def _m2_pkcs7_free(p7: C.PKCS7) -> None:
        m2.pkcs7_free(p7)

    def __del__(self) -> None:
        if getattr(self, "_pyfree", 0):
            self._m2_pkcs7_free(self.pkcs7)

    def _ptr(self):
        return self.pkcs7

    def type(self, text_name: int = 0) -> Union[int, str]:
        if text_name:
            return m2.pkcs7_type_sn(self.pkcs7)
        else:
            return m2.pkcs7_type_nid(self.pkcs7)

    def write(self, bio: BIO.BIO) -> int:
        return m2.pkcs7_write_bio(self.pkcs7, bio._ptr())

    def write_der(self, bio: BIO.BIO) -> int:
        return m2.pkcs7_write_bio_der(self.pkcs7, bio._ptr())

    def get0_signers(self, certs: X509.X509_Stack, flags: int = 0) -> X509.X509_Stack:
        """
        Get the certificates of the signers.

        :return: Reference counted (i.e. safe to use even after the PKCS7
                 object or certs go away) stack of signer certificates
                 as X509_Stack.
        """
        return X509.X509_Stack(
            m2.pkcs7_get0_signers(self.pkcs7, certs.stack, flags), 1, 1
        )


def load_pkcs7(p7file: Union[str, bytes]) -> PKCS7:
    with BIO.openfile(p7file, "r") as bio:
        p7_ptr = m2.pkcs7_read_bio(bio.bio)

    return PKCS7(p7_ptr, 1)


def load_pkcs7_der(p7file: Union[str, bytes]) -> PKCS7:
    with BIO.openfile(p7file, "rb") as bio:
        p7_ptr = m2.pkcs7_read_bio_der(bio.bio)

    return PKCS7(p7_ptr, 1)


def load_pkcs7_bio(p7_bio: BIO.BIO) -> PKCS7:
    p7_ptr = m2.pkcs7_read_bio(p7_bio._ptr())
    return PKCS7(p7_ptr, 1)


def load_pkcs7_bio_der(p7_bio: BIO.BIO) -> PKCS7:
    p7_ptr = m2.pkcs7_read_bio_der(p7_bio._ptr())
    return PKCS7(p7_ptr, 1)


def smime_load_pkcs7(p7file: Union[str, bytes]) -> Tuple[PKCS7, Optional[BIO.BIO]]:
    filename = p7file.decode() if isinstance(p7file, bytes) else p7file
    bio = m2.bio_new_file(filename, "r")

    try:
        p7_ptr, bio_ptr = m2.smime_read_pkcs7(bio)
    finally:
        m2.bio_free(bio)

    if bio_ptr is None:
        return PKCS7(p7_ptr, 1), None
    else:
        return PKCS7(p7_ptr, 1), BIO.BIO(bio_ptr, 1)


def smime_load_pkcs7_bio(p7_bio: BIO.BIO) -> Tuple[PKCS7, Optional[BIO.BIO]]:
    p7_ptr, bio_ptr = m2.smime_read_pkcs7(p7_bio._ptr())
    if p7_ptr is None:
        raise SMIME_Error(Err.get_error())
    if bio_ptr is None:
        return PKCS7(p7_ptr, 1), None
    else:
        return PKCS7(p7_ptr, 1), BIO.BIO(bio_ptr, 1)


def create_degenerate(cert_stack: X509.X509_Stack, bio: BIO.BIO) -> int:
    """Create a degenerate PKCS7 object containing only certificates.

    Creates a certificate-only message (.p7c format) as defined in RFC 2311
    Section 3.6. This is used for distributing certificates without any
    signed content.

    :param cert_stack: Stack of certificates to include
    :param bio: Output BIO to write degenerate PKCS7 to
    :return: 1 on success, 0 on failure
    :raises SMIME_Error: If creation fails
    """
    if not isinstance(cert_stack, X509.X509_Stack):
        raise SMIME_Error("cert_stack must be an X509.X509_Stack")
    if not isinstance(bio, BIO.BIO):
        raise SMIME_Error("bio must be a BIO.BIO")

    if len(cert_stack) == 0:
        raise SMIME_Error("cert_stack cannot be empty")

    ret = m2.pkcs7_create_degenerate(cert_stack._ptr(), bio._ptr())
    if ret != 1:
        raise SMIME_Error(Err.get_error())
    return ret


def save_degenerate(cert_stack: X509.X509_Stack, filename: Union[str, bytes]) -> int:
    """Save certificates as a degenerate PKCS7 file (.p7c).

    :param cert_stack: Stack of certificates to save
    :param filename: Output filename (should have .p7c extension)
    :return: 1 on success, 0 on failure
    """
    if isinstance(filename, bytes):
        filename = filename.decode("utf-8")

    with BIO.openfile(filename, "wb") as bio:
        return create_degenerate(cert_stack, bio)


def load_certificates(filename: Union[str, bytes]) -> X509.X509_Stack:
    """Load certificates from a degenerate PKCS7 file (.p7c).

    :param filename: Path to .p7c file
    :return: Stack of certificates
    :raises SMIME_Error: If loading fails
    """
    if isinstance(filename, bytes):
        filename = filename.decode("utf-8")

    # Load as regular PKCS7 and extract certificates
    p7 = load_pkcs7_der(filename)
    if p7.type() != PKCS7_SIGNED:
        raise SMIME_Error("Not a degenerate PKCS7 (certs-only) file")

    # Extract a deep copy of the certificate stack
    certs_ptr = m2.pkcs7_get_certs_sk(p7._ptr())
    if certs_ptr is None:
        return X509.X509_Stack()

    # The returned stack is a deep copy, so Python should own it and free it.
    return X509.X509_Stack(certs_ptr, 1, _pyfree_x509=1)


class Cipher(object):
    """Object interface to EVP_CIPHER without all the frills of
    M2Crypto.EVP.Cipher.
    """

    def __init__(self, algo: str) -> None:
        cipher = getattr(m2, algo, None)
        if cipher is None:
            raise ValueError("unknown cipher", algo)
        self.cipher = cipher()

    def _ptr(self):
        return self.cipher


class SMIME_Error(Exception):
    pass


m2.smime_init(SMIME_Error)


# FIXME class has no __init__ method
class SMIME(object):
    def load_key(
        self,
        keyfile: Union[str, bytes],
        certfile: Union[str, bytes, None] = None,
        callback: Callable = util.passphrase_callback,
    ) -> None:
        if certfile is None:
            certfile = keyfile
        self.pkey = EVP.load_key(keyfile, callback)
        self.x509 = X509.load_cert(certfile)

    def load_key_bio(
        self,
        keybio: BIO.BIO,
        certbio: Optional[BIO.BIO] = None,
        callback: Callable = util.passphrase_callback,
    ) -> None:
        if certbio is None:
            certbio = keybio
        self.pkey = EVP.load_key_bio(keybio, callback)
        self.x509 = X509.load_cert_bio(certbio)

    def set_x509_stack(self, stack: X509.X509_Stack) -> None:
        assert isinstance(stack, X509.X509_Stack)
        self.x509_stack = stack

    def set_x509_store(self, store: X509.X509_Store) -> None:
        assert isinstance(store, X509.X509_Store)
        self.x509_store = store

    def set_cipher(self, cipher: Cipher) -> None:
        assert isinstance(cipher, Cipher)
        self.cipher = cipher

    def unset_key(self) -> None:
        del self.pkey
        del self.x509

    def unset_x509_stack(self) -> None:
        del self.x509_stack

    def unset_x509_store(self) -> None:
        del self.x509_store

    def unset_cipher(self) -> None:
        del self.cipher

    def encrypt(self, data_bio: BIO.BIO, flags: int = 0) -> PKCS7:
        if not hasattr(self, "cipher"):
            raise SMIME_Error("no cipher: use set_cipher()")
        if not hasattr(self, "x509_stack"):
            raise SMIME_Error("no recipient certs: use set_x509_stack()")

        pkcs7 = m2.pkcs7_encrypt(
            self.x509_stack._ptr(),
            data_bio._ptr(),
            self.cipher._ptr(),
            flags,
        )

        return PKCS7(pkcs7, 1)

    def decrypt(self, pkcs7: PKCS7, flags: int = 0) -> Optional[bytes]:
        if not hasattr(self, "pkey"):
            raise SMIME_Error("no private key: use load_key()")
        if not hasattr(self, "x509"):
            raise SMIME_Error("no certificate: load_key() used incorrectly?")
        blob = m2.pkcs7_decrypt(pkcs7._ptr(), self.pkey._ptr(), self.x509._ptr(), flags)
        return blob

    def sign(
        self,
        data_bio: BIO.BIO,
        flags: int = PKCS7_DETACHED,
        algo: str = "sha256",
    ) -> PKCS7:
        if not hasattr(self, "pkey"):
            raise SMIME_Error("no private key: use load_key()")

        hash = getattr(m2, algo, None)

        if hash is None:
            raise SMIME_Error("no such hash algorithm %s" % algo)

        if hasattr(self, "x509_stack"):
            pkcs7 = m2.pkcs7_sign1(
                self.x509._ptr(),
                self.pkey._ptr(),
                self.x509_stack._ptr(),
                data_bio._ptr(),
                hash(),
                flags,
            )
            return PKCS7(pkcs7, 1)
        else:
            pkcs7 = m2.pkcs7_sign0(
                self.x509._ptr(),
                self.pkey._ptr(),
                data_bio._ptr(),
                hash(),
                flags,
            )
            return PKCS7(pkcs7, 1)

    def verify(
        self,
        pkcs7: PKCS7,
        data_bio: Optional[BIO.BIO] = None,
        flags: int = 0,
    ) -> Optional[bytes]:
        if not hasattr(self, "x509_stack"):
            raise SMIME_Error("no signer certs: use set_x509_stack()")
        if not hasattr(self, "x509_store"):
            raise SMIME_Error("no x509 cert store: use set_x509_store()")
        assert isinstance(pkcs7, PKCS7), "pkcs7 not an instance of PKCS7"
        p7 = pkcs7._ptr()
        if data_bio is None:
            blob = m2.pkcs7_verify0(
                p7,
                self.x509_stack._ptr(),
                self.x509_store._ptr(),
                flags,
            )
        else:
            blob = m2.pkcs7_verify1(
                p7,
                self.x509_stack._ptr(),
                self.x509_store._ptr(),
                data_bio._ptr(),
                flags,
            )
        return blob

    def write(
        self,
        out_bio: BIO.BIO,
        pkcs7: PKCS7,
        data_bio: Optional[BIO.BIO] = None,
        flags: int = PKCS7_DETACHED,
    ) -> int:
        if data_bio is None:
            return m2.smime_write_pkcs7(out_bio._ptr(), pkcs7._ptr(), flags)
        else:
            return m2.smime_write_pkcs7_multi(
                out_bio._ptr(), pkcs7._ptr(), data_bio._ptr(), flags
            )


def text_crlf(text: bytes) -> bytes:
    bio_in = BIO.MemoryBuffer(text)
    bio_out = BIO.MemoryBuffer()
    if m2.smime_crlf_copy(bio_in._ptr(), bio_out._ptr()):
        return bio_out.read()
    else:
        raise SMIME_Error(Err.get_error())


def text_crlf_bio(bio_in: BIO.BIO) -> BIO.BIO:
    bio_out = BIO.MemoryBuffer()
    if m2.smime_crlf_copy(bio_in._ptr(), bio_out._ptr()):
        return bio_out
    else:
        raise SMIME_Error(Err.get_error())
