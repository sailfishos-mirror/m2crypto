"""M2Crypto wrapper for OpenSSL DH API.

Copyright (c) 1999-2003 Ng Pheng Siong. All rights reserved."""

from M2Crypto import BIO, Err, m2, types as C
from M2Crypto.util import genparam_callback
from typing import Callable, Optional, Union  # noqa


class DHError(Exception):
    pass


#: Default limit for DH.check_params(): the largest modulus OpenSSL
#: accepts for DH key generation and derivation, from the headers
#: M2Crypto was built against (10000 unless OpenSSL was built with
#: another OPENSSL_DH_MAX_MODULUS_BITS).
CHECK_MAX_BITS = m2.OPENSSL_DH_MAX_MODULUS_BITS


m2.dh_init(DHError)


class DH(object):
    """Object interface to the Diffie-Hellman key exchange protocol."""

    def __init__(self, dh: C.DH, _pyfree: int = 0) -> None:
        m2.dh_type_check(dh)
        self.dh = dh
        self._pyfree = _pyfree

    @staticmethod
    def m2_dh_free(dh: C.DH) -> None:
        m2.dh_free(dh)

    def __del__(self) -> None:
        if getattr(self, "_pyfree", 0):
            self.m2_dh_free(self.dh)

    def __len__(self) -> int:
        return int(m2.dh_size(self.dh))

    def __getattr__(self, name: str) -> bytes:
        if name in ("p", "g", "pub", "priv"):
            method = getattr(m2, "dh_get_%s" % (name,))
            return method(self.dh)
        else:
            raise AttributeError

    def __setattr__(self, name: str, value: bytes) -> None:
        if name in ("p", "g"):
            raise DHError("set (p, g) via set_params()")
        elif name in ("pub", "priv"):
            raise DHError("generate (pub, priv) via gen_key()")
        else:
            self.__dict__[name] = value

    def _ptr(self):
        return self.dh

    def check_params(self, max_bits: Optional[int] = CHECK_MAX_BITS) -> int:
        """Validate the parameters with OpenSSL's DH_check().

        :return: 0 if the parameters are valid, otherwise a combination
                 of the ``m2.dh_check_*`` flags.

        :param max_bits: largest modulus to check. Larger parameters
                         raise DHError before any work is done. The
                         default is CHECK_MAX_BITS, which is
                         m2.OPENSSL_DH_MAX_MODULUS_BITS (normally
                         10000): the largest modulus OpenSSL accepts
                         for key generation and derivation. Pass a
                         larger value, or None for no M2Crypto limit,
                         only for trusted input.

        :raises DHError: if the parameters are unset, the modulus is
                         larger than ``max_bits``, or OpenSSL fails.

        For parameters that are not a known named group, DH_check() tests
        the primality of p (and q), which costs roughly the cube of the
        modulus size: about 0.3 s for 2048 bits, 4 s for 4096 bits, 37 s
        for 8192 bits and over ten minutes for 23000 bits on one current
        core. Other Python threads keep running, but the call cannot be
        interrupted. For untrusted parameters set a limit no larger than
        you need, prefer named groups (checked instantly), or run the
        check in a separate process with a timeout. OpenSSL itself
        refuses moduli above 32768 bits.
        """
        if max_bits is not None:
            if isinstance(max_bits, bool) or not isinstance(max_bits, int):
                raise TypeError("max_bits must be an int or None")
            if max_bits < 1:
                raise ValueError("max_bits must be positive")
            try:
                p = m2.dh_get_p(self.dh)
            except DHError:
                p = None  # dh_check() reports the unset parameters
            if p is not None:
                bits = int.from_bytes(p[4:], "big").bit_length()
                if bits > max_bits:
                    raise DHError(
                        "DH modulus has %d bits, more than max_bits=%d; "
                        "checking it can take minutes or longer" % (bits, max_bits)
                    )
        return m2.dh_check(self.dh)

    def gen_key(self) -> None:
        """Generate a key; an existing private exponent may be reused.

        For key rotation, create a new DH object from trusted parameters.
        Calling gen_key() again is not a guarantee of a fresh private key.
        """
        if m2.dh_generate_key(self.dh) != 1:
            raise DHError(Err.get_error() or "Failed to generate DH key")

    def compute_key(self, pubkey: bytes) -> bytes:
        """Derive after validating the peer range and subgroup.

        Groups without an explicit subgroup order must use a safe prime.
        Parameter validity alone does not establish trust in their source.
        """
        return m2.dh_compute_key(self.dh, pubkey)

    def print_params(self, bio: BIO.BIO) -> int:
        return m2.dhparams_print(bio._ptr(), self.dh)


def gen_params(
    plen: int,
    g: int,
    callback: Callable = genparam_callback,
) -> DH:
    dh_parms = m2.dh_generate_parameters(plen, g, callback)
    dh_obj = DH(dh_parms, 1)
    return dh_obj


def load_params(file: Union[str, bytes]) -> DH:
    with BIO.openfile(file) as bio:
        return load_params_bio(bio)


def load_params_bio(bio: BIO.BIO) -> DH:
    dh_ptr = m2.dh_read_parameters(bio._ptr())
    if dh_ptr is None:
        raise DHError(Err.get_error() or "Failed to load DH parameters.")
    return DH(dh_ptr, 1)


def set_params(p: bytes, g: bytes) -> DH:
    dh = m2.dh_new()
    try:
        m2.dh_set_pg(dh, p, g)
    except BaseException:
        m2.dh_free(dh)
        raise
    return DH(dh, 1)


# def free_params(cptr):
#    m2.dh_free(cptr)


DH_GENERATOR_2 = m2.DH_GENERATOR_2
DH_GENERATOR_5 = m2.DH_GENERATOR_5
