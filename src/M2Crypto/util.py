"""
M2Crypto utility routines.

NOTHING IN THIS MODULE IS GUARANTEED TO BE STABLE, USED ONLY FOR
INTERNAL PURPOSES OF M2CRYPTO.

Copyright (c) 1999-2004 Ng Pheng Siong. All rights reserved.

Portions created by Open Source Applications Foundation (OSAF) are
Copyright (C) 2004 OSAF. All Rights Reserved.
"""

import binascii
import logging
import platform
import struct
import sys
import struct
import unittest
import warnings

from M2Crypto import m2
from typing import (
    Any,
    Callable,
    Optional,
    TextIO,
    Tuple,
    Union,
)

# see https://github.com/python/typeshed/issues/222
AddrType = Union[Tuple[str, int], str]
# COMPATIBILITY: Literal is only Python 3.8+
# ModeStr = Literal['r', 'w', 'rw', 'rb', 'wb', 'rwb']
ModeStr = str

log = logging.getLogger("util")


class KeyTruncationWarning(UserWarning):
    """A cipher key or IV is longer than the cipher uses.

    OpenSSL reads only the cipher's key and IV lengths from the buffers,
    so the extra bytes are ignored. This is kept for compatibility, but
    it usually means the wrong cipher or a wrongly derived key.
    """


def warn_if_truncated(
    cipher: Any, key: Optional[bytes], iv: Optional[bytes], stacklevel: int = 3
) -> None:
    """Warn if key or iv is longer than the bytes cipher will use."""
    for what, value, used in (
        ("key", key, m2.cipher_key_length(cipher)),
        ("IV", iv, m2.cipher_iv_length(cipher)),
    ):
        if value is not None and len(value) > used:
            warnings.warn(
                "%s is %d bytes but the cipher uses only the first %d; "
                "the rest is ignored" % (what, len(value), used),
                KeyTruncationWarning,
                stacklevel=stacklevel,
            )


class UtilError(Exception):
    pass


m2.util_init(UtilError)


def expectedFailureIf(condition: bool) -> Callable:
    """The test is marked as an expectedFailure if the condition is satisfied."""

    def wrapper(func):
        if condition:
            return unittest.expectedFailure(func)
        else:
            return func

    return wrapper


def pkcs5_pad(data: str, blklen: int = 8) -> str:
    pad = 8 - (len(data) % 8)
    return data + chr(pad) * pad


def pkcs7_pad(data: str, blklen: int) -> str:
    if blklen > 255:
        raise ValueError("illegal block size")
    pad = blklen - (len(data) % blklen)
    return data + chr(pad) * pad


def bin_to_hex(b: bytes) -> str:
    return binascii.b2a_base64(b)[:-1].decode()


def octx_to_num(x: bytes) -> int:
    return int(binascii.hexlify(x), 16)


def genparam_callback(p: int, n: int) -> int:
    ch = [".", "+", "*", "\n"]
    sys.stdout.write(ch[p])
    sys.stdout.flush()
    return 1


def quiet_genparam_callback(p: int, n: int) -> int:
    return 1


def passphrase_callback(
    v: bool,
    prompt1: str = "Enter passphrase:",
    prompt2: str = "Verify passphrase:",
) -> Optional[bytes]:
    from getpass import getpass

    while 1:
        try:
            p1 = getpass(prompt1)
            if v:
                p2 = getpass(prompt2)
                if p1 == p2:
                    break
            else:
                break
        except KeyboardInterrupt:
            return None
    return bytes(p1, "utf-8")


def no_passphrase_callback(*args) -> bytes:
    return b""
