"""M2Crypto wrapper for OpenSSL BIO API.

Copyright (c) 1999-2004 Ng Pheng Siong. All rights reserved."""

import io
import logging
import os
from typing import Callable, IO, Iterable, Optional, Union, TYPE_CHECKING

from M2Crypto import m2, util, types as C

if TYPE_CHECKING:
    import M2Crypto.SSL as SSL

log = logging.getLogger("BIO")


class BIOError(ValueError):
    pass


m2.bio_init(BIOError)


class BIO(object):
    """Abstract object interface to the BIO API."""

    def __init__(
        self,
        bio: Optional[C.BIO] = None,
        _pyfree: int = 0,
        _close_cb: Optional[Callable] = None,
    ) -> None:
        self.bio = bio
        # Whether this Python wrapper owns the native BIO pointer. A value of
        # 1 makes __del__() call m2.bio_free() for self.bio; a value of 0
        # means that another object owns the pointer. In the latter case the
        # wrapper must not free it.
        self._pyfree = _pyfree
        self._close_cb = _close_cb
        self.closed = 0
        self.write_closed = 0

    def __del__(self):
        self._free()

    def _free(self) -> None:
        bio = getattr(self, "bio", None)
        if getattr(self, "_pyfree", 0) and bio:
            # BIO_free() does not unlink the BIO from its chain. Detach it
            # first, so that a filter BIO pushed on top of it (IOBuffer,
            # CipherStream) is not left with a dangling next_bio when it
            # is popped and freed later.
            m2.bio_pop(bio)
            m2.bio_free(bio)
            self.bio = None

    def _ptr(self):
        return self.bio

    # Deprecated.
    bio_ptr = _ptr

    def fileno(self) -> int:
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_get_fd(self.bio)

    def readable(self) -> bool:
        return not self.closed

    def read(self, size: Optional[int] = None) -> Union[bytes, bytearray]:
        if not self.readable():
            raise IOError("cannot read")
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        if size is None:
            buf = bytearray()
            while 1:
                data = m2.bio_read(self.bio, 4096)
                if not data:
                    break
                buf += data
            return buf
        elif size == 0:
            return b""
        elif size < 0:
            raise ValueError("read count is negative")
        else:
            return bytes(m2.bio_read(self.bio, size))

    def readline(self, size: int = 4096) -> bytes:
        if not self.readable():
            raise IOError("cannot read")
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        buf = m2.bio_gets(self.bio, size)
        return b"" if buf is None else buf

    def readlines(
        self, sizehint: Union[str, bytes, int] = "ignored"
    ) -> Iterable[bytes]:
        if not self.readable():
            raise IOError("cannot read")
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        lines = []
        while 1:
            buf = m2.bio_gets(self.bio, 4096)
            if buf is None:
                break
            lines.append(buf)
        return lines

    def writeable(self) -> bool:
        return (not self.closed) and (not self.write_closed)

    def write(self, data: Union[str, bytes]) -> int:
        """Write data to BIO.

        :return: either data written, or [0, -1] for nothing written,
                 -2 not implemented
        """
        if not self.writeable():
            raise IOError("cannot write")
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        if isinstance(data, str):
            data = data.encode("utf8")
        return m2.bio_write(self.bio, data)

    def write_close(self) -> None:
        self.write_closed = 1

    def flush(self) -> int:
        """Flush the buffers.

        :return: 1 for success, and 0 or -1 if the call should be
                 attempted again (see should_retry())

        :raise BIOError: if the flush failed, e.g. the buffered data
                 could not be written or a CipherStream could not
                 finish the decryption (truncated or damaged data,
                 wrong key)
        """
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_flush(self.bio)

    def reset(self) -> int:
        """Set the bio to its initial state.

        :return: 1 for success, and 0 or -1 for failure
        """
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_reset(self.bio)

    def close(self) -> None:
        self.closed = 1
        if self._close_cb:
            self._close_cb()
        self._free()

    def should_retry(self) -> int:
        """
        Can the call be attempted again, or was there an error
        ie do_handshake

        """
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_should_retry(self.bio)

    def should_read(self) -> int:
        """Should we read more data?"""
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_should_read(self.bio)

    def should_write(self) -> int:
        """Should we write more data?"""
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_should_write(self.bio)

    def tell(self):
        """Return the current offset."""
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_tell(self.bio)

    def seek(self, off):
        """Seek to the specified absolute offset."""
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_seek(self.bio, off)

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        self.close()


class MemoryBuffer(BIO):
    """Object interface to BIO_s_mem.

    Empirical testing suggests that this class performs less well than
    cStringIO, because cStringIO is implemented in C, whereas this class
    is implemented in Python. Thus, the recommended practice is to use
    cStringIO for regular work and convert said cStringIO object to
    a MemoryBuffer object only when necessary.
    """

    def __init__(self, data: Optional[bytes] = None) -> None:
        super().__init__()
        if data is not None and not isinstance(data, bytes):
            raise TypeError(
                "data must be bytes or None, not %s" % (type(data).__name__,)
            )
        self.bio = m2.bio_new(m2.bio_s_mem())
        self._pyfree = 1
        if data is not None:
            m2.bio_write(self.bio, data)

    def __len__(self) -> int:
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        return m2.bio_ctrl_pending(self.bio)

    def read(self, size: Optional[int] = None) -> bytes:
        m2.err_clear_error()
        if not self.readable():
            raise IOError("cannot read")
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        if size is None:
            return m2.bio_read(self.bio, m2.bio_ctrl_pending(self.bio))
        if size < 0:
            raise ValueError("read count is negative")
        return m2.bio_read(self.bio, size)

    # Backwards-compatibility.
    getvalue = read_all = read

    def write_close(self) -> None:
        super().write_close()
        if self.bio is None:
            raise BIOError("Uninitialized self.bio")
        m2.bio_set_mem_eof_return(self.bio, 0)

    close = write_close


class File(BIO):
    """Object interface to BIO_s_pyfd.

    This class interfaces Python to OpenSSL functions that expect BIO. For
    general file manipulation in Python, use Python's builtin file object.
    """

    def __init__(
        self,
        pyfile_arg: Union[IO, str],
        close_pyfile: int = 1,
        mode: str = "rb",
    ) -> None:
        super().__init__(_pyfree=1)

        pyfile: IO
        if isinstance(pyfile_arg, str):
            pyfile = open(pyfile_arg, mode)
        else:
            pyfile = pyfile_arg

        pyfile.flush()
        self.fname = getattr(pyfile, "name", "<unnamed>")
        self.pyfile = pyfile
        # Be wary of https://github.com/openssl/openssl/pull/1925
        # BIO_new_fd is NEVER to be used before OpenSSL 1.1.1
        if hasattr(m2, "bio_new_pyfd"):
            self.bio = m2.bio_new_pyfd(pyfile.fileno(), m2.bio_noclose)
        else:
            self.bio = m2.bio_new_pyfile(pyfile, m2.bio_noclose)

        self.close_pyfile = close_pyfile
        self.closed = False

    def flush(self) -> int:
        ret = super().flush()
        self.pyfile.flush()
        return ret

    def close(self) -> None:
        if self.closed:
            return
        try:
            self.flush()
        finally:
            try:
                super().close()
            finally:
                if self.close_pyfile:
                    self.pyfile.close()

    def reset(self) -> int:
        """Set the bio to its initial state.

        :return: 0 for success, and -1 for failure
        """
        return super().reset()


def _private_opener(path: Union[str, bytes], flags: int) -> int:
    return os.open(path, flags, 0o600)


def openfile(
    filename: Union[str, bytes], mode: str = "rb", private: bool = False
) -> File:
    """Open a file and wrap it in a BIO.

    If ``private`` is true, a newly created file has mode 0600 (further
    restricted by the umask). An existing file is truncated in place and
    keeps its mode, owner and group, and a symbolic link at ``filename``
    is followed. Remove an existing file first, or check its mode, when
    owner-only access matters; see "Private-key files" in
    doc/api-contract-changes.md.
    """
    try:
        f = open(filename, mode, opener=_private_opener if private else None)
    except IOError as ex:
        raise BIOError(ex.args)

    return File(f)


class IOBuffer(BIO):
    """Object interface to BIO_f_buffer.

    Its principal function is to be BIO_push()'ed on top of a BIO_f_ssl, so
    that makefile() of said underlying SSL socket works.
    """

    def __init__(self, under_bio: BIO, mode: str = "rwb", _pyfree: int = 1) -> None:
        super().__init__(_pyfree=_pyfree)
        self.io: Optional[C.BIO] = m2.bio_new(m2.bio_f_buffer())
        assert self.io is not None
        self.bio = m2.bio_push(self.io, under_bio._ptr())
        # This reference keeps the underlying BIO alive while we're not closed.
        self._under_bio = under_bio
        if "w" in mode:
            self.write_closed = 0
        else:
            self.write_closed = 1

    def __del__(self) -> None:
        if getattr(self, "_pyfree", 0):
            if self.bio:
                m2.bio_pop(self.bio)
                self.bio = None
        if self.io:
            m2.bio_free(self.io)
            self.io = None

    def close(self) -> None:
        self.closed = 1


class CipherStream(BIO):
    """Object interface to BIO_f_cipher."""

    SALT_LEN = m2.PKCS5_SALT_LEN

    def __init__(self, obio: BIO) -> None:
        super().__init__(_pyfree=1)
        self.obio = obio
        self.bio = m2.bio_new(m2.bio_f_cipher())
        self.closed = 0

    def __del__(self) -> None:
        if not getattr(self, "closed", 1):
            self.close()

    def close(self) -> None:
        if self.bio:
            m2.bio_pop(self.bio)
            m2.bio_free(self.bio)
            self.bio = None
        self.closed = 1

    def write_close(self) -> None:
        self.obio.write_close()

    def set_cipher(
        self,
        algo: str,
        key: Union[str, bytes],
        iv: Union[str, bytes],
        op: int,
    ) -> None:
        """Push a cipher filter onto this stream.

        A key or IV shorter than the cipher needs raises BIOError; a
        longer one is truncated with util.KeyTruncationWarning.
        """
        cipher = getattr(m2, algo, None)
        if cipher is None:
            raise ValueError("unknown cipher", algo)
        else:
            if not isinstance(key, bytes):
                key = key.encode("utf8")
            if not isinstance(iv, bytes):
                iv = iv.encode("utf8")
        try:
            assert self.bio is not None
            m2.bio_set_cipher(self.bio, cipher(), key, iv, int(op))
        except (OSError, ValueError) as ex:
            raise BIOError("BIOError: {}".format(str(ex)))
        util.warn_if_truncated(cipher(), key, iv)
        assert self.bio is not None
        m2.bio_push(self.bio, self.obio._ptr())


class SSLBio(BIO):
    """Object interface to BIO_f_ssl."""

    def __init__(self, _pyfree: int = 1) -> None:
        super().__init__(_pyfree=_pyfree)
        self.bio = m2.bio_new(m2.bio_f_ssl())
        self.closed = 0
        # The Connection whose SSL pointer this BIO uses, see set_ssl().
        self._conn: Optional["SSL.Connection"] = None

    def _free(self) -> None:
        bio = getattr(self, "bio", None)
        if getattr(self, "_pyfree", 0) and bio:
            # BIO_set_ssl() chains the read BIO of the SSL behind this BIO
            # and takes a reference to it, which only BIO_free_all() drops.
            m2.bio_free_all(bio)
            self.bio = None
            self._conn = None

    def set_ssl(self, conn: "SSL.Connection", close_flag: int = m2.bio_noclose) -> None:
        """
        Sets the bio to the SSL pointer which is
        contained in the connection object.

        The connection object remains the only owner of the SSL pointer
        and is kept alive for as long as this bio uses it, so the SSL
        pointer is freed once both the connection and this bio are gone.

        :param close_flag: ignored, kept for backwards compatibility
        """
        assert self.bio is not None
        m2.bio_set_ssl(self.bio, conn.ssl, m2.bio_noclose)  # type: ignore[arg-type]
        # This reference keeps the SSL pointer alive while we're not freed.
        self._conn = conn

    def do_handshake(self) -> int:
        """Do the handshake.

        Return 1 if the handshake completes
        Return 0 or a negative number if there is a problem
        """
        assert self.bio is not None
        return m2.bio_do_handshake(self.bio)
