#!/usr/bin/env python

"""Unit tests for M2Crypto.BIO.File.

Copyright (c) 1999-2002 Ng Pheng Siong. All rights reserved."""

import logging
import os
import platform
import tempfile
import ctypes

if platform.system() == "Windows":
    import ctypes.wintypes

from M2Crypto.BIO import BIOError, CipherStream, File, IOBuffer, openfile
from tests import unittest

log = logging.getLogger(__name__)


def getCountProcHandles():
    PROCESS_QUERY_INFORMATION = 0x400
    handle = ctypes.windll.kernel32.OpenProcess(
        PROCESS_QUERY_INFORMATION, 0, os.getpid()
    )
    hndcnt = ctypes.wintypes.DWORD()
    ctypes.windll.kernel32.GetProcessHandleCount(handle, ctypes.byref(hndcnt))
    sys_value = hndcnt.value
    ctypes.windll.kernel32.CloseHandle(handle)
    return sys_value + 1


class FileTestCase(unittest.TestCase):

    def setUp(self):
        self.data = b"abcdef" * 64
        self.fd, self.fname = tempfile.mkstemp()

        if platform.system() in ["Linux", "Darwin", "FreeBSD"]:
            self.__dev_fd = "/dev/fd/"

        self.fd_count = self.__mfd()

    def __mfd(self):
        if hasattr(self, "__dev_fd"):
            return len(os.listdir(self.__dev_fd))
        elif platform.system() == "Windows":
            return getCountProcHandles()
        else:
            return None

    def tearDown(self):

        self.assertEqual(
            self.fd_count,
            self.__mfd(),
            "last test did not close all file descriptors properly",
        )

        try:
            os.close(self.fd)
        except OSError:
            pass

    def test_openfile_rb(self):
        # First create the file using Python's open().
        with open(self.fname, "wb") as f:
            f.write(self.data)

        # Now open the file using M2Crypto.BIO.openfile().
        with openfile(self.fname, "rb") as f:
            data = f.read(len(self.data))

        self.assertEqual(data, self.data)

    def test_openfile_wb(self):
        # First create the file using M2Crypto.BIO.openfile().
        with openfile(self.fname, "wb") as f:
            f.write(self.data)

        # Now open the file using Python's open().
        with open(self.fname, "rb") as f:
            data = f.read(len(self.data))

        self.assertEqual(data, self.data)

    @unittest.skipUnless(os.name == "posix", "Relies on POSIX file modes")
    def test_openfile_private(self):
        os.remove(self.fname)
        with openfile(self.fname, "wb", private=True) as f:
            f.write(self.data)
        self.assertEqual(os.stat(self.fname).st_mode & 0o777, 0o600)

        os.chmod(self.fname, 0o644)
        with openfile(self.fname, "wb", private=True):
            pass
        self.assertEqual(os.stat(self.fname).st_mode & 0o777, 0o644)

    def test_closed(self):
        f = openfile(self.fname, "wb")
        f.write(self.data)
        f.close()
        with self.assertRaises(IOError):
            f.write(self.data)

    def test_use_pyfile(self):
        # First create the file.
        with open(self.fname, "wb") as f:
            f2 = File(f)
            f2.write(self.data)
            f2.close()

        # Now read the file.
        with open(self.fname, "rb") as f:
            in_data = f.read(len(self.data))

        self.assertEqual(len(in_data), len(self.data))
        self.assertEqual(in_data, self.data)

    def test_readline_bin(self):
        with open(self.fname, "wb") as f:
            f.write(b"hello\nworld\n")
        with openfile(self.fname, "rb") as f:
            self.assertTrue(f.readable())
            self.assertEqual(f.readline(), b"hello\n")
            self.assertEqual(f.readline(), b"world\n")
        with openfile(self.fname, "rb") as f:
            self.assertEqual(f.readlines(), [b"hello\n", b"world\n"])

    def test_readline(self):
        sep = os.linesep.encode()
        with open(self.fname, "w") as f:
            f.write("hello\nworld\n")
        with openfile(self.fname, "rb") as f:
            self.assertTrue(f.readable())
            self.assertEqual(f.readline(), b"hello" + sep)
            self.assertEqual(f.readline(), b"world" + sep)
        with openfile(self.fname, "rb") as f:
            self.assertEqual(f.readlines(), [b"hello" + sep, b"world" + sep])

    def test_tell_seek(self):
        with open(self.fname, "w") as f:
            f.write("hello world")
        with openfile(self.fname, "r") as f:
            # Seek absolute
            f.seek(6)
            self.assertEqual(f.tell(), 6)

    def test_close_releases_file_after_flush_failure(self):
        from unittest.mock import patch

        bio = openfile(self.fname, "wb")
        with patch.object(bio, "flush", side_effect=BIOError("flush failed")):
            with self.assertRaises(BIOError):
                bio.close()
        self.assertTrue(bio.pyfile.closed)
        self.assertIsNone(bio.bio)
        bio.close()

    def test_iobuffer_flush_reports_failed_write(self):
        with openfile(self.fname, "rb") as file:
            io = IOBuffer(file)
            try:
                io.write(b"hello")
                with self.assertRaises((BIOError, OSError)):
                    io.flush()
            finally:
                del io

    def test_close_under_iobuffer(self):
        # Closing the file while an IOBuffer is still pushed on top of it
        # must not leave the buffer BIO chained to a freed BIO.
        with open(self.fname, "wb") as f:
            f.write(b"hello\nworld\n")
        with openfile(self.fname, "rb") as f:
            io = IOBuffer(f)
            self.assertEqual(io.readline(), b"hello\n")
        del io

    def test_close_under_cipherstream(self):
        # Same as above with a CipherStream left on top of the file.
        with openfile(self.fname, "wb") as f:
            cf = CipherStream(f)
            cf.set_cipher("aes_128_cbc", b"k" * 16, b"i" * 16, 1)
            cf.write(self.data)
            cf.flush()
        del cf

    def test_close_under_chain(self):
        # IOBuffer -> CipherStream -> File, closed from the bottom up.
        f = openfile(self.fname, "wb")
        cf = CipherStream(f)
        cf.set_cipher("aes_128_cbc", b"k" * 16, b"i" * 16, 1)
        io = IOBuffer(cf)
        io.write(self.data)
        io.flush()
        cf.close()
        f.close()
        del io


def suite():
    return unittest.TestLoader().loadTestsFromTestCase(FileTestCase)


if __name__ == "__main__":
    unittest.TextTestRunner().run(suite())
