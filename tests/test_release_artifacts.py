"""Private review material must not become release archive members."""

import importlib.util
import os
import tarfile
import tempfile
import zipfile

from tests import unittest

spec = importlib.util.spec_from_file_location(
    "release_check", ".forgejo/check_release_artifacts.py"
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class ReleaseArchiveTests(unittest.TestCase):
    def test_allowed_members(self):
        checker.check_members(
            (
                "M2Crypto/_m2crypto.so",
                "M2Crypto/py.typed",
                "m2crypto/tests/server.pem",
                "doc/howto.ssl.md",
            )
        )

    def test_private_components(self):
        for name in (
            "security-review/REPORT.md",
            "m2crypto/security-review/build/module.so",
            ".env",
            "m2crypto/.env",
            "m2crypto/.keys/private",
            ".oss-scanner/input.json",
            "m2crypto/.git/config",
            "m2crypto\\security-review\\report.md",
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    checker.check_members([name])

    def test_component_matching_is_not_a_substring_filter(self):
        checker.check_members(
            (
                "doc/security-review-policy.md",
                "tests/example.env.template",
                ".gitignore",
            )
        )

    def test_zip_and_wheel(self):
        with tempfile.TemporaryDirectory() as directory:
            for extension in ("zip", "whl"):
                path = os.path.join(directory, "package." + extension)
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("M2Crypto/module.py", "")
                checker.check_archive(path)
                with zipfile.ZipFile(path, "a") as archive:
                    archive.writestr("security-review/REPORT.md", "private")
                with self.assertRaises(ValueError):
                    checker.check_archive(path)

    def test_tarball(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "package.tar.gz")
            with tarfile.open(path, "w:gz") as archive:
                archive.addfile(tarfile.TarInfo("package/README.md"))
            checker.check_archive(path)
            with tarfile.open(path, "w:gz") as archive:
                archive.addfile(tarfile.TarInfo("package/security-review/REPORT.md"))
            with self.assertRaises(ValueError):
                checker.check_archive(path)

    def test_tar_link_to_private_material(self):
        with tempfile.TemporaryDirectory() as directory:
            for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                path = os.path.join(directory, "package.tar")
                with tarfile.open(path, "w") as archive:
                    info = tarfile.TarInfo("package/notes")
                    info.type = kind
                    info.linkname = "security-review/REPORT.md"
                    archive.addfile(info)
                with self.assertRaises(ValueError):
                    checker.check_archive(path)

    def test_missing_corrupt_and_unknown_archives_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename in ("missing.whl", "broken.tar.gz", "unknown.data"):
                path = os.path.join(directory, filename)
                if filename != "missing.whl":
                    with open(path, "wb") as out:
                        out.write(b"not an archive")
                self.assertEqual(checker.main([path]), 1)
