"""Reject private working material in release archive member names.

This checks archive membership, not whether source or release-note contents
have been approved for disclosure.
"""

import sys
import tarfile
import zipfile

PRIVATE_COMPONENTS = frozenset(
    ("security-review", ".oss-scanner", ".keys", ".env", ".git")
)


def check_members(names):
    for name in names:
        components = name.replace("\\", "/").split("/")
        if PRIVATE_COMPONENTS.intersection(components):
            raise ValueError("private working material: " + name)


def check_archive(path):
    if path.endswith((".whl", ".zip")):
        with zipfile.ZipFile(path) as archive:
            check_members(archive.namelist())
    elif path.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(path) as archive:
            for member in archive:
                check_members([member.name])
                if member.issym() or member.islnk():
                    check_members([member.linkname])
    else:
        raise ValueError("unsupported release archive: " + path)


def main(paths):
    if not paths:
        print(
            "usage: check_release_artifacts.py ARCHIVE [ARCHIVE ...]", file=sys.stderr
        )
        return 1
    failed = False
    for path in paths:
        try:
            check_archive(path)
        except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
            print("{}: {}".format(path, exc), file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
