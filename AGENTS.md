The role of this file is to describe common mistakes and confusion
points that agents might encounter as they work in this project. If you
ever encounter something in the project that surprises you, please,
alert the developer working with you and indicate that this is the case
in the AgentMD file to help prevent future agents from having the same
issue.

# Building M2Crypto

## Dependencies

*   Python 3 (>= 3.6)
*   SWIG
*   OpenSSL (development libraries)
*   A C compiler (like GCC)

If OpenSSL headers are missing, `setup.py` fails while generating
`src/SWIG/x509_v_flag.h` and leaves that tracked file empty. Restore the file
before retrying the build.

## SWIG Integration

M2Crypto uses SWIG to generate Python bindings from OpenSSL C headers.
SWIG options are configured in the `finalize_options()` method of
`_M2CryptoBuildExt` in `setup.py`.

Python's `ssl.OP_ALL` deliberately excludes
`SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS`, unlike OpenSSL's `SSL_OP_ALL`.
Account for that bit when comparing the bindings against the stdlib.

Python 3.15 removes `PyWeakref_GetObject()`. Use `PyWeakref_GetRef()` on
Python 3.13 and newer, with an incref'd borrowed-reference fallback for
older versions. Keep the owner alive during callback attribute lookup.

# Private branch pushes

A branch created from codefloe-EMBARGOED/master can inherit master as its
upstream. In this checkout an unqualified source branch in git push mapped
to that upstream destination. Use explicit refs/heads/source:refs/heads/target
refspecs for review branches and verify the remote destination before pushing.

# Development Conventions

## Coding Style

*   **Type Checking**: Run `make mypy`.

## Documentation

*   Use docstrings for modules, classes, and functions.
*   Update `doc/` when making significant changes.

# Testing M2Crypto

Tests are located in `tests/` and use Python's `unittest`. Don't use
`pytest`.

## Running Tests

*   `make check`: **Primary command.** Runs all unit tests using `unittest discover`.
*   `make doctest`: Runs doctests on documentation.

If `make check` builds a wheel successfully but then reports "No wheel file
found in dist/", run it again. `LATEST_WHEEL` is evaluated when make starts,
so it does not see a wheel first created during that invocation.

### Running Individual Tests

To run a single test file or method, you must set `PYTHONPATH` to the local build directory.

```bash
# Set up the environment (or look up BUILD_LIB_DIR from make output)
export PYTHONPATH="$(find build -maxdepth 1 -type d -name "lib.*" | head -n 1)"
```

The CLI SNI tests run `openssl s_server -msg` with an unread stdout pipe.
On OpenSSL 3.0 that pipe can fill during the handshake, leaving the server
blocked in `anon_pipe_write`. Bound these runs and inspect the server before
calling a stalled handshake a TLS regression. Redirecting the verbose log to
a temporary file avoids the fixture deadlock without skipping the tests.

## Test Certificates

Information on creating test certificates is available in `tests/README`.

## Provider test isolation

Loading the PKCS#11 provider into OpenSSL's default library context can change
algorithm selection for later tests. In particular, OpenSSL 4 may route ordinary
RSA request verification through `pkcs11prov`, which then fails to find a token
object. Provider bindings and tests must use a private `OSSL_LIB_CTX`; unloading
the provider from the default context does not reliably clear its method cache.

# Build environment

Fedora 45 no longer provides `openssl-devel-engine`. Install that optional
package separately with `dnf install --assumeyes --skip-unavailable`, not in
the required dependency transaction. ENGINE support is disabled on recent
OpenSSL versions, and the engine tests skip when it is unavailable.

The agent may run inside a Flatpak sandbox without `make`, `swig` or
`gcc`. Build and test through the host instead, e.g.
`flatpak-spawn --host distrobox enter plan9 -- sh -c 'cd <repo> && make check'`
(the `plan9` Tumbleweed container has the build dependencies installed).

When running individual tests with `PYTHONPATH` pointing at
`build/lib.*`, remember that the pure-Python modules there are copies
made by `setup.py build`. After editing `src/M2Crypto/*.py`, run
`python3 setup.py build` again (not just `build_ext`), or the tests
silently exercise the old Python code.

GIL-release timing tests need a start gate: under Valgrind, Thread.start()
can return after the native operation has already finished. If a dependency
rejects the input immediately, that run cannot establish GIL-release behaviour.
Valgrind can also delay handoff throughout repeated native calls. Run the GIL
scheduling probe in a bounded child interpreter outside Valgrind's tracing,
using the current extension; keep memory-safety tests under Valgrind. Isolate
process-wide switch interval changes and verify a held-GIL negative control.

Locally cached scanner container images can contain an older source revision
than the checkout. Rebuild the extension from the intended source before using
them for verification; the image name alone does not establish provenance.

On this host, rootless Podman with `--memory` can fail before startup because
`memory.swap.max` is unavailable. Adding `--memory-swap=-1` avoids setting the
unsupported swap limit while retaining the memory limit.
If `memory.max` is also unavailable, memory cgroup limits cannot be used in
that session. Use bounded reproductions with CPU, file-size and wall-clock
limits instead; do not interpret container startup failures as test results.

Scanner reproducer verdicts can depend on exact OpenSSL CLI formatting,
allocator reuse, or hard-coded resource-growth thresholds. Inspect the evidence
even when a script prints `OK`; that word alone does not establish absence of
the reported defect. Python 3.13's stricter default certificate validation can
also reject old test certificates before a reproduction reaches M2Crypto.
