The role of this file is to describe common mistakes and confusion
points that agents might encounter as they work in this project. If you
ever encounter something in the project that surprises you, please,
alert the developer working with you and indicate that this is the case
in the AgentMD file to help prevent future agents from having the same
issue.

Keep entries short and current. Remove an entry when the code it warns
about is fixed; history belongs in commit messages and the tracker.

# Building M2Crypto

## Dependencies

*   Python 3 (>= 3.6)
*   SWIG
*   OpenSSL (development libraries)
*   A C compiler (like GCC)

The agent may run inside a sandbox without `make`, `swig` or `gcc`. Build
and test through the host instead, e.g.
`flatpak-spawn --host distrobox enter plan9 -- sh -c 'cd <repo> && make check'`
(the `plan9` Tumbleweed container has the build dependencies installed).

Fedora 45 no longer provides `openssl-devel-engine`. Install it separately
with `dnf install --assumeyes --skip-unavailable`, not in the required
dependency transaction. ENGINE support is disabled on recent OpenSSL, and
the engine tests then skip.

## Rebuilding

*   `setup.py build` copies `src/M2Crypto/*.py` into `build/lib.*`. After
    editing Python sources run `python3 setup.py build` again, not just
    `build_ext`, or tests import the old copies.
*   Edits to `src/SWIG/_*.i` and `_lib.h` trigger a rebuild. A changed
    OpenSSL installation does not: `src/SWIG/x509_v_flag.h` is regenerated
    on every run and is not a dependency. Use `setup.py build --force`.
*   If OpenSSL headers are missing, `setup.py` leaves the tracked
    `src/SWIG/x509_v_flag.h` empty. Restore it before retrying.
*   `make check` installs the wheel from `dist/` over the build. A fresh
    `setup.py build` does not invalidate `dist/.wheel_built`, and
    `LATEST_WHEEL` is evaluated when make starts (if it reports "No wheel
    file found", run it again). When validating a fix, use fresh build and
    dist directories and print `M2Crypto._m2crypto.__file__`.
*   `src/M2Crypto/` may contain stale in-place extensions; anything run with
    `PYTHONPATH=src` (as the Valgrind workflow does) imports those.

# SWIG and C API rules

SWIG options are configured in `_M2CryptoBuildExt.finalize_options()` in
`setup.py`. All `src/SWIG/*.i` files form one translation unit, included
in the order given in `_m2crypto.i`, so a typemap stays active for every
later file until it is cleared with `%typemap(out) TYPE * ;`.

*   A wrapper must never return a value while a Python exception is set.
    It does not reliably become `SystemError`: on Python 3.11+ a
    specialised `METH_O` call site lets the exception escape into later,
    unrelated code, and under `python -O` objects wrapping NULL can be
    returned. For helpers returning newly owned pointers use
    `M2_OWNED_POINTER_RESULT(TYPE, FREE)` from `_lib.i`, scoped and cleared
    around them. It keeps NULL without an exception as `None`, which some
    high-level readers rely on. Never apply it to borrowed pointers.
*   Treat `SystemError` ("returned a result with an exception set") in a
    test as a defect, never as an accepted outcome. Test error paths
    several times from one call site and check that the next trivial call
    (e.g. `m2.err_peek_error()`) does not raise.
*   Leave the OpenSSL error queue empty on every exit. `m2_PyErr_Msg()`
    reports the oldest queued error, including its data string (paths,
    store URIs, PINs), so a leftover error is reported by the next failure.
*   OpenSSL 3 may call a PEM passphrase callback again after it raised.
    `passphrase_callback()` then declines without calling Python; report
    the failure with `m2_raise_from_callback()`.
*   Abort paths must free references obtained with `*_get1_*`; a typemap
    cannot recover an abandoned native object.
*   Python 3.15 removes `PyWeakref_GetObject()`. Use `PyWeakref_GetRef()` on
    3.13 and newer, with an incref'd borrowed-reference fallback for older
    versions.
*   Python's `ssl.OP_ALL` deliberately excludes
    `SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS`, unlike OpenSSL's `SSL_OP_ALL`.

# Testing M2Crypto

Tests are in `tests/` and use `unittest`. Don't use `pytest`. `make check`
runs them all, `make mypy` type-checks. To run a single test:

```bash
export PYTHONPATH="$(find build -maxdepth 1 -type d -name "lib.*" | head -n 1)"
python3 -m unittest tests.test_ecdsa
```

The suite must also pass on Python 3.6 (openSUSE Leap CI): no
`socket.create_server`, `ThreadingHTTPServer` or other 3.7+ APIs in tests.
Information on test certificates is in `tests/README`.

*   Install test DH_METHODs before key generation. On OpenSSL 3,
    DH_set_method frees cached Montgomery state without resetting its
    pointer; keep each method alive until its DH object has been freed.
*   Network tests should use `tests/loopback.py` (stdlib TLS servers and a
    CONNECT proxy on 127.0.0.1). Mocked `HTTPConnection.connect` tests in
    `test_ssl.py` do not show that proxying works.
*   Proxy environment variables affect urllib tests. Clear all of them, as
    `tests/test_proxy.py` does, or none: clearing only `no_proxy` sends
    localhost requests through the session's proxy.
*   `httpslib.HTTPSConnection` cannot reuse a connection for a second
    request: `SSL.Connection.makefile()` closes the TLS connection when
    http.client closes the response file ("protocol is shutdown").
*   Provider tests must use a private `OSSL_LIB_CTX`. Loading the PKCS#11
    provider into the default context changes algorithm selection for later
    tests, and unloading it does not reliably clear the method cache.
*   The CLI SNI tests run `openssl s_server -msg` with an unread stdout
    pipe, which can fill on OpenSSL 3.0 and block the server. Bound such
    runs, or redirect the log to a file, before calling a stall a TLS bug.
*   GIL-release tests need a start gate, a held-GIL negative control and a
    bounded child interpreter outside Valgrind's tracing; Valgrind delays
    thread handoff. Keep the memory-safety checks under Valgrind.
*   The suite does not run under `python -O`: several key checks are
    `assert` statements, and some tests expect `AssertionError`.

# Security review workflow

*   The Anthropic batch has 58 top-level reports and 24 nested ordinary-bug
    reports. Use the 82-entry ticket plan and receipts for a full audit;
    inventory.json alone covers only 58. A shared repair needs a parsed
    `Fixes:` trailer for each issue, not just a tracker closure comment.
*   A branch created from `codefloe-EMBARGOED/master` can inherit master as
    its upstream, and an unqualified `git push` then targets it. Push review
    branches with explicit `refs/heads/source:refs/heads/target` refspecs
    and verify the destination first.
*   The Forgejo Valgrind workflow does not pass `--error-exitcode`; a green
    job only means the tests passed. Download the `valgrind-logs` artifact
    (`gt api .../actions/artifacts/<id>/zip`) and read the summary.
*   Scanner reproducers can print `OK` or `BUG` for the wrong reason
    (OpenSSL CLI formatting, allocator reuse, fixed thresholds, Python
    3.13's stricter certificate checks). Read the evidence. Cached scanner
    container images may hold an older revision; rebuild the extension.
*   Rootless Podman on this host lacks `memory.swap.max`: add
    `--memory-swap=-1` to `--memory`. Without `memory.max` use CPU,
    file-size and wall-clock limits, and do not count container startup
    failures as test results.
