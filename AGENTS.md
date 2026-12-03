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
Check actual runtime versions: container names and mutable image tags do not
establish oldest-supported-Python coverage.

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
*   The sdist omits Makefile. Build/install its exact wheel explicitly,
    then run unittest from the unpacked sdist with that install on PYTHONPATH.

# SWIG and C API rules

SWIG options are configured in `_M2CryptoBuildExt.finalize_options()` in
`setup.py`. All `src/SWIG/*.i` files form one translation unit, included
in the order given in `_m2crypto.i`, so a typemap stays active for every
later file until it is cleared with `%typemap(out) TYPE * ;`.

*   SWIG can export static variables declared in `%inline` as writable
    cvar members. Keep internal error/BIO-method globals ignored; otherwise
    an unused generated variable-link object can leak at module shutdown.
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
*   Verification callbacks can run during TLS reads and writes as well
    as handshakes. Preserve their Python exception at each operation exit
    and decline repeat callbacks while an exception is pending.
*   A Valgrind allocation stack identifies where an object was created,
    not what retained it. A leaked C buffer export can look like a pure
    Python allocation. Classify native errors before releasing buffers;
    Python release hooks can change error queues, so protect any pending
    Python exception while cleanup runs.
*   Abort paths must free references obtained with `*_get1_*`; a typemap
    cannot recover an abandoned native object.
*   Python 3.15 removes `PyWeakref_GetObject()`. Use `PyWeakref_GetRef()` on
    3.13 and newer, with an incref'd borrowed-reference fallback for older
    versions.
*   Winsock errors are in `WSAGetLastError()`, not `errno`, and reacquiring
    the GIL can overwrite them. Capture `m2_sock_errno()` inside the
    `Py_BEGIN_ALLOW_THREADS` block, straight after the SSL I/O call.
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
Fenced Python examples are not syntax-checked by the documentation build;
parse edited examples and test their dependency-independent parts.

*   Install test DH_METHODs before key generation. On OpenSSL 3,
    DH_set_method frees cached Montgomery state without resetting its
    pointer; keep each method alive until its DH object has been freed.
*   SWIG 4.1 can leak a 24-byte unused varlink at module shutdown even
    with private globals ignored. SWIG 4.5.1 with Python 3.11 passes the
    definite/indirect-leak gate without suppressions.
*   Ownership opt-out tests must release the external native reference.
    `X509_NAME_add_entry` copies its argument, so the caller still frees the
    original entry; disabling its wrapper ownership leaks it.
*   Network tests should use `tests/loopback.py` (stdlib TLS servers and a
    CONNECT proxy on 127.0.0.1). Mocked `HTTPConnection.connect` tests in
    `test_ssl.py` do not show that proxying works. Socket-pair tests
    against an `ssl`-module peer are in `tests/test_ssl_wire.py`.
*   After a fatal TLS alert only the read that receives it raises: OpenSSL
    reports later reads as `SSL_ERROR_ZERO_RETURN`, so `read()` returns
    `b""`, as the `ssl` module does. Do not assert on those later reads.
*   Proxy environment variables affect urllib tests. Clear all of them, as
    `tests/test_proxy.py` does, or none: clearing only `no_proxy` sends
    localhost requests through the session's proxy.
*   `httpslib.HTTPSConnection.close()` is still a no-op; direct callers
    must close `conn.sock`. Do not delegate to http.client's close without
    deferred socket closure: it calls close before reading a
    `Connection: close` response body. Test file-close and urllib-release
    policies separately.
*   On Windows `socket.socketpair()` is TCP loopback; closing with unread
    data sends RST. A TLS 1.3 server writes session tickets after the
    client's handshake ends, so a client closing at once aborts the
    server (WinError 10053). Read a reply first, or set `num_tickets = 0`
    (3.8+).
*   Windows sockets are not C file descriptors: never use `os.write()` or
    `os.close()` on a socket fileno in tests. OpenSSL's file store needs
    `file:///C:/...` on Windows and does not percent-decode, so do not use
    `Path.as_uri()`; its "unregistered scheme" error usually hides a path
    error further down the queue.
*   Provider tests must use a private `OSSL_LIB_CTX`. Loading the PKCS#11
    provider into the default context changes algorithm selection for later
    tests, and unloading it does not reliably clear the method cache.
*   The CLI SNI tests run `openssl s_server -msg` with an unread stdout
    pipe, which can fill on OpenSSL 3.0 and block the server. Bound such
    runs, or redirect the log to a file, before calling a stall a TLS bug.
*   GIL-release tests need a start gate, a held-GIL negative control and a
    bounded child interpreter outside Valgrind's tracing; Valgrind delays
    thread handoff. Keep the memory-safety checks under Valgrind.
*   Run key-state regressions with and without `python -O`. Use unittest
    assertion methods for controls; bare asserts disappear under optimisation.
    Raw bindings need native validation regardless of Python assertions.

# Security review workflow

*   The Anthropic batch has 58 top-level reports and 24 nested ordinary-bug
    reports. Use the 82-entry ticket plan and receipts for a full audit;
    inventory.json alone covers only 58. A shared repair needs a parsed
    `Fixes:` trailer for each issue, not just a tracker closure comment.
*   `security-review/` contains historical reports, copied sources and native
    build outputs from other branches. Their presence does not mean those
    fixes are in the checked-out source. Verify commit ancestry and imported
    extension paths; keep this private evidence out of release artefacts.
    Black excludes this directory; do not reformat archived evidence.
*   A branch created from `codefloe-EMBARGOED/master` can inherit master as
    its upstream, and an unqualified `git push` then targets it. Push review
    branches with explicit `refs/heads/source:refs/heads/target` refspecs
    and verify the destination first.
*   In the agent sandbox SSH to codefloe.com is blocked; push to the HTTPS
    URL (git takes credentials from `gt`). `gt pr create` then tries to
    push over the SSH remote unless `refs/remotes/<remote>/<branch>`
    exists, so fetch the pushed branch into that ref first.
*   The Valgrind gate rejects memory errors, definite/indirect losses and
    incomplete logs. Classify reports before adding narrow dependency/runtime
    suppressions; never hide M2Crypto leaks just to make the job green.
*   Memcheck omits `LEAK SUMMARY` when all heap blocks were freed. A log
    checker must accept that complete zero-error form while still rejecting
    truncated logs; requiring a leak table rejects valid clean runs.
*   Scanner reproducers can print `OK` or `BUG` for the wrong reason
    (OpenSSL CLI formatting, allocator reuse, fixed thresholds, Python
    3.13's stricter certificate checks). Read the evidence. Cached scanner
    container images may hold an older revision; rebuild the extension.
*   Rootless Podman on this host lacks `memory.swap.max`: add
    `--memory-swap=-1` to `--memory`. Without `memory.max` use CPU,
    file-size and wall-clock limits, and do not count container startup
    failures as test results.
