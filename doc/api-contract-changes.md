# API error and ownership changes

These changes apply to 0.52.0.

## BIO and key failures

`BIO.readline(0)` returns `b""` without consuming data. Negative sizes
raise `ValueError`, including direct `m2.bio_gets()` calls.

`BIO.flush()` and `BIO.File.flush()` return the native status. A
non-retry failure raises `BIOError`; retry results remain available
through the return value and `should_retry()`. `File.close()` still
releases its resources if flushing raises. CipherStream decryption
therefore reports failed finalisation instead of silently ignoring it.
CBC padding validation does not authenticate a message.

`DH.gen_key()`, `DSA.gen_key()` and `EC.gen_key()` raise their module's
key error on native failure. Raw generation bindings retain their
integer return values. `PKCS7.get0_signers()` raises `PKCS7_Error` when
signer lookup fails rather than returning an empty stack.

## BIGNUM constructors

The raw hex_to_bn, dec_to_bn, bin_to_bn and mpi_to_bn bindings raise
TypeError for wrong buffer types without a SystemError or a deferred
exception in a later call. Invalid hex, decimal and MPI input raises
RuntimeError; allocation failure raises MemoryError. Each returned
BIGNUM is owned by its Python wrapper and released when that wrapper
is collected, including hex/decimal results that previously leaked.
Numeric-prefix parsing retains OpenSSL's existing behaviour.

## Incomplete DSA and EC keys

DSA signing, verification and parameter/public/private-key saves raise
DSAError when a required key component is missing. EC signing,
verification, ECDH, key-length queries and public/private-key saves or
exports raise ECError. These checks also protect the raw m2 bindings
and behave identically under python -O. Previously some checks raised
AssertionError, incomplete parameter/private saves returned 0, and DSA
verification, DSA public saves or groupless EC length queries could
crash the process. EC public-point export could return an empty byte
string.

Verification needs a public key, not a private key. Valid public-only
keys still verify and serialise; an incorrect signature still returns 0.
DSA verification also requires domain parameters. Parameterless public
SubjectPublicKeyInfo can still be loaded and saved.

File saves check for missing components before opening the output, so
an incomplete key cannot truncate an existing file. EC.check_key remains
an integer predicate, but now drains errors left by failed validation.
DSA and EC private saves raise their module error on native failure;
passphrase callback exceptions are preserved as the cause.

DH, DSA and EC constructors check native pointer types even under
optimisation. HTTPSConnection, HTTPSHandler and SSL_Transport reject
an incompatible ssl_context with TypeError rather than AssertionError,
so the same constructor checks run in the optimised test suite.

## Verification callback exceptions

X509 store verification and TLS accept/connect/read/write operations
propagate a raised verification-callback exception unchanged. Invalid
callback return types raise TypeError; integers other than 0 or 1 raise
ValueError. OpenSSL errors produced by the rejected operation are
cleared. Previously TLS could replace these errors with SSLError.
Subsequent callback requests decline while the exception is pending.

## Passphrase callbacks

When a passphrase callback raises an `Exception` while a PEM private
key, public key or DSA parameters are read, the loader raises its usual
error with the callback's exception as `__cause__`, traceback included:

| Loader | Raised |
|---|---|
| `EVP.load_key*()`, `EVP.load_key*_pubkey()` | `EVPError` |
| `RSA.load_key*()` | `RSAError` |
| `DSA.load_key*()`, `load_pub_key*()`, `load_params*()` | `DSAError` |
| `EC.load_key*()` | `OSError`, as for other EC private-key failures |
| `SSL.Context.load_cert_chain()` | `SSLError` |

The raw `m2` readers behave the same way. Previously the callback's
exception was discarded. `KeyboardInterrupt`, `SystemExit` and other
`BaseException`s now propagate unchanged instead of becoming load errors.

OpenSSL 3 can ask for a passphrase again after the callback failed.
M2Crypto declines those requests without calling the callback, so an
interactive callback no longer prompts a second time after Ctrl-C or EOF.

SSL.Context keeps passphrase callbacks in GC-visible Python ownership. The
native context releases its callback reference on replacement or destruction,
so a callback that retains its Context can be collected rather than creating
a hidden native reference cycle. Raw setter callbacks remain retained until
replacement or final native-context destruction.

## EC key constructors

`EC.pub_key_from_params()`, `EC.pub_key_from_der()` and the raw
`m2.ec_key_new_by_curve_name()`, `m2.ec_key_from_pubkey_params()` and
`m2.ec_key_from_pubkey_der()` raise `ECError` for an unknown curve, an
invalid point or invalid DER. Wrong buffer types raise `TypeError`.
Previously these surfaced as `SystemError`, or, once CPython had
specialised the call site, as an exception raised by a later unrelated
call while the constructor appeared to succeed.

`EC.gen_params()` raises `ECError` for an unknown curve instead of
`AssertionError`, so the check also holds under `python -O`. The raw PEM
readers still return `None` on parse failure.

## DH parameter checks

`DH.check_params(max_bits=DH.CHECK_MAX_BITS)` raises `DHError` without
calling OpenSSL when the modulus has more than `max_bits` bits. The
default is `m2.OPENSSL_DH_MAX_MODULUS_BITS`, the largest modulus OpenSSL
accepts for DH key generation and derivation, taken from the headers
M2Crypto was built against (10000 unless OpenSSL was built with another
value, and 10000 if the headers do not define it); OpenSSL 3
already flags larger moduli as too large, but still tests them for
primality. `max_bits=None` removes the M2Crypto limit, leaving only
OpenSSL's refusal of moduli above 32768 bits. `max_bits` must be a
positive integer or `None`.

Unless the parameters are a known named group, which OpenSSL checks
instantly, `DH_check()` tests p (and q) for primality. The cost grows
roughly with the cube of the modulus size. Measured on one core with
OpenSSL 3.5:

| Modulus | `check_params()` |
|---:|---:|
| 2048 bits | 0.3 s |
| 4096 bits | 4.3 s |
| 8192 bits | 37 s |
| 10000 bits | about 1 minute (estimated) |
| 23209 bits | over 11 minutes (scanner report) |
| 32768 bits | 30 to 40 minutes (estimated) |

The GIL is released, so other threads keep running, but the call cannot
be interrupted or timed out from Python. For parameters from an
untrusted peer, pass the smallest `max_bits` the application needs
(for example 4096), prefer named groups, or run the check in a separate
process with a timeout. The raw `m2.dh_check()` binding has no limit.

## Providers

`Provider.load_key()`, `load_certificate()`, provider construction and
the key-generation methods raise `ProviderError` on failure, as
documented, instead of `SystemError`. The raw `m2.provider_*` bindings
raise it too rather than returning `None`. Exception messages contain
the OpenSSL reason but not its error data, which can quote the URI.

Every provider call empties the OpenSSL error queue before returning,
including after successful loads that skipped unreadable objects.
M2Crypto error messages include OpenSSL error data, so a queued store
error could otherwise appear, URI and PIN included, in an unrelated
later exception.

Only objects of the requested kind count as duplicates: a key and a
certificate in one store load as a key, while two keys or two
certificates raise `ProviderError`.

## Extension contexts

`new_extension()` owns its temporary X509V3 context and frees it on
success and exceptions. The `pkey` argument supplies the subject public
key for values such as `subjectKeyIdentifier:hash`.

Direct callers of `m2.x509v3_ext_conf()` must now call
`m2.x509v3_ctx_free()` themselves. The parser no longer consumes the
context. Use `try` and `finally` to release it exactly once. The pkey
helper installs a synthetic subject certificate owned by this context;
do not replace its fields with borrowed certificate pointers.

## X509 names

`X509.get_subject()`, `X509.get_issuer()` and `Request.get_subject()`
return a detached copy of the name, bound to its certificate or request.
The copy stays valid after the parent is changed or freed. Each edit
through the copy, by attribute assignment, `add_entry_by_txt()` or an
entry's `set_data()` or `set_object()`, writes the whole name back
through the parent's setter.

Views are not refreshed when the parent changes. An edit through an
older view therefore replaces the parent's name with that view's
contents and silently discards changes made since it was obtained,
whether through a newer view or a setter:

```python
old = cert.get_subject()
new = cert.get_subject()
new.CN = "example.org"  # the certificate has the new CN
old.O = "Example"  # the certificate loses it again
```

Call the getter again after each change made elsewhere, or edit one
unbound `X509_Name` and install it with `set_subject()` or
`set_issuer()`. Those setters copy the name, so later edits to it do
not reach the parent unless it is set again. `CRL.get_issuer()`
returns an unbound copy; edits to it never change the CRL.

Name entries keep their name alive. Entry edits replace the data or
object in place, invalidating the cached encoding, and keep the
entry's position and RDN grouping. Previously the getters returned
borrowed pointers, which a setter or the parent's destruction could
free while still in use, and entry edits could leave the displayed and
signed encodings inconsistent.

## Certificate-chain key files

Context.load_cert_chain(certchainfile, keyfile) honours the separate key
filename. With no keyfile, it still reads the key from certchainfile.
Both arguments are filenames, not file objects or X509/EVP objects.
Missing, unreadable or mismatched explicit keys raise SSLError, even if
the chain file contains a matching key. The incorrect path handling was
introduced in 0.46.0 and is present through 0.51.0.

To install an in-memory certificate or ENGINE/provider key, use
m2.ssl_ctx_use_x509, m2.ssl_ctx_use_pkey_privkey and
m2.ssl_ctx_check_privkey, as shown in the SSL howto.

## TLS names and session caches

`Connection.set1_host()` requires a non-empty string. Rejected input
does not change the previous host policy. Empty expected names in
standalone Checker calls also reject. Native OpenSSL host-clearing
semantics remain available only through the raw bindings.

`Context.add_session()` caches a private session copy so one native
session cannot link multiple caches together. Adding the same session
again replaces its cached copy and can return 1 where pointer-identical
insertion previously returned 0. `remove_session()` still looks up the
cached session by its ID. This behaviour is tested with TLS 1.2
resumption and independent cache removal.

## HTTPS openers

`m2urllib2.build_opener(ssl_context, *handlers)` never discards a
supplied context. Without an explicit HTTPS handler it installs an
M2Crypto `HTTPSHandler` using `ssl_context`. An M2Crypto handler class
or subclass passed with `ssl_context` is constructed as
`Handler(ssl_context=ssl_context)`. `TypeError` is raised if the
constructor rejects that argument, and `ValueError` if the handler
does not use the context.

These combinations now raise `ValueError` before any network I/O:

- `ssl_context` with an HTTPS handler instance, M2Crypto or stdlib.
- `ssl_context` with the `urllib.request.HTTPSHandler` class.
- More than one HTTPS handler.

Configure the handler's own context instead, or pass `None` as
`ssl_context`. Without `ssl_context` explicit handlers are used
unchanged. A non-`SSL.Context` value for `ssl_context` raises
`TypeError`. Repeated subclasses of the same default handler, such as
two `ProxyHandler` instances, are accepted as in `urllib.request`.

`build_opener()` without a context still uses a default `SSL.Context`,
which does not verify peers.

## SSL file lifetimes

Connection.makefile() returns a buffered binary file over a SocketIO
adapter. Closing the file leaves its SSL.Connection open. Binary read,
write and read/write modes are supported; unbuffered mode is not.
Explicit Connection.close() still closes the socket immediately even
when files remain open. This is not socket.socket's deferred-close
contract. The file keeps the Python Connection alive until detached.

This restores direct HTTPSConnection reuse after a complete response.
It repairs the regression present in 0.46.0 through 0.51.0 and the
read/write mode's invalid BufferedRWPair keyword argument.
HTTPSConnection.close() remains a no-op; direct callers must explicitly
close connection.sock when finished. If abandoning a response before
its body has been consumed, close that socket rather than reusing it.
Do not simply delegate HTTPSConnection.close() to http.client: it is
also called internally before a Connection: close body is read.

m2urllib2 still uses its separate RefCountingSSLConnection policy:
finishing or closing its response file releases the TLS connection.

## HTTPS through proxies

`ProxyHTTPSConnection` sends its own CONNECT request and keeps the
stdlib tunnel code disabled, so `set_tunnel()` remains unsupported. The
request inside the tunnel uses the origin form, without a fragment, and
its Host header names the target. IPv6 targets are bracketed. Target
ports outside 1 to 65535 and unknown schemes raise `ValueError` in
`putrequest()`. A non-200 reply raises `OSError`; any 2xx other than
200 is treated as a failure, as in `http.client`.

The `timeout` argument, or the process default timeout, applies
separately to the proxy connection, the CONNECT reply, the TLS
handshake and each read. It is not a deadline for the whole request: a
peer sending a byte before each timeout keeps the request alive.

Failed CONNECTs, TLS handshakes and m2urllib2 requests close their
socket before raising. `HTTPSConnection.close()` is still a no-op so a
returned response stays readable; direct callers must explicitly close
`connection.sock`. m2urllib2 response objects
now close their TLS connection when closed; previously
`RefCountingSSLConnection.close()` did nothing and sockets stayed open
until garbage collection.

`HTTPSConnection.connect()` connects to each address returned by
`getaddrinfo()` in turn. The post-connection check still uses the host
name, not the address.

## RSA application data

RSA.set_ex_data and the raw binding retain integer values in storage owned
by the native RSA object. Replacement updates the stored value, shared RSA
references see the same data, and native duplication deep-copies the map.
Zero, negative values and the full C long range still round-trip. A negative
set index returns 0; an unset get index raises RSAError with an explicit
message rather than attempting to format a missing OpenSSL reason.

Indices are now logical M2Crypto indices stored in one privately registered
native slot. Native code must not expect a boxed long pointer at
RSA_get_ex_data(rsa, application_index). That representation was undocumented
and had no destruction callback, so it leaked even on successful calls.
Native integrations should allocate and manage their own OpenSSL ex_data
indices rather than sharing M2Crypto's logical indices.

## BIO buffer cleanup

Failed BIO cipher initialisation releases both key and IV buffer exports.
BIO writes release their input export on every exit and preserve the write's
error even if a Python buffer-release hook changes the OpenSSL queue. A zero
or negative result without a queued error remains available to the caller;
a queued native failure raises BIOError rather than poisoning later calls.

## Native diagnostic repairs

ENGINE certificate loading raises EngineError on a failed or empty result,
including raw m2 calls, rather than returning a value with an exception set.
Partial PKCS7 signing results are freed when signer setup or finalisation
fails. The exception/error-queue contracts remain unchanged.

Private native error-class and BIO-method pointers are no longer exposed
through SWIG's writable cvar container. These internal globals were not a
supported Python interface. Removing those bindings also avoids a generated
SWIG variable-link allocation leak.

## ENGINE references

`Engine.init()` is idempotent while the wrapper holds a functional
reference. `finish()` without such a reference returns 0 and does not
release the wrapper's structural reference. Raw ENGINE bindings retain
OpenSSL's reference-counting contract.

## Private-key files

`RSA.save_key()`, `RSA.save_key_der()`, `DSA.save_key()`,
`EC.save_key()` and `EVP.PKey.save_key()` open their file with
`BIO.openfile(..., private=True)`. A file that does not exist yet is
created with mode 0600, further restricted by the umask, so a newly
saved key is never readable by the group or by others.

An existing file is truncated and rewritten in place. It keeps its
permissions, owner and group, so saving over a world-readable file
leaves the new key world-readable. If the path is a symbolic link, the
link is followed and its target is overwritten. This behaviour is kept
for compatibility: replacing the file would break hard links, ACLs,
SELinux labels and files deliberately shared with a service account.

To be sure of owner-only access, save into a directory that only the
owner can write to, and either remove an existing file first or check
its mode afterwards with `os.stat()`. Do not save private keys into a
directory where other users can create files, such as `/tmp`, because
a planted symbolic link would redirect the key. Public-key savers are
not affected and create files with the usual umask-based mode.

## Cipher key and IV lengths

`EVP.Cipher` and `BIO.CipherStream.set_cipher()` reject a key or IV
shorter than the cipher needs, as before. A longer key or IV is still
accepted and only its first bytes are used (AES-128 uses 16 bytes of a
32-byte key; ECB ignores any IV), because rejecting it would break
existing callers. Such input now emits `EVP.KeyTruncationWarning`, a
`UserWarning` subclass, after the cipher has been initialised. Keys
derived with `key_as_bytes` always have the right length and do not
warn; neither does input that is rejected anyway, such as a GCM IV
that is not 12 bytes.

A truncated key usually means the wrong cipher or a key derived for a
different one. Pass exactly `m2.cipher_key_length(cipher)` key bytes and
`m2.cipher_iv_length(cipher)` IV bytes, or turn the warning into an
error with `warnings.simplefilter("error", EVP.KeyTruncationWarning)`.
The raw `m2.cipher_init()` and `m2.bio_set_cipher()` bindings do not
warn.

## Untrusted text

Certificate diagnostic printers escape undecodable bytes and handle
empty output. Hostname matching still uses structured OpenSSL data,
not this diagnostic text.

S/MIME invalid-MIME-type errors omit message-derived Content-Type data,
which can contain decrypted content. Other undecodable OpenSSL error
data is escaped. Do not send detailed decryption failures back to
unauthenticated senders; these changes do not authenticate CBC S/MIME
or remove every possible decryption oracle.

Cookie validators reject unencodable data with `False`. `makeCookie()`
remains strict for caller errors. All validator MAC checks use
`hmac.compare_digest`; non-ASCII or surrogate MACs reject safely.
