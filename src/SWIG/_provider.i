/*
 * Portions of this code are derived from tests/util.c in the pkcs11-provider project,
 * with permission granted by Simo Sorce for reuse in this file.
 */

%{
#include <stdio.h>
#include <stdarg.h>
#include <stdbool.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/store.h>

/* OpenSSL PROVIDER APIs exist only in OpenSSL >= 3.0. */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/provider.h>
#include <openssl/params.h>
#else
typedef void OSSL_LIB_CTX;
typedef void OSSL_PROVIDER;
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
/* Provider library contexts are kept for the life of the process (see
 * M2Crypto/Provider.py). Python holds them only through objects that it
 * frees at interpreter shutdown, after which nothing would point to the
 * contexts and memory checkers would report every one, with everything
 * created in it, as lost. Keep the pointers here as well, so the
 * deliberately retained contexts stay reachable from native memory. */
struct m2_provider_context_ref {
    OSSL_LIB_CTX *libctx;
    struct m2_provider_context_ref *next;
};
static struct m2_provider_context_ref *m2_provider_contexts = NULL;

static int m2_provider_context_keep(OSSL_LIB_CTX *libctx)
{
    struct m2_provider_context_ref *ref = malloc(sizeof(*ref));

    if (ref == NULL)
        return 0;
    ref->libctx = libctx;
    ref->next = m2_provider_contexts;
    m2_provider_contexts = ref;
    return 1;
}

static void m2_provider_context_forget(OSSL_LIB_CTX *libctx)
{
    struct m2_provider_context_ref **link = &m2_provider_contexts;

    while (*link != NULL) {
        if ((*link)->libctx == libctx) {
            struct m2_provider_context_ref *ref = *link;
            *link = ref->next;
            free(ref);
            return;
        }
        link = &(*link)->next;
    }
}
#endif

/* Release functions for the output typemaps below. */
static void m2_provider_libctx_free(OSSL_LIB_CTX *libctx)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    m2_provider_context_forget(libctx);
    OSSL_LIB_CTX_free(libctx);
#else
    (void)libctx;
#endif
}

static void m2_provider_unload(OSSL_PROVIDER *provider)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    OSSL_PROVIDER_unload(provider);
#else
    (void)provider;
#endif
}
%}

%apply Pointer NONNULL { const char * };

/* Every pointer returned by this module is newly owned. A failing helper
 * sets ProviderError and returns NULL, which must reach Python as that
 * exception rather than as None (SystemError, or a deferred exception on
 * a specialised call site). Cleared at the end of this file. */
M2_OWNED_POINTER_RESULT(EVP_PKEY, EVP_PKEY_free)
M2_OWNED_POINTER_RESULT(X509, X509_free)
M2_OWNED_POINTER_RESULT(OSSL_LIB_CTX, m2_provider_libctx_free)
M2_OWNED_POINTER_RESULT(OSSL_PROVIDER, m2_provider_unload)

%inline %{
static PyObject *_provider_err;

void provider_init_error(PyObject *provider_err) {
    Py_INCREF(provider_err);
    _provider_err = provider_err;
}


static PyObject *provider_exc(void)
{
    return _provider_err ? _provider_err : PyExc_RuntimeError;
}


static void raise_ossl_error(PyObject *exc, const char *fmt, ...)
{
    char msg[512];
    va_list ap;

    if (!exc) {
        exc = PyExc_RuntimeError;
    }

    /* Format the user-provided message */
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    /* Report the earliest OpenSSL error without its data string, which
     * can quote the store URI and therefore a PIN. */
    unsigned long err = ERR_get_error();
    if (err) {
        char errbuf[256];
        ERR_error_string_n(err, errbuf, sizeof(errbuf));
        PyErr_Format(exc, "%s: %s", msg, errbuf);
    } else {
        PyErr_SetString(exc, msg);
    }
    /* Leave nothing queued: M2Crypto error messages include OpenSSL error
     * data, so a later unrelated failure would otherwise report this
     * error, URI and all. Callers clear again after their cleanup. */
    ERR_clear_error();
}

EVP_PKEY *provider_load_key(OSSL_LIB_CTX *libctx, const char *uri)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)libctx;
    (void)uri;
    PyErr_SetString(provider_exc(), "OpenSSL provider API requires OpenSSL >= 3.0");
    return NULL;
#else
    OSSL_STORE_CTX *store = NULL;
    OSSL_STORE_INFO *info;
    EVP_PKEY *key = NULL;
    int want_private = 0;
    int want_public = 0;
    int expected = OSSL_STORE_INFO_PKEY;

    if (!libctx) {
        PyErr_SetString(provider_exc(), "Invalid NULL library context");
        return NULL;
    }

    if (!uri) {
        PyErr_SetString(provider_exc(), "Invalid NULL uri");
        return NULL;
    }

    ERR_clear_error();
    store = OSSL_STORE_open_ex(uri, libctx, NULL, NULL, NULL, NULL, NULL, NULL);
    if (store == NULL) {
        raise_ossl_error(provider_exc(), "Failed to open key store");
        goto done;
    }

    want_private = (strstr(uri, "type=private") != NULL);
    want_public = (strstr(uri, "type=public") != NULL);

    /* Hint the expected object type. Some providers (like
     * pkcs11-provider) fail to source keys without one. PUBKEY exists
     * only in OpenSSL >= 3.2.0; before that PKEY covers both. */
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    if (!want_private && (want_public || strncmp(uri, "pkcs11:", 7) == 0))
        expected = OSSL_STORE_INFO_PUBKEY;
#endif
    if ((want_private || want_public || strncmp(uri, "pkcs11:", 7) == 0)
        && OSSL_STORE_expect(store, expected) != 1) {
        raise_ossl_error(provider_exc(), "Failed to expect key type");
        goto done;
    }

    for (info = OSSL_STORE_load(store); info != NULL;
         info = OSSL_STORE_load(store)) {
        EVP_PKEY *candidate = NULL;
        int matched = 0;

        switch (OSSL_STORE_INFO_get_type(info)) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
        case OSSL_STORE_INFO_PUBKEY:
            /* Some stores also yield the public key for a private-key URI. */
            if (!want_private) {
                matched = 1;
                candidate = OSSL_STORE_INFO_get1_PUBKEY(info);
            }
            break;
#endif
        case OSSL_STORE_INFO_PKEY:
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
            /* In 3.2+, PKEY specifically means a private key. */
            if (want_public)
                break;
#endif
            matched = 1;
            candidate = OSSL_STORE_INFO_get1_PKEY(info);
            break;
        default:
            /* Ignore unrelated objects such as certificates. */
            break;
        }
        OSSL_STORE_INFO_free(info);

        if (!matched)
            continue;
        if (candidate == NULL) {
            raise_ossl_error(provider_exc(), "Failed to load key from URI");
            goto done;
        }
        if (key != NULL) {
            EVP_PKEY_free(candidate);
            PyErr_SetString(provider_exc(), "Multiple keys matching URI");
            goto done;
        }
        key = candidate;
    }

    if (key == NULL)
        raise_ossl_error(provider_exc(), "Failed to load key from URI");

done:
    if (store != NULL)
        OSSL_STORE_close(store);
    if (PyErr_Occurred()) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    /* Store errors for skipped objects, or from closing, must not be
     * reported later by an unrelated call. */
    ERR_clear_error();
    return key;
#endif
}

X509 *provider_load_certificate(OSSL_LIB_CTX *libctx, const char *uri)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)libctx;
    (void)uri;
    PyErr_SetString(provider_exc(), "OpenSSL provider API requires OpenSSL >= 3.0");
    return NULL;
#else
    OSSL_STORE_CTX *store = NULL;
    OSSL_STORE_INFO *info;
    X509 *cert = NULL;

    if (!libctx) {
        PyErr_SetString(provider_exc(), "Invalid NULL library context");
        return NULL;
    }

    if (!uri) {
        PyErr_SetString(provider_exc(), "Invalid NULL uri");
        return NULL;
    }

    ERR_clear_error();
    store = OSSL_STORE_open_ex(uri, libctx, NULL, NULL, NULL, NULL, NULL, NULL);
    if (store == NULL) {
        raise_ossl_error(provider_exc(), "Failed to open certificate store");
        goto done;
    }

    for (info = OSSL_STORE_load(store); info != NULL;
         info = OSSL_STORE_load(store)) {
        X509 *candidate;

        if (OSSL_STORE_INFO_get_type(info) != OSSL_STORE_INFO_CERT) {
            /* Ignore non-certificate objects returned by the store. */
            OSSL_STORE_INFO_free(info);
            continue;
        }
        candidate = OSSL_STORE_INFO_get1_CERT(info);
        OSSL_STORE_INFO_free(info);
        if (candidate == NULL) {
            raise_ossl_error(provider_exc(), "Failed to load certificate from URI");
            goto done;
        }
        if (cert != NULL) {
            X509_free(candidate);
            PyErr_SetString(provider_exc(), "Multiple certs matching URI");
            goto done;
        }
        cert = candidate;
    }

    if (cert == NULL)
        raise_ossl_error(provider_exc(), "Failed to load certificate from URI");

done:
    if (store != NULL)
        OSSL_STORE_close(store);
    if (PyErr_Occurred()) {
        X509_free(cert);
        cert = NULL;
    }
    ERR_clear_error();
    return cert;
#endif
}

OSSL_LIB_CTX *provider_context_new(void)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    PyErr_SetString(provider_exc(), "OpenSSL provider API requires OpenSSL >= 3.0");
    return NULL;
#else
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) {
        raise_ossl_error(provider_exc(), "Failed to create OpenSSL library context");
        return NULL;
    }
    if (!m2_provider_context_keep(libctx)) {
        OSSL_LIB_CTX_free(libctx);
        PyErr_NoMemory();
        return NULL;
    }
    return libctx;
#endif
}

void provider_context_free(OSSL_LIB_CTX *libctx)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)libctx;
#else
    m2_provider_context_forget(libctx);
    OSSL_LIB_CTX_free(libctx);
#endif
}

OSSL_PROVIDER *provider_load(OSSL_LIB_CTX *libctx, const char *name)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)libctx;
    (void)name;
    PyErr_SetString(provider_exc(), "OpenSSL provider API requires OpenSSL >= 3.0");
    return NULL;
#else
    OSSL_PROVIDER *provider = NULL;

    if (!libctx) {
        PyErr_SetString(provider_exc(), "Invalid NULL library context");
        return NULL;
    }

    ERR_clear_error();
    /* Load providers */
#if OPENSSL_VERSION_NUMBER >= 0x30500000L // OpenSSL 3.5.0
    provider = OSSL_PROVIDER_load_ex(libctx, name, NULL);
#else
    /* Use the older function for OpenSSL < 3.5 */
    provider = OSSL_PROVIDER_load(libctx, name);
#endif
    if (!provider) {
        raise_ossl_error(provider_exc(), "Failed to load provider '%s'", name);
        return NULL;
    }

    return provider;
#endif
}

void provider_unload(OSSL_PROVIDER *provider)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)provider;
    PyErr_SetString(provider_exc(), "OpenSSL provider API requires OpenSSL >= 3.0");
#else
    OSSL_PROVIDER_unload(provider);
#endif
}

EVP_PKEY *provider_generate_rsa_key_pair(int bits, int exponent, OSSL_LIB_CTX *libctx, OSSL_PROVIDER *provider)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)bits;
    (void)exponent;
    (void)libctx;
    (void)provider;
    PyErr_SetString(provider_exc(), "Key generation requires OpenSSL >= 3.0");
    return NULL;
#else
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[3];
    int ret;
    size_t nbits = (size_t)bits;
    char propq[128];
    const char *pname = NULL;

    if (libctx == NULL) {
        PyErr_SetString(provider_exc(), "Invalid NULL library context");
        return NULL;
    }

    if (provider == NULL) {
        PyErr_SetString(provider_exc(), "Invalid NULL provider");
        return NULL;
    }

    pname = OSSL_PROVIDER_get0_name(provider);
    if (pname == NULL) {
        PyErr_SetString(provider_exc(), "Failed to get provider name");
        return NULL;
    }

    snprintf(propq, sizeof(propq), "provider=%s", pname);

    ERR_clear_error();

    /* Create a context for RSA key generation from the requested provider. */
    ctx = EVP_PKEY_CTX_new_from_name(libctx, "RSA", propq);
    if (ctx == NULL) {
        raise_ossl_error(provider_exc(), "Failed to create RSA key generation context");
        return NULL;
    }

    /* Initialize key generation */
    ret = EVP_PKEY_keygen_init(ctx);
    if (ret != 1) {
        raise_ossl_error(provider_exc(), "Failed to initialize RSA key generation");
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        return NULL;
    }

    /* Set key parameters */
    params[0] = OSSL_PARAM_construct_size_t("bits", &nbits);
    {
        unsigned int eword = (unsigned int)exponent;
        unsigned char ebuf[sizeof(unsigned int)];
        size_t elen = 0;

        if (eword == 0) {
            raise_ossl_error(provider_exc(), "Invalid RSA exponent: %d", exponent);
            EVP_PKEY_CTX_free(ctx);
            return NULL;
        }

        while (eword != 0 && elen < sizeof(ebuf)) {
            ebuf[sizeof(ebuf) - 1 - elen] = (unsigned char)(eword & 0xffU);
            eword >>= 8;
            elen++;
        }
        params[1] = OSSL_PARAM_construct_BN("e", ebuf + sizeof(ebuf) - elen, elen);
    }
    params[2] = OSSL_PARAM_construct_end();

    ret = EVP_PKEY_CTX_set_params(ctx, params);
    if (ret != 1) {
        raise_ossl_error(provider_exc(), "Failed to set RSA key parameters");
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        return NULL;
    }

    /* Generate the key */
    ret = EVP_PKEY_generate(ctx, &pkey);
    if (ret != 1) {
        raise_ossl_error(provider_exc(), "Failed to generate RSA key pair");
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        return NULL;
    }

    EVP_PKEY_CTX_free(ctx);
    return pkey;
#endif
}

EVP_PKEY *provider_generate_ec_key_pair(const char *curve_name, OSSL_LIB_CTX *libctx, OSSL_PROVIDER *provider)
{
#if OPENSSL_VERSION_NUMBER < 0x30000000L
    (void)curve_name;
    (void)libctx;
    (void)provider;
    PyErr_SetString(provider_exc(), "Key generation requires OpenSSL >= 3.0");
    return NULL;
#else
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    int ret;
    char propq[128];
    const char *pname = NULL;

    ERR_clear_error();

    if (libctx == NULL) {
        PyErr_SetString(provider_exc(), "Invalid NULL library context");
        return NULL;
    }

    if (!curve_name) {
        raise_ossl_error(provider_exc(), "Invalid NULL curve_name");
        return NULL;
    }

    if (provider == NULL) {
        PyErr_SetString(provider_exc(), "Invalid NULL provider");
        return NULL;
    }

    pname = OSSL_PROVIDER_get0_name(provider);
    if (pname == NULL) {
        PyErr_SetString(provider_exc(), "Failed to get provider name");
        return NULL;
    }

    snprintf(propq, sizeof(propq), "provider=%s", pname);

    /* Create a context for EC key generation from the requested provider. */
    ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", propq);
    if (ctx == NULL) {
        raise_ossl_error(provider_exc(), "Failed to create EC key generation context");
        return NULL;
    }

    /* Initialize key generation */
    ret = EVP_PKEY_keygen_init(ctx);
    if (ret != 1) {
        raise_ossl_error(provider_exc(), "Failed to initialize EC key generation");
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        return NULL;
    }

    /* Set curve name parameter */
    params[0] = OSSL_PARAM_construct_utf8_string("group", (char *)curve_name, 0);
    params[1] = OSSL_PARAM_construct_end();

    ret = EVP_PKEY_CTX_set_params(ctx, params);
    if (ret != 1) {
        raise_ossl_error(provider_exc(), "Failed to set EC curve parameter");
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        return NULL;
    }

    /* Generate the key */
    ret = EVP_PKEY_generate(ctx, &pkey);
    if (ret != 1) {
        raise_ossl_error(provider_exc(), "Failed to generate EC key pair");
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        return NULL;
    }

    EVP_PKEY_CTX_free(ctx);
    return pkey;
#endif
}

int provider_destroy_key(const char *uri, const char *user_pin)
{
    (void)uri;
    (void)user_pin;
    PyErr_SetString(PyExc_NotImplementedError,
                    "Provider key destruction is provider-specific and is not implemented");
    return 0;
}
%}

%typemap(out) EVP_PKEY * ;
%typemap(out) X509 * ;
%typemap(out) OSSL_LIB_CTX * ;
%typemap(out) OSSL_PROVIDER * ;
