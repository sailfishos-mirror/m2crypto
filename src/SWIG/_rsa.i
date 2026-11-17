/* Copyright (c) 1999-2000 Ng Pheng Siong. All rights reserved. */
/* $Id$ */

%{
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/opensslv.h>

/* Public indices are logical M2Crypto indices, not native ex_data slots.
 * One registered slot owns the values, including zero, for the RSA's lifetime.
 * Native ex_data copies must own independent lists; reference-counted RSA
 * aliases intentionally share the same list. These callbacks need no GIL. */
typedef struct m2_rsa_ex_data_st {
    int index;
    long value;
    struct m2_rsa_ex_data_st *next;
} m2_rsa_ex_data;

static int m2_rsa_ex_data_index = -1;

static void m2_rsa_ex_data_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                                int index, long argl, void *argp) {
    m2_rsa_ex_data *entry = ptr;
    while (entry != NULL) {
        m2_rsa_ex_data *next = entry->next;
        OPENSSL_free(entry);
        entry = next;
    }
}

static int m2_rsa_ex_data_dup(CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from,
#if OPENSSL_VERSION_NUMBER < 0x30000000L
                              void *from_data,
#else
                              void **from_data,
#endif
                              int index, long argl, void *argp) {
    /* OpenSSL 1.1.1 declares this pointer-to-pointer as void *. */
    void **source_data = from_data;
    const m2_rsa_ex_data *entry = *source_data;
    m2_rsa_ex_data *copy = NULL;
    m2_rsa_ex_data **tail = &copy;

    while (entry != NULL) {
        m2_rsa_ex_data *item = OPENSSL_malloc(sizeof(*item));
        if (item == NULL) {
            m2_rsa_ex_data_free(NULL, copy, NULL, 0, 0, NULL);
            return 0;
        }
        item->index = entry->index;
        item->value = entry->value;
        item->next = NULL;
        *tail = item;
        tail = &item->next;
        entry = entry->next;
    }
    *source_data = copy;
    return 1;
}
%}

%apply Pointer NONNULL { RSA * };
%apply Pointer NONNULL { PyObject *pyfunc };

%rename(rsa_size) RSA_size;
extern int RSA_size(const RSA*);
%rename(rsa_new) RSA_new;
extern RSA *RSA_new(void);
%rename(rsa_free) RSA_free;
extern void RSA_free(RSA *);
%rename(rsa_check_key) RSA_check_key;
extern int RSA_check_key(const RSA *);

%constant int no_padding        = RSA_NO_PADDING;
%constant int pkcs1_padding     = RSA_PKCS1_PADDING;
#ifdef RSA_SSLV23_PADDING
%constant int sslv23_padding    = RSA_SSLV23_PADDING;
#endif
%constant int pkcs1_oaep_padding = RSA_PKCS1_OAEP_PADDING;

%constant int NID_sha1 = NID_sha1;

%constant int NID_sha224 = NID_sha224;
%constant int NID_sha256 = NID_sha256;
%constant int NID_sha384 = NID_sha384;
%constant int NID_sha512 = NID_sha512;

%constant int NID_md5 = NID_md5;

%constant int NID_ripemd160 = NID_ripemd160;

%warnfilter(454) _rsa_err;
%inline %{
static PyObject *_rsa_err;

void rsa_init(PyObject *rsa_err) {
    Py_INCREF(rsa_err);
    _rsa_err = rsa_err;
}
%}

%exception rsa_set_ex_data {
    $action
    if (PyErr_Occurred())
        SWIG_fail;
}

/* NULL with RSAError for a callback failure; None for a parse failure,
 * which RSA.load_key_bio() reports from the OpenSSL queue. */
M2_OWNED_POINTER_RESULT(RSA, RSA_free)
%inline %{
RSA *rsa_read_key(BIO *f, PyObject *pyfunc) {
    RSA *rsa;

    Py_INCREF(pyfunc);
    Py_BEGIN_ALLOW_THREADS
    rsa = PEM_read_bio_RSAPrivateKey(f, NULL, passphrase_callback, (void *)pyfunc);
    Py_END_ALLOW_THREADS
    Py_DECREF(pyfunc);
    if (PyErr_Occurred()) {
        /* OpenSSL may return a key from a later PEM block. */
        RSA_free(rsa);
        m2_raise_from_callback(_rsa_err, "passphrase callback failed");
        return NULL;
    }
    return rsa;
}
%}
%typemap(out) RSA * ;

%inline %{
int rsa_write_key(RSA *rsa, BIO *f, EVP_CIPHER *cipher, PyObject *pyfunc) {
    int ret;

    Py_INCREF(pyfunc);
    Py_BEGIN_ALLOW_THREADS
    ret = PEM_write_bio_RSAPrivateKey(f, rsa, cipher, NULL, 0,
        passphrase_callback, (void *)pyfunc);
    Py_END_ALLOW_THREADS
    Py_DECREF(pyfunc);
    return ret;
}
%}

%inline %{
int rsa_write_key_no_cipher(RSA *rsa, BIO *f, PyObject *pyfunc) {
    int ret;

    Py_INCREF(pyfunc);
    Py_BEGIN_ALLOW_THREADS
    ret = PEM_write_bio_RSAPrivateKey(f, rsa, NULL, NULL, 0,
                      passphrase_callback, (void *)pyfunc);
    Py_END_ALLOW_THREADS
    Py_DECREF(pyfunc);
    return ret;
}
%}

%threadallow rsa_read_pub_key;
%inline %{
RSA *rsa_read_pub_key(BIO *f) {
    return PEM_read_bio_RSA_PUBKEY(f, NULL, no_passphrase_callback, NULL);
}
%}

%threadallow rsa_write_pub_key;
%inline %{
int rsa_write_pub_key(RSA *rsa, BIO *f) {
    return PEM_write_bio_RSA_PUBKEY(f, rsa);
}

PyObject *rsa_get_e(RSA *rsa) {
    const BIGNUM* e = NULL;
    RSA_get0_key(rsa, NULL, &e, NULL);
    if (!e) {
        PyErr_SetString(_rsa_err, "'e' is unset");
        return NULL;
    }
    return bn_to_mpi(e);
}

PyObject *rsa_get_n(RSA *rsa) {
    const BIGNUM* n = NULL;
    RSA_get0_key(rsa, &n, NULL, NULL);
    if (!n) {
        PyErr_SetString(_rsa_err, "'n' is unset");
        return NULL;
    }
    return bn_to_mpi(n);
}

PyObject *rsa_set_e(RSA *rsa, PyObject *eval) {
    const BIGNUM* n_read = NULL;
    BIGNUM* n = NULL;
    BIGNUM* e;

    if (!(e = m2_PyObject_AsBIGNUM(eval, _rsa_err))) {
        return NULL;
    }

    /* n and e must be set at the same time so if e is unset, set it to zero */
    RSA_get0_key(rsa, &n_read, NULL, NULL);
    if (!n_read) {
        n = BN_new();
    }

    if (RSA_set0_key(rsa, n, e, NULL) != 1) {
        PyErr_SetString(_rsa_err, "Cannot set fields of RSA object.");
        BN_free(e);
        BN_free(n);
        return NULL;
    }
    Py_RETURN_NONE;
}

PyObject *rsa_set_n(RSA *rsa, PyObject *nval) {
    BIGNUM* n;
    const BIGNUM* e_read = NULL;
    BIGNUM* e = NULL;

    if (!(n = m2_PyObject_AsBIGNUM(nval, _rsa_err))) {
        return NULL;
    }

    /* n and e must be set at the same time so if e is unset, set it to zero */
    RSA_get0_key(rsa, NULL, &e_read, NULL);
    if (!e_read) {
        e = BN_new();
    }

    if (RSA_set0_key(rsa, n, e, NULL) != 1) {
        PyErr_SetString(_rsa_err, "Cannot set fields of RSA object.");
        BN_free(n);
        BN_free(e);
        return NULL;
    }
    Py_RETURN_NONE;
}

PyObject *rsa_set_en(RSA *rsa, PyObject *eval, PyObject* nval) {
    BIGNUM* e, *n;

    if (!(e = m2_PyObject_AsBIGNUM(eval, _rsa_err))) {
        return NULL;
    }
    if (!(n = m2_PyObject_AsBIGNUM(nval, _rsa_err))) {
        BN_free(e);
        return NULL;
    }

    if (!RSA_set0_key(rsa, n, e, NULL)) {
        PyErr_SetString(_rsa_err, "Cannot set fields of RSA object.");
        BN_free(e);
        BN_free(n);
        return NULL;
    }
    Py_RETURN_NONE;
}

static BIGNUM* PyObject_Bin_AsBIGNUM(PyObject* value) {
    BIGNUM* bn = NULL;
    Py_buffer vbuf;

    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1) {
        return NULL;
    }

    if (!(bn = BN_bin2bn((const unsigned char *)vbuf.buf, vbuf.len, NULL))) {
        /* If conversion fails, set error and fall through to cleanup */
        m2_PyErr_Msg(_rsa_err);
    }

    m2_PyBuffer_Release(value, &vbuf);

    return bn;
}

PyObject *rsa_set_en_bin(RSA *rsa, PyObject *eval, PyObject* nval) {
    BIGNUM* e, *n;

    if (!(e = PyObject_Bin_AsBIGNUM(eval)) ||
        !(n = PyObject_Bin_AsBIGNUM(nval))) {
        return NULL;
    }

    if (!RSA_set0_key(rsa, e, n, NULL)) {
        PyErr_SetString(_rsa_err, "Cannot set fields of RSA object.");
        BN_free(e);
        BN_free(n);
        return NULL;
    }
    Py_RETURN_NONE;
}

PyObject *rsa_private_encrypt(RSA *rsa, PyObject *from, int padding) {
    void *tbuf;
    PyObject *ret;
    int tlen;
    Py_buffer pybuf;

    if (m2_PyObject_GetBufferInt(from, &pybuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (!(tbuf = PyMem_Malloc(RSA_size(rsa)))) {
        PyErr_SetString(PyExc_MemoryError, "rsa_private_encrypt");
        m2_PyBuffer_Release(from, &pybuf);
        return NULL;
    }
    tlen = RSA_private_encrypt(pybuf.len, (unsigned char *)pybuf.buf,
                               (unsigned char *)tbuf, rsa, padding);
    if (tlen == -1) {
        m2_PyErr_Msg(_rsa_err);
        PyMem_Free(tbuf);
        m2_PyBuffer_Release(from, &pybuf);
        return NULL;
    }

    ret = PyBytes_FromStringAndSize((const char *)tbuf, tlen);

    PyMem_Free(tbuf);
    m2_PyBuffer_Release(from, &pybuf);
    return ret;
}

PyObject *rsa_public_decrypt(RSA *rsa, PyObject *from, int padding) {
    void *tbuf;
    int tlen = 0;
    PyObject *ret;
    Py_buffer pybuf;

    if (m2_PyObject_GetBufferInt(from, &pybuf, PyBUF_SIMPLE) == -1)
        return NULL;

    /* OpenSSL docs are confused here: it says we only need buffer
     * 'RSA_size()-11', but it is true only for RSA PKCS#1 type 1
     * padding. For other uses we need to use different sizes. */
    if (!(tbuf = PyMem_Malloc(RSA_size(rsa)))) {
        PyErr_SetString(PyExc_MemoryError, "rsa_public_decrypt");
        m2_PyBuffer_Release(from, &pybuf);
        return NULL;
    }
    tlen = RSA_public_decrypt(pybuf.len, (unsigned char *)pybuf.buf,
                              (unsigned char *)tbuf, rsa, padding);
    if (tlen == -1) {
        ERR_clear_error();
        PyErr_Clear();
        PyMem_Free(tbuf);
        m2_PyBuffer_Release(from, &pybuf);
        Py_RETURN_NONE;
    }

    ret = PyBytes_FromStringAndSize((const char *)tbuf, tlen);

    PyMem_Free(tbuf);
    m2_PyBuffer_Release(from, &pybuf);
    return ret;
}

PyObject *rsa_public_encrypt(RSA *rsa, PyObject *from, int padding) {
    void *tbuf;
    int tlen;
    PyObject *ret;
    Py_buffer pybuf;

    if (m2_PyObject_GetBufferInt(from, &pybuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (!(tbuf = PyMem_Malloc(RSA_size(rsa)))) {
        PyErr_SetString(PyExc_MemoryError, "rsa_public_encrypt");
        m2_PyBuffer_Release(from, &pybuf);
        return NULL;
    }
    tlen = RSA_public_encrypt(pybuf.len, (unsigned char *)pybuf.buf,
        (unsigned char *)tbuf, rsa, padding);
    if (tlen == -1) {
        m2_PyErr_Msg(_rsa_err);
        PyMem_Free(tbuf);
        m2_PyBuffer_Release(from, &pybuf);
        return NULL;
    }

    ret = PyBytes_FromStringAndSize((const char *)tbuf, tlen);

    PyMem_Free(tbuf);
    m2_PyBuffer_Release(from, &pybuf);
    return ret;
}

PyObject *rsa_private_decrypt(RSA *rsa, PyObject *from, int padding) {
    void *tbuf;
    int tlen;
    PyObject *ret;
    Py_buffer pybuf;

    if (m2_PyObject_GetBufferInt(from, &pybuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (!(tbuf = PyMem_Malloc(RSA_size(rsa)))) {
        PyErr_SetString(PyExc_MemoryError, "rsa_private_decrypt");
        m2_PyBuffer_Release(from, &pybuf);
        return NULL;
    }

    tlen = RSA_private_decrypt(pybuf.len, (unsigned char *)pybuf.buf,
                               (unsigned char *)tbuf, rsa, padding);
    if (tlen == -1) {
        ERR_clear_error();
        PyErr_Clear();
        PyMem_Free(tbuf);
        m2_PyBuffer_Release(from, &pybuf);
        Py_RETURN_NONE;
    }
    ret = PyBytes_FromStringAndSize((const char *)tbuf, tlen);

    PyMem_Free(tbuf);
    m2_PyBuffer_Release(from, &pybuf);
    return ret;
}

PyObject *rsa_padding_add_pkcs1_pss(RSA *rsa, PyObject *digest, EVP_MD *hash, int salt_length) {
    unsigned char *tbuf;
    int result, tlen;
    PyObject *ret;
    Py_buffer dbuf;

    if (m2_PyObject_GetBufferInt(digest, &dbuf, PyBUF_SIMPLE) == -1)
        return NULL;

    /* RSA_padding_add_PKCS1_PSS() takes no digest length, it always
     * reads EVP_MD_size(hash) bytes. */
    if (dbuf.len != EVP_MD_size(hash)) {
        PyErr_SetString(_rsa_err, "invalid digest length");
        m2_PyBuffer_Release(digest, &dbuf);
        return NULL;
    }

    tlen = RSA_size(rsa);

    if (!(tbuf = OPENSSL_malloc(tlen))) {
        PyErr_SetString(PyExc_MemoryError, "rsa_padding_add_pkcs1_pss");
        m2_PyBuffer_Release(digest, &dbuf);
        return NULL;
    }
    result = RSA_padding_add_PKCS1_PSS(
        rsa,
        tbuf,
        (unsigned char *)dbuf.buf,
        hash,
        salt_length);

    /* RSA_padding_add_PKCS1_PSS() returns 1 on success and 0 on failure
     * (e.g. salt or digest too large for the key); on failure tbuf is
     * left unwritten and must not be returned. */
    if (result != 1) {
        m2_PyErr_Msg(_rsa_err);
        OPENSSL_cleanse(tbuf, tlen);
        OPENSSL_free(tbuf);
        m2_PyBuffer_Release(digest, &dbuf);
        return NULL;
    }
    ret = PyBytes_FromStringAndSize((const char *)tbuf, tlen);
    OPENSSL_cleanse(tbuf, tlen);
    OPENSSL_free(tbuf);
    m2_PyBuffer_Release(digest, &dbuf);
    return ret;
}

int rsa_verify_pkcs1_pss(RSA *rsa, PyObject *digest, PyObject *signature, EVP_MD *hash, int salt_length) {
    int ret;
    Py_buffer dbuf, sbuf;

    if (m2_PyObject_GetBufferInt(digest, &dbuf, PyBUF_SIMPLE) == -1) {
        return 0;
    }

    if (m2_PyObject_GetBufferInt(signature, &sbuf, PyBUF_SIMPLE) == -1) {
        m2_PyBuffer_Release(digest, &dbuf);
        return 0;
    }

    /* RSA_verify_PKCS1_PSS() takes no lengths, it always reads
     * EVP_MD_size(hash) bytes of the digest and RSA_size(rsa) bytes of
     * the decrypted signature. Anything else cannot be a valid
     * signature over the digest. */
    if (dbuf.len != EVP_MD_size(hash) || sbuf.len != RSA_size(rsa)) {
        m2_PyBuffer_Release(digest, &dbuf);
        m2_PyBuffer_Release(signature, &sbuf);
        return 0;
    }

    ret = RSA_verify_PKCS1_PSS(
        rsa,
        (unsigned char *)dbuf.buf,
        hash,
        (unsigned char *)sbuf.buf,
        salt_length);

    m2_PyBuffer_Release(digest, &dbuf);
    m2_PyBuffer_Release(signature, &sbuf);
    return ret;
}

PyObject *rsa_sign(RSA *rsa, PyObject *py_digest_string, int method_type) {
    int digest_len = 0;
    int buf_len = 0;
    int ret = 0;
    unsigned int real_buf_len = 0;
    char *digest_string = NULL;
    unsigned char * sign_buf = NULL;
    PyObject *signature;

    ret = m2_PyString_AsStringAndSizeInt(py_digest_string, &digest_string,
                                         &digest_len);
    if (ret == -1) {
        /* PyString_AsStringAndSize raises the correct exceptions. */
        return NULL;
    }

    buf_len = RSA_size(rsa);
    sign_buf = (unsigned char *)PyMem_Malloc(buf_len);
    ret = RSA_sign(method_type, (const unsigned char *)digest_string, digest_len,
                   sign_buf, &real_buf_len, rsa);

    if (!ret) {
        m2_PyErr_Msg(_rsa_err);
        PyMem_Free(sign_buf);
        return NULL;
    }

    signature =  PyBytes_FromStringAndSize((const char*) sign_buf, buf_len);

    PyMem_Free(sign_buf);
    return signature;
}

int rsa_verify(RSA *rsa, PyObject *py_verify_string, PyObject* py_sign_string, int method_type){
    int ret = 0;
    char * sign_string = NULL;
    char * verify_string = NULL;
    int verify_len = 0;
    int sign_len = 0;

    ret = m2_PyString_AsStringAndSizeInt(py_verify_string, &verify_string,
                                         &verify_len);
    if (ret == -1) {
        /* PyString_AsStringAndSize raises the correct exceptions. */
        return 0;
    }
    ret = m2_PyString_AsStringAndSizeInt(py_sign_string, &sign_string,
                                         &sign_len);
    if (ret == -1) {
        return 0;
    }

    ret = RSA_verify(method_type, (unsigned char *) verify_string,
                     verify_len, (unsigned char *) sign_string,
                     sign_len, rsa);
    if (!ret) {
        m2_PyErr_Msg(_rsa_err);
        return 0;
    }
    return ret;
}

PyObject *rsa_generate_key(int bits, unsigned long e, PyObject *pyfunc) {
    RSA *rsa;
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */
    BN_GENCB *gencb;
    BIGNUM *e_big;
    int ret;

    if ((e_big=BN_new()) == NULL) {
        m2_PyErr_Msg(_rsa_err);
        return NULL;
    }

    if (BN_set_word(e_big, e) == 0) {
        m2_PyErr_Msg(_rsa_err);
        BN_free(e_big);
        return NULL;
    }

    if ((gencb=BN_GENCB_new()) == NULL) {
        m2_PyErr_Msg(_rsa_err);
        BN_free(e_big);
        return NULL;
    }

    if ((rsa = RSA_new()) == NULL) {
        m2_PyErr_Msg(_rsa_err);
        BN_free(e_big);
        BN_GENCB_free(gencb);
        return NULL;
    }

    BN_GENCB_set(gencb, bn_gencb_callback, (void *) pyfunc);

    Py_INCREF(pyfunc);
    ret = RSA_generate_key_ex(rsa, bits, e_big, gencb);
    BN_free(e_big);
    BN_GENCB_free(gencb);
    Py_DECREF(pyfunc);

    if (ret)
        return SWIG_NewPointerObj((void *)rsa, SWIGTYPE_p_RSA, 0);

    m2_PyErr_Msg(_rsa_err);
    RSA_free(rsa);
    return NULL;
}

int rsa_type_check(RSA *rsa) {
    return 1;
}

int rsa_check_pub_key(RSA *rsa) {
    const BIGNUM* n, *e;
    RSA_get0_key(rsa, &n, &e, NULL);
    return n && e;
}

int rsa_set_ex_data(RSA *rsa, int index, long data) {
    m2_rsa_ex_data *head, *entry;

    ERR_clear_error();
    if (index < 0)
        return 0;

    /* Set/get hold the GIL, which serializes lazy index registration. */
    if (m2_rsa_ex_data_index < 0) {
        m2_rsa_ex_data_index = RSA_get_ex_new_index(
            0, NULL, NULL, m2_rsa_ex_data_dup, m2_rsa_ex_data_free);
        if (m2_rsa_ex_data_index < 0) {
            ERR_clear_error();
            PyErr_NoMemory();
            return 0;
        }
    }

    head = RSA_get_ex_data(rsa, m2_rsa_ex_data_index);
    for (entry = head; entry != NULL; entry = entry->next) {
        if (entry->index == index) {
            entry->value = data;
            return 1;
        }
    }

    entry = OPENSSL_malloc(sizeof(*entry));
    if (entry == NULL) {
        ERR_clear_error();
        PyErr_NoMemory();
        return 0;
    }
    entry->index = index;
    entry->value = data;
    entry->next = head;
    if (!RSA_set_ex_data(rsa, m2_rsa_ex_data_index, entry)) {
        OPENSSL_free(entry);
        ERR_clear_error();
        PyErr_NoMemory();
        return 0;
    }
    return 1;
}

PyObject *rsa_get_ex_data(RSA *rsa, int index) {
    const m2_rsa_ex_data *entry = NULL;

    ERR_clear_error();
    if (index >= 0 && m2_rsa_ex_data_index >= 0)
        entry = RSA_get_ex_data(rsa, m2_rsa_ex_data_index);
    for (; entry != NULL; entry = entry->next) {
        if (entry->index == index)
            return PyLong_FromLong(entry->value);
    }

    PyErr_SetString(_rsa_err, "RSA ex_data index is unset");
    return NULL;
}
%}

%threadallow rsa_write_key_der;
%inline %{
int rsa_write_key_der(RSA *rsa, BIO *bio) {
    return i2d_RSAPrivateKey_bio(bio, rsa);
}
%}
