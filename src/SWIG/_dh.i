/* Copyright (c) 1999 Ng Pheng Siong. All rights reserved. */
/* $Id$ */

%{
#include <openssl/bn.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/dh.h>

/* Largest modulus OpenSSL accepts for DH key generation and derivation.
 * Defined by all supported OpenSSL releases (and overridable when OpenSSL
 * is built); the fallback is OpenSSL's own default. */
#ifndef OPENSSL_DH_MAX_MODULUS_BITS
#define OPENSSL_DH_MAX_MODULUS_BITS 10000
#endif
%}

%constant int OPENSSL_DH_MAX_MODULUS_BITS = OPENSSL_DH_MAX_MODULUS_BITS;

%apply Pointer NONNULL { DH * };

%rename(dh_new) DH_new;
extern DH *DH_new(void);
%rename(dh_free) DH_free;
extern void DH_free(DH *);
%rename(dh_size) DH_size;
extern int DH_size(const DH *);
%rename(dhparams_print) DHparams_print;
%threadallow DHparams_print;
extern int DHparams_print(BIO *, const DH *);

%constant int dh_check_ok             = 0;
%constant int dh_check_p_not_prime    = DH_CHECK_P_NOT_PRIME;
%constant int dh_check_p_not_strong   = DH_CHECK_P_NOT_STRONG_PRIME;
%constant int dh_check_g_failed       = DH_UNABLE_TO_CHECK_GENERATOR;
%constant int dh_check_bad_g          = DH_NOT_SUITABLE_GENERATOR;

%constant DH_GENERATOR_2          = 2;
%constant DH_GENERATOR_5          = 5;

%warnfilter(454) _dh_err;
%inline %{
static PyObject *_dh_err;

void dh_init(PyObject *dh_err) {
    Py_INCREF(dh_err);
    _dh_err = dh_err;
}

int dh_type_check(DH *dh) {
    /* Our getting here means we passed Swig's type checking,
    XXX Still need to check the pointer for sanity? */
    return 1;
}
%}

%threadallow dh_read_parameters;
%inline %{
DH *dh_read_parameters(BIO *bio) {
    return PEM_read_bio_DHparams(bio, NULL, no_passphrase_callback, NULL);
}

DH *dh_generate_parameters(int plen, int g, PyObject *pyfunc) {
    DH *dh;
    BN_GENCB *gencb;
    int ret;

    if ((gencb=BN_GENCB_new()) == NULL) {
        m2_PyErr_Msg(_dh_err);
        return NULL;
    }

    if ((dh=DH_new()) == NULL) {
        m2_PyErr_Msg(_dh_err);
        BN_GENCB_free(gencb);
        return NULL;
    }

    BN_GENCB_set(gencb, bn_gencb_callback, (void *)pyfunc);

    Py_INCREF(pyfunc);
    ret = DH_generate_parameters_ex(dh, plen, g, gencb);
    Py_DECREF(pyfunc);
    BN_GENCB_free(gencb);

    if (ret)
        return dh;

    m2_PyErr_Msg(_dh_err);
    DH_free(dh);
    return NULL;
}

/* DH_generate_key() dereferences the prime without checking it. */
int dh_generate_key(DH *dh) {
    const BIGNUM *p = NULL, *g = NULL;

    DH_get0_pqg(dh, &p, NULL, &g);
    if (p == NULL || g == NULL) {
        PyErr_SetString(_dh_err, "DH parameters are unset");
        return -1;
    }
    if (DH_generate_key(dh) != 1) {
        m2_PyErr_Msg(_dh_err);
        return -1;
    }
    return 1;
}

int dh_check(DH *dh) {
    int err = 0;
    int ret;
    const BIGNUM *p = NULL, *g = NULL;

    DH_get0_pqg(dh, &p, NULL, &g);
    if (p == NULL || g == NULL) {
        PyErr_SetString(_dh_err, "DH parameters are unset");
        return -1;
    }
    Py_BEGIN_ALLOW_THREADS
    ret = DH_check(dh, &err);
    Py_END_ALLOW_THREADS
    if (ret != 1) {
        m2_PyErr_Msg(_dh_err);
        return -1;
    }
    return err;
}

PyObject *dh_compute_key(DH *dh, PyObject *pubkey) {
    Py_buffer pkbuf;
    int klen;
    void *key;
    BIGNUM *pk;
    const BIGNUM *q = NULL;
    int codes = 0, checks;
    PyObject *ret;

    DH_get0_pqg(dh, NULL, &q, NULL);
    checks = dh_check(dh);
    if (checks < 0)
        return NULL;
    /* Without an explicit subgroup order, require a safe-prime group.
     * Range checks then exclude its only small subgroups. With q set,
     * DH_check_pub_key also verifies subgroup membership. */
    if (q != NULL)
        checks &= ~DH_CHECK_P_NOT_SAFE_PRIME;
    if (checks != 0) {
        PyErr_SetString(_dh_err, "invalid or unsafe DH parameters");
        return NULL;
    }

    if (m2_PyObject_GetBufferInt(pubkey, &pkbuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (!(pk = BN_mpi2bn((unsigned char *)pkbuf.buf, pkbuf.len, NULL))) {
        m2_PyErr_Msg(_dh_err);
        m2_PyBuffer_Release(pubkey, &pkbuf);
        return NULL;
    }
    if (DH_check_pub_key(dh, pk, &codes) != 1 || codes != 0) {
        PyErr_SetString(_dh_err, "invalid DH peer public key");
        BN_free(pk);
        m2_PyBuffer_Release(pubkey, &pkbuf);
        return NULL;
    }
    if (!(key = PyMem_Malloc(DH_size(dh)))) {
        BN_free(pk);
        PyErr_SetString(PyExc_MemoryError, "dh_compute_key");
        m2_PyBuffer_Release(pubkey, &pkbuf);
        return NULL;
    }
    if ((klen = DH_compute_key((unsigned char *)key, pk, dh)) <= 0) {
        BN_free(pk);
        PyMem_Free(key);
        m2_PyErr_Msg(_dh_err);
        m2_PyBuffer_Release(pubkey, &pkbuf);
        return NULL;
    }

    ret = PyBytes_FromStringAndSize((const char *)key, klen);

    BN_free(pk);
    PyMem_Free(key);
    m2_PyBuffer_Release(pubkey, &pkbuf);
    return ret;
}

PyObject *dh_get_p(DH *dh) {
    const BIGNUM* p = NULL;
    DH_get0_pqg(dh, &p, NULL, NULL);
    if (!p) {
        PyErr_SetString(_dh_err, "'p' is unset");
        return NULL;
    }
    return bn_to_mpi(p);
}

PyObject *dh_get_g(DH *dh) {
    const BIGNUM* g = NULL;
    DH_get0_pqg(dh, NULL, NULL, &g);
    if (!g) {
        PyErr_SetString(_dh_err, "'g' is unset");
        return NULL;
    }
    return bn_to_mpi(g);
}

PyObject *dh_get_pub(DH *dh) {
    const BIGNUM* pub_key = NULL;
    DH_get0_key(dh, &pub_key, NULL);
    if (!pub_key) {
        PyErr_SetString(_dh_err, "'pub' is unset");
        return NULL;
    }
    return bn_to_mpi(pub_key);
}

PyObject *dh_get_priv(DH *dh) {
    const BIGNUM* priv_key = NULL;
    DH_get0_key(dh, NULL, &priv_key);
    if (!priv_key) {
        PyErr_SetString(_dh_err, "'priv' is unset");
        return NULL;
    }
    return bn_to_mpi(priv_key);
}

PyObject *dh_set_pg(DH *dh, PyObject *pval, PyObject* gval) {
    BIGNUM* p = NULL;
    BIGNUM* g = NULL;
    Py_buffer pbuf, gbuf;

    /* Try pval as a buffer (MPI format) */
    if (m2_PyObject_GetBufferInt(pval, &pbuf, PyBUF_SIMPLE) != -1) {
        ERR_clear_error();
        if (!(p = BN_mpi2bn((unsigned char *)pbuf.buf, pbuf.len, NULL))) {
            m2_PyErr_Msg(_dh_err);
            m2_PyBuffer_Release(pval, &pbuf);
            return NULL;
        }
        m2_PyBuffer_Release(pval, &pbuf);
    } else {
        PyErr_Clear(); /* Clear buffer-related errors and try integer conversion */
    }

    /* If not set by buffer conversion, try standard BIGNUM conversion (e.g., from Python int) */
    if (p == NULL) {
        if (!(p = m2_PyObject_AsBIGNUM(pval, _dh_err))) {
            return NULL; /* Failed both buffer and standard conversion */
        }
    }

    /* Try gval as a buffer (MPI format) */
    if (m2_PyObject_GetBufferInt(gval, &gbuf, PyBUF_SIMPLE) != -1) {
        if (!(g = BN_mpi2bn((unsigned char *)gbuf.buf, gbuf.len, NULL))) {
            PyErr_SetString(_dh_err, ERR_reason_error_string(ERR_get_error()));
            m2_PyBuffer_Release(gval, &gbuf);
            BN_free(p); /* Clean up p as well */
            return NULL;
        }
        m2_PyBuffer_Release(gval, &gbuf);
    } else {
        PyErr_Clear(); /* Clear buffer-related errors and try integer conversion */
    }

    /* If not set by buffer conversion, try standard BIGNUM conversion (e.g., from Python int) */
    if (g == NULL) {
        if (!(g = m2_PyObject_AsBIGNUM(gval, _dh_err))) {
            BN_free(p); /* Clean up p */
            return NULL; /* Failed both buffer and standard conversion */
        }
    }

    if (!DH_set0_pqg(dh, p, NULL, g)) {
        PyErr_SetString(_dh_err,
            "Cannot set prime number or generator of Z_p for DH.");
        BN_free(p);
        BN_free(g);
        return NULL;
    }

    Py_RETURN_NONE;
}
%}

