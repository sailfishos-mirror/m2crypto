/* Copyright (c) 1999-2004 Ng Pheng Siong. All rights reserved. */
/* $Id$ */

%{
#include <openssl/evp.h>
#include <openssl/aes.h>

/*
// 2004-10-10, ngps:
// CTR mode is not included in the default OpenSSL build.
// To use the AES CTR ciphers, link with your own copy of OpenSSL.
*/
#ifdef HAVE_AES_CTR
extern EVP_CIPHER const *EVP_aes_128_ctr(void);
extern EVP_CIPHER const *EVP_aes_192_ctr(void);
extern EVP_CIPHER const *EVP_aes_256_ctr(void);
#endif
%}

%apply Pointer NONNULL { AES_KEY * };

%constant int AES_BLOCK_SIZE = AES_BLOCK_SIZE;

%inline %{
AES_KEY *aes_new(void) {
    AES_KEY *key;

    if (!(key = (AES_KEY *)PyMem_Malloc(sizeof(AES_KEY)))) {
        PyErr_SetString(PyExc_MemoryError,
                        "Insufficient memory for AES key.");
        return NULL;
    }
    return key;
}

void AES_free(AES_KEY *key) {
    PyMem_Free((void *)key);
}

/*
// op == 0: encrypt
// otherwise: decrypt (Python code will supply the value 1.)
*/
PyObject *AES_set_key(AES_KEY *key, PyObject *value, int bits, int op) {
    Py_buffer vbuf;
    int ret;

    if (m2_PyObject_GetBuffer(value, &vbuf, PyBUF_SIMPLE) == -1)
      return NULL;

    if (vbuf.len != bits / 8) {
        PyErr_SetString(PyExc_ValueError,
                        "AES_set_key: key length does not match bits");
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }
    if (op == 0)
        ret = AES_set_encrypt_key((const unsigned char *)vbuf.buf, bits, key);
    else
        ret = AES_set_decrypt_key((const unsigned char *)vbuf.buf, bits, key);
    m2_PyBuffer_Release(value, &vbuf);
    if (ret != 0) {
        PyErr_SetString(PyExc_ValueError,
                        "AES_set_key: bits must be 128, 192 or 256");
        return NULL;
    }
    Py_RETURN_NONE;
}

/*
// op == 0: encrypt
// otherwise: decrypt (Python code will supply the value 1.)
*/
PyObject *AES_crypt(const AES_KEY *key, PyObject *in, int outlen, int op) {
    unsigned char *out;
    PyObject *res;
    Py_buffer buf;

    if (m2_PyObject_GetBuffer(in, &buf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (buf.len != AES_BLOCK_SIZE || outlen != AES_BLOCK_SIZE) {
        PyErr_SetString(PyExc_ValueError,
                        "AES_crypt: input and output must be one AES block");
        m2_PyBuffer_Release(in, &buf);
        return NULL;
    }
    if (!(out=(unsigned char *)PyMem_Malloc(outlen))) {
        PyErr_SetString(PyExc_MemoryError, "AES_crypt");
        m2_PyBuffer_Release(in, &buf);
        return NULL;
    }
    if (op == 0)
        AES_encrypt((const unsigned char *)buf.buf, out, key);
    else
        AES_decrypt((const unsigned char *)buf.buf, out, key);
    m2_PyBuffer_Release(in, &buf);
    res = PyBytes_FromStringAndSize((char*)out, outlen);
    PyMem_Free(out);
    return res;
}

int AES_type_check(AES_KEY *key) {
    return 1;
}
%}
