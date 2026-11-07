/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Copyright (c) 1999 Ng Pheng Siong. All rights reserved. */
/* $Id$ */

%include <openssl/opensslconf.h>

#if defined(OPENSSL_NO_RC4)
#undef OPENSSL_NO_RC4
%constant OPENSSL_NO_RC4 = 1;
#else
%constant OPENSSL_NO_RC4 = 0;

%{
#include <openssl/rc4.h>
%}

%inline %{
typedef struct m2_rc4_key {
    RC4_KEY key;
    int initialized;
} m2_rc4_key;
%}

%apply Pointer NONNULL { m2_rc4_key * };

%inline %{
m2_rc4_key *rc4_new(void) {
    m2_rc4_key *key = PyMem_Malloc(sizeof(*key));

    if (key == NULL) {
        PyErr_SetString(PyExc_MemoryError, "rc4_new");
        return NULL;
    }
    key->initialized = 0;
    return key;
}

void rc4_free(m2_rc4_key *key) {
    OPENSSL_cleanse(&key->key, sizeof(key->key));
    PyMem_Free(key);
}

PyObject *rc4_set_key(m2_rc4_key *key, PyObject *value) {
    Py_buffer vbuf;

    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (vbuf.len == 0) {
        PyErr_SetString(PyExc_ValueError, "RC4 key must not be empty");
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }
    RC4_set_key(&key->key, vbuf.len, vbuf.buf);
    key->initialized = 1;
    m2_PyBuffer_Release(value, &vbuf);
    Py_RETURN_NONE;
}

PyObject *rc4_update(m2_rc4_key *key, PyObject *in) {
    PyObject *ret;
    void *out;
    Py_buffer buf;

    if (!key->initialized) {
        PyErr_SetString(PyExc_ValueError, "RC4 key has not been set");
        return NULL;
    }
    if (m2_PyObject_GetBuffer(in, &buf, PyBUF_SIMPLE) == -1)
        return NULL;

    if (!(out = PyMem_Malloc(buf.len))) {
        PyErr_SetString(PyExc_MemoryError, "expected a string object");
        m2_PyBuffer_Release(in, &buf);
        return NULL;
    }
    RC4(&key->key, buf.len, buf.buf, out);
    ret = PyBytes_FromStringAndSize((char*)out, buf.len);
    PyMem_Free(out);
    m2_PyBuffer_Release(in, &buf);
    return ret;
}

int rc4_type_check(m2_rc4_key *key) {
    return 1;
}
%}

#endif
