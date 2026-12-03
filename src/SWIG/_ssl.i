/* -*- Mode: C; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Copyright (c) 1999-2004 Ng Pheng Siong. All rights reserved. */
/*
** Portions created by Open Source Applications Foundation (OSAF) are
** Copyright (C) 2004-2005 OSAF. All Rights Reserved.
**
** Copyright (c) 2009-2010 Heikki Toivonen. All rights reserved.
**
*/
/* $Id$ */
%{
#include <pythread.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/dh.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <assert.h>

static int m2_ssl_passphrase_index = -1;

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#pragma comment(lib, "Ws2_32")
typedef unsigned __int64 uint64_t;
#else
#include <sys/time.h>
#include <poll.h>
#include <errno.h>
#endif

/*
 * Winsock reports socket failures through WSAGetLastError(), not
 * errno.  Read the value straight after the failing call, before the
 * GIL is reacquired: CPython preserves errno across that, but taking
 * the GIL on Windows can overwrite the last-error value.
 */
static int m2_sock_errno(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

/* An SO_RCVTIMEO/SO_SNDTIMEO timeout on a blocking socket. */
static int m2_sock_errno_is_timeout(int sock_err) {
#ifdef _WIN32
    return sock_err == WSAETIMEDOUT || sock_err == WSAEWOULDBLOCK;
#else
    return sock_err == EAGAIN || sock_err == EWOULDBLOCK;
#endif
}

static int m2_sock_errno_is_eintr(int sock_err) {
#ifdef _WIN32
    return sock_err == WSAEINTR;
#else
    return sock_err == EINTR;
#endif
}

/* Raise exc as (code, message) for a captured socket error. */
static void m2_PyErr_SetFromSockErrno(PyObject *exc, int sock_err) {
#ifdef _WIN32
    PyErr_SetExcFromWindowsErr(exc, sock_err);
#else
    errno = sock_err;
    PyErr_SetFromErrno(exc);
#endif
}
%}

%include <openssl/safestack.h>

%apply Pointer NONNULL { SSL_CTX * };
%apply Pointer NONNULL { SSL * };
%apply Pointer NONNULL { SSL_CIPHER * };
%apply Pointer NONNULL { STACK_OF(SSL_CIPHER) * };
/* Allowing STACK_OF(X509) to be a null pointer for methods
   such as X509_STORE_CTX_init, which uses a NULL STACK_OF(X509)
   to signify no untrsuted chain will be used.
*/
/*%apply Pointer NONNULL { STACK_OF(X509) * };*/
%apply Pointer NONNULL { BIO * };
%apply Pointer NONNULL { DH * };
%apply Pointer NONNULL { RSA * };
%apply Pointer NONNULL { EVP_PKEY *};
%apply Pointer NONNULL { PyObject *pyfunc };

%rename(ssl_get_ciphers) SSL_get_ciphers;
extern STACK_OF(SSL_CIPHER) *SSL_get_ciphers(const SSL *ssl);

%rename(ssl_get_version) SSL_get_version;
extern const char *SSL_get_version(const SSL *);
%rename(ssl_get_error) SSL_get_error;
extern int SSL_get_error(const SSL *, int);
%rename(ssl_get_state) SSL_state_string;
extern const char *SSL_state_string(const SSL *);
%rename(ssl_get_state_v) SSL_state_string_long;
extern const char *SSL_state_string_long(const SSL *);
%rename(ssl_get_alert_type) SSL_alert_type_string;
extern const char *SSL_alert_type_string(int);
%rename(ssl_get_alert_type_v) SSL_alert_type_string_long;
extern const char *SSL_alert_type_string_long(int);
%rename(ssl_get_alert_desc) SSL_alert_desc_string;
extern const char *SSL_alert_desc_string(int);
%rename(ssl_get_alert_desc_v) SSL_alert_desc_string_long;
extern const char *SSL_alert_desc_string_long(int);

%rename(sslv23_method) SSLv23_method;
extern SSL_METHOD *SSLv23_method(void);

%typemap(out) SSL_CTX * {
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */

    if ($1 != NULL)
        $result = SWIG_NewPointerObj($1, $1_descriptor, 0);
    else {
        m2_PyErr_Msg(_ssl_err);
        $result = NULL;
    }
}
%rename(ssl_ctx_new) SSL_CTX_new;
extern SSL_CTX *SSL_CTX_new(SSL_METHOD *);
%typemap(out) SSL_CTX *;

%rename(ssl_ctx_free) SSL_CTX_free;
extern void SSL_CTX_free(SSL_CTX *);
%rename(ssl_ctx_set_verify_depth) SSL_CTX_set_verify_depth;
extern void SSL_CTX_set_verify_depth(SSL_CTX *, int);
%rename(ssl_ctx_get_verify_depth) SSL_CTX_get_verify_depth;
extern int SSL_CTX_get_verify_depth(const SSL_CTX *);
%rename(ssl_ctx_get_verify_mode) SSL_CTX_get_verify_mode;
extern int SSL_CTX_get_verify_mode(const SSL_CTX *);
%rename(ssl_ctx_set_cipher_list) SSL_CTX_set_cipher_list;
extern int SSL_CTX_set_cipher_list(SSL_CTX *, const char *);
%rename(ssl_ctx_remove_session) SSL_CTX_remove_session;
extern int SSL_CTX_remove_session(SSL_CTX *, SSL_SESSION *);
%rename(ssl_ctx_set_session_timeout) SSL_CTX_set_timeout;
extern long SSL_CTX_set_timeout(SSL_CTX *, long);
%rename(ssl_ctx_get_session_timeout) SSL_CTX_get_timeout;
extern long SSL_CTX_get_timeout(const SSL_CTX *);
%rename(ssl_ctx_get_cert_store) SSL_CTX_get_cert_store;
extern X509_STORE *SSL_CTX_get_cert_store(const SSL_CTX *);
%rename(ssl_ctx_set_default_verify_paths) SSL_CTX_set_default_verify_paths;
extern int SSL_CTX_set_default_verify_paths(SSL_CTX *ctx);
%rename(ssl_get_ex_data_x509_store_ctx_idx) SSL_get_ex_data_X509_STORE_CTX_idx;
extern int SSL_get_ex_data_X509_STORE_CTX_idx(void);

%rename(bio_new_ssl) BIO_new_ssl;
extern BIO *BIO_new_ssl(SSL_CTX *, int);

%rename(ssl_new) SSL_new;
extern SSL *SSL_new(SSL_CTX *);
%rename(ssl_free) SSL_free;
%threadallow SSL_free;
extern void SSL_free(SSL *);
%rename(ssl_dup) SSL_dup;
extern SSL *SSL_dup(SSL *);
%rename(ssl_set_bio) SSL_set_bio;
extern void SSL_set_bio(SSL *, BIO *, BIO *);
%rename(ssl_set_accept_state) SSL_set_accept_state;
extern void SSL_set_accept_state(SSL *);
%rename(ssl_set_connect_state) SSL_set_connect_state;
extern void SSL_set_connect_state(SSL *);
%rename(ssl_get_shutdown) SSL_get_shutdown;
extern int SSL_get_shutdown(const SSL *);
%rename(ssl_set_shutdown) SSL_set_shutdown;
extern void SSL_set_shutdown(SSL *, int);
%rename(ssl_shutdown) SSL_shutdown;
%threadallow SSL_shutdown;
extern int SSL_shutdown(SSL *);
%rename(ssl_clear) SSL_clear;
extern int SSL_clear(SSL *);
%rename(ssl_do_handshake) SSL_do_handshake;
%threadallow SSL_do_handshake;
extern int SSL_do_handshake(SSL *);
%rename(ssl_renegotiate) SSL_renegotiate;
%threadallow SSL_renegotiate;
extern int SSL_renegotiate(SSL *);
%rename(ssl_pending) SSL_pending;
extern int SSL_pending(const SSL *);

%rename(ssl_get_peer_cert) SSL_get_peer_certificate;
extern X509 *SSL_get_peer_certificate(const SSL *);
%rename(ssl_get_current_cipher) SSL_get_current_cipher;
extern SSL_CIPHER *SSL_get_current_cipher(const SSL *);
%rename(ssl_get_verify_mode) SSL_get_verify_mode;
extern int SSL_get_verify_mode(const SSL *);
%rename(ssl_get_verify_depth) SSL_get_verify_depth;
extern int SSL_get_verify_depth(const SSL *);
%rename(ssl_session_reused) SSL_session_reused;
extern int SSL_session_reused(const SSL *);
%rename(ssl_get_verify_result) SSL_get_verify_result;
extern long SSL_get_verify_result(const SSL *);
%rename(ssl_get_ssl_ctx) SSL_get_SSL_CTX;
extern SSL_CTX *SSL_get_SSL_CTX(const SSL *);
%rename(ssl_get_default_session_timeout) SSL_get_default_timeout;
extern long SSL_get_default_timeout(const SSL *);

%rename(ssl_set_cipher_list) SSL_set_cipher_list;
extern int SSL_set_cipher_list(SSL *, const char *);
%rename(ssl_get_cipher_list) SSL_get_cipher_list;
extern const char *SSL_get_cipher_list(const SSL *, int);

%rename(ssl_cipher_get_name) SSL_CIPHER_get_name;
extern const char *SSL_CIPHER_get_name(const SSL_CIPHER *);
%rename(ssl_cipher_get_version) SSL_CIPHER_get_version;
extern char *SSL_CIPHER_get_version(const SSL_CIPHER *);

%rename(ssl_get_session) SSL_get_session;
extern SSL_SESSION *SSL_get_session(const SSL *);
%rename(ssl_get1_session) SSL_get1_session;
extern SSL_SESSION *SSL_get1_session(SSL *);
%rename(ssl_set_session) SSL_set_session;
extern int SSL_set_session(SSL *, SSL_SESSION *);
%rename(ssl_session_free) SSL_SESSION_free;
extern void SSL_SESSION_free(SSL_SESSION *);
%rename(ssl_session_print) SSL_SESSION_print;
%threadallow SSL_SESSION_print;
extern int SSL_SESSION_print(BIO *, const SSL_SESSION *);
%rename(ssl_session_set_timeout) SSL_SESSION_set_timeout;
extern long SSL_SESSION_set_timeout(SSL_SESSION *, long);
%rename(ssl_session_get_timeout) SSL_SESSION_get_timeout;
extern long SSL_SESSION_get_timeout(const SSL_SESSION *);

extern PyObject *ssl_accept(SSL *ssl, double timeout = -1);
extern PyObject *ssl_connect(SSL *ssl, double timeout = -1);
extern PyObject *ssl_read(SSL *ssl, int num, double timeout = -1);
extern int ssl_write(SSL *ssl, PyObject *blob, double timeout = -1);

%constant int ssl_error_none              = SSL_ERROR_NONE;
%constant int ssl_error_ssl               = SSL_ERROR_SSL;
%constant int ssl_error_want_read         = SSL_ERROR_WANT_READ;
%constant int ssl_error_want_write        = SSL_ERROR_WANT_WRITE;
%constant int ssl_error_want_x509_lookup  = SSL_ERROR_WANT_X509_LOOKUP;
%constant int ssl_error_syscall           = SSL_ERROR_SYSCALL;
%constant int ssl_error_zero_return       = SSL_ERROR_ZERO_RETURN;
%constant int ssl_error_want_connect      = SSL_ERROR_WANT_CONNECT;

%constant int SSL_VERIFY_NONE                 = 0x00;
%constant int SSL_VERIFY_PEER                 = 0x01;
%constant int SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 0x02;
%constant int SSL_VERIFY_CLIENT_ONCE          = 0x04;

%constant int VERIFY_CRL_CHECK_LEAF          = X509_V_FLAG_CRL_CHECK;
%constant int VERIFY_CRL_CHECK_CHAIN         = X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL;


%constant int SSL_ST_CONNECT                  = 0x1000;
%constant int SSL_ST_ACCEPT                   = 0x2000;
%constant int SSL_ST_MASK                     = 0x0FFF;
%constant int SSL_ST_INIT                     = (SSL_ST_CONNECT|SSL_ST_ACCEPT);
%constant int SSL_ST_BEFORE                   = 0x4000;
%constant int SSL_ST_OK                       = 0x03;
/* SWIG 3.0.1 complains about the next line -- simplified declaration for now */
/*%constant int SSL_ST_RENEGOTIATE            = (0x04|SSL_ST_INIT);*/
%constant int SSL_ST_RENEGOTIATE              = (0x04|SSL_ST_CONNECT|SSL_ST_ACCEPT);

%constant int SSL_CB_LOOP                     = 0x01;
%constant int SSL_CB_EXIT                     = 0x02;
%constant int SSL_CB_READ                     = 0x04;
%constant int SSL_CB_WRITE                    = 0x08;
%constant int SSL_CB_ALERT                    = 0x4000; /* used in callback */
%constant int SSL_CB_READ_ALERT               = (SSL_CB_ALERT|SSL_CB_READ);
%constant int SSL_CB_WRITE_ALERT              = (SSL_CB_ALERT|SSL_CB_WRITE);
%constant int SSL_CB_ACCEPT_LOOP              = (SSL_ST_ACCEPT|SSL_CB_LOOP);
%constant int SSL_CB_ACCEPT_EXIT              = (SSL_ST_ACCEPT|SSL_CB_EXIT);
%constant int SSL_CB_CONNECT_LOOP             = (SSL_ST_CONNECT|SSL_CB_LOOP);
%constant int SSL_CB_CONNECT_EXIT             = (SSL_ST_CONNECT|SSL_CB_EXIT);
%constant int SSL_CB_HANDSHAKE_START          = 0x10;
%constant int SSL_CB_HANDSHAKE_DONE           = 0x20;

%constant int SSL_SENT_SHUTDOWN              = 1;
%constant int SSL_RECEIVED_SHUTDOWN          = 2;

%constant int SSL_SESS_CACHE_OFF            = 0x000;
%constant int SSL_SESS_CACHE_CLIENT         = 0x001;
%constant int SSL_SESS_CACHE_SERVER         = 0x002;
%constant int SSL_SESS_CACHE_BOTH           = (SSL_SESS_CACHE_CLIENT|SSL_SESS_CACHE_SERVER);

%{
#ifndef SSL_OP_IGNORE_UNEXPECTED_EOF
#define SSL_OP_IGNORE_UNEXPECTED_EOF 0
#endif
#ifndef SSL_OP_NO_EXTENDED_MASTER_SECRET
#define SSL_OP_NO_EXTENDED_MASTER_SECRET 0
#endif
#ifndef SSL_OP_ALLOW_NO_DHE_KEX
#define SSL_OP_ALLOW_NO_DHE_KEX 0
#endif
%}
%constant unsigned long long SSL_OP_ALL = SSL_OP_ALL;
%constant unsigned long long SSL_OP_NO_SSLv2 = SSL_OP_NO_SSLv2;
%constant unsigned long long SSL_OP_NO_SSLv3 = SSL_OP_NO_SSLv3;
%constant unsigned long long SSL_OP_NO_TLSv1 = SSL_OP_NO_TLSv1;
%constant unsigned long long SSL_OP_NO_TLSv1_1 = SSL_OP_NO_TLSv1_1;
%constant unsigned long long SSL_OP_NO_TLSv1_2 = SSL_OP_NO_TLSv1_2;
%constant unsigned long long SSL_OP_NO_TLSv1_3 = SSL_OP_NO_TLSv1_3;
%constant unsigned long long SSL_OP_NO_TICKET = SSL_OP_NO_TICKET;
%constant unsigned long long SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS = SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS;
%constant unsigned long long SSL_OP_IGNORE_UNEXPECTED_EOF = SSL_OP_IGNORE_UNEXPECTED_EOF;
%constant unsigned long long SSL_OP_NO_EXTENDED_MASTER_SECRET = SSL_OP_NO_EXTENDED_MASTER_SECRET;
%constant unsigned long long SSL_OP_ALLOW_NO_DHE_KEX = SSL_OP_ALLOW_NO_DHE_KEX;

%constant int SSL_MODE_ENABLE_PARTIAL_WRITE = SSL_MODE_ENABLE_PARTIAL_WRITE;
%constant int SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER = SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
%constant int SSL_MODE_AUTO_RETRY           = SSL_MODE_AUTO_RETRY;

%exception ssl_ctx_passphrase_callback {
    $action
    if (PyErr_Occurred())
        SWIG_fail;
}

%ignore ssl_handle_error;
%ignore ssl_sleep_with_timeout;
%warnfilter(454) _ssl_err;
%warnfilter(454) _ssl_timeout_err;
%inline %{
static PyObject *_ssl_err;
static PyObject *_ssl_timeout_err;

void ssl_init(PyObject *ssl_err, PyObject *ssl_timeout_err) {
    SSL_library_init();
    SSL_load_error_strings();
    Py_INCREF(ssl_err);
    Py_INCREF(ssl_timeout_err);
    _ssl_err = ssl_err;
    _ssl_timeout_err = ssl_timeout_err;
}

const SSL_METHOD *tlsv1_method(void) {
    PyErr_WarnEx(PyExc_DeprecationWarning,
                 "Function TLSv1_method has been deprecated.", 1);
    return TLS_method();
}

int ssl_ctx_set_tls1(SSL_CTX *ctx) {
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION))
        return 0;
    return SSL_CTX_set_max_proto_version(ctx, TLS1_VERSION);
}

void ssl_ctx_passphrase_callback(SSL_CTX *ctx, PyObject *pyfunc) {
    PyObject *old;
    if (m2_ssl_passphrase_index < 0)
        m2_ssl_passphrase_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, m2_verify_data_free);
    if (m2_ssl_passphrase_index < 0) {
        ERR_clear_error();
        PyErr_NoMemory();
        return;
    }
    old = SSL_CTX_get_ex_data(ctx, m2_ssl_passphrase_index);
    Py_INCREF(pyfunc);
    if (!SSL_CTX_set_ex_data(ctx, m2_ssl_passphrase_index, pyfunc)) {
        Py_DECREF(pyfunc);
        ERR_clear_error();
        PyErr_NoMemory();
        return;
    }
    SSL_CTX_set_default_passwd_cb(ctx, passphrase_callback);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, (void *)pyfunc);
    Py_XDECREF(old);
}

int ssl_ctx_use_x509(SSL_CTX *ctx, X509 *x) {
    int i;

    if (!(i = SSL_CTX_use_certificate(ctx, x))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return i;

}

int ssl_ctx_use_cert(SSL_CTX *ctx, char *file) {
    int i;
    PyObject *callback = m2_ssl_passphrase_index < 0 ? NULL :
        SSL_CTX_get_ex_data(ctx, m2_ssl_passphrase_index);

    /* Legacy encrypted CERTIFICATE blocks can invoke the same callback. */
    Py_XINCREF(callback);
    i = SSL_CTX_use_certificate_file(ctx, file, SSL_FILETYPE_PEM);
    Py_XDECREF(callback);
    if (PyErr_Occurred()) {
        m2_raise_from_callback(_ssl_err,
            "cannot load certificate: passphrase callback failed");
        return -1;
    }
    if (!i) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return i;
}

int ssl_ctx_use_cert_chain(SSL_CTX *ctx, char *file) {
    int i;
    PyObject *callback = m2_ssl_passphrase_index < 0 ? NULL :
        SSL_CTX_get_ex_data(ctx, m2_ssl_passphrase_index);

    /* OpenSSL can retry with the original userdata after a callback replaces it. */
    Py_XINCREF(callback);
    i = SSL_CTX_use_certificate_chain_file(ctx, file);
    Py_XDECREF(callback);
    if (PyErr_Occurred()) {
        /* The context's passphrase callback failed. */
        m2_raise_from_callback(_ssl_err,
            "cannot load certificate chain: passphrase callback failed");
        return -1;
    }
    if (!i) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return i;
}


int ssl_ctx_use_privkey(SSL_CTX *ctx, char *file) {
    int i;
    PyObject *callback = m2_ssl_passphrase_index < 0 ? NULL :
        SSL_CTX_get_ex_data(ctx, m2_ssl_passphrase_index);

    /* Keep snapshotted userdata alive even if the callback replaces itself. */
    Py_XINCREF(callback);
    i = SSL_CTX_use_PrivateKey_file(ctx, file, SSL_FILETYPE_PEM);
    Py_XDECREF(callback);
    if (PyErr_Occurred()) {
        /* The context's passphrase callback failed. */
        m2_raise_from_callback(_ssl_err,
            "cannot load private key: passphrase callback failed");
        return -1;
    }
    if (!i) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return i;
}

int ssl_ctx_use_rsa_privkey(SSL_CTX *ctx, RSA *rsakey) {
    int i;

    if (!(i = SSL_CTX_use_RSAPrivateKey(ctx, rsakey))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return i;
}

int ssl_ctx_use_pkey_privkey(SSL_CTX *ctx, EVP_PKEY *pkey) {
    int i;

    if (!(i = SSL_CTX_use_PrivateKey(ctx, pkey))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return i;
}


int ssl_ctx_check_privkey(SSL_CTX *ctx) {
    int ret;

    if (!(ret = SSL_CTX_check_private_key(ctx))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return ret;
}

void ssl_ctx_set_client_CA_list_from_file(SSL_CTX *ctx, const char *ca_file) {
    SSL_CTX_set_client_CA_list(ctx, SSL_load_client_CA_file(ca_file));
}

void ssl_ctx_set_verify_default(SSL_CTX *ctx, int mode) {
    PyObject *old = NULL;
    if (m2_ssl_verify_index >= 0) {
        old = SSL_CTX_get_ex_data(ctx, m2_ssl_verify_index);
        if (!SSL_CTX_set_ex_data(ctx, m2_ssl_verify_index, NULL)) {
            PyErr_NoMemory();
            return;
        }
    }
    SSL_CTX_set_verify(ctx, mode, NULL);
    Py_XDECREF(old);
}

void ssl_ctx_set_verify_owned(SSL_CTX *ctx, int mode, PyObject *pyfunc, PyObject *owner) {
    PyObject *data, *old;
    if (m2_ssl_verify_index < 0)
        m2_ssl_verify_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, m2_verify_data_free);
    if (m2_ssl_verify_index < 0) {
        PyErr_NoMemory();
        return;
    }
    data = m2_verify_data(pyfunc, owner);
    if (data == NULL)
        return;
    old = SSL_CTX_get_ex_data(ctx, m2_ssl_verify_index);
    if (!SSL_CTX_set_ex_data(ctx, m2_ssl_verify_index, data)) {
        Py_DECREF(data);
        PyErr_NoMemory();
        return;
    }
    SSL_CTX_set_verify(ctx, mode, ssl_verify_callback);
    Py_XDECREF(old);
}

void ssl_ctx_set_verify(SSL_CTX *ctx, int mode, PyObject *pyfunc) {
    ssl_ctx_set_verify_owned(ctx, mode, pyfunc, Py_None);
}

void x509_store_ctx_set_error(X509_STORE_CTX *ctx, int err) {
    X509_STORE_CTX_set_error(ctx, err);
}

int ssl_ctx_set_session_id_context(SSL_CTX *ctx, PyObject *sid_ctx) {
    Py_buffer buf;
    int ret;

    if (m2_PyObject_GetBufferInt(sid_ctx, &buf, PyBUF_SIMPLE) == -1)
      return -1;
    ret = SSL_CTX_set_session_id_context(ctx, buf.buf, buf.len);
    m2_PyBuffer_Release(sid_ctx, &buf);
    return ret;
}

void ssl_ctx_set_info_callback(SSL_CTX *ctx, PyObject *pyfunc) {
    Py_XDECREF(ssl_info_cb_func);
    Py_INCREF(pyfunc);
    ssl_info_cb_func = pyfunc;
    SSL_CTX_set_info_callback(ctx, ssl_info_callback);
}

long ssl_ctx_set_tmp_dh(SSL_CTX *ctx, DH* dh) {
    return SSL_CTX_set_tmp_dh(ctx, dh);
}

void ssl_ctx_set_tmp_dh_callback(SSL_CTX *ctx,  PyObject *pyfunc) {
    Py_XDECREF(ssl_set_tmp_dh_cb_func);
    Py_INCREF(pyfunc);
    ssl_set_tmp_dh_cb_func = pyfunc;
    SSL_CTX_set_tmp_dh_callback(ctx, ssl_set_tmp_dh_callback);
}

long ssl_ctx_set_tmp_rsa(SSL_CTX *ctx, RSA* rsa) {
    return SSL_CTX_set_tmp_rsa(ctx, rsa);
}

void ssl_ctx_set_tmp_rsa_callback(SSL_CTX *ctx,  PyObject *pyfunc) {
    Py_XDECREF(ssl_set_tmp_rsa_cb_func);
    Py_INCREF(pyfunc);
    ssl_set_tmp_rsa_cb_func = pyfunc;
    SSL_CTX_set_tmp_rsa_callback(ctx, ssl_set_tmp_rsa_callback);
}

int ssl_ctx_load_verify_locations(SSL_CTX *ctx, const char *cafile, const char *capath) {
    return SSL_CTX_load_verify_locations(ctx, cafile, capath);
}

/* SSL_CTX_set_options is a macro. */
unsigned long long ssl_ctx_set_options(SSL_CTX *ctx, unsigned long long op) {
    return SSL_CTX_set_options(ctx, op);
}

unsigned long long ssl_ctx_clear_options(SSL_CTX *ctx, unsigned long long op) {
    return SSL_CTX_clear_options(ctx, op);
}

int bio_set_ssl(BIO *bio, SSL *ssl, int flag) {
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    return BIO_ctrl(bio, BIO_C_SET_SSL, flag, (char *)ssl);
}

/* Unlike SSL_set_bio(), ssl takes references of its own instead of the
 * caller's, so the Python wrappers of rbio and wbio remain owners too. */
int ssl_set_bio_ref(SSL *ssl, BIO *rbio, BIO *wbio) {
    if (!BIO_up_ref(rbio)) {
        m2_PyErr_Msg(_ssl_err);
        return 0;
    }
    if (!BIO_up_ref(wbio)) {
        BIO_free(rbio);
        m2_PyErr_Msg(_ssl_err);
        return 0;
    }
    SSL_set0_rbio(ssl, rbio);
    SSL_set0_wbio(ssl, wbio);
    return 1;
}

long ssl_set_mode(SSL *ssl, long mode) {
    return SSL_set_mode(ssl, mode);
}

long ssl_get_mode(SSL *ssl) {
    return SSL_get_mode(ssl);
}

int ssl_set_tlsext_host_name(SSL *ssl, const char *name) {
    long l;

    if (!(l = SSL_set_tlsext_host_name(ssl, name))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    /* Return an "int" to match the 'typemap(out) int' in _lib.i */
    return 1;
}

/*
 * Ask OpenSSL to verify the peer certificate against the hostname during
 * the handshake (SSL_set1_host(3)).  Passing NULL clears any expected host.
 */
int ssl_set1_host(SSL *ssl, const char *name) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    ASN1_OCTET_STRING *ip = NULL;
    int ok;

    if (name != NULL && (ip = a2i_IPADDRESS(name)) != NULL) {
        /* IP address literal: match iPAddress SANs, not DNS names. */
        ASN1_OCTET_STRING_free(ip);
        ok = X509_VERIFY_PARAM_set1_host(param, NULL, 0)
             && X509_VERIFY_PARAM_set1_ip_asc(param, name);
    } else {
        ERR_clear_error(); /* a2i_IPADDRESS failure is not an error here */
        ok = X509_VERIFY_PARAM_set1_ip(param, NULL, 0)
             && X509_VERIFY_PARAM_set1_host(param, name, 0);
        X509_VERIFY_PARAM_set_hostflags(param,
            X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    }
    if (!ok) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return 1;
}

void ssl_set_client_CA_list_from_file(SSL *ssl, const char *ca_file) {
    SSL_set_client_CA_list(ssl, SSL_load_client_CA_file(ca_file));
}

void ssl_set_client_CA_list_from_context(SSL *ssl, SSL_CTX *ctx) {
    /* SSL_set_client_CA_list() takes ownership of the stack, while
     * SSL_CTX_get_client_CA_list() returns the one still owned by ctx. */
    SSL_set_client_CA_list(ssl, SSL_dup_CA_list(SSL_CTX_get_client_CA_list(ctx)));
}

int ssl_set_session_id_context(SSL *ssl, PyObject *sid_ctx) {
    Py_buffer buf;
    int ret;

    if (m2_PyObject_GetBufferInt(sid_ctx, &buf, PyBUF_SIMPLE) == -1)
      return -1;

    ret = SSL_set_session_id_context(ssl, buf.buf, buf.len);
    m2_PyBuffer_Release(sid_ctx, &buf);
    return ret;
}

int ssl_set_fd(SSL *ssl, int fd) {
    int ret;

    if (!(ret = SSL_set_fd(ssl, fd))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    return ret;
}


static void ssl_handle_error(int ssl_err, int ret, int sock_err) {
    unsigned long err;

    switch (ssl_err) {
        case SSL_ERROR_SSL:
            m2_PyErr_SetString_from_openssl_error(_ssl_err, ERR_get_error());
            break;
        case SSL_ERROR_SYSCALL:
            err = ERR_get_error();
            if (err)
                m2_PyErr_SetString_from_openssl_error(_ssl_err, err);
            else if (ret == 0)
                PyErr_SetString(_ssl_err, "unexpected eof");
            else if (ret == -1 && m2_sock_errno_is_timeout(sock_err))
                PyErr_SetString(_ssl_timeout_err, "The operation timed out");
            else if (ret == -1)
                m2_PyErr_SetFromSockErrno(_ssl_err, sock_err);
            else
                assert(0);
            break;
        default:
            PyErr_SetString(_ssl_err, "unexpected SSL error");
     }
}

#ifdef _WIN32
/* http://stackoverflow.com/questions/10905892/equivalent-of-gettimeday-for-windows */
int gettimeofday(struct timeval *tp, void *tzp)
{
    // Note: some broken versions only have 8 trailing zero's, the correct epoch has 9 trailing zero's
    // This magic number is the number of 100 nanosecond intervals since January 1, 1601 (UTC)
    // until 00:00:00 January 1, 1970
    static const uint64_t EPOCH = ((uint64_t) 116444736000000000ULL);

    SYSTEMTIME  system_time;
    FILETIME    file_time;
    uint64_t    time;

    GetSystemTime( &system_time );
    SystemTimeToFileTime( &system_time, &file_time );
    time =  ((uint64_t)file_time.dwLowDateTime )      ;
    time += ((uint64_t)file_time.dwHighDateTime) << 32;

    tp->tv_sec  = (long) ((time - EPOCH) / 10000000L);
    tp->tv_usec = (long) (system_time.wMilliseconds * 1000);
    return 0;
}
#endif

static int ssl_sleep_with_timeout(SSL *ssl, const struct timeval *start,
                                  double timeout, int ssl_err) {
#ifdef _WIN32
    WSAPOLLFD fd;
#else
    struct pollfd fd;
#endif
    struct timeval now, deadline, remaining;
    int ms, tmp, sock_err = 0;
    long remaining_ms; // Use long for intermediate calculation

    assert(timeout > 0);

    // Calculate the absolute deadline time
    deadline = *start;
    deadline.tv_sec += (time_t)timeout; // Add whole seconds
    // Add fractional seconds as microseconds
    deadline.tv_usec += (long)((timeout - (time_t)timeout) * 1000000.0);
    // Normalize microseconds (handle carry-over)
    deadline.tv_sec += deadline.tv_usec / 1000000;
    deadline.tv_usec %= 1000000;

again:
    if (gettimeofday(&now, NULL) != 0) {
        // Should not happen, but handle defensively
        PyErr_SetFromErrno(PyExc_OSError);
        return -1;
    }

    // Check if deadline has already passed
    if (deadline.tv_sec < now.tv_sec ||
        (deadline.tv_sec == now.tv_sec && deadline.tv_usec <= now.tv_usec)) {
        goto timeout_error;
    }

    // Calculate remaining time: remaining = deadline - now
    remaining.tv_sec = deadline.tv_sec - now.tv_sec;
    remaining.tv_usec = deadline.tv_usec - now.tv_usec;
    if (remaining.tv_usec < 0) {
        remaining.tv_sec--;
        remaining.tv_usec += 1000000;
    }

    // Convert remaining time to milliseconds for poll/WSAPoll, capping at INT_MAX
    if (remaining.tv_sec >= (INT_MAX / 1000)) {
        ms = INT_MAX;
    } else {
        remaining_ms = remaining.tv_sec * 1000 + (remaining.tv_usec + 999) / 1000; // Round up usec
        if (remaining_ms > INT_MAX) {
            ms = INT_MAX;
        } else {
            ms = (int)remaining_ms;
        }
    }

    // Ensure ms is positive (should be, as we checked deadline earlier, but safety check)
    if (ms <= 0) {
       goto timeout_error;
    }

    switch (ssl_err) {
        case SSL_ERROR_WANT_READ:
            fd.fd = SSL_get_rfd(ssl);
            fd.events = POLLIN;
            break;

        case SSL_ERROR_WANT_WRITE:
            fd.fd = SSL_get_wfd(ssl);
            fd.events = POLLOUT;
            break;

        case SSL_ERROR_WANT_X509_LOOKUP:
            // Cannot handle this by waiting on FD. Signal error.
            PyErr_SetString(_ssl_err, "SSL operation waiting for X509 lookup callback");
            return -1; // Indicate error

        default:
            // Should not happen if called correctly from ssl_accept/etc.
            PyErr_SetString(_ssl_err, "Internal error: Unexpected SSL error code in watcher");
            assert(0); // Assert in debug builds
            return -1; // Indicate error
    }

    if (fd.fd < 0) {
        PyErr_SetString(_ssl_err,
            "Cannot wait for readiness: SSL object not associated with a file descriptor");
        return -1;
    }

    // Clear revents field before polling
    fd.revents = 0;

    Py_BEGIN_ALLOW_THREADS
#ifdef _WIN32
    tmp = WSAPoll(&fd, 1, ms);
#else
    tmp = poll(&fd, 1, ms);
#endif
    if (tmp == -1)
        sock_err = m2_sock_errno();
    Py_END_ALLOW_THREADS

    switch (tmp) {
        case 1:
            return 0;
        case 0:
            goto timeout_error;
        case -1:
            if (m2_sock_errno_is_eintr(sock_err))
                goto again;
            m2_PyErr_SetFromSockErrno(_ssl_err, sock_err);
            return -1;
    }
    // This point should be unreachable due to switch handling all cases
    assert(0);
    return -1;

 timeout_error:
    PyErr_SetString(_ssl_timeout_err, "The operation timed out");
    return -1;
}

PyObject *ssl_accept(SSL *ssl, double timeout) {
    PyObject *obj = NULL;
    int r = 0, ssl_err = 0, sock_err = 0;
    struct timeval tv_start;
    int sleep_result;
    int has_timeout = (timeout > 0);

    // Get start time only if a timeout is specified
    if (has_timeout) {
        if (gettimeofday(&tv_start, NULL) != 0) {
             PyErr_SetFromErrno(PyExc_OSError);
             return NULL;
        }
    }

    while (1) {
        ERR_clear_error();

        Py_BEGIN_ALLOW_THREADS
        r = SSL_accept(ssl);
        sock_err = m2_sock_errno();
        ssl_err = SSL_get_error(ssl, r);
        Py_END_ALLOW_THREADS

        if (PyErr_Occurred()) {
            ERR_clear_error();
            return NULL;
        }
        switch (ssl_err) {
            case SSL_ERROR_NONE:
                // Handshake successful
                obj = PyLong_FromLong(1L);
                goto done;

            case SSL_ERROR_ZERO_RETURN:
                PyErr_SetString(_ssl_err,
                                "connection closed by peer during handshake");
                obj = NULL;
                goto done;

            case SSL_ERROR_WANT_WRITE:
            case SSL_ERROR_WANT_READ:
                // Handshake needs more I/O

                if (timeout == 0) {
                    // Non-blocking mode; return 0 to indicate that the
                    // handshake needs another I/O attempt.
                    obj = PyLong_FromLong(0L);
                    goto done;
                }
                if (timeout < 0) {
                    PyErr_SetString(_ssl_timeout_err, "The operation timed out");
                    obj = NULL;
                    goto done;
                } else {
                    // Blocking mode with timeout
                    sleep_result = ssl_sleep_with_timeout(ssl, &tv_start, timeout, ssl_err);

                    if (sleep_result == 0) {
                        // Socket is ready, retry SSL_accept
                        continue;
                    } else {
                        // Timeout occurred or error in ssl_sleep_with_timeout (-1)
                        // Exception should have been set by ssl_sleep_with_timeout
                        obj = NULL;
                        goto done;
                    }
                }
                break; // Not reachable due to continue/goto

            case SSL_ERROR_SSL:      // SSL library error
            case SSL_ERROR_SYSCALL:  // System call error (I/O, EOF)
                if (ssl_err == SSL_ERROR_SYSCALL && r == -1 && m2_sock_errno_is_eintr(sock_err))
                    continue;
                ssl_handle_error(ssl_err, r, sock_err); // Sets the Python exception
                obj = NULL;
                goto done;

            default:
                // Unexpected error code from SSL_get_error
                PyErr_Format(_ssl_err, "Internal error: Unexpected SSL error code %d from SSL_get_error", ssl_err);
                obj = NULL;
                goto done;
        }
        break; // This break is technically unreachable due to gotos/continue in switch cases
    } // end while(1)

done:
    return obj;
}

PyObject *ssl_connect(SSL *ssl, double timeout) {
    PyObject *obj = NULL;
    int r, ssl_err, sock_err = 0;
    struct timeval tv;

    if (timeout > 0 && gettimeofday(&tv, NULL) != 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }
 again:
    Py_BEGIN_ALLOW_THREADS
    ERR_clear_error();
    r = SSL_connect(ssl);
    sock_err = m2_sock_errno();
    ssl_err = SSL_get_error(ssl, r);
    Py_END_ALLOW_THREADS

    if (PyErr_Occurred()) {
        ERR_clear_error();
        return NULL;
    }
    switch (ssl_err) {
        case SSL_ERROR_NONE:
            obj = PyLong_FromLong((long)1);
            break;
        case SSL_ERROR_ZERO_RETURN:
            PyErr_SetString(_ssl_err,
                            "connection closed by peer during handshake");
            obj = NULL;
            break;
        case SSL_ERROR_WANT_WRITE:
        case SSL_ERROR_WANT_READ:
            if (timeout == 0) {
                obj = PyLong_FromLong((long)0);
                break;
            }
            if (timeout < 0) {
                PyErr_SetString(_ssl_timeout_err, "The operation timed out");
                obj = NULL;
                break;
            }
            if (ssl_sleep_with_timeout(ssl, &tv, timeout, ssl_err) == 0)
                goto again;
            obj = NULL;
            break;
        case SSL_ERROR_SSL:
        case SSL_ERROR_SYSCALL:
            if (ssl_err == SSL_ERROR_SYSCALL && r == -1 && m2_sock_errno_is_eintr(sock_err))
                goto again;
            ssl_handle_error(ssl_err, r, sock_err);
            obj = NULL;
            break;
    }


    return obj;
}

void ssl_set_shutdown1(SSL *ssl, int mode) {
    SSL_set_shutdown(ssl, mode);
}

/* Translation of the underlying function SSL_read(3)
 *
 * Important thing is that contrary to the original function it does NOT
 * return int with number of read bytes, but it returns whole buffer
 * with read data (of the correct length, of course, and as Python bytes
 * object).
 */
PyObject *ssl_read(SSL *ssl, int num, double timeout) {
    PyObject *obj = NULL;
    void *buf;
    int r, sock_err = 0;
    struct timeval tv;

    if (timeout > 0 && gettimeofday(&tv, NULL) != 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }

    if (!(buf = PyMem_Malloc(num))) {
        PyErr_SetString(PyExc_MemoryError, "ssl_read");
        return NULL;
    }

    while (1) {
        int ssl_err;
        Py_BEGIN_ALLOW_THREADS
        ERR_clear_error();
        r = SSL_read(ssl, buf, num);
        sock_err = m2_sock_errno();
        ssl_err = SSL_get_error(ssl, r);
        Py_END_ALLOW_THREADS

        if (PyErr_Occurred()) {
            ERR_clear_error();
            goto cleanup;
        }
        if (r > 0) {
            break;
        } else {
            switch (ssl_err) {
                case SSL_ERROR_ZERO_RETURN:
                    /* Only an authenticated close_notify is orderly EOF. */
                    Py_INCREF(Py_None);
                    obj = Py_None;
                    goto cleanup;
                /* This should never happen here: documentation for
                 * SSL_get_error(3) claims that "This result code is
                 * returned if and only if ret > 0." */
                case SSL_ERROR_NONE:
                    PyErr_SetString(PyExc_IOError,
                                    "Got SSL_ERROR_NONE while in the error handler.");
                    obj = NULL;
                    break;
                /* The operation did not complete and can be retried later. */
                case SSL_ERROR_WANT_WRITE:
                case SSL_ERROR_WANT_READ:
                case SSL_ERROR_WANT_X509_LOOKUP:
                    if (timeout == 0) {
                        Py_INCREF(Py_None);
                        obj = Py_None;
                        goto cleanup;
                    }
                    if (timeout < 0) {
                        PyErr_SetString(_ssl_timeout_err,
                                        "The operation timed out");
                        obj = NULL;
                        goto cleanup;
                    }

                    // ssl_sleep_with_timeout returns 0 when the socket is
                    // ready and -1 after setting an exception.
                    if (ssl_sleep_with_timeout(ssl, &tv, timeout, ssl_err) != 0) {
                        obj = NULL;
                        goto cleanup;
                    }
                    continue;
                /* Some non-recoverable, fatal I/O error occurred. If this
                 * error occurs then no further I/O operations should be
                 * performed on the connection and SSL_shutdown() must not
                 * be called. */
                case SSL_ERROR_SSL:
                case SSL_ERROR_SYSCALL:
                    if (ssl_err == SSL_ERROR_SYSCALL && r == -1 && m2_sock_errno_is_eintr(sock_err))
                        continue;
                    ssl_handle_error(ssl_err, r, sock_err);
                    obj = NULL;
                    goto cleanup;
                default:
                    // Handle other unexpected errors
                    PyErr_Format(PyExc_IOError, "Unexpected SSL error: %d", ssl_err);
                    obj = NULL;
                    goto cleanup;
            }
        }
    }

    // Post-loop processing (r >= 0)
    if (r > 0) {
        obj = PyBytes_FromStringAndSize(buf, r);
    } else { // r == 0, end of file
        Py_INCREF(Py_None);
        obj = Py_None;
    }

cleanup: // Unified cleanup label
    PyMem_Free(buf);
    return obj;
}

PyObject *ssl_read_nbio(SSL *ssl, int num) {
    PyObject *obj = NULL;
    void *buf = NULL; // Initialize to NULL
    int r = 0;
    int ssl_err = 0, sock_err = 0;
    unsigned long err_code = 0; // For SYSCALL OpenSSL error code

    // Ensure num is non-negative; handle potentially large num if necessary
    if (num < 0) {
        PyErr_SetString(PyExc_ValueError, "read count must be non-negative");
        return NULL;
    }
    if (num == 0) {
        // Read 0 bytes: return empty bytes object immediately
        return PyBytes_FromStringAndSize(NULL, 0);
    }

    // Allocate buffer using Python's memory manager
    if (!(buf = PyMem_Malloc(num))) {
        PyErr_SetString(PyExc_MemoryError, "Failed to allocate buffer for ssl_read");
        return NULL;
    }

 again:
    ERR_clear_error(); // Clear OpenSSL error queue before the call

    Py_BEGIN_ALLOW_THREADS
    r = SSL_read(ssl, buf, num);
    sock_err = m2_sock_errno();
    ssl_err = SSL_get_error(ssl, r);
    Py_END_ALLOW_THREADS

    if (PyErr_Occurred()) {
        ERR_clear_error();
        PyMem_Free(buf);
        return NULL;
    }
    if (ssl_err == SSL_ERROR_SYSCALL && r == -1 && m2_sock_errno_is_eintr(sock_err))
        goto again;

    switch (ssl_err) {
        case SSL_ERROR_NONE:
            // Success: r contains bytes read (0 < r <= num)
            // Create bytes object by *copying* r bytes from buf
            obj = PyBytes_FromStringAndSize(buf, r);
            // Note: obj will be NULL if PyBytes creation fails (MemoryError)
            break;

        case SSL_ERROR_ZERO_RETURN:
            // Clean EOF: r == 0
            // Return an empty bytes object
            obj = PyBytes_FromStringAndSize(NULL, 0);
            break;

        case SSL_ERROR_WANT_WRITE:
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_X509_LOOKUP:
            // Operation would block or needs other action (e.g., callback)
            // Return None to signal "try again" or "needs other action"
            Py_INCREF(Py_None);
            obj = Py_None;
            break;

        case SSL_ERROR_SSL:
            // SSL library internal error
            m2_PyErr_SetString_from_openssl_error(_ssl_err, ERR_get_error());
            obj = NULL;
            break;

        case SSL_ERROR_SYSCALL:
            // System call error (I/O, EOF)
            err_code = ERR_get_error(); // Check OpenSSL queue first
            if (r == -1 && m2_sock_errno_is_timeout(sock_err)) {
                Py_INCREF(Py_None);
                obj = Py_None;
            } else if (err_code != 0) {
                 m2_PyErr_SetString_from_openssl_error(_ssl_err, err_code);
            } else if (r == 0) {
                // Unexpected EOF reported as SYSCALL
                PyErr_SetString(_ssl_err, "Unexpected EOF received in violation of protocol");
            } else if (r == -1) {
                // Underlying system call error
                m2_PyErr_SetFromSockErrno(_ssl_err, sock_err);
            } else {
                // Should not happen for SYSCALL with err_code 0
                 PyErr_Format(_ssl_err, "Internal error: Unexpected SSL_ERROR_SYSCALL state (r=%d)", r);
                assert(0); // Assert in debug builds
            }
            obj = NULL;
            break;

        default:
             PyErr_Format(_ssl_err, "Internal error: Unexpected SSL error code %d from SSL_get_error", ssl_err);
            obj = NULL;
            break;
    }

    if (buf) {
        PyMem_Free(buf);
    }

    return obj;
}

int ssl_write(SSL *ssl, PyObject *blob, double timeout) {
    int r, ssl_err, ret, sock_err = 0;
    Py_buffer buf;
    struct timeval tv;


    if (m2_PyObject_GetBufferInt(blob, &buf, PyBUF_CONTIG_RO) == -1) {
        return -1;
    }

    if (timeout > 0 && gettimeofday(&tv, NULL) != 0) {
        m2_PyBuffer_Release(blob, &buf);
        PyErr_SetFromErrno(PyExc_OSError);
        return -1;
    }
 again:
    Py_BEGIN_ALLOW_THREADS
    ERR_clear_error();
    r = SSL_write(ssl, buf.buf, buf.len);
    sock_err = m2_sock_errno();
    ssl_err = SSL_get_error(ssl, r);
    Py_END_ALLOW_THREADS

    if (PyErr_Occurred()) {
        ERR_clear_error();
        m2_PyBuffer_Release(blob, &buf);
        return -1;
    }
    switch (ssl_err) {
        case SSL_ERROR_NONE:
        case SSL_ERROR_ZERO_RETURN:
            ret = r;
            break;
        case SSL_ERROR_WANT_WRITE:
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_X509_LOOKUP:
            if (timeout == 0) {
                ret = -1;
                break;
            }
            if (timeout < 0) {
                PyErr_SetString(_ssl_timeout_err, "The operation timed out");
                ret = -1;
                break;
            }
            if (ssl_sleep_with_timeout(ssl, &tv, timeout, ssl_err) == 0)
                goto again;
            ret = -1;
            break;
        case SSL_ERROR_SSL:
        case SSL_ERROR_SYSCALL:
            if (ssl_err == SSL_ERROR_SYSCALL && r == -1 && m2_sock_errno_is_eintr(sock_err))
                goto again;
            ssl_handle_error(ssl_err, r, sock_err);
        default:
            ret = -1;
    }

    m2_PyBuffer_Release(blob, &buf);
    return ret;
}

int ssl_write_nbio(SSL *ssl, PyObject *blob) {
    Py_buffer buf;
    int r = 0;
    int ssl_err = 0, sock_err = 0;
    int ret = -1; // Default to error return, change on success
    unsigned long err_code = 0; // For SYSCALL OpenSSL error code

    // Get a read-only C-contiguous buffer view of the input object
    // Assuming m2_PyObject_GetBufferInt sets exception on failure
    if (m2_PyObject_GetBufferInt(blob, &buf, PyBUF_CONTIG_RO) == -1) {
        return -1; // Exception already set by helper
    }

    // Check for zero-length write
    if (buf.len == 0) {
         PyBuffer_Release(&buf);
         return 0; // Successfully wrote 0 bytes
    }

 again:
    ERR_clear_error();
    Py_BEGIN_ALLOW_THREADS
    r = SSL_write(ssl, buf.buf, buf.len);
    sock_err = m2_sock_errno();
    ssl_err = SSL_get_error(ssl, r);
    Py_END_ALLOW_THREADS

    if (PyErr_Occurred()) {
        ERR_clear_error();
        m2_PyBuffer_Release(blob, &buf);
        return -1;
    }
    if (ssl_err == SSL_ERROR_SYSCALL && r == -1 && m2_sock_errno_is_eintr(sock_err))
        goto again;

    switch (ssl_err) {
        case SSL_ERROR_NONE:
            // Success: r contains bytes written (0 < r <= buf.len)
            assert(r > 0);
            ret = r;
            break;

        case SSL_ERROR_ZERO_RETURN:
            // This indicates connection closed cleanly during/before write.
            // Treat as an error similar to BrokenPipeError.
            // SSL_write doesn't usually return this; suspect underlying closure.
            PyErr_SetString(PyExc_BrokenPipeError,
                            "SSL/TLS connection closed cleanly by peer during write");
            ret = -1;
            break;

        case SSL_ERROR_WANT_WRITE:
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_X509_LOOKUP:
            // Operation would block or needs other action (e.g., callback/renegotiation)
            // Return -1 without setting an exception to signal non-blocking status.
            ret = -1;
            break;

        case SSL_ERROR_SSL:
            // SSL library internal error
            m2_PyErr_SetString_from_openssl_error(_ssl_err, ERR_get_error());
            ret = -1;
            break;

        case SSL_ERROR_SYSCALL:
            // System call error (I/O, EOF)
            err_code = ERR_get_error();
            if (r == -1 && m2_sock_errno_is_timeout(sock_err)) {
                ret = -1;
            } else if (err_code != 0) {
                 m2_PyErr_SetString_from_openssl_error(_ssl_err, err_code);
            } else if (r == 0) {
                // Write returned 0, reported as SYSCALL - unexpected EOF/closure?
                PyErr_SetString(PyExc_BrokenPipeError,
                                "Unexpected EOF/Connection closed during write");
            } else if (r == -1) {
                // Underlying system call error
                m2_PyErr_SetFromSockErrno(_ssl_err, sock_err);
            } else {
                // Should not happen for SYSCALL with err_code 0
                 PyErr_Format(_ssl_err, "Internal error: Unexpected SSL_ERROR_SYSCALL state (r=%d)", r);
                assert(0);
            }
            ret = -1;
            break;

        default:
             PyErr_Format(_ssl_err, "Internal error: Unexpected SSL error code %d from SSL_get_error", ssl_err);
            ret = -1;
            break;
    }

    m2_PyBuffer_Release(blob, &buf);
    return ret; // Return bytes written (r) or -1 (error / would block)
}

int ssl_cipher_get_bits(SSL_CIPHER *c) {
    return SSL_CIPHER_get_bits(c, NULL);
}

int sk_ssl_cipher_num(STACK_OF(SSL_CIPHER) *stack) {
    return sk_SSL_CIPHER_num(stack);
}

const SSL_CIPHER *sk_ssl_cipher_value(STACK_OF(SSL_CIPHER) *stack, int idx) {
    return sk_SSL_CIPHER_value(stack, idx);
}

/* SSL_get_peer_cert_chain() only lends the stack of the current SSL_SESSION,
 * which libssl replaces on a TLS 1.3 session ticket or on a renegotiation, so
 * copy it and take a reference to each certificate; the caller owns the stack
 * and its items.
 */
STACK_OF(X509) *ssl_get_peer_cert_chain(SSL *ssl) {
    STACK_OF(X509) *chain;

    if ((chain = SSL_get_peer_cert_chain(ssl)) == NULL) {
        return NULL;
    }
    return X509_chain_up_ref(chain);
}

int sk_x509_num(STACK_OF(X509) *stack) {
    return sk_X509_num(stack);
}

X509 *sk_x509_value(STACK_OF(X509) *stack, int idx) {
    return sk_X509_value(stack, idx);
}

int sk_x509_crl_num(STACK_OF(X509_CRL) *stack) {
    return sk_X509_CRL_num(stack);
}
X509_CRL *sk_x509_crl_value(STACK_OF(X509_CRL) *stack, int idx) {
    return sk_X509_CRL_value(stack, idx);
}
%}
%exception ssl_ctx_passphrase_callback;
%threadallow i2d_ssl_session;
%inline %{
void i2d_ssl_session(BIO *bio, SSL_SESSION *sess) {
    i2d_SSL_SESSION_bio(bio, sess);
}
%}

%typemap(out) SSL_SESSION * {
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */

    if ($1 != NULL)
        $result = SWIG_NewPointerObj($1, $1_descriptor, 0);
    else {
        m2_PyErr_Msg(_ssl_err);
        $result = NULL;
    }
}
%threadallow ssl_session_read_pem;
%inline %{
SSL_SESSION *ssl_session_read_pem(BIO *bio) {
    return PEM_read_bio_SSL_SESSION(bio, NULL, no_passphrase_callback, NULL);
}
%}
%typemap(out) SSL_SESSION * ;

%threadallow ssl_session_write_pem;
%inline %{
int ssl_session_write_pem(SSL_SESSION *sess, BIO *bio) {
    return PEM_write_bio_SSL_SESSION(bio, sess);
}

/* The session cache list of an SSL_CTX is linked through the SSL_SESSION
 * itself, so one SSL_SESSION object must be cached by one SSL_CTX only
 * (see SSL_set_session(3)). Cache a private copy of the caller's session. */
int ssl_ctx_add_session(SSL_CTX *ctx, SSL_SESSION *sess) {
    SSL_SESSION *copy;
    int ret;

    if (!(copy = SSL_SESSION_dup(sess))) {
        m2_PyErr_Msg(_ssl_err);
        return -1;
    }
    ret = SSL_CTX_add_session(ctx, copy);
    SSL_SESSION_free(copy);
    return ret;
}

int ssl_ctx_set_session_cache_mode(SSL_CTX *ctx, int mode)
{
    return SSL_CTX_set_session_cache_mode(ctx, mode);
}

int ssl_ctx_get_session_cache_mode(SSL_CTX *ctx)
{
    return SSL_CTX_get_session_cache_mode(ctx);
}

static long ssl_ctx_set_cache_size(SSL_CTX *ctx, long arg)
{
  return SSL_CTX_sess_set_cache_size(ctx, arg);
}

int ssl_is_init_finished(SSL *ssl)
{
  return SSL_is_init_finished(ssl);
}
%}
