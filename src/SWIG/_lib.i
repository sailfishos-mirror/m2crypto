/* Copyright (c) 1999-2004 Ng Pheng Siong. All rights reserved. */
/* $Id$ */

%{
/* for time_t_bits */
#include <time.h>
/* For snprintf, strncpy */
#include <string.h>
#include <stdio.h>

#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <ceval.h>
%}

/* Python 3 compatibility shim */
%include _py3k_compat.i

%inline %{
/* test for time_t size */
int time_t_bits() {
    return sizeof(time_t) * 8;
}
%}

/* logging with Python logging module */
%include _python_logging.i

%ignore m2_PyBuffer_Release;
%ignore m2_PyErr_SetString_from_openssl_error;
%ignore m2_PyObject_GetBuffer;
%ignore m2_PyObject_GetBufferInt;
%ignore m2_PyString_AsStringAndSizeInt;
%ignore PyBuffer_Release;
%ignore PyObject_GetBuffer;
%ignore PyObject_CheckBuffer;

/* Text passed to NUL-terminated OpenSSL APIs must not change in transit. */
%typemap(in) const char *name (char *buf = NULL, size_t size = 0, int alloc = 0) {
    int res = SWIG_AsCharPtrAndSize($input, &buf, &size, &alloc);
    if (!SWIG_IsOK(res))
        SWIG_exception_fail(SWIG_TypeError, "expected text");
    $1 = ($1_ltype)buf;
    if (size > 0 && memchr(buf, 0, size - 1) != NULL)
        SWIG_exception_fail(SWIG_ValueError, "embedded NUL in text");
}
%typemap(freearg) const char *name {
    if (alloc$argnum == SWIG_NEWOBJ)
        free((char *)buf$argnum);
}
%apply const char *name { const char *address, char *bytes, char *field };

/* Output typemap for helpers returning a newly owned pointer.
 *
 * A wrapper must never return a value while a Python exception is set.
 * On CPython 3.11+ the specialising interpreter does not turn that into
 * SystemError for METH_O wrappers, so the exception would escape into
 * whatever Python code runs next. The four cases are:
 *
 *   non-NULL, no exception  -> wrap the pointer
 *   NULL, exception set     -> propagate the exception
 *   NULL, no exception      -> None (optional results, e.g. PEM readers
 *                              whose high-level callers check for None)
 *   non-NULL, exception set -> free the new object, propagate
 *
 * Only use it for functions returning owned pointers, and clear it with
 * "%typemap(out) TYPE *;" after them so it cannot reach getters that
 * return borrowed pointers.
 */
%define M2_OWNED_POINTER_RESULT(TYPE, FREE)
%typemap(out) TYPE * {
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */

    if (PyErr_Occurred()) {
        if ($1 != NULL)
            FREE($1);
        $result = NULL;
    } else if ($1 == NULL) {
        Py_INCREF(Py_None);
        $result = Py_None;
    } else {
        $result = SWIG_NewPointerObj($1, $1_descriptor, $owner);
    }
}
%enddef

%newobject mpi_to_bn;
%newobject bin_to_bn;
%newobject hex_to_bn;
%newobject dec_to_bn;

%nodefaultctor bignum_st;
struct bignum_st {};
typedef struct bignum_st BIGNUM;

%extend bignum_st {
   ~bignum_st() {
      BN_free($self);
   }
};

%{
/*
 * Convert an OpenSSL error code into a Python Exception string.
 */
void m2_PyErr_SetString_from_openssl_error(PyObject *err_type, unsigned long err_code) {
    char err_buf[256];
    const char *reason_str = NULL;

    reason_str = ERR_reason_error_string(err_code);

    if (reason_str != NULL) {
        // OpenSSL provided a reason string. Use it directly.
        strncpy(err_buf, reason_str, sizeof(err_buf));
        err_buf[sizeof(err_buf) - 1] = '\0';
    } else {
        // OpenSSL did not provide a specific reason string for this code.
        // Create a fallback message including the raw error code for diagnostics.
        snprintf(err_buf, sizeof(err_buf),
                 "Unknown OpenSSL error code: %lu", err_code);
    }

    PyErr_SetString(err_type, err_buf);
}

static void m2_PyBuffer_Release(PyObject *obj, Py_buffer *view) {
  if (PyObject_CheckBuffer(obj))
    PyBuffer_Release(view);
  /* else do nothing, view->buf comes from PyObject_AsReadBuffer */
}

static int m2_PyObject_GetBuffer(PyObject *obj, Py_buffer *view, int flags) {
  int ret;

  if (PyObject_CheckBuffer(obj))
    ret = PyObject_GetBuffer(obj, view, flags);
  else {
    /* In modern Python (3.13+), if an object doesn't support the
     * Buffer Protocol, it's not a valid input for binary operations.
     * We remove the deprecated PyObject_AsReadBuffer fallback.
     */
    PyErr_SetString(PyExc_TypeError, "expected a readable buffer object (bytes, bytearray, etc.)");
    return -1;
  }
  return ret;
}

static int m2_PyObject_GetBufferInt(PyObject *obj, Py_buffer *view, int flags)
{
    int ret;

    if (PyObject_CheckBuffer(obj))
        ret = PyObject_GetBuffer(obj, view, flags);
    else {
        PyErr_SetString(PyExc_TypeError, "expected a readable buffer object");
        return -1;
    }
    if (ret)
        return ret;
    if (view->len > INT_MAX) {
        PyErr_SetString(PyExc_ValueError, "object too large");
        PyBuffer_Release(view);
        return -1;
    }

    return 0;
}

/*
 * Convert an OpenSSL error code into a Python Exception string.
 */
static BIGNUM*
m2_PyObject_AsBIGNUM(PyObject* value, PyObject* _py_exc)
{
    BIGNUM* bn = NULL;
    Py_buffer vbuf;

    if (!_py_exc || !PyExceptionClass_Check(_py_exc)) {
         PyErr_SetString(PyExc_TypeError, "Invalid exception type provided internally.");
         return NULL;
    }

    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1) {
        return NULL;
    }

    ERR_clear_error();
    if (!(bn = BN_mpi2bn((unsigned char *)vbuf.buf, vbuf.len, NULL))) {
        unsigned long err_code = ERR_get_error();
        m2_PyErr_SetString_from_openssl_error(_py_exc, err_code);
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }

    m2_PyBuffer_Release(value, &vbuf);
    return bn;
}

static int
m2_PyString_AsStringAndSizeInt(PyObject *obj, char **s, int *len)
{
    int ret;
    Py_ssize_t len2;

    ret = PyBytes_AsStringAndSize(obj, s, &len2);

    if (ret)
       return ret;
    if (len2 > INT_MAX) {
       PyErr_SetString(PyExc_ValueError, "string too large");
       return -1;
    }
    *len = len2;
    return 0;
}

/* Works as PyFile_Name, but always returns a new object. */
PyObject *m2_PyFile_Name(PyObject *pyfile) {
    PyObject *out = NULL;
   out = PyObject_GetAttrString(pyfile, "name");
    return out;
}

/* Yes, __FUNCTION__ is a non-standard symbol, but it is supported by
 * both gcc and MSVC. */
#define m2_PyErr_Msg(type) m2_PyErr_Msg_Caller(type, (const char*) __func__)

static void m2_PyErr_Msg_Caller(PyObject *err_type, const char* caller) {
    const char *err_reason;
    const char *data;
    int flags;
    /* This max size of a (longer than ours) OpenSSL error string is hardcoded
     * in OpenSSL's crypto/err/err_prn.c:ERR_print_errors_cb() */
    char err_msg[4096];
    unsigned long err_code;
    size_t len;

    /* Get the first error with detailed line/data info */
    err_code = ERR_get_error_line_data(NULL, NULL, &data, &flags);

    if (err_code != 0) {
        err_reason = ERR_reason_error_string(err_code);
        if (err_reason == NULL)
            err_reason = "Unknown OpenSSL error";
        /* The data of these errors quotes the Content-Type line of the
         * content being processed, which can be the plaintext of an
         * encrypted S/MIME message. Keep it out of the exception.
         */
        if (ERR_GET_LIB(err_code) == ERR_LIB_ASN1 &&
            (ERR_GET_REASON(err_code) == ASN1_R_INVALID_MIME_TYPE ||
             ERR_GET_REASON(err_code) == ASN1_R_SIG_INVALID_MIME_TYPE))
            data = NULL;
        if (data && (flags & ERR_TXT_STRING))
            snprintf(err_msg, sizeof(err_msg), "%s (%s)", err_reason, data);
        else
            snprintf(err_msg, sizeof(err_msg), "%s", err_reason);

        /* Now, drain any remaining errors from the stack */
        while ((err_code = ERR_get_error()) != 0) {
            len = strlen(err_msg);
            if (len < sizeof(err_msg) - 2) { // Ensure space for separator and new error
                const char *reason = ERR_reason_error_string(err_code);
                snprintf(err_msg + len, sizeof(err_msg) - len, "; %s",
                         reason != NULL ? reason : "Unknown OpenSSL error");
            }
        }

        PyObject *message = PyUnicode_DecodeUTF8(err_msg, strlen(err_msg),
                                                "backslashreplace");
        if (message != NULL) {
            PyErr_SetObject(err_type, message);
            Py_DECREF(message);
        }
    } else {
        PyErr_Format(err_type, "Unknown error in function %s.", caller);
    }
    /* ERR_get_error() can return 0 for an empty slot while later
     * entries remain queued (e.g. after EC_GROUP_new_by_curve_name(-1)
     * on OpenSSL 3.5). Never leave anything behind for a later call to
     * report as its own failure. */
    ERR_clear_error();
}

/* Verification policies belong to their native context/store, never a global.
 * High-level owners keep callbacks in GC-visible attributes; native ex_data
 * retains only a weak owner reference. Raw bindings retain the callable. */
static int m2_ssl_verify_index = -1;
static int m2_store_verify_index = -1;

static void m2_verify_data_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                                int index, long argl, void *argp) {
    PyGILState_STATE state = PyGILState_Ensure();
    Py_XDECREF((PyObject *)ptr);
    PyGILState_Release(state);
}

static PyObject *m2_verify_data(PyObject *callback, PyObject *owner) {
    PyObject *weak, *data;
    if (!PyCallable_Check(callback)) {
        PyErr_SetString(PyExc_TypeError, "verification callback is not callable");
        return NULL;
    }
    if (owner == Py_None)
        return Py_BuildValue("(OO)", callback, Py_None);
    weak = PyWeakref_NewRef(owner, NULL);
    if (weak == NULL)
        return NULL;
    data = Py_BuildValue("(OO)", Py_None, weak);
    Py_DECREF(weak);
    return data;
}

static PyObject *m2_verify_callable(PyObject *data) {
    PyObject *owner = NULL, *callback;
    if (data == NULL)
        return NULL;
    if (PyTuple_GET_ITEM(data, 1) == Py_None) {
        callback = PyTuple_GET_ITEM(data, 0);
        Py_INCREF(callback);
        return callback;
    }
#if PY_VERSION_HEX >= 0x030D0000
    if (PyWeakref_GetRef(PyTuple_GET_ITEM(data, 1), &owner) <= 0)
        return NULL;
#else
    owner = PyWeakref_GetObject(PyTuple_GET_ITEM(data, 1));
    if (owner == NULL || owner == Py_None)
        return NULL;
    Py_INCREF(owner);
#endif
    callback = PyObject_GetAttrString(owner, "_verify_callback");
    Py_DECREF(owner);
    return callback;
}

static PyObject *m2_store_context_object(X509_STORE_CTX *ctx) {
    PyObject *module, *klass, *pointer, *result = NULL;
    PyObject *self = NULL;
    module = PyImport_ImportModule("M2Crypto.X509");
    if (module == NULL)
        return NULL;
    klass = PyObject_GetAttrString(module, "X509_Store_Context");
    Py_DECREF(module);
    if (klass == NULL)
        return NULL;
    pointer = SWIG_NewPointerObj(ctx, SWIGTYPE_p_X509_STORE_CTX, 0);
    if (pointer != NULL) {
        result = PyObject_CallFunction(klass, "Oi", pointer, 0);
        Py_DECREF(pointer);
    }
    Py_DECREF(klass);
    return result;
}

static void m2_invalidate_store_context(PyObject *store)
{
    PyObject *type = NULL, *value = NULL, *traceback = NULL, *result;

    PyErr_Fetch(&type, &value, &traceback);
    result = PyObject_CallMethod(store, "_invalidate", "");
    Py_XDECREF(result);
    if (PyErr_Occurred())
        PyErr_Clear();
    if (type != NULL || value != NULL || traceback != NULL)
        PyErr_Restore(type, value, traceback);
}

static int m2_call_verify(PyObject *callback, int ok, X509_STORE_CTX *ctx,
                          int allow_old_style) {
    PyObject *result = NULL, *store = NULL, *cert = NULL, *context = NULL;
    PyObject *self = NULL;
    int new_style = 1, ret = 0;
    /* OpenSSL can invoke another callback before returning the failure. */
    if (PyErr_Occurred())
        return 0;
    if (callback == NULL)
        return 0;
    if (allow_old_style) {
        if (PyMethod_Check(callback)) {
            PyCodeObject *code = (PyCodeObject *)PyFunction_GetCode(PyMethod_Function(callback));
            new_style = code != NULL && code->co_argcount == 3;
        } else if (PyFunction_Check(callback)) {
            PyCodeObject *code = (PyCodeObject *)PyFunction_GetCode(callback);
            new_style = code != NULL && code->co_argcount == 2;
        }
    }
    if (new_style) {
        store = m2_store_context_object(ctx);
        if (store != NULL)
            result = PyObject_CallFunction(callback, "iO", ok, store);
    } else if (PyErr_WarnEx(PyExc_DeprecationWarning,
                            "Old style callback, use cb_func(ok, store) instead", 1) == 0) {
        SSL *ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
        if (ssl != NULL) {
            cert = SWIG_NewPointerObj(X509_STORE_CTX_get_current_cert(ctx), SWIGTYPE_p_X509, 0);
            context = SWIG_NewPointerObj(SSL_get_SSL_CTX(ssl), SWIGTYPE_p_SSL_CTX, 0);
            if (cert != NULL && context != NULL)
                result = PyObject_CallFunction(callback, "OOiii", context, cert,
                    X509_STORE_CTX_get_error(ctx), X509_STORE_CTX_get_error_depth(ctx), ok);
        }
    }
    if (result != NULL) {
        long value = PyLong_AsLong(result);
        if (!PyErr_Occurred()) {
            if (value == 0 || value == 1)
                ret = (int)value;
            else
                PyErr_SetString(PyExc_ValueError,
                                "verification callback must return 0 or 1");
        }
    }
    Py_XDECREF(result);
    if (store != NULL)
        m2_invalidate_store_context(store);
    Py_XDECREF(store);
    Py_XDECREF(cert);
    Py_XDECREF(context);
    return ret;
}

int ssl_verify_callback(int ok, X509_STORE_CTX *ctx) {
    PyGILState_STATE state = PyGILState_Ensure();
    SSL *ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    PyObject *callback = NULL;
    int result;
    if (ssl != NULL && m2_ssl_verify_index >= 0)
        callback = m2_verify_callable(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), m2_ssl_verify_index));
    result = m2_call_verify(callback, ok, ctx, 1);
    Py_XDECREF(callback);
    PyGILState_Release(state);
    return result;
}

int x509_store_verify_callback(int ok, X509_STORE_CTX *ctx) {
    PyGILState_STATE state = PyGILState_Ensure();
    X509_STORE *store = X509_STORE_CTX_get0_store(ctx);
    PyObject *callback = NULL;
    int result;
    if (store != NULL && m2_store_verify_index >= 0)
        callback = m2_verify_callable(X509_STORE_get_ex_data(store, m2_store_verify_index));
    result = m2_call_verify(callback, ok, ctx, 0);
    Py_XDECREF(callback);
    PyGILState_Release(state);
    return result;
}

void ssl_info_callback(const SSL *s, int where, int ret) {
    PyObject *argv, *retval, *_SSL;
    PyGILState_STATE gilstate;
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */

    gilstate = PyGILState_Ensure();

    _SSL = SWIG_NewPointerObj((void *)s, SWIGTYPE_p_SSL, 0);
    argv = Py_BuildValue("(iiO)", where, ret, _SSL);

    retval = PyObject_CallObject(ssl_info_cb_func, argv);

    Py_XDECREF(retval);
    Py_XDECREF(argv);
    Py_XDECREF(_SSL);

    PyGILState_Release(gilstate);
}

DH *ssl_set_tmp_dh_callback(SSL *ssl, int is_export, int keylength) {
    PyObject *argv, *ret, *_ssl;
    DH *dh;
    PyGILState_STATE gilstate;
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */

    gilstate = PyGILState_Ensure();

    _ssl = SWIG_NewPointerObj((void *)ssl, SWIGTYPE_p_SSL, 0);
    argv = Py_BuildValue("(Oii)", _ssl, is_export, keylength);

    ret = PyObject_CallObject(ssl_set_tmp_dh_cb_func, argv);

    if ((SWIG_ConvertPtr(ret, (void **)&dh, SWIGTYPE_p_DH, SWIG_POINTER_EXCEPTION | 0)) == -1)
      dh = NULL;
    Py_XDECREF(ret);
    Py_XDECREF(argv);
    Py_XDECREF(_ssl);

    PyGILState_Release(gilstate);

    return dh;
}

RSA *ssl_set_tmp_rsa_callback(SSL *ssl, int is_export, int keylength) {
    PyObject *argv, *ret, *_ssl;
    RSA *rsa;
    PyGILState_STATE gilstate;
    PyObject *self = NULL; /* bug in SWIG_NewPointerObj as of 3.0.5 */

    gilstate = PyGILState_Ensure();

    _ssl = SWIG_NewPointerObj((void *)ssl, SWIGTYPE_p_SSL, 0);
    argv = Py_BuildValue("(Oii)", _ssl, is_export, keylength);

    ret = PyObject_CallObject(ssl_set_tmp_rsa_cb_func, argv);

    if ((SWIG_ConvertPtr(ret, (void **)&rsa, SWIGTYPE_p_RSA, SWIG_POINTER_EXCEPTION | 0)) == -1)
      rsa = NULL;
    Py_XDECREF(ret);
    Py_XDECREF(argv);
    Py_XDECREF(_ssl);

    PyGILState_Release(gilstate);

    return rsa;
}

/* Universal callback for dh_generate_parameters,
 * dsa_generate_parameters, and rsa_generate_key */
int bn_gencb_callback(int p, int n, BN_GENCB *gencb) {
    PyObject *argv, *ret, *cbfunc;

    cbfunc = (PyObject *)BN_GENCB_get_arg(gencb);
    argv = Py_BuildValue("(ii)", p, n);
    ret = PyObject_CallObject(cbfunc, argv);
    PyErr_Clear();
    Py_DECREF(argv);
    Py_XDECREF(ret);
    return 1;
}

int passphrase_callback(char *buf, int num, int v, void *arg) {
    int i;
    Py_ssize_t len;
    char *str;
    PyObject *argv, *ret, *cbfunc;
    PyGILState_STATE gilstate;

    gilstate = PyGILState_Ensure();
    /* OpenSSL may ask again after this callback has failed (OpenSSL 3
     * decoders retry, so one encrypted key can call it twice). Calling
     * Python with an exception pending is invalid and would replace the
     * first exception, so keep it and decline. */
    if (PyErr_Occurred()) {
        PyGILState_Release(gilstate);
        return -1;
    }
    cbfunc = (PyObject *)arg;
    argv = Py_BuildValue("(i)", v);
    /* PyObject_CallObject sets exception, if needed. */
    ret = PyObject_CallObject(cbfunc, argv);
    Py_DECREF(argv);
    if (ret == NULL) {
        PyGILState_Release(gilstate);
        return -1;
    }

    if (!PyBytes_Check(ret)) {
        PyErr_SetString(PyExc_RuntimeError,
                        "Result of callback is not bytes().");
        Py_DECREF(ret);
        PyGILState_Release(gilstate);
        return -1;
    }
    if ((len = PyBytes_Size(ret)) > num)
        len = num;
    str = PyBytes_AsString(ret);

    for (i = 0; i < len; i++)
        buf[i] = str[i];
    Py_DECREF(ret);
    PyGILState_Release(gilstate);
    return len;
}

/* Report a passphrase callback failure from a PEM reader.
 *
 * Call with the callback's exception pending, after freeing anything
 * OpenSSL returned. An Exception is replaced by err_type(msg) with the
 * callback's exception, traceback included, as __cause__, so callers
 * catching the module error still do. KeyboardInterrupt, SystemExit and
 * other BaseExceptions stay pending unchanged. OpenSSL's queue, which
 * holds the resulting PEM errors, is emptied either way.
 */
static void m2_raise_from_callback(PyObject *err_type, const char *msg) {
    PyObject *type = NULL, *value = NULL, *traceback = NULL;
    PyObject *outer_type = NULL, *outer = NULL, *outer_traceback = NULL;

    ERR_clear_error();
    if (!PyErr_ExceptionMatches(PyExc_Exception))
        return;

    PyErr_Fetch(&type, &value, &traceback);
    PyErr_NormalizeException(&type, &value, &traceback);
    if (value != NULL && traceback != NULL)
        PyException_SetTraceback(value, traceback);

    PyErr_SetString(err_type, msg);
    PyErr_Fetch(&outer_type, &outer, &outer_traceback);
    PyErr_NormalizeException(&outer_type, &outer, &outer_traceback);
    if (outer != NULL && value != NULL) {
        /* Both setters steal a reference. */
        Py_INCREF(value);
        PyException_SetContext(outer, value);
        Py_INCREF(value);
        PyException_SetCause(outer, value);
    }
    PyErr_Restore(outer_type, outer, outer_traceback);

    Py_XDECREF(type);
    Py_XDECREF(value);
    Py_XDECREF(traceback);
}

/* Callback for the PEM readers of objects which are never encrypted
 * (certificates, requests, CRLs, public keys, parameters, ...). With a
 * NULL callback OpenSSL answers a "Proc-Type: 4,ENCRYPTED" header in
 * the (possibly untrusted) input with its interactive default, which
 * prompts for the passphrase on the terminal or stdin and blocks until
 * a line arrives. Declining turns such input into an ordinary parse
 * error ("bad password read"). Doesn't touch the Python C API, so it
 * is safe to call with the GIL released (%threadallow). */
int no_passphrase_callback(char *buf, int num, int v, void *arg) {
    return -1;
}
%}

M2_OWNED_POINTER_RESULT(BIGNUM, BN_free)
%inline %{

void lib_init() { }

/* Bignum routines that aren't not numerous enough to
warrant a separate file. */

PyObject *bn_to_mpi(const BIGNUM *bn) {
    int len = 0;
    unsigned char *mpi;
    PyObject *pyo;

    len = BN_bn2mpi(bn, NULL);
    if (!(mpi=(unsigned char *)PyMem_Malloc(len))) {
        m2_PyErr_Msg(PyExc_MemoryError);
        return NULL;
    }
    len=BN_bn2mpi(bn, mpi);

    pyo=PyBytes_FromStringAndSize((const char *)mpi, len);

    PyMem_Free(mpi);
    return pyo;
}

BIGNUM *mpi_to_bn(PyObject *value) {
    Py_buffer vbuf;
    BIGNUM *ret;

    ERR_clear_error();
    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1)
      return NULL;

    ERR_clear_error();
    ret = BN_mpi2bn(vbuf.buf, vbuf.len, NULL);
    m2_PyBuffer_Release(value, &vbuf);
    if (ret == NULL)
        m2_PyErr_Msg(PyExc_RuntimeError);
    return ret;
}

PyObject *bn_to_bin(BIGNUM *bn) {
    int len = 0;
    unsigned char *bin;
    PyObject *pyo;

    len = BN_num_bytes(bn);
    if (!(bin=(unsigned char *)PyMem_Malloc(len))) {
      PyErr_SetString(PyExc_MemoryError, "bn_to_bin");
      return NULL;
    }
    BN_bn2bin(bn, bin);

    pyo=PyBytes_FromStringAndSize((const char *)bin, len);

    PyMem_Free(bin);
    return pyo;
}

BIGNUM *bin_to_bn(PyObject *value) {
    Py_buffer vbuf;
    BIGNUM *ret;

    ERR_clear_error();
    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1)
      return NULL;

    ERR_clear_error();
    ret = BN_bin2bn(vbuf.buf, vbuf.len, NULL);
    m2_PyBuffer_Release(value, &vbuf);
    if (ret == NULL)
        m2_PyErr_Msg(PyExc_MemoryError);
    return ret;
}

PyObject *bn_to_hex(BIGNUM *bn) {
    char *hex;
    PyObject *pyo;
    Py_ssize_t len = 0;

    hex = BN_bn2hex(bn);
    if (!hex) {
        m2_PyErr_Msg(PyExc_RuntimeError);
        OPENSSL_free(hex);
        return NULL;
    }
    len = strlen(hex);

    pyo=PyBytes_FromStringAndSize(hex, len);

    OPENSSL_free(hex);
    return pyo;
}

BIGNUM *hex_to_bn(PyObject *value) {
    Py_buffer vbuf;
    BIGNUM *bn;
    char *tmp;

    ERR_clear_error();
    /* m2_PyObject_GetBufferInt also bounds vbuf.len <= INT_MAX, which
     * matches what OpenSSL's BN_hex2bn can safely consume and keeps
     * the +1 below from overflowing on a 32-bit size_t. */
    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if ((bn = BN_new()) == NULL) {
        PyErr_SetString(PyExc_MemoryError, "hex_to_bn: BN_new");
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }

    /* BN_hex2bn requires a NUL-terminated C string.  Python bytes
     * (and bytearray slices, memoryview, etc.) are not guaranteed
     * to be NUL-terminated, so copy into a temporary buffer that
     * we control.  Embedded NULs will still truncate parsing -- that
     * matches BN_hex2bn's documented behaviour. */
    tmp = PyMem_Malloc((size_t)vbuf.len + 1);
    if (tmp == NULL) {
        PyErr_SetString(PyExc_MemoryError, "hex_to_bn: tmp buffer");
        BN_free(bn);
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }
    memcpy(tmp, vbuf.buf, (size_t)vbuf.len);
    tmp[vbuf.len] = '\0';

    if (BN_hex2bn(&bn, tmp) <= 0) {
        m2_PyErr_Msg(PyExc_RuntimeError);
        BN_free(bn);
        PyMem_Free(tmp);
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }
    PyMem_Free(tmp);
    m2_PyBuffer_Release(value, &vbuf);
    return bn;
}

BIGNUM *dec_to_bn(PyObject *value) {
    Py_buffer vbuf;
    BIGNUM *bn;
    char *tmp;

    ERR_clear_error();
    if (m2_PyObject_GetBufferInt(value, &vbuf, PyBUF_SIMPLE) == -1)
        return NULL;

    if ((bn = BN_new()) == NULL) {
        PyErr_SetString(PyExc_MemoryError, "dec_to_bn: BN_new");
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }

    /* See hex_to_bn() above for the rationale behind the NUL-terminated
     * temporary copy. */
    tmp = PyMem_Malloc((size_t)vbuf.len + 1);
    if (tmp == NULL) {
        PyErr_SetString(PyExc_MemoryError, "dec_to_bn: tmp buffer");
        BN_free(bn);
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }
    memcpy(tmp, vbuf.buf, (size_t)vbuf.len);
    tmp[vbuf.len] = '\0';

    if (BN_dec2bn(&bn, tmp) <= 0) {
        m2_PyErr_Msg(PyExc_RuntimeError);
        BN_free(bn);
        PyMem_Free(tmp);
        m2_PyBuffer_Release(value, &vbuf);
        return NULL;
    }
    PyMem_Free(tmp);
    m2_PyBuffer_Release(value, &vbuf);
    return bn;
}
%}

%typemap(out) BIGNUM *;

/* Various useful typemaps. */

%typemap(in) PyObject *pyfunc {
    if (!PyCallable_Check($input)) {
        PyErr_SetString(PyExc_TypeError, "expected PyCallable");
        return NULL;
    }
    $1=$input;
}

%typemap(in) PyObject * {
    $1=$input;
}

%typemap(out) PyObject * {
    $result=$1;
}

%typemap(out) int {
    $result=PyLong_FromLong($1);
    if (PyErr_Occurred()) SWIG_fail;
}

/* Pointer checks. */

/* A bunch of "straight-thru" functions. */

%rename(err_print_errors) ERR_print_errors;
%threadallow ERR_print_errors;
extern void ERR_print_errors(BIO *);
%rename(err_clear_error) ERR_clear_error;
extern void ERR_clear_error(void);
%rename(err_get_error) ERR_get_error;
extern unsigned long ERR_get_error(void);
%rename(err_peek_error) ERR_peek_error;
extern unsigned long ERR_peek_error(void);
%rename(err_lib_error_string) ERR_lib_error_string;
extern const char *ERR_lib_error_string(unsigned long);
%rename(err_func_error_string) ERR_func_error_string;
extern const char *ERR_func_error_string(unsigned long);
%rename(err_reason_error_string) ERR_reason_error_string;
extern const char *ERR_reason_error_string(unsigned long);
