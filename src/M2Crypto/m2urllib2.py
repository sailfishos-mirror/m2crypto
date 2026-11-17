"""
M2Crypto enhancement to Python's urllib2 for handling
'https' url's.

Code from urllib2 is Copyright (c) 2001, 2002, 2003, 2004, 2005, 2006, 2007
Python Software Foundation; All Rights Reserved

Summary of changes:
 - Use an HTTPSProxyConnection if the request is going through a proxy.
 - Add the SSL context to the https connection when performing https_open.
 - Add the M2Crypto HTTPSHandler when building a default opener.
"""

import io
import socket

from M2Crypto import SSL, httpslib

from urllib.parse import urldefrag
from urllib.request import AbstractHTTPHandler, HTTPSHandler as StdlibHTTPSHandler
from urllib.response import addinfourl
from typing import Optional, Type  # noqa

from urllib.request import *  # noqa other modules want to import
from urllib.error import *  # noqa other modules want to import


def _makefile(sock_like, mode, bufsize):
    """
    Return a file object for sock_like, as socket.socket.makefile() does.

    The SocketIO object calls _decref_socketios() on the wrapped
    sock_like object when it is closed. Reads are buffered: http.client
    expects read(n) to return n bytes unless the stream ends, and a raw
    SocketIO returns whatever one TLS record holds.
    """
    raw = socket.SocketIO(sock_like, mode)
    if "r" not in mode or bufsize == 0:
        return raw
    if bufsize is None or bufsize < 0:
        bufsize = io.DEFAULT_BUFFER_SIZE
    return io.BufferedReader(raw, bufsize)


class RefCountingSSLConnection(SSL.Connection):
    """A reference counting SSL connection.

    It can be wrapped into a socket._fileobject or socket.SocketIO instance.
    If the wrapping object is closed or subject to garbage collection,
    this SSL connection is only shut down if there are no more references,
    which were created by RefCountingSSLConnection.makefile, to it.
    """

    def __init__(self, *args, **kwargs):
        SSL.Connection.__init__(self, *args, **kwargs)
        # Count of file objects created by makefile() that are still open.
        self._refs = 0

    def _decref_socketios(self):
        if self._refs > 0:
            self._refs -= 1
        if self._refs == 0:
            # SSL.Connection.close() is idempotent, so the connection is
            # shut down only once.
            super(RefCountingSSLConnection, self).close()

    def close(self):
        """
        Close the connection. This is idempotent.

        A direct call closes immediately, regardless of open file objects.
        SSL.Connection.close() sets _closed itself; setting it here first
        made that call return without closing anything.
        """
        super(RefCountingSSLConnection, self).close()

    def makefile(self, mode="rb", bufsize=-1):
        self._refs += 1
        return _makefile(self, mode, bufsize)


class HTTPSHandler(AbstractHTTPHandler):  # type: ignore [no-redef]
    def __init__(
        self,
        ssl_context: Optional[SSL.Context] = None,
        ssl_conn_cls: Type[SSL.Connection] = RefCountingSSLConnection,
    ):
        AbstractHTTPHandler.__init__(self)

        if ssl_context is not None:
            if not isinstance(ssl_context, SSL.Context):
                raise TypeError("ssl_context must be an SSL.Context")
            self.ctx = ssl_context
        else:
            self.ctx = SSL.Context()
        self._ssl_conn_cls = ssl_conn_cls

    # Copied from urllib2, so we can set the ssl context.
    def https_open(self, req: Request) -> addinfourl:
        """Return an addinfourl object for the request, using http_class.

        http_class must implement the HTTPConnection API from httplib.
        The addinfourl return value is a file-like object.  It also
        has methods and attributes including:

            - info(): return a mimetools.Message object for the headers

            - geturl(): return the original request URL

            - code: HTTP status code
        """
        host = req.host
        if not host:
            raise URLError("no host given")

        # Our change: Check to see if we're using a proxy.
        # Then create an appropriate ssl-aware connection.
        # Request.set_proxy() records the target of an HTTPS request in
        # _tunnel_host; req.host then names the proxy.
        full_url = req.get_full_url()

        # Explicitly type `h` to the base class to handle both branches.
        h: httpslib.HTTPSConnection

        if getattr(req, "_tunnel_host", None):
            request_uri = urldefrag(full_url)[0]
            # Mypy gets confused by re-defined classes, so we ignore errors.
            h = httpslib.ProxyHTTPSConnection(  # type: ignore[call-arg]
                host=host,
                ssl_context=self.ctx,
                ssl_conn_cls=self._ssl_conn_cls,
                timeout=req.timeout,
            )
        else:
            request_uri = req.selector
            # Mypy gets confused by re-defined classes, so we ignore errors.
            h = httpslib.HTTPSConnection(  # type: ignore[call-arg]
                host=host,
                ssl_context=self.ctx,
                ssl_conn_cls=self._ssl_conn_cls,
                timeout=req.timeout,
            )

        # The parent class has this attribute, mypy is just confused.
        h.set_debuglevel(self._debuglevel)  # type: ignore[attr-defined]

        headers = dict(req.headers)
        headers.update(req.unredirected_hdrs)
        headers["Connection"] = "close"
        try:
            h.request(req.get_method(), request_uri, req.data, headers)
            r = h.getresponse()
        except BaseException as err:
            # HTTPSConnection.close() is a no-op, so release the socket
            # here rather than leaving it to garbage collection.
            sock, h.sock = h.sock, None  # type: ignore[assignment]
            if sock is not None:
                sock.close()
            if isinstance(err, (socket.error, SSL.SSLError)):
                raise URLError(err)
            raise

        # The HTTPResponse object 'r' is the file-like object we need.
        # The following lines monkey-patch 'r' to add attributes that older
        # versions of urllib expected.
        r.recv = r.read  # type: ignore[attr-defined]
        r.ssl = h.sock  # type: ignore[attr-defined]

        # Use the modern .headers attribute, not the deprecated .msg.
        resp = addinfourl(r, r.headers, req.get_full_url())
        resp.code = r.status
        resp.msg = r.reason  # type: ignore[attr-defined]

        # Attach the connection to the response to prevent premature GC.
        resp._connection = h  # type: ignore[attr-defined]

        # Hijack the close method to ensure the underlying SSL connection closes.
        the_connection_to_close = h.sock
        original_close = resp.close

        def new_close() -> None:
            try:
                original_close()
            finally:
                del resp._connection
                if the_connection_to_close:
                    the_connection_to_close.close()

        # Tell mypy to ignore the assignment to a method.
        resp.close = new_close  # type: ignore[method-assign]

        return resp

    https_request = AbstractHTTPHandler.do_request_


def _handler_name(handler) -> str:
    """Name an HTTPS handler class or instance for error messages."""
    klass = handler if isinstance(handler, type) else type(handler)
    name = "%s.%s" % (klass.__module__, klass.__qualname__)
    if klass is StdlibHTTPSHandler:
        name = "urllib.request.HTTPSHandler"
    if isinstance(handler, type):
        return "the class %s" % name
    return "an instance of %s" % name


def _https_handler_with_context(
    klass: Type[HTTPSHandler], ssl_context: SSL.Context
) -> HTTPSHandler:
    """Instantiate an M2Crypto HTTPS handler class with ``ssl_context``.

    A subclass whose constructor rejects the argument raises TypeError.
    One that accepts the argument but does not use it is rejected too,
    so a supplied verifying context can never be dropped silently.
    """
    try:
        handler = klass(ssl_context=ssl_context)  # type: ignore[call-arg]
    except TypeError as err:
        raise TypeError(
            "build_opener() was given ssl_context and %s, so it must call "
            "%s(ssl_context=ssl_context), which failed: %s. Construct the "
            "handler yourself and pass the instance with ssl_context=None."
            % (_handler_name(klass), klass.__qualname__, err)
        ) from err
    if getattr(handler, "ctx", None) is not ssl_context:
        raise ValueError(
            "build_opener() was given ssl_context and %s, but "
            "%s(ssl_context=ssl_context) did not use that context (its ctx "
            "attribute is a different object), so HTTPS requests would "
            "not use the TLS settings passed to build_opener(). Pass "
            "ssl_context on to HTTPSHandler.__init__(), or construct the "
            "handler yourself and pass the instance with ssl_context=None."
            % (_handler_name(klass), klass.__qualname__)
        )
    return handler


# Copied from urllib2 with modifications for ssl
def build_opener(  # type: ignore [no-redef]
    ssl_context: Optional[SSL.Context] = None, *handlers
) -> OpenerDirector:
    """Create an opener object from a list of handlers.

    The opener will use several default handlers, including support
    for HTTP and FTP.

    If any of the handlers passed as arguments are subclasses of the
    default handlers, the default handlers will not be used.

    HTTPS handling follows these rules, so that no TLS configuration
    supplied by the caller is silently discarded:

    - Without an explicit HTTPS handler, an M2Crypto HTTPSHandler using
      ``ssl_context`` is installed.
    - At most one HTTPS handler (M2Crypto or urllib.request) may be
      passed; several raise ValueError.
    - With ``ssl_context``, an M2Crypto HTTPSHandler class or subclass
      is instantiated with ``ssl_context=ssl_context``. TypeError is
      raised if its constructor rejects that argument and ValueError
      if the resulting handler does not use the context.
    - ``ssl_context`` together with an HTTPS handler instance, or with
      urllib.request.HTTPSHandler, raises ValueError because the two
      TLS configurations conflict.
    - Without ``ssl_context``, explicit handlers are used unchanged.

    Handlers that implement https_open() without subclassing an HTTPS
    handler are added after the default M2Crypto handler, as in
    urllib.request.build_opener(), and therefore do not replace it.
    """

    def isclass(obj):
        return isinstance(obj, type) or hasattr(obj, "__bases__")

    if ssl_context is not None and not isinstance(ssl_context, SSL.Context):
        raise TypeError(
            "build_opener() ssl_context must be an M2Crypto.SSL.Context or "
            "None, not %s" % type(ssl_context).__name__
        )

    https_types = (HTTPSHandler, StdlibHTTPSHandler)
    supplied_https = [
        h
        for h in handlers
        if (issubclass(h, https_types) if isclass(h) else isinstance(h, https_types))
    ]
    if len(supplied_https) > 1:
        raise ValueError(
            "build_opener() was given %d HTTPS handlers (%s). Only one can "
            "handle https:// URLs, so it would be unclear whose TLS "
            "settings apply. Pass exactly one HTTPS handler."
            % (len(supplied_https), "; ".join(map(_handler_name, supplied_https)))
        )
    if ssl_context is not None and supplied_https:
        h = supplied_https[0]
        if not isclass(h) and isinstance(h, HTTPSHandler):
            raise ValueError(
                "build_opener() was given both ssl_context and %s, which "
                "already has its own SSL context. It would be unclear which "
                "context should verify HTTPS servers. Either pass the "
                "handler with ssl_context=None, or pass the handler class "
                "instead of an instance so it is built with ssl_context."
                % _handler_name(h)
            )
        if not issubclass(h if isclass(h) else type(h), HTTPSHandler):
            raise ValueError(
                "build_opener() was given both ssl_context and %s. That "
                "handler uses Python's ssl module and cannot use an "
                "M2Crypto SSL.Context, so ssl_context would be ignored. "
                "Use M2Crypto.m2urllib2.HTTPSHandler, or pass ssl_context="
                "None to use the urllib.request handler as it is." % _handler_name(h)
            )

    opener = OpenerDirector()
    default_classes = [
        ProxyHandler,
        UnknownHandler,
        HTTPHandler,
        HTTPDefaultErrorHandler,
        HTTPRedirectHandler,
        FTPHandler,
        FileHandler,
        HTTPErrorProcessor,
    ]
    skip = set()
    for klass in default_classes:
        for check in handlers:
            if isclass(check):
                if issubclass(check, klass):
                    skip.add(klass)
            elif isinstance(check, klass):
                skip.add(klass)

    for klass in default_classes:
        if klass not in skip:
            opener.add_handler(klass())  # type: ignore[call-arg]

    if not supplied_https:
        opener.add_handler(HTTPSHandler(ssl_context))  # type: ignore[arg-type]

    for h in handlers:
        if isclass(h):
            if ssl_context is not None and issubclass(h, HTTPSHandler):
                h = _https_handler_with_context(h, ssl_context)
            else:
                h = h()
        opener.add_handler(h)
    return opener
