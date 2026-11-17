import warnings

"""M2Crypto support for Python's httplib.

Copyright (c) 1999-2004 Ng Pheng Siong. All rights reserved."""

import base64
import re
import socket

from M2Crypto import SSL
from urllib.parse import urlsplit, urlunsplit
from http.client import *  # noqa

# This is not imported with just '*'
from http.client import HTTPS_PORT
from typing import Any, Callable, Dict, Optional, Type, Union

_illegal_host_re = re.compile(r"[\x00-\x20\x7f]")
_illegal_header_value_re = re.compile(r"[\r\n]")


class HTTPSConnection(HTTPConnection):  # type: ignore [no-redef]
    """
    This class allows communication via SSL using M2Crypto.
    """

    sock: SSL.Connection
    default_port = HTTPS_PORT

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        strict: Optional[bool] = None,  # This parameter is ignored
        ssl_conn_cls: Type[SSL.Connection] = SSL.Connection,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
        **ssl,
    ) -> None:
        """
        Represents one transaction with an HTTP server over the SSL
        connection.

        :param host: host name
        :param port: port number
        :param strict: if switched on, it raises BadStatusLine to be
                       raised if the status line can't be parsed as
                       a valid HTTP/1.0 or 1.1 status line.
        :param timeout: timeout for connecting, handshaking and I/O.
        :param ssl: dict with all remaining named real parameters of the
                    function. Specifically, ``ssl_context`` is expected
                    to be included with SSL.Context; if it is not
                    default ``'sslv23'`` is substituted).
        """
        self.session: Optional[SSL.Session.Session] = None
        self.host = host
        if port is None:
            self.port = self.default_port
        else:
            self.port = port
        self._ssl_conn_cls = ssl_conn_cls
        keys = set(ssl.keys()) - set(("key_file", "cert_file", "ssl_context"))
        if keys:
            raise ValueError("unknown keyword argument: %s", keys)
        try:
            self.ssl_ctx = ssl["ssl_context"]
            if not isinstance(self.ssl_ctx, SSL.Context):
                raise TypeError("ssl_context must be an SSL.Context")
        except KeyError:
            self.ssl_ctx = SSL.Context()
        HTTPConnection.__init__(self, host, port, timeout=timeout)

    def set_tunnel(self, host, port=None, headers=None) -> None:
        """Reject stdlib tunnelling rather than authenticate the proxy as target."""
        raise NotImplementedError("HTTPSConnection does not support set_tunnel()")

    def connect(self) -> None:
        error = None
        # Try each resolved address in turn. The certificate is still
        # checked against self.host, not the address actually connected.
        for family, _, _, _, sockaddr in socket.getaddrinfo(
            self.host, self.port, 0, socket.SOCK_STREAM
        ):
            sock = None
            try:
                sock = self._ssl_conn_cls(self.ssl_ctx, family=family)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # type: ignore[attr-defined]
                    sock.settimeout(self.timeout)

                # set SNI server name since we know it at this point
                sock.set_tlsext_host_name(self.host)
                sock.host = self.host

                if self.session is not None:
                    sock.set_session(self.session)
                # getaddrinfo() yields IPv4/IPv6 tuples for SOCK_STREAM.
                sock.connect(sockaddr)  # type: ignore[arg-type]

                self.sock = sock
                sock = None
                return
            except socket.error as e:
                # Other exception are probably SSL-related, in that case we
                # abort and the exception is forwarded to the caller.
                error = e
            finally:
                if sock is not None:
                    sock.close()

        if error is None:
            raise AssertionError("Empty list returned by getaddrinfo")
        raise error

    def close(self) -> None:
        # This kludges around line 545 of httplib.py,
        # which closes the connection in this object;
        # the connection remains open in the response
        # object.
        #
        # M2Crypto doesn't close-here-keep-open-there,
        # so, in effect, we don't close until the whole
        # business is over and gc kicks in.
        #
        # XXX Long-running callers beware leakage.
        #
        # XXX 05-Jan-2002: This module works with Python 2.2,
        # XXX but I've not investigated if the above conditions
        # XXX remain.
        pass

    def get_session(self) -> Optional[SSL.Session.Session]:
        return self.sock.get_session()

    def set_session(self, session: SSL.Session.Session) -> None:
        self.session = session


class ProxyHTTPSConnection(HTTPSConnection):
    """
    An HTTPS Connection that uses a proxy and the CONNECT request.

    When the connection is initiated, CONNECT is first sent to the proxy (along
    with authorization headers, if supplied). If successful, an SSL connection
    will be established over the socket through the proxy and to the target
    host.

    Finally, the actual request is sent over the SSL connection tunneling
    through the proxy.
    """

    _ssl_conn_cls: Type[SSL.Connection]
    ssl_ctx: SSL.Context
    _ports = {"http": 80, "https": 443}
    _AUTH_HEADER = "Proxy-Authorization"
    _UA_HEADER = "User-Agent"

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        strict: Optional[bool] = None,  # This parameter is now ignored
        username: Union[str, bytes, None] = None,
        password: Union[str, bytes, None] = None,
        **ssl,
    ) -> None:
        """
        Create the ProxyHTTPSConnection object.

        :param host: host name of the proxy server
        :param port: port number of the proxy server
        :param strict: if switched on, it raises BadStatusLine to be
                       raised if the status line can't be parsed as
                       a valid HTTP/1.0 or 1.1 status line.
        :param username: username on the proxy server, when required
                         Username can be ``str``, but preferred type
                         is ``bytes``. M2Crypto does some conversion to
                         ``bytes`` when necessary, but it's better when
                         the user of the library does it on its own.
        :param password: password on the proxy server, when required
                         The same as with ``username``, ``str`` is accepted,
                         but ``bytes`` are preferred.
        :param ssl: dict with all remaining named real parameters of the
                    function. Specifically, ``ssl_context`` is expected
                    to be included with SSL.Context; if it is not
                    default ``'sslv23'`` is substituted).
        """
        HTTPSConnection.__init__(self, host, port, **ssl)

        self._username = (
            username.encode("utf8") if isinstance(username, (str,)) else username
        )
        self._password = (
            password.encode("utf8") if isinstance(password, (str,)) else password
        )
        self._proxy_auth: Optional[str] = None
        self._proxy_UA: Optional[str] = None
        # This class sends CONNECT itself. Stdlib tunnelling must stay off:
        # HTTPConnection.connect() would otherwise send a second CONNECT
        # (and fail formatting an unset _tunnel_port).
        self._tunnel_host: Optional[str] = None
        self._real_host: Optional[str] = None
        self._real_port: Optional[int] = None

    def putrequest(
        self,
        method: Union[str, bytes],
        url: Union[str, bytes],
        skip_host: bool = False,
        skip_accept_encoding: bool = False,
    ) -> None:
        """
        putrequest is called before connect, so can interpret url and get
        real host/port to be used to make CONNECT request to proxy
        """
        url_str = url.decode("latin-1") if isinstance(url, bytes) else url
        parts = urlsplit(url_str)
        if not parts.scheme:
            raise ValueError("unknown URL type: %s" % url_str)
        if parts.scheme not in self._ports:
            raise ValueError("unknown protocol for: %s" % url_str)

        host = parts.hostname
        try:
            port = parts.port
        except ValueError:
            raise ValueError("Invalid proxy tunnel target port in %r" % url_str)
        if port is None:
            port = self._ports[parts.scheme]
        if not 0 < port < 65536:
            raise ValueError("Invalid proxy tunnel target port in %r" % url_str)
        if not host or _illegal_host_re.search(host):
            raise ValueError("Invalid proxy tunnel target host: %r" % host)

        self._real_host = host
        self._real_port = port
        # The request inside the tunnel uses the origin form. A fragment
        # is never sent.
        rest = urlunsplit(("", "", parts.path, parts.query, ""))
        method_str = method.decode("ascii") if isinstance(method, bytes) else method
        # The stdlib would name the proxy in the Host header; name the
        # target instead.
        super(HTTPSConnection, self).putrequest(
            method_str,
            rest,
            skip_host=True,
            skip_accept_encoding=skip_accept_encoding,
        )
        if not skip_host:
            HTTPConnection.putheader(self, "Host", self._target_authority())

    def _target_authority(self) -> str:
        assert self._real_host is not None and self._real_port is not None
        host = self._real_host
        if ":" in host:
            host = "[%s]" % host
        if self._real_port == self.default_port:
            return host
        return "%s:%d" % (host, self._real_port)

    def putheader(self, header: Union[str, bytes], *values: Any) -> None:
        str_values = [
            v.decode("latin-1") if isinstance(v, bytes) else str(v) for v in values
        ]
        value = " ".join(str_values)

        header_str = header.decode("latin-1") if isinstance(header, bytes) else header

        if header_str.lower() in (
            self._UA_HEADER.lower(),
            self._AUTH_HEADER.lower(),
        ) and _illegal_header_value_re.search(value):
            raise ValueError("Invalid header value %r" % value)

        # Store the auth header if passed in.
        if header_str.lower() == self._UA_HEADER.lower():
            self._proxy_UA = value
        elif header_str.lower() == self._AUTH_HEADER.lower():
            self._proxy_auth = value
        else:
            super(HTTPSConnection, self).putheader(header, *values)

    def endheaders(self, *args, **kwargs) -> None:
        # We've recieved all of hte headers. Use the supplied username
        # and password for authorization, possibly overriding the authstring
        # supplied in the headers.
        if not self._proxy_auth:
            self._proxy_auth = self._encode_auth()

        HTTPSConnection.endheaders(self, *args, **kwargs)

    def connect(self) -> None:
        # Avoid double connection - check if already connected
        if self.sock is not None:
            return

        if self._real_host is None:
            raise ValueError("putrequest() must name the tunnel target first")

        try:
            # Plain TCP to the proxy, honouring timeout and source_address.
            # _tunnel_host is None, so the stdlib does not tunnel itself.
            HTTPConnection.connect(self)
            assert self.sock is not None

            # send proxy CONNECT request
            self.sock.sendall(self._get_connect_msg())
            response = HTTPResponse(self.sock, method="CONNECT")
            try:
                response.begin()
                code = response.status
            finally:
                # The response holds a makefile() reference; until it is
                # closed, closing the socket would not release it.
                response.close()
            if code != 200:
                # proxy returned and error, abort connection, and raise exception
                raise socket.error("Proxy connection failed: %d" % code)

            self._start_ssl()
        except BaseException:
            # self.close() is a no-op (see HTTPSConnection.close), so drop
            # the socket ourselves. A plain socket left in self.sock would
            # pass the check above and the one in HTTPConnection.send(),
            # and the request would go to the proxy in cleartext.
            sock, self.sock = self.sock, None  # type: ignore[assignment]
            if sock is not None:
                sock.close()
            raise

    def _get_connect_msg(self) -> bytes:
        """Return an HTTP CONNECT request to send to the proxy."""
        host, port = self._real_host, self._real_port
        assert host is not None and port is not None
        if ":" in host:
            host = "[%s]" % host
        authority = "%s:%d" % (host, port)
        msg = "CONNECT %s HTTP/1.1\r\n" % authority
        msg = msg + "Host: %s\r\n" % authority
        if self._proxy_UA:
            msg = msg + "%s: %s\r\n" % (
                self._UA_HEADER,
                self._proxy_UA,
            )
        if self._proxy_auth:
            msg = msg + "%s: %s\r\n" % (
                self._AUTH_HEADER,
                self._proxy_auth,
            )
        msg = msg + "\r\n"
        return msg.encode()

    def _start_ssl(self) -> None:
        """Make this connection's socket SSL-aware."""
        host = self._real_host
        assert host is not None
        conn = self._ssl_conn_cls(self.ssl_ctx, self.sock)
        try:
            conn.set1_host(host)
            conn.set_tlsext_host_name(host)
            if conn.handshake_on_existing_socket() != 1:
                raise SSL.SSLError("proxy TLS handshake did not complete")
        except BaseException:
            conn.close()
            self.sock = None  # type: ignore[assignment]
            raise
        self.sock = conn

    def _encode_auth(self) -> Optional[str]:
        """Encode the username and password for use in the auth header."""
        if not (self._username and self._password):
            return None

        username = (
            self._username.decode("utf-8")
            if isinstance(self._username, bytes)
            else self._username
        )
        password = (
            self._password.decode("utf-8")
            if isinstance(self._password, bytes)
            else self._password
        )

        userpass = f"{username}:{password}".encode("utf-8")
        enc_userpass = base64.b64encode(userpass).decode("ascii")
        return f"Basic {enc_userpass}"
