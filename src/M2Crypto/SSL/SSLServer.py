"""SSLServer

Copyright (c) 1999-2002 Ng Pheng Siong. All rights reserved."""

# M2Crypto
from M2Crypto.SSL.Connection import Connection
from M2Crypto.SSL.Context import Context  # noqa
from M2Crypto import util  # noqa
from socketserver import (
    BaseRequestHandler,
    BaseServer,
    TCPServer,
    ThreadingMixIn,
)
import os

if os.name != "nt":
    from socketserver import ForkingMixIn
import socket as std_socket
from typing import Union, Optional, Tuple

__all__ = ["SSLServer", "ForkingSSLServer", "ThreadingSSLServer"]


def _server_post_connection_check(*args, **kwargs):
    return 1


class SSLServer(TCPServer):
    socket: Connection  # type: ignore[assignment]

    def __init__(
        self,
        server_address: util.AddrType,
        RequestHandlerClass: "BaseRequestHandler",
        ssl_context: "Context",
        bind_and_activate: bool = True,
        handshake_timeout: Optional[float] = 10.0,
    ) -> None:
        """
        Superclass says: Constructor. May be extended, do not override.
        This class says: Ho-hum.
        """
        BaseServer.__init__(self, server_address, RequestHandlerClass)  # type: ignore[arg-type]
        if handshake_timeout is not None and handshake_timeout <= 0:
            raise ValueError("handshake_timeout must be positive or None")
        self.ssl_ctx = ssl_context
        self.handshake_timeout = handshake_timeout
        self.socket = Connection(self.ssl_ctx)
        if bind_and_activate:
            self.server_bind()
            self.server_activate()

    def get_request(self) -> Tuple[Connection, util.AddrType]:  # type: ignore[override]
        """Accept TCP in the main loop; TLS negotiation runs per request."""
        sock, client_address = self.socket.socket.accept()
        request = Connection(self.ssl_ctx, sock)
        request.addr = client_address
        if hasattr(self.socket, "serverPostConnectionCheck"):
            request.serverPostConnectionCheck = self.socket.serverPostConnectionCheck  # type: ignore[attr-defined]
        return request, client_address

    def _handle_request_noblock(self) -> None:
        """Dispatch accepted TCP sockets before the TLS handshake."""
        try:
            request, client_address = self.get_request()
        except OSError:
            return
        try:
            self.process_request(request, client_address)  # type: ignore[arg-type]
        except Exception:
            self.handle_error(request, client_address)
            self.shutdown_request(request)

    def handle_request(self) -> None:
        self._handle_request_noblock()

    def finish_request(self, request: Connection, client_address: util.AddrType) -> None:  # type: ignore[override]
        """Handshake and verify in the request worker, not the accept loop."""
        from M2Crypto.SSL import SSLError

        try:
            if self.handshake_timeout is not None:
                request.settimeout(self.handshake_timeout)
            request.setup_ssl()
            request.set_accept_state()
            if request.accept_ssl() != 1:
                raise SSLError("server handshake did not complete")
            request._check_peer(
                getattr(
                    request,
                    "serverPostConnectionCheck",
                    _server_post_connection_check,
                )
            )
            request.settimeout(None)
            if self.verify_request(request, client_address):  # type: ignore[arg-type]
                super().finish_request(request, client_address)  # type: ignore[arg-type]
        except BaseException:
            request.close()
            raise

    def shutdown_request(self, request: Connection) -> None:  # type: ignore[override]
        """Close rejected connections without TCPServer's socket shutdown."""
        self.close_request(request)  # type: ignore[arg-type]

    def handle_error(  # type: ignore[override]
        self,
        request: Optional[Union[std_socket.socket, Connection]],
        client_address: Optional[util.AddrType],
    ) -> None:
        print("-" * 40)
        import traceback

        traceback.print_exc()
        print("-" * 40)


class ThreadingSSLServer(ThreadingMixIn, SSLServer):
    pass


if os.name != "nt":

    class ForkingSSLServer(ForkingMixIn, SSLServer):
        pass
