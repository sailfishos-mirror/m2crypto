"""Loopback TLS servers for end-to-end HTTPS regression tests.

The servers use the standard library's ssl module, so a test exercises
M2Crypto only on the client side. They bind to 127.0.0.1, accept a
bounded number of connections and record what reached the server, so
tests can assert that a rejected peer never received application data.

Only Python 3.6 APIs are used; the openSUSE CI job runs Python 3.6.
"""

import socket
import ssl
import threading

SERVER_CERT = "tests/server.pem"  # CN=localhost, issued by tests/ca.pem
CA_CERT = "tests/ca.pem"


def server_tls_context(certfile=SERVER_CERT):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.load_cert_chain(certfile)
    return ctx


def read_head(conn, limit=65536):
    """Read up to the end of an HTTP header block, or b"" on EOF."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > limit:
            break
    return data


def http_response(body, status="200 OK"):
    return (
        "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
        % (status, len(body))
    ).encode("ascii") + body


class Server(object):
    """Accept connections in a thread and pass each one to handle()."""

    def __init__(self, connections=1, timeout=5.0):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(timeout)
        self.port = self.listener.getsockname()[1]
        self.timeout = timeout
        self.connections = connections
        self.errors = []
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.listener.close()
        self.thread.join(self.timeout + 5)
        if self.thread.is_alive():
            raise AssertionError("loopback server thread did not finish")

    def _run(self):
        for _ in range(self.connections):
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            conn.settimeout(self.timeout)
            try:
                self.handle(conn)
            except (OSError, ssl.SSLError) as err:
                self.errors.append(err)
            finally:
                conn.close()

    def handle(self, conn):
        raise NotImplementedError


class HTTPSServer(Server):
    """Serve one fixed HTTPS response per connection."""

    def __init__(self, body=b"loopback-body", certfile=SERVER_CERT, **kwargs):
        super(HTTPSServer, self).__init__(**kwargs)
        self.body = body
        self.tls = server_tls_context(certfile)
        self.requests = []

    def handle(self, conn):
        tls = self.tls.wrap_socket(conn, server_side=True)
        try:
            self.serve_tls(tls)
        finally:
            tls.close()

    def serve_tls(self, tls):
        request = read_head(tls)
        self.requests.append(request)
        if request:
            tls.sendall(http_response(self.body))
