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
import time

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
        if request:
            # An empty read means the client closed without a request.
            self.requests.append(request)
            tls.sendall(http_response(self.body))


def wait_for_close(conn, limit):
    """Return True if the peer closes conn within limit seconds."""
    conn.settimeout(limit)
    try:
        while conn.recv(4096):
            pass
    except socket.timeout:
        return False
    except (OSError, ssl.SSLError):
        pass
    return True


class ConnectProxy(Server):
    """A proxy that answers CONNECT and then terminates TLS itself.

    No upstream connection is made: after a 200 reply the proxy acts as
    the tunnel's target, using tests/server.pem (CN=localhost). ``stall``
    makes it go silent at one stage: "reply" (before answering CONNECT),
    "handshake" (after the 200), "response" (after reading the request)
    or "body" (after sending headers and part of the body). While silent
    it records in ``closed`` whether the client closed the connection
    within ``close_limit`` seconds. ``writes`` replaces the response with
    scripted writes, one TLS record each, followed by the same check.
    """

    def __init__(
        self,
        status="200 Connection established",
        stall=None,
        body=b"proxied-body",
        close_limit=3.0,
        writes=None,
        **kwargs
    ):
        super(ConnectProxy, self).__init__(**kwargs)
        self.status = status
        self.stall = stall
        self.body = body
        self.close_limit = close_limit
        self.writes = writes
        self.tls = server_tls_context()
        self.connects = []
        self.requests = []
        self.closed = []

    def handle(self, conn):
        self.connects.append(read_head(conn))
        if self.stall == "reply":
            self.closed.append(wait_for_close(conn, self.close_limit))
            return
        conn.sendall(("HTTP/1.1 %s\r\n\r\n" % self.status).encode("ascii"))
        if not self.status.startswith("200") or self.stall == "handshake":
            self.closed.append(wait_for_close(conn, self.close_limit))
            return
        tls = self.tls.wrap_socket(
            conn, server_side=True, do_handshake_on_connect=False
        )
        try:
            try:
                tls.do_handshake()
                request = read_head(tls)
            except (OSError, ssl.SSLError):
                # The client rejected the certificate, during the handshake
                # or (TLS 1.3) just after the server finished its side.
                raw = socket.fromfd(tls.fileno(), socket.AF_INET, socket.SOCK_STREAM)
                try:
                    self.closed.append(wait_for_close(raw, self.close_limit))
                finally:
                    raw.close()
                raise
            if not request:
                # The client closed the tunnel, e.g. after rejecting the
                # certificate.
                self.closed.append(True)
                return
            self.requests.append(request)
            if self.stall == "response":
                self.closed.append(wait_for_close(tls, self.close_limit))
            elif self.writes is not None:
                # A scripted response, one TLS record per write, then
                # wait for the client to close the tunnel.
                for data in self.writes:
                    tls.sendall(data)
                    time.sleep(0.01)
                self.closed.append(wait_for_close(tls, self.close_limit))
            elif self.stall == "body":
                tls.sendall(http_response(self.body)[: -len(self.body) // 2])
                self.closed.append(wait_for_close(tls, self.close_limit))
            else:
                tls.sendall(http_response(self.body))
        finally:
            tls.close()


def free_port():
    """Return a loopback port on which nothing listens."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def chunked(*chunks, trailers=b""):
    """Encode chunks with Transfer-Encoding: chunked framing."""
    out = b""
    for chunk in chunks:
        out += b"%x\r\n%s\r\n" % (len(chunk), chunk)
    return out + b"0\r\n" + trailers + b"\r\n"


CHUNKED_HEAD = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n"
)


class ScriptedHTTPSServer(HTTPSServer):
    """Answer each request on a connection with scripted writes.

    ``responses`` holds one list of byte strings per request on the
    connection; each string is sent with its own sendall(), after a
    short pause, so it travels in a separate TLS record. ``ending``
    decides what happens after the last response: "abrupt" closes the
    TCP connection without close_notify, "notify" sends close_notify
    first, and "hold" waits and records in ``closed`` whether the
    client closed the connection within ``close_limit`` seconds.
    """

    def __init__(self, responses, ending="hold", delay=0.01, close_limit=3.0, **kwargs):
        super(ScriptedHTTPSServer, self).__init__(**kwargs)
        self.responses = responses
        self.ending = ending
        self.delay = delay
        self.close_limit = close_limit
        self.closed = []

    def serve_tls(self, tls):
        for writes in self.responses:
            request = read_head(tls)
            if not request:
                self.closed.append(True)
                return
            self.requests.append(request)
            for data in writes:
                tls.sendall(data)
                time.sleep(self.delay)
        if self.ending == "hold":
            self.closed.append(wait_for_close(tls, self.close_limit))
        elif self.ending == "notify":
            try:
                tls.unwrap()
            except (OSError, ssl.SSLError):
                pass
