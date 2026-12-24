"""The base of the servers the tests start. Standard library only: the test agents also run as scripts."""
import socketserver
from http.server import ThreadingHTTPServer


class LoopbackServer(ThreadingHTTPServer):
    """No name lookup: HTTPServer asks for the name of 127.0.0.1, which times out for 35 s on some
    macOS CI workers."""

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]
