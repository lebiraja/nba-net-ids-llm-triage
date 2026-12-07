"""Minimal HTTP target server inside the isolated lab network."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class VictimHandler(BaseHTTPRequestHandler):
    """Handle GET and POST /login requests without logging sensitive payloads."""

    def _drain_body(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            self.rfile.read(length)

    def _send(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._send(200, b"ok\n")

    def do_POST(self) -> None:  # noqa: N802
        self._drain_body()
        if self.path.split("?", 1)[0] == "/login":
            self._send(401, b"unauthorized\n")
            return
        self._send(200, b"ok\n")

    def log_message(self, format: str, *args: object) -> None:
        # Suppress request headers/URIs/payloads from logs.
        return


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8080), VictimHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
