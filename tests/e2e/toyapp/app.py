# SPDX-License-Identifier: Apache-2.0
"""Toy upstream app for local development and end-to-end tests.

Echoes what it received as JSON so tests can check what the proxy forwarded.
Standard library only. Not for production.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "merlon-toyapp/0"

    def _respond(self) -> None:
        length = min(int(self.headers.get("content-length") or 0), MAX_BODY)
        body = self.rfile.read(length) if length else b""
        if self.path == "/healthz":
            payload = {"ok": True}
        else:
            payload = {
                "app": "toyapp",
                "method": self.command,
                "path": self.path,
                "host": self.headers.get("host"),
                "bodyBytes": len(body),
            }
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _respond

    def log_message(self, format: str, *args: object) -> None:
        # Don't log request lines: they can carry query-string secrets.
        pass


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
