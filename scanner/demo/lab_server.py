"""Local vulnerable-looking HTTP server for the AegisASM lab demo."""

from __future__ import annotations

import argparse
import http.server
import sys
import threading


class DemoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        body = (
            b"<!doctype html><html><head>"
            b"<title>Aegis Lab Demo</title>"
            b'<meta name="generator" content="WordPress 6.4.3">'
            b"</head><body>"
            b'<a href="/wp-content/">wp-content</a>'
            b"</body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/8.1.12")
        self.send_header("Set-Cookie", "PHPSESSID=demo; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AegisASM local demo server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    server = http.server.ThreadingHTTPServer((args.host, args.port), DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(f"demo server listening on http://{args.host}:{args.port}/", flush=True)
    try:
        thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
