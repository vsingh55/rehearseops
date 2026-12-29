"""Minimal zero-dependency Python HTTP API backed by PostgreSQL 16."""

from __future__ import annotations

import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_USER = "demo"
DB_NAME = "demo"


def _psql(sql: str) -> str:
    res = subprocess.run(
        [
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            DB_USER,
            "-d",
            DB_NAME,
            "-t",
            "-A",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "psql query failed")
    return res.stdout.strip()


class DemoHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        try:
            if self.path == "/health":
                _psql("SELECT 1;")
                self._send_json(200, {"status": "ok"})
            elif self.path == "/schema-version":
                ver = _psql("SELECT version FROM schema_version WHERE id = 1;")
                self._send_json(200, {"schema_version": ver})
            elif self.path.startswith("/items"):
                count = int(_psql("SELECT count(*) FROM items;"))
                sample = _psql(
                    "SELECT id || ':' || sku || ':' || title FROM items ORDER BY id LIMIT 3;"
                )
                self._send_json(
                    200,
                    {"count": count, "sample": [line for line in sample.splitlines() if line]},
                )
            else:
                self._send_json(404, {"error": "not found"})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 8000), DemoHandler)
    print("demo api listening on 127.0.0.1:8000", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
