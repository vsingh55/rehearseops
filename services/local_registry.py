#!/usr/bin/env python3
"""Minimal read-only OCI v2 registry serving OCI layout directories on 127.0.0.1.

Usage:
  python3 local_registry.py --root /var/lib/virtax/local-registry --port 5000

Expected layout under --root:
  <root>/<image_name>/index.json
  <root>/<image_name>/blobs/sha256/<hex>
"""

from __future__ import annotations

import argparse
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def _load_manifest(root: Path, name: str, ref: str) -> tuple[bytes, str, str] | None:
    repo = (root / name).resolve()
    if repo.parent != root.resolve() or not repo.is_dir():
        return None
    blobs = repo / "blobs" / "sha256"

    if ref.startswith("sha256:"):
        hex_part = ref.split(":", 1)[1]
        if not all(c in "0123456789abcdef" for c in hex_part):
            return None
        blob = blobs / hex_part
        if not blob.is_file():
            return None
        data = blob.read_bytes()
        parsed: dict[str, Any] = json.loads(data.decode("utf-8"))
        media_type = str(parsed.get("mediaType") or "application/vnd.oci.image.manifest.v1+json")
        return data, media_type, ref

    index_file = repo / "index.json"
    if not index_file.is_file():
        return None
    index_data = json.loads(index_file.read_text(encoding="utf-8"))
    for desc in index_data.get("manifests", []):
        ann = desc.get("annotations") or {}
        tag = ann.get("org.opencontainers.image.ref.name") or ""
        if (
            tag == ref
            or tag.endswith(f":{ref}")
            or (len(index_data.get("manifests", [])) == 1 and ref == "latest")
        ):
            digest = str(desc.get("digest", ""))
            if not digest.startswith("sha256:"):
                continue
            hex_part = digest.split(":", 1)[1]
            blob = blobs / hex_part
            if blob.is_file():
                data = blob.read_bytes()
                media_type = str(
                    desc.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"
                )
                return data, media_type, digest
    return None


def _make_handler(root: Path) -> type[BaseHTTPRequestHandler]:
    class RegistryHandler(BaseHTTPRequestHandler):
        def _common_headers(self) -> None:
            self.send_header("Docker-Distribution-API-Version", "registry/2.0")

        def _handle(self, head_only: bool) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/v2", "/v2/"):
                body = b"{}"
                self.send_response(200)
                self._common_headers()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "v2" and parts[2] == "manifests":
                found = _load_manifest(root, parts[1], parts[3])
                if found is None:
                    self.send_response(404)
                    self._common_headers()
                    self.end_headers()
                    return
                data, media_type, digest = found
                self.send_response(200)
                self._common_headers()
                self.send_header("Content-Type", media_type)
                self.send_header("Docker-Content-Digest", digest)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(data)
                return

            if len(parts) == 4 and parts[0] == "v2" and parts[2] == "blobs":
                digest = parts[3]
                if not digest.startswith("sha256:"):
                    self.send_response(404)
                    self.end_headers()
                    return
                hex_part = digest.split(":", 1)[1]
                if not all(c in "0123456789abcdef" for c in hex_part):
                    self.send_response(404)
                    self.end_headers()
                    return
                blob = (root / parts[1] / "blobs" / "sha256" / hex_part).resolve()
                if blob.parent.parent.parent.parent != root.resolve() or not blob.is_file():
                    self.send_response(404)
                    self.end_headers()
                    return
                data = blob.read_bytes()
                actual = "sha256:" + hashlib.sha256(data).hexdigest()
                self.send_response(200)
                self._common_headers()
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Docker-Content-Digest", actual)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if not head_only:
                    self.wfile.write(data)
                return

            self.send_response(404)
            self._common_headers()
            self.end_headers()

        def do_GET(self) -> None:
            self._handle(head_only=False)

        def do_HEAD(self) -> None:
            self._handle(head_only=True)

        def log_message(self, format: str, *args: object) -> None:
            return

    return RegistryHandler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), _make_handler(args.root))
    print(f"local OCI registry serving {args.root} on http://{args.host}:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
