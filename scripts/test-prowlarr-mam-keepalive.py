#!/usr/bin/env python3
"""Behavior tests for ansible/roles/prowlarr_mam_keepalive/files/prowlarr-mam-keepalive.sh."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ansible/roles/prowlarr_mam_keepalive/files/prowlarr-mam-keepalive.sh"
API_KEY = "synthetic-prowlarr-api-key-0123456789abcdef"


class StubProwlarr:
    def __init__(self, indexers: list[dict], search_results: dict[str, list[dict]], *, redirect: bool = False) -> None:
        self.indexers = indexers
        self.search_results = search_results
        self.redirect = redirect
        self.requests: list[str] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parent.requests.append(self.path)
                if parent.redirect:
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/leak")
                    self.end_headers()
                    return
                if self.headers.get("X-Api-Key") != API_KEY:
                    self.send_response(401)
                    self.end_headers()
                    return
                if self.path == "/api/v1/indexer":
                    body = json.dumps(parent.indexers).encode()
                elif self.path.startswith("/api/v1/search?indexerIds="):
                    idx = self.path.split("indexerIds=", 1)[1].split("&", 1)[0]
                    body = json.dumps(parent.search_results.get(idx, [])).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class ProwlarrMamKeepaliveTest(unittest.TestCase):
    def _run(self, url: str, env_extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {"PATH": os.environ["PATH"], "PROWLARR_URL": url, **env_extra}
        return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=15)

    def test_refreshes_only_enabled_mam_via_search_not_test(self) -> None:
        stub = StubProwlarr(
            [
                {"id": 1, "implementation": "TorrentLeech", "enable": True},
                {"id": 7, "implementation": "MyAnonamouse", "enable": True},
                {"id": 9, "implementation": "MyAnonamouse", "enable": False},
            ],
            {"7": [{"title": "synthetic"}]},
        )
        self.addCleanup(stub.close)
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp)
            (cred_dir / "prowlarr_api_key").write_text(API_KEY + "\n", encoding="utf-8")
            result = self._run(stub.url, {"CREDENTIALS_DIRECTORY": str(cred_dir)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "prowlarr_mam_keepalive=ok indexers=1")
        self.assertEqual(stub.requests, ["/api/v1/indexer", "/api/v1/search?indexerIds=7&type=search&limit=1"])

    def test_skips_when_no_enabled_mam_indexer(self) -> None:
        stub = StubProwlarr([{"id": 9, "implementation": "MyAnonamouse", "enable": False}], {})
        self.addCleanup(stub.close)
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "key"
            key.write_text(API_KEY, encoding="utf-8")
            result = self._run(stub.url, {"PROWLARR_API_KEY_FILE": str(key)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("skipped", result.stdout)
        self.assertEqual(stub.requests, ["/api/v1/indexer"])

    def test_fails_closed_without_leaking_key_on_empty_auth_redirect_or_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "key"
            key.write_text(API_KEY, encoding="utf-8")
            link = Path(tmp) / "link"
            link.symlink_to(key)

            # Empty search result
            stub = StubProwlarr([{"id": 7, "implementation": "MyAnonamouse", "enable": True}], {"7": []})
            self.addCleanup(stub.close)
            res = self._run(stub.url, {"PROWLARR_API_KEY_FILE": str(key)})
            self.assertNotEqual(res.returncode, 0)
            self.assertNotIn(API_KEY, res.stdout + res.stderr)

            # Redirect refused
            redir = StubProwlarr([], {}, redirect=True)
            self.addCleanup(redir.close)
            res = self._run(redir.url, {"PROWLARR_API_KEY_FILE": str(key)})
            self.assertNotEqual(res.returncode, 0)
            self.assertNotIn(API_KEY, res.stdout + res.stderr)

            # Symlink refused before contacting server
            res = self._run(stub.url, {"PROWLARR_API_KEY_FILE": str(link)})
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("api_key_unavailable", res.stderr)


if __name__ == "__main__":
    unittest.main()
