#!/usr/bin/env python3
"""Behavior checks for the Prowlarr MyAnonamouse session keepalive helper."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "ansible/roles/prowlarr_mam_keepalive/files/prowlarr-mam-keepalive.sh"


class StubProwlarr:
    def __init__(
        self,
        *,
        indexers,
        search_results=None,
        search_results_by_id=None,
        search_status=200,
        transient_statuses=(),
        expected_key="synthetic-key",
        redirect_to=None,
        drop_connection=False,
        oversized_indexer_body=False,
        empty_indexer_body=False,
    ):
        self.indexers = indexers
        self.search_results = [{"title": "sample"}] if search_results is None else search_results
        self.search_results_by_id = dict(search_results_by_id or {})
        self.search_status = search_status
        self.transient_statuses = list(transient_statuses)
        self.expected_key = expected_key
        self.redirect_to = redirect_to
        self.drop_connection = drop_connection
        self.oversized_indexer_body = oversized_indexer_body
        self.empty_indexer_body = empty_indexer_body
        self.requests = []

    def __enter__(self):
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                stub.requests.append((self.path, self.headers.get("X-Api-Key")))
                if stub.drop_connection:
                    self.close_connection = True
                    return
                if stub.redirect_to is not None:
                    self.send_response(302)
                    self.send_header("Location", stub.redirect_to)
                    self.end_headers()
                    return
                if self.headers.get("X-Api-Key") != stub.expected_key:
                    self.send_response(401)
                    self.end_headers()
                    return
                if stub.transient_statuses:
                    status = stub.transient_statuses.pop(0)
                    if status is None:
                        self.close_connection = True
                        return
                    self.send_response(status)
                    self.end_headers()
                    return
                if self.path == "/api/v1/indexer":
                    if stub.empty_indexer_body:
                        body = b""
                    elif stub.oversized_indexer_body:
                        body = b"[" + (b" " * (2 * 1024 * 1024)) + b"]"
                    else:
                        body = json.dumps(stub.indexers).encode()
                    self.send_response(200)
                elif self.path.startswith("/api/v1/search?"):
                    results = stub.search_results
                    for indexer_id, custom in stub.search_results_by_id.items():
                        if f"indexerIds={indexer_id}&" in self.path:
                            results = custom
                            break
                    body = json.dumps(results).encode()
                    self.send_response(stub.search_status)
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.url = f"http://{host}:{port}"
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


class ProwlarrMamKeepaliveTest(unittest.TestCase):
    def run_helper(
        self,
        url: str,
        key_path: Path | None = None,
        *,
        credentials_dir: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ):
        env = {k: v for k, v in os.environ.items() if k not in {"PROWLARR_API_KEY_FILE", "CREDENTIALS_DIRECTORY"}}
        env["PROWLARR_URL"] = url
        if key_path is not None:
            env["PROWLARR_API_KEY_FILE"] = str(key_path)
        if credentials_dir is not None:
            env["CREDENTIALS_DIRECTORY"] = str(credentials_dir)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(HELPER)],
            check=False,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_refreshes_enabled_myanonamouse_via_search_not_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("synthetic-key\n", encoding="utf-8")
            indexers = [
                {"id": 5, "implementation": "IPTorrents", "enable": True},
                {"id": 8, "implementation": "MyAnonamouse", "enable": True},
                {"id": 9, "implementation": "MyAnonamouse", "enable": False},
            ]
            with StubProwlarr(indexers=indexers) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), "prowlarr_mam_keepalive=ok indexers=1")
                self.assertNotIn("synthetic-key", res.stdout + res.stderr)
                self.assertEqual(
                    [path for path, _ in stub.requests],
                    ["/api/v1/indexer", "/api/v1/search?indexerIds=8&type=search&limit=1"],
                )

    def test_skips_when_no_enabled_myanonamouse_indexer(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("synthetic-key", encoding="utf-8")
            with StubProwlarr(indexers=[{"id": 8, "implementation": "MyAnonamouse", "enable": False}]) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("skipped", res.stdout)
                self.assertEqual([path for path, _ in stub.requests], ["/api/v1/indexer"])

    def test_fails_on_empty_search_or_auth_error_without_leaking_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("synthetic-secret-value", encoding="utf-8")
            indexers = [{"id": 8, "implementation": "MyAnonamouse", "enable": True}]
            with StubProwlarr(indexers=indexers, search_results=[], expected_key="synthetic-secret-value") as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertIn("empty_search_result", res.stderr)
                self.assertNotIn("synthetic-secret-value", res.stdout + res.stderr)

            with StubProwlarr(indexers=indexers, search_status=403, expected_key="synthetic-secret-value") as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertIn("http_403 indexer=8", res.stderr)
                self.assertNotIn("synthetic-secret-value", res.stdout + res.stderr)

    def test_refuses_missing_or_symlink_api_key_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real"
            target.write_text("synthetic-key", encoding="utf-8")
            link = Path(tmp) / "link"
            link.symlink_to(target)
            for candidate in (Path(tmp) / "missing", link):
                res = self.run_helper("http://127.0.0.1:1", candidate)
                self.assertEqual(res.returncode, 1)
                self.assertIn("api_key_unavailable", res.stderr)

    def test_refuses_redirects_without_forwarding_api_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("synthetic-secret-value", encoding="utf-8")
            with StubProwlarr(indexers=[]) as target, StubProwlarr(
                indexers=[], redirect_to=f"{target.url}/stolen"
            ) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=http_302")
                self.assertEqual(target.requests, [])
                self.assertNotIn("synthetic-secret-value", res.stdout + res.stderr)

    def test_refuses_non_http_url_non_utf8_key_oversized_body_and_dropped_connection(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_bytes(b"\xff\xfeinvalid-secret")
            res = self.run_helper("http://127.0.0.1:1", key_file)
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=api_key_invalid")
            self.assertNotIn("invalid-secret", res.stdout + res.stderr)

            key_file.write_text("synthetic-key", encoding="utf-8")
            for bad_url in ("file:///etc/passwd", "https://prowlarr.ts.diloreto.com bad"):
                res = self.run_helper(bad_url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=invalid_url")

            with StubProwlarr(indexers=[], drop_connection=True) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=transport_error")
                self.assertNotIn("Traceback", res.stderr)

            with StubProwlarr(indexers=[], oversized_indexer_body=True) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=response_too_large")

    def test_reads_systemd_load_credential_and_ignores_proxy_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir(mode=0o700)
            (cred_dir / "prowlarr_api_key").write_text("synthetic-cred-key\n", encoding="utf-8")
            indexers = [{"id": 8, "implementation": "MyAnonamouse", "enable": True}]
            with StubProwlarr(indexers=[]) as decoy_proxy, StubProwlarr(
                indexers=indexers, expected_key="synthetic-cred-key"
            ) as stub:
                res = self.run_helper(
                    stub.url,
                    credentials_dir=cred_dir,
                    extra_env={"HTTP_PROXY": decoy_proxy.url, "http_proxy": decoy_proxy.url},
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), "prowlarr_mam_keepalive=ok indexers=1")
                self.assertEqual(decoy_proxy.requests, [])
                self.assertNotIn("synthetic-cred-key", res.stdout + res.stderr)

    def test_retries_transient_503_and_drop_but_continues_across_multiple_indexers(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "api-key"
            key_file.write_text("synthetic-key", encoding="utf-8")
            indexers = [
                {"id": 8, "implementation": "MyAnonamouse", "enable": True},
                {"id": 11, "implementation": "MyAnonamouse", "enable": True},
            ]
            with StubProwlarr(
                indexers=indexers,
                transient_statuses=[503, None],
                search_results_by_id={8: [], 11: [{"title": "ok"}]},
            ) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(
                    res.stderr.strip(),
                    "prowlarr_mam_keepalive=failed reason=empty_search_result indexer=8",
                )
                paths = [path for path, _ in stub.requests]
                self.assertEqual(paths.count("/api/v1/indexer"), 3)
                self.assertIn("/api/v1/search?indexerIds=8&type=search&limit=1", paths)
                self.assertIn("/api/v1/search?indexerIds=11&type=search&limit=1", paths)

            with StubProwlarr(
                indexers=indexers,
                search_results_by_id={8: [], 11: []},
            ) as stub:
                res = self.run_helper(stub.url, key_file)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(
                    res.stderr.strip(),
                    "prowlarr_mam_keepalive=failed reason=empty_search_result indexer=8; empty_search_result indexer=11",
                )

    def test_refuses_directory_fifo_nul_key_and_enforces_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "not-a-file"
            directory.mkdir()
            fifo = Path(tmp) / "pipe"
            os.mkfifo(fifo)
            for candidate in (directory, fifo):
                res = self.run_helper("http://127.0.0.1:1", candidate)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=api_key_unavailable")

            nul_key = Path(tmp) / "nul-key"
            nul_key.write_bytes(b"synthetic\x00key")
            res = self.run_helper("http://127.0.0.1:1", nul_key)
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=api_key_invalid")

            valid_key = Path(tmp) / "valid-key"
            valid_key.write_text("synthetic-key", encoding="utf-8")
            with StubProwlarr(indexers=[], transient_statuses=[503, 503]) as stub:
                res = self.run_helper(stub.url, valid_key, extra_env={"PROWLARR_TOTAL_DEADLINE": "1"})
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=deadline_exceeded")
                self.assertEqual(len(stub.requests), 1)

            bad_ids = [
                {"id": -5, "implementation": "MyAnonamouse", "enable": True},
                {"id": 0, "implementation": "MyAnonamouse", "enable": True},
                {"id": 1e20, "implementation": "MyAnonamouse", "enable": True},
            ]
            with StubProwlarr(indexers=bad_ids) as stub:
                res = self.run_helper(stub.url, valid_key)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), "prowlarr_mam_keepalive=skipped reason=no_enabled_indexer")
                self.assertEqual([path for path, _ in stub.requests], ["/api/v1/indexer"])

            with StubProwlarr(indexers=None) as stub:
                res = self.run_helper(stub.url, valid_key)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=invalid_indexer_list")

            with StubProwlarr(indexers=[], empty_indexer_body=True) as stub:
                res = self.run_helper(stub.url, valid_key)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(res.stderr.strip(), "prowlarr_mam_keepalive=failed reason=invalid_json")


if __name__ == "__main__":
    unittest.main()
