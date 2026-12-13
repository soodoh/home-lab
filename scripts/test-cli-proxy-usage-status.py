#!/usr/bin/env python3
"""Unit tests for the CLIProxyAPI read-only usage-status sidecar."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "services/data/cli-proxy-api/usage-status/server.py"
spec = importlib.util.spec_from_file_location("usage_status_server", SERVER_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class FakeCliproxyClient:
    def __init__(self, creds, api_calls):
        self._creds = creds
        self._api_calls = api_calls

    def credentials(self):
        return self._creds

    def api_call(self, auth_index, method, url, header, data=None):
        return self._api_calls[(auth_index, url)]


class UsageStatusServerTests(unittest.TestCase):
    def test_build_snapshot_reports_anthropic(self) -> None:
        creds = [
            {"auth_index": "c1", "name": "c1.json", "provider": "claude", "sign_in": False},
        ]
        api_calls = {
            ("c1", mod.ANTHROPIC_USAGE_URL): (
                200,
                {
                    "five_hour": {"utilization": 42.5, "resets_at": "2026-12-11T05:00:00Z"},
                    "seven_day": {"utilization": 65.0, "resets_at": "2026-12-15T00:00:00Z"},
                },
            )
        }
        client = FakeCliproxyClient(creds, api_calls)
        snap = mod.build_snapshot(client, now_ms=1796925600000)
        self.assertEqual(snap["schema"], 1)
        self.assertEqual([p["id"] for p in snap["providers"]], ["anthropic"])
        anthropic = snap["providers"][0]
        self.assertEqual(anthropic["auth"], "ok")
        self.assertEqual(len(anthropic["accounts"][0]["windows"]), 2)
        self.assertEqual(anthropic["accounts"][0]["windows"][0]["usedPercent"], 42.5)
        self.assertEqual(anthropic["accounts"][0]["windows"][1]["usedPercent"], 65.0)

    def test_http_endpoint_requires_client_key_and_serves_snapshot(self) -> None:
        creds = [
            {"auth_index": "c1", "name": "c1.json", "provider": "claude", "sign_in": False},
        ]
        api_calls = {
            ("c1", mod.ANTHROPIC_USAGE_URL): (
                200,
                {"five_hour": {"utilization": 12.0, "resets_at": "2026-12-11T05:00:00Z"}},
            )
        }
        cache = mod.SnapshotCache(FakeCliproxyClient(creds, api_calls), ttl_seconds=60.0)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(cache, ["secret-t3code-key"]))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Unauthenticated -> 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/provider-status", timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # Healthz -> 200 without auth
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            # Authenticated -> 200 snapshot
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/provider-status",
                headers={"Authorization": "Bearer secret-t3code-key"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["schema"], 1)
                self.assertEqual(body["providers"][0]["id"], "anthropic")
                self.assertEqual(body["providers"][0]["accounts"][0]["windows"][0]["usedPercent"], 12.0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
