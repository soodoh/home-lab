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
    def __init__(self, creds, api_calls, spend):
        self._creds = creds
        self._api_calls = api_calls
        self._spend = spend

    def credentials(self):
        return self._creds

    def api_call(self, auth_index, method, url, header, data=None):
        return self._api_calls[(auth_index, url)]

    def spend_since(self, since_ms):
        return self._spend


class UsageStatusServerTests(unittest.TestCase):
    def test_budget_week_bounds_tuesday_los_angeles(self) -> None:
        # 2026-12-10T18:00:00Z is Thursday Dec 10 10:00 PST; week started Tuesday Dec 8 00:00 PST (08:00Z).
        now_ms = 1796925600000
        start_ms, end_ms = mod.budget_week_bounds(now_ms, "tuesday", "America/Los_Angeles")
        self.assertEqual(start_ms, 1796716800000)
        self.assertEqual(end_ms - start_ms, 7 * 86400 * 1000)

    def test_build_snapshot_reports_anthropic_and_antigravity_enterprise(self) -> None:
        creds = [
            {"auth_index": "c1", "name": "c1.json", "provider": "claude", "sign_in": False, "auth_mode": "", "project_id": ""},
            {"auth_index": "g1", "name": "g1.json", "provider": "antigravity", "sign_in": False, "auth_mode": "business_licensed_enterprise", "project_id": "proj-1"},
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
        client = FakeCliproxyClient(creds, api_calls, {"g1": 37.5})
        snap = mod.build_snapshot(client, now_ms=1796925600000, antigravity_weekly_usd=100.0)
        self.assertEqual(snap["schema"], 1)
        by_id = {p["id"]: p for p in snap["providers"]}
        self.assertEqual(by_id["anthropic"]["auth"], "ok")
        self.assertEqual(len(by_id["anthropic"]["accounts"][0]["windows"]), 2)
        self.assertEqual(by_id["anthropic"]["accounts"][0]["windows"][0]["usedPercent"], 42.5)
        self.assertEqual(by_id["antigravity"]["auth"], "ok")
        self.assertEqual(by_id["antigravity"]["accounts"][0]["balance"]["spentUsd"], 37.5)
        self.assertEqual(by_id["antigravity"]["accounts"][0]["balance"]["usd"], 62.5)

    def test_http_endpoint_requires_client_key_and_serves_snapshot(self) -> None:
        creds = [
            {"auth_index": "g1", "name": "g1.json", "provider": "antigravity", "sign_in": False, "auth_mode": "business_licensed_enterprise", "project_id": "p"},
        ]
        cache = mod.SnapshotCache(FakeCliproxyClient(creds, {}, {"g1": 12.0}), ttl_seconds=60.0)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(cache, ["secret-gha-key"]))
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
                headers={"Authorization": "Bearer secret-gha-key"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["schema"], 1)
                self.assertEqual(body["providers"][1]["accounts"][0]["balance"]["spentUsd"], 12.0)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
