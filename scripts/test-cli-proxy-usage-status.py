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
        self.credentials_calls = 0
        self.api_call_count = 0

    def credentials(self):
        self.credentials_calls += 1
        return self._creds

    def api_call(self, auth_index, method, url, header, data=None):
        self.api_call_count += 1
        return self._api_calls[(auth_index, url)]


class UsageStatusServerTests(unittest.TestCase):
    def test_build_snapshot_reports_anthropic(self) -> None:
        creds = [
            {"auth_index": "c1", "name": "c1.json", "provider": "claude", "email": "u@example.com", "sign_in": False},
            {"auth_index": "x1", "name": "x1.json", "provider": "codex", "sign_in": False},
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
        state = mod.build_state(client, now_ms=1796925600000)
        snap = state.snapshot
        self.assertEqual(snap["schema"], 1)
        self.assertEqual([p["id"] for p in snap["providers"]], ["anthropic"])
        anthropic = snap["providers"][0]
        self.assertEqual(anthropic["auth"], "ok")
        self.assertEqual(len(anthropic["accounts"][0]["windows"]), 2)
        self.assertEqual(anthropic["accounts"][0]["windows"][0]["usedPercent"], 42.5)
        self.assertEqual(anthropic["accounts"][0]["windows"][1]["usedPercent"], 65.0)
        self.assertEqual(
            state.auth_files,
            [
                {
                    "id": "c1.json",
                    "auth_index": "c1",
                    "provider": "claude",
                    "disabled": False,
                    "email": "u@example.com",
                }
            ],
        )

    def test_grants_are_read_hourly_and_outlive_a_failed_read(self) -> None:
        now = 1797000000000
        hour = 3600 * 1000
        creds = [
            {"auth_index": "c1", "name": "c1.json", "provider": "claude", "sign_in": False},
            {"auth_index": "c2", "name": "c2.json", "provider": "claude", "sign_in": True},
        ]
        grant = {
            "id": "launch-20261201",
            "resets_total": 1,
            "resets_left": 1,
            "ends_at": "2026-12-12T01:00:00.000000+00:00",
            "clears": ["five_hour", "seven_day"],
            "paused": False,
            "usable_now": True,
            "use_requires_limit": False,
        }
        block = {
            "eligible": True,
            "grants": [
                grant,
                {**grant, "id": "give-back", "ends_at": None, "gives_back_weekly": True, "paused": True},
                {**grant, "id": "spent", "resets_left": 0},
            ],
            "next_grant_id": "launch-20261201",
            "cooldown_until": None,
        }
        key = ("c1", "https://api.anthropic.com/api/oauth/usage?cedar_ember=1&skip_spend=1")
        api_calls = {
            key: (200, {"cedar_ember": block}),
            ("c1", mod.ANTHROPIC_USAGE_URL): (200, {"seven_day": {"utilization": 65.0}}),
        }
        client = FakeCliproxyClient(creds, api_calls)
        grants = mod.GrantsReader(client)

        def resets(at: int):
            accounts = mod.build_state(client, now_ms=at, grants=grants).snapshot["providers"][0]["accounts"]
            self.assertNotIn("resets", accounts[1])
            return accounts[0].get("resets")

        self.assertIsNone(resets(now))
        grants.refresh(now)
        first = resets(now)
        expires_at = mod._iso_to_epoch_ms(grant["ends_at"])
        self.assertGreater(expires_at, now + hour)
        self.assertEqual(first["nextGrantId"], "launch-20261201")
        self.assertEqual(
            first["items"],
            [
                {
                    "id": "launch-20261201",
                    "count": 1,
                    "usable": True,
                    "paused": False,
                    "givesBackWeekly": False,
                    "expiresAt": expires_at,
                    "clears": ["five_hour", "seven_day"],
                    "requiresLimit": False,
                },
                {
                    "id": "give-back",
                    "count": 1,
                    "usable": False,
                    "paused": True,
                    "givesBackWeekly": True,
                    "clears": ["five_hour", "seven_day"],
                    "requiresLimit": False,
                },
            ],
        )

        # A failed read keeps the last answer with its age, and is retried after 15 minutes.
        api_calls[key] = (429, {})
        grants.refresh(now + hour - 1)
        self.assertNotIn("problem", resets(now + hour - 1))
        grants.refresh(now + hour)
        failed = resets(now + hour)
        self.assertEqual(failed, {**first, "attemptedAt": now + hour, "problem": "HTTP 429"})
        api_calls[key] = (200, {"cedar_ember": {**block, "grants": []}})
        retry = now + hour + 15 * 60 * 1000
        grants.refresh(retry - 1)
        self.assertEqual(resets(retry - 1)["observedAt"], now)

        # A reset that expired since the read is no longer offered.
        self.assertEqual([item["id"] for item in resets(expires_at)["items"]], ["give-back"])

        grants.refresh(retry)
        self.assertEqual(
            resets(retry),
            {
                "items": [],
                "nextGrantId": "launch-20261201",
                "observedAt": retry,
                "attemptedAt": retry,
            },
        )

    def test_a_refused_usage_read_keeps_recent_usage_for_a_while(self) -> None:
        creds = [{"auth_index": "c1", "name": "c1.json", "provider": "claude", "sign_in": False}]
        key = ("c1", mod.ANTHROPIC_USAGE_URL)
        api_calls = {key: (200, {"seven_day": {"utilization": 65.0}})}
        client = FakeCliproxyClient(creds, api_calls)
        minute = 60 * 1000
        now = 1797000000000
        good = mod.build_state(client, now_ms=now)

        api_calls[key] = (429, {"error": "rate_limited"})
        state = good
        for at in (now + 5 * minute, now + 30 * minute):
            state = mod.build_state(client, now_ms=at, previous=state)
            account = state.snapshot["providers"][0]["accounts"][0]
            self.assertEqual(account["windows"][0]["usedPercent"], 65.0)
            self.assertEqual(account["observedAt"], now)
            self.assertEqual(account["problem"], "HTTP 429")
            self.assertEqual(state.usage_responses["c1"], good.usage_responses["c1"])

        state = mod.build_state(client, now_ms=now + 31 * minute, previous=state)
        self.assertEqual(state.snapshot["providers"][0]["accounts"][0]["windows"], [])
        self.assertEqual(state.usage_responses["c1"][0], 429)

        # A sign-in problem is not hidden behind old numbers.
        api_calls[key] = (401, {})
        state = mod.build_state(client, now_ms=now + minute, previous=good)
        self.assertEqual(state.snapshot["providers"][0]["auth"], "reauth_required")
        self.assertEqual(state.snapshot["providers"][0]["accounts"][0]["windows"], [])

    def test_unreadable_grants_are_not_reported_as_none_banked(self) -> None:
        for body in (
            {"cedar_ember": {"eligible": False, "ineligible_reason": "surface", "grants": []}},
            {"cedar_ember": {"eligible": True, "grants": [{"id": "g"}]}},
            {"cedar_ember": {"eligible": True}},
            {"cedar_ember": {}},
            {"cedar_ember": {"eligible": None}},
            {"raw": "<html>gateway error</html>"},
        ):
            with self.subTest(body=body), self.assertRaises(ValueError):
                mod.parse_anthropic_grants(body)
        self.assertEqual(mod.parse_anthropic_grants({"cedar_ember": None}), {"items": []})
        for block, reason in (({"ineligible_reason": "plan"}, "plan"), ({}, "unknown")):
            with self.subTest(block=block):
                self.assertEqual(
                    mod.parse_anthropic_grants({"cedar_ember": {"eligible": False, **block}}),
                    {"items": [], "ineligibleReason": reason},
                )

    def test_http_endpoint_requires_client_key_and_serves_snapshot(self) -> None:
        creds = [
            {"auth_index": "c1", "name": "c1.json", "provider": "claude", "email": "u@example.com", "sign_in": False},
            {"auth_index": "c2", "name": "c2.json", "provider": "claude", "sign_in": True},
            {"auth_index": "x1", "name": "x1.json", "provider": "codex", "sign_in": False},
        ]
        api_calls = {
            ("c1", mod.ANTHROPIC_USAGE_URL): (
                200,
                {"five_hour": {"utilization": 12.0, "resets_at": "2026-12-11T05:00:00Z"}},
            )
        }
        client = FakeCliproxyClient(creds, api_calls)
        cache = mod.SnapshotCache(client, ttl_seconds=60.0)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(cache, ["secret-t3code-key"]))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # Unauthenticated -> 401
            for path in ("/v1/provider-status", "/v0/management/auth-files"):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

            unauth_post = urllib.request.Request(
                f"http://127.0.0.1:{port}/v0/management/api-call",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(unauth_post, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            # Healthz -> 200 without auth
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            auth_headers = {"Authorization": "Bearer secret-t3code-key"}

            # Authenticated -> 200 snapshot
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/provider-status",
                headers=auth_headers,
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["schema"], 1)
                self.assertEqual(body["providers"][0]["id"], "anthropic")
                self.assertEqual(body["providers"][0]["accounts"][0]["windows"][0]["usedPercent"], 12.0)

            # T3 Code cliproxy auth-files -> only Claude accounts, credential-free
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v0/management/auth-files",
                headers=auth_headers,
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(
                    body,
                    {
                        "files": [
                            {
                                "id": "c1.json",
                                "auth_index": "c1",
                                "provider": "claude",
                                "disabled": False,
                                "email": "u@example.com",
                            },
                            {
                                "id": "c2.json",
                                "auth_index": "c2",
                                "provider": "claude",
                                "disabled": False,
                            },
                        ]
                    },
                )

            # T3 Code cliproxy api-call -> allowlisted Claude usage works from cache
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v0/management/api-call",
                data=json.dumps(
                    {
                        "auth_index": "c1",
                        "method": "GET",
                        "url": mod.ANTHROPIC_USAGE_URL,
                        "header": {"Authorization": "Bearer $TOKEN$"},
                    }
                ).encode("utf-8"),
                headers={**auth_headers, "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["status_code"], 200)
                usage = json.loads(body["body"])
                self.assertEqual(usage["five_hour"]["utilization"], 12.0)

            # Reauth-required Claude account returns upstream 401
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v0/management/api-call",
                data=json.dumps(
                    {
                        "auth_index": "c2",
                        "method": "GET",
                        "url": mod.ANTHROPIC_USAGE_URL,
                    }
                ).encode("utf-8"),
                headers={**auth_headers, "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["status_code"], 401)

            # Disallowed URL, method, or non-Claude auth_index -> 403
            forbidden_payloads = [
                {"auth_index": "c1", "method": "POST", "url": mod.ANTHROPIC_USAGE_URL},
                {"auth_index": "c1", "method": "GET", "url": "https://api.anthropic.com/v1/messages"},
                {"auth_index": "x1", "method": "GET", "url": mod.ANTHROPIC_USAGE_URL},
                {"auth_index": "unknown", "method": "GET", "url": mod.ANTHROPIC_USAGE_URL},
            ]
            for payload in forbidden_payloads:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v0/management/api-call",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={**auth_headers, "Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

            # All three read surfaces shared one upstream refresh.
            self.assertEqual(client.credentials_calls, 1)
            self.assertEqual(client.api_call_count, 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
