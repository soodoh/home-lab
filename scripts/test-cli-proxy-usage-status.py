#!/usr/bin/env python3
"""Unit tests for the CLIProxyAPI usage-status sidecar."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.request
from datetime import UTC, datetime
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


class SpendFixture:
    """One Claude account with two copies of a full reset that expires in 5 days."""

    def __enter__(self):
        self.now = 1797000000000
        self.week = 0
        self.week_key = "seven_day"
        self.week_end = self.now + 3 * 24 * 3600 * 1000
        self.usage_status = 200
        self.profile_status = 200
        self.answer = (200, {"result": "reset"})
        self.sent = []
        self.resumed = []
        self.grant = {
            "id": "g1",
            "count": 2,
            "usable": True,
            "paused": False,
            "givesBackWeekly": False,
            "clears": ["five_hour", "seven_day"],
            "expiresAt": self.now + 5 * 24 * 3600 * 1000,
        }
        self.resets = {"items": [self.grant], "nextGrantId": "g1", "observedAt": self.now, "attemptedAt": self.now}
        self._dir = tempfile.TemporaryDirectory()
        self.restart()
        self.grants._resets["c1"] = self.resets
        self.printed = unittest.mock.patch("builtins.print")
        self.printed.start()
        return self

    def __exit__(self, *_):
        self.printed.stop()
        self._dir.cleanup()

    def restart(self):
        store = mod.StateStore(f"{self._dir.name}/state.json")
        self.grants = mod.GrantsReader(self, store=store)
        self.cache = mod.SnapshotCache(self, grants=self.grants)
        self.spender = mod.ResetSpender(self, self.grants, self.cache, store=store, enabled=True)

    def advance(self, minutes):
        self.now += minutes * 60 * 1000
        self.cache._fetched_monotonic = float("-inf")

    def tick(self):
        self.spender.tick(self.now)

    grants_left = 2
    accounts = ["c1"]

    def credentials(self):
        return [{"auth_index": a, "name": a, "provider": "claude", "sign_in": False} for a in self.accounts]

    def resume_routing(self, auth_index):
        self.resumed.append(auth_index)

    def api_call(self, auth_index, method, url, header, data=None):
        if url == mod.ANTHROPIC_USAGE_URL:
            end = datetime.fromtimestamp(self.week_end / 1000, UTC).isoformat()
            return self.usage_status, {self.week_key: {"utilization": self.week, "resets_at": end}}
        if url == mod.ANTHROPIC_GRANTS_URL:
            grant = {"id": "g1", "resets_left": self.grants_left, "clears": self.grant["clears"], "usable_now": True}
            grant["ends_at"] = self.grant["expiresAt"]
            return 200, {"cedar_ember": {"eligible": True, "grants": [grant], "next_grant_id": "g1"}}
        if url == mod.ANTHROPIC_PROFILE_URL:
            if auth_index == "broken":
                return 401, {}
            return self.profile_status, {"organization": {"uuid": "0B1F2A3C-0000-4000-8000-000000000001"}}
        assert method == "POST"
        assert url == "https://api.anthropic.com/api/organizations/0b1f2a3c-0000-4000-8000-000000000001/reset_rate_limits"
        self.sent.append(json.loads(data))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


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
                "spentAt": retry,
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

    def test_spends_an_expiring_reset_once_the_week_is_used_up(self) -> None:
        with SpendFixture() as f:
            f.week = 98
            f.tick()
            self.assertEqual(f.sent, [])
            f.week = 100
            f.advance(minutes=5)
            f.tick()
            self.assertEqual([sent["grant_id"] for sent in f.sent], ["g1"])
            self.assertEqual(f.resumed, ["c1"])
            self.assertEqual([i["count"] for i in f.grants.get("c1", f.now)["items"]], [1])
            # Usage that still reads full must not spend the second banked reset.
            f.advance(minutes=30)
            f.tick()
            self.assertEqual(len(f.sent), 1)
            f.advance(minutes=31)
            f.week = 3
            f.tick()
            self.assertEqual(len(f.sent), 1)

    def test_does_not_spend_a_reset_that_is_not_needed_or_not_full(self) -> None:
        hour = 3600 * 1000
        cases = {
            "disabled": lambda f: setattr(f.spender, "enabled", False),
            "expires later": lambda f: f.grant.update(expiresAt=f.now + 8 * 24 * hour),
            "no expiry": lambda f: f.grant.pop("expiresAt"),
            "give-back": lambda f: f.grant.update(givesBackWeekly=True),
            "session only": lambda f: f.grant.update(clears=["five_hour"]),
            "paused": lambda f: f.grant.update(paused=True),
            "another reset is next": lambda f: f.resets.update(nextGrantId="g0"),
            "cooling down": lambda f: f.resets.update(cooldownUntil=f.now + hour),
            "week ends soon": lambda f: setattr(f, "week_end", f.now + 11 * hour),
            "usage unreadable": lambda f: setattr(f, "usage_status", 429),
            "only a model's week is full": lambda f: setattr(f, "week_key", "seven_day_opus"),
        }
        for name, change in cases.items():
            with self.subTest(name), SpendFixture() as f:
                f.week = 100
                change(f)
                f.tick()
                self.assertEqual(f.sent, [])
        # The reset is lost before the week ends, so waiting for the week gains nothing.
        with SpendFixture() as f:
            f.week = 100
            f.week_end = f.now + 11 * hour
            f.grant.update(expiresAt=f.now + 10 * hour)
            f.tick()
            self.assertEqual(len(f.sent), 1)

    def test_usage_is_confirmed_by_a_fresh_read_before_spending(self) -> None:
        for hours_left in (5 * 24, 5):
            with self.subTest(hours_left=hours_left), SpendFixture() as f:
                f.now = f.grant["expiresAt"] - hours_left * 3600 * 1000
                f.week = 100
                f.cache.get_state()
                f.week = 0  # Reset by hand since the cached read.
                f.cache._fetched_monotonic -= 60
                f.tick()
                self.assertEqual(f.sent, [])

    def test_a_request_that_was_never_sent_is_not_left_open(self) -> None:
        def unsaved(f) -> None:
            f.spender.store.save = unittest.mock.Mock(side_effect=OSError("disk full"))

        for name, breaks in {
            "profile": lambda f: setattr(f, "profile_status", 429),
            "disk": unsaved,
        }.items():
            with self.subTest(name), SpendFixture() as f:
                f.week = 100
                breaks(f)
                f.tick()
                self.assertEqual(f.sent, [])
                f.profile_status = 200
                f.spender.store.save = lambda: None
                f.week = 0
                f.advance(minutes=20)
                f.tick()
                self.assertEqual(f.sent, [])

    def test_a_request_that_cliproxyapi_never_took_is_decided_again(self) -> None:
        with SpendFixture() as f:
            f.week = 100
            f.answer = urllib.error.URLError(ConnectionRefusedError())
            f.tick()
            self.assertEqual(len(f.sent), 1)  # Handed to the client, which could not connect.
            f.week = 1
            f.advance(minutes=60)
            f.tick()
            self.assertEqual(len(f.sent), 1)

    def test_one_broken_account_does_not_hold_up_another(self) -> None:
        with SpendFixture() as f:
            f.week = 100
            f.accounts = ["broken", "c1"]
            f.grants._resets["broken"] = {**f.resets, "items": [dict(f.grant)]}
            f.tick()
            self.assertEqual(len(f.sent), 1)
            self.assertEqual(f.resumed, ["c1"])

    def test_a_refused_spend_keeps_the_last_usage(self) -> None:
        with SpendFixture() as f:
            f.week = 100
            f.answer = (403, {})
            f.tick()
            f.usage_status = 429
            f.advance(minutes=5)
            account = f.cache.get()["providers"][0]["accounts"][0]
            self.assertEqual(account["windows"][0]["usedPercent"], 100)

    def test_a_reset_spent_elsewhere_pauses_spending_while_usage_lags(self) -> None:
        with SpendFixture() as f:
            f.week = 100
            f.grants_left = 1  # One of two, spent by hand.
            f.now += 3600 * 1000
            f.grants.refresh(f.now)
            f.tick()
            self.assertEqual(f.sent, [])
            f.advance(minutes=60)
            f.tick()
            self.assertEqual(len(f.sent), 1)

    def test_an_open_spend_that_expires_still_pauses_spending(self) -> None:
        with SpendFixture() as f:
            f.week = 100
            f.answer = (200, {"result": "reset_unconfirmed"})
            f.now = f.grant["expiresAt"] - 60 * 1000
            f.week_end = f.now + 3 * 24 * 3600 * 1000
            f.tick()
            later = {**f.grant, "id": "g2", "expiresAt": f.now + 5 * 24 * 3600 * 1000}
            f.resets.update(items=[later], nextGrantId="g2")
            f.advance(minutes=3)
            f.tick()
            f.advance(minutes=1)
            f.tick()
            self.assertEqual(len(f.sent), 1)
            f.advance(minutes=60)
            f.tick()
            self.assertEqual([sent["grant_id"] for sent in f.sent], ["g1", "g2"])

    def test_spends_before_expiry_even_with_usage_left_or_unreadable(self) -> None:
        for week, usage_status, sends in ((20, 200, 1), (0, 200, 0), (20, 429, 1)):
            with self.subTest(week=week, usage_status=usage_status), SpendFixture() as f:
                f.week = week
                f.usage_status = usage_status
                f.now = f.grant["expiresAt"] - 6 * 3600 * 1000 - 1
                f.tick()
                self.assertEqual(f.sent, [])
                f.advance(minutes=1)
                f.tick()
                self.assertEqual(len(f.sent), sends)

    def test_an_open_spend_repeats_the_same_request_even_after_a_restart(self) -> None:
        with SpendFixture() as f:
            f.week = 100
            answers = (
                TimeoutError("timed out"),
                (503, {}),
                (200, {"result": "reset_unconfirmed"}),
                (200, {}),
                (200, {"raw": "<html>"}),
                (200, {"result": "something_new"}),
                # These say nothing about the earlier attempts, which may have worked.
                (401, {}),
                (200, {"result": "cooldown"}),
            )
            for answer in answers:
                f.answer = answer
                f.tick()
                f.restart()
                f.advance(minutes=3)
                f.week = 0  # The reset may have worked; the request is still settled first.
            f.answer = (200, {"result": "already_used"})
            f.tick()
            self.assertEqual(len(f.sent), len(answers) + 1)
            self.assertEqual(len({sent["request_id"] for sent in f.sent}), 1)
            f.restart()
            f.week = 100
            f.advance(minutes=30)
            f.tick()
            self.assertEqual(len(f.sent), len(answers) + 1)

    def test_a_refusal_is_retried_later_as_a_new_request(self) -> None:
        for answer in ((403, {"error": "scope requirement"}), (200, {"result": "unavailable", "reason": "paused"})):
            with self.subTest(answer=answer), SpendFixture() as f:
                f.week = 100
                f.answer = answer
                f.tick()
                f.advance(minutes=14)
                f.tick()
                self.assertEqual(len(f.sent), 1)
                f.advance(minutes=1)
                f.tick()
                self.assertEqual(len({sent["request_id"] for sent in f.sent}), 2)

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
