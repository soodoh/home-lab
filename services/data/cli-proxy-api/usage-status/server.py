"""Provider usage status sidecar for self-hosted T3 Code workflows.

Queries CLIProxyAPI's management API server-side (holding MANAGEMENT_KEY in
memory only, never exposing it to callers) and serves credential-free usage
endpoints authenticated with ``T3CODE_CLI_PROXY_API_KEY`` over the internal
``cli-proxy-ingress`` bridge:

  - ``GET /v1/provider-status``: ai-usage-compatible JSON snapshot, plus each
    Claude account's banked limit resets under ``resets``.
  - ``GET /v0/management/auth-files`` and ``POST /v0/management/api-call``:
    strictly read-only, allowlisted T3 Code ``cliproxy`` usage-limit surface
    restricted to Claude accounts and Anthropic's OAuth usage endpoint.

No request can spend a limit reset. With ``RESET_SPEND_ENABLED=true`` the sidecar
itself spends a banked reset that would otherwise expire (see ``ResetSpender``).
"""

from __future__ import annotations

import hmac
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ANTHROPIC_USAGE_URL = "https://api.anthropic.com/api/oauth/usage"
ANTHROPIC_PROFILE_URL = "https://api.anthropic.com/api/oauth/profile"
ANTHROPIC_SPEND_URL = "https://api.anthropic.com/api/organizations/{}/reset_rate_limits"
# Read only: lists banked limit resets and never spends one.
ANTHROPIC_GRANTS_URL = f"{ANTHROPIC_USAGE_URL}?cedar_ember=1&skip_spend=1"
# Anthropic decides reset eligibility by client and version.
ANTHROPIC_USER_AGENT = "claude-cli/2.1.353 (external, cli)"
ANTHROPIC_HEADERS = {
    "Authorization": "Bearer $TOKEN$",
    "Accept": "application/json",
    "Content-Type": "application/json",
    "anthropic-beta": "oauth-2025-04-20",
    "User-Agent": ANTHROPIC_USER_AGENT,
}
GRANT_ID = re.compile(r"[a-z0-9_-]{1,40}")
MAX_API_CALL_BODY_BYTES = 65536
# Anthropic rate limits all usage reads of an account together, so refused reads are common.
MAX_KEPT_USAGE_AGE_MS = 30 * 60 * 1000
GRANTS_RETRY_MS = 15 * 60 * 1000

HOUR_MS = 3600 * 1000
# The T3 workflows lift their weekly limit for the same resets (`BANKED_RESET_HORIZON_MS`).
SPEND_HORIZON_MS = 7 * 24 * HOUR_MS
WEEK_END_MS = 12 * HOUR_MS
LAST_CHANCE_MS = 6 * HOUR_MS
FULL_PERCENT = 99.5
SPEND_RETRY_MS = 15 * 60 * 1000
UNSETTLED_RETRY_MS = 2 * 60 * 1000


def _read_secret(env_var: str, file_env_var: str) -> str:
    val = os.environ.get(env_var, "").strip()
    if val:
        return val
    path = os.environ.get(file_env_var, "").strip()
    if path:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    raise RuntimeError(f"Missing required secret: {env_var} or {file_env_var}")


def _iso_to_epoch_ms(value: Any) -> int | None:
    if isinstance(value, (int, float)):
        return int(value if value > 1e12 else value * 1000)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return int(datetime.fromisoformat(text).timestamp() * 1000)
    except ValueError:
        return None


def parse_anthropic_usage(body: Any) -> list[dict[str, Any]]:
    if not isinstance(body, dict):
        return []
    windows: list[dict[str, Any]] = []
    limits = body.get("limits")
    has_session = True
    if isinstance(limits, list):
        has_session = any(
            isinstance(entry, dict)
            and (entry.get("kind") == "session" or entry.get("group") == "session")
            for entry in limits
        )
    specs = (
        ("five_hour", "5-hour", "session", False, 5 * 3600),
        ("seven_day", "Weekly", "weekly", False, 7 * 86400),
        ("seven_day_sonnet", "Weekly Sonnet", "weekly", True, 7 * 86400),
        ("seven_day_opus", "Weekly Opus", "weekly", True, 7 * 86400),
    )
    for key, label, kind, scoped, secs in specs:
        if kind == "session" and not has_session:
            continue
        block = body.get(key)
        if not isinstance(block, dict):
            continue
        used = block.get("utilization")
        if not isinstance(used, (int, float)):
            continue
        entry: dict[str, Any] = {
            "id": key,
            "label": label,
            "kind": kind,
            "scoped": scoped,
            "usedPercent": max(0.0, min(100.0, float(used))),
            "windowSeconds": secs,
        }
        reset_at = _iso_to_epoch_ms(block.get("resets_at"))
        if reset_at is not None:
            entry["resetAt"] = reset_at
        windows.append(entry)

    if isinstance(limits, list):
        for item in limits:
            if not isinstance(item, dict) or item.get("kind") != "weekly_scoped":
                continue
            scope = item.get("scope") if isinstance(item.get("scope"), dict) else {}
            model = scope.get("model") if isinstance(scope.get("model"), dict) else {}
            name = model.get("display_name")
            used = item.get("percent")
            if not isinstance(name, str) or not name.strip() or not isinstance(used, (int, float)):
                continue
            label = f"Weekly {name.strip()}"
            if any(w["label"] == label for w in windows):
                continue
            entry = {
                "id": "weekly_" + "".join(c if c.isalnum() else "_" for c in name.lower()).strip("_"),
                "label": label,
                "kind": "weekly",
                "scoped": True,
                "usedPercent": max(0.0, min(100.0, float(used))),
                "windowSeconds": 7 * 86400,
            }
            reset_at = _iso_to_epoch_ms(item.get("resets_at"))
            if reset_at is not None:
                entry["resetAt"] = reset_at
            windows.append(entry)
    return windows


def parse_anthropic_grants(body: Any) -> dict[str, Any]:
    """Parse the ``cedar_ember`` block; raise ValueError when it does not say what is banked."""
    if not isinstance(body, dict) or "cedar_ember" not in body:
        raise ValueError("unexpected reset-grant response")
    block = body["cedar_ember"]
    if block is None:
        return {"items": []}
    if not isinstance(block, dict) or not isinstance(block.get("eligible"), bool):
        raise ValueError("unexpected reset-grant response")
    if not block["eligible"]:
        reason = str(block.get("ineligible_reason") or "unknown")[:80]
        # "surface" rejects this client's User-Agent; it says nothing about the account.
        if reason == "surface":
            raise ValueError("Anthropic did not recognize this client")
        # Nothing is spendable now, but callers can tell a refusal from an empty bank.
        return {"items": [], "ineligibleReason": reason}
    grants = block.get("grants")
    if not isinstance(grants, list):
        raise ValueError("unexpected reset-grant response")
    items: list[dict[str, Any]] = []
    for grant in grants:
        grant_id = grant.get("id") if isinstance(grant, dict) else None
        left = grant.get("resets_left") if isinstance(grant, dict) else None
        if not isinstance(grant_id, str) or not GRANT_ID.fullmatch(grant_id) or type(left) not in (int, float):
            raise ValueError("unexpected reset grant")
        if left < 1:
            continue
        item: dict[str, Any] = {
            "id": grant_id,
            "count": int(left),
            "usable": grant.get("usable_now") is True and grant.get("paused") is not True,
            "paused": grant.get("paused") is True,
            # Returns only the weekly usage spent on some models, not the whole week.
            "givesBackWeekly": grant.get("gives_back_weekly") is True,
        }
        expires_at = _iso_to_epoch_ms(grant.get("ends_at"))
        if expires_at is not None:
            item["expiresAt"] = expires_at
        if isinstance(grant.get("clears"), list):
            item["clears"] = [name for name in grant["clears"] if isinstance(name, str)]
        if isinstance(grant.get("type"), str):
            item["type"] = grant["type"]
        if isinstance(grant.get("use_requires_limit"), bool):
            item["requiresLimit"] = grant["use_requires_limit"]
        items.append(item)
    parsed: dict[str, Any] = {"items": items}
    if isinstance(block.get("next_grant_id"), str):
        parsed["nextGrantId"] = block["next_grant_id"]
    cooldown_until = _iso_to_epoch_ms(block.get("cooldown_until"))
    if cooldown_until is not None:
        parsed["cooldownUntil"] = cooldown_until
    return parsed


class CliproxyClient:
    def __init__(self, base_url: str, management_key: str, opener=None) -> None:
        self.base_url = base_url.rstrip("/")
        self.management_key = management_key
        self._opener = opener

    def _request_json(
        self,
        path: str,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, Any]:
        url = f"{self.base_url}{path if path.startswith('/') else '/v8/management/' + path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self.management_key}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            open_fn = self._opener.open if self._opener else urllib.request.urlopen
            with open_fn(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = {"raw": raw}
            return exc.code, body

    def credentials(self) -> list[dict[str, Any]]:
        status, body = self._request_json("credentials")
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("files"), list):
            raise RuntimeError(f"CLIProxyAPI credentials returned HTTP {status}")
        creds: list[dict[str, Any]] = []
        for item in body["files"]:
            if not isinstance(item, dict):
                continue
            auth_index = item.get("auth_index")
            name = item.get("name") or item.get("id")
            provider = (item.get("provider") or item.get("type") or "").lower()
            if not auth_index or not name or not provider:
                continue
            if item.get("disabled") is True:
                continue
            entry: dict[str, Any] = {
                "auth_index": str(auth_index),
                "name": str(name),
                "provider": provider,
                "sign_in": item.get("requires_sign_in") is True,
            }
            email = item.get("email")
            if isinstance(email, str) and email.strip():
                entry["email"] = email.strip()
            creds.append(entry)
        return creds

    def resume_routing(self, auth_index: str) -> None:
        """End the cooldown CLIProxyAPI put on an account whose limits were just reset."""
        self._request_json("routing/cooldown/reset", method="POST", payload={"auth_index": auth_index})

    def api_call(
        self,
        auth_index: str,
        method: str,
        url: str,
        header: dict[str, str],
        data: str | None = None,
    ) -> tuple[int, Any]:
        payload: dict[str, Any] = {
            "auth_index": auth_index,
            "method": method,
            "url": url,
            "header": header,
        }
        if data is not None:
            payload["data"] = data
        status, body = self._request_json("requests/api-call", method="POST", payload=payload, timeout=25.0)
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"CLIProxyAPI api-call failed with HTTP {status}")
        upstream_status = body.get("status_code")
        if not isinstance(upstream_status, int):
            raise RuntimeError("CLIProxyAPI api-call returned invalid status_code")
        raw = body.get("body") if isinstance(body.get("body"), str) else ""
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {"raw": raw}
        return upstream_status, parsed


def _was_spent(before: dict[str, Any], after: dict[str, Any], now: int) -> bool:
    """Whether a reset that has not expired is gone since the last read, such as by hand."""
    left = {item["id"]: item["count"] for item in after["items"]}
    return any(
        item.get("expiresAt", now + 1) > now and left.get(item["id"], 0) < item["count"]
        for item in before.get("items", [])
    )


class StateStore:
    """Small JSON state that survives restarts; in memory only without a path."""

    def __init__(self, path: str | None = None) -> None:
        self.path = Path(path) if path else None
        self._data: dict[str, dict[str, Any]] = {}
        if self.path and self.path.exists():
            self._data = json.loads(self.path.read_text(encoding="utf-8"))

    def section(self, name: str) -> dict[str, Any]:
        return self._data.setdefault(name, {})

    def save(self) -> None:
        """Raise unless the state is on disk: a spend may only be sent after it is."""
        if self.path is None:
            return
        temporary = self.path.with_suffix(".tmp")
        with open(temporary, "w", encoding="utf-8") as fh:
            json.dump(self._data, fh)
            fh.flush()
            os.fsync(fh.fileno())
        temporary.replace(self.path)
        directory = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class GrantsReader:
    """Banked Claude limit resets, read in the background once per interval.

    A failed read is retried sooner, but not at once: it shares the account's usage-read
    limit. The last good answer stays available with its ``observedAt`` age.
    """

    def __init__(
        self, client: CliproxyClient, interval_seconds: float = 3600.0, store: StateStore | None = None
    ) -> None:
        self.client = client
        self.interval_ms = interval_seconds * 1000
        self.store = store or StateStore()
        self._resets: dict[str, dict[str, Any]] = self.store.section("grants")

    def refresh(self, now_ms: int | None = None) -> None:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        for cred in self.client.credentials():
            if cred["provider"] != "claude" or cred["sign_in"]:
                continue
            last = self._resets.get(cred["auth_index"], {})
            wait_ms = min(GRANTS_RETRY_MS, self.interval_ms) if "problem" in last else self.interval_ms
            if last and now - last["attemptedAt"] < wait_ms:
                continue
            try:
                status, body = self.client.api_call(
                    cred["auth_index"], "GET", ANTHROPIC_GRANTS_URL, ANTHROPIC_HEADERS
                )
                if status != 200:
                    raise ValueError(f"HTTP {status}")
                resets = {**parse_anthropic_grants(body), "observedAt": now, "attemptedAt": now}
                if _was_spent(last, resets, now):
                    resets["spentAt"] = now
                elif "spentAt" in last:
                    resets["spentAt"] = last["spentAt"]
            except Exception as exc:  # noqa: BLE001
                resets = {**last, "attemptedAt": now, "problem": str(exc)[:160]}
            self._resets[cred["auth_index"]] = resets
            self.store.save()

    def forget(self, auth_index: str, grant_id: str) -> None:
        """Drop one spent reset, which the last read still lists."""
        last = self._resets.get(auth_index, {})
        items = [
            {**item, "count": item["count"] - 1} if item["id"] == grant_id else item
            for item in last.get("items", [])
        ]
        self._resets[auth_index] = {**last, "items": [item for item in items if item["count"] > 0]}

    def get(self, auth_index: str, now_ms: int) -> dict[str, Any] | None:
        """The last read, without resets that expired since; ``items`` is absent until one succeeds."""
        resets = self._resets.get(auth_index)
        if resets is None or "items" not in resets:
            return resets
        items = [item for item in resets["items"] if item.get("expiresAt", now_ms + 1) > now_ms]
        return {**resets, "items": items}


@dataclass(frozen=True)
class CachedState:
    snapshot: dict[str, Any]
    auth_files: list[dict[str, Any]]
    usage_responses: dict[str, tuple[int, str]]


def _encode_usage_body(body: Any) -> str:
    if isinstance(body, str):
        return body
    return json.dumps(body, separators=(",", ":"))


def build_state(
    client: CliproxyClient,
    now_ms: int | None = None,
    grants: GrantsReader | None = None,
    previous: CachedState | None = None,
) -> CachedState:
    now = int(time.time() * 1000) if now_ms is None else now_ms
    creds = client.credentials()

    # Anthropic (Claude subscription)
    claude_creds = [c for c in creds if c["provider"] == "claude"]
    anthropic_accounts: list[dict[str, Any]] = []
    auth_files: list[dict[str, Any]] = []
    usage_responses: dict[str, tuple[int, str]] = {}
    for cred in claude_creds:
        auth_file: dict[str, Any] = {
            "id": cred["name"],
            "auth_index": cred["auth_index"],
            "provider": "claude",
            "disabled": False,
        }
        if isinstance(cred.get("email"), str) and cred["email"].strip():
            auth_file["email"] = cred["email"].strip()
        auth_files.append(auth_file)

        acct: dict[str, Any] = {"id": cred["auth_index"], "observedAt": now, "windows": []}
        resets = grants.get(cred["auth_index"], now) if grants else None
        if resets is not None:
            acct["resets"] = resets
        if cred["sign_in"]:
            acct["signIn"] = True
            usage_responses[cred["auth_index"]] = (401, '{"error":"reauth_required"}')
            anthropic_accounts.append(acct)
            continue
        try:
            st, body = client.api_call(
                cred["auth_index"],
                "GET",
                ANTHROPIC_USAGE_URL,
                ANTHROPIC_HEADERS,
            )
            usage_responses[cred["auth_index"]] = (st, _encode_usage_body(body))
            if st == 401:
                acct["signIn"] = True
            elif st != 200:
                acct["problem"] = f"HTTP {st}"
            else:
                acct["windows"] = parse_anthropic_usage(body)
        except Exception as exc:  # noqa: BLE001
            acct["problem"] = str(exc)[:160]
            usage_responses[cred["auth_index"]] = (502, '{"error":"upstream_probe_failed"}')
        if "problem" in acct:
            _keep_last_usage(acct, usage_responses, previous, now)
        anthropic_accounts.append(acct)

    anthropic_auth = _provider_auth(anthropic_accounts)

    snapshot = {
        "schema": 1,
        "generatedAt": now,
        "providers": [
            {
                "id": "anthropic",
                "name": "Claude",
                "auth": anthropic_auth,
                "stale": False,
                "fetchedAt": now,
                "accounts": anthropic_accounts,
            },
        ],
    }
    return CachedState(
        snapshot=snapshot,
        auth_files=auth_files,
        usage_responses=usage_responses,
    )


def _keep_last_usage(
    acct: dict[str, Any],
    usage_responses: dict[str, tuple[int, str]],
    previous: CachedState | None,
    now: int,
) -> None:
    """Serve a recent good read, with its own ``observedAt``, in place of a failed one."""
    if previous is None:
        return
    for last in previous.snapshot["providers"][0]["accounts"]:
        if last["id"] == acct["id"] and last["windows"] and now - last["observedAt"] <= MAX_KEPT_USAGE_AGE_MS:
            acct["windows"] = last["windows"]
            acct["observedAt"] = last["observedAt"]
            usage_responses[acct["id"]] = previous.usage_responses[acct["id"]]


def build_snapshot(
    client: CliproxyClient,
    now_ms: int | None = None,
) -> dict[str, Any]:
    return build_state(client, now_ms=now_ms).snapshot


def _provider_auth(accounts: list[dict[str, Any]]) -> str:
    if not accounts:
        return "signed_out"
    if all(a.get("signIn") for a in accounts):
        return "reauth_required"
    return "ok"


class SnapshotCache:
    def __init__(self, client: CliproxyClient, ttl_seconds: float = 300.0, **kwargs: Any) -> None:
        self.client = client
        self.ttl_seconds = ttl_seconds
        self.kwargs = kwargs
        self._lock = threading.Lock()
        self._state: CachedState | None = None
        self._fetched_monotonic: float = 0.0

    def get_state(self, max_age_seconds: float | None = None) -> CachedState:
        max_age = self.ttl_seconds if max_age_seconds is None else max_age_seconds
        with self._lock:
            now_mono = time.monotonic()
            if self._state is not None and (now_mono - self._fetched_monotonic) < max_age:
                return self._state
            state = build_state(self.client, previous=self._state, **self.kwargs)
            self._state = state
            self._fetched_monotonic = now_mono
            return state

    def get(self) -> dict[str, Any]:
        return self.get_state().snapshot

    def forget(self, auth_index: str) -> None:
        """Drop an account's usage from before a reset, so nothing still sees the old numbers."""
        with self._lock:
            self._fetched_monotonic = float("-inf")
            for account in self._state.snapshot["providers"][0]["accounts"] if self._state else []:
                if account["id"] == auth_index:
                    account["windows"] = []


def _weekly_window(account: dict[str, Any]) -> dict[str, Any] | None:
    return next((w for w in account["windows"] if w["kind"] == "weekly" and not w["scoped"]), None)


class ResetSpender:
    """Spends a banked reset that refills the week and expires within a week.

    - Once the week is used up, unless the week ends within 12 hours and before the reset expires.
    - From 6 hours before the reset expires, at any usage above zero.

    A spend cannot be undone, so its request id is on disk before the request is sent. While
    that request may have gone through, only the same one is repeated, which cannot spend twice.
    An hour passes after any possible spend, because usage reads lag behind it.
    """

    SPENT = {"reset", "already_used"}
    # Refusals that spent nothing. Any other answer leaves the outcome open.
    REFUSED_FOR_NOW = {"cooldown", "paused", "low_priority_active"}
    REFUSED = {"not_limited", "ineligible", "no_grant", "unknown_grant", "not_next_grant"}

    def __init__(
        self,
        client: CliproxyClient,
        grants: GrantsReader,
        cache: SnapshotCache,
        store: StateStore | None = None,
        enabled: bool = False,
    ) -> None:
        self.client = client
        self.grants = grants
        self.cache = cache
        self.store = store or StateStore()
        self.enabled = enabled
        self._spends: dict[str, dict[str, Any]] = self.store.section("spends")
        self._hold_until: dict[str, int] = {}

    def tick(self, now_ms: int | None = None) -> None:
        if not self.enabled:
            return
        now = int(time.time() * 1000) if now_ms is None else now_ms
        for cred in self.client.credentials():
            if cred["provider"] != "claude" or cred["sign_in"]:
                continue
            auth_index = cred["auth_index"]
            if now < self._hold_until.get(auth_index, 0):
                continue
            try:
                self._tick_account(auth_index, now)
            except Exception as exc:  # noqa: BLE001
                # Nothing was sent. Other accounts must not wait for this one.
                self._hold_until[auth_index] = now + UNSETTLED_RETRY_MS
                print(f"reset spend not started: {type(exc).__name__}: {str(exc)[:160]}", flush=True)

    def _tick_account(self, auth_index: str, now: int) -> None:
        spend = self._spends.get(auth_index)
        if spend and now < spend["nextAttemptAt"]:
            return
        if spend and spend["state"] == "pending":
            if spend["expiresAt"] > now:
                self._send(auth_index, spend, now)
            else:
                self.cache.forget(auth_index)
                self._settle(auth_index, spend, "expired", now, now + HOUR_MS)
            return
        grant = self._due_grant(auth_index, now)
        if grant is None:
            return
        spend = {
            "grantId": grant["id"],
            "expiresAt": grant["expiresAt"],
            # Read first: a failure here must not leave a request open that was never sent.
            "organization": self._organization(auth_index),
            "requestId": str(uuid.uuid4()),
            "state": "pending",
            "attempts": 0,
        }
        self._send(auth_index, spend, now)

    def _organization(self, auth_index: str) -> str:
        status, profile = self.client.api_call(auth_index, "GET", ANTHROPIC_PROFILE_URL, ANTHROPIC_HEADERS)
        if status != 200:
            raise RuntimeError(f"profile HTTP {status}")
        return str(uuid.UUID(profile["organization"]["uuid"]))

    def _due_grant(self, auth_index: str, now: int) -> dict[str, Any] | None:
        resets = self.grants.get(auth_index, now) or {}
        if resets.get("cooldownUntil", 0) > now:
            return None
        spent_lately = now - resets.get("spentAt", 0) < HOUR_MS
        grant = next(
            (
                item
                for item in resets.get("items", [])
                # Anthropic only accepts the reset it names as next.
                if item["id"] == resets.get("nextGrantId", item["id"])
                and "seven_day" in item.get("clears", [])
                and not item["givesBackWeekly"]
                and not item["paused"]
                and now < item.get("expiresAt", 0) < now + SPEND_HORIZON_MS
            ),
            None,
        )
        if grant is None or (spent_lately and grant["expiresAt"] - now > HOUR_MS):
            return None
        last_chance = grant["expiresAt"] - now <= LAST_CHANCE_MS
        # Cached usage decides whether to look closer; only a fresh read may spend.
        for max_age_seconds in (None, 30.0):
            week = self._week(auth_index, max_age_seconds)
            if last_chance:
                # Unreadable usage must not let the reset expire.
                if week is not None and week["usedPercent"] <= 0:
                    return None
                continue
            if week is None or week["usedPercent"] < FULL_PERCENT:
                return None
            week_end = week.get("resetAt")
            if week_end is not None and week_end - now <= WEEK_END_MS and week_end < grant["expiresAt"]:
                return None
        return grant

    def _week(self, auth_index: str, max_age_seconds: float | None) -> dict[str, Any] | None:
        accounts = self.cache.get_state(max_age_seconds).snapshot["providers"][0]["accounts"]
        account = next((a for a in accounts if a["id"] == auth_index), None)
        if account is None or "problem" in account:
            return None
        return _weekly_window(account)

    def _send(self, auth_index: str, spend: dict[str, Any], now: int) -> None:
        may_have_gone_through = spend["attempts"] > 0
        spend = {**spend, "attempts": spend["attempts"] + 1, "nextAttemptAt": now + UNSETTLED_RETRY_MS}
        previous = self._spends.get(auth_index)
        self._spends[auth_index] = spend
        try:
            self.store.save()
        except OSError:
            if previous is None:
                del self._spends[auth_index]
            else:
                self._spends[auth_index] = previous
            raise
        request = {"program": "cedar_ember", "grant_id": spend["grantId"], "request_id": spend["requestId"]}
        try:
            status, body = self.client.api_call(
                auth_index,
                "POST",
                ANTHROPIC_SPEND_URL.format(spend["organization"]),
                ANTHROPIC_HEADERS,
                json.dumps(request),
            )
        except Exception as exc:  # noqa: BLE001
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else None
            if isinstance(reason, (ConnectionRefusedError, socket.gaierror)) and not may_have_gone_through:
                # CLIProxyAPI is down, so this never left: decide again once it is back.
                self._settle(auth_index, spend, "refused", now, now + UNSETTLED_RETRY_MS, "CLIProxyAPI is down")
            else:
                self._leave_open(auth_index, spend, str(exc)[:160])
            return
        if status != 200:
            result = f"HTTP {status}"
            # 403 is most likely a sign-in that may not spend resets.
            if status in (400, 401, 403, 404) and not may_have_gone_through:
                self._settle(auth_index, spend, "refused", now, now + SPEND_RETRY_MS, result)
            else:
                self._leave_open(auth_index, spend, result)
            return
        answer = body if isinstance(body, dict) else {}
        reasons = {str(answer.get("result")), str(answer.get("reason"))}
        result = "/".join(str(answer.get(key))[:80] for key in ("result", "reason"))
        if answer.get("result") in self.SPENT:
            self.grants.forget(auth_index, spend["grantId"])
            self.cache.forget(auth_index)
            self._settle(auth_index, spend, "spent", now, now + HOUR_MS, result)
            try:
                self.client.resume_routing(auth_index)
            except Exception:  # noqa: BLE001
                pass  # CLIProxyAPI's own cooldown ends by itself.
        elif reasons & (self.REFUSED | self.REFUSED_FOR_NOW) and not may_have_gone_through:
            self._settle(auth_index, spend, "refused", now, now + SPEND_RETRY_MS, result)
        elif reasons & self.REFUSED:
            # Perhaps refused because the earlier attempt did spend it.
            self.cache.forget(auth_index)
            self._settle(auth_index, spend, "refused", now, now + HOUR_MS, result)
        else:
            self._leave_open(auth_index, spend, result)

    def _leave_open(self, auth_index: str, spend: dict[str, Any], result: str) -> None:
        self._spends[auth_index] = {**spend, "result": result}
        self.store.save()
        print(f"reset {spend['grantId']}: not settled, {result}", flush=True)

    def _settle(
        self, auth_index: str, spend: dict[str, Any], state: str, now: int, next_at: int, result: str = ""
    ) -> None:
        spend = {**spend, "state": state, "settledAt": now, "nextAttemptAt": next_at, "result": result}
        self._spends[auth_index] = spend
        self.store.save()
        print(f"reset {spend['grantId']}: {state} {result}".rstrip(), flush=True)


def run_background(grants: GrantsReader, spender: ResetSpender, poll_seconds: float = 60.0) -> None:
    while True:
        for work in (grants.refresh, spender.tick):
            try:
                work()
            except Exception as exc:  # noqa: BLE001
                print(f"{work.__qualname__}: {type(exc).__name__}: {str(exc)[:200]}", flush=True)
        time.sleep(poll_seconds)


def _extract_client_key(headers: Any) -> str:
    auth = headers.get("Authorization", "")
    if isinstance(auth, str) and auth.lower().startswith("bearer "):
        return auth[7:].strip()
    for hdr in ("x-api-key", "x-goog-api-key"):
        val = headers.get(hdr, "")
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def make_handler(cache: SnapshotCache, allowed_keys: list[str]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Never log headers or keys.
            pass

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _is_authorized(self) -> bool:
            presented = _extract_client_key(self.headers)
            return bool(presented) and any(hmac.compare_digest(presented, k) for k in allowed_keys)

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path == "/healthz":
                self._send_json(200, {"ok": True})
                return
            if path not in ("/v1/provider-status", "/v0/management/auth-files"):
                self._send_json(404, {"error": "not found"})
                return
            if not self._is_authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                state = cache.get_state()
            except Exception as exc:  # noqa: BLE001
                self._send_json(503, {"error": str(exc)[:200]})
                return
            if path == "/v0/management/auth-files":
                self._send_json(200, {"files": state.auth_files})
                return
            self._send_json(200, state.snapshot)

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path != "/v0/management/api-call":
                self._send_json(404, {"error": "not found"})
                return
            if not self._is_authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            length_hdr = self.headers.get("Content-Length", "")
            try:
                length = int(length_hdr)
            except (TypeError, ValueError):
                self._send_json(400, {"error": "invalid content-length"})
                return
            if length < 0 or length > MAX_API_CALL_BODY_BYTES:
                self._send_json(413 if length > MAX_API_CALL_BODY_BYTES else 400, {"error": "invalid body size"})
                return
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send_json(400, {"error": "invalid json"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "invalid json object"})
                return
            method = str(payload.get("method") or "").strip().upper()
            url = str(payload.get("url") or "").strip()
            auth_index = str(payload.get("auth_index") or "").strip()
            if method != "GET" or url != ANTHROPIC_USAGE_URL or not auth_index:
                self._send_json(403, {"error": "forbidden"})
                return
            try:
                state = cache.get_state()
            except Exception as exc:  # noqa: BLE001
                self._send_json(503, {"error": str(exc)[:200]})
                return
            cached = state.usage_responses.get(auth_index)
            if cached is None:
                self._send_json(403, {"error": "forbidden"})
                return
            status_code, body = cached
            self._send_json(200, {"status_code": status_code, "body": body})

    return Handler


def main() -> None:
    base_url = os.environ.get("CLIPROXY_BASE_URL", "http://cli-proxy-internal:8317").strip()
    mgmt_key = _read_secret("CLIPROXY_MANAGEMENT_KEY", "CLIPROXY_MANAGEMENT_KEY_FILE")
    client_key = _read_secret("AGENT_CLIENT_API_KEY", "AGENT_CLIENT_API_KEY_FILE")
    host = os.environ.get("LISTEN_HOST", "0.0.0.0")
    port = int(os.environ.get("LISTEN_PORT", "8318"))
    ttl = float(os.environ.get("CACHE_TTL_SECONDS", "300"))
    grants_interval = float(os.environ.get("GRANTS_INTERVAL_SECONDS", "3600"))

    client = CliproxyClient(base_url, mgmt_key)
    store = StateStore(os.environ.get("STATE_FILE"))
    grants = GrantsReader(client, interval_seconds=grants_interval, store=store)
    cache = SnapshotCache(client, ttl_seconds=ttl, grants=grants)
    enabled = os.environ.get("RESET_SPEND_ENABLED", "false").strip().lower() == "true"
    spender = ResetSpender(client, grants, cache, store=store, enabled=enabled)
    threading.Thread(target=run_background, args=(grants, spender), daemon=True).start()
    server = ThreadingHTTPServer((host, port), make_handler(cache, [client_key]))
    server.serve_forever()


if __name__ == "__main__":
    main()
