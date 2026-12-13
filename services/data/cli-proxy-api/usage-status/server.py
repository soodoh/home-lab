"""Read-only provider usage status sidecar for self-hosted T3 Code workflows.

Queries CLIProxyAPI's management API server-side (holding MANAGEMENT_KEY in
memory only, never exposing it to callers) and serves an ai-usage-compatible,
credential-free JSON snapshot at ``GET /v1/provider-status`` authenticated with
``T3CODE_CLI_PROXY_API_KEY`` over the internal ``cli-proxy-ingress`` bridge.

Reports:
  - ``anthropic``: Claude OAuth usage windows (5-hour, weekly, model-scoped).
  - ``antigravity``:
      * ``business_licensed_enterprise``: weekly spend from cliproxy-costs
        (resetting Tuesday 00:00 America/Los_Angeles against the weekly budget).
      * ``personal_consumer`` / empty: Google Cloud Code quota summary.
      * ``business_agent_platform_paygo``: pay-as-you-go (no quota windows).
"""

from __future__ import annotations

import hmac
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from zoneinfo import ZoneInfo

ANTHROPIC_USAGE_URL = "https://api.anthropic.com/api/oauth/usage"
ANTHROPIC_USER_AGENT = "claude-cli/2.1.337 (external, cli)"
CONSUMER_QUOTA_URLS = (
    "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
    "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:retrieveUserQuotaSummary",
    "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
)
ANTIGRAVITY_USER_AGENT = "antigravity/hub/2.23.0 darwin/arm64"

WEEKDAYS = {
    "sunday": 6,
    "monday": 0,
    "tuesday": 1,
    "wednesday": 2,
    "thursday": 3,
    "friday": 4,
    "saturday": 5,
}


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


def budget_week_bounds(
    now_ms: int,
    week_starts: str = "tuesday",
    tz_name: str = "America/Los_Angeles",
) -> tuple[int, int]:
    """Return (start_ms, end_ms) for the weekly budget window containing now_ms."""
    tz = ZoneInfo(tz_name)
    target_wd = WEEKDAYS[week_starts.strip().lower()]
    local_now = datetime.fromtimestamp(now_ms / 1000, tz=tz)
    days_back = (local_now.weekday() - target_wd) % 7
    start_date = local_now.date() - timedelta(days=days_back)
    start_dt = datetime(start_date.year, start_date.month, start_date.day, tzinfo=tz)
    end_date = start_date + timedelta(days=7)
    end_dt = datetime(end_date.year, end_date.month, end_date.day, tzinfo=tz)
    return int(start_dt.timestamp() * 1000), int(end_dt.timestamp() * 1000)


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


def parse_antigravity_quota(body: Any) -> list[dict[str, Any]]:
    if not isinstance(body, dict) or not isinstance(body.get("groups"), list):
        return []
    pools: list[tuple[str | None, list[dict[str, Any]]]] = []
    for gi, group in enumerate(body["groups"]):
        if not isinstance(group, dict) or not isinstance(group.get("buckets"), list):
            continue
        gname = group.get("displayName") or group.get("display_name")
        gname = gname.strip() if isinstance(gname, str) and gname.strip() else None
        wins: list[dict[str, Any]] = []
        for bi, bucket in enumerate(group["buckets"]):
            if not isinstance(bucket, dict) or bucket.get("disabled") is True:
                continue
            rem = bucket.get("remainingFraction")
            if rem is None:
                rem = bucket.get("remaining_fraction")
            if not isinstance(rem, (int, float)):
                continue
            win_str = bucket.get("window")
            label = bucket.get("displayName") or bucket.get("display_name") or win_str or "Quota"
            bid = bucket.get("bucketId") or bucket.get("bucket_id") or f"group-{gi}-bucket-{bi}"
            entry: dict[str, Any] = {
                "id": str(bid),
                "label": str(label),
                "kind": "weekly" if isinstance(win_str, str) and "week" in win_str.lower() else "other",
                "usedPercent": max(0.0, min(100.0, (1.0 - float(rem)) * 100.0)),
                "scoped": False,
            }
            reset_at = _iso_to_epoch_ms(bucket.get("resetTime") or bucket.get("reset_time"))
            if reset_at is not None:
                entry["resetAt"] = reset_at
            wins.append(entry)
        if wins:
            pools.append((gname, wins))
    pools.sort(key=lambda p: max(w["usedPercent"] for w in p[1]), reverse=True)
    result: list[dict[str, Any]] = []
    for idx, (gname, wins) in enumerate(pools):
        for w in wins:
            item = dict(w)
            if len(pools) > 1 and gname:
                item["label"] = f"{gname} {w['label']}"
            item["scoped"] = idx > 0
            result.append(item)
    return result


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
            creds.append(
                {
                    "auth_index": str(auth_index),
                    "name": str(name),
                    "provider": provider,
                    "sign_in": item.get("requires_sign_in") is True,
                    "auth_mode": str(item.get("auth_mode") or "").lower(),
                    "project_id": str(item.get("project_id") or ""),
                }
            )
        return creds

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

    def spend_since(self, since_ms: int) -> dict[str, float]:
        since_iso = datetime.fromtimestamp(since_ms / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        query = urllib.parse.urlencode({"group": "credential", "since": since_iso})
        status, body = self._request_json(f"/v0/management/cliproxy-costs/v1/summary?{query}")
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("groups"), list):
            raise RuntimeError(f"cliproxy-costs summary returned HTTP {status}")
        result: dict[str, float] = {}
        for group in body["groups"]:
            if not isinstance(group, dict):
                continue
            key = group.get("key")
            usd = group.get("cost_usd")
            if isinstance(key, str) and key and isinstance(usd, (int, float)):
                result[key] = float(usd)
        return result


def build_snapshot(
    client: CliproxyClient,
    now_ms: int | None = None,
    antigravity_weekly_usd: float = 100.0,
    antigravity_week_starts: str = "tuesday",
    antigravity_tz: str = "America/Los_Angeles",
) -> dict[str, Any]:
    now = int(time.time() * 1000) if now_ms is None else now_ms
    creds = client.credentials()

    # Anthropic (Claude subscription)
    claude_creds = [c for c in creds if c["provider"] == "claude"]
    anthropic_accounts: list[dict[str, Any]] = []
    for cred in claude_creds:
        acct: dict[str, Any] = {"id": cred["auth_index"], "observedAt": now, "windows": []}
        if cred["sign_in"]:
            acct["signIn"] = True
            anthropic_accounts.append(acct)
            continue
        try:
            st, body = client.api_call(
                cred["auth_index"],
                "GET",
                ANTHROPIC_USAGE_URL,
                {
                    "Authorization": "Bearer $TOKEN$",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "anthropic-beta": "oauth-2025-04-20",
                    "User-Agent": ANTHROPIC_USER_AGENT,
                },
            )
            if st == 401:
                acct["signIn"] = True
            elif st != 200:
                acct["problem"] = f"HTTP {st}"
            else:
                acct["windows"] = parse_anthropic_usage(body)
        except Exception as exc:  # noqa: BLE001
            acct["problem"] = str(exc)[:160]
        anthropic_accounts.append(acct)

    anthropic_auth = _provider_auth(anthropic_accounts)

    # Antigravity (Enterprise licensed weekly spend or personal consumer quota)
    ag_creds = [c for c in creds if c["provider"] == "antigravity"]
    ag_accounts: list[dict[str, Any]] = []
    week_start, week_end = budget_week_bounds(now, antigravity_week_starts, antigravity_tz)
    enterprise_spend: dict[str, float] | None = None
    enterprise_spend_err: str | None = None
    if any(c["auth_mode"] == "business_licensed_enterprise" and not c["sign_in"] for c in ag_creds):
        try:
            enterprise_spend = client.spend_since(week_start)
        except Exception as exc:  # noqa: BLE001
            enterprise_spend_err = str(exc)[:160]

    for cred in ag_creds:
        acct = {"id": cred["auth_index"], "observedAt": now, "windows": []}
        if cred["sign_in"]:
            acct["signIn"] = True
            ag_accounts.append(acct)
            continue
        mode = cred["auth_mode"]
        if mode == "business_licensed_enterprise":
            if enterprise_spend_err is not None or enterprise_spend is None:
                acct["problem"] = enterprise_spend_err or "cost ledger unavailable"
            else:
                spent = float(enterprise_spend.get(cred["auth_index"], 0.0))
                pct = max(0.0, (spent / antigravity_weekly_usd) * 100.0) if antigravity_weekly_usd > 0 else 0.0
                acct["windows"] = [
                    {
                        "id": "weekly-budget",
                        "label": "Weekly budget",
                        "kind": "weekly",
                        "scoped": False,
                        "usedPercent": round(pct, 2),
                        "resetAt": week_end,
                        "windowSeconds": round((week_end - week_start) / 1000),
                    }
                ]
                acct["balance"] = {
                    "kind": "left",
                    "usd": round(max(0.0, antigravity_weekly_usd - spent), 2),
                    "limitUsd": antigravity_weekly_usd,
                    "spentUsd": round(spent, 2),
                    "resetAt": week_end,
                }
        elif mode in ("", "personal_consumer"):
            project = cred["project_id"]
            if not project:
                acct["problem"] = "no project_id"
            else:
                merged_groups: list[Any] = []
                last_err: str | None = None
                for url in CONSUMER_QUOTA_URLS:
                    try:
                        st, body = client.api_call(
                            cred["auth_index"],
                            "POST",
                            url,
                            {
                                "Authorization": "Bearer $TOKEN$",
                                "Accept": "application/json",
                                "Content-Type": "application/json",
                                "User-Agent": ANTIGRAVITY_USER_AGENT,
                            },
                            data=json.dumps({"project": project}),
                        )
                        if st == 401:
                            acct["signIn"] = True
                            break
                        if st == 200 and isinstance(body, dict) and isinstance(body.get("groups"), list):
                            merged_groups.extend(body["groups"])
                        else:
                            last_err = f"HTTP {st}"
                    except Exception as exc:  # noqa: BLE001
                        last_err = str(exc)[:160]
                if not acct.get("signIn"):
                    if merged_groups:
                        acct["windows"] = parse_antigravity_quota({"groups": merged_groups})
                    elif last_err:
                        acct["problem"] = last_err
        elif mode == "business_agent_platform_paygo":
            acct["windows"] = []
        else:
            acct["problem"] = f"unsupported auth_mode: {mode}"
        ag_accounts.append(acct)

    ag_auth = _provider_auth(ag_accounts)

    return {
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
            {
                "id": "antigravity",
                "name": "Antigravity",
                "auth": ag_auth,
                "stale": False,
                "fetchedAt": now,
                "accounts": ag_accounts,
            },
        ],
    }


def _provider_auth(accounts: list[dict[str, Any]]) -> str:
    if not accounts:
        return "signed_out"
    if all(a.get("signIn") for a in accounts):
        return "reauth_required"
    return "ok"


class SnapshotCache:
    def __init__(self, client: CliproxyClient, ttl_seconds: float = 60.0, **kwargs: Any) -> None:
        self.client = client
        self.ttl_seconds = ttl_seconds
        self.kwargs = kwargs
        self._lock = threading.Lock()
        self._snapshot: dict[str, Any] | None = None
        self._fetched_monotonic: float = 0.0

    def get(self) -> dict[str, Any]:
        with self._lock:
            now_mono = time.monotonic()
            if self._snapshot is not None and (now_mono - self._fetched_monotonic) < self.ttl_seconds:
                return self._snapshot
            snap = build_snapshot(self.client, **self.kwargs)
            self._snapshot = snap
            self._fetched_monotonic = now_mono
            return snap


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

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path == "/healthz":
                self._send_json(200, {"ok": True})
                return
            if path != "/v1/provider-status":
                self._send_json(404, {"error": "not found"})
                return
            presented = _extract_client_key(self.headers)
            if not presented or not any(hmac.compare_digest(presented, k) for k in allowed_keys):
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                snap = cache.get()
            except Exception as exc:  # noqa: BLE001
                self._send_json(503, {"error": str(exc)[:200]})
                return
            self._send_json(200, snap)

    return Handler


def main() -> None:
    base_url = os.environ.get("CLIPROXY_BASE_URL", "http://cli-proxy-internal:8317").strip()
    mgmt_key = _read_secret("CLIPROXY_MANAGEMENT_KEY", "CLIPROXY_MANAGEMENT_KEY_FILE")
    client_key = _read_secret("AGENT_CLIENT_API_KEY", "AGENT_CLIENT_API_KEY_FILE")
    host = os.environ.get("LISTEN_HOST", "0.0.0.0")
    port = int(os.environ.get("LISTEN_PORT", "8318"))
    ttl = float(os.environ.get("CACHE_TTL_SECONDS", "60"))
    weekly_usd = float(os.environ.get("ANTIGRAVITY_WEEKLY_BUDGET_USD", "100"))
    week_starts = os.environ.get("ANTIGRAVITY_WEEK_STARTS", "tuesday")
    tz_name = os.environ.get("ANTIGRAVITY_TIME_ZONE", "America/Los_Angeles")

    client = CliproxyClient(base_url, mgmt_key)
    cache = SnapshotCache(
        client,
        ttl_seconds=ttl,
        antigravity_weekly_usd=weekly_usd,
        antigravity_week_starts=week_starts,
        antigravity_tz=tz_name,
    )
    server = ThreadingHTTPServer((host, port), make_handler(cache, [client_key]))
    server.serve_forever()


if __name__ == "__main__":
    main()
