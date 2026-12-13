"""Read-only provider usage status sidecar for self-hosted T3 Code workflows.

Queries CLIProxyAPI's management API server-side (holding MANAGEMENT_KEY in
memory only, never exposing it to callers) and serves credential-free usage
endpoints authenticated with ``T3CODE_CLI_PROXY_API_KEY`` over the internal
``cli-proxy-ingress`` bridge:

  - ``GET /v1/provider-status``: ai-usage-compatible JSON snapshot.
  - ``GET /v0/management/auth-files`` and ``POST /v0/management/api-call``:
    strictly read-only, allowlisted T3 Code ``cliproxy`` usage-limit surface
    restricted to Claude accounts and Anthropic's OAuth usage endpoint.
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
from dataclasses import dataclass
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

ANTHROPIC_USAGE_URL = "https://api.anthropic.com/api/oauth/usage"
ANTHROPIC_USER_AGENT = "claude-cli/2.1.337 (external, cli)"
MAX_API_CALL_BODY_BYTES = 65536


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
                {
                    "Authorization": "Bearer $TOKEN$",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "anthropic-beta": "oauth-2025-04-20",
                    "User-Agent": ANTHROPIC_USER_AGENT,
                },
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
    def __init__(self, client: CliproxyClient, ttl_seconds: float = 60.0, **kwargs: Any) -> None:
        self.client = client
        self.ttl_seconds = ttl_seconds
        self.kwargs = kwargs
        self._lock = threading.Lock()
        self._state: CachedState | None = None
        self._fetched_monotonic: float = 0.0

    def get_state(self) -> CachedState:
        with self._lock:
            now_mono = time.monotonic()
            if self._state is not None and (now_mono - self._fetched_monotonic) < self.ttl_seconds:
                return self._state
            state = build_state(self.client, **self.kwargs)
            self._state = state
            self._fetched_monotonic = now_mono
            return state

    def get(self) -> dict[str, Any]:
        return self.get_state().snapshot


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
    ttl = float(os.environ.get("CACHE_TTL_SECONDS", "60"))

    client = CliproxyClient(base_url, mgmt_key)
    cache = SnapshotCache(client, ttl_seconds=ttl)
    server = ThreadingHTTPServer((host, port), make_handler(cache, [client_key]))
    server.serve_forever()


if __name__ == "__main__":
    main()
