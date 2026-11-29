#!/usr/bin/env python3
"""Refresh Prowlarr's MyAnonamouse session cookie via a lightweight RSS search.

Prowlarr's native Test endpoint clears cached cookies before testing; an empty
search request reuses and refreshes the stored mam_id cookie instead.
"""

from __future__ import annotations

import http.client
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_URL = "https://prowlarr.ts.diloreto.com"
DEFAULT_API_KEY_FILE = "/etc/docker-compose/credentials/prowlarr-api-key"
CREDENTIAL_NAME = "prowlarr_api_key"
TIMEOUT_SECONDS = 30
# Leave headroom under home-lab-prowlarr-mam-keepalive.service's TimeoutStartSec=2min.
TOTAL_DEADLINE_SECONDS = 90.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
RETRYABLE_STATUS_CODES = frozenset({502, 503, 504})
RETRY_DELAYS = (1.0, 3.0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so X-Api-Key is never forwarded to another endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


# Disable ProxyHandler so ambient HTTP(S)_PROXY variables can never divert X-Api-Key.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def resolve_api_key_path() -> Path:
    if override := os.environ.get("PROWLARR_API_KEY_FILE"):
        return Path(override)
    if credentials_dir := os.environ.get("CREDENTIALS_DIRECTORY"):
        return Path(credentials_dir) / CREDENTIAL_NAME
    return Path(DEFAULT_API_KEY_FILE)


def read_api_key(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise ValueError("api_key_unavailable") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("api_key_unavailable")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = -1
            raw = stream.read()
    except OSError:
        raise ValueError("api_key_unavailable") from None
    except UnicodeDecodeError:
        raise ValueError("api_key_invalid") from None
    finally:
        if fd >= 0:
            os.close(fd)
    value = raw.strip()
    if not value or any(ch in value for ch in "\r\n\x00"):
        raise ValueError("api_key_invalid")
    return value


def validate_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlsplit(base_url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("invalid_url")
    return base_url.rstrip("/")


def _remaining_timeout(timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("deadline_exceeded")
    return min(timeout, remaining)


def _sleep_before_retry(delay: float, deadline: float | None) -> None:
    if deadline is not None and time.monotonic() + delay >= deadline:
        raise ValueError("deadline_exceeded")
    time.sleep(delay)


def get_json(
    url: str,
    api_key: str,
    timeout: float = TIMEOUT_SECONDS,
    retry_delays: tuple[float, ...] = RETRY_DELAYS,
    deadline: float | None = None,
) -> object:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("invalid_url")
    request = urllib.request.Request(
        url,
        headers={"X-Api-Key": api_key, "Accept": "application/json"},
        method="GET",
    )
    attempts = len(retry_delays) + 1
    raw = b""
    for attempt in range(attempts):
        attempt_timeout = _remaining_timeout(timeout, deadline)
        try:
            with _OPENER.open(request, timeout=attempt_timeout) as response:
                if response.status != 200:
                    if response.status in RETRYABLE_STATUS_CODES and attempt < len(retry_delays):
                        _sleep_before_retry(retry_delays[attempt], deadline)
                        continue
                    raise ValueError(f"http_{response.status}")
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            break
        except urllib.error.HTTPError as error:
            try:
                status_code = error.code
            finally:
                error.close()
            if status_code in RETRYABLE_STATUS_CODES and attempt < len(retry_delays):
                _sleep_before_retry(retry_delays[attempt], deadline)
                continue
            raise ValueError(f"http_{status_code}") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError("deadline_exceeded") from None
            if attempt < len(retry_delays):
                _sleep_before_retry(retry_delays[attempt], deadline)
                continue
            raise ValueError("transport_error") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("response_too_large")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid_json") from None


def refresh_myanonamouse(
    base_url: str,
    api_key: str,
    timeout: float = TIMEOUT_SECONDS,
    retry_delays: tuple[float, ...] = RETRY_DELAYS,
    total_deadline: float = TOTAL_DEADLINE_SECONDS,
) -> int:
    root = validate_base_url(base_url)
    deadline = time.monotonic() + total_deadline
    indexers = get_json(
        f"{root}/api/v1/indexer",
        api_key,
        timeout=timeout,
        retry_delays=retry_delays,
        deadline=deadline,
    )
    if not isinstance(indexers, list):
        raise TypeError("invalid_indexer_list")

    mam_ids = [
        item["id"]
        for item in indexers
        if isinstance(item, dict)
        and item.get("implementation") == "MyAnonamouse"
        and item.get("enable") is True
        and isinstance(item.get("id"), int)
        and not isinstance(item.get("id"), bool)
    ]
    if not mam_ids:
        return 0

    failures: list[str] = []
    for indexer_id in mam_ids:
        query = urllib.parse.urlencode(
            {"indexerIds": indexer_id, "type": "search", "limit": 1}
        )
        try:
            results = get_json(
                f"{root}/api/v1/search?{query}",
                api_key,
                timeout=timeout,
                retry_delays=retry_delays,
                deadline=deadline,
            )
            # Prowlarr's MyAnonamouse parser updates cached cookies only when at least
            # one release is parsed; an empty list indicates auth/backoff failure.
            if not isinstance(results, list) or len(results) == 0:
                raise ValueError(f"empty_search_result indexer={indexer_id}")
        except ValueError as error:
            failures.append(str(error))
    if failures:
        raise ValueError("; ".join(failures))
    return len(mam_ids)


def main() -> int:
    base_url = os.environ.get("PROWLARR_URL", DEFAULT_URL)
    key_file = resolve_api_key_path()
    try:
        api_key = read_api_key(key_file)
        refreshed = refresh_myanonamouse(base_url, api_key)
    except (TypeError, ValueError) as error:
        print(f"prowlarr_mam_keepalive=failed reason={error}", file=sys.stderr)
        return 1
    if refreshed == 0:
        print("prowlarr_mam_keepalive=skipped reason=no_enabled_indexer")
    else:
        print(f"prowlarr_mam_keepalive=ok indexers={refreshed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
