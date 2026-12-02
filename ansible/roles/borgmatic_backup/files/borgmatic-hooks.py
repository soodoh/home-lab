#!/usr/bin/env python3
"""Minimal Borgmatic export helpers for docker-host.

Handles only what Borgmatic's native database/file hooks and single commands cannot do directly:
- Suwayomi (uchiyomi-engine / uchiyomi-x-engine) two-step GraphQL backup exports
- Nextcloud MariaDB logical dump via docker exec using the container's root password file
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

DOCKER_BIN = os.environ.get("BORGMATIC_DOCKER_BIN", "/usr/bin/docker")
STATE_DIR = Path(os.environ.get("BORGMATIC_STATE_DIR", "/var/lib/borgmatic"))
EXPORTS_DIR = Path(os.environ.get("BORGMATIC_EXPORTS_DIR", str(STATE_DIR / "exports")))
LAST_SUCCESS_PATH = STATE_DIR / "last-success.json"

CLEAN_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/var/empty",
    "LC_ALL": "C",
    "TZ": "UTC",
}

MARIADB_DUMP_SCRIPT = (
    'umask 077; f=$(mktemp); trap \'rm -f "$f"\' EXIT; '
    'trap \'rm -f "$f"; exit 130\' INT; '
    'trap \'rm -f "$f"; exit 143\' TERM; '
    'trap \'rm -f "$f"; exit 129\' HUP; '
    'p=${MARIADB_ROOT_PASSWORD_FILE:-$MYSQL_ROOT_PASSWORD_FILE}; '
    r"""password=$(printf '%s' "$(cat "$p")" | """
    r"""sed ':a;$!{N;ba;};s/\\/\\\\/g;s/"/\\"/g;s/\n/\\n/g;s/\r/\\r/g;s/\t/\\t/g'); """
    'printf \'[client]\\nuser=root\\npassword="%s"\\n\' "$password" > "$f"; '
    'mariadb-dump --defaults-extra-file="$f" --single-transaction --quick '
    '--routines --events --triggers --hex-blob --default-character-set=utf8mb4 '
    '"${MARIADB_DATABASE:-$MYSQL_DATABASE}"'
)


class HookError(RuntimeError):
    """Fixed-reason failure that never echoes secrets or raw database output."""


def _run(
    argv: list[str],
    *,
    stdout_file=None,
    stdin_bytes: bytes | None = None,
    timeout: int = 1800,
) -> subprocess.CompletedProcess[Any]:
    try:
        result = subprocess.run(
            argv,
            input=stdin_bytes,
            stdin=None if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=stdout_file if stdout_file is not None else subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=stdout_file is None and stdin_bytes is None,
            timeout=timeout,
            check=False,
            env=CLEAN_ENV,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HookError("command_execution_failed") from error
    if result.returncode != 0:
        raise HookError(f"command_failed:{Path(argv[0]).name}:{result.returncode}")
    return result


def _dump_to_file(argv: list[str], target: Path, reason: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with target.open("wb") as handle:
        _run(argv, stdout_file=handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(target, 0o600)
    if target.stat().st_size <= 0:
        raise HookError(reason)


def _export_suwayomi(container: str, port: int, target: Path) -> None:
    payload = json.dumps({"query": "mutation { createBackup(input: {}) { url } }"}).encode("utf-8")
    response = _run(
        [
            DOCKER_BIN,
            "exec",
            "-i",
            container,
            "curl",
            "-fsS",
            "-X",
            "POST",
            f"http://127.0.0.1:{port}/api/graphql",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ],
        stdin_bytes=payload,
        timeout=300,
    )
    try:
        parsed = json.loads(response.stdout.decode("utf-8"))
        url = parsed["data"]["createBackup"]["url"]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as error:
        raise HookError(f"suwayomi_backup_response:{container}") from error
    if not isinstance(url, str) or not url.startswith("/") or ".." in url:
        raise HookError(f"suwayomi_backup_url:{container}")
    _dump_to_file(
        [DOCKER_BIN, "exec", container, "curl", "-fsS", f"http://127.0.0.1:{port}{url}"],
        target,
        f"empty_suwayomi_backup:{container}",
    )


def export_suwayomi(_args: argparse.Namespace) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    if EXPORTS_DIR.exists():
        shutil.rmtree(EXPORTS_DIR)
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(EXPORTS_DIR, 0o700)
    _export_suwayomi("uchiyomi-engine", 4569, EXPORTS_DIR / "native/uchiyomi-engine.tachibk")
    _export_suwayomi("uchiyomi-x-engine", 4570, EXPORTS_DIR / "native/uchiyomi-x-engine.tachibk")


def dump_nextcloud(_args: argparse.Namespace) -> None:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(EXPORTS_DIR, 0o700)
    _dump_to_file(
        [DOCKER_BIN, "exec", "nextcloud-db", "sh", "-ec", MARIADB_DUMP_SCRIPT],
        EXPORTS_DIR / "databases/nextcloud.sql",
        "empty_mariadb_dump:nextcloud-db",
    )


def record_success(_args: argparse.Namespace) -> None:
    LAST_SUCCESS_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = LAST_SUCCESS_PATH.with_suffix(".json.tmp")
    raw = json.dumps({"completed_at": datetime.now(timezone.utc).isoformat(), "status": "ok"}, indent=2, sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, LAST_SUCCESS_PATH)
    finally:
        tmp.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("export-suwayomi").set_defaults(func=export_suwayomi)
    subparsers.add_parser("dump-nextcloud").set_defaults(func=dump_nextcloud)
    subparsers.add_parser("record-success").set_defaults(func=record_success)

    args = parser.parse_args()
    try:
        args.func(args)
    except HookError as error:
        print(f"borgmatic_hooks=failed reason={error}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
