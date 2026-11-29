#!/usr/bin/env python3
"""Minimal Borgmatic pre/post export hooks for docker-host.

Handles only what Borgmatic's native SQLite/file backup cannot do directly:
- Authentik, BookOrbit, Uchiyomi, and Uchiyomi-X PostgreSQL dumps (uncompressed for Borg dedup)
- Omada online MongoDB dump via pinned local mongo tools container
- Suwayomi (uchiyomi-engine / uchiyomi-x-engine) on-demand GraphQL backup exports
- Mosquitto SIGUSR1 persistence flush
- Jellyfin native backup archive export
- Nextcloud maintenance mode + MariaDB logical dump with guaranteed rollback
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import zipfile

DOCKER_BIN = os.environ.get("BORGMATIC_DOCKER_BIN", "/usr/bin/docker")
STATE_DIR = Path(os.environ.get("BORGMATIC_STATE_DIR", "/var/lib/borgmatic"))
EXPORTS_DIR = Path(os.environ.get("BORGMATIC_EXPORTS_DIR", str(STATE_DIR / "exports")))
HOST_STATE_ROOT = Path(os.environ.get("BORGMATIC_HOST_STATE_ROOT", "/srv/home-lab-state"))
ARTIFACT_HASH_PATH = Path(
    os.environ.get("BORGMATIC_ARTIFACT_HASH_PATH", "/var/lib/docker-compose/current-artifact.sha256")
)
MAINTENANCE_MARKER = STATE_DIR / "nextcloud-maintenance.active"
LAST_SUCCESS_PATH = STATE_DIR / "last-success.json"

CLEAN_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/var/empty",
    "LC_ALL": "C",
    "TZ": "UTC",
}

MARIADB_CLIENT_PROLOGUE = (
    'umask 077; f=$(mktemp); trap \'rm -f "$f"\' EXIT; '
    'trap \'rm -f "$f"; exit 130\' INT; '
    'trap \'rm -f "$f"; exit 143\' TERM; '
    'trap \'rm -f "$f"; exit 129\' HUP; '
    'p=${MARIADB_ROOT_PASSWORD_FILE:-$MYSQL_ROOT_PASSWORD_FILE}; '
    r"""password=$(printf '%s' "$(cat "$p")" | """
    r"""sed ':a;$!{N;ba;};s/\\/\\\\/g;s/"/\\"/g;s/\n/\\n/g;s/\r/\\r/g;s/\t/\\t/g'); """
    'printf \'[client]\\nuser=root\\npassword="%s"\\n\' "$password" > "$f"; '
)

NEXTCLOUD_CRON_PROBE = (
    'busybox pidof php >/dev/null 2>&1; rc=$?; '
    '[ "$rc" -eq 0 ] && exit 10; '
    '[ "$rc" -eq 1 ] && exit 0; '
    'exit 2'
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


def _atomic_json(path: Path, payload: dict[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = path.with_suffix(path.suffix + ".tmp")
    raw = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _set_nextcloud_maintenance(enabled: bool) -> None:
    flag = "--on" if enabled else "--off"
    _run([DOCKER_BIN, "exec", "--user", "www-data", "nextcloud", "php", "occ", "maintenance:mode", flag], timeout=120)
    if enabled:
        MAINTENANCE_MARKER.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        MAINTENANCE_MARKER.write_text(datetime.now(timezone.utc).isoformat() + "\n", encoding="utf-8")
        os.chmod(MAINTENANCE_MARKER, 0o600)
    else:
        MAINTENANCE_MARKER.unlink(missing_ok=True)


def _wait_nextcloud_idle(timeout_seconds: int = 120) -> None:
    deadline = time.monotonic() + timeout_seconds
    mariadb_query = (
        MARIADB_CLIENT_PROLOGUE
        + 'mariadb --defaults-extra-file="$f" --connect-timeout=10 -N -B "${MARIADB_DATABASE:-$MYSQL_DATABASE}" -e '
        '"SET STATEMENT max_statement_time=15 FOR '
        "SELECT (SELECT COUNT(*) FROM information_schema.PROCESSLIST "
        "WHERE COALESCE(USER, '') != 'system user' "
        "AND COALESCE(COMMAND, '') NOT IN ('Sleep', 'Daemon') "
        "AND ID != CONNECTION_ID()) + "
        '(SELECT COUNT(*) FROM information_schema.INNODB_TRX WHERE trx_mysql_thread_id != CONNECTION_ID())"'
    )
    while True:
        cron_proc = subprocess.run(
            [DOCKER_BIN, "exec", "nextcloud-cron", "busybox", "sh", "-c", NEXTCLOUD_CRON_PROBE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
            env=CLEAN_ENV,
        )
        cron_idle = cron_proc.returncode == 0
        db_proc = subprocess.run(
            [DOCKER_BIN, "exec", "nextcloud-db", "sh", "-ec", mariadb_query],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
            env=CLEAN_ENV,
        )
        db_raw = db_proc.stdout.strip()
        db_idle = db_proc.returncode == 0 and db_raw.isdigit() and int(db_raw) == 0
        if cron_idle and db_idle:
            return
        if time.monotonic() >= deadline:
            raise HookError("nextcloud_drain_timeout")
        time.sleep(1.0)


def _dump_to_file(argv: list[str], target: Path, reason: str) -> int:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with target.open("wb") as handle:
        _run(argv, stdout_file=handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(target, 0o600)
    size = target.stat().st_size
    if size <= 0:
        raise HookError(reason)
    return size


def _dump_postgres(container: str, target: Path) -> int:
    return _dump_to_file(
        [DOCKER_BIN, "exec", container, "sh", "-ec", 'exec pg_dump -Fc -Z0 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'],
        target,
        f"empty_postgres_dump:{container}",
    )


def _dump_uchiyomi_postgres(container: str, target: Path) -> int:
    return _dump_to_file(
        [DOCKER_BIN, "exec", "--user", "node", container, "pg_dump", "-Fc", "-Z0", "-h", "/run/postgresql", "-U", "yomi", "yomi"],
        target,
        f"empty_postgres_dump:{container}",
    )


def _dump_omada_mongodb(image: str, target: Path) -> int:
    return _dump_to_file(
        [
            DOCKER_BIN,
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "container:omada",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            "65534:65534",
            "--entrypoint",
            "mongodump",
            image,
            "--host",
            "127.0.0.1",
            "--port",
            "27217",
            "--archive",
            "--quiet",
        ],
        target,
        "empty_mongodb_dump:omada",
    )


def _export_suwayomi(container: str, port: int, target: Path) -> int:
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
    return _dump_to_file(
        [DOCKER_BIN, "exec", container, "curl", "-fsS", f"http://127.0.0.1:{port}{url}"],
        target,
        f"empty_suwayomi_backup:{container}",
    )


def _dump_nextcloud_mariadb(target: Path) -> int:
    script = (
        MARIADB_CLIENT_PROLOGUE
        + "mariadb-dump --defaults-extra-file=\"$f\" --single-transaction --quick "
        "--routines --events --triggers --hex-blob --default-character-set=utf8mb4 "
        '"${MARIADB_DATABASE:-$MYSQL_DATABASE}"'
    )
    return _dump_to_file(
        [DOCKER_BIN, "exec", "nextcloud-db", "sh", "-ec", script],
        target,
        "empty_mariadb_dump:nextcloud-db",
    )


def _flush_mosquitto(timeout_seconds: int = 30) -> None:
    persistence = HOST_STATE_ROOT / "mosquitto-data/data/mosquitto.db"
    before_inode = persistence.stat().st_ino if persistence.exists() else None
    _run([DOCKER_BIN, "kill", "--signal", "USR1", "mosquitto"], timeout=30)
    deadline = time.monotonic() + timeout_seconds
    while True:
        if persistence.exists():
            info = persistence.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_size > 0 and info.st_ino != before_inode:
                return
        if time.monotonic() >= deadline:
            raise HookError("mosquitto_flush_timeout")
        time.sleep(0.1)


def _jellyfin_endpoint() -> str:
    override = os.environ.get("BORGMATIC_JELLYFIN_URL")
    if override:
        return override.rstrip("/")
    raw = _run([DOCKER_BIN, "inspect", "--format", "{{json .NetworkSettings.Ports}}", "jellyfin"], timeout=30).stdout
    try:
        bindings = json.loads(raw)["8096/tcp"]
        if not isinstance(bindings, list) or len(bindings) != 1:
            raise ValueError
        host, port = bindings[0]["HostIp"], int(bindings[0]["HostPort"])
        address = ipaddress.ip_address(host)
        if not 1 <= port <= 65535:
            raise ValueError
    except (ValueError, KeyError, TypeError) as error:
        raise HookError("jellyfin_port_binding") from error
    if address.is_unspecified:
        address = ipaddress.ip_address("127.0.0.1" if address.version == 4 else "::1")
    rendered_host = f"[{address}]" if address.version == 6 else str(address)
    return f"http://{rendered_host}:{port}"


def _export_jellyfin(target: Path) -> int:
    source = HOST_STATE_ROOT / "jellyfin-data/config"
    db_path = source / "data/jellyfin.db"
    backups_dir = source / "data/backups"
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as db:
        row = db.execute("SELECT AccessToken FROM ApiKeys ORDER BY Id LIMIT 1").fetchone()
    if not row or not row[0]:
        raise HookError("jellyfin_api_key_missing")
    before = set(backups_dir.glob("*.zip"))
    request = urllib.request.Request(
        _jellyfin_endpoint() + "/Backup/Create",
        method="POST",
        headers={
            "Authorization": f'MediaBrowser Token="{urllib.parse.quote(row[0], safe="")}"',
            "Content-Type": "application/json",
        },
        data=json.dumps({"Metadata": True, "Subtitles": True, "Trickplay": False}).encode(),
    )

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=1800) as response:
            if response.status != 200:
                raise HookError("jellyfin_backup_http_status")
            response.read(1024 * 1024)
    except (urllib.error.HTTPError, OSError) as error:
        raise HookError("jellyfin_backup_request_failed") from error

    created = set(backups_dir.glob("*.zip")) - before
    if len(created) != 1:
        raise HookError("jellyfin_backup_archive_count")
    archive = created.pop()
    with zipfile.ZipFile(archive) as zipped:
        if zipped.testzip() is not None:
            raise HookError("jellyfin_backup_corrupt")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copyfile(archive, target)
    os.chmod(target, 0o600)
    _run([DOCKER_BIN, "exec", "jellyfin", "/bin/rm", "--", f"/config/data/backups/{archive.name}"], timeout=60)
    return target.stat().st_size


def prepare(args: argparse.Namespace) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    if EXPORTS_DIR.exists():
        shutil.rmtree(EXPORTS_DIR)
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(EXPORTS_DIR, 0o700)

    try:
        exports: dict[str, int] = {}
        exports["databases/authentik.dump"] = _dump_postgres("authentik-postgres", EXPORTS_DIR / "databases/authentik.dump")
        exports["databases/bookorbit.dump"] = _dump_postgres("bookorbit-db", EXPORTS_DIR / "databases/bookorbit.dump")
        exports["databases/uchiyomi.dump"] = _dump_uchiyomi_postgres("uchiyomi", EXPORTS_DIR / "databases/uchiyomi.dump")
        exports["databases/uchiyomi-x.dump"] = _dump_uchiyomi_postgres("uchiyomi-x", EXPORTS_DIR / "databases/uchiyomi-x.dump")
        exports["databases/omada.mongo.archive"] = _dump_omada_mongodb(
            args.omada_mongodump_image, EXPORTS_DIR / "databases/omada.mongo.archive"
        )
        exports["native/uchiyomi-engine.tachibk"] = _export_suwayomi(
            "uchiyomi-engine", 4569, EXPORTS_DIR / "native/uchiyomi-engine.tachibk"
        )
        exports["native/uchiyomi-x-engine.tachibk"] = _export_suwayomi(
            "uchiyomi-x-engine", 4570, EXPORTS_DIR / "native/uchiyomi-x-engine.tachibk"
        )
        _flush_mosquitto()
        exports["native/jellyfin.zip"] = _export_jellyfin(EXPORTS_DIR / "native/jellyfin.zip")

        _set_nextcloud_maintenance(True)
        _wait_nextcloud_idle()
        exports["databases/nextcloud.sql"] = _dump_nextcloud_mariadb(EXPORTS_DIR / "databases/nextcloud.sql")

        artifact_sha256 = None
        if ARTIFACT_HASH_PATH.is_file():
            artifact_sha256 = ARTIFACT_HASH_PATH.read_text(encoding="utf-8").strip() or None

        _atomic_json(
            EXPORTS_DIR / "manifest.json",
            {
                "schema_version": 1,
                "prepared_at": datetime.now(timezone.utc).isoformat(),
                "compose_artifact_sha256": artifact_sha256,
                "exports": exports,
            },
            mode=0o600,
        )
    except BaseException:
        if MAINTENANCE_MARKER.exists():
            try:
                _set_nextcloud_maintenance(False)
            except BaseException:
                print("borgmatic_hooks=error failed_to_disable_nextcloud_maintenance", file=sys.stderr)
        raise


def cleanup(_args: argparse.Namespace) -> None:
    errors: list[str] = []
    if MAINTENANCE_MARKER.exists():
        try:
            _set_nextcloud_maintenance(False)
        except BaseException as error:
            errors.append(f"nextcloud_maintenance_off:{error}")
    if EXPORTS_DIR.exists():
        shutil.rmtree(EXPORTS_DIR, ignore_errors=False)
    if errors:
        raise HookError(";".join(errors))


def record_success(_args: argparse.Namespace) -> None:
    artifact_sha256 = None
    if ARTIFACT_HASH_PATH.is_file():
        artifact_sha256 = ARTIFACT_HASH_PATH.read_text(encoding="utf-8").strip() or None
    _atomic_json(
        LAST_SUCCESS_PATH,
        {
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "compose_artifact_sha256": artifact_sha256,
            "status": "ok",
        },
        mode=0o644,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prep = subparsers.add_parser("prepare")
    prep.add_argument("--omada-mongodump-image", required=True)
    prep.set_defaults(func=prepare)

    clean = subparsers.add_parser("cleanup")
    clean.set_defaults(func=cleanup)

    rec = subparsers.add_parser("record-success")
    rec.set_defaults(func=record_success)

    args = parser.parse_args()
    try:
        args.func(args)
    except HookError as error:
        print(f"borgmatic_hooks=failed reason={error}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
