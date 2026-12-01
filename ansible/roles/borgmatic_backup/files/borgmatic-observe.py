#!/usr/bin/env python3
"""Lightweight Borgmatic + Proton freshness observer for backup admission."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _inspect_borg_repo(
    borg_bin: Path,
    passphrase_path: Path,
    repo_path: Path,
    max_age_hours: float,
    now: datetime,
) -> dict[str, Any]:
    if not (repo_path / "config").is_file():
        return {"ok": False, "reason": "repository_uninitialized_or_unmounted"}
    base_dir = os.environ.get("BORG_BASE_DIR") or (
        "/var/cache/borgmatic" if os.access("/var/cache/borgmatic", os.W_OK) else None
    )
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": os.environ.get("HOME") or "/root",
        "LC_ALL": "C",
        "TZ": "UTC",
        "BORG_PASSCOMMAND": f"cat {passphrase_path}",
        "BORG_RELOCATED_REPO_ACCESS_IS_OK": "no",
        "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "no",
    }
    if base_dir:
        env["BORG_BASE_DIR"] = base_dir
    try:
        result = subprocess.run(
            [str(borg_bin), "list", "--last", "1", "--json", str(repo_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "reason": "borg_list_execution_failed"}
    if result.returncode != 0:
        return {"ok": False, "reason": f"borg_list_failed:{result.returncode}"}
    try:
        data = json.loads(result.stdout)
        archives = data.get("archives", [])
    except (ValueError, AttributeError):
        return {"ok": False, "reason": "borg_list_invalid_json"}
    if not archives:
        return {"ok": False, "reason": "no_archives"}
    latest = archives[-1]
    timestamp_raw = latest.get("time") or latest.get("start")
    if not isinstance(timestamp_raw, str):
        return {"ok": False, "reason": "archive_timestamp_missing"}
    try:
        archive_time = _parse_iso(timestamp_raw)
    except ValueError:
        return {"ok": False, "reason": "archive_timestamp_invalid"}
    age_hours = (now - archive_time).total_seconds() / 3600.0
    fresh = -0.5 <= age_hours <= max_age_hours
    return {
        "ok": fresh,
        "reason": "ok" if fresh else "archive_stale",
        "latest_archive": latest.get("name"),
        "archive_time": archive_time.isoformat(),
        "age_hours": round(age_hours, 2),
    }


def _inspect_proton_sync(
    last_sync_path: Path,
    max_age_hours: float,
    now: datetime,
) -> dict[str, Any]:
    if not last_sync_path.is_file():
        return {"ok": False, "reason": "proton_sync_stamp_missing"}
    try:
        stamp = json.loads(last_sync_path.read_text(encoding="utf-8"))
        if stamp.get("status") != "ok":
            return {"ok": False, "reason": "proton_sync_status_not_ok"}
        synced_at = _parse_iso(stamp["synced_at"])
    except (OSError, ValueError, KeyError, TypeError):
        return {"ok": False, "reason": "proton_sync_stamp_invalid"}
    age_hours = (now - synced_at).total_seconds() / 3600.0
    fresh = -0.5 <= age_hours <= max_age_hours
    return {
        "ok": fresh,
        "reason": "ok" if fresh else "proton_sync_stale",
        "synced_at": synced_at.isoformat(),
        "local_completed_at": stamp.get("local_completed_at"),
        "age_hours": round(age_hours, 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--borg-bin", type=Path, default=Path("/usr/bin/borg"))
    parser.add_argument("--passphrase-path", type=Path, default=Path("/etc/home-lab/borg/passphrase"))
    parser.add_argument("--games-repo", type=Path, default=Path("/mnt/games/borg/home-lab"))
    parser.add_argument("--nfs-repo", type=Path, default=Path("/mnt/storage/borg/home-lab"))
    parser.add_argument("--proton-last-sync-path", type=Path, default=Path("/var/lib/proton-backup/last-sync.json"))
    parser.add_argument("--admission", choices=("strict", "routine"), default="strict")
    parser.add_argument("--strict-max-age-hours", type=float, default=24.0)
    parser.add_argument("--routine-max-age-hours", type=float, default=48.0)
    parser.add_argument("--proton-max-age-hours", type=float, default=48.0)
    parser.add_argument("--skip-proton", action="store_true")
    args = parser.parse_args()

    now = datetime.now(timezone.utc)
    local_limit = args.strict_max_age_hours if args.admission == "strict" else args.routine_max_age_hours

    if not args.passphrase_path.is_file():
        print(json.dumps({"status": "failed", "reason": "passphrase_missing"}))
        raise SystemExit(1)

    games = _inspect_borg_repo(args.borg_bin, args.passphrase_path, args.games_repo, local_limit, now)
    nfs = _inspect_borg_repo(args.borg_bin, args.passphrase_path, args.nfs_repo, args.routine_max_age_hours, now)
    proton = _inspect_proton_sync(args.proton_last_sync_path, args.proton_max_age_hours, now)

    failures: list[str] = []
    warnings: list[str] = []
    if not games["ok"]:
        failures.append(f"games:{games['reason']}")
    if not nfs["ok"]:
        failures.append(f"nfs:{nfs['reason']}")
    if not proton["ok"]:
        if args.skip_proton:
            warnings.append(f"proton:{proton['reason']}")
        else:
            failures.append(f"proton:{proton['reason']}")

    report = {
        "status": "ok" if not failures else "failed",
        "admission": args.admission,
        "observed_at": now.isoformat(),
        "repositories": {"games": games, "nfs": nfs},
        "proton": proton,
        "warnings": warnings,
        "failures": failures,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
