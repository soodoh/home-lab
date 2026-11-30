#!/usr/bin/env python3
"""Guarded rclone mirror of the verified local Borg repository to Proton Drive."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any


class SyncError(RuntimeError):
    """Fixed-reason failure that never prints credentials or private paths."""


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


def _chunker_target(remote_root: str, subdir: str, chunk_size: str) -> str:
    return (
        f":chunker,remote='{remote_root}',chunk_size={chunk_size},"
        "hash_type=sha1,meta_format=simplejson,start_from=1,"
        f"name_format=*.rclone_chunk.###,transactions=rename,fail_hard=true:{subdir}"
    )


def _require_verified_local_repo(
    source_repo: Path,
    last_success_path: Path,
    max_local_age_hours: float,
) -> dict[str, Any]:
    config_file = source_repo / "config"
    if not config_file.is_file() or config_file.stat().st_size == 0:
        raise SyncError("local_borg_repo_unmounted_or_uninitialized")
    if not last_success_path.is_file():
        raise SyncError("local_borgmatic_success_missing")
    try:
        stamp = json.loads(last_success_path.read_text(encoding="utf-8"))
        completed_at = datetime.fromisoformat(stamp["completed_at"])
        if completed_at.tzinfo is None:
            completed_at = completed_at.replace(tzinfo=timezone.utc)
        if stamp.get("status") != "ok":
            raise ValueError("status_not_ok")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SyncError("local_borgmatic_success_invalid") from error

    age_hours = (datetime.now(timezone.utc) - completed_at).total_seconds() / 3600.0
    if age_hours < -0.5 or age_hours > max_local_age_hours:
        raise SyncError("local_borgmatic_success_stale")
    return stamp


def _rclone_env(rclone_config: Path) -> dict[str, str]:
    if not rclone_config.is_file():
        raise SyncError("rclone_config_missing")
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(rclone_config.parent),
        "LC_ALL": "C",
        "TZ": "UTC",
        "RCLONE_CONFIG": str(rclone_config),
    }


RCLONE_EXIT_MAX_TRANSFER = 8


def _run_rclone(
    argv: list[str],
    env: dict[str, str],
    timeout: int,
    *,
    allow_exit_codes: tuple[int, ...] = (0,),
) -> int:
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=None if timeout <= 0 else timeout,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SyncError("rclone_execution_failed") from error
    if result.returncode not in allow_exit_codes:
        tail = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()][-5:]
        for line in tail:
            print(f"borg_proton_sync=rclone_stderr {line}", file=sys.stderr)
        raise SyncError(f"rclone_failed:{result.returncode}")
    return result.returncode


def run_sync(args: argparse.Namespace) -> None:
    stamp = _require_verified_local_repo(
        args.source_repo,
        args.last_success_path,
        args.max_local_age_hours,
    )
    env = _rclone_env(args.rclone_config)
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%dT%H-%M-%SZ")
    destination = _chunker_target(args.remote_root, args.repo_subdir, args.chunk_size)
    backup_dir = _chunker_target(args.remote_root, f"{args.trash_subdir}/{timestamp}", args.chunk_size)

    argv = [
        str(args.rclone_bin),
        "sync",
        str(args.source_repo),
        destination,
        "--backup-dir",
        backup_dir,
        "--max-delete",
        str(args.max_delete),
        "--transfers",
        str(args.transfers),
        "--checkers",
        "4",
        "--retries",
        "5",
        "--low-level-retries",
        "10",
        "--contimeout",
        "60s",
        "--timeout",
        "300s",
    ]
    if args.max_transfer:
        argv.extend(["--max-transfer", args.max_transfer, "--cutoff-mode", "SOFT"])

    for batch in range(1, args.max_batches + 1):
        rc = _run_rclone(
            argv,
            env,
            timeout=args.timeout_seconds,
            allow_exit_codes=(0, RCLONE_EXIT_MAX_TRANSFER) if args.max_transfer else (0,),
        )
        if rc == 0:
            break
        print(f"borg_proton_sync=batch_complete batch={batch} limit={args.max_transfer}", flush=True)
    else:
        raise SyncError("max_batches_exceeded")

    _atomic_json(
        args.last_sync_path,
        {
            "mode": "sync",
            "status": "ok",
            "synced_at": datetime.now(timezone.utc).isoformat(),
            "local_completed_at": stamp["completed_at"],
            "compose_artifact_sha256": stamp.get("compose_artifact_sha256"),
        },
        mode=0o644,
    )
    print("borg_proton_sync=ok mode=sync")


def run_check(args: argparse.Namespace) -> None:
    _require_verified_local_repo(
        args.source_repo,
        args.last_success_path,
        args.max_local_age_hours,
    )
    env = _rclone_env(args.rclone_config)
    destination = _chunker_target(args.remote_root, args.repo_subdir, args.chunk_size)
    argv = [
        str(args.rclone_bin),
        "check",
        str(args.source_repo),
        destination,
        "--one-way",
        "--checkers",
        "4",
        "--retries",
        "5",
        "--low-level-retries",
        "10",
    ]
    _run_rclone(argv, env, timeout=args.timeout_seconds)
    print("borg_proton_sync=ok mode=check")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rclone-bin", type=Path, default=Path("/usr/local/bin/rclone"))
    parser.add_argument("--rclone-config", type=Path, default=Path("/var/lib/restic-proton/rclone.conf"))
    parser.add_argument("--source-repo", type=Path, default=Path("/mnt/games/borg/home-lab"))
    parser.add_argument("--last-success-path", type=Path, default=Path("/var/lib/borgmatic/last-success.json"))
    parser.add_argument("--last-sync-path", type=Path, default=Path("/var/lib/borg-proton/last-sync.json"))
    parser.add_argument("--remote-root", default="proton-backup:Backups")
    parser.add_argument("--repo-subdir", default="home-lab-borg")
    parser.add_argument("--trash-subdir", default="home-lab-borg-trash")
    parser.add_argument("--chunk-size", default="3MiB")
    parser.add_argument("--transfers", type=int, default=6)
    parser.add_argument("--max-transfer", default="10G")
    parser.add_argument("--max-batches", type=int, default=100)
    parser.add_argument("--max-delete", type=int, default=500)
    parser.add_argument("--max-local-age-hours", type=float, default=48.0)
    parser.add_argument("--timeout-seconds", type=int, default=0)

    subparsers = parser.add_subparsers(dest="command", required=True)
    sync_parser = subparsers.add_parser("sync")
    sync_parser.set_defaults(func=run_sync)
    check_parser = subparsers.add_parser("check")
    check_parser.set_defaults(func=run_check)

    args = parser.parse_args()
    try:
        args.func(args)
    except SyncError as error:
        print(f"borg_proton_sync=failed reason={error}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
