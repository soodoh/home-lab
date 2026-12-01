#!/usr/bin/env python3
"""Guarded rclone mirror of the verified local Borg repository to Proton Drive."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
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


def _remote_target(remote_root: str, subdir: str) -> str:
    return f"{remote_root.rstrip('/')}/{subdir.lstrip('/')}"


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


def _proc_io_bytes(pid: int) -> tuple[int, int] | None:
    """Read (read_bytes, wchar) from Linux /proc/<pid>/io; None if unavailable."""
    io_path = Path(f"/proc/{pid}/io")
    if not io_path.is_file():
        return None
    read_bytes = 0
    wchar = 0
    try:
        for line in io_path.read_text(encoding="utf-8").splitlines():
            key, _, raw = line.partition(":")
            if key == "read_bytes":
                read_bytes = int(raw.strip())
            elif key == "wchar":
                wchar = int(raw.strip())
    except (OSError, ValueError):
        return None
    return (read_bytes, wchar)


def _terminate_process(proc: subprocess.Popen[Any]) -> None:
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)
    except OSError:
        pass


def _run_rclone(
    argv: list[str],
    env: dict[str, str],
    timeout: int,
    *,
    stall_timeout: int = 300,
    stall_min_bytes: int = 32 * 1024 * 1024,
    poll_interval: float = 15.0,
    max_stalls: int = 20,
) -> None:
    deadline = None if timeout <= 0 else time.monotonic() + timeout
    consecutive_stalls = 0
    attempt = 0

    while True:
        attempt += 1
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=None,
                env=env,
            )
        except OSError as error:
            raise SyncError("rclone_execution_failed") from error

        start_io = _proc_io_bytes(proc.pid)
        last_io = start_io
        last_progress = time.monotonic()
        stalled = False

        while True:
            rc = proc.poll()
            if rc is not None:
                break
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                _terminate_process(proc)
                raise SyncError("rclone_timeout")
            if stall_timeout > 0:
                current_io = _proc_io_bytes(proc.pid)
                if current_io is not None and last_io is not None:
                    if current_io[0] - last_io[0] >= stall_min_bytes:
                        last_io = current_io
                        last_progress = now
                if now - last_progress >= stall_timeout:
                    stalled = True
                    _terminate_process(proc)
                    break
            sleep_for = poll_interval
            if deadline is not None:
                sleep_for = min(sleep_for, max(0.1, deadline - time.monotonic()))
            if stall_timeout > 0:
                sleep_for = min(sleep_for, max(0.1, stall_timeout - (time.monotonic() - last_progress)))
            time.sleep(sleep_for)

        if not stalled:
            if rc == 0:
                return
            raise SyncError(f"rclone_failed:{rc}")

        made_meaningful_progress = (
            start_io is not None
            and last_io is not None
            and (last_io[0] - start_io[0] >= 100 * 1024 * 1024 or last_io[1] - start_io[1] >= 100 * 1024 * 1024)
        )
        consecutive_stalls = 1 if made_meaningful_progress else consecutive_stalls + 1
        print(
            f"borg_proton_sync=stall_detected attempt={attempt} consecutive={consecutive_stalls} restarting_rclone=true",
            file=sys.stderr,
            flush=True,
        )
        if consecutive_stalls > max_stalls:
            raise SyncError("rclone_stalled_repeatedly")
        time.sleep(min(10.0, poll_interval))


def run_sync(args: argparse.Namespace) -> None:
    stamp = _require_verified_local_repo(
        args.source_repo,
        args.last_success_path,
        args.max_local_age_hours,
    )
    env = _rclone_env(args.rclone_config)
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%dT%H-%M-%SZ")
    destination = _remote_target(args.remote_root, args.repo_subdir)
    backup_dir = _remote_target(args.remote_root, f"{args.trash_subdir}/{timestamp}")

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
        "10",
        "--low-level-retries",
        "20",
        "--contimeout",
        "60s",
        "--timeout",
        "300s",
        "--stats",
        "2m",
        "--stats-one-line",
        "--stats-log-level",
        "NOTICE",
    ]
    _run_rclone(
        argv,
        env,
        timeout=args.timeout_seconds,
        stall_timeout=args.stall_timeout_seconds,
        stall_min_bytes=args.stall_min_bytes,
        poll_interval=args.stall_poll_seconds,
        max_stalls=args.max_stalls,
    )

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
    destination = _remote_target(args.remote_root, args.repo_subdir)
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
    _run_rclone(argv, env, timeout=args.timeout_seconds, stall_timeout=0)
    print("borg_proton_sync=ok mode=check")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rclone-bin", type=Path, default=Path("/usr/local/bin/rclone"))
    parser.add_argument("--rclone-config", type=Path, default=Path("/var/lib/proton-backup/rclone.conf"))
    parser.add_argument("--source-repo", type=Path, default=Path("/mnt/games/borg/home-lab"))
    parser.add_argument("--last-success-path", type=Path, default=Path("/var/lib/borgmatic/last-success.json"))
    parser.add_argument("--last-sync-path", type=Path, default=Path("/var/lib/proton-backup/last-sync.json"))
    parser.add_argument("--remote-root", default="proton-backup:Backups")
    parser.add_argument("--repo-subdir", default="home-lab-borg")
    parser.add_argument("--trash-subdir", default="home-lab-borg-trash")
    parser.add_argument("--transfers", type=int, default=2)
    parser.add_argument("--max-delete", type=int, default=500)
    parser.add_argument("--max-local-age-hours", type=float, default=48.0)
    parser.add_argument("--timeout-seconds", type=int, default=0)
    parser.add_argument("--stall-timeout-seconds", type=int, default=300)
    parser.add_argument("--stall-min-bytes", type=int, default=32 * 1024 * 1024)
    parser.add_argument("--stall-poll-seconds", type=float, default=15.0)
    parser.add_argument("--max-stalls", type=int, default=20)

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
