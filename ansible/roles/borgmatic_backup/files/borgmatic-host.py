#!/usr/bin/env python3
"""Host-side Borgmatic capture, freshness observation, and local-stamp admission."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

MAX_CLOCK_SKEW_HOURS = 0.5


class HostBackupError(RuntimeError):
    """Fixed-reason host backup failure without leaking secrets."""


def _acquire_host_lock(lock_path: Path, timeout_seconds: float) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags)
    except OSError as error:
        raise HostBackupError("host_lock_unavailable") from error
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HostBackupError("host_lock_not_regular_file")
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise HostBackupError("host_lock_failed") from error
                if time.monotonic() >= deadline:
                    raise HostBackupError("host_lock_timeout") from error
                time.sleep(min(0.25, max(0.01, deadline - time.monotonic())))
    except Exception:
        os.close(fd)
        raise


def _chmod_group_read_only(repo_path: Path) -> None:
    """Apply equivalent of `chmod -R g+rX,o=` without following symlinks."""
    if not repo_path.exists():
        return

    def _apply(target: Path, is_dir: bool) -> None:
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            return
        mode = stat.S_IMODE(st.st_mode)
        if is_dir:
            new_mode = (mode & 0o7770) | 0o0050
        else:
            exec_bit = 0o0010 if (mode & 0o0111) else 0
            new_mode = (mode & 0o7770) | 0o0040 | exec_bit
        if new_mode != mode:
            os.chmod(target, new_mode)

    _apply(repo_path, repo_path.is_dir())
    if repo_path.is_dir():
        for root, dirs, files in os.walk(repo_path, followlinks=False):
            root_path = Path(root)
            for name in dirs:
                _apply(root_path / name, True)
            for name in files:
                _apply(root_path / name, False)


def _write_success_stamp(path: Path, mode_name: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp = path.with_suffix(path.suffix + ".tmp")
    payload = json.dumps(
        {
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "mode": mode_name,
        },
        sort_keys=True,
    ) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _parse_archive_timestamp(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_fresh(age_hours: float | None, max_age_hours: float) -> bool:
    return age_hours is not None and -MAX_CLOCK_SKEW_HOURS <= age_hours <= max_age_hours


def run_capture(args: argparse.Namespace) -> None:
    lock_fd = _acquire_host_lock(args.lock_path, args.lock_timeout)
    try:
        env = {
            **os.environ,
            "BORG_BASE_DIR": str(args.borg_base_dir),
            "BORGMATIC_STATE_DIR": str(args.state_dir),
        }
        create_cmd = [str(args.borgmatic_bin), "--config", str(args.config), "--verbosity", "1", "create", "--stats"]
        res = subprocess.run(create_cmd, env=env, check=False)
        if res.returncode != 0:
            raise HostBackupError(f"borgmatic_create_failed:{res.returncode}")

        if args.mode == "daily":
            maint_cmd = [
                str(args.borgmatic_bin),
                "--config",
                str(args.config),
                "--verbosity",
                "1",
                "prune",
                "compact",
                "check",
            ]
            maint = subprocess.run(maint_cmd, env=env, check=False)
            if maint.returncode != 0:
                raise HostBackupError(f"borgmatic_maintenance_failed:{maint.returncode}")

        _chmod_group_read_only(args.games_repo)
        _write_success_stamp(args.last_success_path, args.mode)
        print(f"borgmatic_host=ok command=capture mode={args.mode}")
    finally:
        os.close(lock_fd)


def run_observe(args: argparse.Namespace) -> None:
    if args.admission not in ("strict", "routine"):
        raise HostBackupError("invalid_admission_class")

    env = {
        **os.environ,
        "BORG_BASE_DIR": str(args.borg_base_dir),
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    res = subprocess.run(
        [str(args.borgmatic_bin), "--config", str(args.config), "list", "--last", "1", "--json"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise HostBackupError(f"borgmatic_list_failed:{res.returncode}")

    try:
        entries = json.loads(res.stdout)
    except json.JSONDecodeError as error:
        raise HostBackupError("borgmatic_list_invalid_json") from error

    repos_by_path: dict[str, list[dict[str, object]]] = {}
    for entry in entries:
        loc = (entry.get("repository") or {}).get("location")
        if isinstance(loc, str):
            repos_by_path[loc] = entry.get("archives") or []

    now_utc = datetime.now(timezone.utc)

    def _repo_age_hours(repo_path: str) -> float | None:
        archives = repos_by_path.get(repo_path, [])
        if not archives:
            return None
        latest = archives[-1]
        raw_ts = latest.get("time") or latest.get("start")
        if not isinstance(raw_ts, str) or not raw_ts:
            return None
        ts = _parse_archive_timestamp(raw_ts)
        return round((now_utc - ts).total_seconds() / 3600.0, 2)

    games_age = _repo_age_hours(str(args.games_repo))
    nfs_age = _repo_age_hours(str(args.nfs_repo))

    proton_age: float | None = None
    try:
        pst = os.lstat(args.proton_last_sync_path)
        if stat.S_ISREG(pst.st_mode):
            proton_age = round((time.time() - pst.st_mtime) / 3600.0, 2)
    except OSError:
        proton_age = None

    summary = {
        "admission": args.admission,
        "games_age_hours": games_age,
        "nfs_age_hours": nfs_age,
        "proton_age_hours": proton_age,
        "proton_required": bool(args.require_proton),
    }
    print(json.dumps(summary, sort_keys=True))

    games_max = args.strict_max_age_hours if args.admission == "strict" else args.routine_max_age_hours
    if not _is_fresh(games_age, games_max) or not _is_fresh(nfs_age, args.routine_max_age_hours):
        print(
            f"Borgmatic repository freshness failed "
            f"(games={games_age}h max={games_max}h, nfs={nfs_age}h max={args.routine_max_age_hours}h).",
            file=sys.stderr,
        )
        raise SystemExit(1)

    if args.require_proton and not _is_fresh(proton_age, args.proton_max_age_hours):
        print(
            f"Proton mirror sync freshness failed (age={proton_age}h max={args.proton_max_age_hours}h).",
            file=sys.stderr,
        )
        raise SystemExit(1)


def run_check_local_stamp(args: argparse.Namespace) -> None:
    config_file = args.source_repo / "config"
    if not config_file.is_file() or config_file.stat().st_size == 0:
        raise HostBackupError("local_borg_repo_unmounted_or_uninitialized")
    if not args.last_success_path.is_file():
        raise HostBackupError("local_borgmatic_success_missing")
    try:
        age_hours = (time.time() - args.last_success_path.stat().st_mtime) / 3600.0
    except OSError as error:
        raise HostBackupError("local_borgmatic_success_invalid") from error
    if not _is_fresh(age_hours, args.max_local_age_hours):
        raise HostBackupError("local_borgmatic_success_stale")
    print(json.dumps({"age_hours": round(age_hours, 2), "fresh": True}, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    capture = subparsers.add_parser("capture")
    capture.add_argument("--mode", choices=("create", "daily"), required=True)
    capture.add_argument("--lock-path", type=Path, default=Path("/var/lib/home-lab/host.lock"))
    capture.add_argument("--lock-timeout", type=float, default=300.0)
    capture.add_argument("--borgmatic-bin", type=Path, default=Path("/opt/borgmatic/bin/borgmatic"))
    capture.add_argument("--config", type=Path, default=Path("/etc/borgmatic/config.yaml"))
    capture.add_argument("--games-repo", type=Path, default=Path("/mnt/games/borg/home-lab"))
    capture.add_argument("--last-success-path", type=Path, default=Path("/var/lib/borgmatic/last-success.json"))
    capture.add_argument("--borg-base-dir", type=Path, default=Path("/var/cache/borgmatic"))
    capture.add_argument("--state-dir", type=Path, default=Path("/var/lib/borgmatic"))
    capture.set_defaults(func=run_capture)

    observe = subparsers.add_parser("observe")
    observe.add_argument("--admission", choices=("strict", "routine"), default="strict")
    observe.add_argument("--borgmatic-bin", type=Path, default=Path("/opt/borgmatic/bin/borgmatic"))
    observe.add_argument("--config", type=Path, default=Path("/etc/borgmatic/config.yaml"))
    observe.add_argument("--borg-base-dir", type=Path, default=Path("/var/cache/borgmatic"))
    observe.add_argument("--games-repo", type=Path, default=Path("/mnt/games/borg/home-lab"))
    observe.add_argument("--nfs-repo", type=Path, default=Path("/mnt/storage/borg/home-lab"))
    observe.add_argument("--proton-last-sync-path", type=Path, default=Path("/var/lib/proton-backup/last-sync.json"))
    observe.add_argument("--strict-max-age-hours", type=float, default=24.0)
    observe.add_argument("--routine-max-age-hours", type=float, default=48.0)
    observe.add_argument("--proton-max-age-hours", type=float, default=48.0)
    observe.add_argument("--require-proton", action=argparse.BooleanOptionalAction, default=True)
    observe.set_defaults(func=run_observe)

    stamp = subparsers.add_parser("check-local-stamp")
    stamp.add_argument("--source-repo", type=Path, default=Path("/mnt/games/borg/home-lab"))
    stamp.add_argument("--last-success-path", type=Path, default=Path("/var/lib/borgmatic/last-success.json"))
    stamp.add_argument("--max-local-age-hours", type=float, default=48.0)
    stamp.set_defaults(func=run_check_local_stamp)

    args = parser.parse_args()
    try:
        args.func(args)
    except HostBackupError as error:
        print(f"borgmatic_host=failed reason={error}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
