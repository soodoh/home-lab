#!/usr/bin/env python3
"""Behavior tests for the Borgmatic Proton mirror, capture, observer, and templates."""

from __future__ import annotations

import configparser
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from jinja2 import Environment, FileSystemLoader
import yaml

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "ansible/roles/borgmatic_backup"
SYNC_SCRIPT = ROLE / "files/borg-proton-sync.py"


class BorgProtonSyncBehaviorTest(unittest.TestCase):
    def test_sync_guard_and_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            source_repo = tmp / "games/borg/home-lab"
            source_repo.mkdir(parents=True)
            rclone_conf = tmp / "rclone.conf"
            rclone_conf.write_text("[proton-backup]\ntype = memory\n", encoding="utf-8")
            last_success = tmp / "last-success.json"
            last_sync = tmp / "last-sync.json"
            captured = tmp / "rclone-args.json"

            fake_rclone = tmp / "rclone"
            fake_rclone.write_text(
                f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
Path({str(captured)!r}).write_text(json.dumps({{"argv": sys.argv[1:], "rclone_config": os.environ.get("RCLONE_CONFIG")}}))
""",
                encoding="utf-8",
            )
            fake_rclone.chmod(0o755)

            base_cmd = [
                sys.executable,
                str(SYNC_SCRIPT),
                "--rclone-bin",
                str(fake_rclone),
                "--rclone-config",
                str(rclone_conf),
                "--source-repo",
                str(source_repo),
                "--last-success-path",
                str(last_success),
                "--last-sync-path",
                str(last_sync),
            ]

            # Missing repo config must refuse
            res = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borg_repo_unmounted_or_uninitialized", res.stderr)

            # Empty repo config must refuse
            (source_repo / "config").write_text("", encoding="utf-8")
            res = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borg_repo_unmounted_or_uninitialized", res.stderr)

            # Repo exists, but local success stamp missing -> refuse
            (source_repo / "config").write_text("[repository]\nid = deadbeef\n", encoding="utf-8")
            res = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_missing", res.stderr)

            # Stale local success stamp -> refuse
            last_success.touch()
            stale_epoch = time.time() - 72 * 3600
            os.utime(last_success, (stale_epoch, stale_epoch))
            res = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_stale", res.stderr)

            # Future-skewed local success stamp (>0.5h ahead) -> refuse
            future_epoch = time.time() + 2 * 3600
            os.utime(last_success, (future_epoch, future_epoch))
            res = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_stale", res.stderr)

            # Fresh stamp -> runs guarded rclone sync and updates last-sync stamp
            last_success.touch()
            res = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            call = json.loads(captured.read_text(encoding="utf-8"))
            self.assertEqual(call["rclone_config"], str(rclone_conf))
            self.assertEqual(call["argv"][0], "sync")
            self.assertEqual(call["argv"][2], "proton-backup:Backups/home-lab-borg")
            self.assertIn("--max-delete", call["argv"])
            self.assertIn("--transfers", call["argv"])
            self.assertEqual(call["argv"][call["argv"].index("--transfers") + 1], "2")
            self.assertIn("--backup-dir", call["argv"])
            backup_dir_val = call["argv"][call["argv"].index("--backup-dir") + 1]
            self.assertTrue(backup_dir_val.startswith("proton-backup:Backups/home-lab-borg-trash/"))
            self.assertTrue(last_sync.is_file())
            self.assertEqual(last_sync.stat().st_mode & 0o777, 0o644)
            self.assertLess(abs(time.time() - last_sync.stat().st_mtime), 60)

            # Stall watchdog kills a hung rclone process and succeeds on retry
            attempts_file = tmp / "stall-attempts"
            hanging_rclone = tmp / "hanging-rclone"
            hanging_rclone.write_text(
                f"""#!{sys.executable}
import sys, time
from pathlib import Path
p = Path({str(attempts_file)!r})
n = int(p.read_text()) + 1 if p.exists() else 1
p.write_text(str(n))
if n == 1:
    time.sleep(30)
sys.exit(0)
""",
                encoding="utf-8",
            )
            hanging_rclone.chmod(0o755)
            stall_cmd = [
                sys.executable,
                str(SYNC_SCRIPT),
                "--rclone-bin",
                str(hanging_rclone),
                "--rclone-config",
                str(rclone_conf),
                "--source-repo",
                str(source_repo),
                "--last-success-path",
                str(last_success),
                "--last-sync-path",
                str(last_sync),
                "--stall-timeout-seconds",
                "1",
                "--stall-poll-seconds",
                "0.2",
            ]
            stalled = subprocess.run(stall_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(stalled.returncode, 0, stalled.stderr)
            self.assertIn("borg_proton_sync=stall_detected", stalled.stderr)
            self.assertEqual(int(attempts_file.read_text()), 2)

    def test_check_mode_guard_and_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            source_repo = tmp / "games/borg/home-lab"
            source_repo.mkdir(parents=True)
            rclone_conf = tmp / "rclone.conf"
            rclone_conf.write_text("[proton-backup]\ntype = memory\n", encoding="utf-8")
            last_success = tmp / "last-success.json"
            last_sync = tmp / "last-sync.json"
            captured = tmp / "rclone-check-args.json"

            fake_rclone = tmp / "rclone"
            fake_rclone.write_text(
                f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
Path({str(captured)!r}).write_text(json.dumps({{"argv": sys.argv[1:], "rclone_config": os.environ.get("RCLONE_CONFIG")}}))
""",
                encoding="utf-8",
            )
            fake_rclone.chmod(0o755)

            def run_check(stamp_path: Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        sys.executable,
                        str(SYNC_SCRIPT),
                        "--mode",
                        "check",
                        "--rclone-bin",
                        str(fake_rclone),
                        "--rclone-config",
                        str(rclone_conf),
                        "--source-repo",
                        str(source_repo),
                        "--last-success-path",
                        str(stamp_path),
                        "--last-sync-path",
                        str(last_sync),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # Missing or empty repo config must refuse
            res = run_check(last_success)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borg_repo_unmounted_or_uninitialized", res.stderr)
            (source_repo / "config").write_text("", encoding="utf-8")
            res = run_check(last_success)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borg_repo_unmounted_or_uninitialized", res.stderr)

            (source_repo / "config").write_text("[repository]\nid = deadbeef\n", encoding="utf-8")

            # Missing stamp must refuse
            res = run_check(last_success)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_missing", res.stderr)

            # Stale (>48h) stamp must refuse
            last_success.touch()
            stale_epoch = time.time() - 72 * 3600
            os.utime(last_success, (stale_epoch, stale_epoch))
            res = run_check(last_success)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_stale", res.stderr)

            # Future-skewed (>+0.5h) stamp must refuse
            future_epoch = time.time() + 2 * 3600
            os.utime(last_success, (future_epoch, future_epoch))
            res = run_check(last_success)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_stale", res.stderr)

            # Symlinked stamp must refuse even when target is fresh
            fresh_epoch = time.time() - 3600
            os.utime(last_success, (fresh_epoch, fresh_epoch))
            link_stamp = tmp / "link-success.json"
            link_stamp.symlink_to(last_success)
            res = run_check(link_stamp)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_missing", res.stderr)

            # Fresh stamp runs rclone check --one-way without touching last-sync stamp
            res = run_check(last_success)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("borg_proton_sync=ok mode=check", res.stdout)
            call = json.loads(captured.read_text(encoding="utf-8"))
            self.assertEqual(call["rclone_config"], str(rclone_conf))
            self.assertEqual(call["argv"][:4], ["check", str(source_repo), "proton-backup:Backups/home-lab-borg", "--one-way"])
            self.assertFalse(last_sync.exists())


class BorgmaticObserveBehaviorTest(unittest.TestCase):
    def test_observe_strict_routine_proton_and_clock_skew(self) -> None:
        ansible_playbook = shutil.which("ansible-playbook")
        if not ansible_playbook:
            self.skipTest("ansible-playbook is required to test native observe.yml")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            games_repo = str(tmp / "games")
            nfs_repo = str(tmp / "nfs")
            proton_sync = tmp / "last-sync.json"
            payload_file = tmp / "borgmatic-list.json"
            checker = tmp / "backup-admission"
            checker.write_text(
                f"#!/bin/sh\nexec {shlex.quote(sys.executable)} "
                f"{shlex.quote(str(ROLE / 'files/backup-admission.py'))} \"$@\"\n",
                encoding="utf-8",
            )
            checker.chmod(0o700)

            fake_borgmatic = tmp / "borgmatic"
            fake_borgmatic.write_text(
                f"#!{sys.executable}\nfrom pathlib import Path\nprint(Path({str(payload_file)!r}).read_text())\n",
                encoding="utf-8",
            )
            fake_borgmatic.chmod(0o755)

            def write_archives(games_delta_hours: float | None, nfs_delta_hours: float | None) -> None:
                now = datetime.now(timezone.utc)
                entries = [
                    {
                        "repository": {"location": games_repo},
                        "archives": (
                            []
                            if games_delta_hours is None
                            else [
                                {
                                    "name": "home-lab-games",
                                    "time": (now - timedelta(hours=games_delta_hours)).strftime("%Y-%m-%dT%H:%M:%S.000000"),
                                }
                            ]
                        ),
                    },
                    {
                        "repository": {"location": nfs_repo},
                        "archives": (
                            []
                            if nfs_delta_hours is None
                            else [
                                {
                                    "name": "home-lab-nfs",
                                    "time": (now - timedelta(hours=nfs_delta_hours)).strftime("%Y-%m-%dT%H:%M:%S.000000"),
                                }
                            ]
                        ),
                    },
                ]
                payload_file.write_text(json.dumps(entries), encoding="utf-8")

            def run_observe(admission: str, require_proton: bool = True, *, check_mode: bool = False) -> subprocess.CompletedProcess[str]:
                play = tmp / "observe.yml"
                play.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "hosts": "localhost",
                                "gather_facts": False,
                                "vars": {
                                    "ansible_become": False,
                                    "ansible_python_interpreter": sys.executable,
                                    "borgmatic_backup_libexec_dir": str(tmp),
                                    "borgmatic_backup_bin": str(fake_borgmatic),
                                    "borgmatic_backup_config_path": str(tmp / "config.yaml"),
                                    "borgmatic_backup_cache_dir": str(tmp / "cache"),
                                    "borgmatic_backup_games_repository_path": games_repo,
                                    "borgmatic_backup_nfs_repository_path": nfs_repo,
                                    "borgmatic_backup_proton_last_sync_path": str(proton_sync),
                                    "borgmatic_backup_observe_admission": admission,
                                    "borgmatic_backup_observe_require_proton": require_proton,
                                },
                                "tasks": [
                                    {
                                        "ansible.builtin.include_role": {
                                            "name": "borgmatic_backup",
                                            "tasks_from": "observe",
                                            "apply": {"become": False},
                                        }
                                    }
                                ],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                return subprocess.run(
                    [ansible_playbook, "-i", "localhost,", "-c", "local", *(["--check"] if check_mode else []), str(play)],
                    cwd=ROOT,
                    env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_NOCOLOR": "1"},
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )

            write_archives(games_delta_hours=30, nfs_delta_hours=6)
            proton_sync.touch()
            sync_epoch = time.time() - 5 * 3600
            os.utime(proton_sync, (sync_epoch, sync_epoch))

            # 30h old games archive fails strict (24h) but passes routine (48h)
            strict = run_observe("strict")
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn('"status": "stale"', strict.stdout)
            self.assertIn("Borgmatic backup admission refused", strict.stdout)

            routine = run_observe("routine", check_mode=True)
            self.assertEqual(routine.returncode, 0, routine.stdout + routine.stderr)
            self.assertIn('"status": "fresh"', routine.stdout)

            # Future-skewed Proton stamp (>0.5h ahead) fails proton freshness guard
            future_epoch = time.time() + 2 * 3600
            os.utime(proton_sync, (future_epoch, future_epoch))
            skewed_p = run_observe("routine", require_proton=True)
            self.assertNotEqual(skewed_p.returncode, 0)
            self.assertIn('"status": "future"', skewed_p.stdout)

            # Missing Proton stamp fails unless require_proton is false
            proton_sync.unlink()
            missing_p = run_observe("routine", require_proton=True)
            self.assertNotEqual(missing_p.returncode, 0)
            self.assertIn('"status": "missing"', missing_p.stdout)

            skip_p = run_observe("routine", require_proton=False)
            self.assertEqual(skip_p.returncode, 0, skip_p.stdout + skip_p.stderr)

            # Future-skewed archive (>0.5h ahead) fails repository freshness guard
            write_archives(games_delta_hours=-2, nfs_delta_hours=6)
            skewed_repo = run_observe("routine", require_proton=False)
            self.assertNotEqual(skewed_repo.returncode, 0)
            self.assertIn('"status": "future"', skewed_repo.stdout)

            # Missing archives fail repository freshness guard
            write_archives(games_delta_hours=None, nfs_delta_hours=6)
            empty_repo = run_observe("routine", require_proton=False)
            self.assertNotEqual(empty_repo.returncode, 0)
            self.assertIn('"status": "missing"', empty_repo.stdout)


class BorgmaticFreshCaptureBehaviorTest(unittest.TestCase):
    def test_fresh_capture_enforces_lock_and_writes_atomic_stamp(self) -> None:
        ansible_playbook = shutil.which("ansible-playbook")
        if not ansible_playbook:
            self.skipTest("ansible-playbook is required to test native fresh.yml")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            lock_path = tmp / "synthetic backup" / "host.lock"
            lock_path.parent.mkdir(parents=True)
            last_success = tmp / "state/last-success.json"
            calls_log = tmp / "borgmatic-calls.jsonl"

            fake_borgmatic = tmp / "borgmatic"
            fake_borgmatic.write_text(
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
with Path({str(calls_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
""",
                encoding="utf-8",
            )
            fake_borgmatic.chmod(0o755)

            # Portable fcntl.flock shim matching /usr/bin/flock --exclusive --timeout N FD
            fake_flock = tmp / "flock"
            fake_flock.write_text(
                f"""#!{sys.executable}
import argparse, errno, fcntl, sys, time
parser = argparse.ArgumentParser()
parser.add_argument("--exclusive", action="store_true")
parser.add_argument("--timeout", type=float, default=0.0)
parser.add_argument("fd", type=int)
args = parser.parse_args()
deadline = time.monotonic() + max(0.0, args.timeout)
while True:
    try:
        fcntl.flock(args.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sys.exit(0)
    except OSError as err:
        if err.errno not in (errno.EACCES, errno.EAGAIN):
            sys.exit(1)
        if time.monotonic() >= deadline:
            sys.exit(1)
        time.sleep(0.05)
""",
                encoding="utf-8",
            )
            fake_flock.chmod(0o755)

            def run_fresh(target_lock: Path, timeout: str = "0.2") -> subprocess.CompletedProcess[str]:
                play = tmp / "fresh.yml"
                play.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "hosts": "localhost",
                                "gather_facts": False,
                                "vars": {
                                    "ansible_become": False,
                                    "ansible_python_interpreter": sys.executable,
                                    "host_primitives_lock_path": str(target_lock),
                                    "borgmatic_backup_flock_bin": str(fake_flock),
                                    "borgmatic_backup_flock_timeout": timeout,
                                    "borgmatic_backup_bin": str(fake_borgmatic),
                                    "borgmatic_backup_config_path": str(tmp / "config.yaml"),
                                    "borgmatic_backup_cache_dir": str(tmp / "cache"),
                                    "borgmatic_backup_state_dir": str(tmp / "state"),
                                    "borgmatic_backup_last_success_path": str(last_success),
                                },
                                "tasks": [
                                    {
                                        "ansible.builtin.include_role": {
                                            "name": "borgmatic_backup",
                                            "tasks_from": "fresh",
                                            "apply": {"become": False},
                                        }
                                    }
                                ],
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
                return subprocess.run(
                    [ansible_playbook, "-i", "localhost,", "-c", "local", str(play)],
                    cwd=ROOT,
                    env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_NOCOLOR": "1"},
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )

            # Missing host lock must fail without creating it
            missing_res = run_fresh(lock_path)
            self.assertNotEqual(missing_res.returncode, 0)
            self.assertFalse(lock_path.exists())
            self.assertFalse(calls_log.exists())

            lock_path.write_text("", encoding="utf-8")

            # Symlinked host lock must be refused
            link_lock = tmp / "link.lock"
            link_lock.symlink_to(lock_path)
            sym_res = run_fresh(link_lock)
            self.assertNotEqual(sym_res.returncode, 0)
            self.assertFalse(calls_log.exists())

            # Contended host lock times out without running borgmatic
            with lock_path.open("rb") as holder:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    contended = run_fresh(lock_path, timeout="0.2")
                finally:
                    fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
            self.assertNotEqual(contended.returncode, 0)
            self.assertFalse(calls_log.exists())

            # Uncontended host lock runs create --stats and updates 0644 freshness stamp
            ok_res = run_fresh(lock_path)
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
            calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][-2:], ["create", "--stats"])
            self.assertTrue(last_success.is_file() and not last_success.is_symlink())
            self.assertEqual(last_success.stat().st_mode & 0o777, 0o644)


class BorgmaticTemplatesTest(unittest.TestCase):
    def test_rendered_config_and_systemd_units(self) -> None:
        defaults = yaml.safe_load((ROOT / "ansible/roles/host_primitives/defaults/main.yml").read_text(encoding="utf-8"))
        defaults.update(yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8")))
        env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True)
        env.filters["dirname"] = os.path.dirname
        defaults["borgmatic_backup_bin"] = env.from_string(defaults["borgmatic_backup_bin"]).render(**defaults)

        defaults["sops_authority_data"] = {"wolf_backup": {"profile_name": "test-profile"}}
        rendered_cfg = env.get_template("config.yaml.j2").render(**defaults)
        self.assertIn("\numask: 27\n", rendered_cfg)
        cfg = yaml.safe_load(rendered_cfg)
        self.assertEqual(cfg["umask"], 27)
        self.assertEqual(cfg["keep_daily"], 7)
        self.assertEqual(cfg["keep_weekly"], 5)
        self.assertEqual(cfg["keep_monthly"], 12)
        self.assertEqual([r["label"] for r in cfg["repositories"]], ["games", "nfs"])
        pg_dbs = cfg["postgresql_databases"]
        self.assertEqual(len(pg_dbs), 4)
        self.assertEqual(
            [(db.get("hostname", "localhost"), db["name"]) for db in pg_dbs],
            [("localhost", "authentik"), ("localhost", "bookorbit"), ("uchiyomi", "yomi"), ("uchiyomi-x", "yomi")],
        )
        self.assertTrue(all(db["format"] == "custom" and db["compression"] == 0 for db in pg_dbs))
        mariadb_dbs = cfg["mariadb_databases"]
        self.assertEqual(len(mariadb_dbs), 1)
        self.assertEqual(mariadb_dbs[0]["name"], "nextcloud")
        self.assertEqual(mariadb_dbs[0]["container"], "nextcloud-db")
        self.assertIs(mariadb_dbs[0]["tls"], False)
        self.assertEqual(len(cfg["sqlite_databases"]), 13)
        mongo_dbs = cfg["mongodb_databases"]
        self.assertEqual(len(mongo_dbs), 1)
        self.assertEqual(mongo_dbs[0]["label"], "omada")
        self.assertEqual(mongo_dbs[0]["port"], 27217)
        self.assertIn("container:omada", mongo_dbs[0]["mongodump_command"])
        dump_tokens = shlex.split(mongo_dbs[0]["mongodump_command"])
        restore_tokens = shlex.split(mongo_dbs[0]["mongorestore_command"])
        self.assertEqual(dump_tokens[:2], ["/bin/sh", "-ec"])
        self.assertEqual(dump_tokens[-1], "--")
        self.assertIn("komodo-mongo", dump_tokens[2])
        self.assertIn("--pull=never", dump_tokens[2])
        self.assertEqual(restore_tokens[:2], ["/bin/sh", "-ec"])
        self.assertEqual(restore_tokens[-1], "--")
        self.assertIn("komodo-mongo", restore_tokens[2])
        self.assertIn("-i --pull=never", restore_tokens[2])
        self.assertEqual([c.get("when") for c in cfg["commands"]], [["create"], ["create"]])
        self.assertEqual(cfg["commands"][0]["before"], "configuration")
        self.assertEqual(cfg["commands"][1]["after"], "configuration")
        self.assertIn("/usr/bin/docker kill --signal USR1 mosquitto", cfg["commands"][0]["run"])
        self.assertIn("/usr/bin/docker exec --user www-data nextcloud php occ maintenance:mode --on", cfg["commands"][0]["run"])
        self.assertIn("/usr/bin/docker exec --user www-data nextcloud php occ maintenance:mode --off", cfg["commands"][1]["run"])
        self.assertIn("/srv/home-lab-state/omada-data/data/db", cfg["exclude_patterns"])
        self.assertIn("/srv/home-lab-state/uchiyomi/data/pg", cfg["exclude_patterns"])
        self.assertIn("/srv/home-lab-state/livesync-data", cfg["source_directories"])
        self.assertIn("/srv/home-lab-state/livesync-data/.delete", cfg["exclude_patterns"])
        wolf_root = "/mnt/games/wolf/profile-data/test-profile/WolfES-DE"
        wolf_sources = [path for path in cfg["source_directories"] if "/wolf/profile-data/" in path]
        wolf_excludes = [path for path in cfg["exclude_patterns"] if "/wolf/profile-data/" in path]
        self.assertEqual(len(wolf_sources), 6)
        self.assertEqual(len(wolf_excludes), 14)
        self.assertTrue(all(path.startswith(wolf_root + "/") for path in wolf_sources + wolf_excludes))
        self.assertIn(wolf_root + "/ES-DE", wolf_sources)
        self.assertIn(wolf_root + "/ES-DE/logs", wolf_excludes)
        self.assertEqual(cfg["encryption_passcommand"], "cat /etc/home-lab/borg/passphrase")

        rendered_units: dict[str, str] = {}
        for unit_name in (
            "home-lab-borgmatic-daily.service",
            "home-lab-borgmatic-daily.timer",
            "home-lab-borg-proton-sync.service",
            "home-lab-borg-proton-sync.timer",
            "home-lab-borg-proton-check.service",
            "home-lab-borg-proton-check.timer",
        ):
            rendered = env.get_template(f"{unit_name}.j2").render(**defaults)
            rendered_units[unit_name] = rendered
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            parser.read_string(rendered)
            self.assertIn("Unit", parser)
            if unit_name.endswith(".service"):
                self.assertIn("Service", parser)
                self.assertTrue(parser["Service"]["ExecStart"])
            else:
                self.assertIn("Timer", parser)
                self.assertIn("Install", parser)

        daily_unit = rendered_units["home-lab-borgmatic-daily.service"]
        self.assertIn("\nUser=root\n", daily_unit)
        self.assertIn("\nGroup=root\n", daily_unit)
        self.assertIn("\nUMask=0027\n", daily_unit)
        self.assertIn("\nExecStart=/bin/sh -ec '", daily_unit)
        self.assertIn('test -f "$lock" && test ! -L "$lock"', daily_unit)
        self.assertIn('exec 9<"$lock"', daily_unit)
        self.assertIn('"$flock_bin" --exclusive --timeout "$timeout" 9', daily_unit)
        self.assertIn("/usr/bin/flock", daily_unit)
        self.assertIn("create --stats", daily_unit)
        self.assertIn("prune compact check", daily_unit)
        self.assertIn('touch -- "$last_success"', daily_unit)
        self.assertIn("chmod 0644", daily_unit)
        self.assertIn("/var/lib/borgmatic/last-success.json", daily_unit)
        # Ensure zero backslashes or % specifiers inside the ExecStart single-quoted script
        # (systemd applies C-unescaping and specifier expansion even inside single quotes).
        daily_parser = configparser.ConfigParser(interpolation=None, strict=False)
        daily_parser.read_string(daily_unit)
        daily_exec = " ".join(
            line.rstrip("\\").strip()
            for line in daily_parser["Service"]["ExecStart"].splitlines()
        )
        daily_tokens = shlex.split(daily_exec)
        self.assertEqual(daily_tokens[:2], ["/bin/sh", "-ec"])
        self.assertNotIn("\\", daily_tokens[2])
        self.assertNotIn("%", daily_tokens[2])

        sync_unit = rendered_units["home-lab-borg-proton-sync.service"]
        self.assertIn("ExecStart=/usr/local/libexec/home-lab/borg-proton-sync", sync_unit)
        self.assertIn("--timeout-seconds 0\nEnvironment=", sync_unit)

        check_unit = rendered_units["home-lab-borg-proton-check.service"]
        self.assertIn("ExecStart=/usr/local/libexec/home-lab/borg-proton-sync", check_unit)
        self.assertIn("--mode check", check_unit)
        self.assertNotIn("ExecStartPre=", check_unit)
        self.assertIn("--max-local-age-hours 48", check_unit)


if __name__ == "__main__":
    unittest.main()
