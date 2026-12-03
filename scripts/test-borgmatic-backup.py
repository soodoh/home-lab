#!/usr/bin/env python3
"""Behavior tests for the Borgmatic Proton mirror, observer, and templates."""

from __future__ import annotations

import configparser
from datetime import datetime, timedelta, timezone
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
HOST_SCRIPT = ROLE / "files/borgmatic-host.py"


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
            res = subprocess.run([*base_cmd, "sync"], capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borg_repo_unmounted_or_uninitialized", res.stderr)

            # Repo exists, but local success stamp missing -> refuse
            (source_repo / "config").write_text("[repository]\nid = deadbeef\n", encoding="utf-8")
            res = subprocess.run([*base_cmd, "sync"], capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_missing", res.stderr)

            # Stale local success stamp -> refuse
            last_success.touch()
            stale_epoch = time.time() - 72 * 3600
            os.utime(last_success, (stale_epoch, stale_epoch))
            res = subprocess.run([*base_cmd, "sync"], capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_stale", res.stderr)

            # Fresh stamp -> runs guarded rclone sync and updates last-sync stamp
            last_success.touch()
            res = subprocess.run([*base_cmd, "sync"], capture_output=True, text=True, check=False)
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
            self.assertLess(abs(time.time() - last_sync.stat().st_mtime), 60)

            # Check subcommand runs rclone check --one-way
            chk = subprocess.run([*base_cmd, "check"], capture_output=True, text=True, check=False)
            self.assertEqual(chk.returncode, 0, chk.stderr)
            check_call = json.loads(captured.read_text(encoding="utf-8"))
            self.assertEqual(check_call["argv"][0], "check")
            self.assertIn("--one-way", check_call["argv"])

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
                "sync",
            ]
            stalled = subprocess.run(stall_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(stalled.returncode, 0, stalled.stderr)
            self.assertIn("borg_proton_sync=stall_detected", stalled.stderr)
            self.assertEqual(int(attempts_file.read_text()), 2)


class BorgmaticObserveBehaviorTest(unittest.TestCase):
    def test_observe_strict_routine_and_proton_thresholds(self) -> None:
        ansible_playbook = shutil.which("ansible-playbook")
        if not ansible_playbook:
            self.skipTest("ansible-playbook is required to test native observe.yml")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            games_repo = str(tmp / "games")
            nfs_repo = str(tmp / "nfs")
            proton_sync = tmp / "last-sync.json"

            now = datetime.now(timezone.utc)
            payload = [
                {
                    "repository": {"location": games_repo},
                    "archives": [{"name": "home-lab-games", "time": (now - timedelta(hours=30)).strftime("%Y-%m-%dT%H:%M:%S.000000")}],
                },
                {
                    "repository": {"location": nfs_repo},
                    "archives": [{"name": "home-lab-nfs", "time": (now - timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%S.000000")}],
                },
            ]
            fake_borgmatic = tmp / "borgmatic"
            fake_borgmatic.write_text(f"#!{sys.executable}\nprint({json.dumps(payload)!r})\n", encoding="utf-8")
            fake_borgmatic.chmod(0o755)
            proton_sync.touch()
            sync_epoch = time.time() - 5 * 3600
            os.utime(proton_sync, (sync_epoch, sync_epoch))

            def run_observe(admission: str, require_proton: bool = True) -> subprocess.CompletedProcess[str]:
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
                    [ansible_playbook, "-i", "localhost,", "-c", "local", str(play)],
                    cwd=ROOT,
                    env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_NOCOLOR": "1"},
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )

            # 30h old games archive fails strict (24h) but passes routine (48h)
            strict = run_observe("strict")
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("Borgmatic repository freshness failed", strict.stdout + strict.stderr)

            routine = run_observe("routine")
            self.assertEqual(routine.returncode, 0, routine.stdout + routine.stderr)

            # Missing Proton stamp fails unless require_proton is false
            proton_sync.unlink()
            missing_p = run_observe("routine", require_proton=True)
            self.assertNotEqual(missing_p.returncode, 0)
            self.assertIn("Proton mirror sync freshness failed", missing_p.stdout + missing_p.stderr)

            skip_p = run_observe("routine", require_proton=False)
            self.assertEqual(skip_p.returncode, 0, skip_p.stdout + skip_p.stderr)


class BorgmaticTemplatesTest(unittest.TestCase):
    def test_host_capture_enforces_lock_permissions_modes_and_json_stamp(self) -> None:
        import fcntl

        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            lock_path = tmp / "synthetic backup" / "host.lock"
            lock_path.parent.mkdir(parents=True)
            lock_path.write_text("", encoding="utf-8")
            games_repo = tmp / "games/borg/home-lab"
            (games_repo / "data").mkdir(parents=True)
            repo_file = games_repo / "data/chunk"
            repo_file.write_text("chunk", encoding="utf-8")
            repo_file.chmod(0o604)
            (games_repo / "data").chmod(0o705)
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

            base_cmd = [
                sys.executable,
                str(HOST_SCRIPT),
                "capture",
                "--lock-path",
                str(lock_path),
                "--lock-timeout",
                "0.2",
                "--borgmatic-bin",
                str(fake_borgmatic),
                "--config",
                str(tmp / "config.yaml"),
                "--games-repo",
                str(games_repo),
                "--last-success-path",
                str(last_success),
                "--borg-base-dir",
                str(tmp / "cache"),
                "--state-dir",
                str(tmp / "state"),
            ]

            # Symlinked host lock must be refused
            link_lock = tmp / "link.lock"
            link_lock.symlink_to(lock_path)
            sym_res = subprocess.run(
                [sys.executable, str(HOST_SCRIPT), "capture", "--mode", "create", "--lock-path", str(link_lock)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(sym_res.returncode, 0)
            self.assertIn("host_lock_unavailable", sym_res.stderr)

            # Contended host lock times out without running borgmatic
            with lock_path.open("rb") as holder:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    contended = subprocess.run([*base_cmd, "--mode", "create"], capture_output=True, text=True, check=False)
                finally:
                    fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
            self.assertNotEqual(contended.returncode, 0)
            self.assertIn("host_lock_timeout", contended.stderr)
            self.assertFalse(calls_log.exists())

            # Create mode runs only create, fixes g+rX,o=, writes JSON stamp
            create_res = subprocess.run([*base_cmd, "--mode", "create"], capture_output=True, text=True, check=False)
            self.assertEqual(create_res.returncode, 0, create_res.stderr)
            calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][-2:], ["create", "--stats"])
            self.assertEqual(repo_file.stat().st_mode & 0o777, 0o640)
            self.assertEqual((games_repo / "data").stat().st_mode & 0o777, 0o750)
            self.assertEqual(last_success.stat().st_mode & 0o777, 0o644)
            stamp = json.loads(last_success.read_text(encoding="utf-8"))
            self.assertEqual(stamp["mode"], "create")
            self.assertIn("completed_at", stamp)

            # Daily mode runs create followed by prune compact check
            calls_log.unlink()
            daily_res = subprocess.run([*base_cmd, "--mode", "daily"], capture_output=True, text=True, check=False)
            self.assertEqual(daily_res.returncode, 0, daily_res.stderr)
            daily_calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(daily_calls), 2)
            self.assertEqual(daily_calls[0][-2:], ["create", "--stats"])
            self.assertEqual(daily_calls[1][-3:], ["prune", "compact", "check"])
            self.assertEqual(json.loads(last_success.read_text(encoding="utf-8"))["mode"], "daily")

    def test_rendered_config_and_systemd_units(self) -> None:
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True)
        defaults["borgmatic_backup_bin"] = env.from_string(defaults["borgmatic_backup_bin"]).render(**defaults)

        rendered_cfg = env.get_template("config.yaml.j2").render(**defaults)
        cfg = yaml.safe_load(rendered_cfg)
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
        self.assertEqual(cfg["encryption_passcommand"], "cat /etc/home-lab/borg/passphrase")

        for unit_name in (
            "home-lab-borgmatic-daily.service",
            "home-lab-borgmatic-daily.timer",
            "home-lab-borg-proton-sync.service",
            "home-lab-borg-proton-sync.timer",
            "home-lab-borg-proton-check.service",
            "home-lab-borg-proton-check.timer",
        ):
            rendered = env.get_template(f"{unit_name}.j2").render(**defaults)
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            parser.read_string(rendered)
            self.assertIn("Unit", parser)
            if unit_name.endswith(".service"):
                self.assertIn("Service", parser)
                self.assertTrue(parser["Service"]["ExecStart"])
            else:
                self.assertIn("Timer", parser)
                self.assertIn("Install", parser)


if __name__ == "__main__":
    unittest.main()
