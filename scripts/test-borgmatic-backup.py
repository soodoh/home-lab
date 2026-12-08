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
    def test_observe_strict_routine_archives_and_stamp_admission(self) -> None:
        ansible_playbook = shutil.which("ansible-playbook")
        if not ansible_playbook:
            self.skipTest("ansible-playbook is required to test native observe.yml")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            games_repo = str(tmp / "games")
            nfs_repo = str(tmp / "nfs")
            proton_sync = tmp / "last-sync.json"
            last_success = tmp / "last-success.json"
            last_success.touch()
            payload_file = tmp / "borgmatic-list.json"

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
                                    "borgmatic_backup_last_success_path": str(last_success),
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

            write_archives(games_delta_hours=30, nfs_delta_hours=6)
            proton_sync.touch()
            sync_epoch = time.time() - 5 * 3600
            os.utime(proton_sync, (sync_epoch, sync_epoch))

            # 30h old games archive fails strict (24h) but passes routine (48h)
            strict = run_observe("strict")
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("Borgmatic repository freshness failed", strict.stdout + strict.stderr)

            routine = run_observe("routine")
            self.assertEqual(routine.returncode, 0, routine.stdout + routine.stderr)

            # Stamp evidence comes from the shared backup admission check
            proton_sync.unlink()
            missing_p = run_observe("routine", require_proton=True)
            self.assertNotEqual(missing_p.returncode, 0)
            self.assertIn("backup-admission: proton-mirror stamp", missing_p.stdout + missing_p.stderr)

            skip_p = run_observe("routine", require_proton=False)
            self.assertEqual(skip_p.returncode, 0, skip_p.stdout + skip_p.stderr)

            # Future-skewed archive (>0.5h ahead) fails repository freshness guard
            write_archives(games_delta_hours=-2, nfs_delta_hours=6)
            skewed_repo = run_observe("routine", require_proton=False)
            self.assertNotEqual(skewed_repo.returncode, 0)
            self.assertIn("Borgmatic repository freshness failed", skewed_repo.stdout + skewed_repo.stderr)

            # Missing archives fail repository freshness guard
            write_archives(games_delta_hours=None, nfs_delta_hours=6)
            empty_repo = run_observe("routine", require_proton=False)
            self.assertNotEqual(empty_repo.returncode, 0)
            self.assertIn("Borgmatic repository freshness failed", empty_repo.stdout + empty_repo.stderr)


class BorgmaticFreshCaptureBehaviorTest(unittest.TestCase):
    def test_fresh_capture_runs_under_host_lock_and_writes_stamp(self) -> None:
        ansible_playbook = shutil.which("ansible-playbook")
        if not ansible_playbook:
            self.skipTest("ansible-playbook is required to test native fresh.yml")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            last_success = tmp / "state/last-success.json"
            calls_log = tmp / "calls.jsonl"

            fake_borgmatic = tmp / "borgmatic"
            fake_borgmatic.write_text(
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
with Path({str(calls_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(["borgmatic", *sys.argv[1:]]) + "\\n")
""",
                encoding="utf-8",
            )
            # Host lock behavior has its own tests; record the lock interface and run through.
            fake_lock = tmp / "with-host-lock"
            fake_lock.write_text(
                f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
with Path({str(calls_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(["lock", *sys.argv[1:4]]) + "\\n")
os.execvp(sys.argv[4], sys.argv[4:])
""",
                encoding="utf-8",
            )
            for tool in (fake_borgmatic, fake_lock):
                tool.chmod(0o755)

            play = tmp / "fresh.yml"
            play.write_text(
                yaml.safe_dump([{
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "ansible_become": False,
                        "ansible_python_interpreter": sys.executable,
                        "host_primitives_lock_command": str(fake_lock),
                        "borgmatic_backup_lock_timeout": 7,
                        "borgmatic_backup_bin": str(fake_borgmatic),
                        "borgmatic_backup_config_path": str(tmp / "config.yaml"),
                        "borgmatic_backup_cache_dir": str(tmp / "cache"),
                        "borgmatic_backup_state_dir": str(tmp / "state"),
                        "borgmatic_backup_last_success_path": str(last_success),
                    },
                    "tasks": [{"ansible.builtin.include_role": {
                        "name": "borgmatic_backup", "tasks_from": "fresh", "apply": {"become": False},
                    }}],
                }]),
                encoding="utf-8",
            )
            result = subprocess.run(
                [ansible_playbook, "-i", "localhost,", "-c", "local", str(play)],
                cwd=ROOT,
                env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_NOCOLOR": "1"},
                capture_output=True, text=True, check=False, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = [json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(calls[0], ["lock", "--wait", "7", "--"])
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[1][-2:], ["create", "--stats"])
            self.assertTrue(last_success.is_file() and not last_success.is_symlink())
            self.assertEqual(last_success.stat().st_mode & 0o777, 0o644)


class BackupAdmissionCommandTest(unittest.TestCase):
    """The installed backup-admission command, as Komodo's pre_deploy runs it."""

    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.tmp = Path(self._dir.name)
        self.last_success = self.tmp / "last-success.json"
        self.proton = self.tmp / "last-sync.json"
        values = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        values.update(
            ansible_managed="test",
            borgmatic_backup_last_success_path=str(self.last_success),
            borgmatic_backup_proton_last_sync_path=str(self.proton),
        )
        env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True)
        env.filters["quote"] = shlex.quote
        env.filters["bool"] = bool
        self.command = self.tmp / "backup-admission"
        self.command.write_text(env.get_template("backup-admission.j2").render(**values), encoding="utf-8")
        self.command.chmod(0o755)

    def stamp(self, path: Path, hours_ago: float) -> None:
        path.touch()
        epoch = time.time() - hours_ago * 3600
        os.utime(path, (epoch, epoch))

    def admit(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(self.command), *args], capture_output=True, text=True, check=False, timeout=10)

    def test_classes_apply_their_local_success_windows(self) -> None:
        self.stamp(self.proton, 5)
        self.stamp(self.last_success, 30)
        self.assertEqual(self.admit("strict").returncode, 1)
        routine = self.admit("routine")
        self.assertEqual(routine.returncode, 0, routine.stderr)
        self.assertIn("routine admission granted", routine.stdout)
        self.stamp(self.last_success, 50)
        self.assertEqual(self.admit("routine").returncode, 1)

    def test_routine_requires_a_fresh_proton_mirror(self) -> None:
        self.stamp(self.last_success, 1)
        self.stamp(self.proton, 49)
        stale = self.admit("routine")
        self.assertEqual(stale.returncode, 1)
        self.assertIn("proton-mirror stamp age", stale.stderr)
        self.proton.unlink()
        missing = self.admit("routine")
        self.assertEqual(missing.returncode, 1)
        self.assertIn("proton-mirror stamp", missing.stderr)

    def test_refuses_future_skewed_and_symlinked_stamps(self) -> None:
        self.stamp(self.proton, 1)
        self.stamp(self.last_success, -2)
        self.assertEqual(self.admit("routine").returncode, 1)
        target = self.tmp / "real-stamp"
        self.stamp(target, 1)
        self.last_success.unlink()
        self.last_success.symlink_to(target)
        self.assertEqual(self.admit("routine").returncode, 1)

    def test_rejects_unknown_class(self) -> None:
        for args in ((), ("fresh",)):
            self.assertEqual(self.admit(*args).returncode, 64)

    def test_komodo_pre_deploy_runs_the_installed_routine_check(self) -> None:
        import tomllib

        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        command = f"{defaults['borgmatic_backup_libexec_dir']}/backup-admission"
        resources = tomllib.loads((ROOT / "komodo/resources.toml").read_text(encoding="utf-8"))
        pre_deploys = [stack["config"]["pre_deploy"]["command"] for stack in resources["stack"]
                       if "pre_deploy" in stack.get("config", {})]
        self.assertTrue(pre_deploys)
        for script in pre_deploys:
            self.assertIn(f"\n{command} routine\n", script)
        mounts = yaml.safe_load((ROOT / "komodo/compose.yml").read_text(encoding="utf-8"))[
            "services"]["komodo-periphery"]["volumes"]
        for path in (defaults["borgmatic_backup_libexec_dir"],
                     os.path.dirname(defaults["borgmatic_backup_last_success_path"]),
                     os.path.dirname(defaults["borgmatic_backup_proton_last_sync_path"])):
            self.assertIn(f"{path}:{path}:ro", mounts)


class BorgmaticTemplatesTest(unittest.TestCase):
    def test_rendered_config_and_systemd_units(self) -> None:
        defaults = yaml.safe_load((ROOT / "ansible/inventory/group_vars/home_lab.yml").read_text(encoding="utf-8"))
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
        self.assertEqual(len(pg_dbs), 5)
        self.assertEqual(
            [(db.get("hostname", "localhost"), db["name"]) for db in pg_dbs],
            [("localhost", "authentik"), ("localhost", "bookorbit"), ("localhost", "paperclip"),
             ("uchiyomi", "yomi"), ("uchiyomi-x", "yomi")],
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
        self.assertIn("/srv/home-lab-state/bookorbit-data", cfg["source_directories"])
        self.assertIn("/srv/home-lab-state/bookorbit-data/read-aloud", cfg["exclude_patterns"])
        # Paperclip's database is dumped from paperclip-db; its state directory keeps the secrets key.
        self.assertIn("/srv/home-lab-state/paperclip", cfg["source_directories"])
        self.assertFalse(any(p.startswith("/srv/home-lab-state/paperclip-postgres") for p in cfg["source_directories"]))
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
        self.assertIn("\nExecStart=/usr/local/libexec/home-lab/with-host-lock --wait 300 -- /bin/sh -ec '", daily_unit)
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
        self.assertEqual(daily_tokens[:6], [
            "/usr/local/libexec/home-lab/with-host-lock", "--wait", "300", "--", "/bin/sh", "-ec",
        ])
        self.assertNotIn("\\", daily_tokens[6])
        self.assertNotIn("%", daily_tokens[6])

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
