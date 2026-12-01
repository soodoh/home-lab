#!/usr/bin/env python3
"""Behavior tests for the Borgmatic backup hooks, Proton mirror, observer, and templates."""

from __future__ import annotations

import configparser
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile

from jinja2 import Environment, FileSystemLoader
import yaml

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "ansible/roles/borgmatic_backup"
HOOKS_SCRIPT = ROLE / "files/borgmatic-hooks.py"
SYNC_SCRIPT = ROLE / "files/borg-proton-sync.py"
OBSERVE_SCRIPT = ROLE / "files/borgmatic-observe.py"


class BorgmaticHooksBehaviorTest(unittest.TestCase):
    def _setup_fixture(self, tmp: Path, *, fail_mariadb_dump: bool = False):
        state_dir = tmp / "state"
        exports_dir = state_dir / "exports"
        host_state = tmp / "host-state"
        log_file = tmp / "docker-calls.log"
        bin_dir = tmp / "bin"
        bin_dir.mkdir(parents=True)

        # Mosquitto persistence fixture
        mqtt_db = host_state / "mosquitto-data/data/mosquitto.db"
        mqtt_db.parent.mkdir(parents=True, exist_ok=True)
        mqtt_db.write_bytes(b"old-mqtt")

        # Jellyfin SQLite API key + backup dir
        jf_data = host_state / "jellyfin-data/config/data"
        jf_backups = jf_data / "backups"
        jf_backups.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(jf_data / "jellyfin.db") as conn:
            conn.execute("CREATE TABLE ApiKeys (Id INTEGER PRIMARY KEY, AccessToken TEXT)")
            conn.execute("INSERT INTO ApiKeys (Id, AccessToken) VALUES (1, 'synthetic-jf-token')")
            conn.commit()

        # Local HTTP server simulating Jellyfin /Backup/Create
        class JellyfinHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path != "/Backup/Create":
                    self.send_response(404)
                    self.end_headers()
                    return
                if 'Token="synthetic-jf-token"' not in self.headers.get("Authorization", ""):
                    self.send_response(401)
                    self.end_headers()
                    return
                archive = jf_backups / "jellyfin_backup_synthetic.zip"
                with zipfile.ZipFile(archive, "w") as zf:
                    zf.writestr("manifest.json", '{"synthetic": true}')
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), JellyfinHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        # Fake docker CLI exercising real subprocess invocation
        docker_bin = bin_dir / "docker"
        docker_bin.write_text(
            f"""#!{sys.executable}
import os, sys
from pathlib import Path
args = sys.argv[1:]
with open({str(log_file)!r}, "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\\n")
if args[:3] == ["kill", "--signal", "USR1"] and args[3] == "mosquitto":
    p = Path({str(mqtt_db)!r})
    tmp = p.with_suffix(".new")
    tmp.write_bytes(b"flushed-mqtt-data")
    os.replace(tmp, p)
    sys.exit(0)
if args[:2] == ["exec", "authentik-postgres"]:
    assert "-Z0" in args[-1]
    sys.stdout.buffer.write(b"PGDMP-authentik")
    sys.exit(0)
if args[:2] == ["exec", "bookorbit-db"]:
    assert "-Z0" in args[-1]
    sys.stdout.buffer.write(b"PGDMP-bookorbit")
    sys.exit(0)
if args[:4] == ["exec", "--user", "node", "uchiyomi"] and "pg_dump" in args:
    sys.stdout.buffer.write(b"PGDMP-uchiyomi")
    sys.exit(0)
if args[:4] == ["exec", "--user", "node", "uchiyomi-x"] and "pg_dump" in args:
    sys.stdout.buffer.write(b"PGDMP-uchiyomi-x")
    sys.exit(0)
if args[:1] == ["run"] and "--entrypoint" in args and "mongodump" in args:
    assert "--pull=never" in args
    assert "container:omada" in args
    assert "65534:65534" in args
    assert "--archive" in args
    sys.stdout.buffer.write(b"MONGODUMP-omada")
    sys.exit(0)
if args[:3] == ["exec", "-i", "uchiyomi-engine"] and "curl" in args:
    sys.stdout.write('{{"data":{{"createBackup":{{"url":"/api/graphql/files/backup/u.tachibk"}}}}}}')
    sys.exit(0)
if args[:3] == ["exec", "-i", "uchiyomi-x-engine"] and "curl" in args:
    sys.stdout.write('{{"data":{{"createBackup":{{"url":"/api/graphql/files/backup/ux.tachibk"}}}}}}')
    sys.exit(0)
if args[:2] == ["exec", "uchiyomi-engine"] and "curl" in args:
    sys.stdout.buffer.write(b"TACHIBK-u")
    sys.exit(0)
if args[:2] == ["exec", "uchiyomi-x-engine"] and "curl" in args:
    sys.stdout.buffer.write(b"TACHIBK-ux")
    sys.exit(0)
if args[:2] == ["exec", "nextcloud-cron"]:
    sys.exit(0)
if args[:2] == ["exec", "nextcloud-db"]:
    if "mariadb-dump" in args[-1]:
        if {fail_mariadb_dump!r}:
            sys.exit(2)
        sys.stdout.buffer.write(b"-- MariaDB dump synthetic\\n")
        sys.exit(0)
    sys.stdout.write("0\\n")
    sys.exit(0)
if args[:4] == ["exec", "--user", "www-data", "nextcloud"]:
    sys.exit(0)
if args[:3] == ["exec", "jellyfin", "/bin/rm"]:
    name = Path(args[-1]).name
    (Path({str(jf_backups)!r}) / name).unlink()
    sys.exit(0)
sys.exit(1)
""",
            encoding="utf-8",
        )
        docker_bin.chmod(0o755)

        artifact_file = tmp / "current-artifact.sha256"
        artifact_file.write_text("a" * 64 + "\n", encoding="utf-8")

        env = {
            **os.environ,
            "BORGMATIC_DOCKER_BIN": str(docker_bin),
            "BORGMATIC_STATE_DIR": str(state_dir),
            "BORGMATIC_EXPORTS_DIR": str(exports_dir),
            "BORGMATIC_HOST_STATE_ROOT": str(host_state),
            "BORGMATIC_ARTIFACT_HASH_PATH": str(artifact_file),
            "BORGMATIC_JELLYFIN_URL": f"http://127.0.0.1:{server.server_port}",
        }
        return server, env, state_dir, exports_dir, host_state, log_file, jf_backups

    def test_prepare_cleanup_and_record_success(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            server, env, state_dir, exports_dir, _host_state, log_file, jf_backups = self._setup_fixture(tmp)
            try:
                prep = subprocess.run(
                    [
                        sys.executable,
                        str(HOOKS_SCRIPT),
                        "prepare",
                        "--omada-mongodump-image",
                        "mongo:8.0.19@sha256:" + "0" * 64,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(prep.returncode, 0, prep.stderr)
                self.assertTrue((state_dir / "nextcloud-maintenance.active").is_file())
                self.assertEqual((exports_dir / "databases/authentik.dump").read_bytes(), b"PGDMP-authentik")
                self.assertEqual((exports_dir / "databases/bookorbit.dump").read_bytes(), b"PGDMP-bookorbit")
                self.assertEqual((exports_dir / "databases/uchiyomi.dump").read_bytes(), b"PGDMP-uchiyomi")
                self.assertEqual((exports_dir / "databases/uchiyomi-x.dump").read_bytes(), b"PGDMP-uchiyomi-x")
                self.assertEqual((exports_dir / "databases/omada.mongo.archive").read_bytes(), b"MONGODUMP-omada")
                self.assertEqual((exports_dir / "native/uchiyomi-engine.tachibk").read_bytes(), b"TACHIBK-u")
                self.assertEqual((exports_dir / "native/uchiyomi-x-engine.tachibk").read_bytes(), b"TACHIBK-ux")
                self.assertIn(b"MariaDB dump", (exports_dir / "databases/nextcloud.sql").read_bytes())
                self.assertTrue((exports_dir / "native/jellyfin.zip").is_file())
                self.assertEqual(list(jf_backups.glob("*.zip")), [])
                self.assertEqual(stat.S_IMODE(exports_dir.stat().st_mode), 0o700)
                manifest = json.loads((exports_dir / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["compose_artifact_sha256"], "a" * 64)
                self.assertEqual(len(manifest["exports"]), 9)

                # Cleanup turns off maintenance mode and removes exports cleanly (and is idempotent)
                clean = subprocess.run(
                    [sys.executable, str(HOOKS_SCRIPT), "cleanup"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(clean.returncode, 0, clean.stderr)
                self.assertFalse((state_dir / "nextcloud-maintenance.active").exists())
                self.assertFalse(exports_dir.exists())
                self.assertIn("maintenance:mode --off", log_file.read_text(encoding="utf-8"))

                clean_again = subprocess.run(
                    [sys.executable, str(HOOKS_SCRIPT), "cleanup"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(clean_again.returncode, 0, clean_again.stderr)

                rec = subprocess.run(
                    [sys.executable, str(HOOKS_SCRIPT), "record-success"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rec.returncode, 0, rec.stderr)
                stamp = json.loads((state_dir / "last-success.json").read_text(encoding="utf-8"))
                self.assertEqual(stamp["status"], "ok")
                self.assertEqual(stamp["compose_artifact_sha256"], "a" * 64)
            finally:
                server.shutdown()
                server.server_close()

    def test_prepare_rolls_back_nextcloud_maintenance_on_dump_failure(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            server, env, state_dir, _exports_dir, _host_state, log_file, _jf_backups = self._setup_fixture(
                tmp, fail_mariadb_dump=True
            )
            try:
                prep = subprocess.run(
                    [
                        sys.executable,
                        str(HOOKS_SCRIPT),
                        "prepare",
                        "--omada-mongodump-image",
                        "mongo:8.0.19@sha256:" + "0" * 64,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(prep.returncode, 0)
                self.assertFalse((state_dir / "nextcloud-maintenance.active").exists())
                calls = log_file.read_text(encoding="utf-8")
                self.assertIn("maintenance:mode --on", calls)
                self.assertIn("maintenance:mode --off", calls)
            finally:
                server.shutdown()
                server.server_close()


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
            stale_ts = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat()
            last_success.write_text(json.dumps({"status": "ok", "completed_at": stale_ts}), encoding="utf-8")
            res = subprocess.run([*base_cmd, "sync"], capture_output=True, text=True, check=False)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("local_borgmatic_success_stale", res.stderr)

            # Fresh stamp -> runs guarded rclone sync and writes last-sync.json
            fresh_ts = datetime.now(timezone.utc).isoformat()
            last_success.write_text(
                json.dumps({"status": "ok", "completed_at": fresh_ts, "compose_artifact_sha256": "b" * 64}),
                encoding="utf-8",
            )
            res = subprocess.run([*base_cmd, "sync"], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            call = json.loads(captured.read_text(encoding="utf-8"))
            self.assertEqual(call["rclone_config"], str(rclone_conf))
            self.assertEqual(call["argv"][0], "sync")
            self.assertEqual(call["argv"][2], "proton-backup:Backups/home-lab-borg")
            self.assertIn("--max-delete", call["argv"])
            self.assertIn("--transfers", call["argv"])
            self.assertEqual(call["argv"][call["argv"].index("--transfers") + 1], "2")
            self.assertNotIn("--max-transfer", call["argv"])
            self.assertIn("--stats-one-line", call["argv"])
            self.assertIn("--backup-dir", call["argv"])
            backup_dir_val = call["argv"][call["argv"].index("--backup-dir") + 1]
            self.assertTrue(backup_dir_val.startswith("proton-backup:Backups/home-lab-borg-trash/"))
            sync_stamp = json.loads(last_sync.read_text(encoding="utf-8"))
            self.assertEqual(sync_stamp["status"], "ok")
            self.assertEqual(sync_stamp["compose_artifact_sha256"], "b" * 64)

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
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            passphrase = tmp / "passphrase"
            passphrase.write_text("synthetic-passphrase\n", encoding="utf-8")
            games_repo = tmp / "games"
            nfs_repo = tmp / "nfs"
            for repo in (games_repo, nfs_repo):
                repo.mkdir()
                (repo / "config").write_text("[repository]\nid = 1\n", encoding="utf-8")
            proton_sync = tmp / "last-sync.json"

            now = datetime.now(timezone.utc)
            archive_times = {
                str(games_repo): (now - timedelta(hours=30)).isoformat(),
                str(nfs_repo): (now - timedelta(hours=6)).isoformat(),
            }
            fake_borg = tmp / "borg"
            captured_env = tmp / "borg-env.json"
            fake_borg.write_text(
                f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
Path({str(captured_env)!r}).write_text(json.dumps({{"HOME": os.environ.get("HOME"), "BORG_BASE_DIR": os.environ.get("BORG_BASE_DIR")}}))
repo = sys.argv[-1]
times = {archive_times!r}
print(json.dumps({{"archives": [{{"name": "home-lab-latest", "time": times[repo]}}]}}))
""",
                encoding="utf-8",
            )
            fake_borg.chmod(0o755)
            proton_sync.write_text(
                json.dumps({"status": "ok", "synced_at": (now - timedelta(hours=5)).isoformat()}),
                encoding="utf-8",
            )

            common = [
                sys.executable,
                str(OBSERVE_SCRIPT),
                "--borg-bin",
                str(fake_borg),
                "--passphrase-path",
                str(passphrase),
                "--games-repo",
                str(games_repo),
                "--nfs-repo",
                str(nfs_repo),
                "--proton-last-sync-path",
                str(proton_sync),
            ]

            # 30h old games archive fails strict (24h) but passes routine (48h)
            strict = subprocess.run([*common, "--admission", "strict"], capture_output=True, text=True, check=False)
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("games:archive_stale", json.loads(strict.stdout)["failures"])

            routine = subprocess.run(
                [*common, "--admission", "routine"],
                env={**os.environ, "HOME": str(tmp / "runtime-home"), "BORG_BASE_DIR": str(tmp / "borg-cache")},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(routine.returncode, 0, routine.stdout)
            self.assertEqual(json.loads(routine.stdout)["status"], "ok")
            observed_env = json.loads(captured_env.read_text(encoding="utf-8"))
            self.assertEqual(observed_env["HOME"], str(tmp / "runtime-home"))
            self.assertEqual(observed_env["BORG_BASE_DIR"], str(tmp / "borg-cache"))

            # Missing Proton stamp fails unless --skip-proton is set
            proton_sync.unlink()
            missing_p = subprocess.run([*common, "--admission", "routine"], capture_output=True, text=True, check=False)
            self.assertNotEqual(missing_p.returncode, 0)
            self.assertIn("proton:proton_sync_stamp_missing", json.loads(missing_p.stdout)["failures"])

            skip_p = subprocess.run(
                [*common, "--admission", "routine", "--skip-proton"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(skip_p.returncode, 0, skip_p.stdout)
            self.assertIn("proton:proton_sync_stamp_missing", json.loads(skip_p.stdout)["warnings"])


class BorgmaticTemplatesTest(unittest.TestCase):
    def test_rendered_config_and_systemd_units(self) -> None:
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        env = Environment(loader=FileSystemLoader(str(ROLE / "templates")), keep_trailing_newline=True)

        rendered_cfg = env.get_template("config.yaml.j2").render(**defaults)
        cfg = yaml.safe_load(rendered_cfg)
        self.assertEqual(cfg["keep_daily"], 7)
        self.assertEqual(cfg["keep_weekly"], 5)
        self.assertEqual(cfg["keep_monthly"], 12)
        self.assertEqual([r["label"] for r in cfg["repositories"]], ["games", "nfs"])
        self.assertEqual(len(cfg["sqlite_databases"]), 15)
        self.assertIn("/srv/home-lab-state/omada-data/data/db", cfg["exclude_patterns"])
        self.assertIn("/srv/home-lab-state/uchiyomi/data/pg", cfg["exclude_patterns"])
        self.assertIn("/var/lib/borgmatic/exports", cfg["source_directories"])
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
                if "proton" in unit_name:
                    self.assertIn("-/var/lib/borgmatic/exports", parser["Service"]["InaccessiblePaths"])
                else:
                    self.assertEqual(parser["Service"]["UMask"], "0027")
                    self.assertEqual(parser["Service"]["Group"], defaults["borgmatic_backup_proton_group"])
                    self.assertEqual(
                        parser["Unit"]["ConditionPathExists"],
                        f"!{defaults['borgmatic_backup_apply_lock_path']}",
                    )
                    self.assertIn(
                        'test -f "$1" && test ! -L "$1" && exec 9<"$1" && /usr/bin/flock --exclusive --timeout 300 9',
                        rendered,
                    )
                    self.assertIn('test ! -e "$2" && test ! -L "$2"', rendered)
                    self.assertIn(defaults["borgmatic_backup_host_lock_path"], rendered)
                    self.assertIn("create --stats", rendered)
                    self.assertIn("prune compact check", rendered)
                    self.assertIn("chmod -R g+rX,o=", rendered)
                    self.assertIn("record-success", rendered)
                    self.assertEqual(rendered.count("ExecStart="), 1)
                    self.assertNotIn("ExecStartPost=", rendered)
                    self.assertIn(defaults["borgmatic_backup_lock_dir"], parser["Service"]["ReadOnlyPaths"])
                    self.assertNotIn(defaults["borgmatic_backup_lock_dir"], parser["Service"]["ReadWritePaths"])


if __name__ == "__main__":
    unittest.main()
