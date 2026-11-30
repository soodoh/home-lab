#!/usr/bin/env python3
"""Qualify native timer/dependency behavior only on an explicitly disposable Linux host.

Never run this on either managed home-lab host. Units use a unique test prefix
and synthetic backup/deploy commands against the real systemd unit templates.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from jinja2 import Environment, StrictUndefined

ROOT = Path(__file__).resolve().parent.parent


def systemctl(*arguments, check=True):
    return subprocess.run(["systemctl", *arguments], text=True, capture_output=True, check=check)


class ScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="compose-systemd-", dir="/var/lib")
        cls.work = Path(cls.temporary.name)
        cls.prefix = "test-compose-" + uuid.uuid4().hex[:12]
        cls.units = []
        cls.addClassCleanup(cls.cleanup)
        cls.events = cls.work / "events"
        cls.environment = Environment(undefined=StrictUndefined)
        cls.variables = {
            "compose_schedule_age_key": str(cls.work / "age-key"),
            "compose_schedule_controller_root": str(ROOT),
            "compose_schedule_venv": str(cls.work / "venv"),
            "compose_schedule_collections": str(cls.work / "collections"),
            "compose_schedule_bin": str(cls.work / "bin"),
            "borgmatic_backup_daily_calendar": "2099-01-01 05:00:00",
            "borgmatic_backup_daily_timer_destination": "home-lab-morning.target",
        }
        (cls.work / "age-key").write_text("SYNTHETIC\n")
        (cls.work / "age-key").chmod(0o400)
        (cls.work / "venv/bin").mkdir(parents=True)
        helper = cls.work / "fixture.py"
        helper.write_text(f"""#!{sys.executable}
import os, pathlib, subprocess, sys, time
work = pathlib.Path({str(cls.work)!r})
phase = sys.argv[1]
def event(value):
    with (work / 'events').open('a') as output: output.write(value + '\\n')
if phase == 'deploy':
    assert sys.argv[2:] == [{str(ROOT / 'ansible/playbooks/deploy-compose-automatic.yml')!r}, '--limit', 'docker-host', '-e', 'ansible_connection=local', '-e', 'ansible_user=root', '-e', 'ansible_become=false']
    assert pathlib.Path(os.environ['SOPS_AGE_KEY_FILE']).read_text() == 'SYNTHETIC\\n'
    result = subprocess.run([sys.executable, '-m', 'ansible.cli.adhoc', 'localhost',
                             '-i', 'localhost,', '-c', 'local', '-m', 'ansible.builtin.setup'],
                            text=True, capture_output=True)
    if result.returncode:
        print(result.stdout, result.stderr, flush=True); sys.exit(result.returncode)
    assert pathlib.Path(os.environ['ANSIBLE_REMOTE_TEMP']).is_relative_to(pathlib.Path(os.environ['TMPDIR']))
    event('admission')
    if int((work / 'backup-result').read_text()) != 0:
        event('refused'); sys.exit(1)
    event('deploy')
else:
    event('backup-start'); time.sleep(0.2)
    result = int((work / 'backup-result').read_text())
    event('backup-end'); sys.exit(result)
""")
        executable = cls.work / "venv/bin/ansible-playbook"
        executable.write_text(f'#!/bin/sh\nexec {sys.executable} {helper} deploy "$@"\n')
        executable.chmod(0o755)
        for unit in ("home-lab-morning.target", "home-lab-compose-routine.service"):
            template = ROOT / f"ansible/roles/compose_schedule/templates/{unit}.j2"
            rendered = cls.environment.from_string(template.read_text()).render(cls.variables)
            cls.install(unit, rendered)
        timer_template = ROOT / "ansible/roles/borgmatic_backup/templates/home-lab-borgmatic-daily.timer.j2"
        rendered_timer = cls.environment.from_string(timer_template.read_text()).render(cls.variables)
        rendered_timer += "\n[Timer]\nOnActiveSec=0.2\nAccuracySec=1ms\n"
        cls.install("home-lab-borgmatic-daily.timer", rendered_timer)
        cls.install("home-lab-borgmatic-daily.service", f"""[Unit]
Description=Synthetic Borgmatic daily backup phase
[Service]
Type=oneshot
ExecStart={sys.executable} {helper} backup
""")
        systemctl("daemon-reload")
        subprocess.run(["systemd-analyze", "verify", *map(str, cls.units)], check=True)

    @classmethod
    def install(cls, name, definition):
        path = Path("/run/systemd/system") / name.replace("home-lab-", cls.prefix + "-")
        path.write_text(definition.replace("home-lab-", cls.prefix + "-"))
        cls.units.append(path)

    @classmethod
    def cleanup(cls):
        for path in cls.units:
            systemctl("stop", path.name, check=False)
            systemctl("reset-failed", path.name, check=False)
            if path.name.endswith(".timer"):
                systemctl("disable", "--runtime", path.name, check=False)
            path.unlink(missing_ok=True)
        systemctl("daemon-reload")
        cls.temporary.cleanup()

    def setUp(self):
        for path in self.units:
            systemctl("stop", path.name, check=False)
            systemctl("reset-failed", path.name, check=False)
        self.events.unlink(missing_ok=True)
        self.work.joinpath("backup-result").write_text("0")

    def observed_events(self):
        return self.events.read_text().splitlines() if self.events.exists() else []

    def start_scheduled(self):
        timer = self.prefix + "-borgmatic-daily.timer"
        self.assertEqual(
            systemctl("show", "--property=Unit", timer).stdout.strip(),
            "Unit=" + self.prefix + "-morning.target",
        )
        systemctl("start", timer)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            values = self.observed_events()
            if "deploy" in values or "refused" in values:
                systemctl("stop", timer)
                return values
            routine = self.prefix + "-compose-routine.service"
            if systemctl("is-failed", routine, check=False).returncode == 0:
                details = systemctl("show", "--property=LoadCredential,ActiveState,Result,ExecMainStatus", routine).stdout
                journal = subprocess.run(["journalctl", "--no-pager", "--unit", routine, "-n", "30"],
                                         text=True, capture_output=True).stdout
                self.fail(f"scheduled fixture failed before admission: {values}\n{details}\n{journal}")
            time.sleep(0.1)
        self.fail(f"native scheduled workflow did not reach admission: {self.observed_events()}")

    def test_manual_backup_has_no_deployment_side_effect(self):
        systemctl("start", self.prefix + "-borgmatic-daily.service")
        self.assertEqual(self.observed_events(), ["backup-start", "backup-end"])

    def test_timer_runs_deployment_after_borgmatic_backup(self):
        events = self.start_scheduled()
        self.assertEqual(events, ["backup-start", "backup-end", "admission", "deploy"])
        deadline = time.monotonic() + 5
        runtime = Path("/run") / (self.prefix + "-compose-deploy")
        while runtime.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertFalse(runtime.exists())

    def test_backup_failure_is_refused_by_admission(self):
        self.work.joinpath("backup-result").write_text("1")
        events = self.start_scheduled()
        self.assertEqual(events, ["backup-start", "backup-end", "admission", "refused"])

    def test_shared_ansible_daily_timer_renderer(self):
        play = self.work / "render-timer.yml"
        play.write_text(json.dumps([{
            "name": "Exercise borgmatic daily-timer",
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {
                "borgmatic_backup_daily_calendar": "2099-01-01 05:00:00",
                "compose_schedule_enabled": True,
            },
            "tasks": [
                {"ansible.builtin.include_role": {"name": "borgmatic_backup", "tasks_from": "daily-timer"}},
                {"ansible.builtin.meta": "flush_handlers"},
            ],
        }]))
        config = self.work / "ansible.cfg"
        config.write_text(f'[defaults]\nroles_path={ROOT / "ansible/roles"}\nlocal_tmp={self.work / "ansible"}\n')
        environment = {**os.environ, "ANSIBLE_CONFIG": str(config), "PYTHONDONTWRITEBYTECODE": "1"}
        arguments = [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,", "-c", "local", str(play)]
        timer_path = Path("/etc/systemd/system/home-lab-borgmatic-daily.timer")
        self.units.append(timer_path)

        for target in ("home-lab-morning.target", "home-lab-borgmatic-daily.service"):
            res = subprocess.run(
                arguments + ["-e", json.dumps({"borgmatic_backup_daily_timer_target": target})],
                env=environment, text=True, capture_output=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn(f"Unit={target}", timer_path.read_text())

        before = timer_path.read_bytes()
        bad = subprocess.run(
            arguments + ["-e", json.dumps({"borgmatic_backup_daily_timer_target": "unknown.target"})],
            env=environment, text=True, capture_output=True, check=False,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(timer_path.read_bytes(), before)


if __name__ == "__main__":
    if (platform.system() != "Linux" or os.geteuid() != 0
            or os.environ.get("HOME_LAB_SYSTEMD_TEST_DISPOSABLE") != "true"
            or Path("/srv/docker-compose/current").exists()):
        raise SystemExit("native systemd fixture requires an explicitly disposable Linux host, never production")
    unittest.main()
