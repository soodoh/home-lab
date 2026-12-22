#!/usr/bin/env python3
"""Behavior tests for the Docker host alert check, using stub qm and mail commands."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ansible/roles/proxmox_docker_host_alerts/files/docker-host-alerts.py"

QM = """#!{python}
import json, os, sys
vm = json.load(open(os.environ["STUB"] + "/vm.json"))
if not vm["up"]:
    sys.exit("QEMU guest agent is not running")
if sys.argv[1] == "agent":
    print(json.dumps([{{"mountpoint": m, "used-bytes": u * 10**9, "total-bytes": 100 * 10**9}}
                      for m, u in vm["disks"].items()]))
else:
    print(json.dumps({{"exited": 1, "exitcode": vm["backup"], "err-data": "stale stamp"}}))
"""
MAIL = """#!{python}
import json, os, sys
if os.path.exists(os.environ["STUB"] + "/mail-down"):
    sys.exit(1)
with open(os.environ["STUB"] + "/sent", "a") as sent:
    sent.write(json.dumps([sys.argv[2], sys.stdin.read()]) + "\\n")
"""


class DockerHostAlerts(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        for name, body in (("qm", QM), ("mail", MAIL)):
            (self.dir / name).write_text(body.format(python=sys.executable))
            (self.dir / name).chmod(0o755)
        self.vm = {"up": True, "disks": {"/": 20, "/state": 40}, "backup": 0}

    def run_check(self, *, backup_hour: int = 0, **changes) -> list[list[str]]:
        """Run once with the VM changed as given and return the mail sent by this run."""
        self.vm.update(changes)
        (self.dir / "vm.json").write_text(json.dumps(self.vm))
        sent = self.dir / "sent"
        sent.unlink(missing_ok=True)
        self.result = subprocess.run(
            [sys.executable, str(SCRIPT)], capture_output=True, text=True, check=False,
            env={**os.environ, "PATH": f"{self.dir}:{os.environ['PATH']}", "STUB": str(self.dir),
                 "STATE_DIRECTORY": str(self.dir), "VMID": "100", "MOUNTS": "/ /state",
                 "DISK_WARNING_PERCENT": "80", "DISK_CRITICAL_PERCENT": "90",
                 "BACKUP_CHECK": "/backup-admission strict", "BACKUP_CHECK_HOUR": str(backup_hour)},
        )
        return [json.loads(line) for line in sent.read_text().splitlines()] if sent.exists() else []

    def disk(self, percent: int) -> dict:
        return {"disks": {"/": 20, "/state": percent}}

    def test_healthy_vm_sends_nothing(self) -> None:
        self.assertEqual(self.run_check(), [])
        self.assertEqual(self.result.returncode, 0, self.result.stderr)

    def test_disk_alerts_once_per_level_and_clears_with_hysteresis(self) -> None:
        self.assertEqual(self.run_check(**self.disk(79)), [])
        [[subject, body]] = self.run_check(**self.disk(80))
        self.assertEqual(subject, "Docker VM alert: disk /state")
        self.assertIn("80% full, with 20 GB free", body)
        self.assertEqual(self.run_check(**self.disk(85)), [])
        [[_, body]] = self.run_check(**self.disk(90))
        self.assertIn("90% full", body)
        self.assertEqual(self.run_check(**self.disk(78)), [])
        [[subject, _]] = self.run_check(**self.disk(75))
        self.assertEqual(subject, "Docker VM recovered: disk /state")

    def test_missing_mount_alerts(self) -> None:
        [[_, body]] = self.run_check(disks={"/": 20})
        self.assertIn("/state is not mounted", body)

    def test_unresponsive_vm_alerts_on_the_second_failure_and_recovers(self) -> None:
        self.assertEqual(self.run_check(up=False), [])
        [[subject, _]] = self.run_check()
        self.assertEqual(subject, "Docker VM alert: vm")
        self.assertEqual(self.run_check(), [])
        [[subject, _]] = self.run_check(up=True)
        self.assertEqual(subject, "Docker VM recovered: vm")

    def test_outage_keeps_existing_problems(self) -> None:
        self.run_check(**self.disk(85))
        self.run_check(up=False)
        self.assertEqual(self.run_check(up=True), [])

    def test_stale_backup_alerts_after_the_check_hour_only(self) -> None:
        self.assertEqual(self.run_check(backup=1, backup_hour=24), [])
        [[subject, body]] = self.run_check()
        self.assertEqual(subject, "Docker VM alert: backup")
        self.assertIn("stale stamp", body)
        self.assertEqual(self.run_check(backup=0, backup_hour=24), [])
        [[subject, _]] = self.run_check()
        self.assertEqual(subject, "Docker VM recovered: backup")

    def test_failed_mail_is_retried(self) -> None:
        (self.dir / "mail-down").touch()
        self.assertEqual(self.run_check(**self.disk(85)), [])
        self.assertNotEqual(self.result.returncode, 0)
        (self.dir / "mail-down").unlink()
        self.assertEqual(len(self.run_check()), 1)


if __name__ == "__main__":
    unittest.main()
