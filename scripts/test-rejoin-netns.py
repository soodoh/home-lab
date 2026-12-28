#!/usr/bin/env python3
"""Exercise the network namespace rejoin helper against a fake Docker host."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "ansible/roles/docker_maintenance/files/rejoin-netns.sh"

MOCK_DOCKER = """#!/bin/sh
case "$1" in
  ps) ls "$FIXTURE_DIR/containers" ;;
  inspect) for id do :; done; cat "$FIXTURE_DIR/containers/$id" ;;
  *) printf '%s\\n' "$*" >>"$FIXTURE_DIR/actions" ;;
esac
"""

# /proc/PID/ns/net: the fixture maps each PID to a namespace.
MOCK_READLINK = """#!/bin/sh
pid=${1#/proc/}
cat "$FIXTURE_DIR/namespaces/${pid%%/*}"
"""

JOIN_REFUSED = "cannot join network of a non running container: owner"
OWNER_RESTARTING = "Container owner is restarting, wait until the container is running"
START_CANCELED = "context canceled"


class RejoinNetns(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix="rejoin-netns-test-")
        self.addCleanup(self.work.cleanup)
        root = Path(self.work.name)
        self.fixture = root / "fixture"
        bin_dir = root / "bin"
        for directory in (self.fixture / "containers", self.fixture / "namespaces", bin_dir):
            directory.mkdir(parents=True)
        for name, body in (("docker", MOCK_DOCKER), ("readlink", MOCK_READLINK)):
            tool = bin_dir / name
            tool.write_text(body, encoding="utf-8")
            tool.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "FIXTURE_DIR": str(self.fixture),
        }
        self.pid = 100
        self.container("gluetun", "new", mode="arr_network")

    def container(self, name, namespace, *, mode="container:gluetun", status="running", health="healthy", error=""):
        self.pid += 1
        pid = self.pid if status == "running" else 0
        (self.fixture / "containers" / name).write_text(
            f"{status}|{health}|{pid}|{mode}|/{name}|{error}\n", encoding="utf-8"
        )
        if pid:
            (self.fixture / "namespaces" / str(pid)).write_text(namespace, encoding="utf-8")

    def rejoin(self, *arguments):
        return subprocess.run(
            ["/bin/sh", str(HELPER), *arguments], env=self.env, text=True, capture_output=True, timeout=15
        )

    def assert_actions(self, *expected):
        check = self.rejoin("--check")
        self.assertEqual(check.returncode, 0 if expected else 1, check.stderr)
        path = self.fixture / "actions"
        self.assertFalse(path.exists(), "--check must not change anything")
        run = self.rejoin()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(path.read_text(encoding="utf-8").splitlines() if path.exists() else [], list(expected))

    def test_only_containers_in_an_old_namespace_restart(self):
        self.container("mousehole", "new")
        self.container("prowlarr", "old")
        self.container("sonarr", "old")
        self.container("unrelated", "other", mode="bridge")
        self.assert_actions("restart prowlarr sonarr")

    def test_nothing_happens_when_every_container_shares_its_namespace(self):
        self.container("prowlarr", "new")
        self.assert_actions()

    def test_containers_wait_until_the_owner_is_healthy(self):
        self.container("prowlarr", "old")
        self.container("sonarr", "", status="exited", error=JOIN_REFUSED)
        self.container("qbittorrent", "", status="created")
        for status, health in (("running", "starting"), ("running", "unhealthy"), ("restarting", "healthy"), ("exited", "healthy")):
            with self.subTest(status=status, health=health):
                self.container("gluetun", "new", mode="arr_network", status=status, health=health)
                self.assert_actions()

    def test_containers_docker_refused_to_start_are_recovered(self):
        self.container("mousehole", "", status="exited", error=OWNER_RESTARTING)
        self.container("prowlarr", "", status="exited", error=JOIN_REFUSED)
        self.assert_actions("restart mousehole prowlarr")

    def test_created_containers_left_by_aborted_compose_up_are_recovered(self):
        self.container("prowlarr", "", status="created")
        self.container("qbittorrent", "", status="created")
        self.container("radarr", "", status="created", error=JOIN_REFUSED)
        self.container("sonarr", "", status="created", error=OWNER_RESTARTING)
        self.assert_actions(
            "restart prowlarr qbittorrent radarr sonarr",
            "exec gluetun /bin/sh /scripts/qbittorrent_port.sh",
        )

    def test_a_start_canceled_by_an_unrelated_compose_failure_is_recovered(self):
        self.container("qbittorrent", "", status="created", error=START_CANCELED)
        self.assert_actions("restart qbittorrent", "exec gluetun /bin/sh /scripts/qbittorrent_port.sh")

    def test_deliberately_stopped_or_otherwise_failed_containers_stay_stopped(self):
        self.container("prowlarr", "", status="exited")
        self.container("sonarr", "", status="exited", error="driver failed programming external connectivity")
        self.container("radarr", "", status="created", error="driver failed programming external connectivity")
        self.assert_actions()

    def test_a_missing_owner_is_ignored(self):
        self.container("prowlarr", "old", mode="container:removed")
        self.assert_actions()

    def test_qbittorrent_gets_its_forwarded_port_again(self):
        self.container("qbittorrent", "old")
        self.assert_actions("restart qbittorrent", "exec gluetun /bin/sh /scripts/qbittorrent_port.sh")


if __name__ == "__main__":
    unittest.main()
