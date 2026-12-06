#!/usr/bin/env python3
"""Exercise native Compose file merge and mount/consumer behavior in an offline fixture."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import uuid

LABEL = "io.home-lab.credential-generation"
OLD = b"synthetic-predecessor"
NEW = b"synthetic-candidate"
REJECTED = b"synthetic-unhealthy-candidate"
IMAGES = ("python:3.13-slim", "python:3.12-slim")
START_READER = """
from pathlib import Path
import time
Path('/tmp/startup-value').write_bytes(Path('/run/secrets/credential').read_bytes())
time.sleep(3600)
"""
CHECK_READER = """
from pathlib import Path
p = Path('/tmp/startup-value')
raise SystemExit(not p.exists() or p.read_bytes().startswith(b'synthetic-unhealthy'))
"""


class ComposeCredentialRefresh(unittest.TestCase):
    def setUp(self):
        endpoint = os.environ.get("HOME_LAB_COMPOSE_FIXTURE_HOST", "")
        if not endpoint:
            self.skipTest("explicit local test Docker socket required")
        self.assertTrue(endpoint.startswith("unix:///") and Path(endpoint[7:]).is_socket(), "expected a local Unix socket")
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="credential-refresh-")))
        config = self.work / "docker"
        plugins = config / "cli-plugins"
        plugins.mkdir(parents=True)
        compose = Path(shutil.which("docker-compose") or Path.home() / ".docker/cli-plugins/docker-compose")
        if compose.is_file():
            (plugins / "docker-compose").symlink_to(compose.resolve(strict=True))
        self.env = {"HOME": str(self.work), "PATH": os.environ["PATH"], "DOCKER_HOST": endpoint,
                    "DOCKER_CONFIG": str(config), "TMPDIR": str(self.work)}
        self.project = "home-lab-credential-fixture-" + uuid.uuid4().hex
        self.volume = self.project + "-inputs"
        self.docker("version", "--format", "{{.Server.Os}}", expected=b"linux")
        image_ids = {self.docker("image", "inspect", "--format", "{{.Id}}", image).stdout for image in IMAGES}
        self.assertEqual(len(image_ids), 2, "cached fixture images must be distinct")
        self.docker("volume", "create", self.volume)
        self.addCleanup(self.docker, "volume", "rm", self.volume)
        mountpoint = self.docker("volume", "inspect", "--format", "{{.Mountpoint}}", self.volume).stdout.decode().strip()
        self.assertTrue(mountpoint.startswith("/") and mountpoint.split("/")[-2:] == [self.volume, "_data"])
        self.source = mountpoint + "/protected/live"
        self.write_json("compose.json", {"include": ["./services.json"]})
        self.services = {
            "reader": {
                "image": IMAGES[0], "network_mode": "none", "command": ["python", "-c", START_READER],
                "labels": {"io.home-lab.fixture-unrelated": "retained"}, "secrets": ["credential"],
                "healthcheck": {"test": ["CMD", "python", "-c", CHECK_READER], "interval": "200ms", "retries": 3},
            },
            "peer": {"image": IMAGES[0], "network_mode": "none", "command": ["sleep", "3600"]},
        }
        self.write_services()
        self.write_json("generation.json", {"services": {"reader": {"labels": {LABEL: uuid.uuid4().hex}}}})
        self.addCleanup(self.compose, "down", "--timeout", "1")

    def docker(self, *args, data=None, status=0, expected=None):
        result = subprocess.run(["docker", *args], cwd=self.work, env=self.env, input=data,
                                capture_output=True, timeout=45, check=False)
        if status == 0:
            self.assertEqual(result.returncode, 0, f"Docker {args[0]} failed")
        else:
            self.assertNotEqual(result.returncode, 0, f"Docker {args[0]} unexpectedly succeeded")
        if expected is not None:
            self.assertTrue(result.stdout.strip() == expected, f"unexpected Docker {args[0]} evidence")
        return result

    def compose(self, *args, **kwargs):
        return self.docker("compose", "--project-name", self.project, "--env-file", "/dev/null",
                           "-f", "compose.json", "-f", "generation.json", *args, **kwargs)

    def write_json(self, file, value):
        (self.work / file).write_text(json.dumps(value))

    def write_services(self):
        self.write_json("services.json", {"services": self.services, "secrets": {"credential": {"file": self.source}}})

    def write_generation(self):
        generation = uuid.uuid4().hex
        self.write_json("generation.json", {"services": {"reader": {"labels": {LABEL: generation}}}})
        return generation

    def store(self, program, data=None):
        self.docker("run", "--rm", "--name", self.project + "-writer", "--pull", "never", "--network", "none",
                    "--mount", f"type=volume,source={self.volume},target=/fixture", "--workdir", "/fixture", "-i",
                    IMAGES[0], "python", "-c", program, data=data)

    def replace_live(self, data):
        self.store("""
from pathlib import Path
import os, sys
os.umask(0o077)
p = Path('protected/candidate')
p.write_bytes(sys.stdin.buffer.read())
p.replace('protected/live')
""", data)

    def snapshot_predecessor(self):
        self.store("""
from pathlib import Path
import os
os.umask(0o077)
Path('protected/before').write_bytes(Path('protected/live').read_bytes())
""")

    def assert_predecessor(self, expected):
        self.store("""
from pathlib import Path
import sys
p = Path('protected/before')
raise SystemExit((p.parent.stat().st_mode & 0o777) != 0o700 or
                 (p.stat().st_mode & 0o777) != 0o600 or p.read_bytes() != sys.stdin.buffer.read())
""", expected)

    def up(self, *, status=0):
        self.compose("up", "-d", "--pull", "never", "--no-build", "--wait", "--wait-timeout", "12", status=status)

    def container(self, service):
        container = self.compose("ps", "--all", "--quiet", service).stdout.decode().strip()
        self.assertRegex(container, r"^[0-9a-f]{64}$")
        return container

    def assert_startup_value(self, container, expected):
        self.docker("exec", "-i", container, "python", "-c",
                    "from pathlib import Path; import sys; "
                    "raise SystemExit(Path('/tmp/startup-value').read_bytes() != sys.stdin.buffer.read())",
                    data=expected)

    def assert_mount_source(self, container):
        self.docker("inspect", "--format", "{{range .Mounts}}{{if eq .Destination \"/run/secrets/credential\"}}"
                    "{{.Type}} {{.RW}} {{.Source}}{{end}}{{end}}", container,
                    expected=f"bind false {self.source}".encode())

    def test_native_merge_refresh_and_readback_preserve_predecessors(self):
        self.store("""
from pathlib import Path
import os, sys
os.umask(0o077)
Path('protected').mkdir()
value = sys.stdin.buffer.read()
Path('protected/live').write_bytes(value)
Path('protected/before').write_bytes(value)
""", OLD)
        self.compose("config", "--quiet")
        self.up()
        reader, peer = self.container("reader"), self.container("peer")
        self.assert_startup_value(reader, OLD)

        self.replace_live(NEW)
        self.assert_mount_source(reader)
        self.docker("exec", "-i", reader, "python", "-c",
                    "from pathlib import Path; import sys; "
                    "raise SystemExit(Path('/run/secrets/credential').read_bytes() != sys.stdin.buffer.read())",
                    data=OLD)
        self.up()
        self.assertEqual((self.container("reader"), self.container("peer")), (reader, peer))

        generation = self.write_generation()
        self.up()
        refreshed = self.container("reader")
        self.assertNotEqual(refreshed, reader)
        self.assertEqual(self.container("peer"), peer)
        self.docker("inspect", "--format", f'{{{{index .Config.Labels "{LABEL}"}}}}', refreshed, expected=generation.encode())
        self.docker("inspect", "--format", '{{index .Config.Labels "io.home-lab.fixture-unrelated"}}', refreshed, expected=b"retained")
        self.assert_mount_source(refreshed)
        self.assert_startup_value(refreshed, NEW)
        self.assert_predecessor(OLD)

        self.services["peer"]["image"] = IMAGES[1]
        self.write_services()
        self.up()
        updated_peer = self.container("peer")
        self.assertNotEqual(updated_peer, peer)
        self.assertEqual(self.container("reader"), refreshed)
        self.assert_startup_value(refreshed, NEW)

        self.snapshot_predecessor()
        self.replace_live(REJECTED)
        self.write_generation()
        self.up(status=1)
        failed = self.container("reader")
        self.assertNotEqual(failed, refreshed)
        self.docker("inspect", "--format", "{{.State.Health.Status}}", failed, expected=b"unhealthy")
        self.assertEqual(self.container("peer"), updated_peer)
        self.assert_predecessor(NEW)


if __name__ == "__main__":
    unittest.main()
