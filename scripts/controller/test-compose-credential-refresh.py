#!/usr/bin/env python3
"""Exercise native Compose file merge and mount/consumer behavior in an offline fixture."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[2]
PUBLICATION = runpy.run_path(str(ROOT / 'ansible/roles/komodo/files/managed-publication.py'))
ARCHIVE_TREE = PUBLICATION['archive_tree']
BIND_MATCHES = PUBLICATION['bind_matches']
OBSERVE_CONTAINERS = PUBLICATION['containers']
TREE_SYNC = PUBLICATION['tree_sync']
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
            self.skipTest("explicit disposable local test Docker socket required")
        self.assertEqual(os.environ.get('HOME_LAB_COMPOSE_FIXTURE_DISPOSABLE'), 'yes')
        self.assertEqual(os.geteuid(), 0, 'mount namespace readback requires root on the disposable Linux host')
        self.assertTrue(Path('/proc/self/root').exists(), 'fixture must share the Linux daemon mount namespace host')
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
        self.docker("ps", "-aq", expected=b"")
        image_ids = {self.docker("image", "inspect", "--format", "{{.Id}}", image).stdout for image in IMAGES}
        self.assertEqual(len(image_ids), 2, "cached fixture images must be distinct")
        self.docker("volume", "create", self.volume)
        self.addCleanup(self.docker, "volume", "rm", self.volume)
        mountpoint = self.docker("volume", "inspect", "--format", "{{.Mountpoint}}", self.volume).stdout.decode().strip()
        self.assertTrue(mountpoint.startswith("/") and mountpoint.split("/")[-2:] == [self.volume, "_data"])
        self.source = mountpoint + "/protected/live"
        self.write_json("compose.json", {"include": ["./services.yml"]})
        self.services = {
            "nextcloud": {
                "image": IMAGES[0], "network_mode": "none", "command": ["python", "-c", START_READER],
                "labels": {"io.home-lab.fixture-unrelated": "retained"}, "secrets": ["credential"],
                "healthcheck": {"test": ["CMD", "python", "-c", CHECK_READER], "interval": "200ms", "retries": 3},
            },
            "peer": {"image": IMAGES[0], "network_mode": "none", "command": ["sleep", "3600"]},
        }
        self.services['nextcloud-cron'] = dict(self.services['nextcloud'])
        self.write_services()
        self.write_generation()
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
        document = {'services': self.services, 'secrets': {'credential': {'file': self.source}}}
        for service in ('nextcloud', 'nextcloud-cron'):
            document['services'][service]['image'] = 'fixture-image-reference'
        text = yaml.safe_dump(document).replace('image: fixture-image-reference', 'image: *nextcloud-image')
        (self.work / 'services.yml').write_text(f'x-nextcloud-image: &nextcloud-image {IMAGES[0]}\n{text}')

    def write_generation(self):
        generation = uuid.uuid4().hex
        self.write_json('generation.json', {'services': {name: {'labels': {LABEL: generation if name == 'nextcloud' else uuid.uuid4().hex}}
                                                         for name in ('nextcloud', 'nextcloud-cron')}})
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

    def publication_readback(self, container):
        state = self.docker('inspect', '--format', '{{.State.Pid}} {{json .Mounts}}', container).stdout
        pid, mounts = state.split(b' ', 1)
        return BIND_MATCHES((container, None, None, None, int(pid), True, None, json.loads(mounts)),
                            Path(self.source), '/run/secrets/credential')

    def test_uid_1000_can_read_a_directory_bind_after_source_recovery(self):
        repo = self.work / 'repo'
        repo.mkdir()

        def git(*args):
            return subprocess.run(['git', '-C', str(repo), *args], env=self.env, capture_output=True,
                                  check=True, text=True, timeout=20).stdout.strip()

        git('init', '--quiet')
        relative = Path('services/data/recyclarr/configs')
        fixture = relative / 'nested' / 'fixture.yml'
        (repo / fixture.parent).mkdir(parents=True)
        (repo / fixture).write_text('synthetic: true\n')
        git('add', '--', str(fixture))
        git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
            '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')

        snapshot = self.work / 'selected'
        current = self.work / 'current'
        snapshot.mkdir(mode=0o700)
        current.mkdir(mode=0o700)
        previous_umask = os.umask(0o077)
        try:
            ARCHIVE_TREE(repo, git('rev-parse', 'HEAD'), snapshot)
            # Model a directory already mounted from an interrupted publication.
            (current / fixture.parent).mkdir(parents=True)
            (current / fixture).write_text('synthetic: true\n')
        finally:
            os.umask(previous_umask)
        mounted = current / relative
        directory_before = mounted.stat()
        container = self.docker('run', '--detach', '--pull', 'never', '--network', 'none', '--read-only',
                                '--cap-drop', 'ALL', '--user', '1000:1000', '--mount',
                                f'type=bind,source={mounted},target=/config,readonly', IMAGES[0], 'sleep', '3600')
        cid = container.stdout.decode().strip()
        self.addCleanup(self.docker, 'rm', '-f', cid)
        read_config = ('exec', cid, 'python', '-c',
                       'from pathlib import Path; import os; assert os.getuid() == 1000; '
                       'assert Path("/config/nested/fixture.yml").read_bytes() == b"synthetic: true\\n"')
        denied = self.docker(*read_config, status=1)
        self.assertIn(b'PermissionError', denied.stderr)
        TREE_SYNC(snapshot, current)
        self.assertTrue(os.path.samestat(directory_before, mounted.stat()))
        self.docker(*read_config)
        self.assertEqual(current.stat().st_mode & 0o777, 0o700)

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
        with patch.dict(OBSERVE_CONTAINERS.__globals__, DOCKER=['docker', '--host', self.env['DOCKER_HOST']],
                        ENV=self.env, PROJECT=self.project):
            observed = {item[1]: (item[5], item[6]) for item in OBSERVE_CONTAINERS()}
        self.assertEqual(observed, {'nextcloud': (True, 'healthy'), 'nextcloud-cron': (True, 'healthy'),
                                    'peer': (True, None)})
        reader, cron, peer = (self.container(name) for name in ('nextcloud', 'nextcloud-cron', 'peer'))
        self.assert_startup_value(reader, OLD)
        self.assert_startup_value(cron, OLD)
        self.assertTrue(self.publication_readback(reader))
        self.assertTrue(self.publication_readback(cron))

        self.replace_live(NEW)
        self.assert_mount_source(reader)
        self.assertFalse(self.publication_readback(reader))
        self.assertFalse(self.publication_readback(cron))
        self.docker("exec", "-i", reader, "python", "-c",
                    "from pathlib import Path; import sys; "
                    "raise SystemExit(Path('/run/secrets/credential').read_bytes() != sys.stdin.buffer.read())",
                    data=OLD)
        self.up()
        self.assertEqual(tuple(self.container(name) for name in ('nextcloud', 'nextcloud-cron', 'peer')), (reader, cron, peer))

        generation = self.write_generation()
        self.up()
        refreshed, refreshed_cron = (self.container(name) for name in ('nextcloud', 'nextcloud-cron'))
        self.assertNotEqual(refreshed, reader)
        self.assertNotEqual(refreshed_cron, cron)
        self.assertEqual(self.container("peer"), peer)
        self.docker("inspect", "--format", f'{{{{index .Config.Labels "{LABEL}"}}}}', refreshed, expected=generation.encode())
        self.docker("inspect", "--format", '{{index .Config.Labels "io.home-lab.fixture-unrelated"}}', refreshed, expected=b"retained")
        self.assert_mount_source(refreshed)
        self.assert_startup_value(refreshed, NEW)
        self.assert_mount_source(refreshed_cron)
        self.assert_startup_value(refreshed_cron, NEW)
        self.assertTrue(self.publication_readback(refreshed))
        self.assertTrue(self.publication_readback(refreshed_cron))
        self.up()
        self.assertEqual(tuple(self.container(name) for name in ('nextcloud', 'nextcloud-cron', 'peer')),
                         (refreshed, refreshed_cron, peer))
        self.compose('restart', 'nextcloud')
        self.up()
        self.assertEqual(self.container('nextcloud'), refreshed)
        self.assert_startup_value(refreshed, NEW)
        self.assert_predecessor(OLD)

        self.services["peer"]["image"] = IMAGES[1]
        self.write_services()
        self.up()
        updated_peer = self.container("peer")
        self.assertNotEqual(updated_peer, peer)
        self.assertEqual(self.container('nextcloud'), refreshed)
        self.assertEqual(self.container('nextcloud-cron'), refreshed_cron)
        self.assert_startup_value(refreshed, NEW)

        self.snapshot_predecessor()
        self.replace_live(REJECTED)
        self.write_generation()
        self.up(status=1)
        failed = self.container('nextcloud')
        self.assertNotEqual(failed, refreshed)
        self.docker("inspect", "--format", "{{.State.Health.Status}}", failed, expected=b"unhealthy")
        self.assertEqual(self.container("peer"), updated_peer)
        self.assert_predecessor(NEW)


if __name__ == "__main__":
    unittest.main()
