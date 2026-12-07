#!/usr/bin/env python3
"""Behavior tests for the Host lock command installed by host_primitives."""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sops_test_helpers import run_local_playbook  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

# Portable stand-in for util-linux flock(1) on hosts without it (macOS).
FLOCK_SHIM = f"""#!{sys.executable}
import errno, fcntl, sys, time
args = sys.argv[1:]
fd = int(args[-1])
timeout = float(args[args.index("--timeout") + 1]) if "--timeout" in args else 0.0
deadline = time.monotonic() + timeout
while True:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sys.exit(0)
    except OSError as err:
        if err.errno not in (errno.EACCES, errno.EAGAIN) or "--nonblock" in args or time.monotonic() >= deadline:
            sys.exit(1)
        time.sleep(0.05)
"""


class HostLockCommandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._dir = tempfile.TemporaryDirectory(prefix="host-lock-test-")
        cls.work = Path(cls._dir.name)
        cls.lock = cls.work / "state" / "host.lock"
        cls.command = cls.work / "libexec" / "with-host-lock"
        play = cls.work / "install.yml"
        play.write_text(yaml.safe_dump([{
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {
                "ansible_become": False,
                "ansible_python_interpreter": shutil.which("python3"),
                "host_primitives_lock_path": str(cls.lock),
                "host_primitives_lock_command": str(cls.command),
                "host_primitives_owner": os.getuid(),
                "host_primitives_group": os.getgid(),
            },
            "tasks": [{"ansible.builtin.include_role": {"name": "host_primitives", "tasks_from": "host-lock"}}],
        }]), encoding="utf-8")
        result = run_local_playbook(ROOT, cls.work, play)
        assert result.returncode == 0, result.stdout + result.stderr
        cls.path = os.environ["PATH"]
        if not shutil.which("flock"):
            shim_dir = cls.work / "bin"
            shim_dir.mkdir()
            (shim_dir / "flock").write_text(FLOCK_SHIM, encoding="utf-8")
            (shim_dir / "flock").chmod(0o755)
            cls.path = f"{shim_dir}{os.pathsep}{cls.path}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls._dir.cleanup()

    def setUp(self) -> None:
        self.marker = self.work / "ran"
        self.marker.unlink(missing_ok=True)

    def run_locked(self, *mode: str, command: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        argv = [str(self.command), *mode, "--", *(command or ["touch", str(self.marker)])]
        return subprocess.run(argv, env={**os.environ, "PATH": self.path},
                              capture_output=True, text=True, timeout=30, check=False)

    def hold_lock(self):
        holder = self.lock.open("rb")
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(holder.close)
        return holder

    def test_install_creates_root_only_lock_file(self) -> None:
        self.assertTrue(self.lock.is_file())
        self.assertEqual(self.lock.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.command.stat().st_mode & 0o777, 0o755)

    def test_uncontended_runs_command_with_arguments(self) -> None:
        result = self.run_locked("--wait", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.marker.exists())

    def test_command_holds_lock_while_running(self) -> None:
        probe = [sys.executable, "-c",
                 "import fcntl, sys\n"
                 f"f = open({str(self.lock)!r}, 'rb')\n"
                 "try:\n    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept OSError:\n    sys.exit(0)\n"
                 "sys.exit(3)\n"]
        result = self.run_locked("--wait", "1", command=probe)
        self.assertEqual(result.returncode, 0, "the wrapped command must run while the lock is held")

    def test_contended_wait_times_out_without_running(self) -> None:
        self.hold_lock()
        result = self.run_locked("--wait", "1")
        self.assertEqual(result.returncode, 75)
        self.assertIn("timed out", result.stderr)
        self.assertFalse(self.marker.exists())

    def test_contended_skip_exits_zero_without_running(self) -> None:
        self.hold_lock()
        result = self.run_locked("--skip")
        self.assertEqual(result.returncode, 0)
        self.assertIn("skipping", result.stderr)
        self.assertFalse(self.marker.exists())

    def test_refuses_missing_or_symlinked_lock_without_creating_it(self) -> None:
        backup = self.lock.with_suffix(".bak")
        self.lock.rename(backup)
        try:
            missing = self.run_locked("--wait", "0")
            self.assertEqual(missing.returncode, 70)
            self.assertFalse(self.lock.exists())
            self.lock.symlink_to(backup)
            linked = self.run_locked("--wait", "0")
            self.assertEqual(linked.returncode, 70)
        finally:
            self.lock.unlink(missing_ok=True)
            backup.rename(self.lock)
        self.assertFalse(self.marker.exists())

    def test_rejects_malformed_invocations(self) -> None:
        for argv in (["--wait", "soon"], ["--wait", "1", "touch"], ["--skip"], []):
            result = subprocess.run([str(self.command), *argv], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 64, argv)


class KomodoHostLockContractTest(unittest.TestCase):
    """Komodo is the one host-lock adapter that cannot read Ansible variables."""

    def test_komodo_wrapper_uses_the_installed_lock_command(self) -> None:
        group_vars = yaml.safe_load((ROOT / "ansible/inventory/group_vars/home_lab.yml").read_text(encoding="utf-8"))
        command = group_vars["host_primitives_lock_command"]
        resources = tomllib.loads((ROOT / "komodo/resources.toml").read_text(encoding="utf-8"))
        wrappers = [stack["config"]["compose_cmd_wrapper"] for stack in resources["stack"]
                    if "compose_cmd_wrapper" in stack.get("config", {})]
        self.assertTrue(wrappers)
        for wrapper in wrappers:
            self.assertIn(f"exec {command} --wait ", wrapper)
            self.assertTrue(wrapper.endswith("-- [[COMPOSE_COMMAND]]"))
        compose = yaml.safe_load((ROOT / "komodo/compose.yml").read_text(encoding="utf-8"))
        mounts = compose["services"]["komodo-periphery"]["volumes"]
        lock_dir = str(Path(command).parent)
        self.assertIn(f"{lock_dir}:{lock_dir}:ro", mounts)
        lock_path_dir = str(Path(group_vars["host_primitives_lock_path"]).parent)
        self.assertIn(f"{lock_path_dir}:{lock_path_dir}:ro", mounts)


if __name__ == "__main__":
    unittest.main()
