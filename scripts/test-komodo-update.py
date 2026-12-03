#!/usr/bin/env python3
"""Behavior tests for ansible/roles/komodo/files/komodo-update.sh."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ansible/roles/komodo/files/komodo-update.sh"

FAKE_DOCKER = """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "${FAKE_DOCKER_LOG}"
if [[ -n ${FAKE_DOCKER_FAIL_ON:-} ]]; then
  for arg in "$@"; do
    if [[ $arg == "$FAKE_DOCKER_FAIL_ON" ]]; then
      exit 1
    fi
  done
fi
"""


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    res = subprocess.run(["git", "-C", str(cwd), *args], env=env, capture_output=True, text=True, check=True)
    return res.stdout.strip()


class KomodoUpdateTest(unittest.TestCase):
    def _init_repo(self, tmp: Path, compose_text: str, resources_text: str) -> tuple[Path, Path]:
        bare = tmp / "remote.git"
        work = tmp / "work"
        bare.mkdir()
        work.mkdir()
        _git(bare, "init", "--bare", "--initial-branch=main")
        _git(work, "init", "--initial-branch=main")
        _git(work, "remote", "add", "origin", str(bare))
        self._commit(work, compose_text, resources_text, "initial")
        return bare, work

    def _commit(self, work: Path, compose_text: str, resources_text: str, msg: str) -> str:
        komodo_dir = work / "komodo"
        komodo_dir.mkdir(exist_ok=True)
        (komodo_dir / "compose.yml").write_text(compose_text, encoding="utf-8")
        (komodo_dir / "resources.toml").write_text(resources_text, encoding="utf-8")
        _git(work, "add", "komodo/compose.yml", "komodo/resources.toml")
        _git(work, "commit", "-m", msg)
        _git(work, "push", "-u", "origin", "main")
        return _git(work, "rev-parse", "--short=12", "HEAD")

    def _make_fake_docker(self, tmp: Path) -> tuple[Path, Path]:
        docker_bin = tmp / "fake-docker"
        docker_log = tmp / "docker.log"
        docker_bin.write_text(FAKE_DOCKER, encoding="utf-8")
        docker_bin.chmod(0o755)
        docker_log.write_text("", encoding="utf-8")
        return docker_bin, docker_log

    def _run(
        self,
        deploy_dir: Path,
        repo_path: Path,
        docker_bin: Path,
        docker_log: Path,
        *,
        fail_on: str = "",
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ["PATH"],
            "KOMODO_DEPLOY_DIR": str(deploy_dir),
            "KOMODO_PROJECT_NAME": "komodo",
            "KOMODO_UPDATE_REPO_URL": f"file://{repo_path}",
            "KOMODO_UPDATE_BRANCH": "main",
            "KOMODO_DOCKER_BIN": str(docker_bin),
            "FAKE_DOCKER_LOG": str(docker_log),
            "FAKE_DOCKER_FAIL_ON": fail_on,
        }
        return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30)

    def test_noop_when_files_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            bare, _ = self._init_repo(tmp, "services:\n  komodo-core:\n    image: v1\n", "name = 'v1'\n")
            deploy_dir = tmp / "srv-komodo"
            deploy_dir.mkdir()
            (deploy_dir / "compose.yml").write_text("services:\n  komodo-core:\n    image: v1\n", encoding="utf-8")
            (deploy_dir / "resources.toml").write_text("name = 'v1'\n", encoding="utf-8")
            docker_bin, docker_log = self._make_fake_docker(tmp)

            res = self._run(deploy_dir, bare, docker_bin, docker_log)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("komodo_update=noop", res.stdout)
            self.assertEqual(docker_log.read_text(encoding="utf-8").strip(), "")

    def test_updates_compose_only_without_forcing_core_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            bare, work = self._init_repo(tmp, "services:\n  komodo-core:\n    image: v1\n", "name = 'v1'\n")
            deploy_dir = tmp / "srv-komodo"
            deploy_dir.mkdir()
            (deploy_dir / "compose.yml").write_text("services:\n  komodo-core:\n    image: v1\n", encoding="utf-8")
            (deploy_dir / "resources.toml").write_text("name = 'v1'\n", encoding="utf-8")
            self._commit(work, "services:\n  komodo-core:\n    image: v2\n", "name = 'v1'\n", "bump image")
            docker_bin, docker_log = self._make_fake_docker(tmp)

            res = self._run(deploy_dir, bare, docker_bin, docker_log)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("komodo_update=updated", res.stdout)
            self.assertIn("compose_changed=1 resources_changed=0", res.stdout)
            self.assertIn("image: v2", (deploy_dir / "compose.yml").read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE((deploy_dir / "compose.yml").stat().st_mode), 0o644)

            calls = docker_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 3)
            self.assertIn(" config --quiet", calls[0])
            self.assertIn(" pull --quiet", calls[1])
            self.assertIn(" up -d --no-build --pull never --remove-orphans --wait --wait-timeout 180", calls[2])

    def test_updates_resources_only_and_refreshes_komodo_core_bind_mount(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            bare, work = self._init_repo(tmp, "services:\n  komodo-core:\n    image: v1\n", "name = 'v1'\n")
            deploy_dir = tmp / "srv-komodo"
            deploy_dir.mkdir()
            (deploy_dir / "compose.yml").write_text("services:\n  komodo-core:\n    image: v1\n", encoding="utf-8")
            (deploy_dir / "resources.toml").write_text("name = 'v1'\n", encoding="utf-8")
            self._commit(work, "services:\n  komodo-core:\n    image: v1\n", "name = 'v2'\n", "update sync")
            docker_bin, docker_log = self._make_fake_docker(tmp)

            res = self._run(deploy_dir, bare, docker_bin, docker_log)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("compose_changed=0 resources_changed=1", res.stdout)
            self.assertEqual((deploy_dir / "resources.toml").read_text(encoding="utf-8"), "name = 'v2'\n")

            calls = docker_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 1)
            self.assertIn(" up -d --no-deps --no-build --pull never --force-recreate --wait --wait-timeout 180 komodo-core", calls[0])

    def test_fails_closed_without_modifying_deploy_dir_when_config_or_pull_fails(self) -> None:
        for stage, expected_reason in (("config", "compose_config_invalid"), ("pull", "compose_pull_failed")):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as raw:
                tmp = Path(raw)
                bare, work = self._init_repo(tmp, "services:\n  komodo-core:\n    image: v1\n", "name = 'v1'\n")
                deploy_dir = tmp / "srv-komodo"
                deploy_dir.mkdir()
                (deploy_dir / "compose.yml").write_text("services:\n  komodo-core:\n    image: v1\n", encoding="utf-8")
                (deploy_dir / "resources.toml").write_text("name = 'v1'\n", encoding="utf-8")
                self._commit(work, "services:\n  komodo-core:\n    image: v2\n", "name = 'v2'\n", "candidate")
                docker_bin, docker_log = self._make_fake_docker(tmp)

                res = self._run(deploy_dir, bare, docker_bin, docker_log, fail_on=stage)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(f"reason={expected_reason}", res.stderr)
                self.assertIn("image: v1", (deploy_dir / "compose.yml").read_text(encoding="utf-8"))
                self.assertEqual((deploy_dir / "resources.toml").read_text(encoding="utf-8"), "name = 'v1'\n")

    def test_rejects_symlink_deploy_dir(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            bare, _ = self._init_repo(tmp, "services:\n  komodo-core:\n    image: v1\n", "name = 'v1'\n")
            real_dir = tmp / "real"
            real_dir.mkdir()
            link_dir = tmp / "link"
            link_dir.symlink_to(real_dir)
            docker_bin, docker_log = self._make_fake_docker(tmp)

            res = self._run(link_dir, bare, docker_bin, docker_log)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("reason=deploy_dir_unavailable", res.stderr)


if __name__ == "__main__":
    unittest.main()
