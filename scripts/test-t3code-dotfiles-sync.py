#!/usr/bin/env python3
"""Exercise the T3 Code dotfiles sync against real Git repositories and a fake mise."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SYNC = ROOT / "services/data/t3code/sync-dotfiles.sh"
WORKFLOW = "dotfiles/personal/t3/workflows/agent-workflows.ts"

MOCK_MISE = """#!/bin/sh
printf '%s\\n' "$*" >>"$MISE_LOG"
case "$*" in
  *" tasks info "* | *" run "*)
    for task; do :; done
    grep -qxF "$task" "$DOTFILES_REPO_DIR/mise.toml" ;;
esac
"""
OLD_TASK = "configure:docker-compose-plugin"
NEW_TASK = "configure:docker-cli-plugins"


class DotfilesSync(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="t3code-dotfiles-sync-test-")
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.origin = root / "origin"
        self.live = root / "live"
        self.mise_log = root / "mise.log"
        bin_dir = root / "bin"
        bin_dir.mkdir()
        mise = bin_dir / "mise"
        mise.write_text(MOCK_MISE, encoding="utf-8")
        mise.chmod(0o755)
        self.env = {
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(root / "home"),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "MISE_LOG": str(self.mise_log),
            "DOTFILES_REPO_URL": str(self.origin),
            "DOTFILES_REPO_DIR": str(self.live),
        }
        self.git(root, "init", "--quiet", "--initial-branch=main", str(self.origin))
        self.publish(WORKFLOW, "v1", "first workflows")
        self.publish("mise.toml", f"{NEW_TASK}\nv1\n", "first tools")

    def git(self, directory, *arguments):
        return subprocess.run(
            ["git", "-C", str(directory), "-c", "user.name=test", "-c", "user.email=test@example.invalid", *arguments],
            env=self.env, text=True, capture_output=True, check=True, timeout=15,
        ).stdout.strip()

    def publish(self, path, content, subject):
        target = self.origin / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.git(self.origin, "add", path)
        self.git(self.origin, "commit", "--quiet", "-m", subject)

    def sync(self):
        self.mise_log.unlink(missing_ok=True)
        result = subprocess.run(["bash", str(SYNC)], env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("install --locked", self.mise_log.read_text(encoding="utf-8"))
        return result.stderr

    def assert_live_at(self, revision):
        self.assertEqual(self.git(self.live, "rev-parse", "HEAD"), self.git(self.origin, "rev-parse", revision))

    def test_first_start_clones_main(self):
        self.sync()
        self.assert_live_at("main")

    def test_changes_outside_the_workflows_are_pulled(self):
        self.sync()
        self.publish("mise.toml", f"{NEW_TASK}\nv2\n", "update tools")
        self.sync()
        self.assert_live_at("main")

    def test_workflow_changes_hold_the_checkout_until_deployed(self):
        self.sync()
        self.publish("mise.toml", f"{NEW_TASK}\nv2\n", "update tools")
        self.publish(WORKFLOW, "v2", "change workflows")
        for _ in range(2):
            output = self.sync()
            self.assert_live_at("main~2")
            self.assertIn("update tools", output)
            self.assertIn("change workflows", output)

        # What t3:deploy does.
        self.git(self.live, "merge", "--ff-only", "--quiet", "origin/main")
        self.publish("mise.toml", f"{NEW_TASK}\nv3\n", "update tools again")
        self.sync()
        self.assert_live_at("main")

    def test_docker_plugins_task_is_found_under_its_old_and_new_name(self):
        for task in (OLD_TASK, NEW_TASK):
            self.publish("mise.toml", f"{task}\nrenamed\n", f"name the task {task}")
            self.sync()
            self.assert_live_at("main")
            self.assertTrue(self.mise_log.read_text(encoding="utf-8").endswith(f" run {task}\n"))

    def test_local_edits_elsewhere_do_not_block_the_sync(self):
        self.publish("gitignore_global", "v1", "add ignore file")
        self.sync()
        (self.live / "gitignore_global").write_text("local", encoding="utf-8")
        self.publish("mise.toml", f"{NEW_TASK}\nv2\n", "update tools")
        self.sync()
        self.assert_live_at("main")
        self.assertEqual((self.live / "gitignore_global").read_text(encoding="utf-8"), "local")

    def test_unreachable_origin_keeps_the_checkout(self):
        self.sync()
        live = self.git(self.live, "rev-parse", "HEAD")
        self.origin.rename(self.origin.with_name("moved"))
        self.assertIn("offline", self.sync())
        self.assertEqual(self.git(self.live, "rev-parse", "HEAD"), live)


if __name__ == "__main__":
    unittest.main()
