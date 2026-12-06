#!/usr/bin/env python3
"""Test immutable input matching without executing any selected tree's code."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from compose_credential_inputs import InputRefusal, git as matcher_git, match, require_compatible_tree

OLD = "example/reader:1.0@sha256:" + "a" * 64
NEW = "example/reader:1.1@sha256:" + "b" * 64


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True, text=True).stdout.strip()


class ComposeCredentialInputs(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="credential-inputs-")))
        git(self.repo, "init", "--quiet")
        self.files = {
            "docker-compose.yml": "include:\n  - ./services/reader.yml\n",
            "services/reader.yml": f"services:\n  reader:\n    image: {OLD}\n    command: [read]\n",
            "services/config.env": "PUBLIC=value\n",
            "services/credentials.json": '{"files": []}\n',
            "services/data/credentials/production.env.j2": "{{ synthetic_input }}\n",
            "secrets/production.sops.yaml": "synthetic-ciphertext",
            "infrastructure/tofu/authentik/desired.json": '{}\n',
            "ansible/roles/sops_authority/tasks/load.yml": "synthetic-renderer",
        }
        self.reviewed = self.tree(self.files)

    def tree(self, files):
        for name, content in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        git(self.repo, "add", "--all")
        return git(self.repo, "write-tree")

    def commit(self, tree):
        return git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                   "commit-tree", "--no-gpg-sign", tree, "-m", "Fixture revision")

    def test_exact_commit_never_accepts_an_image_only_revision(self):
        reader = "services/reader.yml"
        reviewed = self.commit(self.reviewed)
        selected = self.commit(self.tree(self.files | {reader: self.files[reader].replace(OLD, NEW)}))
        match(self.repo, reviewed, reviewed)
        with self.assertRaisesRegex(InputRefusal, "selected_revision_mismatch"):
            match(self.repo, reviewed, selected)
        match(self.repo, reviewed, selected, allow_image_only=True)
        with self.assertRaisesRegex(InputRefusal, "full_commit_required"):
            match(self.repo, reviewed, "HEAD")
        with self.assertRaisesRegex(InputRefusal, "full_commit_required"):
            match(self.repo, self.reviewed, self.reviewed)

    def test_routine_checks_only_immutable_pinned_image_versions(self):
        reader = "services/reader.yml"
        selected = self.tree(self.files | {reader: self.files[reader].replace(OLD, NEW)})
        (self.repo / reader).write_text("not the selected revision")
        require_compatible_tree(self.repo, self.reviewed, selected)

        for modified in (
            self.files[reader].replace(OLD, "other/reader" + NEW.removeprefix("example/reader")),
            self.files[reader].replace(OLD, "example/reader:latest"),
            self.files[reader].replace(OLD, NEW).replace("[read]", "[write]"),
            self.files[reader].replace(OLD, NEW) + "    image: backup/reader:latest\n",
        ):
            with self.subTest(modified=modified), self.assertRaises(InputRefusal):
                require_compatible_tree(self.repo, self.reviewed, self.tree(self.files | {reader: modified}))

    def test_ciphertext_binding_template_authority_or_consumer_change_refuses(self):
        for path in self.files.keys() - {"services/reader.yml"}:
            with self.subTest(path=path), self.assertRaisesRegex(InputRefusal, "reviewed_inputs_changed"):
                changed = self.tree(self.files | {path: self.files[path] + "\n"})
                require_compatible_tree(self.repo, self.reviewed, changed)
        changed = self.tree(self.files | {"unreviewed.env": "synthetic override"})
        with self.assertRaisesRegex(InputRefusal, "reviewed_inputs_changed"):
            require_compatible_tree(self.repo, self.reviewed, changed)

    def test_dirty_subdirectory_with_relative_diff_still_checks_the_whole_tree(self):
        selected = self.tree(self.files | {"services/credentials.json": '{"files": ["fixture"]}\n'})
        git(self.repo, "config", "--local", "diff.relative", "true")
        subdir = self.repo / "services/data"
        (subdir / "credentials/production.env.j2").write_text("dirty fixture worktree\n")
        with self.assertRaisesRegex(InputRefusal, "reviewed_inputs_changed"):
            require_compatible_tree(subdir, self.reviewed, selected)

        # Some Git builds ignore diff.relative in diff-tree. Exercise that
        # configured default explicitly, using Git's native --relative behavior.
        def with_configured_relative(repo, command, *args):
            if command == "diff-tree" and git(repo, "config", "--get", "diff.relative") == "true":
                args = ("--relative", *args)
            return matcher_git(repo, command, *args)

        with patch("compose_credential_inputs.git", side_effect=with_configured_relative):
            with self.assertRaisesRegex(InputRefusal, "reviewed_inputs_changed"):
                require_compatible_tree(subdir, self.reviewed, selected)

    def test_nextcloud_anchor_is_compatible_only_when_used_as_an_image(self):
        file = "services/nextcloud.yml"
        document = f"x-nextcloud-image: &nextcloud-image {OLD}\nservices:\n  reader:\n    image: *nextcloud-image\n"
        basis = {"docker-compose.yml": f"include: ['./{file}']\n"}
        reviewed = self.tree(basis | {file: document})
        selected = self.tree(basis | {file: document.replace(OLD, NEW)})
        require_compatible_tree(self.repo, reviewed, selected)
        reused = document + "    environment: {STARTUP_MODE: *nextcloud-image}\n"
        reviewed = self.tree(basis | {file: reused})
        selected = self.tree(basis | {file: reused.replace(OLD, NEW)})
        with self.assertRaisesRegex(InputRefusal, "reviewed_inputs_changed"):
            require_compatible_tree(self.repo, reviewed, selected)


if __name__ == "__main__":
    unittest.main()
