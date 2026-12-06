#!/usr/bin/env python3
"""Test immutable input matching without executing any selected tree's code."""

import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zlib

from compose_credential_inputs import (
    InputRefusal, archive_tree, clean_checkout, git as matcher_git, match, private_object_store, require_compatible_tree,
)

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

    def object(self, *args, data):
        return subprocess.run(['git', '-C', self.repo, *args], input=data, text=True,
                              capture_output=True, check=True).stdout.strip()

    def tree(self, files):
        entries = []
        subtrees = {}
        for name, content in files.items():
            parent, _, remainder = name.partition('/')
            if remainder:
                subtrees.setdefault(parent, {})[remainder] = content
            else:
                blob = self.object('hash-object', '-w', '--stdin', data=content)
                entries.append(f'100644 blob {blob}\t{name}\n')
        entries += [f'040000 tree {self.tree(subtree)}\t{name}\n' for name, subtree in subtrees.items()]
        return self.object('mktree', data=''.join(entries))

    def commit(self, tree):
        stamp = 'Fixture <fixture@example.invalid> 1234560000 +0000'
        return self.object('hash-object', '-t', 'commit', '-w', '--stdin',
                           data=f'tree {tree}\nauthor {stamp}\ncommitter {stamp}\n\nFixture revision\n')

    def checkout(self, files):
        fixture = self.repo / 'checkout'
        git(self.repo, 'init', '--quiet', '-b', 'main', str(fixture))
        for name, content in files.items():
            path = fixture / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        git(fixture, 'add', '.')
        git(fixture, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture')
        revision = git(fixture, 'rev-parse', 'HEAD')
        git(fixture, 'update-ref', 'refs/remotes/origin/main', revision)
        git(fixture, 'remote', 'add', 'origin', 'https://github.com/soodoh/home-lab')
        return fixture, revision

    def test_archive_tree_preserves_private_root_and_searchable_subdirectories(self):
        reviewed = self.commit(self.reviewed)
        snapshot = self.repo / 'export'
        snapshot.mkdir(mode=0o700)
        previous_umask = os.umask(0o077)
        try:
            archive_tree(self.repo, reviewed, snapshot)
        finally:
            os.umask(previous_umask)
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o700)
        for relative in ('services', 'services/data', 'services/data/credentials'):
            with self.subTest(relative=relative):
                self.assertEqual(stat.S_IMODE((snapshot / relative).stat().st_mode), 0o755)
        credential_template = snapshot / 'services/data/credentials/production.env.j2'
        self.assertEqual(stat.S_IMODE(credential_template.stat().st_mode), 0o644)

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
        (self.repo / 'services').mkdir()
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
        (subdir / 'credentials').mkdir(parents=True)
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

    def test_selected_checkout_refuses_dirty_ignored_missing_and_wrong_origin_inputs(self):
        fixture, head = self.checkout(self.files)
        git(fixture, 'pack-refs', '--all')
        git(fixture, 'repack', '-ad')
        (fixture / '.git/info/exclude').write_text('services/.env\n')
        objects = self.repo / 'private.git'
        private_object_store(fixture, objects)
        revision = clean_checkout(fixture, objects)
        with self.assertRaises(InputRefusal):
            match(objects, 'f' * 40, revision, allow_image_only=True)
        snapshot = self.repo / 'snapshot'
        snapshot.mkdir()
        archive_tree(objects, revision, snapshot)
        self.assertEqual((snapshot / 'services/credentials.json').read_bytes(), self.files['services/credentials.json'].encode())
        for name in ('services/.env', '.env', 'services/config.env'):
            path = fixture / name
            old = path.read_bytes() if path.exists() else None
            path.write_text('synthetic unwanted input')
            with self.assertRaisesRegex(InputRefusal, 'checkout_not_clean_main'):
                clean_checkout(fixture, objects)
            if old is None:
                path.unlink()
            else:
                path.write_bytes(old)
        tracked = fixture / 'docker-compose.yml'
        tracked.unlink()
        with self.assertRaisesRegex(InputRefusal, 'checkout_not_clean_main'):
            clean_checkout(fixture, objects)
        tracked.write_text(self.files[tracked.name] + '# staged edit\n')
        git(fixture, 'add', tracked.name)
        tracked.write_text(self.files[tracked.name])
        with self.assertRaisesRegex(InputRefusal, 'checkout_not_clean_main'):
            clean_checkout(fixture, objects)
        git(fixture, 'reset', '--quiet', '--', tracked.name)
        git(fixture, 'update-index', '--assume-unchanged', 'docker-compose.yml')
        with self.assertRaisesRegex(InputRefusal, 'checkout_not_clean_main'):
            clean_checkout(fixture, objects)
        git(fixture, 'update-index', '--no-assume-unchanged', 'docker-compose.yml')
        git(fixture, 'checkout', '--detach', head)
        with self.assertRaisesRegex(InputRefusal, 'checkout_not_clean_main'):
            clean_checkout(fixture, objects)
        git(fixture, 'checkout', 'main')
        git(fixture, 'remote', 'set-url', 'origin', 'https://example.invalid/soodoh/home-lab')
        with self.assertRaisesRegex(InputRefusal, 'origin_mismatch'):
            clean_checkout(fixture, objects)

    def test_periphery_git_config_and_attributes_cannot_execute_or_supply_objects(self):
        fixture, revision = self.checkout({'file': 'synthetic\n'})
        objects = self.repo / 'private.git'
        sentinel = self.repo / 'executed'
        executable = self.repo / 'sentinel'
        executable.write_text(f'#!/bin/sh\nprintf ran > "{sentinel}"\n')
        executable.chmod(0o700)
        git(fixture, 'config', 'core.fsmonitor', str(executable))
        # Calibrate the fixture with native Git and only the test-authored hook.
        git(fixture, 'status', '--porcelain=v1')
        self.assertEqual(sentinel.read_text(), 'ran')
        sentinel.unlink()
        git(fixture, 'config', 'filter.sentinel.clean', str(executable))
        git(fixture, 'config', 'filter.sentinel.required', 'true')
        (fixture / '.git/info/attributes').write_text('file filter=sentinel export-ignore\n')
        included = self.repo / 'included-config'
        included.write_text(f'[remote "origin"]\nurl = https://other.invalid\n')
        git(fixture, 'config', 'include.path', str(included))
        private_object_store(fixture, objects)
        self.assertEqual(clean_checkout(fixture, objects), revision)
        snapshot = self.repo / 'export'
        snapshot.mkdir()
        archive_tree(objects, revision, snapshot)
        self.assertEqual((snapshot / 'file').read_bytes(), (fixture / 'file').read_bytes())
        self.assertFalse(sentinel.exists())

        # Remove the actual clone's objects into an alternate. The host's copy
        # deliberately never follows the clone's alternates or fetches remotely.
        clone_objects = fixture / '.git/objects'
        alternate = self.repo / 'alternate'
        clone_objects.rename(alternate)
        (clone_objects / 'info').mkdir(parents=True)
        (clone_objects / 'info/alternates').write_text(str(alternate) + '\n')
        missing = self.repo / 'missing.git'
        private_object_store(fixture, missing)
        with self.assertRaises(InputRefusal):
            clean_checkout(fixture, missing)
        self.assertFalse(sentinel.exists())

        # A writable object file is not trusted merely because its filename
        # matches the reviewed commit. Validate the contents before selection.
        clone_objects.rename(self.repo / 'without-objects')
        alternate.rename(clone_objects)
        commit = clone_objects / revision[:2] / revision[2:]
        original = zlib.decompress(commit.read_bytes())
        corrupt = original.replace(b'\nfixture\n', b'\nforged!\n')
        self.assertNotEqual(corrupt, original)
        commit.chmod(0o600)
        commit.write_bytes(zlib.compress(corrupt))
        with self.assertRaisesRegex(InputRefusal, 'git_object_unavailable'):
            private_object_store(fixture, self.repo / 'corrupt.git')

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
