#!/usr/bin/env python3
"""Behavior tests for the Mutation admission gate and its require entry point."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sops_test_helpers import run_local_playbook  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class MutationAdmissionTest(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory(prefix="mutation-admission-test-")
        self.addCleanup(self._dir.cleanup)
        self.work = Path(self._dir.name)
        self.calls = self.work / "calls.log"
        self.archives = self.work / "archives.json"
        self.proton = self.work / "last-sync.json"
        self.proton.write_text("{}", encoding="utf-8")
        self.last_success = self.work / "last-success.json"
        self.last_success.write_text("{}", encoding="utf-8")

        borgmatic = self.work / "borgmatic"
        borgmatic.write_text(
            f"#!{sys.executable}\n"
            "import sys\nfrom pathlib import Path\n"
            f"Path({str(self.calls)!r}).open('a').write('borgmatic ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            f"print(Path({str(self.archives)!r}).read_text())\n",
            encoding="utf-8",
        )
        # The deployed stack: observation reads its files and container labels
        # and must never run Compose.
        self.komodo = self.work / "komodo"
        stack = self.komodo / "stacks" / "home-lab"
        stack.mkdir(parents=True)
        (stack / "docker-compose.yml").write_text("include:\n  - ./app.yml\n", encoding="utf-8")
        (stack / "app.yml").write_text("services:\n  app:\n    image: ${RETIRED:?gone}\n", encoding="utf-8")
        docker = self.work / "docker"
        docker.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\nfrom pathlib import Path\n"
            f"Path({str(self.calls)!r}).open('a').write('docker ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "args = sys.argv[1:]\n"
            "if args[0] == 'compose':\n"
            "    sys.exit('observation must not run Compose')\n"
            "if args[0] == 'ps' and 'working_dir' in args[-1]:\n"
            f"    print(json.dumps({str(stack)!r}))\n"
            "elif args[0] == 'ps':\n"
            "    print('app')\n",
            encoding="utf-8",
        )
        for tool in (borgmatic, docker):
            tool.chmod(0o755)
        self.borgmatic, self.docker = borgmatic, docker
        self.backups(age_hours=1)

    def backups(self, *, age_hours: float) -> None:
        stamp = (datetime.now(timezone.utc) - timedelta(hours=age_hours)).strftime("%Y-%m-%dT%H:%M:%S.000000")
        self.archives.write_text(json.dumps([
            {"repository": {"location": str(self.work / repo)}, "archives": [{"name": repo, "time": stamp}]}
            for repo in ("games", "nfs")
        ]), encoding="utf-8")

    def run_play(self, tasks: list[dict], extra_vars: dict | None = None, *flags: str):
        play = self.work / "play.yml"
        play.write_text(yaml.safe_dump([{
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {
                "ansible_become": False,
                "ansible_python_interpreter": shutil.which("python3"),
                "borgmatic_backup_bin": str(self.borgmatic),
                "borgmatic_backup_config_path": str(self.work / "config.yaml"),
                "borgmatic_backup_cache_dir": str(self.work / "cache"),
                "borgmatic_backup_games_repository_path": str(self.work / "games"),
                "borgmatic_backup_nfs_repository_path": str(self.work / "nfs"),
                "borgmatic_backup_proton_last_sync_path": str(self.proton),
                "borgmatic_backup_last_success_path": str(self.last_success),
                "compose_native_docker_bin": str(self.docker),
                "compose_native_home": str(self.work),
                "compose_native_komodo_root": f"{self.komodo}/",
                **(extra_vars or {}),
            },
            "tasks": tasks,
        }], sort_keys=False), encoding="utf-8")
        return run_local_playbook(ROOT, self.work, play, extra_args=list(flags))

    ADMIT = {"ansible.builtin.include_role": {"name": "mutation_admission"}}
    REQUIRE = {"ansible.builtin.include_role": {"name": "mutation_admission", "tasks_from": "require"}}
    MUTATE = {"ansible.builtin.copy": {"content": "changed\n", "dest": "{{ mutation_target }}"}}

    def admitted_mutation(self, extra_vars: dict | None = None, *flags: str):
        target = self.work / "mutated"
        result = self.run_play([self.ADMIT, self.REQUIRE, self.MUTATE],
                               {"mutation_target": str(target), **(extra_vars or {})}, *flags)
        return result, target

    def test_refuses_without_operator_confirmation(self) -> None:
        result, target = self.admitted_mutation({"mutation_admission_flag_name": "fixture_confirmed"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires -e fixture_confirmed=true", result.stdout)
        self.assertFalse(target.exists())
        self.assertFalse(self.calls.exists())

    def test_refuses_stale_backup_before_observing_compose(self) -> None:
        self.backups(age_hours=30)
        result, target = self.admitted_mutation({"mutation_admission_confirmed": True})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(target.exists())
        self.assertNotIn("docker ", self.calls.read_text())

    def test_routine_class_admits_backup_outside_strict_window(self) -> None:
        self.backups(age_hours=30)
        result, target = self.admitted_mutation({
            "mutation_admission_confirmed": True,
            "mutation_admission_backup_class": "routine",
        })
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.exists())

    def test_admits_fresh_backup_and_running_stack(self) -> None:
        result, target = self.admitted_mutation({"mutation_admission_confirmed": True})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.exists())
        self.assertIn("docker ps", self.calls.read_text())
        self.assertNotIn("docker compose", self.calls.read_text())

    def test_check_mode_observes_without_confirmation(self) -> None:
        result, target = self.admitted_mutation({}, "--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(target.exists())

    def test_bootstrap_admits_without_backup_or_compose_evidence(self) -> None:
        result, target = self.admitted_mutation({
            "mutation_admission_confirmed": True,
            "mutation_admission_bootstrap": True,
        })
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(target.exists())
        self.assertFalse(self.calls.exists())

    def test_mutating_role_refuses_without_admission_even_when_tag_selected(self) -> None:
        target = self.work / "mutated"
        tagged_require = {**self.REQUIRE, "tags": ["fixture"]}
        tagged_mutate = {**self.MUTATE, "tags": ["fixture"]}
        result = self.run_play([tagged_require, tagged_mutate], {"mutation_target": str(target)},
                               "--tags", "fixture")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires prior mutation admission", result.stdout)
        self.assertFalse(target.exists())

    def test_site_selects_fresh_strict_admission_only_for_untagged_runs(self) -> None:
        site_vars = yaml.safe_load((ROOT / "ansible/playbooks/site.yml").read_text(encoding="utf-8"))[0]["vars"]
        report = {"ansible.builtin.debug": {
            "msg": "full={{ site_full_run | bool }} docker={{ site_docker_host_selected | bool }}"}, "tags": ["always"]}
        cases = [((), "full=True docker=True"), (("--tags", "borgmatic"), "full=False docker=True"),
                 (("--tags", "proxmox-maintenance"), "full=False docker=False")]
        for flags, expected in cases:
            with self.subTest(flags=flags):
                result = self.run_play([report], site_vars, *flags)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(expected, result.stdout)


if __name__ == "__main__":
    unittest.main()
