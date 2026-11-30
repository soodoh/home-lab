#!/usr/bin/env python3
"""IO/CLI boundary tests for the Conftest bridge (policy rules live in policy_test.rego)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

POLICY_PATH = Path(__file__).with_name("inspect-plan.py")
REPO_ROOT = POLICY_PATH.parents[2]
INSPECT_TOFU_PLAN = REPO_ROOT / "scripts" / "inspect-tofu-plan"
SPEC = importlib.util.spec_from_file_location("inspect_plan", POLICY_PATH)
assert SPEC and SPEC.loader
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
DIGEST = "a" * 64


class InspectCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def test_private_approval_file_guards_and_duplicate_json_keys(self) -> None:
        plan = {
            "complete": True,
            "errored": False,
            "resource_changes": [{
                "address": "example.item",
                "type": "example_resource",
                "mode": "managed",
                "change": {"actions": ["delete"], "before": {"id": "1"}, "after": None},
            }],
        }
        approval = {
            "saved_plan_sha256": DIGEST,
            "deletions": [{"address": "example.item", "type": "example_resource", "actions": ["delete"]}],
        }
        plan_path = self.base / "plan.json"
        plan_path.write_text(json.dumps(plan))
        approval_path = self.base / "approval.json"
        approval_path.write_text(json.dumps(approval))
        os.chmod(approval_path, 0o600)

        ok = subprocess.run(
            [
                sys.executable, str(POLICY_PATH), str(plan_path),
                "--saved-plan-sha256", DIGEST, "--approve-deletion-file", str(approval_path),
            ],
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)

        link = self.base / "approval-link.json"
        link.symlink_to(approval_path)
        with self.assertRaises(ValueError):
            POLICY.load_private_approval(
                link, label="deletion approval", digest=DIGEST, expected_keys=POLICY.DELETION_APPROVAL_KEYS
            )
        with self.assertRaises(ValueError):
            POLICY.load_private_approval(
                approval_path,
                label="deletion approval",
                digest=DIGEST,
                expected_keys=POLICY.DELETION_APPROVAL_KEYS,
                repo_root=self.base,
            )

        os.chmod(approval_path, 0o644)
        bad_mode = subprocess.run(
            [
                sys.executable, str(POLICY_PATH), str(plan_path),
                "--saved-plan-sha256", DIGEST, "--approve-deletion-file", str(approval_path),
            ],
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(bad_mode.returncode, 1)

        args = POLICY.build_parser(require_plan_json=False).parse_args([])
        dup = POLICY.inspect_plan_text('{"resource_changes": [], "resource_changes": []}', args)
        self.assertFalse(dup.ok)
        self.assertTrue(any("duplicate JSON key" in f for f in dup.failures))

    def test_stdlib_only_cli_smoke_and_root_resolution(self) -> None:
        tofu = REPO_ROOT / "infrastructure" / "tofu"
        self.assertEqual(POLICY.resolve_plan_root(tofu / "proxmox"), "proxmox")
        self.assertEqual(POLICY.resolve_plan_root(tofu / "proxmox-access"), "proxmox-access")
        self.assertEqual(POLICY.resolve_plan_root(tofu / "aws-foundation"), "aws-foundation")
        self.assertEqual(POLICY.resolve_plan_root(tofu / "authentik"), "unknown")
        self.assertEqual(POLICY.resolve_plan_root(None), "unknown")

        plan_path = self.base / "iam.json"
        plan_path.write_text(json.dumps({
            "resource_changes": [{
                "address": "aws_iam_role.bad", "type": "aws_iam_role", "mode": "managed",
                "change": {"actions": ["update"], "before": {}, "after": {}},
            }],
        }))
        result = subprocess.run(
            [sys.executable, "-B", "-E", "-s", "-S", str(POLICY_PATH), str(plan_path)],
            text=True, capture_output=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("owner intervention required", result.stderr)

    def test_inspect_tofu_plan_cli_hashes_bytes_and_handles_errors(self) -> None:
        plan_bytes = b"synthetic-saved-plan-bytes"
        plan_file = self.base / "saved.plan"
        plan_file.write_bytes(plan_bytes)
        expected_sha = hashlib.sha256(plan_bytes).hexdigest()
        fake_bin = self.base / "bin"
        fake_bin.mkdir()
        fake_tofu = fake_bin / "tofu"
        fake_tofu.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "if os.environ.get('FAIL_TOFU') == '1':\n"
            "    sys.stderr.write('simulated tofu failure\\n')\n"
            "    raise SystemExit(2)\n"
            "print(json.dumps({'complete': True, 'errored': False, 'resource_changes': []}))\n"
        )
        os.chmod(fake_tofu, 0o755)
        env = {
            **os.environ,
            "PATH": f"{fake_bin}:{os.environ['PATH']}",
            "TOFU_PLAN_CHDIR": str(REPO_ROOT / "infrastructure" / "tofu" / "proxmox"),
        }
        ok = subprocess.run(
            [str(INSPECT_TOFU_PLAN), str(plan_file)], env=env, text=True, capture_output=True, check=False
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(f"saved_plan_sha256={expected_sha}", ok.stdout)
        self.assertIn("plan policy passed: actions=0", ok.stdout)

        failed = subprocess.run(
            [str(INSPECT_TOFU_PLAN), str(plan_file)],
            env={**env, "FAIL_TOFU": "1"}, text=True, capture_output=True, check=False,
        )
        self.assertEqual(failed.returncode, 2)
        self.assertNotIn("saved_plan_sha256=", failed.stdout)

        missing = subprocess.run(
            [str(INSPECT_TOFU_PLAN), str(self.base / "missing.plan")],
            env=env, text=True, capture_output=True, check=False,
        )
        self.assertEqual(missing.returncode, 1)
        self.assertIn("DENY: unable to read saved plan:", missing.stderr)

    def test_source_ownership_invariants(self) -> None:
        foundation = REPO_ROOT / "infrastructure" / "tofu" / "aws-foundation"
        sources = sorted(foundation.glob("*.tf"))
        self.assertTrue(sources)
        for path in sources:
            text = path.read_text()
            self.assertIsNone(re.search(r'\bresource\s+"aws_iam_openid_connect_provider"\s+"', text), str(path))
            self.assertIsNone(
                re.search(r'\bto\s*=\s*(?:module\.[\w-]+(?:\[[^\]\n]+\])?\.)*aws_iam_openid_connect_provider\.', text),
                str(path),
            )

        manifest = json.loads((foundation / "state-objects.json").read_text())
        self.assertNotIn("home-lab/proxmox-access/tofu.tfstate", manifest["active"])
        self.assertNotIn("home-lab/authentik-access/tofu.tfstate", manifest["active"])


if __name__ == "__main__":
    unittest.main()
