#!/usr/bin/env python3
"""Destructive actions require an exact private approval for one saved plan."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

POLICY_PATH = Path(__file__).with_name("inspect-plan.py")
INSPECT_TOFU_PLAN = POLICY_PATH.parents[2] / "scripts" / "inspect-tofu-plan"
SPEC = importlib.util.spec_from_file_location("inspect_plan", POLICY_PATH)
assert SPEC and SPEC.loader
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
DIGEST = "a" * 64
RESOURCE = {
    "address": 'authentik_application.applications["omada"]',
    "type": "authentik_application",
    "change": {"actions": ["delete"], "before": {"uuid": "omada-id"}, "after": None},
}


class DeletionApprovalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.plan = {"complete": True, "errored": False, "resource_changes": [RESOURCE]}

    def inspect(self, approval=None, digest=DIGEST, plan=None, mode="normal") -> subprocess.CompletedProcess:
        result = POLICY.evaluate_plan(
            plan or self.plan,
            mode=mode,
            saved_plan_sha256=digest if approval is not None else None,
            deletion_approval=approval,
        )
        return subprocess.CompletedProcess(
            args=[],
            returncode=0 if result.ok else 1,
            stdout=result.message + "\n" if result.ok else "",
            stderr="\n".join(f"DENY: {f}" for f in result.failures) + ("\n" if result.failures else ""),
        )

    def approval(self, actions=None):
        return {"saved_plan_sha256": DIGEST, "deletions": [{
            "address": RESOURCE["address"], "type": RESOURCE["type"],
            "actions": actions or ["delete"],
        }]}

    def test_denies_by_default_and_accepts_exact_saved_plan(self):
        self.assertNotEqual(self.inspect().returncode, 0)
        self.assertEqual(self.inspect(self.approval()).returncode, 0)

    def test_approval_is_bound_to_plan_and_exact_action_set(self):
        self.assertNotEqual(self.inspect(self.approval(), digest="b" * 64).returncode, 0)
        self.assertNotEqual(self.inspect(self.approval(["delete", "create"])).returncode, 0)
        extra = json.loads(json.dumps(self.plan))
        extra["resource_changes"].append({
            "address": "other", "type": "authentik_provider_proxy",
            "change": {"actions": ["delete"], "before": {}, "after": None},
        })
        self.assertNotEqual(self.inspect(self.approval(), plan=extra).returncode, 0)
        replaced = json.loads(json.dumps(self.plan))
        replaced["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
        self.assertEqual(self.inspect(self.approval(["delete", "create"]), plan=replaced).returncode, 0)

    def test_approval_cannot_bypass_identity_ownership_or_prerequisite(self):
        iam = json.loads(json.dumps(self.plan))
        iam["resource_changes"][0]["type"] = "aws_iam_role"
        self.assertNotEqual(self.inspect(self.approval(), plan=iam).returncode, 0)
        self.assertNotEqual(self.inspect(self.approval(), mode="vm-start-prerequisite").returncode, 0)
        drift = json.loads(json.dumps(self.plan))
        drift["resource_drift"] = [RESOURCE]
        self.assertNotEqual(self.inspect(self.approval(), plan=drift).returncode, 0)

    def test_requires_private_file_and_complete_plan(self):
        approval = self.approval()
        (self.base / "plan.json").write_text(json.dumps(self.plan))
        approval_path = self.base / "approval.json"
        approval_path.write_text(json.dumps(approval))
        os.chmod(approval_path, 0o600)
        accepted = subprocess.run([
            sys.executable, str(POLICY_PATH), str(self.base / "plan.json"),
            "--saved-plan-sha256", DIGEST, "--approve-deletion-file", str(approval_path),
        ], text=True, capture_output=True, check=False)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

        symlink_path = self.base / "approval-link.json"
        symlink_path.symlink_to(approval_path)
        with self.assertRaises(ValueError):
            POLICY.load_private_approval(
                symlink_path,
                label="deletion approval",
                digest=DIGEST,
                expected_keys=POLICY.DELETION_APPROVAL_KEYS,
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
        result = subprocess.run([
            sys.executable, str(POLICY_PATH), str(self.base / "plan.json"),
            "--saved-plan-sha256", DIGEST, "--approve-deletion-file", str(approval_path),
        ], text=True, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        incomplete = dict(self.plan, complete=False)
        self.assertNotEqual(self.inspect(approval, plan=incomplete).returncode, 0)

    def test_inspect_tofu_plan_cli_hashes_bytes_and_resolves_root(self):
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
            "TOFU_PLAN_CHDIR": str(POLICY_PATH.parents[1] / "tofu" / "proxmox"),
        }
        result = subprocess.run(
            [str(INSPECT_TOFU_PLAN), str(plan_file)],
            env=env, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"saved_plan_sha256={expected_sha}", result.stdout)
        self.assertIn("plan policy passed: mode=normal actions=0", result.stdout)

        failed_show = subprocess.run(
            [str(INSPECT_TOFU_PLAN), str(plan_file)],
            env={**env, "FAIL_TOFU": "1"}, text=True, capture_output=True, check=False,
        )
        self.assertEqual(failed_show.returncode, 2)
        self.assertNotIn("saved_plan_sha256=", failed_show.stdout)
        self.assertIn("simulated tofu failure", failed_show.stderr)

        missing_plan = subprocess.run(
            [str(INSPECT_TOFU_PLAN), str(self.base / "missing.plan")],
            env=env, text=True, capture_output=True, check=False,
        )
        self.assertEqual(missing_plan.returncode, 1)
        self.assertIn("DENY: unable to read saved plan:", missing_plan.stderr)
        self.assertNotIn("Traceback", missing_plan.stderr)


if __name__ == "__main__":
    unittest.main()
