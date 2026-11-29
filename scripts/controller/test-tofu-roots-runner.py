#!/usr/bin/env python3
"""Verify isolated staging and credential scrubbing in scripts/test-tofu-roots.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "test_tofu_roots", REPO_ROOT / "scripts" / "test-tofu-roots.py"
)
assert SPEC and SPEC.loader
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class TofuRootsRunnerTest(unittest.TestCase):
    def test_scrubbed_env_strips_ambient_provider_credentials(self):
        base = {
            "PATH": "/usr/bin",
            "HOME": "/tmp/home",
            "TF_PLUGIN_CACHE_DIR": "/tmp/cache",
            "AUTHENTIK_TOKEN": "secret-authentik",
            "PROXMOX_VE_API_TOKEN": "secret-proxmox",
            "TAILSCALE_API_KEY": "secret-tailscale",
            "AWS_SECRET_ACCESS_KEY": "secret-aws",
            "SOPS_AGE_KEY_FILE": "/tmp/key.txt",
        }
        env = RUNNER.scrubbed_env(Path("/tmp/data"), base_env=base)
        self.assertEqual(
            env,
            {
                "PATH": "/usr/bin",
                "HOME": "/tmp/home",
                "AWS_REGION": "us-east-1",
                "TF_IN_AUTOMATION": "true",
                "TF_DATA_DIR": "/tmp/data",
                "TF_PLUGIN_CACHE_DIR": "/tmp/cache",
            },
        )

    def test_stage_root_omits_imports_and_sops_and_mirrors_siblings(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            staged_authentik = RUNNER.stage_root("authentik", workspace, repo_root=REPO_ROOT)
            self.assertFalse((staged_authentik / "imports.tf").exists())
            self.assertFalse((staged_authentik / "client-secrets.sops.json").exists())
            self.assertFalse((staged_authentik / "signing-keys.sops.json").exists())
            self.assertTrue((staged_authentik / "main.tf").is_file())
            self.assertTrue((staged_authentik / "tests" / "authentication.tftest.hcl").is_file())

            staged_firewall = RUNNER.stage_root("proxmox-firewall", workspace, repo_root=REPO_ROOT)
            self.assertFalse((staged_firewall / "imports.tf").exists())
            self.assertTrue(
                (staged_firewall / "../../policy/proxmox-firewall.json").resolve().is_file()
            )

            staged_tailscale = RUNNER.stage_root("tailscale", workspace, repo_root=REPO_ROOT)
            self.assertFalse((staged_tailscale / "imports.tf").exists())
            self.assertTrue(
                (staged_tailscale / "../../../services/data/wolf/security.json").resolve().is_file()
            )

    def test_stage_root_rejects_unknown_or_traversal_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            for bad_name in ("does-not-exist", "../policy", "authentik/tests", "..", "."):
                with self.subTest(root_name=bad_name), self.assertRaises(ValueError):
                    RUNNER.stage_root(bad_name, Path(tmp), repo_root=REPO_ROOT)

    def test_stage_root_skips_local_state_and_plan_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_repo = base / "repo"
            root = fake_repo / "infrastructure" / "tofu" / "sample"
            root.mkdir(parents=True)
            (root / "main.tf").write_text("# ok\n")
            for omitted in (
                "imports.tf",
                "secret.sops.json",
                "terraform.tfstate",
                "terraform.tfstate.backup",
                "saved.tfplan",
                "crash.log",
                ".terraform.tfstate.lock.info",
            ):
                (root / omitted).write_text("omit\n")
            staged = RUNNER.stage_root("sample", base / "work", repo_root=fake_repo)
            self.assertEqual([p.name for p in staged.iterdir()], ["main.tf"])

    def test_main_rejects_all_combined_with_explicit_roots(self):
        with self.assertRaises(SystemExit) as ctx:
            RUNNER.main(["--all", "authentik"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
