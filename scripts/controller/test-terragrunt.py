#!/usr/bin/env python3
"""Behavior tests for Terragrunt orchestration, Conftest hooks, and SOPS inputs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOFU_DIR = REPO_ROOT / "infrastructure" / "tofu"
NORMAL_ROOTS = (
    "authentik",
    "aws-foundation",
    "omada",
    "proxmox",
    "proxmox-firewall",
    "servarr",
    "tailscale",
)
OWNER_ROOTS = {
    "authentik-access": "AUTHENTIK_ACCESS_BACKEND_BUCKET",
    "proxmox-access": "PROXMOX_ACCESS_BACKEND_BUCKET",
}


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "SOPS_AGE_KEY_FILE": "",
    }
    if tmpdir := os.environ.get("TMPDIR"):
        env["TMPDIR"] = tmpdir
    if extra:
        env.update(extra)
    return env


class TerragruntTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="home-lab-tg-test-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        os.chmod(self.work, 0o700)

    def _run_tg(
        self,
        args: list[str],
        *,
        env_extra: dict[str, str] | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        env = _clean_env({"TG_DOWNLOAD_DIR": str(self.work / "tg-cache"), **(env_extra or {})})
        return subprocess.run(
            ["terragrunt", "--no-color", "--no-tips", *args],
            env=env,
            text=True,
            capture_output=True,
            check=check,
            timeout=60,
        )

    def test_hcl_fmt_and_validate(self) -> None:
        fmt = self._run_tg(["hcl", "fmt", "--check", "--working-dir", str(TOFU_DIR)])
        self.assertEqual(fmt.returncode, 0, fmt.stdout + fmt.stderr)
        val = self._run_tg(["hcl", "validate", "--working-dir", str(TOFU_DIR)])
        self.assertEqual(val.returncode, 0, val.stdout + val.stderr)

    def test_owner_roots_isolated_from_tf_backend_bucket_and_batch_runs(self) -> None:
        for root in NORMAL_ROOTS:
            with self.subTest(root=root):
                rendered = self._run_tg(
                    ["render", "--working-dir", str(TOFU_DIR / root), "--format", "json"],
                    env_extra={"TF_BACKEND_BUCKET": "normal-state-bucket"},
                    check=True,
                )
                doc = json.loads(rendered.stdout)
                self.assertEqual(doc["terraform_binary"], "tofu")
                self.assertIsNone(doc.get("exclude"))
                extra_args = doc["terraform"]["extra_arguments"]
                self.assertEqual(extra_args["init_lockfile_readonly"]["arguments"], ["-lockfile=readonly"])
                self.assertEqual(
                    extra_args["init_backend_bucket"]["arguments"],
                    ["-backend-config=bucket=normal-state-bucket"],
                )

        for root, owner_env in OWNER_ROOTS.items():
            with self.subTest(root=root, mode="blocked-default"):
                rendered = self._run_tg(
                    ["render", "--working-dir", str(TOFU_DIR / root), "--format", "json"],
                    env_extra={"TF_BACKEND_BUCKET": "normal-state-bucket"},
                    check=True,
                )
                doc = json.loads(rendered.stdout)
                self.assertEqual(doc["terraform_binary"], "tofu")
                self.assertTrue(doc["exclude"]["if"])
                self.assertEqual(doc["exclude"]["actions"], ["all"])
                self.assertEqual(doc["terraform"]["extra_arguments"]["init_backend_bucket"]["arguments"], [])

            with self.subTest(root=root, mode="explicit-owner"):
                rendered = self._run_tg(
                    ["render", "--working-dir", str(TOFU_DIR / root), "--format", "json"],
                    env_extra={
                        "TF_BACKEND_BUCKET": "normal-state-bucket",
                        owner_env: f"{root}-owner-bucket",
                        "HOME_LAB_OWNER_ROOT": "true",
                    },
                    check=True,
                )
                doc = json.loads(rendered.stdout)
                self.assertFalse(doc["exclude"]["if"])
                self.assertEqual(
                    doc["terraform"]["extra_arguments"]["init_backend_bucket"]["arguments"],
                    [f"-backend-config=bucket={root}-owner-bucket"],
                )

    def _make_fake_tofu(self, plan_json: dict, apply_marker: Path) -> Path:
        fake_bin = self.work / "fake-bin"
        fake_bin.mkdir(exist_ok=True)
        plan_json_path = self.work / "fake-plan.json"
        plan_json_path.write_text(json.dumps(plan_json), encoding="utf-8")
        fake_tofu = fake_bin / "tofu"
        fake_tofu.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if '-version' in args or 'version' in args:\n"
            "    print('OpenTofu v1.13.10')\n"
            "    raise SystemExit(0)\n"
            "if 'show' in args and '-json' in args:\n"
            f"    print(Path({str(plan_json_path)!r}).read_text(encoding='utf-8'))\n"
            "    raise SystemExit(0)\n"
            "if 'plan' in args:\n"
            "    for arg in args:\n"
            "        if arg.startswith('-out='):\n"
            "            Path(arg.split('=', 1)[1]).write_bytes(b'synthetic-plan-bytes')\n"
            "    raise SystemExit(0)\n"
            "if 'apply' in args:\n"
            f"    Path({str(apply_marker)!r}).write_text(json.dumps(args), encoding='utf-8')\n"
            "    raise SystemExit(0)\n",
            encoding="utf-8",
        )
        os.chmod(fake_tofu, 0o755)
        return fake_bin

    def test_plan_and_apply_hooks_enforce_conftest_policy(self) -> None:
        apply_marker = self.work / "apply-ran.json"
        plan_file = self.work / "saved.plan"

        # 1. Safe no-op plan passes plan after_hook and apply before_hook.
        fake_bin = self._make_fake_tofu(
            {"complete": True, "errored": False, "resource_changes": []},
            apply_marker,
        )
        env = {
            "PATH": f"{fake_bin}:{os.environ['PATH']}",
            "TOFU_BIN": str(fake_bin / "tofu"),
            "HOME_LAB_PLAN_FILE": str(plan_file),
        }
        plan_res = self._run_tg(
            ["plan", "--working-dir", str(TOFU_DIR / "proxmox"), "--", "-input=false"],
            env_extra=env,
        )
        self.assertEqual(plan_res.returncode, 0, plan_res.stdout + plan_res.stderr)
        self.assertIn("plan policy passed: actions=0", plan_res.stdout + plan_res.stderr)
        self.assertTrue(plan_file.is_file())

        apply_res = self._run_tg(
            ["apply", "--working-dir", str(TOFU_DIR / "proxmox"), "--", "-input=false"],
            env_extra=env,
        )
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        self.assertTrue(apply_marker.is_file())
        self.assertIn(str(plan_file), json.loads(apply_marker.read_text(encoding="utf-8")))

        # 2. Apply without HOME_LAB_PLAN_FILE is refused before tofu apply runs.
        apply_marker.unlink()
        uninspected = self._run_tg(
            ["apply", "--working-dir", str(TOFU_DIR / "proxmox")],
            env_extra={"PATH": f"{fake_bin}:{os.environ['PATH']}", "TOFU_BIN": str(fake_bin / "tofu")},
        )
        self.assertNotEqual(uninspected.returncode, 0)
        self.assertIn("HOME_LAB_PLAN_FILE", uninspected.stderr + uninspected.stdout)
        self.assertFalse(apply_marker.exists())

        # 3. Unapproved deletion is denied by Conftest in plan after_hook AND blocked on apply.
        delete_plan = {
            "complete": True,
            "errored": False,
            "resource_changes": [{
                "address": "proxmox_virtual_environment_vm.debian",
                "type": "proxmox_virtual_environment_vm",
                "mode": "managed",
                "change": {"actions": ["delete"], "before": {"vm_id": 100}, "after": None},
            }],
        }
        self._make_fake_tofu(delete_plan, apply_marker)
        denied_plan = self._run_tg(
            ["plan", "--working-dir", str(TOFU_DIR / "proxmox")],
            env_extra=env,
        )
        self.assertNotEqual(denied_plan.returncode, 0)
        self.assertIn("deletion/replacement requires exact saved-plan approval", denied_plan.stderr + denied_plan.stdout)

        denied_apply = self._run_tg(
            ["apply", "--working-dir", str(TOFU_DIR / "proxmox")],
            env_extra=env,
        )
        self.assertNotEqual(denied_apply.returncode, 0)
        self.assertFalse(apply_marker.exists())

        # 4. Tailscale hook auto-loads infrastructure/policy/allow/tailscale.txt.
        acl_plan = {
            "complete": True,
            "errored": False,
            "resource_changes": [{
                "address": "tailscale_acl.policy[0]",
                "type": "tailscale_acl",
                "mode": "managed",
                "change": {"actions": ["update"], "before": {"acl": "{}"}, "after": {"acl": "{\"a\":1}"}},
            }],
        }
        self._make_fake_tofu(acl_plan, apply_marker)
        ts_plan = self._run_tg(
            ["plan", "--working-dir", str(TOFU_DIR / "tailscale")],
            env_extra=env,
        )
        self.assertEqual(ts_plan.returncode, 0, ts_plan.stdout + ts_plan.stderr)

    def test_servarr_sops_decrypt_in_memory(self) -> None:
        if not shutil.which("age-keygen") or not shutil.which("sops"):
            self.skipTest("age-keygen and sops are required for SOPS decryption test")

        fake_repo = self.work / "repo"
        (fake_repo / "infrastructure" / "tofu" / "servarr").mkdir(parents=True)
        (fake_repo / "secrets").mkdir(parents=True)
        shutil.copy2(TOFU_DIR / "root.hcl", fake_repo / "infrastructure" / "tofu" / "root.hcl")
        shutil.copy2(
            TOFU_DIR / "servarr" / "terragrunt.hcl",
            fake_repo / "infrastructure" / "tofu" / "servarr" / "terragrunt.hcl",
        )

        key_file = self.work / "age.key"
        subprocess.run(["age-keygen", "-o", str(key_file)], text=True, capture_output=True, check=True)
        os.chmod(key_file, 0o600)
        recipient = next(
            line.split(":", 1)[1].strip()
            for line in key_file.read_text(encoding="utf-8").splitlines()
            if "public key:" in line.lower()
        )
        (fake_repo / ".sops.yaml").write_text(
            f"creation_rules:\n  - path_regex: secrets/.*\\.sops\\.yaml$\n    age: {recipient}\n",
            encoding="utf-8",
        )
        fixtures = {
            "production.sops.yaml": (
                "SONARR_API_KEY: sonarr-secret\n"
                "RADARR_API_KEY: radarr-secret\n"
                "PROWLARR_API_KEY: prowlarr-secret\n"
            ),
            "download-clients.sops.yaml": (
                "qbittorrent_username: qbit-user\n"
                "qbittorrent_password: qbit-password\n"
                "sabnzbd_api_key: sab-key\n"
            ),
            "servarr.sops.yaml": (
                "root_folders:\n"
                "  sonarr:\n"
                "    '1': /data/tv\n"
                "indexers:\n"
                "  '2':\n"
                "    api_key: idx-secret\n"
            ),
        }
        for name, plaintext in fixtures.items():
            target = fake_repo / "secrets" / name
            target.write_text(plaintext, encoding="utf-8")
            subprocess.run(
                ["sops", "--config", str(fake_repo / ".sops.yaml"), "--encrypt", "--in-place", str(target)],
                check=True,
                capture_output=True,
                text=True,
            )

        rendered = self._run_tg(
            ["render", "--working-dir", str(fake_repo / "infrastructure" / "tofu" / "servarr"), "--format", "json"],
            env_extra={"SOPS_AGE_KEY_FILE": str(key_file)},
        )
        self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)
        inputs = json.loads(rendered.stdout)["inputs"]
        self.assertEqual(inputs["sonarr_api_key"], "sonarr-secret")
        self.assertEqual(inputs["radarr_api_key"], "radarr-secret")
        self.assertEqual(inputs["prowlarr_api_key"], "prowlarr-secret")
        self.assertEqual(inputs["qbittorrent_username"], "qbit-user")
        self.assertEqual(inputs["qbittorrent_password"], "qbit-password")
        self.assertEqual(inputs["sabnzbd_api_key"], "sab-key")
        self.assertEqual(inputs["root_folders"], {"sonarr": {"1": "/data/tv"}})
        self.assertEqual(inputs["indexer_secrets"], {"2": {"api_key": "idx-secret"}})
        self.assertFalse(any(fake_repo.rglob("*.tfvars.json")))

    def test_authentik_sops_decrypt_in_memory_and_readability_hook(self) -> None:
        if not shutil.which("age-keygen") or not shutil.which("sops"):
            self.skipTest("age-keygen and sops are required for SOPS decryption test")

        fake_repo = self.work / "authentik-repo"
        auth_dir = fake_repo / "infrastructure" / "tofu" / "authentik"
        auth_dir.mkdir(parents=True)
        shutil.copy2(TOFU_DIR / "root.hcl", fake_repo / "infrastructure" / "tofu" / "root.hcl")
        shutil.copy2(TOFU_DIR / "authentik" / "terragrunt.hcl", auth_dir / "terragrunt.hcl")

        key_file = self.work / "auth-age.key"
        subprocess.run(["age-keygen", "-o", str(key_file)], text=True, capture_output=True, check=True)
        os.chmod(key_file, 0o600)
        recipient = next(
            line.split(":", 1)[1].strip()
            for line in key_file.read_text(encoding="utf-8").splitlines()
            if "public key:" in line.lower()
        )
        (fake_repo / ".sops.yaml").write_text(
            f"creation_rules:\n  - path_regex: .*\\.sops\\.json$\n    age: {recipient}\n",
            encoding="utf-8",
        )
        client_payload = {
            "schemaVersion": 2,
            "oauthProviders": {"47": {"client_secret": "s" * 64}},
            "ldap": {"bind_password": "b" * 48, "certificate_private_key": "-----BEGIN PRIVATE KEY-----\nfake"},
        }
        signing_payload = {
            "schemaVersion": 1,
            "certificates": {"vaultwarden-oidc": {"private_key": "-----BEGIN PRIVATE KEY-----\nfake"}},
        }
        for name, payload in (("client-secrets.sops.json", client_payload), ("signing-keys.sops.json", signing_payload)):
            target = auth_dir / name
            target.write_text(json.dumps(payload), encoding="utf-8")
            subprocess.run(
                ["sops", "--config", str(fake_repo / ".sops.yaml"), "--encrypt", "--in-place", str(target)],
                check=True,
                capture_output=True,
                text=True,
            )

        disabled = self._run_tg(
            ["render", "--working-dir", str(auth_dir), "--format", "json"],
            env_extra={"SOPS_AGE_KEY_FILE": str(key_file)},
            check=True,
        )
        disabled_doc = json.loads(disabled.stdout)
        self.assertEqual(disabled_doc["inputs"], {})
        self.assertFalse(disabled_doc["terraform"]["before_hook"]["check_authentik_secret_readability"]["if"])

        enabled = self._run_tg(
            ["render", "--working-dir", str(auth_dir), "--format", "json"],
            env_extra={
                "SOPS_AGE_KEY_FILE": str(key_file),
                "TF_VAR_authentik_enable_management": "true",
                "AUTHENTIK_URL": "https://auth.diloreto.com",
                "AUTHENTIK_TOKEN": "synthetic-authentik-token",
            },
            check=True,
        )
        enabled_doc = json.loads(enabled.stdout)
        self.assertEqual(enabled_doc["inputs"]["authentik_url"], "https://auth.diloreto.com")
        self.assertEqual(enabled_doc["inputs"]["authentik_token"], "synthetic-authentik-token")
        self.assertEqual(enabled_doc["inputs"]["authentik_client_secrets"], client_payload)
        self.assertEqual(enabled_doc["inputs"]["authentik_signing_keys"], signing_payload)
        self.assertTrue(enabled_doc["terraform"]["before_hook"]["check_authentik_secret_readability"]["if"])
        self.assertEqual(
            enabled_doc["terraform"]["before_hook"]["check_authentik_secret_readability"]["commands"],
            ["plan", "apply", "refresh", "import"],
        )
        self.assertFalse(enabled_doc["terraform"]["before_hook"]["forbid_conflicting_authentik_provider_env"]["if"])
        self.assertFalse(enabled_doc["terraform"]["before_hook"]["require_authentik_sops_key"]["if"])
        self.assertFalse(any(fake_repo.rglob("*.tfvars.json")))

        conflicting = self._run_tg(
            ["render", "--working-dir", str(auth_dir), "--format", "json"],
            env_extra={
                "SOPS_AGE_KEY_FILE": str(key_file),
                "TF_VAR_authentik_enable_management": "true",
                "AUTHENTIK_URL": "https://auth.diloreto.com",
                "AUTHENTIK_TOKEN": "token-a",
                "TF_VAR_authentik_token": "token-b",
            },
            check=True,
        )
        conflicting_doc = json.loads(conflicting.stdout)
        self.assertTrue(conflicting_doc["terraform"]["before_hook"]["forbid_conflicting_authentik_provider_env"]["if"])

        missing_key = self._run_tg(
            ["render", "--working-dir", str(auth_dir), "--format", "json"],
            env_extra={"TF_VAR_authentik_enable_management": "true"},
            check=True,
        )
        missing_key_doc = json.loads(missing_key.stdout)
        self.assertEqual(missing_key_doc["inputs"], {})
        self.assertTrue(missing_key_doc["terraform"]["before_hook"]["require_authentik_sops_key"]["if"])
        self.assertEqual(
            missing_key_doc["terraform"]["before_hook"]["require_authentik_sops_key"]["commands"],
            ["plan", "refresh", "import"],
        )

        # Non-input-evaluating commands must not decrypt SOPS files even when management and key are set.
        self._run_tg(
            ["hcl", "validate", "--working-dir", str(auth_dir)],
            env_extra={
                "TF_VAR_authentik_enable_management": "true",
                "SOPS_AGE_KEY_FILE": str(self.work / "nonexistent-age.key"),
            },
            check=True,
        )

    def test_omada_export_before_hook_gates_on_management_flag(self) -> None:
        disabled = self._run_tg(
            ["render", "--working-dir", str(TOFU_DIR / "omada"), "--format", "json"],
            check=True,
        )
        disabled_hooks = json.loads(disabled.stdout)["terraform"]["before_hook"]
        self.assertFalse(disabled_hooks["export_omada_state"]["if"])
        self.assertFalse(disabled_hooks["require_omada_export_path"]["if"])
        self.assertFalse(disabled_hooks["require_omada_management_env"]["if"])
        self.assertEqual(disabled_hooks["export_omada_state"]["commands"], ["plan", "refresh", "import"])

        missing_path = self._run_tg(
            ["render", "--working-dir", str(TOFU_DIR / "omada"), "--format", "json"],
            env_extra={"TF_VAR_omada_enable_management": "true"},
            check=True,
        )
        missing_hooks = json.loads(missing_path.stdout)["terraform"]["before_hook"]
        self.assertTrue(missing_hooks["require_omada_export_path"]["if"])
        self.assertFalse(missing_hooks["require_omada_management_env"]["if"])
        self.assertFalse(missing_hooks["export_omada_state"]["if"])

        export_target = str(self.work / "omada-export.json")
        missing_flag = self._run_tg(
            ["render", "--working-dir", str(TOFU_DIR / "omada"), "--format", "json"],
            env_extra={"TF_VAR_omada_export_path": export_target},
            check=True,
        )
        missing_flag_hooks = json.loads(missing_flag.stdout)["terraform"]["before_hook"]
        self.assertTrue(missing_flag_hooks["require_omada_management_env"]["if"])
        self.assertFalse(missing_flag_hooks["export_omada_state"]["if"])

        enabled = self._run_tg(
            ["render", "--working-dir", str(TOFU_DIR / "omada"), "--format", "json"],
            env_extra={
                "TF_VAR_omada_enable_management": "true",
                "TF_VAR_omada_export_path": export_target,
            },
            check=True,
        )
        enabled_hooks = json.loads(enabled.stdout)["terraform"]["before_hook"]
        hook_enabled = enabled_hooks["export_omada_state"]
        self.assertFalse(enabled_hooks["require_omada_export_path"]["if"])
        self.assertFalse(enabled_hooks["require_omada_management_env"]["if"])
        self.assertTrue(hook_enabled["if"])
        self.assertIn("--domain-file", hook_enabled["execute"])
        self.assertIn(export_target, hook_enabled["execute"])


if __name__ == "__main__":
    unittest.main()
