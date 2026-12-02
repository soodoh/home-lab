#!/usr/bin/env python3
"""Behavior tests for Terragrunt orchestration and SOPS inputs."""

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

    def test_require_saved_plan_for_apply(self) -> None:
        plan_file = self.work / "reviewed.tfplan"
        plan_file.touch()
        for value, refused in [
            ("", True),
            ("-auto-approve", True),
            (str(self.work / "missing.tfplan"), True),
            (str(self.work), True),
            (str(plan_file), False),
        ]:
            with self.subTest(value=value):
                rendered = self._run_tg(
                    ["render", "--working-dir", str(TOFU_DIR / "omada"), "--format", "json"],
                    env_extra={"HOME_LAB_PLAN_FILE": value},
                    check=True,
                )
                terraform = json.loads(rendered.stdout)["terraform"]
                hook = terraform["before_hook"]["require_saved_plan_for_apply"]
                self.assertEqual(hook["commands"], ["apply"])
                self.assertEqual(hook["if"], refused)
                self.assertEqual(terraform["extra_arguments"]["apply_saved_plan"]["arguments"], [] if refused else [value])
                if refused:
                    result = subprocess.run(hook["execute"], capture_output=True, text=True, check=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("HOME_LAB_PLAN_FILE", result.stderr)

    def test_require_reviewed_provider_origins(self) -> None:
        omada_domain = json.loads((TOFU_DIR / "omada/domain.auto.tfvars.json").read_text())["omada_domain"]
        for root, url_var, endpoint in [
            ("authentik", "AUTHENTIK_URL", "https://auth.diloreto.com"),
            ("omada", "OMADA_URL", omada_domain["endpoint"]),
        ]:
            for enabled, url, refused in [
                (False, "", False),
                (False, "https://other.example.invalid", root == "omada"),
                (False, endpoint, False),
                (True, "", True),
                (True, "https://other.example.invalid", True),
                (True, endpoint, False),
                (True, endpoint + "/", False),
            ]:
                with self.subTest(root=root, enabled=enabled, url=url):
                    rendered = self._run_tg(
                        ["render", "--working-dir", str(TOFU_DIR / root), "--format", "json"],
                        env_extra={f"TF_VAR_{root}_enable_management": str(enabled).lower(), url_var: url},
                        check=True,
                    )
                    hook = json.loads(rendered.stdout)["terraform"]["before_hook"][f"require_{root}_origin"]
                    self.assertEqual(hook["commands"], ["plan", "apply", "refresh", "import"])
                    self.assertEqual(hook["if"], refused)
                    if refused:
                        result = subprocess.run(hook["execute"], capture_output=True, text=True, check=False)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(url_var, result.stderr)

    def test_saved_plan_apply_requires_reviewed_origin_without_management_flag(self) -> None:
        # Exercise actual apply-hook evaluation in provider-free local roots.
        # Rendering the HCL cannot exercise the command-dependent apply branch.
        fake_tofu = self.work / "repo" / "infrastructure" / "tofu"
        fake_tofu.mkdir(parents=True)
        shutil.copy2(TOFU_DIR / "root.hcl", fake_tofu)
        omada_domain = json.loads((TOFU_DIR / "omada/domain.auto.tfvars.json").read_text())["omada_domain"]
        for root, url_var, endpoint in [
            ("authentik", "AUTHENTIK_URL", "https://auth.diloreto.com"),
            ("omada", "OMADA_URL", omada_domain["endpoint"]),
        ]:
            root_dir = fake_tofu / root
            root_dir.mkdir()
            shutil.copy2(TOFU_DIR / root / "terragrunt.hcl", root_dir)
            if root == "authentik":
                shutil.copy2(TOFU_DIR / root / "variables.tf", root_dir)
            else:
                shutil.copy2(TOFU_DIR / root / "domain.auto.tfvars.json", root_dir)
                (root_dir / "main.tf").write_text('variable "omada_domain" { type = any }\n')
            plan = self.work / f"{root}.tfplan"
            tofu_plan = ["tofu", f"-chdir={root_dir}", "plan", "-input=false", "-no-color", f"-out={plan}"]
            if root == "authentik":
                invalid = subprocess.run(
                    [*tofu_plan, "-var=authentik_url=https://other.example.invalid"],
                    env=_clean_env(), capture_output=True, text=True, timeout=60, check=False,
                )
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn("authentik_url must be https://auth.diloreto.com", invalid.stderr)
            saved = subprocess.run(tofu_plan, env=_clean_env(), capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(saved.returncode, 0, saved.stderr)

            for url, refused in [("", True), ("https://other.example.invalid", True), (endpoint + "/", False)]:
                with self.subTest(root=root, url=url):
                    applied = self._run_tg(
                        ["apply", "--working-dir", str(root_dir), "--", "-input=false"],
                        env_extra={"HOME_LAB_PLAN_FILE": str(plan), url_var: url},
                    )
                    if refused:
                        self.assertNotEqual(applied.returncode, 0)
                        self.assertIn(f"DENY: {url_var}", applied.stderr)
                    else:
                        self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)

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


if __name__ == "__main__":
    unittest.main()
