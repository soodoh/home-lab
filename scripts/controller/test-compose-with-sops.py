#!/usr/bin/env python3
"""Behavior tests for scripts/render-compose-credentials.py (JSON Schema + gomplate)."""

from __future__ import annotations

import configparser
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
RENDERER = ROOT / "scripts/render-compose-credentials.py"
BINDINGS = json.loads((ROOT / "services/credentials.json").read_text(encoding="utf-8"))


def _synthetic_inputs() -> tuple[dict, dict, dict]:
    production: dict[str, str] = {
        key: f"synthetic-{key}@example.invalid" for key in BINDINGS["sops_environment_keys"]
    }
    for item in BINDINGS["files"]:
        if "key" in item:
            production[item["key"]] = 'synthetic-$value-"quoted"-\\tail'
    for prefix in ("WIREGUARD", "WIREGUARD_COMICS", "WIREGUARD_SHELFMARK"):
        production[f"{prefix}_PRIVATE_KEY"] = "A" * 43 + "="
        production[f"{prefix}_ADDRESSES"] = "10.2.0.2/32"
    production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"] = "ASYNTHETICKEY12345678"
    production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"] = "SyntheticKey/With+Base64=12345678"
    production["OPENFIT_SECRET"] = "sec$HOME'quote\\slash"
    production["OPENFIT_ADMIN_USER"] = "admin@example.invalid"
    production["OPENFIT_ADMIN_PASSWORD"] = 'pw"with$dollar\\slash # hash'
    oidc_secrets = {
        "schemaVersion": 2,
        "oauthProviders": {
            "47": {"client_secret": "s" * 64},
            "uchiyomi": {"client_secret": "u" * 64},
            "uchiyomi-x": {"client_secret": "x" * 64},
        },
    }
    cli_proxy = {
        "API_KEY": 'synthetic-"api"',
        "MANAGEMENT_KEY": "synthetic-$management",
    }
    return production, oidc_secrets, cli_proxy


def _write_inputs(directory: Path, production: dict, oidc_secrets: dict, cli_proxy: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "production.json").write_text(json.dumps(production), encoding="utf-8")
    (directory / "oidc_secrets.json").write_text(json.dumps(oidc_secrets), encoding="utf-8")
    (directory / "cli_proxy.json").write_text(json.dumps(cli_proxy), encoding="utf-8")
    return directory


class RenderComposeCredentialsTests(unittest.TestCase):
    def _run_renderer(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(RENDERER), "--root", str(ROOT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_renders_all_files_env_and_is_idempotent_with_atomic_replacement(self) -> None:
        production, oidc_secrets, cli_proxy = _synthetic_inputs()
        with tempfile.TemporaryDirectory(prefix="render-creds-test-") as directory:
            work = Path(directory)
            inputs = _write_inputs(work / "inputs", production, oidc_secrets, cli_proxy)
            creds_dir = work / "credentials"
            env_file = work / "production.env"
            uid, gid = str(os.getuid()), str(os.getgid())

            first = self._run_renderer(
                "--inputs-dir", str(inputs),
                "--credentials-dir", str(creds_dir),
                "--env-file", str(env_file),
                "--owner-override", uid,
                "--group-override", gid,
            )
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            summary = json.loads(first.stdout)
            self.assertTrue(summary["changed"])
            self.assertEqual(summary["files_changed"], len(BINDINGS["files"]))
            self.assertTrue(summary["env_changed"])

            # Verify rendered outputs and permissions.
            for item in BINDINGS["files"]:
                path = creds_dir / Path(item["path"]).name
                self.assertEqual(path.stat().st_mode & 0o777, int(item["mode"], 8))
                if "key" in item:
                    self.assertEqual(path.read_text(encoding="utf-8"), production[item["key"]])

            self.assertEqual((creds_dir / "vaultwarden-sso-client-secret").read_text(encoding="utf-8"), "s" * 64)
            aws = configparser.ConfigParser()
            aws.read(creds_dir / "traefik-tailnet-aws-credentials")
            self.assertEqual(aws["default"]["aws_access_key_id"], production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"])
            self.assertEqual(aws["default"]["aws_secret_access_key"], production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"])

            recyclarr = yaml.safe_load((creds_dir / "recyclarr-secrets.yml").read_text(encoding="utf-8"))
            self.assertEqual(recyclarr["SONARR_API_KEY"], production["SONARR_API_KEY"])
            self.assertEqual(recyclarr["RADARR_API_KEY"], production["RADARR_API_KEY"])

            cli = yaml.safe_load((creds_dir / "cli-proxy-api-config.yaml").read_text(encoding="utf-8"))
            self.assertEqual(cli["api-keys"], ['synthetic-"api"'])
            self.assertEqual(cli["remote-management"]["secret-key"], "synthetic-$management")

            # Verify Openfit .env round-trips verbatim through real Bun dotenv loader when available.
            bun_bin = shutil.which("bun")
            if bun_bin:
                bun_work = work / "bun-check"
                bun_work.mkdir()
                shutil.copyfile(creds_dir / "openfit.env", bun_work / ".env")
                bun_out = subprocess.run(
                    [bun_bin, "-e", "console.log(JSON.stringify([process.env.BETTER_AUTH_SECRET, process.env.ADMIN_USER, process.env.ADMIN_PASSWORD]))"],
                    cwd=bun_work, capture_output=True, text=True, check=True,
                ).stdout
                self.assertEqual(
                    json.loads(bun_out),
                    [production["OPENFIT_SECRET"], production["OPENFIT_ADMIN_USER"], production["OPENFIT_ADMIN_PASSWORD"]],
                )

            # Second run with identical inputs is a strict no-op.
            second = self._run_renderer(
                "--inputs-dir", str(inputs),
                "--credentials-dir", str(creds_dir),
                "--env-file", str(env_file),
                "--owner-override", uid,
                "--group-override", gid,
            )
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            self.assertEqual(json.loads(second.stdout), {"changed": False, "files_changed": 0, "env_changed": False})

            # Updating one secret atomically replaces only affected files with a new inode.
            sonarr_path = creds_dir / "sonarr-api-key"
            old_inode = sonarr_path.stat().st_ino
            production["SONARR_API_KEY"] = "synthetic-rotated-key"
            _write_inputs(inputs, production, oidc_secrets, cli_proxy)
            third = self._run_renderer(
                "--inputs-dir", str(inputs),
                "--credentials-dir", str(creds_dir),
                "--env-file", str(env_file),
                "--owner-override", uid,
                "--group-override", gid,
            )
            self.assertEqual(third.returncode, 0, third.stdout + third.stderr)
            self.assertEqual(json.loads(third.stdout), {"changed": True, "files_changed": 2, "env_changed": False})
            self.assertEqual(sonarr_path.read_text(encoding="utf-8"), "synthetic-rotated-key")
            self.assertNotEqual(sonarr_path.stat().st_ino, old_inode)

            # Unsafe pre-existing target file mode is refused before any write.
            sonarr_path.chmod(0o644)
            refused = self._run_renderer(
                "--inputs-dir", str(inputs),
                "--credentials-dir", str(creds_dir),
                "--env-file", str(env_file),
                "--owner-override", uid,
                "--group-override", gid,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("unsafe_target_mode:sonarr-api-key", refused.stderr)
            self.assertEqual(sonarr_path.stat().st_mode & 0o777, 0o644)

    def test_schema_rejects_invalid_inputs_without_echoing_secret_values(self) -> None:
        base_prod, base_oidc, base_cli = _synthetic_inputs()
        cases = [
            ("ipv6_wg", {**base_prod, "WIREGUARD_ADDRESSES": "10.2.0.2/32,2a07:b944::2:2/128"}, base_oidc, base_cli, "2a07"),
            ("netmask_wg", {**base_prod, "WIREGUARD_ADDRESSES": "10.2.0.2/255.255.255.255"}, base_oidc, base_cli, "255"),
            ("bad_prefix_wg", {**base_prod, "WIREGUARD_ADDRESSES": "10.2.0.2/08"}, base_oidc, base_cli, "08"),
            ("bad_wg_key", {**base_prod, "WIREGUARD_PRIVATE_KEY": "secret-not-a-wg-key"}, base_oidc, base_cli, "secret-not-a-wg-key"),
            ("dup_oidc_id", {**base_prod, "VAULTWARDEN_SSO_CLIENT_ID": "dup-id-secret"}, base_oidc, base_cli, "dup-id-secret"),
            ("dup_oidc_secret", {**base_prod, "VAULTWARDEN_SSO_CLIENT_SECRET": "dup-secret-val"}, base_oidc, base_cli, "dup-secret-val"),
            ("bad_oidc_schema", base_prod, {**base_oidc, "schemaVersion": 1}, base_cli, ""),
            ("short_oidc_secret", base_prod, {**base_oidc, "oauthProviders": {**base_oidc["oauthProviders"], "47": {"client_secret": "too-short-secret"}}}, base_cli, "too-short-secret"),
            ("multiline_raw", {**base_prod, "SONARR_API_KEY": "line1\nsecret-line2"}, base_oidc, base_cli, "secret-line2"),
            ("bad_aws_key", {**base_prod, "TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID": "lowercase-secret"}, base_oidc, base_cli, "lowercase-secret"),
        ]
        with tempfile.TemporaryDirectory(prefix="render-creds-invalid-") as directory:
            work = Path(directory)
            for label, prod, oidc, cli, leaked in cases:
                with self.subTest(case=label):
                    inputs = _write_inputs(work / label / "inputs", prod, oidc, cli)
                    result = self._run_renderer("--inputs-dir", str(inputs), "--stage-dir", str(work / label / "stage"))
                    self.assertNotEqual(result.returncode, 0, f"{label} unexpectedly succeeded")
                    self.assertIn("compose_credentials=refused", result.stderr)
                    if leaked:
                        self.assertNotIn(leaked, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
