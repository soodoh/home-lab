#!/usr/bin/env python3
"""Exercise the Hermes s6 secret-loading and trusted-proxy bootstrap hook."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "services/data/hermes/03-hermes-secrets"


class HermesSecretsHookTest(unittest.TestCase):
    def setUp(self) -> None:
        self.work = tempfile.TemporaryDirectory(prefix="hermes-init-")
        self.addCleanup(self.work.cleanup)
        root = Path(self.work.name)
        self.secrets_dir = root / "secrets"
        self.s6_env_dir = root / "s6-env"
        self.hermes_home = root / "data"
        self.secrets_dir.mkdir(mode=0o700)
        self.s6_env_dir.mkdir(mode=0o700)
        self.hermes_home.mkdir(mode=0o700)
        self.env = {
            **os.environ,
            "HERMES_SECRETS_DIR": str(self.secrets_dir),
            "HERMES_S6_ENV_DIR": str(self.s6_env_dir),
            "HERMES_HOME": str(self.hermes_home),
            "HERMES_PYTHON": sys.executable,
            "HERMES_DASHBOARD_TRUSTED_PROXY_CIDR": "172.26.29.0/29",
        }

    def run_hook(self, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/sh", str(HOOK)],
            env=self.env if env is None else env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def write_valid_secrets(self) -> None:
        (self.secrets_dir / "hermes_oidc_client_secret").write_text("synthetic-oidc-secret\n", encoding="utf-8")
        (self.secrets_dir / "hermes_cli_proxy_api_key").write_text("synthetic-proxy-key\r\n", encoding="utf-8")

    def test_loads_secrets_strips_newlines_and_sets_trusted_proxy_idempotently(self) -> None:
        self.write_valid_secrets()
        cfg = self.hermes_home / "config.yaml"
        cfg.write_text(
            yaml.safe_dump({"model": {"default": "claude-sonnet"}, "dashboard": {"theme": "dark"}}),
            encoding="utf-8",
        )

        first = self.run_hook()
        self.assertEqual(first.returncode, 0, first.stderr)
        oidc_env = self.s6_env_dir / "HERMES_DASHBOARD_OIDC_CLIENT_SECRET"
        llm_env = self.s6_env_dir / "OPENAI_API_KEY"
        self.assertEqual(oidc_env.read_text(encoding="utf-8"), "synthetic-oidc-secret")
        self.assertEqual(llm_env.read_text(encoding="utf-8"), "synthetic-proxy-key")
        self.assertEqual(oidc_env.stat().st_mode & 0o777, 0o600)
        self.assertEqual(llm_env.stat().st_mode & 0o777, 0o600)

        parsed = yaml.safe_load(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed["model"]["default"], "claude-sonnet")
        self.assertEqual(parsed["dashboard"]["theme"], "dark")
        self.assertEqual(parsed["dashboard"]["trusted_proxies"], ["172.26.29.0/29"])
        self.assertEqual(cfg.stat().st_mode & 0o777, 0o640)

        # Second run preserves existing entries without duplicating the CIDR.
        mtime_before = cfg.stat().st_mtime_ns
        second = self.run_hook()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(cfg.stat().st_mtime_ns, mtime_before)
        parsed_again = yaml.safe_load(cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed_again["dashboard"]["trusted_proxies"], ["172.26.29.0/29"])

    def test_with_contenv_env_scrub_does_not_loop(self) -> None:
        self.write_valid_secrets()
        fake_with_contenv = Path(self.work.name) / "with-contenv"
        fake_with_contenv.write_text(
            "#!/bin/sh\n"
            f"exec env -i PATH={os.environ['PATH']} "
            f"HERMES_SECRETS_DIR={self.secrets_dir} "
            f"HERMES_S6_ENV_DIR={self.s6_env_dir} "
            f"HERMES_HOME={self.hermes_home} "
            f"HERMES_PYTHON={sys.executable} "
            "HERMES_DASHBOARD_TRUSTED_PROXY_CIDR=172.26.29.0/29 "
            f"HERMES_WITH_CONTENV={fake_with_contenv} "
            "\"$@\"\n",
            encoding="utf-8",
        )
        fake_with_contenv.chmod(0o755)
        res = self.run_hook(env={**self.env, "HERMES_WITH_CONTENV": str(fake_with_contenv)})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            (self.s6_env_dir / "HERMES_DASHBOARD_OIDC_CLIENT_SECRET").read_text(encoding="utf-8"),
            "synthetic-oidc-secret",
        )

    def test_creates_config_yaml_when_absent(self) -> None:
        self.write_valid_secrets()
        res = self.run_hook()
        self.assertEqual(res.returncode, 0, res.stderr)
        parsed = yaml.safe_load((self.hermes_home / "config.yaml").read_text(encoding="utf-8"))
        self.assertEqual(parsed, {"dashboard": {"trusted_proxies": ["172.26.29.0/29"]}})

    def test_refuses_missing_empty_or_symlinked_secrets_and_config(self) -> None:
        # Missing secrets fail closed without printing secret values.
        missing = self.run_hook()
        self.assertNotEqual(missing.returncode, 0)
        self.assertFalse((self.s6_env_dir / "HERMES_DASHBOARD_OIDC_CLIENT_SECRET").exists())

        # Empty secret fails closed.
        self.write_valid_secrets()
        (self.secrets_dir / "hermes_oidc_client_secret").write_text("\n", encoding="utf-8")
        empty = self.run_hook()
        self.assertNotEqual(empty.returncode, 0)

        # Symlinked secret fails closed.
        target = self.hermes_home / "target"
        target.write_text("leaked", encoding="utf-8")
        (self.secrets_dir / "hermes_oidc_client_secret").unlink()
        (self.secrets_dir / "hermes_oidc_client_secret").symlink_to(target)
        sym = self.run_hook()
        self.assertNotEqual(sym.returncode, 0)

        # Symlinked config.yaml fails closed without modifying target.
        (self.secrets_dir / "hermes_oidc_client_secret").unlink()
        self.write_valid_secrets()
        (self.hermes_home / "config.yaml").symlink_to(target)
        sym_cfg = self.run_hook()
        self.assertNotEqual(sym_cfg.returncode, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "leaked")


if __name__ == "__main__":
    unittest.main()
