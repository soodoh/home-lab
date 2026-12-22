#!/usr/bin/env python3
"""Table-driven tests for the Credential authority key rules checked at load time."""

from __future__ import annotations

from pathlib import Path
import shutil
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sops_test_helpers import encrypt_sops, make_age_key, run_local_playbook  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FILES = {"production": ("yaml", "production_file"), "authentik": ("json", "authentik_file"),
         "download_clients": ("yaml", "download_clients_file"), "cli_proxy": ("yaml", "cli_proxy_file"),
         "proxmox_notifications": ("json", "proxmox_notifications_file")}

VALID = {
    "production": {
        "AUTHENTIK_DB_PASSWORD": "authentik-db-password-0001",
        "PROWLARR_API_KEY": "0123456789abcdef0123456789abcdef",
        "BOOKORBIT_CONVERGENCE_API_KEY": "bok_Fixture123",
        "BOOKORBIT_REQUEST_ENCRYPTION_KEY": "ab" * 32,
        "WIREGUARD_PRIVATE_KEY": "A" * 43 + "=",
        "WIREGUARD_ADDRESSES": "10.2.0.2/32,10.2.0.3/32",
        "FRIGATE_MQTT_USER": "frigate",
        "FRIGATE_MQTT_PASSWORD": "mqtt password with spaces",
    },
    "authentik": {"schemaVersion": 2, "oauthProviders": {
        "komodo": {"client_secret": "k" * 48}, "hass": {"client_secret": "h-" * 30},
    }},
    "download_clients": {"qbittorrent_username": "fixture", "qbittorrent_password": "q" * 32},
    "cli_proxy": {
        "OPENROUTER_API_KEY": "sk-or-fixture",
        "DOTFILES_CLI_PROXY_API_KEY": "d" * 32,
        "T3CODE_CLI_PROXY_API_KEY": "t" * 32,
    },
    "proxmox_notifications": {
        "from_address": "from@example.com",
        "recipient": "to@example.com",
        "smtp_token": "FIXTURETOKEN0001",
    },
}

# (authority, key path, invalid value, reported key) — one row per rule shape.
INVALID = [
    ("production", ["AUTHENTIK_DB_PASSWORD"], "too-short", "production.AUTHENTIK_DB_PASSWORD"),
    ("production", ["AUTHENTIK_DB_PASSWORD"], "line-one-password\nline-two", "production.AUTHENTIK_DB_PASSWORD"),
    ("production", ["PROWLARR_API_KEY"], "0123456789abcdef0123456789abcdef0", "production.PROWLARR_API_KEY"),
    ("production", ["PROWLARR_API_KEY"], "0123456789abcdef", "production.PROWLARR_API_KEY"),
    ("production", ["BOOKORBIT_CONVERGENCE_API_KEY"], "not-a-bookorbit-key", "production.BOOKORBIT_CONVERGENCE_API_KEY"),
    ("production", ["BOOKORBIT_REQUEST_ENCRYPTION_KEY"], "AB" * 32, "production.BOOKORBIT_REQUEST_ENCRYPTION_KEY"),
    ("production", ["WIREGUARD_PRIVATE_KEY"], "A" * 44, "production.WIREGUARD_PRIVATE_KEY"),
    ("production", ["WIREGUARD_ADDRESSES"], "10.2.0.2/32,fd00::2/128", "production.WIREGUARD_ADDRESSES"),
    ("production", ["FRIGATE_MQTT_USER"], "frigate user", "production.FRIGATE_MQTT_USER"),
    ("authentik", ["oauthProviders", "komodo", "client_secret"], "k" * 40, "authentik.oauthProviders.komodo.client_secret"),
    ("authentik", ["oauthProviders", "hass", "client_secret"], "h" * 47 + "!", "authentik.oauthProviders.hass.client_secret"),
    ("download_clients", ["qbittorrent_password"], "q" * 31, "download_clients.qbittorrent_password"),
    ("cli_proxy", ["OPENROUTER_API_KEY"], "sk or fixture", "cli_proxy.OPENROUTER_API_KEY"),
    ("cli_proxy", ["T3CODE_CLI_PROXY_API_KEY"], "t" * 31, "cli_proxy.T3CODE_CLI_PROXY_API_KEY"),
    ("proxmox_notifications", ["recipient"], "to@example.com\n\tserver other", "proxmox_notifications.recipient"),
    ("proxmox_notifications", ["smtp_token"], "token with spaces", "proxmox_notifications.smtp_token"),
]


class CredentialAuthorityRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._dir = tempfile.TemporaryDirectory(prefix="sops-authority-test-")
        cls.work = Path(cls._dir.name)
        cls.age_key, cls.recipient, cls.sops = make_age_key(cls.work)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._dir.cleanup()

    def load(self, payloads: dict[str, dict]):
        variables = {
            "ansible_python_interpreter": shutil.which("python3"),
            "sops_authority_sops_binary": self.sops,
            "sops_authority_age_keyfile": str(self.age_key),
        }
        for name, payload in payloads.items():
            fmt, var = FILES[name]
            variables[f"sops_authority_{var}"] = str(encrypt_sops(self.work, self.sops, self.recipient, name, payload, fmt))
        play = self.work / "play.yml"
        play.write_text(yaml.safe_dump([{
            "hosts": "localhost", "gather_facts": False, "vars": variables,
            "tasks": [{"ansible.builtin.include_role": {"name": "sops_authority", "tasks_from": "load"},
                       "vars": {"sops_authority_names": list(payloads)}}],
        }]), encoding="utf-8")
        return run_local_playbook(ROOT, self.work, play)

    def test_valid_authorities_load(self) -> None:
        result = self.load(VALID)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_absent_optional_keys_are_left_to_consumers(self) -> None:
        client_keys = {k: v for k, v in VALID["cli_proxy"].items() if k != "OPENROUTER_API_KEY"}
        result = self.load({"production": {}, "cli_proxy": client_keys})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_required_keys_are_refused_when_absent(self) -> None:
        result = self.load({"download_clients": {"qbittorrent_password": "q" * 32}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("download_clients.qbittorrent_username (missing)", result.stdout)

    def test_cli_proxy_client_keys_are_required(self) -> None:
        payload = dict(VALID["cli_proxy"])
        del payload["DOTFILES_CLI_PROXY_API_KEY"]
        result = self.load({"cli_proxy": payload})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cli_proxy.DOTFILES_CLI_PROXY_API_KEY (missing)", result.stdout)

    def test_cli_proxy_client_keys_must_be_distinct_without_the_value(self) -> None:
        shared = "s" * 40
        payload = dict(VALID["cli_proxy"], DOTFILES_CLI_PROXY_API_KEY=shared, T3CODE_CLI_PROXY_API_KEY=shared)
        result = self.load({"cli_proxy": payload})
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn("reason=shared_values", output)
        self.assertIn("cli_proxy.DOTFILES_CLI_PROXY_API_KEY/T3CODE_CLI_PROXY_API_KEY", output)
        self.assertNotIn(shared, output)

    def test_each_rule_refuses_its_invalid_shape_by_key_without_the_value(self) -> None:
        for authority, path, value, reported in INVALID:
            with self.subTest(reported=reported, value_length=len(value)):
                payload = yaml.safe_load(yaml.safe_dump(VALID[authority]))
                target = payload
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                result = self.load({authority: payload})
                output = result.stdout + result.stderr
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn("reason=invalid_keys", output)
                self.assertIn(reported, output)
                self.assertNotIn(value, output)


if __name__ == "__main__":
    unittest.main()
