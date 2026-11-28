#!/usr/bin/env python3
"""Behavior tests for the shared Compose credential projection module."""

import copy
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import compose_credentials as module  # noqa: E402

BINDINGS = json.loads((ROOT / "services/credentials.json").read_text())


def _load_filter_plugin():
    injected = False
    if "ansible.errors" not in sys.modules:
        try:
            import ansible.errors  # noqa: F401
        except ModuleNotFoundError:
            ansible_pkg = types.ModuleType("ansible")
            errors_mod = types.ModuleType("ansible.errors")

            class AnsibleFilterError(Exception):
                pass

            errors_mod.AnsibleFilterError = AnsibleFilterError
            ansible_pkg.errors = errors_mod
            sys.modules["ansible"] = ansible_pkg
            sys.modules["ansible.errors"] = errors_mod
            injected = True
    try:
        filter_path = ROOT / "ansible/filter_plugins/compose_credentials.py"
        spec = importlib.util.spec_from_file_location("_test_compose_credentials_filter", filter_path)
        assert spec is not None and spec.loader is not None
        loaded = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loaded)
        return loaded, sys.modules["ansible.errors"].AnsibleFilterError
    finally:
        if injected:
            sys.modules.pop("ansible.errors", None)
            sys.modules.pop("ansible", None)


class EnvironmentTests(unittest.TestCase):
    def _bindings(self, keys):
        bindings = copy.deepcopy(BINDINGS)
        bindings["environment_keys"] = keys
        return bindings

    def _desired(self, client_id):
        return {"oauthProviders": {"47": {"client_id": client_id}}}

    def test_keeps_native_serialization_and_drops_unselected_secrets(self):
        line = 'BASE="synthetic\\nquoted\\\"\\$value"'
        result = module.render_environment(
            "# Native SOPS comment\n\n" + line + "\nAPI_KEY=synthetic-private\n",
            self._bindings(["BASE"]),
            self._desired("synthetic-id"),
        )
        self.assertEqual(result, line + "\nVAULTWARDEN_SSO_CLIENT_ID=synthetic-id\n")
        self.assertNotIn("synthetic-private", result)
        self.assertNotIn("SSO_CLIENT_SECRET", result)

        # Invalid OIDC environment_client_id.env_key is rejected uniformly across entrypoints.
        bad_env_key = self._bindings(["BASE"])
        bad_env_key["authorities"]["oidc"]["environment_client_id"]["env_key"] = "BAD-KEY"
        with self.assertRaises(module.CredentialError) as raised:
            module.forbidden_environment_keys(bad_env_key)
        self.assertEqual(str(raised.exception), "invalid_oidc_binding")
        with self.assertRaises(module.CredentialError) as raised:
            module.render_environment("BASE=synthetic\n", bad_env_key, self._desired("synthetic-id"))
        self.assertEqual(str(raised.exception), "invalid_oidc_binding")

    def test_rejects_duplicate_or_unsafe_inputs_without_echoing_values(self):
        for source, client_id, keys in (
            ("VAULTWARDEN_SSO_CLIENT_ID=old\n", "id", []),
            ("VAULTWARDEN_SSO_CLIENT_SECRET=old\n", "id", []),
            ("BASE=synthetic", "id", ["BASE"]),
            ("BASE=synthetic\n", "unsafe=id", ["BASE"]),
            ("BASE=synthetic\n", "id", ["MISSING"]),
            ("BASE=one\nBASE=two\n", "id", ["BASE"]),
            ("BASE=synthetic\n", "id", ["BASE", "BASE"]),
            ("BASE=synthetic\n", "id", ["BASE\nOTHER"]),
            ("BASE=synthetic\nvalue-continuation\n", "id", ["BASE"]),
        ):
            with self.subTest(client_id=client_id, keys=keys):
                with self.assertRaises(ValueError) as raised:
                    module.render_environment(source, self._bindings(keys), self._desired(client_id))
                self.assertNotIn("synthetic", str(raised.exception))

        # Unconditional env_key collision check even if forbidden_production_keys is emptied.
        unrestricted_bindings = self._bindings(["BASE"])
        unrestricted_bindings["authorities"]["oidc"]["environment_client_id"]["forbidden_production_keys"] = []
        with self.assertRaises(module.CredentialError) as raised:
            module.render_environment(
                "BASE=synthetic\nVAULTWARDEN_SSO_CLIENT_ID=synthetic-dup-value\n",
                unrestricted_bindings,
                self._desired("id"),
            )
        self.assertEqual(str(raised.exception), "duplicate_oidc_authority")
        self.assertNotIn("synthetic-dup-value", str(raised.exception))

        # Derived-file target and forbidden keys are also refused by render_environment.
        derived_bindings = self._bindings(["BASE"])
        derived_bindings["authorities"]["oidc"]["environment_client_id"]["forbidden_production_keys"] = []
        derived_bindings["authorities"]["derived_files"]["VAULTWARDEN_SSO_CLIENT_SECRET"]["forbidden_production_keys"] = ["DERIVED_ALIAS"]
        for bad_dotenv, bad_keys in (
            ("BASE=synthetic\nVAULTWARDEN_SSO_CLIENT_SECRET=synthetic-dup\n", ["BASE"]),
            ("BASE=synthetic\nDERIVED_ALIAS=synthetic-dup\n", ["BASE"]),
            ("BASE=synthetic\n", ["BASE", "DERIVED_ALIAS"]),
        ):
            with self.subTest(bad_dotenv=bad_dotenv, bad_keys=bad_keys):
                candidate = copy.deepcopy(derived_bindings)
                candidate["environment_keys"] = bad_keys
                with self.assertRaises(module.CredentialError) as raised:
                    module.render_environment(bad_dotenv, candidate, self._desired("id"))
                self.assertEqual(str(raised.exception), "duplicate_derived_authority")
                self.assertNotIn("synthetic-dup", str(raised.exception))

        # Bare carriage return or NUL in dotenv must be refused rather than split as extra lines.
        for bad_dotenv in (
            "BASE=synthetic\rINJECTED=synthetic-second\n",
            "BASE=synthetic\x00tail\n",
        ):
            with self.subTest(bad_dotenv=bad_dotenv):
                with self.assertRaises(module.CredentialError) as raised:
                    module.render_environment(bad_dotenv, self._bindings(["BASE"]), self._desired("id"))
                self.assertEqual(str(raised.exception), "invalid_dotenv_entry")
                self.assertNotIn("synthetic", str(raised.exception))

        self.assertTrue(
            {"VAULTWARDEN_SSO_CLIENT_ID", "VAULTWARDEN_SSO_CLIENT_SECRET", "DERIVED_ALIAS"}
            <= set(module.forbidden_environment_keys(derived_bindings))
        )

    def _valid_fixture(self):
        production = {key: "synthetic-" + key for key in BINDINGS["environment_keys"]}
        derived = set(BINDINGS["authorities"]["derived_files"])
        for item in BINDINGS["files"]:
            if "key" in item and item["key"] not in derived:
                production[item["key"]] = "synthetic-raw-" + item["key"]
        for pair in BINDINGS["authorities"]["wireguard_pairs"]:
            production[pair["key"]] = "A" * 43 + "="
            production[pair["addresses"]] = "10.2.0.2/32"
        production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"] = "ASYNTHETICKEY12345678"
        production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"] = "SyntheticKey/With+Base64=12345678"
        dotenv = "".join(f"{k}={json.dumps(v)}\n" for k, v in production.items())
        oidc_secrets = {
            "schemaVersion": 2,
            "oauthProviders": {
                "47": {"client_secret": "s" * 64},
                "uchiyomi": {"client_secret": "u" * 64},
                "uchiyomi-x": {"client_secret": "x" * 64},
            },
        }
        oidc_desired = {
            "oauthProviders": {
                "47": {"client_id": "synthetic-vw"},
                "uchiyomi": {"client_id": "synthetic-uchiyomi"},
                "uchiyomi-x": {"client_id": "synthetic-uchiyomi-x"},
            }
        }
        servarr = {"indexers": {"8": {"mamId": "synthetic-mam-token"}}}
        return production, dotenv, oidc_secrets, oidc_desired, servarr

    def test_projects_cross_authority_secrets_and_validates_invariants(self):
        production, dotenv, oidc_secrets, oidc_desired, servarr = self._valid_fixture()

        result = module.project_credentials(
            BINDINGS, production, dotenv, oidc_secrets, oidc_desired, servarr,
        )
        self.assertEqual(result["production_secrets"]["VAULTWARDEN_SSO_CLIENT_SECRET"], "s" * 64)
        self.assertEqual(result["production_secrets"]["MAM_INITIAL_ID"], "synthetic-mam-token")
        self.assertIn("VAULTWARDEN_SSO_CLIENT_ID=synthetic-vw\n", result["environment"])

        # Reject IPv6 WireGuard address, duplicate MAM key, and prefixed MAM token without echoing values.
        bad_wg = {**production, "WIREGUARD_ADDRESSES": "10.2.0.2/32,2a07:b944::2:2/128"}
        with self.assertRaises(ValueError) as raised:
            module.project_credentials(BINDINGS, bad_wg, dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertNotIn("2a07", str(raised.exception))

        with self.assertRaises(ValueError):
            module.project_credentials(
                BINDINGS, production, dotenv, oidc_secrets, oidc_desired,
                {"indexers": {"8": {"mamId": "mam_id=secret"}}},
            )

        for bad_cidr in ("10.2.0.2/255.255.255.255", "10.2.0.2/0.0.0.255", "10.2.0.2/33", "10.2.0.2/08"):
            with self.subTest(bad_cidr=bad_cidr):
                with self.assertRaises(module.CredentialError) as raised:
                    module.project_credentials(
                        BINDINGS, {**production, "WIREGUARD_ADDRESSES": bad_cidr},
                        dotenv, oidc_secrets, oidc_desired, servarr,
                    )
                self.assertEqual(str(raised.exception), "invalid_wireguard_addresses")

        # Derived target keys must always refuse duplicate production definitions even without explicit forbidden list.
        custom_bindings = copy.deepcopy(BINDINGS)
        custom_bindings["authorities"]["derived_files"]["MAM_INITIAL_ID"].pop("forbidden_production_keys")
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(
                custom_bindings, {**production, "MAM_INITIAL_ID": "dup"},
                dotenv, oidc_secrets, oidc_desired, servarr,
            )
        self.assertEqual(str(raised.exception), "duplicate_derived_authority")

        # Derived OIDC secrets must reference a provider validated by oidc.providers.
        unvalidated_bindings = copy.deepcopy(BINDINGS)
        unvalidated_bindings["authorities"]["oidc"]["providers"] = ["uchiyomi", "uchiyomi-x"]
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(
                unvalidated_bindings, production, dotenv, oidc_secrets, oidc_desired, servarr,
            )
        self.assertEqual(str(raised.exception), "unvalidated_oidc_provider")

        # Environment OIDC client_id provider must also be validated by oidc.providers.
        env_only_unvalidated = copy.deepcopy(unvalidated_bindings)
        env_only_unvalidated["authorities"]["derived_files"].pop("VAULTWARDEN_SSO_CLIENT_SECRET")
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(
                env_only_unvalidated, production, dotenv, oidc_secrets, oidc_desired, servarr,
            )
        self.assertEqual(str(raised.exception), "unvalidated_oidc_provider")

        # Non-int / bool expected schema_version in bindings fails closed as invalid_oidc_schema_version.
        for bad_schema in (True, False, "2", None):
            with self.subTest(bad_schema=bad_schema):
                bad_schema_bindings = copy.deepcopy(BINDINGS)
                bad_schema_bindings["authorities"]["oidc"]["schema_version"] = bad_schema
                with self.assertRaises(module.CredentialError) as raised:
                    module.project_credentials(
                        bad_schema_bindings, production, dotenv,
                        {**oidc_secrets, "schemaVersion": 1 if bad_schema is True else bad_schema},
                        oidc_desired, servarr,
                    )
                self.assertEqual(str(raised.exception), "invalid_oidc_schema_version")

        # Non-mapping inputs (e.g. empty YAML -> None, list, scalar) fail closed as CredentialError, never AttributeError.
        for bad_value in (None, [], "synthetic-secret"):
            for args in (
                (bad_value, production, dotenv, oidc_secrets, oidc_desired, servarr),
                (BINDINGS, bad_value, dotenv, oidc_secrets, oidc_desired, servarr),
                (BINDINGS, production, dotenv, bad_value, oidc_desired, servarr),
                (BINDINGS, production, dotenv, oidc_secrets, bad_value, servarr),
                (BINDINGS, production, dotenv, oidc_secrets, oidc_desired, bad_value),
            ):
                with self.assertRaises(module.CredentialError) as raised:
                    module.project_credentials(*args)
                self.assertNotIn("synthetic-secret", str(raised.exception))

        # Unhashable environment_keys fail closed as CredentialError, not TypeError.
        with self.assertRaises(module.CredentialError) as raised:
            module.render_environment("BASE=synthetic\n", self._bindings([{"bad": "synthetic"}]), self._desired("id"))
        self.assertEqual(str(raised.exception), "invalid_environment_keys")
        self.assertNotIn("synthetic", str(raised.exception))

        # String forbidden_production_keys must fail closed rather than iterating characters.
        bad_forbidden = copy.deepcopy(BINDINGS)
        bad_forbidden["authorities"]["oidc"]["environment_client_id"]["forbidden_production_keys"] = "VAULTWARDEN_SSO_CLIENT_SECRET"
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(bad_forbidden, production, dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertEqual(str(raised.exception), "invalid_oidc_binding")

        bad_derived_forbidden = copy.deepcopy(BINDINGS)
        bad_derived_forbidden["authorities"]["derived_files"]["MAM_INITIAL_ID"]["forbidden_production_keys"] = "MAM_ID"
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(bad_derived_forbidden, {**production, "MAM_ID": "dup"}, dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertEqual(str(raised.exception), "invalid_credential_input")

        # Derived OIDC files must reference validated client_secret, never arbitrary fields.
        bad_oidc_field = copy.deepcopy(BINDINGS)
        bad_oidc_field["authorities"]["derived_files"]["VAULTWARDEN_SSO_CLIENT_SECRET"]["field"] = "other_field"
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(bad_oidc_field, production, dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertEqual(str(raised.exception), "invalid_derived_secret")

        # Missing nested keys fail closed as CredentialError, never raw KeyError.
        missing_provider = copy.deepcopy(oidc_secrets)
        missing_provider["oauthProviders"].pop("47")
        with self.assertRaises(module.CredentialError) as raised:
            module.project_credentials(BINDINGS, production, dotenv, missing_provider, oidc_desired, servarr)
        self.assertEqual(str(raised.exception), "invalid_oidc_client_secret")

    def test_ansible_filter_plugin_projects_and_sanitizes_failures(self):
        plugin, filter_error = _load_filter_plugin()
        project = plugin.FilterModule().filters()["compose_project_credentials"]
        production, dotenv, oidc_secrets, oidc_desired, servarr = self._valid_fixture()

        projected = project(BINDINGS, production, dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertEqual(projected["production_secrets"]["MAM_INITIAL_ID"], "synthetic-mam-token")
        self.assertIn("VAULTWARDEN_SSO_CLIENT_ID=synthetic-vw\n", projected["environment"])

        with self.assertRaises(filter_error) as raised:
            project(BINDINGS, None, dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertEqual(str(raised.exception), "compose_credentials=refused reason=invalid_credential_input")

        with self.assertRaises(filter_error) as raised:
            project(BINDINGS, {**production, "WIREGUARD_ADDRESSES": "2a07:b944::2:2/128"},
                    dotenv, oidc_secrets, oidc_desired, servarr)
        self.assertEqual(str(raised.exception), "compose_credentials=refused reason=invalid_wireguard_addresses")
        self.assertNotIn("2a07", str(raised.exception))

    def test_rejects_ambiguous_or_incomplete_file_bindings(self):
        fixture = self._valid_fixture()
        for bad_entry in (
            {"path": "/etc/docker-compose/credentials/both", "key": "SONARR_API_KEY", "template": "services/data/x.j2", "owner": "0", "group": "0", "mode": "0400"},
            {"path": "/etc/docker-compose/credentials/neither", "owner": "0", "group": "0", "mode": "0400"},
            {"path": "/etc/docker-compose/credentials/empty-tpl", "template": "  ", "owner": "0", "group": "0", "mode": "0400"},
            {"path": "/etc/docker-compose/credentials/null-tpl", "template": None, "owner": "0", "group": "0", "mode": "0400"},
        ):
            with self.subTest(bad_entry=bad_entry):
                candidate = copy.deepcopy(BINDINGS)
                candidate["files"].append(bad_entry)
                with self.assertRaises(module.CredentialError) as raised:
                    module.project_credentials(candidate, *fixture)
                self.assertEqual(str(raised.exception), "invalid_credential_input")


if __name__ == "__main__":
    unittest.main()
