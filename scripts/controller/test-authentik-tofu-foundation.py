#!/usr/bin/env python3
"""Check Authentik signers and checked-in Nextcloud/OpenFit OIDC pairings."""

import json
from pathlib import Path
import subprocess
import unittest

import yaml


REPO = Path(__file__).resolve().parents[2]
ROOT = REPO / "infrastructure" / "tofu" / "authentik"
DESIRED = json.loads((ROOT / "desired.json").read_text())
NEXTCLOUD_DEFAULTS = yaml.safe_load((REPO / "ansible/roles/nextcloud_oidc/defaults/main.yml").read_text())
OPENFIT_ENVIRONMENT = yaml.safe_load((REPO / "services/openfit.yml").read_text())["services"]["openfit"]["environment"]


class AuthentikTofuFoundationTests(unittest.TestCase):
    def test_managed_signers_are_current_rsa_material(self) -> None:
        for key, entry in DESIRED["signingCertificates"].items():
            certificate = ROOT / entry["certificate_file"]
            text = certificate.read_text()
            self.assertIn("-----BEGIN CERTIFICATE-----", text)
            self.assertNotIn("PRIVATE KEY", text)
            validity = subprocess.run(
                ["openssl", "x509", "-in", str(certificate), "-noout", "-checkend", "2592000"],
                capture_output=True,
            )
            self.assertEqual(validity.returncode, 0, f"Prepare and review renewal before signer {key} expires.")
            public = subprocess.run(
                ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"],
                capture_output=True,
                check=True,
            ).stdout
            key_text = subprocess.run(
                ["openssl", "rsa", "-pubin", "-text", "-noout"],
                input=public,
                capture_output=True,
                check=True,
            ).stdout.decode()
            self.assertRegex(key_text, r"Public-Key: \(3072 bit\)")

    def assert_oauth_pairing(self, app_key: str, group_ref: str, membership_set: str) -> dict:
        application = DESIRED["applications"][app_key]
        self.assertEqual(application["provider_type"], "oauth2")
        self.assertEqual(application["provider_id"], app_key, "Expected the reviewed OAuth2 credential binding")
        self.assertRegex(application["slug"], r"\A[A-Za-z0-9_-]+\Z")
        provider = DESIRED["oauthProviders"][application["provider_id"]]
        self.assertEqual(provider["issuer_mode"], "per_provider")
        self.assertEqual(provider["client_type"], "confidential")
        self.assertEqual(provider["grant_types"], ["authorization_code"])
        self.assertTrue(provider["client_id"].strip())
        self.assertNotRegex(provider["client_id"], r"[\r\n]")
        group = DESIRED["groups"][group_ref]
        self.assertEqual(group["membership_set"], membership_set)
        bindings = [binding for binding in DESIRED["applicationPolicyBindings"].values()
                    if binding["application_slug"] == app_key]
        self.assertEqual(len(bindings), 1)
        binding = bindings[0]
        self.assertIs(binding["enabled"], True)
        self.assertIs(binding["negate"], False)
        self.assertIsNone(binding["user"])
        self.assertIsNone(binding["policy"])
        if binding.get("group_ref") is not None:
            self.assertEqual(binding["group_ref"], group_ref)
            self.assertIsNone(binding["group"])
        else:
            self.assertIsNotNone(group["pk"])
            self.assertEqual(binding["group"], group["pk"])
        return provider

    def test_nextcloud_authentik_link_redirects_logout_and_access(self) -> None:
        provider = self.assert_oauth_pairing("nextcloud", "nextcloud-users", "personal")
        defaults = NEXTCLOUD_DEFAULTS
        identifier = defaults["nextcloud_oidc_provider_identifier"]
        self.assertEqual(identifier, "authentik")
        self.assertEqual(defaults["nextcloud_oidc_group_whitelist_regex"], "/^Nextcloud Users$/")
        self.assertEqual(defaults["nextcloud_oidc_restrict_login_to_whitelist"], "1")
        app_url = "https://nextcloud.diloreto.com"
        self.assertEqual(defaults["nextcloud_oidc_post_logout_uri"], app_url)
        self.assertCountEqual(provider["allowed_redirect_uris"], [
            {"matching_mode": "strict", "redirect_uri_type": "authorization", "url": f"{app_url}/apps/user_oidc/code"},
            {"matching_mode": "strict", "redirect_uri_type": "logout", "url": app_url},
        ])
        self.assertEqual(provider["logout_method"], "backchannel")
        self.assertEqual(provider["logout_uri"], f"{app_url}/apps/user_oidc/backchannel-logout/{identifier}")

    def test_openfit_authentik_link_redirect_and_access(self) -> None:
        provider = self.assert_oauth_pairing("openfit", "app-operators", "operators")
        environment = OPENFIT_ENVIRONMENT
        identifier = environment["OIDC_1_PROVIDER_ID"]
        self.assertEqual(identifier, "authentik")
        self.assertEqual(provider["allowed_redirect_uris"], [{
            "matching_mode": "strict",
            "redirect_uri_type": "authorization",
            "url": f"https://openfit.diloreto.com/api/auth/callback/{identifier}",
        }])
        dotenv_keys = {"OIDC_1_CLIENT_ID", "OIDC_1_CLIENT_SECRET", "OIDC_1_ISSUER", "BETTER_AUTH_SECRET"}
        self.assertFalse(dotenv_keys & environment.keys(), "Compose must not override the OpenFit dotenv")
        self.assertFalse({"ADMIN_USER", "ADMIN_PASSWORD"} & environment.keys())
        self.assertEqual(environment["DISABLE_REGISTRATION"], "true")
        self.assertEqual(environment["DISABLE_EMAIL_PASSWORD_REGISTRATION"], "true")
        self.assertEqual(environment["OIDC_1_ALLOW_ACCOUNT_CREATION"], "false")


if __name__ == "__main__":
    unittest.main()
