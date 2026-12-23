#!/usr/bin/env python3
"""Check Authentik signers and checked-in Nextcloud/OpenFit/OpenStudy/qui OIDC pairings."""

from copy import deepcopy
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
OPENSTUDY_ENVIRONMENT = yaml.safe_load((REPO / "services/openstudy.yml").read_text())["services"]["openstudy"]["environment"]
QUI_ENVIRONMENT = yaml.safe_load((REPO / "services/servarr.yml").read_text())["services"]["qui"]["environment"]
AUTHENTIK_APPLICATION_URL = "https://auth.diloreto.com/application/o"
NEXTCLOUD_DISCOVERY_SUFFIX = "/.well-known/openid-configuration"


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

    def assert_oauth_pairing(
        self, desired: dict, app_key: str, endpoint: str, *, suffix: str = ""
    ) -> dict:
        application = desired["applications"].get(app_key)
        self.assertIsInstance(application, dict, f"{app_key}: missing or malformed Authentik application")
        self.assertEqual(application.get("provider_type"), "oauth2", f"{app_key}: expected an OAuth2 application")
        provider_id = application.get("provider_id")
        self.assertEqual(provider_id, app_key, f"{app_key}: expected the reviewed OAuth2 provider link {app_key!r}")
        provider = desired["oauthProviders"].get(provider_id)
        self.assertIsInstance(provider, dict, f"{app_key}: missing or malformed linked OAuth2 provider {provider_id!r}")
        self.assertEqual(provider.get("issuer_mode"), "per_provider", f"{app_key}: expected per_provider issuer_mode")
        client_id = provider.get("client_id")
        self.assertTrue(isinstance(client_id, str) and client_id.strip(), f"{app_key}: expected a nonempty client_id")
        slug = application.get("slug")
        self.assertIsInstance(slug, str, f"{app_key}: expected an application slug")
        self.assertRegex(slug, r"\A[A-Za-z0-9_-]+\Z", f"{app_key}: invalid application slug")
        expected = f"{AUTHENTIK_APPLICATION_URL}/{slug}{suffix}"
        self.assertEqual(endpoint, expected, f"{app_key}: expected Authentik endpoint {expected!r}, got {endpoint!r}")
        return provider

    def assert_nextcloud_pairing(self, desired: dict, defaults: dict) -> None:
        provider = self.assert_oauth_pairing(
            desired, "nextcloud", defaults["nextcloud_oidc_discovery_uri"], suffix=NEXTCLOUD_DISCOVERY_SUFFIX,
        )
        self.assertEqual(defaults["nextcloud_oidc_client_id"], provider["client_id"])
        identifier = defaults["nextcloud_oidc_provider_identifier"]
        self.assertEqual(identifier, "authentik")
        app_url = "https://nextcloud.diloreto.com"
        self.assertEqual(defaults["nextcloud_oidc_post_logout_uri"], app_url)
        self.assertCountEqual(provider["allowed_redirect_uris"], [
            {"matching_mode": "strict", "redirect_uri_type": "authorization", "url": f"{app_url}/apps/user_oidc/code"},
            {"matching_mode": "strict", "redirect_uri_type": "logout", "url": app_url},
        ])
        self.assertEqual(provider["logout_method"], "backchannel")
        self.assertEqual(provider["logout_uri"], f"{app_url}/apps/user_oidc/backchannel-logout/{identifier}")

    def assert_openfit_pairing(self, desired: dict, environment: dict) -> None:
        provider = self.assert_oauth_pairing(desired, "openfit", environment["OPENFIT_OIDC_1_ISSUER"])
        self.assertEqual(environment["OPENFIT_OIDC_1_CLIENT_ID"], provider["client_id"])
        identifier = environment["OPENFIT_OIDC_1_PROVIDER_ID"]
        self.assertEqual(identifier, "authentik")
        self.assertEqual(provider["allowed_redirect_uris"], [{
            "matching_mode": "strict",
            "redirect_uri_type": "authorization",
            "url": f"https://openfit.diloreto.com/api/auth/callback/{identifier}",
        }])
        for forbidden in ("OIDC_1_CLIENT_SECRET", "OPENFIT_OIDC_1_CLIENT_SECRET"):
            self.assertNotIn(forbidden, environment, "OpenFit's client secret comes from a mounted secret file")

    def assert_openstudy_pairing(self, desired: dict, environment: dict) -> None:
        # OpenStudy compares this with the published issuer exactly, trailing slash included.
        provider = self.assert_oauth_pairing(desired, "openstudy", environment["OPENSTUDY_OIDC_ISSUER"], suffix="/")
        self.assertEqual(environment["OPENSTUDY_AUTH_MODE"], "oidc")
        self.assertEqual(environment["OPENSTUDY_OIDC_CLIENT_ID"], provider["client_id"])
        self.assertEqual(provider["allowed_redirect_uris"], [{
            "matching_mode": "strict",
            "redirect_uri_type": "authorization",
            "url": "https://study.diloreto.com/api/auth/callback/oidc",
        }])

    def assert_qui_pairing(self, desired: dict, environment: dict) -> None:
        provider = self.assert_oauth_pairing(desired, "qui", environment["QUI__OIDC_ISSUER"], suffix="/")
        self.assertEqual(environment["QUI__OIDC_CLIENT_ID"], provider["client_id"])
        self.assertEqual(provider["allowed_redirect_uris"], [{
            "matching_mode": "strict",
            "redirect_uri_type": "authorization",
            "url": environment["QUI__OIDC_REDIRECT_URL"],
        }])

    def test_checked_in_app_pairings(self) -> None:
        self.assert_nextcloud_pairing(DESIRED, NEXTCLOUD_DEFAULTS)
        self.assert_openfit_pairing(DESIRED, OPENFIT_ENVIRONMENT)
        self.assert_openstudy_pairing(DESIRED, OPENSTUDY_ENVIRONMENT)
        self.assert_qui_pairing(DESIRED, QUI_ENVIRONMENT)

    def test_stale_consumer_endpoint_refused_until_it_matches_the_application_slug(self) -> None:
        for app_key, pairing, consumer, field, suffix in (
            ("nextcloud", self.assert_nextcloud_pairing, NEXTCLOUD_DEFAULTS,
             "nextcloud_oidc_discovery_uri", NEXTCLOUD_DISCOVERY_SUFFIX),
            ("openfit", self.assert_openfit_pairing, OPENFIT_ENVIRONMENT, "OPENFIT_OIDC_1_ISSUER", ""),
            ("openstudy", self.assert_openstudy_pairing, OPENSTUDY_ENVIRONMENT, "OPENSTUDY_OIDC_ISSUER", "/"),
            ("qui", self.assert_qui_pairing, QUI_ENVIRONMENT, "QUI__OIDC_ISSUER", "/"),
        ):
            with self.subTest(app=app_key):
                desired = deepcopy(DESIRED)
                application = desired["applications"][app_key]
                slug = f"{application['slug']}-synthetic"
                application["slug"] = slug
                endpoint = f"{AUTHENTIK_APPLICATION_URL}/{slug}{suffix}"
                with self.assertRaises(AssertionError) as caught:
                    pairing(desired, consumer)
                for value in (app_key, endpoint, consumer[field]):
                    self.assertIn(value, str(caught.exception))
                pairing(desired, {**consumer, field: endpoint})

    def test_malformed_or_unreviewed_oauth_pairings_are_refused(self) -> None:
        for app_key, pairing, consumer, other_provider in (
            ("nextcloud", self.assert_nextcloud_pairing, NEXTCLOUD_DEFAULTS, "openfit"),
            ("openfit", self.assert_openfit_pairing, OPENFIT_ENVIRONMENT, "nextcloud"),
            ("openstudy", self.assert_openstudy_pairing, OPENSTUDY_ENVIRONMENT, "nextcloud"),
            ("qui", self.assert_qui_pairing, QUI_ENVIRONMENT, "nextcloud"),
        ):
            for collection, field, invalid, message in (
                ("applications", "provider_type", "proxy", "expected an OAuth2 application"),
                ("applications", "provider_id", other_provider, "expected the reviewed OAuth2 provider link"),
                ("applications", "provider_id", None, "expected the reviewed OAuth2 provider link"),
                ("applications", "slug", "not/a/slug", "invalid application slug"),
                ("oauthProviders", "issuer_mode", "global", "expected per_provider issuer_mode"),
                ("oauthProviders", "client_id", [], "expected a nonempty client_id"),
            ):
                with self.subTest(app=app_key, field=field, invalid=invalid):
                    desired = deepcopy(DESIRED)
                    desired[collection][app_key][field] = invalid
                    with self.assertRaisesRegex(AssertionError, f"{app_key}: {message}"):
                        pairing(desired, consumer)
            with self.subTest(app=app_key, provider_missing=True):
                desired = deepcopy(DESIRED)
                del desired["oauthProviders"][app_key]
                with self.assertRaisesRegex(AssertionError, f"{app_key}: missing or malformed linked OAuth2 provider"):
                    pairing(desired, consumer)


if __name__ == "__main__":
    unittest.main()
