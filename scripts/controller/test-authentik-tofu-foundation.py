#!/usr/bin/env python3
"""Certificate parity and signer-expiry checks for the Authentik OpenTofu root."""

import json
from pathlib import Path
import subprocess
import unittest


REPO = Path(__file__).resolve().parents[2]
ROOT = REPO / "infrastructure" / "tofu" / "authentik"
DESIRED = json.loads((ROOT / "desired.json").read_text())


class AuthentikTofuFoundationTests(unittest.TestCase):
    def test_jellyfin_ldap_ca_matches_authentik_certificate(self) -> None:
        self.assertEqual(
            (REPO / "services" / "data" / "authentik-ldap-ca.pem").read_text(),
            (ROOT / "jellyfin-ldap.pem").read_text(),
        )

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


if __name__ == "__main__":
    unittest.main()
