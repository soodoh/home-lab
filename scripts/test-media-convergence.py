#!/usr/bin/env python3
"""Exercise jellyfin_ldap and prowlarr_sync roles via synthetic HTTP and ephemeral SOPS fixtures."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_ID = "958aad66-3784-4d2a-b89a-a7b6fab6e25c"
JELLYFIN_API_KEY = "jellyfin-synthetic-api-key-0001"
LDAP_BIND_PASSWORD = "ldap-synthetic-bind-password-0001"
PROWLARR_API_KEY = "prowlarr-synthetic-api-key-0001"


class StubMediaServer:
    def __init__(self) -> None:
        self.ldap_config: dict[str, object] = {
            "LdapServer": "old-ldap-host",
            "LdapPort": 389,
            "LdapBindPassword": "old-password",
            "LdapUsers": [
                {"LdapUid": "redacted-member-3", "JellyfinUserId": "11111111-1111-1111-1111-111111111111"},
            ],
            "UnrelatedPluginOption": "preserve-me",
        }
        self.jellyfin_posts: list[dict[str, object]] = []
        self.prowlarr_commands: list[dict[str, object]] = []

        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def reply(self, status: int, payload: object = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if payload is not None:
                    self.wfile.write(json.dumps(payload).encode())

            def do_GET(self) -> None:  # noqa: N802
                if self.path == f"/Plugins/{PLUGIN_ID}/Configuration":
                    if self.headers.get("Authorization") != f'MediaBrowser Token="{JELLYFIN_API_KEY}"':
                        self.reply(401, {"error": "unauthorized"})
                        return
                    self.reply(200, parent.ldap_config)
                    return
                self.reply(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode() or "{}")
                if self.path == f"/Plugins/{PLUGIN_ID}/Configuration":
                    if self.headers.get("Authorization") != f'MediaBrowser Token="{JELLYFIN_API_KEY}"':
                        self.reply(401, {"error": "unauthorized"})
                        return
                    parent.jellyfin_posts.append(body)
                    parent.ldap_config = body
                    self.reply(204)
                    return
                if self.path == "/api/v1/command":
                    if self.headers.get("X-Api-Key") != PROWLARR_API_KEY:
                        self.reply(401, {"error": "unauthorized"})
                        return
                    parent.prowlarr_commands.append(body)
                    self.reply(201, {"id": 99, "name": body.get("name")})
                    return
                self.reply(404, {"error": "not found"})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class MediaConvergenceTest(unittest.TestCase):
    def _run_role(self, role: str, extra_vars: dict[str, object], *flags: str) -> subprocess.CompletedProcess[str]:
        age_keygen = shutil.which("age-keygen")
        sops_bin = shutil.which("sops")
        if not age_keygen or not sops_bin:
            raise RuntimeError("Media convergence tests require age-keygen and sops on PATH")
        with tempfile.TemporaryDirectory(prefix=f"{role}-test-") as raw:
            work = Path(raw)
            age_key = work / "age.key"
            subprocess.run([age_keygen, "-o", str(age_key)], check=True, capture_output=True)
            age_key.chmod(0o600)
            recipient = subprocess.run([age_keygen, "-y", str(age_key)], check=True, capture_output=True, text=True).stdout.strip()
            plain = work / "plain-production.json"
            prod_sops = work / "production.sops.yaml"
            plain.write_text(json.dumps({
                "JELLYFIN_API_KEY": JELLYFIN_API_KEY,
                "JELLYFIN_LDAP_BIND_PASSWORD": LDAP_BIND_PASSWORD,
                "PROWLARR_API_KEY": PROWLARR_API_KEY,
            }), encoding="utf-8")
            try:
                subprocess.run(
                    [sops_bin, "--encrypt", "--age", recipient, "--input-type", "json", "--output-type", "yaml", "--output", str(prod_sops), str(plain)],
                    cwd=work,
                    check=True,
                    capture_output=True,
                )
            finally:
                plain.unlink(missing_ok=True)
            play = work / "play.yml"
            play.write_text(
                f"---\n- hosts: localhost\n  gather_facts: false\n  tasks:\n"
                f"    - ansible.builtin.include_role:\n        name: {role}\n",
                encoding="utf-8",
            )
            vars_file = work / "vars.json"
            vars_file.write_text(json.dumps({
                "sops_authority_production_file": str(prod_sops),
                "sops_authority_age_keyfile": str(age_key),
                "sops_authority_sops_binary": sops_bin,
                **extra_vars,
            }), encoding="utf-8")
            res = subprocess.run(
                ["ansible-playbook", "-i", "localhost,", "-c", "local", str(play), "-e", f"@{vars_file}", *flags],
                cwd=ROOT,
                env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_LOCAL_TEMP": str(work / "ansible"), "ANSIBLE_NOCOLOR": "1"},
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            for secret in (JELLYFIN_API_KEY, LDAP_BIND_PASSWORD, PROWLARR_API_KEY):
                self.assertNotIn(secret, res.stdout + res.stderr)
            return res

    def test_jellyfin_ldap_merges_managed_fields_and_preserves_ldap_users(self) -> None:
        stub = StubMediaServer()
        self.addCleanup(stub.close)

        check = self._run_role("jellyfin_ldap", {"jellyfin_ldap_url": stub.url}, "--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertEqual(stub.jellyfin_posts, [])

        apply_res = self._run_role("jellyfin_ldap", {"jellyfin_ldap_url": stub.url})
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        self.assertEqual(len(stub.jellyfin_posts), 1)
        self.assertEqual(stub.ldap_config["LdapServer"], "authentik-ldap")
        self.assertEqual(stub.ldap_config["LdapPort"], 6636)
        self.assertEqual(stub.ldap_config["LdapBindPassword"], LDAP_BIND_PASSWORD)
        self.assertEqual(
            stub.ldap_config["LdapUsers"],
            [{"LdapUid": "redacted-member-3", "JellyfinUserId": "11111111-1111-1111-1111-111111111111"}],
        )
        self.assertEqual(stub.ldap_config["UnrelatedPluginOption"], "preserve-me")

        # Second run is a no-op (no POST)
        noop = self._run_role("jellyfin_ldap", {"jellyfin_ldap_url": stub.url})
        self.assertEqual(noop.returncode, 0, noop.stdout + noop.stderr)
        self.assertEqual(len(stub.jellyfin_posts), 1)

    def test_prowlarr_sync_dispatches_application_indexer_sync(self) -> None:
        stub = StubMediaServer()
        self.addCleanup(stub.close)

        check = self._run_role("prowlarr_sync", {"prowlarr_sync_url": stub.url}, "--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertEqual(stub.prowlarr_commands, [])

        apply_res = self._run_role("prowlarr_sync", {"prowlarr_sync_url": stub.url})
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        self.assertEqual(stub.prowlarr_commands, [{"name": "ApplicationIndexerSync"}])


if __name__ == "__main__":
    unittest.main()
