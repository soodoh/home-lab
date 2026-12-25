#!/usr/bin/env python3
"""Exercise jellyfin_ldap and prowlarr_sync roles via synthetic HTTP and ephemeral SOPS fixtures."""

from __future__ import annotations

import http.server
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from sops_test_helpers import encrypt_sops, make_age_key, run_local_playbook

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_ID = "958aad66-3784-4d2a-b89a-a7b6fab6e25c"
JELLYFIN_API_KEY = "jellyfin-synthetic-api-key-0001"
LDAP_BIND_PASSWORD = "ldap-synthetic-bind-password-0001"
PROWLARR_API_KEY = "prowlarr-synthetic-api-key-00001"
SONARR_API_KEY = "a1" * 16
RADARR_API_KEY = "b2" * 16


class StubMediaServer:
    def __init__(self) -> None:
        self.ldap_config: dict[str, object] = {
            "LdapServer": "old-ldap-host",
            "LdapPort": 389,
            "LdapBindPassword": "old-password",
            "LdapUsers": [
                {"LdapUid": "test-member", "JellyfinUserId": "11111111-1111-1111-1111-111111111111"},
            ],
            "UnrelatedPluginOption": "preserve-me",
        }
        self.jellyfin_posts: list[dict[str, object]] = []
        self.prowlarr_commands: list[dict[str, object]] = []
        self.sync_polls = 0
        self.sync_status = "completed"
        self.persist = True
        self.early_requests: list[str] = []
        self.indexer_puts: list[str] = []
        self.indexers = {
            "sonarr": [self.indexer(5, []), self.indexer(7, [1, 0])],
            "radarr": [self.indexer(1, [])],
        }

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

            def arr(self) -> str | None:
                """Name the authenticated Arr app, noting requests made before the sync finished."""
                name = self.path.split("/")[1]
                keys = {"sonarr": SONARR_API_KEY, "radarr": RADARR_API_KEY}
                if name not in keys or self.headers.get("X-Api-Key") != keys[name]:
                    return None
                if parent.prowlarr_commands and parent.sync_polls < 2:
                    parent.early_requests.append(self.path)
                return name

            def do_PUT(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode())
                name = self.arr()
                if name is None or self.path != f"/{name}/api/v3/indexer/{body['id']}":
                    self.reply(401)
                    return
                parent.indexer_puts.append(self.path)
                rows = parent.indexers[name]
                position = next(i for i, row in enumerate(rows) if row["id"] == body["id"])
                if parent.persist:
                    rows[position] = body
                self.reply(202, rows[position])

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/v1/command/99" and self.headers.get("X-Api-Key") == PROWLARR_API_KEY:
                    parent.sync_polls += 1
                    self.reply(200, {"id": 99, "status": parent.sync_status if parent.sync_polls > 1 else "started"})
                    return
                if self.path.endswith("/api/v3/indexer"):
                    name = self.arr()
                    self.reply(200, parent.indexers[name]) if name else self.reply(401)
                    return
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

    @staticmethod
    def indexer(number: int, fail_downloads: list[int]) -> dict[str, object]:
        return {"id": number, "name": f"indexer-{number}", "downloadClientId": 3, "fields": [
            {"name": "minimumSeeders", "value": 1}, {"name": "apiKey", "value": "********"},
            {"name": "failDownloads", "value": fail_downloads}]}

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class MediaConvergenceTest(unittest.TestCase):
    def _run_role(self, role: str, extra_vars: dict[str, object], *flags: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix=f"{role}-test-") as raw:
            work = Path(raw)
            age_key, recipient, sops_bin = make_age_key(work)
            prod_sops = encrypt_sops(
                work,
                sops_bin,
                recipient,
                "production",
                {
                    "JELLYFIN_API_KEY": JELLYFIN_API_KEY,
                    "JELLYFIN_LDAP_BIND_PASSWORD": LDAP_BIND_PASSWORD,
                    "PROWLARR_API_KEY": PROWLARR_API_KEY,
                    "SONARR_API_KEY": SONARR_API_KEY,
                    "RADARR_API_KEY": RADARR_API_KEY,
                },
                "yaml",
            )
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
                "mutation_admission_admitted": True,
                **extra_vars,
            }), encoding="utf-8")
            res = run_local_playbook(ROOT, work, play, extra_args=["-e", f"@{vars_file}", *flags], timeout=60)
            for secret in (JELLYFIN_API_KEY, LDAP_BIND_PASSWORD, PROWLARR_API_KEY, SONARR_API_KEY, RADARR_API_KEY):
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
            [{"LdapUid": "test-member", "JellyfinUserId": "11111111-1111-1111-1111-111111111111"}],
        )
        self.assertEqual(stub.ldap_config["UnrelatedPluginOption"], "preserve-me")

        # Second run is a no-op (no POST)
        noop = self._run_role("jellyfin_ldap", {"jellyfin_ldap_url": stub.url})
        self.assertEqual(noop.returncode, 0, noop.stdout + noop.stderr)
        self.assertEqual(len(stub.jellyfin_posts), 1)

    def _sync(self, stub: StubMediaServer, *flags: str) -> subprocess.CompletedProcess[str]:
        stub.sync_polls = 0
        return self._run_role("prowlarr_sync", {
            "prowlarr_sync_url": stub.url,
            "prowlarr_sync_sonarr_url": f"{stub.url}/sonarr",
            "prowlarr_sync_radarr_url": f"{stub.url}/radarr",
        }, *flags)

    def test_prowlarr_sync_finishes_before_indexers_fail_programs(self) -> None:
        stub = StubMediaServer()
        self.addCleanup(stub.close)

        check = self._sync(stub, "--check")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertEqual((stub.prowlarr_commands, stub.indexer_puts), ([], []))

        for _ in range(2):
            apply_res = self._sync(stub)
            self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)
        self.assertEqual(stub.prowlarr_commands, [{"name": "ApplicationIndexerSync"}] * 2)
        self.assertEqual(stub.early_requests, [])
        # Indexer 7 already had both options, and the second run changes nothing.
        self.assertEqual(stub.indexer_puts, ["/sonarr/api/v3/indexer/5", "/radarr/api/v3/indexer/1"])
        self.assertEqual(stub.indexers["sonarr"][0], stub.indexer(5, [0, 1]))
        self.assertEqual(stub.indexers["radarr"][0], stub.indexer(1, [0, 1]))

    def test_prowlarr_sync_failure_leaves_indexers_alone(self) -> None:
        stub = StubMediaServer()
        self.addCleanup(stub.close)
        stub.sync_status = "failed"
        self.assertNotEqual(self._sync(stub).returncode, 0)
        self.assertEqual(stub.indexer_puts, [])

    def test_unapplied_indexer_option_fails(self) -> None:
        stub = StubMediaServer()
        self.addCleanup(stub.close)
        stub.persist = False
        self.assertNotEqual(self._sync(stub).returncode, 0)


if __name__ == "__main__":
    unittest.main()
