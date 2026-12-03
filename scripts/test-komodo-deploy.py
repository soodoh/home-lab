#!/usr/bin/env python3
"""Behavior tests for ansible/roles/komodo/tasks/deploy-stack.yml against Komodo v2 HTTP API."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parent.parent
API_KEY = "K-synthetic-komodo-key-0123456789"
API_SECRET = "S-synthetic-komodo-secret-abcdef987654"


class StubKomodo:
    def __init__(
        self,
        *,
        deploy_success: bool = True,
        deploy_polls_before_complete: int = 1,
        deny_execute: bool = False,
        redirect: bool = False,
    ) -> None:
        self.deploy_success = deploy_success
        self.deploy_polls_before_complete = deploy_polls_before_complete
        self.deny_execute = deny_execute
        self.redirect = redirect
        self.requests: list[tuple[str, dict]] = []
        self._poll_counts: dict[str, int] = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                if parent.redirect:
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/leak")
                    self.end_headers()
                    return
                if (
                    self.headers.get("X-Api-Key") != API_KEY
                    or self.headers.get("X-Api-Secret") != API_SECRET
                ):
                    self.reply(401, {"error": "unauthorized"})
                    return
                raw_len = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(raw_len).decode() or "{}")
                parent.requests.append((self.path, body))

                if self.path == "/read/GetStack":
                    self.reply(
                        200,
                        {
                            "name": body.get("stack", "home-lab"),
                            "config": {"repo": "soodoh/home-lab", "branch": "main"},
                        },
                    )
                    return

                if self.path.startswith("/execute/") and parent.deny_execute:
                    self.reply(403, {"error": "forbidden"})
                    return

                if self.path == "/execute/RunSync":
                    self.reply(
                        200,
                        {
                            "_id": {"$oid": "aaaaaaaaaaaaaaaaaaaaaaaa"},
                            "operation": "RunSync",
                            "status": "InProgress",
                            "success": True,
                            "logs": [],
                        },
                    )
                    return

                if self.path == "/execute/DeployStack":
                    self.reply(
                        200,
                        {
                            "_id": {"$oid": "bbbbbbbbbbbbbbbbbbbbbbbb"},
                            "operation": "DeployStack",
                            "status": "InProgress",
                            "success": True,
                            "commit_hash": "deadbeef1234",
                            "logs": [],
                        },
                    )
                    return

                if self.path == "/read/GetUpdate":
                    uid = body.get("id", "")
                    count = parent._poll_counts.get(uid, 0) + 1
                    parent._poll_counts[uid] = count
                    if uid == "aaaaaaaaaaaaaaaaaaaaaaaa":
                        self.reply(
                            200,
                            {
                                "_id": {"$oid": uid},
                                "operation": "RunSync",
                                "status": "Complete",
                                "success": True,
                                "logs": [{"stage": "Sync Resources", "success": True}],
                            },
                        )
                        return
                    if uid == "bbbbbbbbbbbbbbbbbbbbbbbb":
                        complete = count > parent.deploy_polls_before_complete
                        self.reply(
                            200,
                            {
                                "_id": {"$oid": uid},
                                "operation": "DeployStack",
                                "status": "Complete" if complete else "InProgress",
                                "success": parent.deploy_success if complete else True,
                                "commit_hash": "deadbeef1234",
                                "logs": [
                                    {"stage": "Pre Deploy", "success": True},
                                    {"stage": "Deploy Stack", "success": parent.deploy_success if complete else True},
                                ],
                            },
                        )
                        return
                    self.reply(404, {"error": "unknown update"})
                    return

                self.reply(404, {"error": "not found"})

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class KomodoDeployPlaybookTest(unittest.TestCase):
    def _run_playbook(
        self,
        url: str,
        *,
        check_mode: bool = False,
        extra_vars: dict[str, object] | None = None,
        api_key: str = API_KEY,
        api_secret: str = API_SECRET,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "inventory.yml"
            inv.write_text(
                "all:\n  hosts:\n    docker-host:\n      ansible_connection: local\n",
                encoding="utf-8",
            )
            vars_payload: dict[str, object] = {
                "komodo_api_url": url,
                "komodo_api_validate_certs": False,
                "komodo_deploy_poll_delay": 0,
                "komodo_deploy_poll_retries": 5,
                "komodo_deploy_verify_compose": False,
            }
            if extra_vars:
                vars_payload.update(extra_vars)
            cmd = [
                "ansible-playbook",
                "-i",
                str(inv),
                str(ROOT / "ansible/playbooks/deploy-komodo-stack.yml"),
                "-e",
                json.dumps(vars_payload),
            ]
            if check_mode:
                cmd.append("--check")
            env = {
                **os.environ,
                "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"),
                "KOMODO_API_KEY": api_key,
                "KOMODO_API_SECRET": api_secret,
            }
            return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)

    def test_check_mode_only_runs_get_stack_preflight(self) -> None:
        stub = StubKomodo()
        self.addCleanup(stub.close)
        res = self._run_playbook(stub.url, check_mode=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(stub.requests, [("/read/GetStack", {"stack": "home-lab"})])
        self.assertNotIn(API_KEY, res.stdout + res.stderr)
        self.assertNotIn(API_SECRET, res.stdout + res.stderr)

    def test_deploy_stack_polls_until_complete_with_service_filter_and_sync(self) -> None:
        stub = StubKomodo(deploy_polls_before_complete=1)
        self.addCleanup(stub.close)
        res = self._run_playbook(
            stub.url,
            extra_vars={
                "komodo_deploy_services": "traefik, authentik-server",
                "komodo_deploy_run_sync": True,
            },
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            stub.requests,
            [
                ("/read/GetStack", {"stack": "home-lab"}),
                ("/execute/RunSync", {"sync": "home-lab-sync"}),
                ("/read/GetUpdate", {"id": "aaaaaaaaaaaaaaaaaaaaaaaa"}),
                ("/execute/DeployStack", {"stack": "home-lab", "services": ["traefik", "authentik-server"]}),
                ("/read/GetUpdate", {"id": "bbbbbbbbbbbbbbbbbbbbbbbb"}),
                ("/read/GetUpdate", {"id": "bbbbbbbbbbbbbbbbbbbbbbbb"}),
            ],
        )
        self.assertNotIn(API_KEY, res.stdout + res.stderr)
        self.assertNotIn(API_SECRET, res.stdout + res.stderr)

    def test_fails_closed_on_unsuccessful_terminal_update_without_leaking_secrets(self) -> None:
        stub = StubKomodo(deploy_success=False, deploy_polls_before_complete=0)
        self.addCleanup(stub.close)
        res = self._run_playbook(stub.url)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Deploy Stack", res.stdout + res.stderr)
        self.assertNotIn(API_KEY, res.stdout + res.stderr)
        self.assertNotIn(API_SECRET, res.stdout + res.stderr)

    def test_fails_closed_on_403_and_redirect(self) -> None:
        denied = StubKomodo(deny_execute=True)
        self.addCleanup(denied.close)
        res = self._run_playbook(denied.url)
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn(API_KEY, res.stdout + res.stderr)
        self.assertNotIn(API_SECRET, res.stdout + res.stderr)

        redir = StubKomodo(redirect=True)
        self.addCleanup(redir.close)
        res = self._run_playbook(redir.url)
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn(API_KEY, res.stdout + res.stderr)
        self.assertNotIn(API_SECRET, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
