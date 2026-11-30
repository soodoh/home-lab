#!/usr/bin/env python3
"""Behavior checks for protected provider-session preflight."""

from __future__ import annotations

import http.client
import importlib.util
import io
import json
import os
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest import mock

PREFLIGHT_PATH = Path(__file__).with_name("provider-preflight")
spec = importlib.util.spec_from_loader(
    "provider_preflight", SourceFileLoader("provider_preflight", str(PREFLIGHT_PATH))
)
assert spec and spec.loader
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


class ProviderPreflightTest(unittest.TestCase):
    def test_requires_fresh_owned_mode_0700_directory_outside_git(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            path.chmod(0o700)
            preflight.require_private_session(path)
            path.chmod(0o755)
            with self.assertRaises(ValueError):
                preflight.require_private_session(path)
            path.chmod(0o700)
            link = path / "symlink"
            link.symlink_to(path, target_is_directory=True)
            with self.assertRaises(ValueError):
                preflight.require_private_session(link)
            os.utime(path, (0, 0))
            with self.assertRaises(ValueError):
                preflight.require_private_session(path)

    def test_omada_enforces_fresh_session_and_mode_0600_export(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            session = Path(root) / "session"
            session.mkdir(mode=0o700)
            omada_env = {
                "TF_VAR_omada_enable_management": "true",
                "OMADA_URL": "https://omada.ts.diloreto.com",
                "OMADA_USERNAME": "viewer",
                "OMADA_PASSWORD": "secret",
                "TF_VAR_omada_export_path": str(session / "omada.json"),
            }
            os.utime(session, (0, 0))
            with self.assertRaises(ValueError):
                preflight.prepare_omada(
                    omada_env,
                    exporter=lambda *_args: {"reservations": [], "port_forwards": [], "wireless_networks": []},
                )
            os.utime(session, None)
            omada_msg = preflight.prepare_omada(
                omada_env,
                exporter=lambda *_args: {"reservations": [1], "port_forwards": [], "wireless_networks": []},
            )
            self.assertEqual(omada_msg, "omada_export=created reservations=1 port_forwards=0 wireless_networks=0")
            self.assertEqual((session / "omada.json").stat().st_mode & 0o777, 0o600)

    def test_credentials_partial_write_cleans_up_and_main_handles_http_error(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            session = Path(root) / "session"
            session.mkdir(mode=0o700)
            env = {
                "HOME_LAB_PROVIDER_SESSION_DIR": str(session),
                "AUTHENTIK_PLAN_TOKEN": "plan-a",
                "AUTHENTIK_APPLY_TOKEN": "apply-a",
                "TAILSCALE_PLAN_ID": "plan-id",
                "TAILSCALE_PLAN_SECRET": "plan-sec",
                "TAILSCALE_APPLY_ID": "apply-id",
                "TAILSCALE_APPLY_SECRET": "apply-sec",
                "OMADA_PLAN_USERNAME": "plan-user",
                "OMADA_PLAN_PASSWORD": "plan-pass",
                "OMADA_APPLY_USERNAME": "apply-user",
                "OMADA_APPLY_PASSWORD": "apply-pass",
            }
            real_write = preflight.write_private_json_exclusive
            calls = []

            def fail_second(target, payload):
                calls.append(target)
                if len(calls) == 2:
                    raise OSError("simulated write failure")
                real_write(target, payload)

            with (
                mock.patch.object(preflight, "write_private_json_exclusive", side_effect=fail_second),
                self.assertRaises(OSError),
            ):
                preflight.prepare_credentials(env)
            self.assertEqual(list(session.iterdir()), [])

        stderr = io.StringIO()
        with mock.patch.object(
            preflight, "prepare_omada", side_effect=http.client.RemoteDisconnected("closed")
        ), mock.patch("sys.stderr", stderr):
            rc = preflight.main(["omada"])
        self.assertEqual(rc, 1)
        self.assertIn("provider_preflight=omada status=refused", stderr.getvalue())

        decode_stderr = io.StringIO()
        with mock.patch.object(
            preflight,
            "prepare_authentik",
            side_effect=json.JSONDecodeError("bad secret payload", "doc", 0),
        ), mock.patch("sys.stderr", decode_stderr):
            rc = preflight.main(["authentik"])
        self.assertEqual(rc, 1)
        self.assertEqual(decode_stderr.getvalue().strip(), "provider_preflight=authentik status=refused")
        self.assertNotIn("bad secret payload", decode_stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
