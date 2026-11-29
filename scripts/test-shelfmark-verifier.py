#!/usr/bin/env python3
"""Direct unit tests for the extracted Shelfmark settings verifier."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_PATH = REPO_ROOT / "ansible" / "roles" / "shelfmark" / "files" / "verify-shelfmark-settings.py"
SPEC = importlib.util.spec_from_file_location("verify_shelfmark_settings", VERIFIER_PATH)
assert SPEC and SPEC.loader
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


class FakeConfig:
    def __init__(self, values, *, env_keys=(), user_overrides=None):
        self.values = values
        self.env_keys = set(env_keys)
        self.user_overrides = user_overrides or {}

    def get(self, key, user_id=None):
        if user_id is not None and key in self.user_overrides.get(user_id, {}):
            return self.user_overrides[user_id][key]
        return self.values.get(key)

    def is_from_env(self, key):
        return key in self.env_keys


class ShelfmarkVerifierTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="shelfmark-verifier-test-")
        self.addCleanup(self.tmp.cleanup)
        self.config_root = Path(self.tmp.name)
        (self.config_root / "plugins").mkdir()
        self.expected = {
            "downloads": {"DESTINATION": "/book-dock", "HARDLINK_TORRENTS": False},
            "prowlarr_clients": {"QBITTORRENT_CATEGORY": "shelfmark"},
        }
        self.documents = {
            "downloads": {"DESTINATION": "/book-dock", "HARDLINK_TORRENTS": False},
            "prowlarr_clients": {"QBITTORRENT_CATEGORY": "shelfmark"},
        }
        for tab, values in self.documents.items():
            (self.config_root / "plugins" / f"{tab}.json").write_text(json.dumps(values))
        with sqlite3.connect(self.config_root / "users.db") as conn:
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)")
            conn.execute("INSERT INTO users (id) VALUES (7)")
        self.flat = {k: v for fields in self.expected.values() for k, v in fields.items()}

    def test_persisted_mode_verifies_and_rejects_env_shadowing_or_user_overrides(self):
        ok_tests = (lambda: {"success": True},)
        env = {}
        VERIFIER.verify_settings(
            {"persisted": True, "documents": self.documents, "expected": self.expected},
            config_root=self.config_root,
            runtime_loader=lambda: (FakeConfig(self.flat), ok_tests),
            env=env,
        )
        self.assertIn("CONFIG_DIR", env)

        with self.assertRaisesRegex(ValueError, "environment shadows"):
            VERIFIER.verify_settings(
                {"persisted": True, "documents": self.documents, "expected": self.expected},
                config_root=self.config_root,
                runtime_loader=lambda: (FakeConfig(self.flat, env_keys={"DESTINATION"}), ok_tests),
                env={},
            )

        with self.assertRaisesRegex(ValueError, "user override shadows"):
            VERIFIER.verify_settings(
                {"persisted": True, "documents": self.documents, "expected": self.expected},
                config_root=self.config_root,
                runtime_loader=lambda: (
                    FakeConfig(self.flat, user_overrides={7: {"DESTINATION": "/other"}}),
                    ok_tests,
                ),
                env={},
            )

    def test_desired_mode_strips_stale_env_and_rejects_failed_connection_test(self):
        env = {"INGEST_DIR": "/stale", "DESTINATION": "/stale", "KEEP": "1"}
        VERIFIER.verify_settings(
            {"persisted": False, "documents": self.documents, "expected": self.expected},
            config_root=self.config_root,
            runtime_loader=lambda: (FakeConfig(self.flat), (lambda: {"success": True},)),
            env=env,
        )
        self.assertNotIn("INGEST_DIR", env)
        self.assertNotIn("DESTINATION", env)
        self.assertEqual(env["KEEP"], "1")

        with self.assertRaisesRegex(ValueError, "native connection test failed"):
            VERIFIER.verify_settings(
                {"persisted": False, "documents": self.documents, "expected": self.expected},
                config_root=self.config_root,
                runtime_loader=lambda: (FakeConfig(self.flat), (lambda: {"success": False},)),
                env={},
            )


if __name__ == "__main__":
    unittest.main()
