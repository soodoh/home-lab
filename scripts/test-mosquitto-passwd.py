#!/usr/bin/env python3
"""Unit tests for Mosquitto 2.x PBKDF2-SHA512 passwd rendering."""

import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent / "render-mosquitto-passwd.py"
SPEC = importlib.util.spec_from_file_location("render_mosquitto_passwd", MODULE_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class MosquittoPasswdTests(unittest.TestCase):
    def test_create_idempotent_rotate_and_prune(self) -> None:
        changed, content = MOD.render("", {"frigate": "first-secret-password"})
        self.assertTrue(changed)
        self.assertTrue(content.startswith("frigate:$7$101$"))

        changed2, content2 = MOD.render(content, {"frigate": "first-secret-password"})
        self.assertFalse(changed2)
        self.assertEqual(content2, content)

        changed3, content3 = MOD.render(content, {"frigate": "rotated-secret-password"})
        self.assertTrue(changed3)
        self.assertNotEqual(content3, content)
        _, encoded = content3.strip().split(":", 1)
        self.assertTrue(MOD.verify_mosquitto_hash(encoded, "rotated-secret-password"))
        self.assertFalse(MOD.verify_mosquitto_hash(encoded, "first-secret-password"))

        changed4, content4 = MOD.render(
            content3 + "stale:$7$101$AAAAAAAAAAAA$BBBBBBBB\n",
            {"frigate": "rotated-secret-password"},
        )
        self.assertTrue(changed4)
        self.assertEqual(content4, content3)

    def test_refuses_invalid_usernames_and_passwords(self) -> None:
        with self.assertRaises(ValueError):
            MOD.render("", {"bad:user": "secret"})
        with self.assertRaises(ValueError):
            MOD.render("", {"frigate": ""})
        with self.assertRaises(ValueError):
            MOD.render("", {"frigate": "multi\nline"})
        with self.assertRaises(ValueError):
            MOD.render("", {})


if __name__ == "__main__":
    unittest.main()
