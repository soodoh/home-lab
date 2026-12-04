#!/usr/bin/env python3
"""Exercise VPN hook ordering and qBittorrent API failures under host /bin/sh."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
HOOK = ROOT / "services/data/gluetun/qbittorrent_port.sh"

MOCK_WGET = """#!/bin/sh
for arg do
  case "$arg" in
    --body-data=*) printf '%s\\n' "${arg#--body-data=}" >>"$FIXTURE_DIR/posts" ;;
    http://*) url=$arg ;;
  esac
done
case "$url" in
  */app/version)
    test ! -f "$FIXTURE_DIR/unavailable" || exit 1
    if [ -f "$FIXTURE_DIR/startup-failures" ]; then
      remaining=$(cat "$FIXTURE_DIR/startup-failures")
      if [ "$remaining" -gt 0 ]; then
        printf '%s' "$((remaining - 1))" >"$FIXTURE_DIR/startup-failures"
        exit 1
      fi
    fi
    printf 'v5.2.3\\n' ;;
  */app/setPreferences)
    printf 'update\\n' >>"$FIXTURE_DIR/events"
    test ! -f "$FIXTURE_DIR/post-error" || exit 1 ;;
  */app/preferences)
    printf 'readback\\n' >>"$FIXTURE_DIR/events"
    test ! -f "$FIXTURE_DIR/read-error" || exit 1
    cat "$FIXTURE_DIR/preferences" ;;
  *) exit 2 ;;
esac
"""

MOCK_SLEEP = """#!/bin/sh
printf 'wait\\n' >>"$FIXTURE_DIR/waits"
"""


class GluetunHooks(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix="gluetun-hooks-test-")
        self.addCleanup(self.work.cleanup)
        root = Path(self.work.name)
        self.fixture = root / "fixture"
        self.bin_dir = root / "bin"
        self.fixture.mkdir(mode=0o700)
        self.bin_dir.mkdir(mode=0o700)
        self.port_file = root / "forwarded_port"
        self.port_file.write_text("49251\n", encoding="utf-8")
        (self.fixture / "preferences").write_text('{"listen_port":49251,"upnp":false}\n', encoding="utf-8")
        for name, body in (("wget", MOCK_WGET), ("sleep", MOCK_SLEEP)):
            tool = self.bin_dir / name
            tool.write_text(body, encoding="utf-8")
            tool.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{self.bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "FIXTURE_DIR": str(self.fixture),
            "GLUETUN_FORWARDED_PORT_FILE": str(self.port_file),
        }

    def hook(self, expected_success=True):
        result = subprocess.run(
            ["/bin/sh", str(HOOK)],
            env=self.env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(result.returncode == 0, expected_success, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def events(self):
        path = self.fixture / "events"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def test_port_update_and_readback_succeed(self):
        self.hook()
        self.assertEqual(self.events(), ["update", "readback"])
        self.assertIn('"listen_port": 49251', (self.fixture / "posts").read_text(encoding="utf-8"))

    def test_port_change_is_verified_on_each_hook(self):
        self.hook()
        self.port_file.write_text("54091", encoding="utf-8")
        (self.fixture / "preferences").write_text('{"listen_port":54091}', encoding="utf-8")
        self.hook()
        self.assertEqual(self.events(), ["update", "readback"] * 2)
        self.assertIn('"listen_port": 54091', (self.fixture / "posts").read_text(encoding="utf-8").splitlines()[-1])

    def test_wait_for_client_startup_then_verify(self):
        (self.fixture / "startup-failures").write_text("2", encoding="utf-8")
        self.hook()
        self.assertEqual(self.events(), ["update", "readback"])
        self.assertEqual((self.fixture / "waits").read_text(encoding="utf-8").splitlines(), ["wait", "wait"])

    def test_preferences_are_not_logged_on_failed_verification(self):
        (self.fixture / "preferences").write_text(
            '{"listen_port":6881,"private":"synthetic-secret"}', encoding="utf-8"
        )
        output = self.hook(expected_success=False)
        self.assertNotIn("synthetic-secret", output)

    def test_api_write_failure_fails_hook(self):
        (self.fixture / "post-error").touch()
        self.hook(expected_success=False)
        self.assertEqual(self.events(), ["update"])

    def test_api_read_failure_fails_hook(self):
        (self.fixture / "read-error").touch()
        self.hook(expected_success=False)
        self.assertEqual(self.events(), ["update", "readback"])

    def test_ignored_api_update_fails_hook(self):
        (self.fixture / "preferences").write_text('{"listen_port":6881}', encoding="utf-8")
        output = self.hook(expected_success=False)
        self.assertNotIn("Successfully", output)

    def test_readback_requires_exact_numeric_port(self):
        for response in ('{"listen_port":492510}', '{"listen_port":"49251"}', "{}"):
            with self.subTest(response=response):
                (self.fixture / "preferences").write_text(response, encoding="utf-8")
                self.hook(expected_success=False)

    def test_readback_accepts_json_whitespace(self):
        (self.fixture / "preferences").write_text('{ "listen_port" : 49251 , "upnp" : false }', encoding="utf-8")
        self.hook()
        self.assertEqual(self.events(), ["update", "readback"])

    def test_missing_or_invalid_forwarded_port_fails_before_api_call(self):
        for port in ("", "0", "65536", "0123", "bad", "123,456", "123;false"):
            with self.subTest(port=port):
                self.port_file.write_text(port, encoding="utf-8")
                self.hook(expected_success=False)
        self.assertEqual(self.events(), [])
        self.port_file.unlink()
        self.hook(expected_success=False)

    def test_startup_wait_is_bounded(self):
        (self.fixture / "unavailable").touch()
        self.hook(expected_success=False)
        self.assertEqual(self.events(), [])
        self.assertEqual(len((self.fixture / "waits").read_text(encoding="utf-8").splitlines()), 59)


if __name__ == "__main__":
    unittest.main()
