#!/usr/bin/env python3
"""Exercise strict and routine Backup admission using disposable evidence."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "ansible/roles/borgmatic_backup/files/backup-admission.py"
EVALUATE = runpy.run_path(str(CHECKER))["evaluate"]
NOW = int(time.time())


def script(path, contents):
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o700)


class Evidence:
    def __init__(self, work):
        self.listing = work / "listing.json"
        self.mirror = work / "last-sync.json"
        borgmatic = work / "borgmatic"
        config = work / "borgmatic.yml"
        script(borgmatic, f"""#!{sys.executable}
from pathlib import Path
import os, sys
assert sys.argv[1:] == ['--config', {str(config)!r}, 'list', '--last', '1', '--json']
assert os.environ['TZ'] == 'UTC'
sys.stderr.write('synthetic private diagnostic\\n')
print(Path({str(self.listing)!r}).read_text())
""")
        self.policy = work / "policy.json"
        self.inputs = {
            "borgmatic": str(borgmatic), "config": str(config), "cache": str(work / "cache"),
            "games": str(work / "games"), "nfs": str(work / "nfs"), "proton": str(self.mirror),
            "strict_max": 24, "routine_max": 48, "proton_max": 48,
        }
        self.policy.write_text(json.dumps(self.inputs))
        self.set_ages()

    def archives(self, games, nfs):
        entries = []
        for key, age in (("games", games), ("nfs", nfs)):
            archives = [] if age is None else [{
                ("time" if key == "games" else "start"): datetime.fromtimestamp(NOW - age * 3600, timezone.utc).isoformat(),
            }]
            entries.append({"repository": {"location": self.inputs[key]}, "archives": archives})
        return entries

    def set_ages(self, games=3, nfs=3, proton=36):
        self.listing.write_text(json.dumps(self.archives(games, nfs)))
        self.mirror.unlink(missing_ok=True)
        if proton is not None:
            self.mirror.touch()
            stamp = NOW - proton * 3600
            os.utime(self.mirror, (stamp, stamp))

    def observe(self, admission="routine", require_proton=True):
        return EVALUATE(self.inputs, admission, require_proton, now=NOW)

    def request(self, request=b"GET /admit HTTP/1.0\r\nHost: localhost\r\n\r\n"):
        return subprocess.run(
            [sys.executable, CHECKER, "serve", self.policy],
            input=request, capture_output=True, check=True, timeout=5,
        )


class BackupAdmissionTest(unittest.TestCase):
    def test_interactive_and_scheduled_policy(self):
        with tempfile.TemporaryDirectory() as raw:
            evidence = Evidence(Path(raw))
            for ages, strict, routine in (({}, True, True), ({"games": 30}, False, True), ({"nfs": 30}, True, True)):
                with self.subTest(ages=ages):
                    evidence.set_ages(**ages)
                    self.assertEqual(evidence.observe("strict")[0], strict)
                    self.assertEqual(evidence.observe("routine")[0], routine)
                    self.assertTrue(evidence.request().stdout.endswith(b"\r\n\r\nADMITTED"))
                    strict_request = b"GET /admit/strict HTTP/1.0\r\nHost: localhost\r\n\r\n"
                    self.assertTrue(evidence.request(strict_request).stdout.endswith(
                        b"\r\n\r\nADMITTED" if strict else b"\r\n\r\nREFUSED"))
            for artifact in ("games", "nfs", "proton"):
                for age, status in ((49, "stale"), (None, "missing"), (-1, "future")):
                    with self.subTest(artifact=artifact, status=status):
                        evidence.set_ages(**{artifact: age})
                        for admission in ("routine", "strict"):
                            allowed, summary = evidence.observe(admission)
                            self.assertFalse(allowed)
                            self.assertEqual(summary[artifact]["status"], status)
                        response = evidence.request()
                        self.assertTrue(response.stdout.endswith(b"\r\n\r\nREFUSED"))
                        self.assertEqual(response.stderr, b"")
                        self.assertEqual(evidence.observe(require_proton=False)[0], artifact == "proton")

    def test_exact_rounded_thresholds_and_clock_skew(self):
        with tempfile.TemporaryDirectory() as raw:
            evidence = Evidence(Path(raw))
            evidence.set_ages(games=24, nfs=48, proton=48)
            self.assertTrue(evidence.observe("strict")[0])
            evidence.set_ages(games=48, nfs=48, proton=48)
            self.assertTrue(evidence.observe()[0])
            for artifact in ("games", "nfs", "proton"):
                with self.subTest(artifact=artifact):
                    for age, expected in ((48.004, True), (48.006, False), (-0.5, True), (-0.504, True), (-0.506, False)):
                        evidence.set_ages(**{artifact: age})
                        self.assertEqual(evidence.observe()[0], expected, age)

    def test_invalid_and_unavailable_evidence_or_request(self):
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            evidence = Evidence(work)
            entries = evidence.archives(3, 3)
            for malformed in (
                b"not json", b"{}", json.dumps(entries + [entries[0]]).encode(),
                json.dumps([entries[0], {**entries[1], "repository": {"location": "unexpected"}}]).encode(),
                json.dumps([entries[0], {**entries[1], "archives": [{"start": "invalid archive timestamp"}]}]).encode(),
            ):
                evidence.listing.write_bytes(malformed)
                self.assertFalse(evidence.observe()[0])
                response = evidence.request()
                self.assertTrue(response.stdout.endswith(b"\r\n\r\nREFUSED"))
                self.assertEqual(response.stderr, b"")
            evidence.set_ages()
            evidence.mirror.unlink()
            target = work / "not-a-stamp"
            target.touch()
            evidence.mirror.symlink_to(target)
            self.assertEqual(evidence.observe()[1]["proton"]["status"], "invalid")
            evidence.set_ages()
            self.assertTrue(evidence.request(b"GET /admit?without-proton HTTP/1.0\r\n\r\n").stdout.endswith(b"REFUSED"))
            Path(evidence.inputs["borgmatic"]).unlink()
            self.assertEqual(evidence.observe()[1]["games"]["status"], "unavailable")
            self.assertTrue(evidence.request().stdout.endswith(b"REFUSED"))



if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
