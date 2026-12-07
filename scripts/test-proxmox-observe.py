#!/usr/bin/env python3
"""Behavior tests for the read-only Proxmox cluster firewall observation."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sops_test_helpers import run_local_playbook  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "infrastructure/policy/proxmox-firewall.json").read_text(encoding="utf-8"))


def live_rules(policy_rules: list[dict]) -> list[dict]:
    """The PVE API's rule shape: positioned, lower-case type, string ports."""
    return [
        {"pos": pos, "type": rule["direction"].lower(), "action": rule["action"], "proto": rule["protocol"],
         "dport": str(rule["destination_port"]), "source": rule["source"], "enable": 1, "log": rule["log"],
         "digest": "fixture"}
        for pos, rule in enumerate(policy_rules)
    ]


class ProxmoxFirewallObservationTest(unittest.TestCase):
    def observe(self, options: dict, rules: list[dict]):
        with tempfile.TemporaryDirectory(prefix="proxmox-observe-test-") as raw:
            work = Path(raw)
            cluster_fw = work / "cluster.fw"
            cluster_fw.write_text(
                "[OPTIONS]\n\n" + "".join(f"{key}: {value}\n" for key, value in options.items())
                + "\n[RULES]\n\nIN ACCEPT -source 192.0.2.0/24 -p tcp -dport 1 -log nolog\n",
                encoding="utf-8",
            )
            (work / "rules.json").write_text(json.dumps(rules), encoding="utf-8")
            pvesh = work / "pvesh"
            pvesh.write_text(
                f"#!{sys.executable}\nimport sys\nfrom pathlib import Path\n"
                f"assert sys.argv[1:3] == ['get', '/cluster/firewall/rules'], sys.argv\n"
                f"print(Path({str(work)!r}, 'rules.json').read_text())\n",
                encoding="utf-8",
            )
            pvesh.chmod(0o755)
            play = work / "play.yml"
            play.write_text(yaml.safe_dump([{
                "hosts": "localhost", "gather_facts": False,
                "vars": {"ansible_python_interpreter": shutil.which("python3"), "home_lab_controller_root": str(ROOT),
                         "proxmox_observe_pvesh_bin": str(pvesh),
                         "proxmox_observe_firewall_config": str(cluster_fw)},
                "tasks": [{"ansible.builtin.include_role": {"name": "proxmox_observe", "tasks_from": "firewall"}}],
            }]), encoding="utf-8")
            return run_local_playbook(ROOT, work, play)

    def test_accepts_reviewed_policy_with_omitted_default_forward_policy(self) -> None:
        result = self.observe({"enable": 1, "policy_in": "DROP", "policy_out": "ACCEPT"}, live_rules(POLICY["rules"]))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_refuses_a_changed_forward_policy(self) -> None:
        options = {"enable": 1, "policy_in": "DROP", "policy_out": "ACCEPT", "policy_forward": "DROP"}
        result = self.observe(options, live_rules(POLICY["rules"]))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from infrastructure/policy/proxmox-firewall.json", result.stdout)

    def test_refuses_a_disabled_firewall_or_reordered_rules(self) -> None:
        disabled = self.observe({"enable": 0, "policy_in": "DROP", "policy_out": "ACCEPT"}, live_rules(POLICY["rules"]))
        self.assertNotEqual(disabled.returncode, 0)
        self.assertIn("differs from infrastructure/policy/proxmox-firewall.json", disabled.stdout)
        reordered = self.observe({"enable": 1, "policy_in": "DROP", "policy_out": "ACCEPT"},
                                 live_rules(list(reversed(POLICY["rules"]))))
        self.assertNotEqual(reordered.returncode, 0)
        self.assertIn("differs from infrastructure/policy/proxmox-firewall.json", reordered.stdout)


if __name__ == "__main__":
    unittest.main()
