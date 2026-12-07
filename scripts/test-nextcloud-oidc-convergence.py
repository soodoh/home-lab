#!/usr/bin/env python3
"""Exercise the nextcloud_oidc Ansible role against a stateful fake docker/occ shim."""

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

import yaml

from sops_test_helpers import run_local_playbook

ROOT = Path(__file__).resolve().parents[1]

FAKE_DOCKER = r"""#!/usr/bin/env python3
import hashlib
import json
import os
import sys
from pathlib import Path

state_path = Path(os.environ["FAKE_NC_STATE"])
secret_path = Path(os.environ["FAKE_NC_CONTAINER_SECRET"])
state = json.loads(state_path.read_text())

def save():
    state_path.write_text(json.dumps(state))

argv = sys.argv[1:]
if argv[:4] != ["exec", "-u", "www-data", "nextcloud"]:
    sys.stderr.write(f"unexpected docker argv: {argv}\n")
    sys.exit(99)

cmd = argv[4:]
if cmd[0] == "curl":
    state["calls"].append(["curl", cmd[-1]])
    save()
    sys.exit(0 if state.get("discovery_ok", True) else 22)

if cmd[0] == "php" and cmd[1] == "-r":
    code = cmd[2]
    args = cmd[4:] if len(cmd) > 3 and cmd[3] == "--" else cmd[3:]
    if "hash_file" in code:
        if not secret_path.exists():
            sys.exit(2)
        sys.stdout.write(hashlib.sha256(secret_path.read_bytes()).hexdigest())
        sys.exit(0)
    if "user_oidc_providers" in code:
        ident = args[0]
        provider = state["providers"].get(ident)
        if not provider or not secret_path.exists():
            sys.exit(1)
        desired = secret_path.read_text().strip()
        sys.exit(0 if provider.get("_secret") == desired else 1)
    sys.stderr.write(f"unexpected php -r code: {code}\n")
    sys.exit(98)

if cmd[:2] == ["php", "/var/www/html/occ"]:
    occ = cmd[2:]
    state["calls"].append(["occ", *occ])
    if occ == ["app:list", "--output=json"]:
        save()
        print(json.dumps(state["apps"]))
        sys.exit(0)
    if occ == ["app:install", "user_oidc"]:
        state["apps"]["enabled"]["user_oidc"] = "8.13.0"
        save()
        sys.exit(0)
    if occ == ["app:enable", "user_oidc"]:
        state["apps"]["disabled"].pop("user_oidc", None)
        state["apps"]["enabled"]["user_oidc"] = "8.13.0"
        save()
        sys.exit(0)
    if occ == ["config:system:get", "user_oidc", "--output=json"]:
        save()
        if "user_oidc" not in state["system_config"]:
            sys.exit(1)
        print(json.dumps(state["system_config"]["user_oidc"]))
        sys.exit(0)
    if occ[:3] in (
        ["config:system:set", "user_oidc", "auto_provision"],
        ["config:system:set", "user_oidc", "soft_auto_provision"],
    ):
        key = occ[2]
        val = next(a.split("=", 1)[1] for a in occ if a.startswith("--value="))
        state["system_config"].setdefault("user_oidc", {})[key] = (val == "true")
        save()
        sys.exit(0)
    if occ == ["config:app:get", "user_oidc", "allow_multiple_user_backends"]:
        save()
        if "allow_multiple_user_backends" not in state["app_config"]:
            sys.exit(1)
        print(state["app_config"]["allow_multiple_user_backends"])
        sys.exit(0)
    if occ[:2] == ["config:app:set", "--type=string"] and occ[-2:] == ["user_oidc", "allow_multiple_user_backends"]:
        val = next(a.split("=", 1)[1] for a in occ if a.startswith("--value="))
        state["app_config"]["allow_multiple_user_backends"] = val
        save()
        sys.exit(0)
    if occ[0] == "user_oidc:provider":
        ident = occ[1]
        opts = occ[2:]
        if opts == ["--output=json"]:
            save()
            provider = state["providers"].get(ident)
            if not provider:
                sys.exit(255)
            out = {k: v for k, v in provider.items() if not k.startswith("_")}
            print(json.dumps(out))
            sys.exit(0)
        parsed = {}
        for o in opts:
            if o.startswith("--") and "=" in o:
                k, v = o[2:].split("=", 1)
                parsed[k] = v
        # Mirror upstream UpsertProvider.php: --clientsecret-file alone does not trigger update
        if set(parsed.keys()) <= {"clientsecret-file"}:
            sys.stderr.write("clientsecret-file passed without update option\n")
            sys.exit(97)
        secret_val = secret_path.read_text().strip()
        state["providers"][ident] = {
            "id": 1,
            "identifier": ident,
            "clientId": parsed["clientid"],
            "discoveryEndpoint": parsed["discoveryuri"],
            "endSessionEndpoint": "",
            "postLogoutUri": parsed["postlogouturi"],
            "scope": parsed["scope"],
            "settings": {
                "uniqueUid": parsed["unique-uid"] == "1",
                "groupProvisioning": parsed["group-provisioning"] == "1",
                "mappingUid": parsed["mapping-uid"],
                "mappingDisplayName": parsed["mapping-display-name"],
                "mappingEmail": parsed["mapping-email"],
                "mappingGroups": parsed["mapping-groups"],
                "groupWhitelistRegex": parsed["group-whitelist-regex"],
                "restrictLoginToGroups": parsed["group-restrict-login-to-whitelist"] == "1",
            },
            "_secret": secret_val,
        }
        save()
        sys.exit(0)

sys.stderr.write(f"unhandled docker command: {argv}\n")
sys.exit(96)
"""


class NextcloudOidcConvergenceTests(unittest.TestCase):
    def setUp(self) -> None:
        workspace = tempfile.TemporaryDirectory(prefix="nextcloud-oidc-test-")
        self.addCleanup(workspace.cleanup)
        self.work = Path(workspace.name)
        self.fake_docker = self.work / "docker"
        self.fake_docker.write_text(FAKE_DOCKER)
        self.fake_docker.chmod(self.fake_docker.stat().st_mode | stat.S_IXUSR)
        self.host_secret = self.work / "host-secret"
        self.container_secret = self.work / "container-secret"
        self.state_file = self.work / "state.json"

    def _write_state(self, state: dict) -> None:
        self.state_file.write_text(json.dumps(state))

    def _read_state(self) -> dict:
        return json.loads(self.state_file.read_text())

    def _run_role(self, *, extra_vars: dict | None = None, extra_args: list[str] | None = None):
        playbook = [{
            "name": "Test nextcloud_oidc role",
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {
                "ansible_become": False,
                "ansible_python_interpreter": shutil.which("python3"),
                "nextcloud_oidc_docker_bin": str(self.fake_docker),
                "nextcloud_oidc_host_secret_file": str(self.host_secret),
                "nextcloud_oidc_container_secret_file": str(self.container_secret),
                "mutation_admission_admitted": True,
                **(extra_vars or {}),
            },
            "tasks": [
                {"ansible.builtin.include_role": {"name": "nextcloud_oidc"}},
            ],
        }]
        play_path = self.work / "play.yml"
        play_path.write_text(yaml.safe_dump(playbook, sort_keys=False))
        prev_env = {
            k: os.environ.get(k)
            for k in ("FAKE_NC_STATE", "FAKE_NC_CONTAINER_SECRET")
        }
        os.environ["FAKE_NC_STATE"] = str(self.state_file)
        os.environ["FAKE_NC_CONTAINER_SECRET"] = str(self.container_secret)
        try:
            return run_local_playbook(ROOT, self.work, play_path, extra_args=extra_args)
        finally:
            for k, v in prev_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_initial_convergence_idempotency_and_secret_rotation(self) -> None:
        initial_secret = "a" * 64
        self.host_secret.write_text(initial_secret)
        self.container_secret.write_text(initial_secret)
        self._write_state({
            "apps": {"enabled": {"twofactor_totp": "16.0.0"}, "disabled": {}},
            "system_config": {},
            "app_config": {},
            "providers": {},
            "calls": [],
        })

        # 1. Initial install and convergence
        first = self._run_role()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertNotIn(initial_secret, first.stdout + first.stderr)
        state = self._read_state()
        self.assertIn("user_oidc", state["apps"]["enabled"])
        self.assertEqual(state["system_config"]["user_oidc"], {"auto_provision": True, "soft_auto_provision": False})
        self.assertEqual(state["app_config"]["allow_multiple_user_backends"], "0")
        provider = state["providers"]["authentik"]
        defaults = yaml.safe_load((ROOT / "ansible/roles/nextcloud_oidc/defaults/main.yml").read_text())
        discovery = defaults["nextcloud_oidc_discovery_uri"]
        self.assertEqual(provider["identifier"], "authentik")
        self.assertEqual(provider["clientId"], defaults["nextcloud_oidc_client_id"])
        self.assertEqual(provider["discoveryEndpoint"], discovery)
        self.assertEqual(provider["postLogoutUri"], defaults["nextcloud_oidc_post_logout_uri"])
        self.assertIn(["curl", discovery], state["calls"])
        self.assertEqual(provider["_secret"], initial_secret)
        self.assertFalse(provider["settings"]["uniqueUid"])
        self.assertFalse(provider["settings"]["groupProvisioning"])
        self.assertEqual(provider["settings"]["groupWhitelistRegex"], "/^Nextcloud Users$/")
        self.assertTrue(provider["settings"]["restrictLoginToGroups"])

        # 2. Second run is completely idempotent (changed=0)
        second = self._run_role()
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("changed=0", second.stdout)

        # 3. Stale container secret inode (host updated, container not recreated) is refused
        rotated_secret = "b" * 64
        self.host_secret.write_text(rotated_secret)
        stale = self._run_role()
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("recreate the Nextcloud", stale.stdout + stale.stderr)

        # 4. After container recreation updates mounted secret, role detects drift and rotates secret
        self.container_secret.write_text(rotated_secret)
        rotated = self._run_role()
        self.assertEqual(rotated.returncode, 0, rotated.stdout + rotated.stderr)
        self.assertIn("changed=1", rotated.stdout)
        self.assertNotIn(rotated_secret, rotated.stdout + rotated.stderr)
        self.assertEqual(self._read_state()["providers"]["authentik"]["_secret"], rotated_secret)

    def test_refuses_enabled_registration_app(self) -> None:
        secret = "c" * 64
        self.host_secret.write_text(secret)
        self.container_secret.write_text(secret)
        self._write_state({
            "apps": {"enabled": {"registration": "2.0.0"}, "disabled": {}},
            "system_config": {},
            "app_config": {},
            "providers": {},
            "calls": [],
        })
        result = self._run_role()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("registration app", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
