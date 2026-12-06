#!/usr/bin/env python3
"""Exercise the nextcloud_oidc Ansible role against a stateful fake docker/occ shim."""

import fcntl
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from sops_test_helpers import run_local_playbook

ROOT = Path(__file__).resolve().parents[1]
AUTHENTIK_DESIRED = Path("infrastructure/tofu/authentik/desired.json")
PUBLICATION = ROOT / 'ansible/roles/komodo/files/managed-publication.py'
REVISION = 'a' * 40
NEXT = 'b' * 40
MOUNT = '/run/secrets/nextcloud_oidc_client_secret'
DISCOVERY = 'https://auth.diloreto.com/application/o/nextcloud/.well-known/openid-configuration'

PUBLICATION_FIXTURE = '''#!{python}
import importlib.util
import json
import os
from pathlib import Path
import sys

work = Path(__file__).parent
sys.path.insert(0, {matcher_path!r})
spec = importlib.util.spec_from_file_location('publication', {publication_path!r})
pub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pub)
pub.STATE = work / 'publication'
pub.LOCK = work / 'host.lock'
pub.OWNER = os.getuid()
protected = pub.protected
pub.protected = lambda path, mode, *, directory=False, group=os.getgid(): (
    protected(path, mode, directory=directory, group=group))
pub.LIVE = work / 'live'
pub.DOCKER = [str(work / 'docker')]
pub.ENV = dict(os.environ)
if os.environ.get('FAKE_NC_STALL'):
    pub.NEXTCLOUD_SECONDS = 2
pub.observe = lambda source: [('web-fixture', 'nextcloud', str(source), None, 123, True, None, [])]
pub.bind_matches = lambda item, host, mount: (
    mount == pub.NEXTCLOUD_MOUNT and host.read_bytes() == (work / 'container-secret').read_bytes())
result = pub.main()
if sys.argv[-2:] == ['app:list', '--output=json'] and json.loads((work / 'state.json').read_text()).get('pending_after_read'):
    (pub.STATE / 'ready.json').touch()
sys.exit(result)
'''

FAKE_DOCKER = r"""#!/usr/bin/env python3
import fcntl
import json
import os
import sys
import time
from pathlib import Path

state_path = Path(os.environ["FAKE_NC_STATE"])
secret_path = Path(os.environ["FAKE_NC_CONTAINER_SECRET"])
state = json.loads(state_path.read_text())

def mounted_path(path):
    return secret_path if path == "/run/secrets/nextcloud_oidc_client_secret" else Path(path)
with (state_path.parent / 'host.lock').open('rb') as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        sys.exit(95)

def save():
    state_path.write_text(json.dumps(state))

argv = sys.argv[1:]
if argv[:4] != ["exec", "-u", "www-data", "web-fixture"]:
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
    if "user_oidc_providers" in code:
        ident = args[0]
        provider = state["providers"].get(ident)
        path = mounted_path(args[1])
        if not provider or not path.exists():
            sys.exit(1)
        desired = path.read_text().strip()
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
        if os.environ.get("FAKE_NC_STALL"):
            time.sleep(4)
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
        secret_val = mounted_path(parsed['clientsecret-file']).read_text().strip()
        state["providers"][ident] = {
            "id": state["providers"].get(ident, {}).get("id", len(state["providers"]) + 1),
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
        self.guard = self.work / 'managed-publication.py'
        self.guard.write_text(PUBLICATION_FIXTURE.format(python=sys.executable, matcher_path=str(ROOT / 'scripts/controller'),
                                                         publication_path=str(PUBLICATION)))
        self.guard.chmod(0o700)
        (self.work / 'host.lock').touch(mode=0o600)
        self.publication = self.work / 'publication'
        self.publication.mkdir(mode=0o700)
        self.published = self.publication / 'current'
        self.published.mkdir(mode=0o700)
        self.host_secret = self.work / 'live/credentials/nextcloud-oidc-client-secret'
        self.host_secret.parent.mkdir(parents=True)
        self.host_secret.touch(mode=0o600)
        self.container_secret = self.work / "container-secret"
        self.state_file = self.work / "state.json"
        self.source = self.work / "source"
        self.desired_file = self.source / AUTHENTIK_DESIRED
        self.desired_file.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / AUTHENTIK_DESIRED, self.desired_file)
        (self.published / AUTHENTIK_DESIRED).parent.mkdir(parents=True)
        self.publish()

    def publish(self, revision=REVISION):
        shutil.copyfile(self.desired_file, self.published / AUTHENTIK_DESIRED)
        (self.publication / 'active.json').write_text(json.dumps({
            'format': 1, 'revision': revision,
            'files': {self.host_secret.name: [0o600, os.getgid()]},
        }))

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
                "home_lab_controller_root": str(self.source),
                "nextcloud_oidc_publication_command": str(self.guard),
                "nextcloud_oidc_publication_revision": REVISION,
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
        discovery = "https://auth.diloreto.com/application/o/nextcloud/.well-known/openid-configuration"
        self.assertEqual(provider["identifier"], "authentik")
        self.assertEqual(provider["clientId"], "nextcloud")
        self.assertEqual(provider["discoveryEndpoint"], discovery)
        self.assertEqual(provider["postLogoutUri"], "https://nextcloud.diloreto.com")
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
        self.assertIn('nextcloud_publication_mount_mismatch', stale.stdout + stale.stderr)

        # 4. After container recreation updates mounted secret, role detects drift and rotates secret
        self.container_secret.write_text(rotated_secret)
        rotated = self._run_role()
        self.assertEqual(rotated.returncode, 0, rotated.stdout + rotated.stderr)
        self.assertIn("changed=1", rotated.stdout)
        self.assertNotIn(rotated_secret, rotated.stdout + rotated.stderr)
        self.assertEqual(self._read_state()["providers"]["authentik"]["_secret"], rotated_secret)

        # Change the selected Authentik identity without changing the app-local identifier or secret.
        desired = json.loads(self.desired_file.read_text())
        desired["applications"]["nextcloud"]["slug"] = "nc-fixture-issuer"
        client_id = "nc-fixture-client-$HOME"
        desired["oauthProviders"]["nextcloud"]["client_id"] = client_id
        self.desired_file.write_text(json.dumps(desired))
        before = self._read_state()
        self.assertEqual(self.host_secret.read_bytes(), self.container_secret.read_bytes())
        drift = self._run_role()
        self.assertNotEqual(drift.returncode, 0)
        self.assertIn('nextcloud_active_identity_mismatch', drift.stdout + drift.stderr)
        self.assertNotIn(rotated_secret, drift.stdout + drift.stderr)
        self.assertEqual(self._read_state(), before)

        pending = self.publication / 'ready.json'
        pending.touch()
        refused = self._run_role(extra_vars={'nextcloud_oidc_publication_revision': NEXT})
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('nextcloud_publication_pending', refused.stdout + refused.stderr)
        self.assertEqual(self._read_state(), before)
        pending.unlink()
        self.publish(NEXT)
        refused = self._run_role()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('nextcloud_active_revision_mismatch', refused.stdout + refused.stderr)
        self.assertEqual(self._read_state(), before)

        selected = {'nextcloud_oidc_publication_revision': NEXT}
        check = self._run_role(extra_vars=selected, extra_args=["--check"])
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertIn("changed=0", check.stdout)
        checked = self._read_state()
        self.assertEqual(checked["providers"], before["providers"])
        self.assertFalse(any(call[0] == "curl" or any(arg.startswith('--clientsecret-file=') for arg in call)
                             for call in checked["calls"][len(before["calls"]):]))

        changed = self._run_role(extra_vars=selected)
        self.assertEqual(changed.returncode, 0, changed.stdout + changed.stderr)
        self.assertIn("changed=1", changed.stdout)
        discovery = "https://auth.diloreto.com/application/o/nc-fixture-issuer/.well-known/openid-configuration"
        updated = self._read_state()
        self.assertEqual(updated["providers"], {"authentik": {
            **before["providers"]["authentik"], "clientId": client_id, "discoveryEndpoint": discovery,
        }})
        changed_calls = updated["calls"][len(checked["calls"]):]
        self.assertIn(["curl", discovery], changed_calls)
        self.assertEqual([call for call in changed_calls if any(arg.startswith("--clientid=") for arg in call)], [[
            "occ", "user_oidc:provider", "authentik", f"--clientid={client_id}",
            '--clientsecret-file=/run/secrets/nextcloud_oidc_client_secret', f"--discoveryuri={discovery}",
            "--postlogouturi=https://nextcloud.diloreto.com", "--scope=openid email profile",
            "--mapping-uid=preferred_username", "--mapping-display-name=name", "--mapping-email=email",
            "--mapping-groups=groups", "--unique-uid=0", "--group-provisioning=0",
            "--group-whitelist-regex=/^Nextcloud Users$/", "--group-restrict-login-to-whitelist=1",
        ]])
        noop = self._run_role(extra_vars=selected)
        self.assertEqual(noop.returncode, 0, noop.stdout + noop.stderr)
        self.assertIn("changed=0", noop.stdout)
        self.assertEqual(self._read_state()["providers"], updated["providers"])

    def test_rejects_malformed_desired_identity_before_occ(self) -> None:
        for collection, field, value, assertion in (
            ("applications", "slug", "invalid/slug", "application link and slug"),
            ("applications", "provider_id", "openfit", "application link and slug"),
            ("applications", "provider_id", None, "application link and slug"),
            ("applications", "provider_type", "proxy", "application link and slug"),
            ("oauthProviders", "issuer_mode", "global", "OAuth client ID and per-provider issuer"),
            ("oauthProviders", "client_id", "two\nlines", "OAuth client ID and per-provider issuer"),
        ):
            with self.subTest(field=field, value=value):
                desired = json.loads((ROOT / AUTHENTIK_DESIRED).read_text())
                desired[collection]["nextcloud"][field] = value
                self.desired_file.write_text(json.dumps(desired))
                result = self._run_role()
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(assertion, result.stdout)
                self.assertNotIn('Verify Nextcloud OIDC identity and mounted credential', result.stdout)
                self.assertFalse(self.state_file.exists())

    def test_rejects_disagreeing_native_identity_discovery_and_secret_path(self) -> None:
        verified, alternate = 'v' * 64, self.work / 'alternate-secret'
        self.host_secret.write_text(verified)
        self.container_secret.write_text(verified)
        alternate.write_text('a different synthetic credential')
        state = {'apps': {'enabled': {}, 'disabled': {}}, 'system_config': {},
                 'app_config': {}, 'providers': {}, 'calls': []}
        self._write_state(state)

        for name, value in (('nextcloud_oidc_container_secret_file', str(alternate)),
                            ('nextcloud_oidc_discovery_uri', DISCOVERY.replace('/nextcloud/', '/alternate/'))):
            with self.subTest(override=name):
                for flags in ([], ['--check']):
                    result = self._run_role(extra_args=[*flags, '-e', json.dumps({name: value})])
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('nextcloud_native_identity_or_path_mismatch', result.stdout)
                    self.assertEqual(self._read_state(), state)

        provider = ['php', '/var/www/html/occ', 'user_oidc:provider', 'authentik']
        values = {'--clientid': 'nextcloud', '--clientsecret-file': MOUNT, '--discoveryuri': DISCOVERY}
        drift = ((provider + [f'{key}={value}' for key, value in (values | {arg: wrong}).items()])
                 for arg, wrong in (('--clientid', 'drifted-client'), ('--clientsecret-file', str(alternate)),
                                    ('--discoveryuri', DISCOVERY.replace('/nextcloud/', '/alternate/'))))
        duplicate = [*provider, *(f'{key}={value}' for key, value in values.items()), f'--clientsecret-file={alternate}']
        for native in (*drift, duplicate, ['probe-secret', 'authentik', str(alternate)],
                       ['curl', '--fail', '--silent', '--show-error', '--connect-timeout', '10',
                        '--max-time', '20', '--output', '/dev/null', DISCOVERY.replace('/nextcloud/', '/alternate/')]):
            with self.subTest(native=native):
                result = subprocess.run([self.guard, 'nextcloud-oidc', REVISION, 'nextcloud', 'nextcloud', *native],
                                        env={**os.environ, 'FAKE_NC_STATE': str(self.state_file),
                                             'FAKE_NC_CONTAINER_SECRET': str(self.container_secret)},
                                        capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 125, result.stderr)
                self.assertIn('nextcloud_native_identity_or_path_mismatch', result.stderr)
                self.assertEqual(self._read_state(), state)

    def test_stalled_native_probe_refuses_and_releases_host_lock(self) -> None:
        secret = 'c' * 64
        self.host_secret.write_text(secret)
        self.container_secret.write_text(secret)
        self._write_state({'system_config': {}, 'calls': []})
        probe = ['php', '/var/www/html/occ', 'config:system:get', 'user_oidc', '--output=json']
        result = subprocess.run([self.guard, 'nextcloud-oidc', REVISION, 'nextcloud', 'nextcloud', *probe],
                                env={**os.environ, 'FAKE_NC_STATE': str(self.state_file),
                                     'FAKE_NC_CONTAINER_SECRET': str(self.container_secret), 'FAKE_NC_STALL': '1'},
                                capture_output=True, text=True, check=False, timeout=10)
        self.assertEqual(self._read_state()['calls'], [['occ', *probe[2:]]])
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn('publication_command_timeout', result.stderr)
        with (self.work / 'host.lock').open('rb') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_publication_change_between_tasks_refuses_next_occ_write(self) -> None:
        secret = 'c' * 64
        self.host_secret.write_text(secret)
        self.container_secret.write_text(secret)
        self._write_state({
            'apps': {'enabled': {}, 'disabled': {}}, 'system_config': {}, 'app_config': {},
            'providers': {}, 'calls': [], 'pending_after_read': True,
        })
        result = self._run_role()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('nextcloud_publication_pending', result.stdout + result.stderr)
        self.assertEqual(self._read_state()['calls'], [['occ', 'app:list', '--output=json']])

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
