#!/usr/bin/env python3
"""Exercise the Compose model and native Ansible file-rendering behavior.

Only synthetic values are used. The local sandbox substitutes the current UID/GID
for privileged host ownership; production reader permissions remain in the model.
"""

import configparser
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import tarfile
import io

import yaml

ROOT = Path(__file__).resolve().parents[2]
BINDINGS = json.loads((ROOT / "services/credentials.json").read_text())


def model():
    result = subprocess.run(
        ["docker", "compose", "config", "--no-env-resolution", "--no-interpolate", "--format", "json"],
        cwd=ROOT, capture_output=True, check=True,
    )
    return json.loads(result.stdout)


class ComposeDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = model()

    def test_every_secret_has_a_single_declared_file_authority_and_consumer(self):
        declared = self.model["secrets"]
        paths = {item["path"] for item in BINDINGS["files"]}
        self.assertEqual(len(paths), len(BINDINGS["files"]))
        self.assertEqual({v["file"] for v in declared.values()}, paths - {"/etc/docker-compose/credentials/cli-proxy-api-config.yaml"})
        granted = {s["source"] for service in self.model["services"].values() for s in service.get("secrets", [])}
        self.assertEqual(granted, set(declared))
        for item in BINDINGS["files"]:
            self.assertEqual(item["owner"], "0")
            self.assertEqual(int(item["mode"], 8) & 0o007, 0)
        for service in self.model["services"].values():
            for volume in service.get("volumes", []):
                self.assertNotEqual(volume.get("source"), "/etc/docker-compose/credentials")

    def test_only_declared_non_secret_interpolation_inputs_remain(self):
        serialized = json.dumps(self.model)
        referenced = set(re.findall(r"(?<!\$)\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)", serialized))
        config_env_keys = set(
            re.findall(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", (ROOT / "services/config.env").read_text())
        )
        expected = config_env_keys | set(BINDINGS["sops_environment_keys"]) | {"VAULTWARDEN_SSO_CLIENT_ID"}
        self.assertEqual(referenced, expected)
        self.assertFalse(config_env_keys & set(BINDINGS["sops_environment_keys"]))
        raw_keys = {item["key"] for item in BINDINGS["files"] if "key" in item}
        self.assertFalse(referenced & raw_keys)
        for secret in (
            "TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID",
            "TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY",
            "ZWAVE_SECRET",
            "OPENFIT_SECRET",
            "OPENFIT_ADMIN_USER",
            "OPENFIT_ADMIN_PASSWORD",
        ):
            self.assertNotIn(secret, referenced)
        openfit = self.model["services"]["openfit"]
        for key in ("BETTER_AUTH_SECRET", "ADMIN_USER", "ADMIN_PASSWORD"):
            self.assertNotIn(key, openfit["environment"])
        self.assertEqual(openfit["secrets"][0]["source"], "openfit_env")
        self.assertEqual(openfit["secrets"][0]["target"], "/app/.env")

    def test_native_reader_configuration_and_least_privilege_grants(self):
        services = self.model["services"]
        cloud = services["mindwtr-cloud"]
        self.assertEqual(cloud["user"], "0:0")
        self.assertNotIn("MINDWTR_CLOUD_AUTH_TOKENS", cloud["environment"])
        self.assertEqual(cloud["environment"]["MINDWTR_CLOUD_AUTH_TOKENS_FILE"], "/run/secrets/mindwtr_cloud_tokens")
        self.assertEqual([s["source"] for s in cloud["secrets"]], ["mindwtr_cloud_tokens"])
        for name in ("nextcloud", "nextcloud-cron"):
            self.assertEqual(services[name]["environment"]["SMTP_PASSWORD_FILE"], "/run/secrets/nextcloud_smtp_password")
            self.assertNotIn("SMTP_PASSWORD", services[name]["environment"])
            self.assertIn("nextcloud_smtp_password", [s["source"] for s in services[name]["secrets"]])
        for name in ("authentik-server", "authentik-worker"):
            self.assertEqual(services[name]["environment"]["AUTHENTIK_POSTGRESQL__PASSWORD"], "file:///run/secrets/authentik_db_password")
        for secret in services["frigate"]["secrets"]:
            self.assertTrue(secret["source"].startswith("FRIGATE_"))
            self.assertEqual("/run/secrets/" + secret["source"], secret["target"])
        self.assertEqual(services["zwave"]["secrets"][0]["target"], "/usr/src/app/store/.session-secret")
        self.assertNotIn("SESSION_SECRET", services["zwave"]["environment"])
        self.assertEqual(services["recyclarr"]["secrets"][0]["target"], "/config/secrets.yml")
        uchiyomi = services["uchiyomi"]
        self.assertIn("--env-file=/run/secrets/uchiyomi_oidc", uchiyomi["command"])
        self.assertNotIn("OIDC_CLIENT_SECRET", uchiyomi["environment"])
        self.assertEqual([name for name, service in services.items()
                          if any(s["source"] == "uchiyomi_oidc" for s in service.get("secrets", []))], ["uchiyomi"])
        private = services["traefik-tailnet"]
        self.assertEqual(private["environment"]["AWS_SHARED_CREDENTIALS_FILE"], "/run/secrets/traefik_tailnet_aws_credentials")
        self.assertNotIn("AWS_ACCESS_KEY_ID", private["environment"])
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", private["environment"])
        self.assertNotIn("secrets", services["traefik"])
        for service_name, secret_prefix, port_forward in (
            ("gluetun", "wireguard_", True),
            ("gluetun-comics", "wireguard_comics_", False),
            ("gluetun-shelfmark", "wireguard_shelfmark_", False),
        ):
            vpn = services[service_name]
            self.assertEqual(vpn["environment"]["VPN_TYPE"], "wireguard")
            if port_forward:
                self.assertEqual(vpn["environment"]["PORT_FORWARD_ONLY"], "on")
            else:
                self.assertNotIn("PORT_FORWARD_ONLY", vpn["environment"])
            for name in ("private_key", "addresses"):
                self.assertEqual(vpn["environment"]["WIREGUARD_" + name.upper() + "_SECRETFILE"],
                                 "/run/secrets/" + secret_prefix + name)
                self.assertNotIn("WIREGUARD_" + name.upper(), vpn["environment"])
        gluetun = services["gluetun"]
        self.assertNotIn("MAM_ID", gluetun["environment"])
        self.assertNotIn("MAM_ID_FILE", gluetun["environment"])
        mousehole = services["mousehole"]
        self.assertEqual(mousehole["network_mode"], "service:gluetun")
        self.assertEqual(mousehole["environment"]["MOUSEHOLE_ALLOWED_HOSTS"], "mousehole.ts.diloreto.com,gluetun:5010")
        self.assertEqual(mousehole["environment"]["MOUSEHOLE_ALLOWED_ORIGINS"], "https://mousehole.ts.diloreto.com")

    def test_recyclarr_uses_read_only_configuration_and_writable_native_state(self):
        service = self.model["services"]["recyclarr"]
        volumes = {v["target"]: v for v in service["volumes"]}
        self.assertFalse(volumes["/config"].get("read_only", False))
        for directory in ("configs", "includes"):
            mount = volumes["/config/" + directory]
            self.assertTrue(mount["read_only"])
            self.assertEqual(Path(mount["source"]), ROOT / "services/data/recyclarr" / directory)
            source_paths = yaml.safe_load((ROOT / "ansible/roles/compose_native/defaults/main.yml").read_text())["compose_native_source_paths"]
            self.assertTrue(any(Path(mount["source"]).relative_to(ROOT).is_relative_to(path) for path in source_paths))
        self.assertNotIn("entrypoint", service)
        self.assertEqual(service["secrets"][0]["target"], "/config/secrets.yml")

    def test_uchiyomi_uses_its_own_backed_up_state_and_keeps_vpn_egress(self):
        borgmatic_cfg = (ROOT / 'ansible/roles/borgmatic_backup/templates/config.yaml.j2').read_text()
        uchiyomi_services = {'uchiyomi', 'uchiyomi-engine'}
        uchiyomi_paths = [
            '/srv/home-lab-state/uchiyomi',
            '/srv/home-lab-state/uchiyomi-engine',
            '/mnt/storage/media/uchiyomi/downloads',
        ]
        for path in uchiyomi_paths:
            self.assertIn(f'  - {path}', borgmatic_cfg)
        for name in uchiyomi_services:
            service = self.model['services'][name]
            self.assertEqual(service['network_mode'], 'service:gluetun-comics')
            self.assertNotIn('ports', service)
            for volume in service['volumes']:
                if volume['type'] == 'bind':
                    self.assertTrue(any(Path(volume['source']).is_relative_to(path) for path in uchiyomi_paths))
        service = self.model['services']['uchiyomi']
        mounts = {volume['target']: volume for volume in service['volumes']}
        self.assertEqual(mounts['/library-dl']['source'], '/mnt/storage/media/uchiyomi/downloads')
        self.assertFalse(mounts['/library-dl']['bind']['create_host_path'])
        self.assertEqual(mounts['/data']['source'], '/srv/home-lab-state/uchiyomi/data')
        self.assertEqual(mounts['/library']['source'], '/srv/home-lab-state/uchiyomi/library')
        engine = self.model['services']['uchiyomi-engine']['environment']
        app = service['environment']
        self.assertEqual(engine['BIND_IP'], '127.0.0.1')
        self.assertEqual(app['SUWAYOMI_URL'], f"http://127.0.0.1:{engine['BIND_PORT']}")
        self.assertEqual(app['AUTH_MODE'], 'oidc-only')
        self.assertEqual(app['OIDC_ALLOW_SIGNUP'], 'true')
        self.assertEqual(app['LIBRARY_BACKEND'], 'owned')
        desired = json.loads((ROOT / 'infrastructure/tofu/authentik/desired.json').read_text())
        operators = desired['groups']['app-operators']
        self.assertEqual(app['OIDC_ADMIN_GROUP'], operators['name'])
        self.assertEqual(desired['membershipSets'][operators['membership_set']], ['redacted-member-3'])
        provider = desired['oauthProviders']['uchiyomi']
        self.assertEqual(provider['allowed_redirect_uris'], [{
            'matching_mode': 'strict', 'redirect_uri_type': 'authorization',
            'url': app['PUBLIC_ORIGIN'] + '/auth/oidc/callback',
        }])

    def test_uchiyomi_x_uses_distinct_credentials_state_and_backends(self):
        services = self.model['services']
        x_names = ('uchiyomi-x', 'uchiyomi-x-engine', 'uchiyomi-x-solver')
        x, engine, solver = (services[name] for name in x_names)
        original = services['uchiyomi']
        self.assertEqual(x['environment']['AUTH_MODE'], 'oidc-only')
        self.assertNotEqual(x['environment']['OIDC_ISSUER'], original['environment']['OIDC_ISSUER'])
        self.assertNotEqual(x['environment']['SUWAYOMI_URL'], original['environment']['SUWAYOMI_URL'])
        self.assertNotEqual(x['environment']['FLARESOLVERR_URL'], original['environment']['FLARESOLVERR_URL'])
        self.assertEqual(x['environment']['SUWAYOMI_URL'], f"http://127.0.0.1:{engine['environment']['BIND_PORT']}")
        self.assertEqual(x['environment']['FLARESOLVERR_URL'], f"http://127.0.0.1:{solver['environment']['PORT']}")
        self.assertEqual(engine['environment']['BIND_IP'], '127.0.0.1')
        self.assertEqual(solver['environment']['HOST'], '127.0.0.1')
        for service in (x, engine, solver):
            self.assertEqual(service['network_mode'], 'service:gluetun-comics')
            self.assertFalse(service.get('ports'))
            for mount in service.get('volumes', []):
                if mount['type'] == 'bind':
                    self.assertTrue(Path(mount['source']).is_relative_to('/srv/home-lab-state/uchiyomi-x'))
                    self.assertFalse(mount['bind']['create_host_path'])
        self.assertEqual({item['source'] for item in x['volumes'] if item['type'] == 'volume'}, {'uchiyomi_x_cache'})
        for name, service in services.items():
            sources = {entry['source'] for entry in service.get('secrets', [])}
            self.assertEqual('uchiyomi_x_oidc' in sources, name == 'uchiyomi-x')
        borgmatic_cfg = (ROOT / 'ansible/roles/borgmatic_backup/templates/config.yaml.j2').read_text()
        self.assertIn('  - /srv/home-lab-state/uchiyomi-x', borgmatic_cfg)

    def test_backup_includes_the_credential_directory(self):
        borgmatic_cfg = (ROOT / "ansible/roles/borgmatic_backup/templates/config.yaml.j2").read_text()
        self.assertIn("  - /etc/docker-compose/credentials", borgmatic_cfg)
        for item in BINDINGS["files"]:
            self.assertTrue(item["path"].startswith("/etc/docker-compose/credentials/"))


class NativeFileRendering(unittest.TestCase):
    def test_native_archive_extraction_protects_source_and_preserves_executables(self):
        tar_version = subprocess.run(["tar", "--version"], capture_output=True).stdout
        if b"GNU tar" not in tar_version:
            self.skipTest("Native unarchive qualification requires GNU tar (executed on Linux CI)")
        with tempfile.TemporaryDirectory(prefix="compose-source-permission-test-") as directory:
            work = Path(directory)
            archive = work / "source.tar"
            with tarfile.open(archive, "w") as output:
                for name, mode in [("credentials.json", 0o664), ("hook.sh", 0o775)]:
                    item = tarfile.TarInfo(name)
                    item.mode = mode
                    content = b"synthetic source\n"
                    item.size = len(content)
                    output.addfile(item, io.BytesIO(content))
            target = work / "source"
            target.mkdir(mode=0o755)
            def nested_tasks(items):
                for entry in items:
                    yield entry
                    for section in ("block", "rescue", "always"):
                        yield from nested_tasks(entry.get(section, []))

            deploy = yaml.safe_load((ROOT / "ansible/roles/compose_native/tasks/deploy.yml").read_text())
            extracts = [t for t in nested_tasks(deploy) if t.get("name") == "Extract committed Compose source on target host"]
            self.assertEqual(len(extracts), 1)
            task = copy.deepcopy(extracts[0])
            task["become"] = False
            task["ansible.builtin.unarchive"].update(src=str(archive), dest=str(target), owner=str(os.getuid()), group=str(os.getgid()))
            playbook = [{"name": "Test native source permissions", "hosts": "localhost", "gather_facts": False,
                "vars": {"ansible_become": False, "ansible_python_interpreter": shutil.which("python3")}, "tasks": [task]}]
            path = work / "play.yml"
            path.write_text(yaml.safe_dump(playbook, sort_keys=False))
            result = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(path)],
                env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg")}, cwd=ROOT, capture_output=True)
            self.assertEqual(result.returncode, 0, "Synthetic native source extraction failed: " + (result.stdout + result.stderr).decode())
            self.assertEqual((target / "credentials.json").stat().st_mode & 0o777, 0o644)
            self.assertEqual((target / "hook.sh").stat().st_mode & 0o777, 0o755)

    def test_native_rsync_preserves_incoming_source_root_mode(self):
        with tempfile.TemporaryDirectory(prefix="compose-rsync-permission-test-") as directory:
            work = Path(directory)
            current = work / "current"
            current.mkdir(mode=0o700)
            task_dir = ROOT / "ansible/roles/compose_native/tasks"
            deploy = yaml.safe_load((task_dir / "deploy.yml").read_text())
            sync = next(task["block"] for task in deploy if task["name"] == "Sync committed Compose source and converge")
            incoming_tasks = [task for task in sync if task["name"] in {
                "Create an incoming Compose source directory on target host",
                "Set the incoming Compose source root metadata before publication",
            }]
            self.assertEqual(len(incoming_tasks), 2)
            metadata = next(task["ansible.builtin.file"] for task in incoming_tasks if "ansible.builtin.file" in task)
            self.assertEqual((metadata["owner"], metadata["group"]), ("root", "root"))
            metadata.update(owner=str(os.getuid()), group=str(os.getgid()))
            publish = yaml.safe_load((task_dir / "publish.yml").read_text())
            rsync = next(task for task in publish if task["name"] == "Publish changed Compose source via rsync")
            playbook = work / "play.yml"
            playbook.write_text(yaml.safe_dump([{
                "hosts": "localhost", "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_deployment_root": str(work),
                    "compose_native_current_dir": str(current),
                },
                "tasks": incoming_tasks + [rsync],
            }], sort_keys=False))
            result = subprocess.run(
                ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook)],
                cwd=ROOT, capture_output=True, text=True,
                env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg")}, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            incoming, = work.glob(".incoming-*")
            self.assertEqual(incoming.stat().st_mode & 0o777, 0o755)
            self.assertEqual(current.stat().st_mode & 0o777, 0o755)

    def test_exact_values_serialization_permissions_idempotency_and_atomic_replacement(self):
        with tempfile.TemporaryDirectory(prefix="native-credential-test-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            credentials = copy.deepcopy(BINDINGS)
            for item in credentials["files"]:
                item.update(path=str(work / Path(item["path"]).name), owner=uid, group=gid)
            production = {key: f"synthetic-{key}@example.invalid" for key in credentials["sops_environment_keys"]}
            production.update({item["key"]: 'synthetic-$value-"quoted"-\\tail' for item in credentials["files"] if "key" in item})
            for prefix in ("WIREGUARD", "WIREGUARD_COMICS", "WIREGUARD_SHELFMARK"):
                production[f"{prefix}_PRIVATE_KEY"] = "A" * 43 + "="
                production[f"{prefix}_ADDRESSES"] = "10.2.0.2/32"
            production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"] = "ASYNTHETICKEY12345678"
            production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"] = "SyntheticKey/With+Base64=Characters12345678"
            production["OPENFIT_SECRET"] = "sec$HOME'quote\\slash"
            production["OPENFIT_ADMIN_USER"] = "openfit-admin@example.invalid"
            production["OPENFIT_ADMIN_PASSWORD"] = 'pw"with$dollar\\slash # hash'
            oidc_secrets = {"schemaVersion": 2, "oauthProviders": {
                "47": {"client_secret": "s" * 64}, "uchiyomi": {"client_secret": "u" * 64},
                "uchiyomi-x": {"client_secret": "x" * 64}}}
            cli_proxy = {"API_KEY": 'synthetic-"api"', "MANAGEMENT_KEY": "synthetic-$management"}

            inputs_dir = work / "inputs"
            inputs_dir.mkdir(mode=0o700)
            environment_path = work / "production.env"
            playbook = [{
                "name": "Exercise native credential rendering", "hosts": "localhost", "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_controller_root": str(ROOT),
                    "compose_native_credentials_dir": str(work),
                    "compose_native_credentials": credentials,
                    "compose_native_credential_inputs_dir": str(inputs_dir),
                    "compose_native_runtime_env_path": str(environment_path),
                    "compose_native_runtime_env_owner": uid,
                    "compose_native_runtime_env_group": gid,
                },
                "tasks": [
                    {"name": "Run native file tasks", "ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "credentials"}},
                ],
            }]
            playbook_path = work / "playbook.yml"
            playbook_path.write_text(yaml.safe_dump(playbook, sort_keys=False))

            def render(values, oidc=None, cli=None, expected_status=0):
                (inputs_dir / "production.json").write_text(json.dumps(values))
                (inputs_dir / "oidc_secrets.json").write_text(json.dumps(oidc_secrets if oidc is None else oidc))
                (inputs_dir / "cli_proxy.json").write_text(json.dumps(cli_proxy if cli is None else cli))
                environment = os.environ.copy()
                environment.update(ANSIBLE_CONFIG=str(ROOT / "ansible/ansible.cfg"), ANSIBLE_LOCAL_TEMP=str(work / "ansible"), ANSIBLE_NOCOLOR="1")
                result = subprocess.run(
                    ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook_path)],
                    cwd=ROOT, env=environment, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, expected_status, "Synthetic native Ansible rendering failed: " + result.stdout + result.stderr)
                return result.stdout + result.stderr

            desired = json.loads((ROOT / "infrastructure/tofu/authentik/desired.json").read_text())
            first = render(production)
            self.assertNotRegex(first, r"changed=0\s")
            for item in credentials["files"]:
                path = Path(item["path"])
                self.assertEqual(path.stat().st_mode & 0o777, int(item["mode"], 8))
                if "key" in item:
                    self.assertEqual(path.read_bytes(), production[item["key"]].encode())
            self.assertEqual((work / "vaultwarden-sso-client-secret").read_text(), "s" * 64)
            self.assertEqual((work / "uchiyomi-oidc.env").read_text(),
                             f"OIDC_CLIENT_ID={desired['oauthProviders']['uchiyomi']['client_id']}\nOIDC_CLIENT_SECRET={'u' * 64}\n")
            self.assertEqual((work / "uchiyomi-x-oidc.env").read_text(),
                             f"OIDC_CLIENT_ID={desired['oauthProviders']['uchiyomi-x']['client_id']}\nOIDC_CLIENT_SECRET={'x' * 64}\n")
            aws = configparser.ConfigParser()
            aws.read(work / "traefik-tailnet-aws-credentials")
            self.assertEqual(aws["default"]["aws_access_key_id"], production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"])
            self.assertEqual(aws["default"]["aws_secret_access_key"], production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"])
            recyclarr = yaml.safe_load((work / "recyclarr-secrets.yml").read_text())
            for key in ("SONARR_API_KEY", "RADARR_API_KEY"):
                self.assertEqual(recyclarr[key], production[key])
            cli = yaml.safe_load((work / "cli-proxy-api-config.yaml").read_text())
            self.assertEqual(cli["api-keys"], ['synthetic-"api"'])
            self.assertEqual(cli["remote-management"]["secret-key"], "synthetic-$management")
            self.assertIn("BETTER_AUTH_SECRET=`sec\\$HOME'quote\\slash`", (work / "openfit.env").read_text())
            bun_bin = shutil.which("bun")
            if bun_bin:
                bun_work = work / "bun-check"
                bun_work.mkdir()
                shutil.copyfile(work / "openfit.env", bun_work / ".env")
                bun_out = subprocess.run(
                    [bun_bin, "-e", "console.log(JSON.stringify([process.env.BETTER_AUTH_SECRET, process.env.ADMIN_USER, process.env.ADMIN_PASSWORD]))"],
                    cwd=bun_work, capture_output=True, text=True, check=True,
                ).stdout
                self.assertEqual(
                    json.loads(bun_out),
                    [production["OPENFIT_SECRET"], production["OPENFIT_ADMIN_USER"], production["OPENFIT_ADMIN_PASSWORD"]],
                )
            config_env_keys = set(
                re.findall(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", (ROOT / "services/config.env").read_text())
            )
            kept = {line.split("=", 1)[0] for line in environment_path.read_text().splitlines() if line and not line.startswith("#")}
            self.assertEqual(kept, config_env_keys | set(BINDINGS["sops_environment_keys"]) | {"VAULTWARDEN_SSO_CLIENT_ID"})
            self.assertEqual(environment_path.stat().st_mode & 0o777, 0o600)
            second = render(production)
            self.assertRegex(second, r"changed=0\s")
            raw_path = work / "sonarr-api-key"
            inode = raw_path.stat().st_ino
            production["SONARR_API_KEY"] = "synthetic-replacement"
            third = render(production)
            self.assertRegex(third, r"changed=2\s")
            self.assertEqual(raw_path.read_text(), "synthetic-replacement")
            self.assertNotEqual(raw_path.stat().st_ino, inode)
            invalid_cases = [
                ("WIREGUARD_ADDRESSES", "10.2.0.2/32,2a07:b944::2:2/128"),
                ("WIREGUARD_COMICS_ADDRESSES", "bad-address"),
                ("WIREGUARD_SHELFMARK_ADDRESSES", "bad-address"),
                ("WIREGUARD_PRIVATE_KEY", "short-private-key"),
                ("WIREGUARD_COMICS_PRIVATE_KEY", "B" * 43 + "=\n"),
                ("WIREGUARD_SHELFMARK_PRIVATE_KEY", "!" + "C" * 42 + "="),
                ("FRIGATE_LEGACY_CAMERA_05_PW", None),
                ("AUTHENTIK_EMAIL__FROM", None),
                ("FRIGATE_CAM_USER", ""),
                ("TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID", None),
                ("TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY", ""),
                ("OPENFIT_ADMIN_PASSWORD", "trailing-backslash\\"),
                ("OPENFIT_SECRET", "both'and`quotes"),
            ]
            watched = [environment_path, *(Path(item["path"]) for item in credentials["files"])]

            def snapshot():
                return [(path.read_bytes(), path.stat().st_ino) for path in watched]

            before = snapshot()
            for key, value in invalid_cases:
                with self.subTest(key=key):
                    candidate = {**production, "BOOKORBIT_DB_PASSWORD": "must-not-be-written"}
                    if value is None:
                        del candidate[key]
                    else:
                        candidate[key] = value
                    output = render(candidate, expected_status=2)
                    self.assertIn("compose_credentials=refused", output)
                    self.assertNotIn("must-not-be-written", output)
                    if value:
                        self.assertNotIn(value.rstrip(), output)
                    self.assertEqual(snapshot(), before)

            for authority, invalid in [
                ("oidc", {"oauthProviders": {**oidc_secrets["oauthProviders"], "uchiyomi-x": {}}}),
                ("cli", {**cli_proxy, "MANAGEMENT_KEY": ["not-a-string"]}),
            ]:
                with self.subTest(authority=authority):
                    candidate = {**production, "BOOKORBIT_DB_PASSWORD": "must-not-be-written"}
                    output = render(candidate, expected_status=2, **{authority: invalid})
                    self.assertIn("compose_credentials=refused", output)
                    self.assertNotIn("must-not-be-written", output)
                    self.assertEqual(snapshot(), before)

    def test_community_sops_end_to_end_decryption_and_compose_validation(self):
        age_keygen = shutil.which("age-keygen")
        sops_bin = shutil.which("sops")
        if not age_keygen or not sops_bin:
            self.skipTest("Native SOPS decryption test requires age-keygen and sops")
        with tempfile.TemporaryDirectory(prefix="native-sops-e2e-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            age_key = work / "age.key"
            subprocess.run([age_keygen, "-o", str(age_key)], check=True, capture_output=True)
            age_key.chmod(0o600)
            recipient = subprocess.run([age_keygen, "-y", str(age_key)], check=True, capture_output=True, text=True).stdout.strip()

            production = {key: f"synthetic-{key}@example.invalid" for key in BINDINGS["sops_environment_keys"]}
            production.update({item["key"]: 'synthetic-$value-"quoted"-\\tail' for item in BINDINGS["files"] if "key" in item})
            for prefix in ("WIREGUARD", "WIREGUARD_COMICS", "WIREGUARD_SHELFMARK"):
                production[f"{prefix}_PRIVATE_KEY"] = "A" * 43 + "="
                production[f"{prefix}_ADDRESSES"] = "10.2.0.2/32"
            production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"] = "ASYNTHETICKEY12345678"
            production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"] = "SyntheticKey/With+Base64=Characters12345678"
            production["OPENFIT_SECRET"] = "synthetic-$openfit-secret"
            production["OPENFIT_ADMIN_USER"] = "openfit-admin@example.invalid"
            production["OPENFIT_ADMIN_PASSWORD"] = "synthetic-$openfit-pw"
            oidc_secrets = {"schemaVersion": 2, "oauthProviders": {
                "47": {"client_secret": "s" * 64}, "uchiyomi": {"client_secret": "u" * 64},
                "uchiyomi-x": {"client_secret": "x" * 64}}}
            cli_proxy = {"API_KEY": 'synthetic-"api"', "MANAGEMENT_KEY": "synthetic-$management"}

            def encrypt(name: str, payload: dict, fmt: str) -> Path:
                plain = work / f"plain-{name}.{fmt}"
                enc = work / f"{name}.sops.{fmt}"
                plain.write_text(json.dumps(payload) if fmt == "json" else yaml.safe_dump(payload))
                subprocess.run(
                    [sops_bin, "--encrypt", "--age", recipient, "--input-type", fmt, "--output-type", fmt, "--output", str(enc), str(plain)],
                    cwd=work, check=True, capture_output=True,
                )
                plain.unlink()
                return enc

            prod_sops = encrypt("production", production, "yaml")
            oidc_sops = encrypt("client-secrets", oidc_secrets, "json")
            cli_sops = encrypt("cli-proxy-api", cli_proxy, "yaml")

            creds_dir = work / "creds"
            creds_dir.mkdir(mode=0o700)
            credentials = copy.deepcopy(BINDINGS)
            for item in credentials["files"]:
                item.update(path=str(creds_dir / Path(item["path"]).name), owner=uid, group=gid)
            env_file = work / "production.env"
            playbook = [{
                "name": "Exercise community.sops credential rendering", "hosts": "localhost", "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_controller_root": str(ROOT),
                    "compose_native_credentials_dir": str(creds_dir),
                    "compose_native_credentials": credentials,
                    "compose_native_sops_file": str(prod_sops),
                    "compose_native_authentik_sops_file": str(oidc_sops),
                    "compose_native_cli_proxy_sops_file": str(cli_sops),
                    "compose_native_sops_binary": sops_bin,
                    "compose_native_sops_age_keyfile": str(age_key),
                    "compose_native_runtime_env_path": str(env_file),
                    "compose_native_runtime_env_owner": uid,
                    "compose_native_runtime_env_group": gid,
                },
                "tasks": [
                    {"name": "Decrypt and render credentials natively", "ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "credentials"}},
                ],
            }]
            playbook_path = work / "sops-playbook.yml"
            playbook_path.write_text(yaml.safe_dump(playbook, sort_keys=False))
            env = {**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_LOCAL_TEMP": str(work / "ansible"), "ANSIBLE_NOCOLOR": "1"}
            result = subprocess.run(
                ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook_path)],
                cwd=ROOT, env=env, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((creds_dir / "vaultwarden-sso-client-secret").read_text(), "s" * 64)
            self.assertEqual((creds_dir / "sonarr-api-key").read_text(), production["SONARR_API_KEY"])
            self.assertNotIn("s" * 64, result.stdout + result.stderr)

            # Also exercise the check-compose-with-sops.yml playbook (both normal and --check) against synthetic SOPS files.
            for extra_flags in ([], ["--check"]):
                check_result = subprocess.run(
                    [
                        "ansible-playbook", "-i", "localhost,", "-c", "local",
                        *extra_flags,
                        str(ROOT / "ansible/playbooks/check-compose-with-sops.yml"),
                        "-e", f"ansible_python_interpreter={shutil.which('python3')}",
                        "-e", f"compose_native_sops_file={prod_sops}",
                        "-e", f"compose_native_authentik_sops_file={oidc_sops}",
                        "-e", f"compose_native_cli_proxy_sops_file={cli_sops}",
                        "-e", f"compose_native_sops_binary={sops_bin}",
                        "-e", f"compose_native_sops_age_keyfile={age_key}",
                    ],
                    cwd=ROOT, env=env, capture_output=True, text=True,
                )
                self.assertEqual(check_result.returncode, 0, check_result.stdout + check_result.stderr)
                self.assertIn("compose_configuration=valid", check_result.stdout)
                self.assertNotIn("s" * 64, check_result.stdout + check_result.stderr)

    def test_converge_prunes_only_retired_regular_credential_files(self):
        with tempfile.TemporaryDirectory(prefix="native-credential-prune-test-") as directory:
            work = Path(directory)
            cred_dir = work / "credentials"
            cred_dir.mkdir(mode=0o700)
            declared = cred_dir / "prowlarr-api-key"
            declared.write_text("synthetic-declared", encoding="utf-8")
            retired = cred_dir / "mam-initial-id"
            retired.write_text("synthetic-retired", encoding="utf-8")
            retired_hidden = cred_dir / ".stale-secret"
            retired_hidden.write_text("synthetic-hidden", encoding="utf-8")
            external = work / "external-target"
            external.write_text("keep-me", encoding="utf-8")
            link = cred_dir / "unexpected-link"
            link.symlink_to(external)
            subdir = cred_dir / "unexpected-dir"
            subdir.mkdir(mode=0o700)

            converge_tasks = yaml.safe_load((ROOT / "ansible/roles/compose_native/tasks/converge.yml").read_text())
            prune_names = {
                "Inspect the managed credential directory before pruning retired files",
                "List existing regular files in the managed credential directory",
                "Remove retired credential files no longer declared in services/credentials.json",
            }
            prune_tasks = [copy.deepcopy(task) for task in converge_tasks if task.get("name") in prune_names]
            self.assertEqual(len(prune_tasks), 3)
            for task in prune_tasks:
                task["become"] = False

            playbook_path = work / "prune-playbook.yml"
            playbook = [{
                "name": "Exercise retired credential pruning",
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_credentials_dir": str(cred_dir),
                    "compose_native_credentials": {"files": [{"path": str(declared)}]},
                },
                "tasks": prune_tasks,
            }]
            playbook_path.write_text(yaml.safe_dump(playbook, sort_keys=False))
            result = subprocess.run(
                ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook_path)],
                cwd=ROOT,
                env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_LOCAL_TEMP": str(work / "ansible"), "ANSIBLE_NOCOLOR": "1"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(declared.is_file())
            self.assertEqual(declared.read_text(encoding="utf-8"), "synthetic-declared")
            self.assertFalse(retired.exists())
            self.assertFalse(retired_hidden.exists())
            self.assertTrue(link.is_symlink())
            self.assertEqual(external.read_text(encoding="utf-8"), "keep-me")
            self.assertTrue(subdir.is_dir())


class NativeMindwtrReader(unittest.TestCase):
    def test_official_entrypoint_drops_privileges_and_preserves_token_namespace(self):
        image = model()["services"]["mindwtr-cloud"]["image"]
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            self.skipTest("Pinned Mindwtr image is not cached; native reader test requires Docker")
        with tempfile.TemporaryDirectory(prefix="native-mindwtr-test-", dir=Path.home()) as directory:
            path = Path(directory) / "tokens"
            path.write_text("synthetic-token-alpha,synthetic-token-beta")
            path.chmod(0o400)
            script = r'''
                import { resolveAllowedAuthTokensFromEnv, tokenToKey, isAuthorizedToken } from "/app/apps/cloud/src/server-auth.ts";
                if (process.getuid() !== 1000) throw new Error("upstream privilege drop failed");
                const filePath = process.env.MINDWTR_CLOUD_AUTH_TOKENS_FILE;
                const expected = "synthetic-token-alpha,synthetic-token-beta";
                if (await Bun.file(filePath).text() !== expected) throw new Error("token bytes changed");
                const fromFile = resolveAllowedAuthTokensFromEnv(process.env);
                const fromInline = resolveAllowedAuthTokensFromEnv({MINDWTR_CLOUD_AUTH_TOKENS: expected});
                if (JSON.stringify([...fromFile.keys].sort()) !== JSON.stringify([...fromInline.keys].sort())) {
                    throw new Error("authorized tokens changed");
                }
                for (const token of expected.split(",")) {
                    if (!isAuthorizedToken(token, fromFile) || !fromFile.keys.has(tokenToKey(token))) {
                        throw new Error("data namespace changed");
                    }
                }
                if (isAuthorizedToken("synthetic-token-denied", fromFile)) throw new Error("unexpected token accepted");
            '''
            created = subprocess.run([
                "docker", "create", "--network", "none", "--user", "0:0",
                "--env", "MINDWTR_CLOUD_AUTH_TOKENS_FILE=/tmp/source-tokens",
                image, "bun", "--eval", script,
            ], capture_output=True, text=True, check=True)
            container = created.stdout.strip()
            try:
                subprocess.run(["docker", "cp", str(path), container + ":/tmp/source-tokens"], capture_output=True, check=True)
                result = subprocess.run(["docker", "start", "--attach", container], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, "Synthetic native Mindwtr reader failed: " + result.stderr)
                state = subprocess.run(["docker", "inspect", "--format", "{{.State.ExitCode}}", container], capture_output=True, text=True, check=True)
                self.assertEqual(state.stdout.strip(), "0")
            finally:
                subprocess.run(["docker", "rm", "--force", container], capture_output=True, check=True)


class NativeRuntimePaths(unittest.TestCase):
    def test_initialization_preserves_certificates_and_refuses_unsafe_paths(self):
        with tempfile.TemporaryDirectory(prefix="compose-runtime-test-") as directory:
            work = Path(directory)
            store = work / "store"
            certificate = store / "acme.json"
            paths = [
                {"path": str(store), "kind": "directory", "uid": os.getuid(), "gid": os.getgid(), "mode": "0700"},
                {"path": str(certificate), "kind": "file", "uid": os.getuid(), "gid": os.getgid(), "mode": "0600"},
            ]
            playbook = work / "play.json"

            def run(expected=True, check=False):
                playbook.write_text(json.dumps([{
                    "hosts": "localhost", "gather_facts": False,
                    "vars": {"ansible_become": False, "ansible_python_interpreter": shutil.which("python3"),
                             "compose_native_runtime_paths": paths},
                    "tasks": [{"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "runtime-paths"}}],
                }]))
                args = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook)]
                if check:
                    args.append("--check")
                result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True,
                    env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg")}, timeout=60)
                self.assertEqual(result.returncode == 0, expected, result.stdout + result.stderr)
                self.assertNotIn("synthetic-private-certificate", result.stdout + result.stderr)
                return result.stdout

            run(check=True)
            self.assertFalse(store.exists())
            run()
            self.assertEqual(certificate.read_text(), "{}\n")
            self.assertEqual(store.stat().st_mode & 0o777, 0o700)
            self.assertEqual(certificate.stat().st_mode & 0o777, 0o600)
            certificate.write_text("synthetic-private-certificate")
            inode = certificate.stat().st_ino
            self.assertRegex(run(), r"changed=0\s")
            self.assertEqual(certificate.stat().st_ino, inode)
            self.assertEqual(certificate.read_text(), "synthetic-private-certificate")

            # Admission must fail before creating any other declared path.
            additional = {"path": str(work / "untouched"), "kind": "directory", "uid": os.getuid(),
                          "gid": os.getgid(), "mode": "0700"}
            paths.insert(0, additional)
            for field in ("uid", "gid"):
                paths[-1][field] += 1
                run(expected=False)
                paths[-1][field] -= 1
                self.assertFalse((work / "untouched").exists())
            certificate.chmod(0o644)
            run(expected=False)
            self.assertEqual(certificate.stat().st_mode & 0o777, 0o644)
            certificate.chmod(0o600)
            certificate.unlink()
            certificate.symlink_to(work / "absent")
            run(expected=False)
            self.assertTrue(certificate.is_symlink())
            self.assertFalse((work / "absent").exists())
            certificate.unlink()
            certificate.mkdir(mode=0o700)
            run(expected=False)
            self.assertTrue(certificate.is_dir())
            self.assertFalse((work / "untouched").exists())

    def test_verify_paths_observation_mode_requires_existing_exact_metadata(self):
        with tempfile.TemporaryDirectory(prefix="compose-verify-paths-") as directory:
            work = Path(directory)
            observed = work / "auths"
            playbook = work / "verify.json"

            def run(expected=True):
                playbook.write_text(json.dumps([{
                    "hosts": "localhost", "gather_facts": False,
                    "vars": {
                        "ansible_become": False,
                        "ansible_python_interpreter": shutil.which("python3"),
                        "compose_native_path_must_exist": True,
                        "compose_native_path_specs": [
                            {"path": str(observed), "kind": "directory",
                             "uid": os.getuid(), "gid": os.getgid(), "mode": "0700"},
                        ],
                    },
                    "tasks": [{"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "verify-paths"}}],
                }]))
                result = subprocess.run(
                    ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook)],
                    cwd=ROOT, capture_output=True, text=True,
                    env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg")}, timeout=60,
                )
                self.assertEqual(result.returncode == 0, expected, result.stdout + result.stderr)

            run(expected=False)
            observed.mkdir(mode=0o700)
            run(expected=True)
            observed.chmod(0o755)
            run(expected=False)


if __name__ == "__main__":
    unittest.main()
