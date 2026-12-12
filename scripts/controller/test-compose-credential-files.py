#!/usr/bin/env python3
"""Exercise native Ansible Compose credential rendering, pruning, and runtime-path behavior."""

import configparser
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from threading import Thread
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from sops_test_helpers import encrypt_sops, make_age_key, run_local_playbook  # noqa: E402

BINDINGS = json.loads((ROOT / "services/credentials.json").read_text())
CLI_PROXY = {
    "DOTFILES_CLI_PROXY_API_KEY": 'synthetic-"dotfiles"-client-key-fixture',
    "GITHUB_ACTIONS_CLI_PROXY_API_KEY": "synthetic-$github-actions-client-key-fixture",
    "T3CODE_CLI_PROXY_API_KEY": "synthetic-$t3code-client-key-fixture",
    "MANAGEMENT_KEY": "synthetic-$management",
    "OPENROUTER_API_KEY": "fixture-openrouter-secret",
    "CLIPROXY_COSTS_HMAC_SECRET": "c0ffee" * 10 + "c0de",
}
CATALOG_REVISION = "CLI_PROXY_OPENROUTER_CATALOG_REVISION"


class OpenRouterCatalog(HTTPServer):
    route = "/api/v1/models/user?output_modalities=text"

    def __init__(self) -> None:
        self.ids = ["openrouter/free", "anthropic/claude-sonnet-5.5", "anthropic/claude-sonnet-5.5",
                    "openai/not-for-chat:batch", "invalid id"]
        self.status = 200
        self.requests = 0
        super().__init__(("127.0.0.1", 0), OpenRouterCatalogHandler)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}{self.route}"


class OpenRouterCatalogHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.requests += 1
        if (self.path != self.server.route
                or self.headers.get("Authorization") != f"Bearer {CLI_PROXY['OPENROUTER_API_KEY']}"):
            self.send_error(403)
            return
        self.send_response(self.server.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"data": [{"id": model} for model in self.server.ids]}).encode())

    def log_message(self, *_args) -> None:
        pass


def _synthetic_production() -> dict[str, str]:
    values = {key: f"synthetic-{key}@example.invalid" for key in BINDINGS["sops_environment_keys"]}
    values["NEXTCLOUD_MAIL_FROM_ADDRESS"] = "synthetic-nextcloud-sender"
    for key in values:
        if key.startswith("FRIGATE_CAMERA_") and key.endswith("_TARGET"):
            values[key] = key.removesuffix("_TARGET") + "_FIXTURE"
    values.update({
        item["key"]: 'synthetic-$value-"quoted"-\\tail'
        for item in BINDINGS["files"]
        if "key" in item and item.get("source", "production") == "production"
    })
    for prefix in ("WIREGUARD", "WIREGUARD_COMICS"):
        values[f"{prefix}_PRIVATE_KEY"] = "A" * 43 + "="
        values[f"{prefix}_ADDRESSES"] = "10.2.0.2/32"
    # Keys with declared authority rules (sops_authority_key_rules) take conforming values.
    values["PROWLARR_API_KEY"] = "synthetic-prowlarr-api-key-00001"
    values["BOOKORBIT_REQUEST_ENCRYPTION_KEY"] = "5e" * 32
    values["FRIGATE_MQTT_USER"] = "synthetic-frigate"
    values["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"] = "ASYNTHETICKEY12345678"
    values["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"] = "SyntheticKey/With+Base64=Characters12345678"
    values["OPENFIT_SECRET"] = "sec$HOME'quote\\slash-0123456789ab"
    values["LIVESYNC_ADMIN_PASSWORD"] = "SyntheticLiveSyncAdminPassword123"
    values["LIVESYNC_AUTH_SECRET"] = "a" * 64
    return values


def _fake_docker(work: Path, containers: list[dict], *, working_dir: str = "/etc/komodo/stacks/home-lab") -> Path:
    """Write a fake docker CLI over fixture containers.

    Each container is {"name", "service", optional "network"/"pid"/"ipc"
    ("container:<owner>"), "mounts", "health", "running"}. `restart` calls are
    appended to restarts.jsonl beside the script.
    """
    fixture = work / "docker-fixture.json"
    fixture.write_text(json.dumps({"containers": containers, "working_dir": working_dir}), encoding="utf-8")
    script = work / "docker"
    script.write_text(f"""#!{sys.executable}
import json, sys
from pathlib import Path
data = json.loads(Path({str(fixture)!r}).read_text())
args = sys.argv[1:]
by_name = {{c["name"]: c for c in data["containers"]}}
if args[0] == "compose":
    sys.exit("compose_native must not run Compose against the deployed project")
elif args[0] == "ps":
    fmt = args[args.index("--format") + 1] if "--format" in args else ""
    running = "status=running" in args
    for c in data["containers"]:
        if running and not c.get("running", True):
            continue
        if "--quiet" in args:
            print(c["name"])
        elif "working_dir" in fmt:
            print(json.dumps(data["working_dir"]))
        else:
            print(c["service"])
elif args[0] == "inspect":
    fmt, names = args[2], args[3:]
    if "{{%" in fmt or not fmt.startswith("{{{{"):
        sys.exit("unrendered docker format: " + fmt)
    for name in names:
        c = by_name[name]
        if "NetworkMode" in fmt:
            print("/" + "|".join([name, c["service"], c.get("network", "bridge"), c.get("pid", ""), c.get("ipc", "private")]))
        elif "Mounts" in fmt:
            for source in c.get("mounts", []):
                print(source)
        else:
            print(c.get("health", "healthy"))
elif args[0] == "restart":
    with (Path(__file__).parent / "restarts.jsonl").open("a") as log:
        log.write(json.dumps(args[1:]) + "\\n")
else:
    sys.exit("unexpected docker call: " + " ".join(args))
""", encoding="utf-8")
    script.chmod(0o755)
    return script


def _passthrough_lock(work: Path, recorded: Path) -> Path:
    """Fake host lock: record its argv, then run the locked command."""
    lock = work / "with-host-lock"
    lock.write_text(
        f"#!{sys.executable}\nimport json, subprocess, sys\nfrom pathlib import Path\n"
        f"Path({str(recorded)!r}).open('a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(subprocess.call(sys.argv[sys.argv.index('--') + 1:]))\n",
        encoding="utf-8",
    )
    lock.chmod(0o755)
    return lock


def _run_play(work: Path, playbook: list[dict], *, extra_args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    playbook_path = work / "play.yml"
    playbook_path.write_text(yaml.safe_dump(playbook, sort_keys=False))
    return run_local_playbook(ROOT, work, playbook_path, extra_args=extra_args)


class NativeFileRendering(unittest.TestCase):
    def _openrouter_catalog(self) -> OpenRouterCatalog:
        catalog = self.enterContext(OpenRouterCatalog())
        thread = Thread(target=catalog.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(catalog.shutdown)
        return catalog

    def _assert_openfit_credential_delivery(
        self, work: Path, rendered_paths: dict[str, Path], expected_files: dict[str, str], expected_client_id: str,
    ) -> None:
        document = yaml.safe_load((ROOT / "services/openfit.yml").read_text())
        openfit = document["services"]["openfit"]
        environment = dict(openfit.get("environment", {}))
        self.assertEqual(environment.get("OPENFIT_OIDC_1_CLIENT_ID"), expected_client_id)
        for forbidden in (
            "BETTER_AUTH_SECRET", "OPENFIT_BETTER_AUTH_SECRET",
            "OIDC_1_CLIENT_SECRET", "OPENFIT_OIDC_1_CLIENT_SECRET",
            "ADMIN_USER", "OPENFIT_ADMIN_USER",
            "ADMIN_PASSWORD", "OPENFIT_ADMIN_PASSWORD",
        ):
            self.assertNotIn(forbidden, environment, f"Unexpected OpenFit env var {forbidden}")

        assignments = openfit.get("secrets", [])
        self.assertEqual(len(assignments), len(expected_files), "Unexpected OpenFit secret assignment count")
        probe_secrets_dir = work / "openfit-probe-secrets"
        probe_secrets_dir.mkdir(mode=0o755, exist_ok=True)
        secret_defs = {}
        for assignment in assignments:
            source = assignment if isinstance(assignment, str) else assignment["source"]
            definition = document["secrets"][source]
            self.assertIn(definition["file"], rendered_paths, f"OpenFit secret {source} is not an Ansible-rendered file")
            rendered = rendered_paths[definition["file"]]
            self.assertTrue(rendered.is_file(), f"Ansible did not render OpenFit secret {source}")
            # Copy synthetic fixture with world-read bits so container UID 1000 can read it
            # even when the host test runner UID/GID differs from 1000.
            probe_copy = probe_secrets_dir / rendered.name
            shutil.copyfile(rendered, probe_copy)
            probe_copy.chmod(0o444)
            secret_defs[source] = {**definition, "file": str(probe_copy)}

        config_env = dict(
            line.split("=", 1)
            for line in (ROOT / "services/config.env").read_text().splitlines()
            if line and not line.startswith("#")
        )
        resolved_env = {
            key: (config_env[value[1:]] if isinstance(value, str) and value.startswith("$") else value)
            for key, value in environment.items()
        }
        resolved_env["OPENFIT_DATA_DIR"] = "/tmp/openfit-probe-data"

        # Keep expected values out of container arguments and probe output.
        expected_hashes = {
            var_name: hashlib.sha256(value.encode()).hexdigest()
            for var_name, value in expected_files.items()
        }
        probe = f"const expected = {json.dumps(expected_hashes)};\n" + """
import { readFileSync } from "node:fs";
if (process.getuid?.() !== 1000 || process.getgid?.() !== 1000) {
    console.log("unexpected OpenFit runtime uid/gid:", process.getuid?.(), process.getgid?.());
    process.exit(1);
}
const forbidden = [
    "ADMIN_USER", "OPENFIT_ADMIN_USER", "ADMIN_PASSWORD", "OPENFIT_ADMIN_PASSWORD",
    "BETTER_AUTH_SECRET", "OPENFIT_BETTER_AUTH_SECRET",
    "OIDC_1_CLIENT_SECRET", "OPENFIT_OIDC_1_CLIENT_SECRET",
].filter(key => process.env[key] !== undefined);
if (forbidden.length) {
    console.log("unexpected OpenFit env keys:", forbidden.join(", "));
    process.exit(1);
}
const missing = [];
const mismatched = [];
for (const [envVar, digest] of Object.entries(expected)) {
    const filePath = process.env[envVar];
    if (!filePath) {
        missing.push(envVar);
        continue;
    }
    let content;
    try {
        content = readFileSync(filePath, "utf8").replace(/(?:\\r?\\n)+$/, "");
    } catch {
        missing.push(envVar);
        continue;
    }
    if (Bun.CryptoHasher.hash("sha256", content, "hex") !== digest) {
        mismatched.push(envVar);
    }
}
if (missing.length) {
    console.log("missing OpenFit secret files:", missing.join(", "));
    process.exit(42);
}
if (mismatched.length) {
    console.log("incorrect OpenFit secret files:", mismatched.join(", "));
    process.exit(1);
}
console.log("OpenFit credentials loaded");
"""
        base_service = {
            "image": openfit["image"],
            "environment": resolved_env,
            "network_mode": "none",
            "healthcheck": {"disable": True},
        }
        fixture = work / "openfit-credential-probe.yml"

        def run(*, mounted: bool, entrypoint: list[str], command: list[str]) -> subprocess.CompletedProcess[str]:
            svc = {**base_service, "entrypoint": entrypoint, "command": command}
            model: dict = {"services": {"openfit": svc}}
            if mounted:
                model["services"]["openfit"] = {**svc, "secrets": assignments}
                model["secrets"] = secret_defs
            fixture.write_text(yaml.safe_dump(model, sort_keys=False))
            return subprocess.run(
                ["docker", "compose", "--env-file", os.devnull, "--project-name", f"openfit-{work.name}",
                 "-f", str(fixture), "run", "--rm", "--no-deps", "-T", "openfit"],
                cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180,
                env={key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")},
            )

        # OpenFit's real startup script must fail closed when secret files are absent.
        without_secret = run(
            mounted=False,
            entrypoint=["/bin/sh", "-ec", "mkdir -p /tmp/openfit-probe-data && exec bun scripts/start.js"],
            command=[],
        )
        self.assertNotEqual(without_secret.returncode, 0, without_secret.stdout + without_secret.stderr)
        combined = without_secret.stdout + without_secret.stderr
        for var_name in expected_files:
            self.assertIn(var_name, combined)

        # With Compose secrets mounted, UID 1000 must read both exact secret files.
        with_secret = run(
            mounted=True,
            entrypoint=["/bin/sh", "-ec", 'exec bun -e "$$1"', "--"],
            command=[probe],
        )
        self.assertEqual(with_secret.returncode, 0, with_secret.stdout + with_secret.stderr)
        self.assertEqual(with_secret.stdout.strip(), "OpenFit credentials loaded")

    def test_publish_restarts_only_consumers_of_changed_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="credential-publish-test-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            credentials = copy.deepcopy(BINDINGS)
            for item in credentials["files"]:
                item.update(path=str(work / Path(item["path"]).name), owner=uid, group=gid)
            production = _synthetic_production()
            oidc_secrets = {"schemaVersion": 2, "oauthProviders": {
                name: {"client_secret": name[0] * 64}
                for name in ("vaultwarden", "nextcloud", "openfit", "uchiyomi", "uchiyomi-x")
            }}
            catalog = self._openrouter_catalog()
            age_key, recipient, sops_bin = make_age_key(work)
            locked = work / "locked.jsonl"
            recorded = work / "restarts.jsonl"
            fake_lock = _passthrough_lock(work, locked)
            fake_docker = _fake_docker(work, [
                {"name": name, "service": name}
                for name in sorted({consumer for item in credentials["files"] for consumer in item["consumers"]})
            ])
            variables = {
                "ansible_become": False,
                "ansible_python_interpreter": shutil.which("python3"),
                "home_lab_controller_root": str(ROOT),
                "compose_native_credentials_dir": str(work),
                "compose_native_credentials": credentials,
                "compose_native_openrouter_catalog_url": catalog.url,
                "sops_authority_production_file": str(work / "production.sops.yaml"),
                "sops_authority_authentik_file": str(encrypt_sops(work, sops_bin, recipient, "client-secrets", oidc_secrets, "json")),
                "sops_authority_cli_proxy_file": str(encrypt_sops(work, sops_bin, recipient, "cli-proxy-api", CLI_PROXY, "yaml")),
                "sops_authority_sops_binary": sops_bin,
                "sops_authority_age_keyfile": str(age_key),
                "compose_native_runtime_env_path": str(work / "production.env"),
                "compose_native_runtime_env_owner": uid,
                "compose_native_runtime_env_group": gid,
                "host_primitives_lock_command": str(fake_lock),
                "compose_native_docker_bin": str(fake_docker),
                "compose_native_observed_services": sorted({
                    consumer for item in credentials["files"] for consumer in item["consumers"]
                }),
                "mutation_admission_admitted": True,
            }

            def publish(values: dict[str, str], *, status: int = 0, **extra) -> list[list[str]]:
                encrypt_sops(work, sops_bin, recipient, "production", values, "yaml")
                recorded.unlink(missing_ok=True)
                locked.unlink(missing_ok=True)
                result = _run_play(work, [{
                    "hosts": "localhost", "gather_facts": False, "vars": {**variables, **extra},
                    "tasks": [{"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "publish"}}],
                }])
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                if not recorded.exists():
                    return []
                # Every restart runs under the host lock.
                self.assertEqual(len(locked.read_text().splitlines()), len(recorded.read_text().splitlines()))
                return [json.loads(line) for line in recorded.read_text().splitlines()]

            publish(production)
            self.assertEqual(publish(production), [], "an unchanged publication restarts nothing")

            rotated = {**production, "SONARR_API_KEY": "rotated-sonarr-key"}
            # The raw key file and the recyclarr secrets template both carry it.
            self.assertEqual(publish(rotated), [["recyclarr", "sonarr", "unpackerr"]])

            db_rotated = {**rotated, "AUTHENTIK_DB_PASSWORD": "rotated-authentik-db-password"}
            self.assertEqual(publish(db_rotated, status=2), [])
            self.assertEqual((work / "authentik-db-password").read_bytes(), production["AUTHENTIK_DB_PASSWORD"].encode())
            self.assertEqual(
                publish(db_rotated, compose_native_credential_rotation_owner="db_passwords"),
                [["authentik-server", "authentik-worker", "postgres"]],
            )
            self.assertEqual(
                publish(db_rotated, compose_native_credential_rotation_owner="db_passwords",
                        compose_native_refresh_credential_keys=["NEXTCLOUD_DB_PASSWORD"]),
                [["nextcloud", "nextcloud-db"]],
                "a live database change refreshes its consumers even when files are unchanged",
            )

            # A consumer added in Git but not yet deployed is left for Komodo to create;
            # deployed consumers of the same file are still recreated.
            deployed = [name for name in variables["compose_native_observed_services"] if name != "unpackerr"]
            rerotated = {**db_rotated, "SONARR_API_KEY": "second-sonarr-key"}
            self.assertEqual(publish(rerotated, compose_native_observed_services=deployed), [["recyclarr", "sonarr"]])
            self.assertEqual(
                publish({**rerotated, "SONARR_API_KEY": "third-sonarr-key"}, compose_native_observed_services=["postgres"]),
                [],
                "a change whose consumers are all undeployed restarts nothing",
            )

    def test_credential_rendering_and_openfit_delivery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-credential-test-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            credentials = copy.deepcopy(BINDINGS)
            rendered_paths = {}
            for item in credentials["files"]:
                source_path = item["path"]
                rendered_paths[source_path] = work / Path(source_path).name
                item.update(path=str(rendered_paths[source_path]), owner=uid, group=gid)
            production = _synthetic_production()
            oidc_secrets = {
                "schemaVersion": 2,
                "oauthProviders": {
                    "vaultwarden": {"client_secret": "s" * 64},
                    "nextcloud": {"client_secret": "n" * 64},
                    "openfit": {"client_secret": "o" * 64},
                    "uchiyomi": {"client_secret": "u" * 64},
                    "uchiyomi-x": {"client_secret": "x" * 64},
                },
            }
            catalog = self._openrouter_catalog()
            age_key, recipient, sops_bin = make_age_key(work)
            prod_sops = work / "production.sops.yaml"
            oidc_sops = encrypt_sops(work, sops_bin, recipient, "client-secrets", oidc_secrets, "json")
            cli_sops = encrypt_sops(work, sops_bin, recipient, "cli-proxy-api", CLI_PROXY, "yaml")
            environment_path = work / "production.env"
            playbook = [{
                "name": "Exercise native credential rendering",
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "home_lab_controller_root": str(ROOT),
                    "compose_native_credentials_dir": str(work),
                    "compose_native_credentials": credentials,
                    "compose_native_openrouter_catalog_url": catalog.url,
                    "sops_authority_production_file": str(prod_sops),
                    "sops_authority_authentik_file": str(oidc_sops),
                    "sops_authority_cli_proxy_file": str(cli_sops),
                    "sops_authority_sops_binary": sops_bin,
                    "sops_authority_age_keyfile": str(age_key),
                    "compose_native_runtime_env_path": str(environment_path),
                    "compose_native_runtime_env_owner": uid,
                    "compose_native_runtime_env_group": gid,
                },
                "tasks": [
                    {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "credentials"}},
                ],
            }]

            def render(values: dict[str, str], expected_status: int = 0) -> str:
                encrypt_sops(work, sops_bin, recipient, "production", values, "yaml")
                result = _run_play(work, playbook)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, expected_status, output)
                self.assertNotIn(CLI_PROXY["OPENROUTER_API_KEY"], output)
                return output

            desired = json.loads((ROOT / "infrastructure/tofu/authentik/desired.json").read_text())
            first = render(production)
            self.assertNotRegex(first, r"changed=0\s")
            for item in credentials["files"]:
                path = Path(item["path"])
                self.assertEqual(path.stat().st_mode & 0o777, int(item["mode"], 8))
                if "key" in item and item.get("source", "production") == "production":
                    self.assertEqual(path.read_bytes(), production[item["key"]].encode())

            self.assertEqual((work / "vaultwarden-sso-client-secret").read_text(), "s" * 64)
            self.assertEqual((work / "nextcloud-oidc-client-secret").read_text(), "n" * 64)
            self.assertEqual((work / "openfit-better-auth-secret").read_text(), production["OPENFIT_SECRET"])
            self.assertEqual((work / "openfit-oidc-client-secret").read_text(), "o" * 64)
            self.assertEqual(
                (work / "uchiyomi-oidc.env").read_text(),
                f"OIDC_CLIENT_ID={desired['oauthProviders']['uchiyomi']['client_id']}\nOIDC_CLIENT_SECRET={'u' * 64}\n",
            )
            self.assertEqual(
                (work / "uchiyomi-x-oidc.env").read_text(),
                f"OIDC_CLIENT_ID={desired['oauthProviders']['uchiyomi-x']['client_id']}\nOIDC_CLIENT_SECRET={'x' * 64}\n",
            )
            aws = configparser.ConfigParser()
            aws.read(work / "traefik-tailnet-aws-credentials")
            self.assertEqual(aws["default"]["aws_access_key_id"], production["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"])
            self.assertEqual(aws["default"]["aws_secret_access_key"], production["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"])
            recyclarr = yaml.safe_load((work / "recyclarr-secrets.yml").read_text())
            self.assertEqual(recyclarr["SONARR_API_KEY"], production["SONARR_API_KEY"])
            self.assertEqual(recyclarr["RADARR_API_KEY"], production["RADARR_API_KEY"])
            proxy_path = work / "cli-proxy-api-config.yaml"
            cli = yaml.safe_load(proxy_path.read_text())
            self.assertEqual(
                cli["access"]["api-keys"],
                [
                    CLI_PROXY["DOTFILES_CLI_PROXY_API_KEY"],
                    CLI_PROXY["GITHUB_ACTIONS_CLI_PROXY_API_KEY"],
                    CLI_PROXY["T3CODE_CLI_PROXY_API_KEY"],
                ],
            )
            self.assertEqual(cli["remote-management"]["secret-key"], CLI_PROXY["MANAGEMENT_KEY"])
            self.assertEqual(cli["api-keys"]["openai-compatibility"], [{
                "name": "OpenRouter",
                "base-url": "https://openrouter.ai/api/v1",
                "keys": [{"api-key": CLI_PROXY["OPENROUTER_API_KEY"]}],
                "models": [
                    {"name": "anthropic/claude-sonnet-5.5", "alias": "openrouter/anthropic/claude-sonnet-5.5"},
                    {"name": "openrouter/free", "alias": "openrouter/free"},
                ],
            }])
            livesync_ini = configparser.ConfigParser(interpolation=None)
            livesync_ini.read(work / "livesync-credentials.ini")
            self.assertEqual(livesync_ini["admins"]["admin"], production["LIVESYNC_ADMIN_PASSWORD"])
            self.assertEqual(livesync_ini["chttpd_auth"]["secret"], production["LIVESYNC_AUTH_SECRET"])

            config_env_keys = set(re.findall(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", (ROOT / "services/config.env").read_text()))
            env_lines = dict(
                line.split("=", 1)
                for line in environment_path.read_text().splitlines()
                if line and not line.startswith("#")
            )
            self.assertEqual(
                set(env_lines),
                config_env_keys
                | set(BINDINGS["sops_environment_keys"])
                | {"VAULTWARDEN_SSO_CLIENT_ID", CATALOG_REVISION},
            )
            # Secrets reach their services as files; production.env stays non-secret.
            self.assertEqual((work / "cli-proxy-costs-hmac-secret").read_text(), CLI_PROXY["CLIPROXY_COSTS_HMAC_SECRET"])
            self.assertNotIn(CLI_PROXY["CLIPROXY_COSTS_HMAC_SECRET"], environment_path.read_text())
            self.assertEqual(json.loads(env_lines["NEXTCLOUD_MAIL_FROM_ADDRESS"]), production["NEXTCLOUD_MAIL_FROM_ADDRESS"])
            self.assertEqual(environment_path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(CLI_PROXY["OPENROUTER_API_KEY"], environment_path.read_text())
            # Client keys stay in the proxy config and dedicated secret files only.
            for name in ("DOTFILES_CLI_PROXY_API_KEY", "GITHUB_ACTIONS_CLI_PROXY_API_KEY", "T3CODE_CLI_PROXY_API_KEY"):
                self.assertNotIn(json.dumps(CLI_PROXY[name]), environment_path.read_text())
                self.assertNotIn(CLI_PROXY[name], environment_path.read_text())

            # Upstream order and duplicates do not trigger a change.
            catalog.ids.reverse()
            self.assertRegex(render(production), r"changed=0\s")

            # A catalog change both replaces the routes and changes the Compose marker.
            catalog.ids = ["openai/current-model:free"]
            render(production)
            proxy_after = proxy_path.read_text()
            env_after = environment_path.read_text()
            models = yaml.safe_load(proxy_after)["api-keys"]["openai-compatibility"][0]["models"]
            self.assertEqual(models, [{"name": "openai/current-model:free", "alias": "openrouter/openai/current-model:free"}])
            self.assertRegex(env_after, rf"(?m)^{CATALOG_REVISION}=[0-9a-f]{{64}}$")
            self.assertNotIn(f"{CATALOG_REVISION}={env_lines[CATALOG_REVISION]}", env_after)

            # Neither an upstream error nor an empty catalog overwrites the last good config.
            for status in (503, 200):
                catalog.status, catalog.ids = status, []
                render(production, expected_status=2)
                self.assertEqual(proxy_path.read_text(), proxy_after)
                self.assertEqual(environment_path.read_text(), env_after)

            # IPv6 WireGuard address is refused before writing any credentials
            bad_wg = {**production, "WIREGUARD_ADDRESSES": "10.2.0.2/32,2a07:b944::2:2/128", "SONARR_API_KEY": "must-not-write"}
            out = render(bad_wg, expected_status=2)
            self.assertIn("invalid_keys keys=production.WIREGUARD_ADDRESSES", out)
            self.assertEqual((work / "sonarr-api-key").read_text(), production["SONARR_API_KEY"])

            self._assert_openfit_credential_delivery(
                work,
                rendered_paths,
                {
                    "OPENFIT_BETTER_AUTH_SECRET_FILE": production["OPENFIT_SECRET"],
                    "OPENFIT_OIDC_1_CLIENT_SECRET_FILE": oidc_secrets["oauthProviders"]["openfit"]["client_secret"],
                },
                desired["oauthProviders"]["openfit"]["client_id"],
            )

    def test_community_sops_end_to_end_decryption_and_compose_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-sops-e2e-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            age_key, recipient, sops_bin = make_age_key(work)

            production = _synthetic_production()
            oidc_secrets = {
                "schemaVersion": 2,
                "oauthProviders": {
                    "vaultwarden": {"client_secret": "s" * 64},
                    "nextcloud": {"client_secret": "n" * 64},
                    "openfit": {"client_secret": "o" * 64},
                    "uchiyomi": {"client_secret": "u" * 64},
                    "uchiyomi-x": {"client_secret": "x" * 64},
                },
            }
            catalog = self._openrouter_catalog()
            prod_sops = encrypt_sops(work, sops_bin, recipient, "production", production, "yaml")
            oidc_sops = encrypt_sops(work, sops_bin, recipient, "client-secrets", oidc_secrets, "json")
            cli_sops = encrypt_sops(work, sops_bin, recipient, "cli-proxy-api", CLI_PROXY, "yaml")

            creds_dir = work / "creds"
            creds_dir.mkdir(mode=0o700)
            credentials = copy.deepcopy(BINDINGS)
            for item in credentials["files"]:
                item.update(path=str(creds_dir / Path(item["path"]).name), owner=uid, group=gid)
            env_file = work / "production.env"
            result = _run_play(work, [{
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "home_lab_controller_root": str(ROOT),
                    "compose_native_credentials_dir": str(creds_dir),
                    "compose_native_credentials": credentials,
                    "compose_native_openrouter_catalog_url": catalog.url,
                    "sops_authority_production_file": str(prod_sops),
                    "sops_authority_authentik_file": str(oidc_sops),
                    "sops_authority_cli_proxy_file": str(cli_sops),
                    "sops_authority_sops_binary": sops_bin,
                    "sops_authority_age_keyfile": str(age_key),
                    "compose_native_runtime_env_path": str(env_file),
                    "compose_native_runtime_env_owner": uid,
                    "compose_native_runtime_env_group": gid,
                },
                "tasks": [
                    {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "credentials"}},
                ],
            }])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((creds_dir / "vaultwarden-sso-client-secret").read_text(), "s" * 64)
            self.assertEqual((creds_dir / "nextcloud-oidc-client-secret").read_text(), "n" * 64)
            self.assertNotIn("s" * 64, result.stdout + result.stderr)
            self.assertNotIn("n" * 64, result.stdout + result.stderr)
            self.assertNotIn(CLI_PROXY["DOTFILES_CLI_PROXY_API_KEY"], result.stdout + result.stderr)
            self.assertNotIn(CLI_PROXY["GITHUB_ACTIONS_CLI_PROXY_API_KEY"], result.stdout + result.stderr)
            self.assertNotIn(CLI_PROXY["T3CODE_CLI_PROXY_API_KEY"], result.stdout + result.stderr)
            self.assertEqual(catalog.requests, 1)

            compose = subprocess.run(
                ["docker", "compose", "--env-file", str(env_file), "config", "--format", "json"],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(compose.returncode, 0, compose.stderr)
            services = json.loads(compose.stdout)["services"]
            env_lines = dict(line.split("=", 1) for line in env_file.read_text().splitlines() if "=" in line)
            proxy = services["cli-proxy-api"]
            self.assertEqual(proxy["labels"]["io.home-lab.openrouter-catalog"], env_lines[CATALOG_REVISION])
            # The cost plugin's ledger must land on a writable bind mount, not the read-only image.
            plugins = yaml.safe_load((creds_dir / "cli-proxy-api-config.yaml").read_text())["plugins"]
            ledger_dir = str(Path(plugins["configs"]["cliproxy-costs"]["db-path"]).parent)
            writable_binds = {m["target"] for m in proxy["volumes"] if m["type"] == "bind" and not m.get("read_only")}
            self.assertIn(ledger_dir, writable_binds)
            self.assertEqual([secret["source"] for secret in proxy["secrets"]], ["cli_proxy_costs_hmac_secret"])
            self.assertNotIn(CLI_PROXY["CLIPROXY_COSTS_HMAC_SECRET"], compose.stdout)
            self.assertNotIn(CLI_PROXY["OPENROUTER_API_KEY"], compose.stdout)
            camera_mounts = {
                mount["source"]: mount["target"]
                for mount in services["frigate"]["secrets"]
                if mount["source"].startswith("FRIGATE_CAMERA_")
            }
            expected_mounts = {}
            for key, value in production.items():
                if key.startswith("FRIGATE_CAMERA_") and key.endswith("_TARGET"):
                    slot = key.removesuffix("_TARGET")
                    expected_mounts.update({f"{slot}_ADDRESS": value, f"{slot}_PASSWORD": f"{value}_PW"})
            self.assertTrue(expected_mounts)
            self.assertEqual(camera_mounts, expected_mounts)

            env = {**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_LOCAL_TEMP": str(work / "ansible"), "ANSIBLE_NOCOLOR": "1"}
            for extra_flags in ([], ["--check"]):
                check_result = subprocess.run(
                    [
                        "ansible-playbook", "-i", "localhost,", "-c", "local",
                        *extra_flags,
                        str(ROOT / "ansible/playbooks/check-compose-with-sops.yml"),
                        "-e", f"ansible_python_interpreter={shutil.which('python3')}",
                        "-e", f"sops_authority_production_file={prod_sops}",
                        "-e", f"sops_authority_authentik_file={oidc_sops}",
                        "-e", f"sops_authority_cli_proxy_file={cli_sops}",
                        "-e", f"compose_native_openrouter_catalog_url={catalog.url}",
                        "-e", f"sops_authority_sops_binary={sops_bin}",
                        "-e", f"sops_authority_age_keyfile={age_key}",
                    ],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(check_result.returncode, 0, check_result.stdout + check_result.stderr)
                self.assertIn("compose_configuration=valid", check_result.stdout)
                self.assertNotIn("s" * 64, check_result.stdout + check_result.stderr)
            self.assertEqual(catalog.requests, 1, "Interpolation-only validation must run offline")

    def test_managed_hosts_resolve_from_sops_without_contacting_hosts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tailnet-inventory-test-") as directory:
            work = Path(directory)
            age_key, recipient, sops_bin = make_age_key(work)
            inventory = work / "ansible/inventory/hosts.yml"
            inventory.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / "ansible/inventory/hosts.yml", inventory)
            secrets = work / "secrets"
            secrets.mkdir()
            names = {host: f"{host}.example.ts.net" for host in ("docker-host", "proxmox")}
            encrypt_sops(secrets, sops_bin, recipient, "tailnet", {
                "servers": {host.replace("-", "_"): {"name": name} for host, name in names.items()},
            }, "json")
            result = subprocess.run(
                ["ansible", "home_lab", "-i", str(inventory), "-c", "local", "-m", "ansible.builtin.assert", "-a",
                 json.dumps({"that": [f"ansible_host == ({json.dumps(names)})[inventory_hostname]"]})],
                cwd=ROOT,
                env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"),
                     "ANSIBLE_LOCAL_TEMP": str(work / "ansible-tmp"), "ANSIBLE_NOCOLOR": "1",
                     "SOPS_AGE_KEY_FILE": str(age_key)},
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for host in names:
                self.assertIn(f"{host} | SUCCESS", result.stdout)

    def test_livesync_validates_sops_inventory_without_logging_values(self) -> None:
        with tempfile.TemporaryDirectory(prefix="livesync-inventory-test-") as directory:
            work = Path(directory)
            age_key, recipient, sops_bin = make_age_key(work)
            username, password, database = "fixture-member", "fixture-vault-password", "fixture-vault-db"
            production = encrypt_sops(work, sops_bin, recipient, "production", {
                "LIVESYNC_ADMIN_PASSWORD": "fixture-admin-password",
            }, "yaml")
            for grantee, status in ((username, 0), ("unknown-member", 2)):
                accounts = encrypt_sops(work, sops_bin, recipient, "livesync", {
                    "users": [{"username": username, "password": password}],
                    "databases": [{"name": database, "users": [grantee]}],
                }, "json")
                result = _run_play(work, [{
                    "hosts": "localhost", "gather_facts": False,
                    "vars": {
                        "sops_authority_production_file": str(production),
                        "sops_authority_livesync_file": str(accounts),
                        "sops_authority_age_keyfile": str(age_key),
                        "sops_authority_sops_binary": sops_bin,
                        "mutation_admission_admitted": True,
                    },
                    "roles": ["livesync"],
                }], extra_args=["--check"])
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, status, output)
                self.assertIn("Validate desired LiveSync databases and user grants", output)
                for value in (username, password, database, grantee):
                    self.assertNotIn(value, output)

    def test_wolf_backup_loads_and_validates_encrypted_profile(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wolf-backup-profile-test-") as directory:
            work = Path(directory)
            age_key, recipient, sops_bin = make_age_key(work)
            for profile, status in (("fixture-profile", 0), ("../unsafe-profile", 2)):
                inventory = encrypt_sops(work, sops_bin, recipient, "wolf-backup", {
                    "profile_name": profile,
                }, "json")
                result = _run_play(work, [{
                    "hosts": "localhost", "gather_facts": False,
                    "vars": {
                        "sops_authority_wolf_backup_file": str(inventory),
                        "sops_authority_age_keyfile": str(age_key),
                        "sops_authority_sops_binary": sops_bin,
                    },
                    "tasks": [
                        {"ansible.builtin.include_role": {"name": "borgmatic_backup", "tasks_from": "wolf-profile"}},
                        *([{"ansible.builtin.assert": {"that": [
                            "sops_authority_data.wolf_backup.profile_name == 'fixture-profile'",
                        ]}, "no_log": True}] if status == 0 else []),
                    ],
                }], extra_args=["--check"])
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, status, output)
                self.assertIn("Require a single safe Wolf profile path component", output)
                self.assertNotIn(profile, output)

    def test_prunes_only_retired_regular_credential_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-credential-prune-test-") as directory:
            work = Path(directory)
            cred_dir = work / "credentials"
            cred_dir.mkdir(mode=0o700)
            declared = cred_dir / "prowlarr-api-key"
            declared.write_text("synthetic-declared", encoding="utf-8")
            retired = cred_dir / "mam-initial-id"
            retired.write_text("synthetic-retired", encoding="utf-8")
            still_mounted = cred_dir / "renamed-api-key"
            still_mounted.write_text("synthetic-still-mounted", encoding="utf-8")
            fake_docker = _fake_docker(work, [
                {"name": "app", "service": "app", "mounts": [str(still_mounted), "/srv/app-data"]},
            ])
            external = work / "external-target"
            external.write_text("keep-me", encoding="utf-8")
            link = cred_dir / "unexpected-link"
            link.symlink_to(external)

            result = _run_play(work, [{
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_credentials_dir": str(cred_dir),
                    "compose_native_credentials": {"files": [{"path": str(declared)}]},
                    "compose_native_docker_bin": str(fake_docker),
                },
                "tasks": [
                    {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "prune-credentials"}},
                ],
            }])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(declared.is_file())
            self.assertFalse(retired.exists())
            self.assertTrue(still_mounted.is_file(), "a file the deployed stack mounts waits for its deploy")
            self.assertTrue(link.is_symlink())
            self.assertEqual(external.read_text(encoding="utf-8"), "keep-me")

    def test_runtime_paths_initializes_without_overwriting_certificates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="compose-runtime-test-") as directory:
            work = Path(directory)
            store = work / "store"
            certificate = store / "acme.json"
            paths = [
                {"path": str(store), "kind": "directory", "uid": os.getuid(), "gid": os.getgid(), "mode": "0700"},
                {"path": str(certificate), "kind": "file", "uid": os.getuid(), "gid": os.getgid(), "mode": "0600"},
            ]
            play = [{
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_runtime_paths": paths,
                },
                "tasks": [{"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "runtime-paths"}}],
            }]
            res = _run_play(work, play)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(certificate.read_text(), "{}\n")
            certificate.write_text("synthetic-private-certificate")
            res2 = _run_play(work, play)
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertRegex(res2.stdout, r"changed=0\s")
            self.assertEqual(certificate.read_text(), "synthetic-private-certificate")

    def test_hass_oidc_converges_via_sops_authority(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hass-oidc-test-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            secrets_yaml = work / "secrets.yaml"
            secrets_yaml.write_text("other: keep\nhass_oidc_client_secret: old-secret\n", encoding="utf-8")
            secrets_yaml.chmod(0o600)
            age_key, recipient, sops_bin = make_age_key(work)
            new_secret = "H" * 52
            authentik_sops = encrypt_sops(
                work,
                sops_bin,
                recipient,
                "client-secrets",
                {
                    "schemaVersion": 2,
                    "oauthProviders": {"hass-oidc": {"client_secret": new_secret}},
                },
                "json",
            )
            play = [{
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "sops_authority_authentik_file": str(authentik_sops),
                    "sops_authority_age_keyfile": str(age_key),
                    "sops_authority_sops_binary": sops_bin,
                    "hass_oidc_secrets_path": str(secrets_yaml),
                    "hass_oidc_owner": uid,
                    "hass_oidc_group": gid,
                    "mutation_admission_admitted": True,
                },
                "tasks": [{"ansible.builtin.include_role": {"name": "hass_oidc"}}],
            }]
            res = _run_play(work, play)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn(new_secret, res.stdout + res.stderr)
            self.assertEqual(secrets_yaml.read_text(encoding="utf-8"), f"other: keep\nhass_oidc_client_secret: {new_secret}\n")
            res2 = _run_play(work, play)
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertRegex(res2.stdout, r"changed=0\s")

    def test_locked_restart_orders_namespace_owners_first_without_compose(self) -> None:
        with tempfile.TemporaryDirectory(prefix="compose-restart-test-") as directory:
            work = Path(directory)
            locked = work / "locked.jsonl"
            fake_lock = _passthrough_lock(work, locked)
            fake_docker = _fake_docker(work, [
                {"name": "portal-gate", "service": "portal-gate",
                 "network": "container:abc123", "pid": "container:abc123"},
                {"name": "portal", "service": "portal"},
                {"name": "nextcloud", "service": "nextcloud"},
                {"name": "worker", "service": "worker"},
            ])

            def restart(services: list[str]) -> subprocess.CompletedProcess[str]:
                locked.unlink(missing_ok=True)
                (work / "restarts.jsonl").unlink(missing_ok=True)
                return _run_play(work, [{
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "ansible_become": False,
                        "ansible_python_interpreter": shutil.which("python3"),
                        "host_primitives_lock_command": str(fake_lock),
                        "compose_native_docker_bin": str(fake_docker),
                        "compose_native_lock_timeout": 9,
                        "compose_native_wait_timeout": 5,
                        "compose_native_restart_services": services,
                        "mutation_admission_admitted": True,
                    },
                    "tasks": [{"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "restart"}}],
                }])

            ok = restart(["portal-gate", "portal", "nextcloud", "portal"])
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            argv = [json.loads(line) for line in locked.read_text().splitlines()]
            # One locked call; namespace owners restart before the containers that join them.
            self.assertEqual(argv, [["--wait", "9", "--", str(fake_docker), "restart",
                                     "nextcloud", "portal", "portal-gate"]])

            missing = restart(["nextcloud", "not-deployed"])
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("No deployed container for not-deployed", missing.stdout)
            self.assertFalse(locked.exists(), "nothing restarts when a target is not deployed")

    def test_observe_reads_the_deployed_stack_without_interpolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="compose-observe-test-") as directory:
            work = Path(directory)
            komodo = work / "komodo"
            stack = komodo / "stacks" / "home-lab"
            (stack / "services").mkdir(parents=True)
            (stack / "docker-compose.yml").write_text(
                "include:\n  - ./services/worker.yml\n  - ./services/portal.yml\n", encoding="utf-8")
            # A variable the rendered production.env no longer defines must not matter.
            (stack / "services" / "worker.yml").write_text(
                "services:\n  worker:\n    environment:\n      KEY: ${RETIRED_KEY:?gone}\n"
                "    ports:\n      - ${WORKER_IP}:9119:9119\n", encoding="utf-8")
            (stack / "services" / "portal.yml").write_text(
                "services:\n  portal: {}\n  portal-gate:\n    network_mode: service:portal\n",
                encoding="utf-8")
            containers = [
                {"name": "worker", "service": "worker"},
                {"name": "portal", "service": "portal"},
                {"name": "portal-gate", "service": "portal-gate", "health": "running"},
            ]

            def observe(fixture: list[dict]) -> subprocess.CompletedProcess[str]:
                fake_docker = _fake_docker(work, fixture, working_dir=str(stack))
                return _run_play(work, [{
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "ansible_become": False,
                        "ansible_python_interpreter": shutil.which("python3"),
                        "compose_native_docker_bin": str(fake_docker),
                        "compose_native_komodo_root": f"{komodo}/",
                        "compose_native_required_healthy_containers": ["portal"],
                    },
                    "tasks": [
                        {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "observe"}},
                        {"ansible.builtin.assert": {"that": [
                            "compose_native_observed_services | sort == ['portal', 'portal-gate', 'worker']",
                            f"compose_native_observed_dir == '{stack}'",
                        ]}},
                    ],
                }])

            ok = observe(containers)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            stopped = observe([{**containers[0], "running": False}, *containers[1:]])
            self.assertNotEqual(stopped.returncode, 0)
            self.assertIn("Declared and running Compose services differ.", stopped.stdout)


if __name__ == "__main__":
    unittest.main()
