#!/usr/bin/env python3
"""Exercise native Ansible Compose credential rendering, pruning, and runtime-path behavior."""

import configparser
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
BINDINGS = json.loads((ROOT / "services/credentials.json").read_text())


def _synthetic_production() -> dict[str, str]:
    values = {key: f"synthetic-{key}@example.invalid" for key in BINDINGS["sops_environment_keys"]}
    values.update({
        item["key"]: 'synthetic-$value-"quoted"-\\tail'
        for item in BINDINGS["files"]
        if "key" in item and item.get("source", "production") == "production"
    })
    for prefix in ("WIREGUARD", "WIREGUARD_COMICS"):
        values[f"{prefix}_PRIVATE_KEY"] = "A" * 43 + "="
        values[f"{prefix}_ADDRESSES"] = "10.2.0.2/32"
    values["TRAEFIK_TAILNET_AWS_ACCESS_KEY_ID"] = "ASYNTHETICKEY12345678"
    values["TRAEFIK_TAILNET_AWS_SECRET_ACCESS_KEY"] = "SyntheticKey/With+Base64=Characters12345678"
    values["OPENFIT_SECRET"] = "sec$HOME'quote\\slash"
    values["OPENFIT_ADMIN_USER"] = "openfit-admin@example.invalid"
    values["OPENFIT_ADMIN_PASSWORD"] = 'pw"with$dollar\\slash # hash'
    return values


def _make_age_key(work: Path) -> tuple[Path, str, str]:
    age_keygen = shutil.which("age-keygen")
    sops_bin = shutil.which("sops")
    if not age_keygen or not sops_bin:
        raise RuntimeError("Native SOPS tests require age-keygen and sops on PATH")
    age_key = work / "age.key"
    subprocess.run([age_keygen, "-o", str(age_key)], check=True, capture_output=True)
    age_key.chmod(0o600)
    recipient = subprocess.run([age_keygen, "-y", str(age_key)], check=True, capture_output=True, text=True).stdout.strip()
    return age_key, recipient, sops_bin


def _encrypt_sops(work: Path, sops_bin: str, recipient: str, name: str, payload: dict, fmt: str) -> Path:
    plain = work / f"plain-{name}.{fmt}"
    enc = work / f"{name}.sops.{fmt}"
    plain.write_text(json.dumps(payload) if fmt == "json" else yaml.safe_dump(payload), encoding="utf-8")
    try:
        subprocess.run(
            [sops_bin, "--encrypt", "--age", recipient, "--input-type", fmt, "--output-type", fmt, "--output", str(enc), str(plain)],
            cwd=work,
            check=True,
            capture_output=True,
        )
    finally:
        plain.unlink(missing_ok=True)
    return enc


def _run_play(work: Path, playbook: list[dict], *, extra_args: list[str] | None = None, expected: int = 0) -> subprocess.CompletedProcess[str]:
    playbook_path = work / "play.yml"
    playbook_path.write_text(yaml.safe_dump(playbook, sort_keys=False))
    env = {
        **os.environ,
        "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"),
        "ANSIBLE_LOCAL_TEMP": str(work / "ansible"),
        "ANSIBLE_NOCOLOR": "1",
    }
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook_path), *(extra_args or [])],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )


class NativeFileRendering(unittest.TestCase):
    def test_rendering_permissions_idempotency_and_wireguard_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-credential-test-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            credentials = copy.deepcopy(BINDINGS)
            for item in credentials["files"]:
                item.update(path=str(work / Path(item["path"]).name), owner=uid, group=gid)
            production = _synthetic_production()
            oidc_secrets = {
                "schemaVersion": 2,
                "oauthProviders": {
                    "47": {"client_secret": "s" * 64},
                    "hermes": {"client_secret": "h" * 64},
                    "uchiyomi": {"client_secret": "u" * 64},
                    "uchiyomi-x": {"client_secret": "x" * 64},
                },
            }
            cli_proxy = {"API_KEY": 'synthetic-"api"', "MANAGEMENT_KEY": "synthetic-$management"}

            age_key, recipient, sops_bin = _make_age_key(work)
            prod_sops = work / "production.sops.yaml"
            oidc_sops = _encrypt_sops(work, sops_bin, recipient, "client-secrets", oidc_secrets, "json")
            cli_sops = _encrypt_sops(work, sops_bin, recipient, "cli-proxy-api", cli_proxy, "yaml")
            environment_path = work / "production.env"
            playbook = [{
                "name": "Exercise native credential rendering",
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_controller_root": str(ROOT),
                    "compose_native_credentials_dir": str(work),
                    "compose_native_credentials": credentials,
                    "compose_native_sops_file": str(prod_sops),
                    "compose_native_authentik_sops_file": str(oidc_sops),
                    "compose_native_cli_proxy_sops_file": str(cli_sops),
                    "compose_native_sops_binary": sops_bin,
                    "compose_native_sops_age_keyfile": str(age_key),
                    "compose_native_runtime_env_path": str(environment_path),
                    "compose_native_runtime_env_owner": uid,
                    "compose_native_runtime_env_group": gid,
                },
                "tasks": [
                    {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "credentials"}},
                ],
            }]

            def render(values: dict[str, str], expected_status: int = 0) -> str:
                _encrypt_sops(work, sops_bin, recipient, "production", values, "yaml")
                result = _run_play(work, playbook)
                self.assertEqual(result.returncode, expected_status, result.stdout + result.stderr)
                return result.stdout + result.stderr

            desired = json.loads((ROOT / "infrastructure/tofu/authentik/desired.json").read_text())
            first = render(production)
            self.assertNotRegex(first, r"changed=0\s")
            for item in credentials["files"]:
                path = Path(item["path"])
                self.assertEqual(path.stat().st_mode & 0o777, int(item["mode"], 8))
                if "key" in item and item.get("source", "production") == "production":
                    self.assertEqual(path.read_bytes(), production[item["key"]].encode())

            self.assertEqual((work / "vaultwarden-sso-client-secret").read_text(), "s" * 64)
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
            cli = yaml.safe_load((work / "cli-proxy-api-config.yaml").read_text())
            self.assertEqual(cli["api-keys"], ['synthetic-"api"'])
            self.assertEqual(cli["remote-management"]["secret-key"], "synthetic-$management")

            bun_bin = shutil.which("bun")
            if bun_bin:
                bun_work = work / "bun-check"
                bun_work.mkdir()
                shutil.copyfile(work / "openfit.env", bun_work / ".env")
                bun_out = subprocess.run(
                    [bun_bin, "-e", "console.log(JSON.stringify([process.env.BETTER_AUTH_SECRET, process.env.ADMIN_USER, process.env.ADMIN_PASSWORD]))"],
                    cwd=bun_work,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertEqual(
                    json.loads(bun_out),
                    [production["OPENFIT_SECRET"], production["OPENFIT_ADMIN_USER"], production["OPENFIT_ADMIN_PASSWORD"]],
                )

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
                | {"VAULTWARDEN_SSO_CLIENT_ID", "HERMES_DASHBOARD_OIDC_CLIENT_SECRET", "CLI_PROXY_API_KEY"},
            )
            self.assertEqual(env_lines["HERMES_DASHBOARD_OIDC_CLIENT_SECRET"], json.dumps("h" * 64))
            self.assertEqual(env_lines["CLI_PROXY_API_KEY"], json.dumps(cli_proxy["API_KEY"]).replace("$", "$$"))
            self.assertEqual(environment_path.stat().st_mode & 0o777, 0o600)

            # Second run is idempotent
            self.assertRegex(render(production), r"changed=0\s")

            # IPv6 WireGuard address is refused before writing any credentials
            bad_wg = {**production, "WIREGUARD_ADDRESSES": "10.2.0.2/32,2a07:b944::2:2/128", "SONARR_API_KEY": "must-not-write"}
            out = render(bad_wg, expected_status=2)
            self.assertIn("invalid_wireguard_credential", out)
            self.assertEqual((work / "sonarr-api-key").read_text(), production["SONARR_API_KEY"])

    def test_community_sops_end_to_end_decryption_and_compose_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-sops-e2e-") as directory:
            work = Path(directory)
            uid, gid = str(os.getuid()), str(os.getgid())
            age_key, recipient, sops_bin = _make_age_key(work)

            production = _synthetic_production()
            oidc_secrets = {
                "schemaVersion": 2,
                "oauthProviders": {
                    "47": {"client_secret": "s" * 64},
                    "hermes": {"client_secret": "h" * 64},
                    "uchiyomi": {"client_secret": "u" * 64},
                    "uchiyomi-x": {"client_secret": "x" * 64},
                },
            }
            cli_proxy = {"API_KEY": 'synthetic-"api"', "MANAGEMENT_KEY": "synthetic-$management"}

            prod_sops = _encrypt_sops(work, sops_bin, recipient, "production", production, "yaml")
            oidc_sops = _encrypt_sops(work, sops_bin, recipient, "client-secrets", oidc_secrets, "json")
            cli_sops = _encrypt_sops(work, sops_bin, recipient, "cli-proxy-api", cli_proxy, "yaml")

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
                    {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "credentials"}},
                ],
            }])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((creds_dir / "vaultwarden-sso-client-secret").read_text(), "s" * 64)
            self.assertNotIn("s" * 64, result.stdout + result.stderr)
            self.assertNotIn("h" * 64, result.stdout + result.stderr)
            self.assertNotIn(cli_proxy["API_KEY"], result.stdout + result.stderr)

            env = {**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"), "ANSIBLE_LOCAL_TEMP": str(work / "ansible"), "ANSIBLE_NOCOLOR": "1"}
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
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(check_result.returncode, 0, check_result.stdout + check_result.stderr)
                self.assertIn("compose_configuration=valid", check_result.stdout)
                self.assertNotIn("s" * 64, check_result.stdout + check_result.stderr)

    def test_prunes_only_retired_regular_credential_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-credential-prune-test-") as directory:
            work = Path(directory)
            cred_dir = work / "credentials"
            cred_dir.mkdir(mode=0o700)
            declared = cred_dir / "prowlarr-api-key"
            declared.write_text("synthetic-declared", encoding="utf-8")
            retired = cred_dir / "mam-initial-id"
            retired.write_text("synthetic-retired", encoding="utf-8")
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
                },
                "tasks": [
                    {"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "prune-credentials"}},
                ],
            }])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(declared.is_file())
            self.assertFalse(retired.exists())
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
            age_key, recipient, sops_bin = _make_age_key(work)
            new_secret = "H" * 52
            authentik_sops = _encrypt_sops(
                work,
                sops_bin,
                recipient,
                "client-secrets",
                {
                    "schemaVersion": 2,
                    "oauthProviders": {"21": {"client_secret": new_secret}},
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

    def test_locked_recreate_serializes_via_host_lock(self) -> None:
        import fcntl
        import sys

        with tempfile.TemporaryDirectory(prefix="compose-recreate-test-") as directory:
            work = Path(directory)
            lock_path = work / "host.lock"
            lock_path.write_text("", encoding="utf-8")
            captured = work / "compose-args.json"

            fake_compose = work / "fake-compose"
            fake_compose.write_text(
                f"""#!{sys.executable}
import json, sys
from pathlib import Path
Path({str(captured)!r}).write_text(json.dumps(sys.argv[1:]))
""",
                encoding="utf-8",
            )
            fake_compose.chmod(0o755)

            flock_bin = shutil.which("flock")
            if not flock_bin:
                fake_flock = work / "fake-flock"
                fake_flock.write_text(
                    f"""#!{sys.executable}
import fcntl, sys
fd = int(sys.argv[-1])
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    sys.exit(1)
""",
                    encoding="utf-8",
                )
                fake_flock.chmod(0o755)
                flock_bin = str(fake_flock)

            play = [{
                "hosts": "localhost",
                "gather_facts": False,
                "vars": {
                    "ansible_become": False,
                    "ansible_python_interpreter": shutil.which("python3"),
                    "compose_native_home": str(work),
                    "compose_native_host_lock_path": str(lock_path),
                    "compose_native_flock_bin": flock_bin,
                    "compose_native_flock_timeout": 1,
                    "compose_native_observed_cli": [str(fake_compose), "--project-name", "docker-compose"],
                    "compose_native_recreate_services": ["nextcloud-db", "nextcloud", "nextcloud-db"],
                },
                "tasks": [{"ansible.builtin.include_role": {"name": "compose_native", "tasks_from": "recreate"}}],
            }]

            # Contended lock must fail without running compose
            with lock_path.open("rb") as holder:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    blocked = _run_play(work, play)
                finally:
                    fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertFalse(captured.exists())

            # Uncontended lock runs force-recreate with deduplicated services
            ok = _run_play(work, play)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            argv = json.loads(captured.read_text(encoding="utf-8"))
            self.assertIn("--force-recreate", argv)
            self.assertEqual(argv[-2:], ["nextcloud-db", "nextcloud"])


if __name__ == "__main__":
    unittest.main()
