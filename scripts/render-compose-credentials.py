#!/usr/bin/env python3
"""Validate SOPS credential authorities against JSON Schema and render Compose files via gomplate.

Never echoes decrypted values in stdout, stderr, or exception messages.
Supports standalone host delivery (--credentials-dir + --env-file),
controller-side staging for Ansible (--stage-dir), and Compose validation (--env-only).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any

from jsonschema import Draft202012Validator

SINGLE_LINE = re.compile(r"^[^ \t\r\n\x00](?:[^\r\n\x00]*[^ \t\r\n\x00])?$")
ENV_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
FORBIDDEN_ENV_KEYS = frozenset({"VAULTWARDEN_SSO_CLIENT_ID", "VAULTWARDEN_SSO_CLIENT_SECRET"})


class CredentialError(ValueError):
    """Fixed-reason refusal that never embeds secret or parser input values."""


def _parse_config_env(path: Path) -> set[str]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CredentialError("config_env_unreadable") from exc
    if not raw.endswith("\n") or "\r" in raw or "\x00" in raw:
        raise CredentialError("invalid_config_env")
    keys: set[str] = set()
    for line in raw[:-1].split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = ENV_LINE.match(line)
        if not match or match[1] in keys:
            raise CredentialError("invalid_config_env")
        keys.add(match[1])
    if keys & FORBIDDEN_ENV_KEYS:
        raise CredentialError("duplicate_oidc_authority")
    return keys


def _decrypt_sops_json(sops_bin: str, path: Path, env: dict[str, str], cwd: Path) -> dict[str, Any]:
    result = subprocess.run(
        [sops_bin, "--decrypt", "--output-type", "json", str(path)],
        cwd=cwd,
        env=env,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise CredentialError("sops_decrypt_failed")
    try:
        data = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CredentialError("invalid_sops_json") from exc
    if not isinstance(data, dict):
        raise CredentialError("invalid_sops_json")
    return data


def _load_json(path: Path, reason: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CredentialError(reason) from exc


def _validate_bundle(
    root: Path,
    schema: dict[str, Any],
    bundle: dict[str, Any],
    config_env_keys: set[str],
) -> None:
    validator = Draft202012Validator(schema)
    error = next(validator.iter_errors(bundle), None)
    if error is not None:
        location = ".".join(str(part) for part in error.absolute_path) or "root"
        raise CredentialError(f"schema_validation_failed:{location}")

    bindings = bundle["bindings"]
    production = bundle["production"]

    sops_env_keys = set(bindings["sops_environment_keys"])
    if sops_env_keys & config_env_keys:
        raise CredentialError("duplicate_config_env_key")
    if sops_env_keys & FORBIDDEN_ENV_KEYS:
        raise CredentialError("duplicate_oidc_authority")
    for key in sops_env_keys:
        val = production.get(key)
        if not isinstance(val, str) or SINGLE_LINE.fullmatch(val) is None:
            raise CredentialError(f"invalid_sops_env_value:{key}")

    seen_paths: set[str] = set()
    root_resolved = root.resolve()
    for entry in bindings["files"]:
        path = entry["path"]
        if path in seen_paths:
            raise CredentialError("duplicate_credential_path")
        seen_paths.add(path)
        if "key" in entry:
            val = production.get(entry["key"])
            if not isinstance(val, str) or SINGLE_LINE.fullmatch(val) is None:
                raise CredentialError(f"invalid_raw_credential:{entry['key']}")
        else:
            tmpl = (root / entry["template"]).resolve()
            if not tmpl.is_relative_to(root_resolved) or not tmpl.is_file():
                raise CredentialError("missing_credential_template")


def _write_private_json(directory: Path, name: str, payload: Any) -> Path:
    path = directory / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


def _render_gomplate(
    gomplate_bin: str,
    template_path: Path,
    datasources: dict[str, Path],
    extra_env: dict[str, str],
    cwd: Path,
) -> bytes:
    cmd = [gomplate_bin, "-f", str(template_path)]
    for name, path in datasources.items():
        cmd.extend(["-d", f"{name}={path.as_uri()}"])
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/var/empty"),
        **extra_env,
    }
    try:
        result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, check=False)
    except OSError as exc:
        raise CredentialError("gomplate_binary_unavailable") from exc
    if result.returncode != 0:
        raise CredentialError(f"gomplate_render_failed:{template_path.name}")
    return result.stdout


def _check_safe_target(target: Path, expected_uid: int, expected_mode: int) -> None:
    try:
        meta = target.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
        raise CredentialError(f"unsafe_target_file:{target.name}")
    if meta.st_uid != expected_uid:
        raise CredentialError(f"unsafe_target_owner:{target.name}")
    if stat.S_IMODE(meta.st_mode) not in {expected_mode, 0o600}:
        raise CredentialError(f"unsafe_target_mode:{target.name}")


def _atomic_write(
    target: Path,
    content: bytes,
    *,
    mode: int,
    uid: int | None = None,
    gid: int | None = None,
) -> bool:
    if target.exists():
        meta = target.lstat()
        same_bytes = target.read_bytes() == content
        same_mode = stat.S_IMODE(meta.st_mode) == mode
        same_uid = uid is None or meta.st_uid == uid
        same_gid = gid is None or meta.st_gid == gid
        if same_bytes and same_mode and same_uid and same_gid:
            return False

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cred-", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        if uid is not None or gid is not None:
            cur_uid = -1 if uid is None else uid
            cur_gid = -1 if gid is None else gid
            if os.geteuid() == 0 or (
                (cur_uid in (-1, os.getuid())) and (cur_gid in (-1, os.getgid()))
            ):
                os.chown(tmp_path, cur_uid, cur_gid)
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return True


def render_all(
    *,
    root: Path,
    sops_bin: str,
    gomplate_bin: str,
    age_key_file: str | None,
    inputs_dir: Path | None,
    credentials_dir: Path | None,
    env_file: Path | None,
    stage_dir: Path | None,
    env_only: bool,
    owner_override: int | None,
    group_override: int | None,
) -> dict[str, Any]:
    bindings = _load_json(root / "services/credentials.json", "invalid_credentials_json")
    schema = _load_json(root / "services/credentials.schema.json", "invalid_credentials_schema")
    oidc_desired = _load_json(root / "infrastructure/tofu/authentik/desired.json", "invalid_oidc_desired")
    config_env_path = root / "services/config.env"
    config_env_keys = _parse_config_env(config_env_path)

    if inputs_dir is not None:
        production = _load_json(inputs_dir / "production.json", "invalid_sops_json")
        oidc_secrets = _load_json(inputs_dir / "oidc_secrets.json", "invalid_sops_json")
        cli_proxy = _load_json(inputs_dir / "cli_proxy.json", "invalid_sops_json")
    else:
        sops_env = os.environ.copy()
        if age_key_file:
            sops_env["SOPS_AGE_KEY_FILE"] = age_key_file
        if not sops_env.get("SOPS_AGE_KEY_FILE"):
            raise CredentialError("missing_age_key_file")
        production = _decrypt_sops_json(sops_bin, root / "secrets/production.sops.yaml", sops_env, root)
        oidc_secrets = _decrypt_sops_json(
            sops_bin, root / "infrastructure/tofu/authentik/client-secrets.sops.json", sops_env, root
        )
        cli_proxy = _decrypt_sops_json(sops_bin, root / "secrets/cli-proxy-api.sops.yaml", sops_env, root)

    bundle = {
        "bindings": bindings,
        "production": production,
        "oidc_secrets": oidc_secrets,
        "oidc_desired": oidc_desired,
        "cli_proxy": cli_proxy,
    }
    _validate_bundle(root, schema, bundle, config_env_keys)

    shm_dir = Path("/dev/shm") if Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK) else None
    with tempfile.TemporaryDirectory(prefix="compose-creds-", dir=shm_dir) as tmp:
        tmp_dir = Path(tmp)
        os.chmod(tmp_dir, 0o700)
        datasources = {
            name: _write_private_json(tmp_dir, f"{name}.json", payload)
            for name, payload in bundle.items()
        }
        extra_env = {"CONFIG_ENV_PATH": str(config_env_path.resolve())}

        rendered_env = _render_gomplate(
            gomplate_bin,
            root / "services/data/credentials/production.env.tmpl",
            datasources,
            extra_env,
            root,
        )

        rendered_files: list[tuple[dict[str, Any], bytes]] = []
        if not env_only:
            for entry in bindings["files"]:
                if "key" in entry:
                    content = production[entry["key"]].encode("utf-8")
                else:
                    content = _render_gomplate(
                        gomplate_bin, root / entry["template"], datasources, extra_env, root
                    )
                rendered_files.append((entry, content))

    files_changed = 0
    env_changed = False

    if stage_dir is not None:
        stage_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(stage_dir, 0o700)
        staged_creds = stage_dir / "credentials"
        staged_creds.mkdir(parents=True, exist_ok=True)
        os.chmod(staged_creds, 0o700)
        for entry, content in rendered_files:
            target = staged_creds / Path(entry["path"]).name
            if _atomic_write(target, content, mode=0o600):
                files_changed += 1
        env_changed = _atomic_write(stage_dir / "production.env", rendered_env, mode=0o600)
        return {"changed": bool(files_changed or env_changed), "files_changed": files_changed, "env_changed": env_changed}

    # Validate all target paths before writing anything in host mode.
    if not env_only:
        assert credentials_dir is not None
        for entry, _ in rendered_files:
            target = credentials_dir / Path(entry["path"]).name
            uid = owner_override if owner_override is not None else int(entry["owner"])
            mode = int(entry["mode"], 8)
            _check_safe_target(target, uid, mode)
    if env_file is not None:
        env_uid = owner_override if owner_override is not None else 0
        _check_safe_target(env_file, env_uid, 0o600)

    if not env_only:
        assert credentials_dir is not None
        for entry, content in rendered_files:
            target = credentials_dir / Path(entry["path"]).name
            uid = owner_override if owner_override is not None else int(entry["owner"])
            gid = group_override if group_override is not None else int(entry["group"])
            mode = int(entry["mode"], 8)
            if _atomic_write(target, content, mode=mode, uid=uid, gid=gid):
                files_changed += 1

    if env_file is not None:
        env_uid = owner_override if owner_override is not None else 0
        env_gid = group_override if group_override is not None else 0
        env_changed = _atomic_write(env_file, rendered_env, mode=0o600, uid=env_uid, gid=env_gid)

    return {"changed": bool(files_changed or env_changed), "files_changed": files_changed, "env_changed": env_changed}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--sops-bin", default="sops")
    parser.add_argument("--gomplate-bin", default="gomplate")
    parser.add_argument("--age-key-file", default=None)
    parser.add_argument("--inputs-dir", type=Path, default=None)
    parser.add_argument("--credentials-dir", type=Path, default=None)
    parser.add_argument("--env-file", type=Path, default=None)
    parser.add_argument("--stage-dir", type=Path, default=None)
    parser.add_argument("--env-only", action="store_true")
    parser.add_argument("--owner-override", type=int, default=None)
    parser.add_argument("--group-override", type=int, default=None)
    args = parser.parse_args()

    if args.stage_dir is None and not args.env_only and args.credentials_dir is None:
        parser.error("Provide --stage-dir, --credentials-dir, or --env-only with --env-file")
    if args.env_only and args.env_file is None:
        parser.error("--env-only requires --env-file")

    try:
        summary = render_all(
            root=args.root,
            sops_bin=args.sops_bin,
            gomplate_bin=args.gomplate_bin,
            age_key_file=args.age_key_file,
            inputs_dir=args.inputs_dir,
            credentials_dir=args.credentials_dir,
            env_file=args.env_file,
            stage_dir=args.stage_dir,
            env_only=args.env_only,
            owner_override=args.owner_override,
            group_override=args.group_override,
        )
    except CredentialError as exc:
        print(f"compose_credentials=refused reason={exc}", file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
