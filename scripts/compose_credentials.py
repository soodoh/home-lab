"""Project and validate Compose credential bindings from encrypted authorities.

Pure controller-side projection: never writes files, never invokes SOPS, and
never echoes secret values in error messages. Both local validation
(check-compose-with-sops.py) and Managed publication (credentials.yml) cross
this single interface.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

KEY_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CLIENT_ID = re.compile(r"^[A-Za-z0-9_-]+$")
CLIENT_SECRET = re.compile(r"^[A-Za-z0-9_-]{48,}$")
WIREGUARD_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
AWS_ACCESS_KEY = re.compile(r"^[A-Z0-9]+$")
AWS_SECRET_KEY = re.compile(r"^[A-Za-z0-9/+=]+$")
ASCII_TOKEN = re.compile(r"^[!-~]+$")


class CredentialError(ValueError):
    """Fixed-reason refusal that never embeds secret or parser input values."""


def _require_mapping(value: Any, reason: str = "invalid_credential_input") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CredentialError(reason)
    return value


def _require_key(mapping: dict[str, Any], key: str, reason: str = "invalid_credential_input") -> Any:
    if key not in mapping:
        raise CredentialError(reason)
    return mapping[key]


def _require_list(value: Any, reason: str = "invalid_credential_input") -> list[Any]:
    if not isinstance(value, list):
        raise CredentialError(reason)
    return value


def _require_string(value: Any, reason: str) -> str:
    if not isinstance(value, str):
        raise CredentialError(reason)
    return value


def _require_string_list(value: Any, reason: str = "invalid_credential_input") -> list[str]:
    items = _require_list(value, reason)
    if any(not isinstance(item, str) for item in items):
        raise CredentialError(reason)
    return items


def _validate_ipv4_cidrs(value: Any) -> None:
    text = _require_string(value, "invalid_wireguard_addresses")
    parts = text.split(",")
    if not parts or any(not part for part in parts):
        raise CredentialError("invalid_wireguard_addresses")
    for part in parts:
        if "/" not in part:
            raise CredentialError("invalid_wireguard_addresses")
        address, prefix = part.split("/", 1)
        if not (prefix.isascii() and prefix.isdigit()) or not (0 <= int(prefix) <= 32):
            raise CredentialError("invalid_wireguard_addresses")
        if len(prefix) > 1 and prefix.startswith("0"):
            raise CredentialError("invalid_wireguard_addresses")
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            raise CredentialError("invalid_wireguard_addresses") from None


def _derived_forbidden_keys(authorities: dict[str, Any]) -> tuple[str, ...]:
    derived_files = _require_mapping(_require_key(authorities, "derived_files"))
    forbidden: list[str] = []
    for target_key, spec in derived_files.items():
        if not isinstance(target_key, str) or KEY_NAME.fullmatch(target_key) is None:
            raise CredentialError("invalid_credential_input")
        spec = _require_mapping(spec)
        forbidden.append(target_key)
        if "forbidden_production_keys" in spec:
            forbidden.extend(_require_string_list(spec["forbidden_production_keys"], "invalid_credential_input"))
    return tuple(dict.fromkeys(forbidden))


def _oidc_env_binding(authorities: dict[str, Any]) -> tuple[str, str, tuple[str, ...]]:
    oidc_spec = _require_mapping(_require_key(authorities, "oidc", "invalid_oidc_binding"), "invalid_oidc_binding")
    oidc_env = _require_mapping(_require_key(oidc_spec, "environment_client_id", "invalid_oidc_binding"), "invalid_oidc_binding")
    env_key = _require_string(_require_key(oidc_env, "env_key", "invalid_oidc_binding"), "invalid_oidc_binding")
    if KEY_NAME.fullmatch(env_key) is None:
        raise CredentialError("invalid_oidc_binding")
    provider_id = _require_string(_require_key(oidc_env, "provider", "invalid_oidc_binding"), "invalid_oidc_binding")
    forbidden_oidc = tuple(
        _require_string_list(_require_key(oidc_env, "forbidden_production_keys", "invalid_oidc_binding"), "invalid_oidc_binding")
    )
    return env_key, provider_id, forbidden_oidc


def forbidden_environment_keys(bindings: dict[str, Any]) -> tuple[str, ...]:
    """Return every authority-owned key that must never leak from production or caller env."""
    bindings = _require_mapping(bindings)
    authorities = _require_mapping(_require_key(bindings, "authorities"))
    env_key, _, oidc_forbidden = _oidc_env_binding(authorities)
    derived_forbidden = _derived_forbidden_keys(authorities)
    return tuple(dict.fromkeys((env_key, *oidc_forbidden, *derived_forbidden)))


def render_environment(
    production_dotenv: str,
    bindings: dict[str, Any],
    oidc_desired: dict[str, Any],
) -> str:
    """Filter native SOPS dotenv serialization using declarative bindings."""
    bindings = _require_mapping(bindings)
    oidc_desired = _require_mapping(oidc_desired)
    if not isinstance(production_dotenv, str) or not production_dotenv.endswith("\n"):
        raise CredentialError("invalid_dotenv_newline")
    if "\r" in production_dotenv or "\x00" in production_dotenv:
        raise CredentialError("invalid_dotenv_entry")
    keys = _require_string_list(_require_key(bindings, "environment_keys", "invalid_environment_keys"), "invalid_environment_keys")
    if any(KEY_NAME.fullmatch(key) is None for key in keys) or len(keys) != len(set(keys)):
        raise CredentialError("invalid_environment_keys")

    authorities = _require_mapping(_require_key(bindings, "authorities"))
    env_key, provider_id, forbidden_oidc = _oidc_env_binding(authorities)
    forbidden_derived = _derived_forbidden_keys(authorities)
    oauth_providers = _require_mapping(_require_key(oidc_desired, "oauthProviders", "invalid_oidc_client_id"), "invalid_oidc_client_id")
    provider_desired = _require_mapping(_require_key(oauth_providers, provider_id, "invalid_oidc_client_id"), "invalid_oidc_client_id")
    client_id = _require_string(_require_key(provider_desired, "client_id", "invalid_oidc_client_id"), "invalid_oidc_client_id")
    if CLIENT_ID.fullmatch(client_id) is None:
        raise CredentialError("invalid_oidc_client_id")

    lines: dict[str, str] = {}
    for line in production_dotenv[:-1].split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=", line)
        if not match or match[1] in lines:
            raise CredentialError("invalid_dotenv_entry")
        lines[match[1]] = line

    if env_key in lines or env_key in keys or any(key in lines or key in keys for key in forbidden_oidc):
        raise CredentialError("duplicate_oidc_authority")
    if any(key in lines or key in keys for key in forbidden_derived):
        raise CredentialError("duplicate_derived_authority")
    if any(key not in lines for key in keys):
        raise CredentialError("missing_environment_key")

    selected = [lines[key] for key in keys]
    selected.append(f"{env_key}={client_id}")
    return "\n".join(selected) + "\n"


def _validate_oidc(
    authorities: dict[str, Any],
    production_secrets: dict[str, Any],
    oidc_secrets: dict[str, Any],
    oidc_desired: dict[str, Any],
) -> tuple[set[str], dict[str, Any]]:
    oidc_spec = _require_mapping(_require_key(authorities, "oidc", "invalid_oidc_binding"), "invalid_oidc_binding")
    expected_schema_version = _require_key(oidc_spec, "schema_version", "invalid_oidc_schema_version")
    actual_schema_version = oidc_secrets.get("schemaVersion")
    if (
        isinstance(expected_schema_version, bool)
        or not isinstance(expected_schema_version, int)
        or isinstance(actual_schema_version, bool)
        or actual_schema_version != expected_schema_version
    ):
        raise CredentialError("invalid_oidc_schema_version")

    desired_oauth = _require_mapping(_require_key(oidc_desired, "oauthProviders", "invalid_oidc_client_id"), "invalid_oidc_client_id")
    secret_oauth = _require_mapping(_require_key(oidc_secrets, "oauthProviders", "invalid_oidc_client_secret"), "invalid_oidc_client_secret")
    providers = _require_string_list(_require_key(oidc_spec, "providers", "invalid_oidc_binding"), "invalid_oidc_binding")
    validated_oidc_providers = set(providers)
    for provider_id in providers:
        desired_provider = _require_mapping(_require_key(desired_oauth, provider_id, "invalid_oidc_client_id"), "invalid_oidc_client_id")
        secret_provider = _require_mapping(_require_key(secret_oauth, provider_id, "invalid_oidc_client_secret"), "invalid_oidc_client_secret")
        desired_id = _require_string(_require_key(desired_provider, "client_id", "invalid_oidc_client_id"), "invalid_oidc_client_id")
        secret = _require_string(_require_key(secret_provider, "client_secret", "invalid_oidc_client_secret"), "invalid_oidc_client_secret")
        if CLIENT_ID.fullmatch(desired_id) is None:
            raise CredentialError("invalid_oidc_client_id")
        if CLIENT_SECRET.fullmatch(secret) is None:
            raise CredentialError("invalid_oidc_client_secret")

    env_key, env_provider, forbidden_oidc = _oidc_env_binding(authorities)
    if env_provider not in validated_oidc_providers:
        raise CredentialError("unvalidated_oidc_provider")
    if env_key in production_secrets or any(key in production_secrets for key in forbidden_oidc):
        raise CredentialError("duplicate_oidc_authority")

    return validated_oidc_providers, secret_oauth


def _validate_aws(authorities: dict[str, Any], production_secrets: dict[str, Any]) -> None:
    aws_spec = _require_mapping(_require_key(authorities, "aws_credentials"))
    access_key_name = _require_string(_require_key(aws_spec, "access_key_id"), "invalid_aws_credentials")
    secret_key_name = _require_string(_require_key(aws_spec, "secret_access_key"), "invalid_aws_credentials")
    access_key = _require_string(production_secrets.get(access_key_name), "invalid_aws_credentials")
    secret_key = _require_string(production_secrets.get(secret_key_name), "invalid_aws_credentials")
    if AWS_ACCESS_KEY.fullmatch(access_key) is None or AWS_SECRET_KEY.fullmatch(secret_key) is None:
        raise CredentialError("invalid_aws_credentials")


def _validate_wireguard(authorities: dict[str, Any], production_secrets: dict[str, Any]) -> None:
    for pair in _require_list(_require_key(authorities, "wireguard_pairs")):
        pair = _require_mapping(pair)
        wg_key_name = _require_string(_require_key(pair, "key", "invalid_wireguard_key"), "invalid_wireguard_key")
        wg_addr_name = _require_string(_require_key(pair, "addresses", "invalid_wireguard_addresses"), "invalid_wireguard_addresses")
        private_key = _require_string(production_secrets.get(wg_key_name), "invalid_wireguard_key")
        if WIREGUARD_KEY.fullmatch(private_key) is None:
            raise CredentialError("invalid_wireguard_key")
        _validate_ipv4_cidrs(production_secrets.get(wg_addr_name))


def _project_derived_files(
    authorities: dict[str, Any],
    production_secrets: dict[str, Any],
    validated_oidc_providers: set[str],
    secret_oauth: dict[str, Any],
    servarr_secrets: dict[str, Any],
) -> dict[str, Any]:
    projected = dict(production_secrets)
    derived_files = _require_mapping(_require_key(authorities, "derived_files"))
    for target_key, spec in derived_files.items():
        if not isinstance(target_key, str) or KEY_NAME.fullmatch(target_key) is None:
            raise CredentialError("invalid_credential_input")
        spec = _require_mapping(spec)
        if target_key in production_secrets:
            raise CredentialError("duplicate_derived_authority")
        if "forbidden_production_keys" in spec:
            for forbidden_key in _require_string_list(spec["forbidden_production_keys"], "invalid_credential_input"):
                if forbidden_key in production_secrets:
                    raise CredentialError("duplicate_derived_authority")
        authority = _require_string(_require_key(spec, "authority", "unknown_credential_authority"), "unknown_credential_authority")
        if authority == "oidc":
            provider_id = _require_string(_require_key(spec, "provider", "invalid_oidc_binding"), "invalid_oidc_binding")
            field = _require_string(_require_key(spec, "field", "invalid_derived_secret"), "invalid_derived_secret")
            if provider_id not in validated_oidc_providers:
                raise CredentialError("unvalidated_oidc_provider")
            if field != "client_secret":
                raise CredentialError("invalid_derived_secret")
            value = _require_string(
                _require_key(secret_oauth[provider_id], field, "invalid_derived_secret"),
                "invalid_derived_secret",
            )
        elif authority == "servarr":
            indexers = _require_mapping(_require_key(servarr_secrets, "indexers", "invalid_derived_secret"), "invalid_derived_secret")
            indexer_key = _require_string(_require_key(spec, "indexer", "invalid_derived_secret"), "invalid_derived_secret")
            field = _require_string(_require_key(spec, "field", "invalid_derived_secret"), "invalid_derived_secret")
            indexer = _require_mapping(_require_key(indexers, indexer_key, "invalid_derived_secret"), "invalid_derived_secret")
            value = _require_string(_require_key(indexer, field, "invalid_derived_secret"), "invalid_derived_secret")
            if ASCII_TOKEN.fullmatch(value) is None or any(ch in value for ch in "\r\n\x00"):
                raise CredentialError("invalid_servarr_secret")
            prefix = spec.get("forbidden_prefix")
            if prefix is not None:
                prefix = _require_string(prefix, "invalid_credential_input")
                if prefix and value.startswith(prefix):
                    raise CredentialError("invalid_servarr_secret_prefix")
        else:
            raise CredentialError("unknown_credential_authority")
        projected[target_key] = value
    return projected


def _validate_raw_files(bindings: dict[str, Any], projected: dict[str, Any]) -> None:
    for item in _require_list(_require_key(bindings, "files")):
        item = _require_mapping(item)
        has_key = "key" in item
        has_template = "template" in item
        if has_key == has_template:
            raise CredentialError("invalid_credential_input")
        if has_template:
            template = _require_string(item["template"], "invalid_credential_input")
            if not template or template.strip() != template or any(ch in template for ch in "\r\n\x00"):
                raise CredentialError("invalid_credential_input")
            continue
        key = _require_string(item["key"], "invalid_raw_credential")
        value = _require_string(projected.get(key), "invalid_raw_credential")
        if not value or value.strip() != value or any(ch in value for ch in "\r\n\x00"):
            raise CredentialError("invalid_raw_credential")


def project_credentials(
    bindings: dict[str, Any],
    production_secrets: dict[str, Any],
    production_dotenv: str,
    oidc_secrets: dict[str, Any],
    oidc_desired: dict[str, Any],
    servarr_secrets: dict[str, Any],
) -> dict[str, Any]:
    """Validate all cross-authority bindings and project runtime secrets + env."""
    bindings = _require_mapping(bindings)
    production_secrets = _require_mapping(production_secrets)
    oidc_secrets = _require_mapping(oidc_secrets)
    oidc_desired = _require_mapping(oidc_desired)
    servarr_secrets = _require_mapping(servarr_secrets)

    authorities = _require_mapping(_require_key(bindings, "authorities"))
    validated_oidc_providers, secret_oauth = _validate_oidc(
        authorities, production_secrets, oidc_secrets, oidc_desired,
    )

    env_keys = _require_string_list(_require_key(bindings, "environment_keys", "invalid_environment_keys"), "invalid_environment_keys")
    if any(key not in production_secrets for key in env_keys):
        raise CredentialError("missing_environment_key")

    _validate_aws(authorities, production_secrets)
    _validate_wireguard(authorities, production_secrets)
    projected = _project_derived_files(
        authorities, production_secrets, validated_oidc_providers, secret_oauth, servarr_secrets,
    )
    _validate_raw_files(bindings, projected)
    environment = render_environment(production_dotenv, bindings, oidc_desired)
    return {
        "production_secrets": projected,
        "environment": environment,
    }
