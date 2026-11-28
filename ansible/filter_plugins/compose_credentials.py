"""Controller-local Ansible filter adapter over scripts/compose_credentials.py.

Runs credential validation and projection strictly in controller process memory
without serializing decrypted authorities into a remote-style command payload.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from ansible.errors import AnsibleFilterError

_MODULE_PATH = Path(__file__).resolve().parents[2] / "scripts" / "compose_credentials.py"
_SPEC = importlib.util.spec_from_file_location("_home_lab_compose_credentials", _MODULE_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"Unable to load compose credentials helper from {_MODULE_PATH}")
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)


def compose_project_credentials(
    bindings: dict[str, Any],
    production_secrets: dict[str, Any],
    production_dotenv: str,
    oidc_secrets: dict[str, Any],
    oidc_desired: dict[str, Any],
    servarr_secrets: dict[str, Any],
) -> dict[str, Any]:
    """Validate and project Compose credential bindings in controller memory."""
    try:
        return _MODULE.project_credentials(
            bindings,
            production_secrets,
            production_dotenv,
            oidc_secrets,
            oidc_desired,
            servarr_secrets,
        )
    except (_MODULE.CredentialError, AttributeError, KeyError, TypeError, ValueError) as error:
        reason = str(error) if isinstance(error, _MODULE.CredentialError) else "invalid_credential_input"
        raise AnsibleFilterError(f"compose_credentials=refused reason={reason}") from None


class FilterModule:
    def filters(self) -> dict[str, Any]:
        return {
            "compose_project_credentials": compose_project_credentials,
        }
