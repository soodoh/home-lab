#!/usr/bin/env python3
"""Quietly validate Compose with its declared interpolation inputs, not secrets."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from compose_credentials import forbidden_environment_keys, render_environment

ROOT = Path(__file__).resolve().parent.parent


def decrypt(path: Path, output_type: str) -> str:
    result = subprocess.run(
        ["sops", "--decrypt", "--output-type", output_type, str(path)],
        capture_output=True,
    )
    if result.returncode:
        raise ValueError("Protected SOPS input is unavailable")
    return result.stdout.decode()


def main() -> None:
    if not os.environ.get("SOPS_AGE_KEY_FILE"):
        raise ValueError("SOPS_AGE_KEY_FILE is required")
    bindings = json.loads((ROOT / "services/credentials.json").read_text())
    desired = json.loads((ROOT / "infrastructure/tofu/authentik/desired.json").read_text())
    production = decrypt(ROOT / "secrets/production.sops.yaml", "dotenv")
    content = render_environment(production, bindings, desired)
    forbidden = forbidden_environment_keys(bindings)
    with tempfile.TemporaryDirectory(prefix="compose-validation-") as directory:
        path = Path(directory) / "production.env"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as output:
            output.write(content)
        environment = os.environ.copy()
        for key in re.findall(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", production):
            environment.pop(key, None)
        for key in forbidden:
            environment.pop(key, None)
        result = subprocess.run(
            ["docker", "compose", "--env-file", str(path), "config", "--quiet"],
            cwd=ROOT,
            env=environment,
            capture_output=True,
        )
        if result.returncode:
            raise ValueError("Compose validation failed; resolved settings withheld")
    print("compose_configuration=valid")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError) as exc:
        raise SystemExit(str(exc)) from None
