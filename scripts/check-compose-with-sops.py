#!/usr/bin/env python3
"""Quietly validate Compose with its declared interpolation inputs, not secrets."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    if not os.environ.get("SOPS_AGE_KEY_FILE"):
        raise ValueError("SOPS_AGE_KEY_FILE is required")
    with tempfile.TemporaryDirectory(prefix="compose-validation-") as directory:
        env_path = Path(directory) / "production.env"
        rendered = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/render-compose-credentials.py"),
                "--root",
                str(ROOT),
                "--env-only",
                "--env-file",
                str(env_path),
                "--owner-override",
                str(os.getuid()),
                "--group-override",
                str(os.getgid()),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if rendered.returncode != 0:
            raise ValueError(rendered.stderr.strip() or "Protected SOPS input is unavailable")
        environment = os.environ.copy()
        for key in re.findall(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=", env_path.read_text(encoding="utf-8")):
            environment.pop(key, None)
        for key in ("VAULTWARDEN_SSO_CLIENT_ID", "VAULTWARDEN_SSO_CLIENT_SECRET"):
            environment.pop(key, None)
        result = subprocess.run(
            ["docker", "compose", "--env-file", str(env_path), "config", "--quiet"],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise ValueError("Compose validation failed; resolved settings withheld")
    print("compose_configuration=valid")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
