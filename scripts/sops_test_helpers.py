"""Shared test-only helpers for ephemeral age/SOPS fixtures and local Ansible runs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any


def make_age_key(work: Path) -> tuple[Path, str, str]:
    age_keygen = shutil.which("age-keygen")
    sops_bin = shutil.which("sops")
    if not age_keygen or not sops_bin:
        raise RuntimeError("Native SOPS tests require age-keygen and sops on PATH")
    age_key = work / "age.key"
    subprocess.run([age_keygen, "-o", str(age_key)], check=True, capture_output=True)
    age_key.chmod(0o600)
    recipient = subprocess.run(
        [age_keygen, "-y", str(age_key)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return age_key, recipient, sops_bin


def encrypt_sops(
    work: Path,
    sops_bin: str,
    recipient: str,
    name: str,
    payload: dict[str, Any],
    fmt: str,
) -> Path:
    plain = work / f"plain-{name}.json"
    enc = work / f"{name}.sops.{fmt}"
    plain.write_text(json.dumps(payload), encoding="utf-8")
    try:
        subprocess.run(
            [
                sops_bin,
                "--encrypt",
                "--age",
                recipient,
                "--input-type",
                "json",
                "--output-type",
                fmt,
                "--output",
                str(enc),
                str(plain),
            ],
            cwd=work,
            check=True,
            capture_output=True,
        )
    finally:
        plain.unlink(missing_ok=True)
    return enc


def run_local_playbook(
    repo_root: Path,
    work: Path,
    playbook_path: Path,
    *,
    extra_args: list[str] | None = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "ANSIBLE_CONFIG": str(repo_root / "ansible/ansible.cfg"),
        "ANSIBLE_LOCAL_TEMP": str(work / "ansible"),
        "ANSIBLE_NOCOLOR": "1",
    }
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook_path), *(extra_args or [])],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
