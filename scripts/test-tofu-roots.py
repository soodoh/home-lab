#!/usr/bin/env python3
"""Run OpenTofu native mock-provider tests in isolated disposable copies.

Only imports.tf and encrypted *.sops.* inputs are omitted so production
declarations are tested unchanged without inherited provider credentials.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[1]

SIBLING_FIXTURES: dict[str, tuple[str, ...]] = {
    "authentik-access": ("infrastructure/tofu/authentik/desired.json",),
    "proxmox-firewall": ("infrastructure/policy/proxmox-firewall.json",),
    "tailscale": ("services/data/wolf/security.json",),
}


def scrubbed_env(
    data_dir: Path,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return a minimal environment free of ambient provider credentials."""
    source = os.environ if base_env is None else base_env
    env = {
        "PATH": source["PATH"],
        "HOME": source["HOME"],
        "AWS_REGION": "us-east-1",
        "TF_IN_AUTOMATION": "true",
        "TF_DATA_DIR": str(data_dir),
    }
    if plugin_cache := source.get("TF_PLUGIN_CACHE_DIR"):
        env["TF_PLUGIN_CACHE_DIR"] = plugin_cache
    return env


def _should_skip(name: str) -> bool:
    return (
        name == "imports.tf"
        or name == ".terraform"
        or name == ".terragrunt-cache"
        or name == "__pycache__"
        or name == "crash.log"
        or name == ".terraform.tfstate.lock.info"
        or ".sops." in name
        or name.endswith((".tfstate", ".tfplan", ".backup"))
        or ".tfstate." in name
    )


def stage_root(
    root_name: str,
    workspace: Path,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Copy one OpenTofu root and its declared sibling fixtures into workspace."""
    if not root_name or Path(root_name).name != root_name or root_name in (".", ".."):
        raise ValueError(f"invalid OpenTofu root name: {root_name}")
    tofu_dir = (repo_root / "infrastructure" / "tofu").resolve()
    source_root = repo_root / "infrastructure" / "tofu" / root_name
    if not source_root.is_dir() or source_root.resolve().parent != tofu_dir:
        raise ValueError(f"unknown OpenTofu root: {root_name}")
    target_root = workspace / "source" / "infrastructure" / "tofu" / root_name
    target_root.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        source_root,
        target_root,
        ignore=lambda _src, names: [n for n in names if _should_skip(n)],
    )
    for rel in SIBLING_FIXTURES.get(root_name, ()):
        src = repo_root / rel
        dst = workspace / "source" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return target_root


def run_root(
    root_name: str,
    repo_root: Path = REPO_ROOT,
    tofu_bin: str = "tofu",
) -> None:
    """Stage, initialize read-only without backend, and run native tests."""
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix=f"home-lab-{root_name}-test-") as tmp:
            workspace = Path(tmp)
            os.chmod(workspace, 0o700)
            target_root = stage_root(root_name, workspace, repo_root=repo_root)
            data_dir = workspace / "data" / root_name
            env = scrubbed_env(data_dir)
            subprocess.run(
                [
                    tofu_bin,
                    f"-chdir={target_root}",
                    "init",
                    "-backend=false",
                    "-input=false",
                    "-lockfile=readonly",
                    "-no-color",
                ],
                env=env,
                check=True,
            )
            subprocess.run(
                [tofu_bin, f"-chdir={target_root}", "test", "-no-color"],
                env=env,
                check=True,
            )
    finally:
        os.umask(old_umask)


def discover_tested_roots(repo_root: Path = REPO_ROOT) -> list[str]:
    tofu_dir = repo_root / "infrastructure" / "tofu"
    return sorted(
        entry.name
        for entry in tofu_dir.iterdir()
        if entry.is_dir() and (entry / "tests").is_dir()
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run OpenTofu native mock-provider tests in isolated copies.",
    )
    parser.add_argument(
        "roots",
        nargs="*",
        help="OpenTofu root names under infrastructure/tofu/",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all roots that contain a tests/ directory",
    )
    args = parser.parse_args(argv)
    if args.all and args.roots:
        parser.error("cannot combine --all with explicit root names")
    roots = discover_tested_roots() if args.all else args.roots
    if not roots:
        parser.error("specify one or more root names or --all")
    for root in roots:
        run_root(root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
