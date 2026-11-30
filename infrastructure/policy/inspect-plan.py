#!/usr/bin/env python3
"""Thin IO/CLI bridge that evaluates OpenTofu plans with Conftest (OPA/Rego)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

REPO_ROOT = Path(__file__).resolve().parents[2]
REGO_POLICY_DIR = Path(__file__).resolve().with_name("rego")
KNOWN_POLICY_ROOTS = ("aws-foundation", "proxmox", "proxmox-access")
DELETION_APPROVAL_KEYS = {"saved_plan_sha256", "deletions"}


class PolicyResult(NamedTuple):
    ok: bool
    message: str = ""
    failures: tuple[str, ...] = ()


def resolve_plan_root(
    tofu_chdir: str | Path | None,
    repo_root: Path = REPO_ROOT,
) -> str:
    """Resolve a TOFU_PLAN_CHDIR path to a policy-significant root name."""
    if not tofu_chdir:
        return "unknown"
    canonical_root = Path(tofu_chdir).resolve()
    tofu_dir = (repo_root / "infrastructure" / "tofu").resolve()
    for candidate in KNOWN_POLICY_ROOTS:
        if canonical_root == tofu_dir / candidate:
            return candidate
    return "unknown"


def is_valid_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_private_approval(
    path: Path,
    *,
    label: str,
    digest: str | None,
    expected_keys: set[str],
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Load one mode-0600 out-of-repo approval file bound to saved_plan_sha256."""
    if not is_valid_sha256(digest):
        raise ValueError(f"{label} requires a saved-plan SHA-256 digest")
    if path.is_symlink() or path.resolve().is_relative_to(repo_root.resolve()):
        raise ValueError(f"{label} must be a private file outside the checkout")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise ValueError(f"{label} must be a mode-0600 regular file")
    approval = json.loads(path.read_text(), object_pairs_hook=reject_duplicate_keys)
    if (
        not isinstance(approval, dict)
        or set(approval) != expected_keys
        or approval.get("saved_plan_sha256") != digest
    ):
        raise ValueError(f"{label} must match the exact saved plan")
    return approval


def parse_allow_entries(text: str) -> set[str]:
    return {
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    }


def build_parser(*, require_plan_json: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    if require_plan_json:
        parser.add_argument("plan_json", type=Path)
    parser.add_argument("--allow-change-file", type=Path)
    parser.add_argument("--approve-deletion-file", type=Path)
    parser.add_argument("--saved-plan-sha256")
    parser.add_argument("--plan-root", default="unknown")
    return parser


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    return build_parser(require_plan_json=True).parse_args(argv)


def _count_observed_actions(plan: Any) -> int:
    if not isinstance(plan, dict):
        return 0
    changes = plan.get("resource_changes", [])
    if not isinstance(changes, list):
        return 0
    count = 0
    for resource in changes:
        if not isinstance(resource, dict):
            continue
        change = resource.get("change", {})
        if not isinstance(change, dict):
            continue
        if change.get("importing") is not None or change.get("actions", []) not in ([], ["no-op"], ["read"]):
            count += 1
    return count


def _run_conftest(payload: dict[str, Any], *, policy_dir: Path = REGO_POLICY_DIR) -> tuple[bool, tuple[str, ...]]:
    """Pipe policy input to Conftest over stdin so plan JSON never touches disk."""
    conftest_bin = os.environ.get("CONFTEST_BIN", "conftest")
    try:
        completed = subprocess.run(
            [
                conftest_bin,
                "test",
                "-",
                "--parser",
                "json",
                "--strict",
                "--policy",
                str(policy_dir),
                "--output",
                "json",
                "--no-color",
            ],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
        )
    except OSError as error:
        return False, (f"conftest executable unavailable: {error}",)

    if completed.returncode not in (0, 1):
        detail = (completed.stderr or completed.stdout).strip() or f"exit code {completed.returncode}"
        return False, (f"conftest evaluation error: {detail}",)

    try:
        report = json.loads(completed.stdout)
    except ValueError as error:
        detail = completed.stderr.strip() or str(error)
        return False, (f"conftest output error: {detail}",)

    failures: list[str] = []
    if isinstance(report, list):
        for entry in report:
            if not isinstance(entry, dict):
                continue
            for item in entry.get("failures", ()) or ():
                if isinstance(item, dict) and isinstance(item.get("msg"), str):
                    failures.append(item["msg"])
    if completed.returncode != 0 and not failures:
        detail = completed.stderr.strip() or "conftest denied plan without diagnostic message"
        return False, (detail,)
    return len(failures) == 0, tuple(sorted(set(failures)))


def evaluate_plan(
    plan: Any,
    *,
    plan_root: str = "unknown",
    saved_plan_sha256: str | None = None,
    allow_entries: set[str] | None = None,
    deletion_approval: dict[str, Any] | None = None,
) -> PolicyResult:
    """Evaluate a parsed OpenTofu plan JSON object via Conftest Rego policies."""
    payload = {
        "plan": plan,
        "context": {
            "plan_root": plan_root,
            "saved_plan_sha256": saved_plan_sha256,
            "allow": sorted(allow_entries or ()),
            "deletion_approval": deletion_approval,
        },
    }
    ok, failures = _run_conftest(payload)
    if not ok:
        return PolicyResult(False, failures=failures)
    return PolicyResult(True, message=f"plan policy passed: actions={_count_observed_actions(plan)}")


def inspect_plan_text(plan_text: str, args: argparse.Namespace, *, repo_root: Path = REPO_ROOT) -> PolicyResult:
    """Parse plan JSON (rejecting duplicate keys) and private approval files, then evaluate."""
    try:
        plan = json.loads(plan_text, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, RecursionError) as error:
        return PolicyResult(
            False,
            failures=(f"malformed plan; owner intervention required to verify identity tracking: {error}",),
        )
    deletion_approval = None
    if args.approve_deletion_file is not None:
        try:
            deletion_approval = load_private_approval(
                args.approve_deletion_file,
                label="deletion approval",
                digest=args.saved_plan_sha256,
                expected_keys=DELETION_APPROVAL_KEYS,
                repo_root=repo_root,
            )
        except (OSError, ValueError, TypeError, KeyError) as error:
            return PolicyResult(False, failures=(f"invalid deletion approval: {error}",))
    allow: set[str] = set()
    if args.allow_change_file is not None:
        allow = parse_allow_entries(args.allow_change_file.read_text())
    return evaluate_plan(
        plan,
        plan_root=args.plan_root,
        saved_plan_sha256=args.saved_plan_sha256,
        allow_entries=allow,
        deletion_approval=deletion_approval,
    )


def emit_result(result: PolicyResult) -> int:
    if not result.ok:
        for failure in result.failures:
            print(f"DENY: {failure}", file=sys.stderr)
        return 1
    print(result.message)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return emit_result(inspect_plan_text(args.plan_json.read_text(), args))


if __name__ == "__main__":
    raise SystemExit(main())
