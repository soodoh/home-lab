#!/usr/bin/env python3
"""Reject unsafe OpenTofu plans before any apply."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import stat
import sys
from typing import Any, NamedTuple

REPO_ROOT = Path(__file__).resolve().parents[2]
KNOWN_POLICY_ROOTS = ("aws-foundation", "proxmox", "proxmox-access")
REVIEWED_OMITTED_COMPLETE_LINES = ("1.12.", "1.13.")

SENSITIVE_FIELDS = {
    "vm_id",
    "vmid",
    "mac_address",
    "protection",
    "disk",
    "hostpci",
    "usb",
    "network_device",
    "path_in_datastore",
}
VM_BOOT_LIFECYCLE_FIELDS = {
    "acpi",
    "agent",
    "audio_device",
    "bios",
    "boot_order",
    "cdrom",
    "clone",
    "cpu",
    "delete_unreferenced_disks_on_destroy",
    "efi_disk",
    "hook_script_file_id",
    "initialization",
    "kvm_arguments",
    "machine",
    "memory",
    "migrate",
    "node_name",
    "numa",
    "on_boot",
    "operating_system",
    "purge_on_destroy",
    "reboot",
    "reboot_after_update",
    "rng",
    "scsi_hardware",
    "serial_device",
    "smbios",
    "started",
    "startup",
    "stop_on_destroy",
    "tablet_device",
    "template",
    "timeout_clone",
    "timeout_create",
    "timeout_migrate",
    "timeout_reboot",
    "timeout_shutdown",
    "timeout_start",
    "timeout_stop",
    "tpm_state",
    "vga",
}
STORAGE_RESOURCE_MARKERS = ("zfs", "filesystem", "disk", "mount", "storage", "s3_bucket")
NETWORK_RESOURCE_MARKERS = ("firewall", "network", "acl", "ruleset", "federated_identity")
PROXMOX_ACCESS_TYPES = {
    "proxmox_acl", "proxmox_virtual_environment_acl",
    "proxmox_virtual_environment_role", "proxmox_virtual_environment_group",
    "proxmox_virtual_environment_user", "proxmox_user_token",
    "proxmox_virtual_environment_user_token",
}
PROXMOX_OWNER_CONTROL_TYPES = {
    "proxmox_cluster_options", "proxmox_virtual_environment_cluster_options",
}
PROXMOX_CONTROL_TYPES = {
    "proxmox_virtual_environment_dns", "proxmox_virtual_environment_time",
    "proxmox_cluster_options", "proxmox_virtual_environment_cluster_options",
    "proxmox_virtual_environment_file",
}
VM_ADDRESS = "proxmox_virtual_environment_vm.debian"
VM_RESOURCE_TYPE = "proxmox_virtual_environment_vm"
OIDC_RESOURCE_TYPE = "aws_iam_openid_connect_provider"
# This is an exception for one reviewed service identity, not a general IAM allowlist.
ACME_IDENTITY_CREATES = {
    ("aws_iam_user.tail_ingress_acme", "aws_iam_user"),
    ("aws_iam_policy.tail_ingress_acme", "aws_iam_policy"),
    ("aws_iam_user_policy_attachment.tail_ingress_acme", "aws_iam_user_policy_attachment"),
}
ACME_IDENTITY_NAME = "home-lab-ts-ingress-acme"

IDENTITY_APPROVAL_KEYS = {"root", "saved_plan_sha256", "identity_mutations"}
DELETION_APPROVAL_KEYS = {"saved_plan_sha256", "deletions"}
BOOT_GROWTH_APPROVAL_KEYS = {"saved_plan_sha256", "from_gib", "to_gib"}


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


def parse_allow_entries(text: str) -> tuple[set[str], set[str]]:
    entries = {
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.startswith("#")
    }
    allow = {entry for entry in entries if not entry.startswith("import:")}
    import_only = {entry.removeprefix("import:") for entry in entries if entry.startswith("import:")}
    return allow, import_only


def build_parser(*, require_plan_json: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    if require_plan_json:
        parser.add_argument("plan_json", type=Path)
    parser.add_argument(
        "--mode",
        choices=("normal", "vm-start-prerequisite"),
        default="normal",
    )
    parser.add_argument("--allow-change-file", type=Path)
    parser.add_argument("--approve-deletion-file", type=Path)
    parser.add_argument("--approve-identity-file", type=Path)
    parser.add_argument("--approve-vm-boot-growth-file", type=Path)
    parser.add_argument("--saved-plan-sha256")
    parser.add_argument("--plan-root", default="unknown")
    return parser


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    return build_parser(require_plan_json=True).parse_args(argv)


def changed_keys(before: Any, after: Any, prefix: tuple[str, ...] = ()) -> set[tuple[str, ...]]:
    if isinstance(before, dict) and isinstance(after, dict):
        result: set[tuple[str, ...]] = set()
        for key in before.keys() | after.keys():
            result |= changed_keys(before.get(key), after.get(key), prefix + (str(key),))
        return result
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        result = set()
        for index, (before_item, after_item) in enumerate(zip(before, after, strict=True)):
            result |= changed_keys(before_item, after_item, prefix + (str(index),))
        return result
    if before != after:
        return {prefix}
    return set()


def value_at_path(value: Any, path: tuple[str, ...]) -> Any:
    current = value
    for part in path:
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def safe_protection_enable(before: Any, after: Any, path: tuple[str, ...]) -> bool:
    return (
        bool(path)
        and path[-1] == "protection"
        and value_at_path(before, path) is False
        and value_at_path(after, path) is True
    )


def contains_unknown(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, dict):
        return any(contains_unknown(item) for item in value.values())
    if isinstance(value, list):
        return any(contains_unknown(item) for item in value)
    return False


def vm_start_prerequisite_failure(plan: dict[str, Any]) -> str | None:
    changes = [
        resource
        for resource in plan.get("resource_changes", [])
        if resource.get("change", {}).get("actions", []) not in ([], ["no-op"], ["read"])
        or resource.get("change", {}).get("importing") is not None
    ]
    if len(changes) != 1:
        return "VM-start prerequisite requires exactly one changed resource"
    resource = changes[0]
    change = resource.get("change", {})
    if resource.get("address") != VM_ADDRESS or \
            resource.get("type") != VM_RESOURCE_TYPE or \
            change.get("actions") != ["update"] or change.get("importing") is not None:
        return "VM-start prerequisite permits only an update-in-place of VM 100"
    before, after = change.get("before"), change.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict) or \
            before.get("vm_id") != 100 or after.get("vm_id") != 100 or \
            before.get("protection") is not True or after.get("protection") is not True or \
            before.get("started") is not False or after.get("started") is not True:
        return "VM-start prerequisite identity, protection, or power transition differs"
    computed = {("ipv4_addresses",), ("ipv6_addresses",), ("network_interface_names",)}
    allowed = {("started",), *computed}
    changed = changed_keys(before, after)
    if ("started",) not in changed or not changed <= allowed:
        return "VM-start prerequisite changes fields other than power state and computed network outputs"
    unknown = change.get("after_unknown", {})
    if value_at_path(unknown, ("started",)) is True:
        return "VM-start prerequisite power result must be known"
    if any(path in changed and value_at_path(unknown, path) is not True for path in computed):
        return "VM-start prerequisite changed network outputs must be provider-computed"
    return None


def resource_envelopes(plan: Any) -> list[tuple[str, dict[str, Any]]]:
    """Walk only plan envelopes, never values/expressions that resemble resources.

    Reject malformed containers: an unreadable envelope cannot establish that
    identity changes are absent. Missing optional containers remain legitimate.
    """
    result: list[tuple[str, dict[str, Any]]] = []

    def mapping(value: Any, location: str) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError(f"{location}: malformed plan object")
        return value

    def sequence(value: Any, location: str) -> list[Any]:
        if not isinstance(value, list):
            raise ValueError(f"{location}: malformed plan list")
        return value

    def resource(value: Any, location: str) -> None:
        item = mapping(value, location)
        if not isinstance(item.get("type"), str) or not item["type"]:
            raise ValueError(f"{location}: missing or malformed resource type")
        result.append((location, item))

    def module(value: Any, location: str) -> None:
        item = mapping(value, location)
        for child in sequence(item.get("resources", []), location + "/resources"):
            resource(child, location)
        for index, child in enumerate(sequence(item.get("child_modules", []), location + "/child_modules")):
            module(child, f"{location}/child_modules/{index}")
        for name, call in mapping(item.get("module_calls", {}), location + "/module_calls").items():
            module(mapping(call, location).get("module"), f"{location}/module.{name}")

    mapping(plan, "plan")
    for name in ("resource_changes", "resource_drift"):
        for item in sequence(plan.get(name, []), name):
            resource(item, name)
    for item in sequence(plan.get("deferred_changes", []), "deferred_changes"):
        resource(mapping(item, "deferred_changes").get("resource_change"), "deferred_changes")
    for name in ("planned_values", "configuration"):
        module(mapping(plan.get(name, {}), name).get("root_module", {}), name)
    prior = mapping(plan.get("prior_state", {}), "prior_state")
    module(mapping(prior.get("values", {}), "prior_state/values").get("root_module", {}), "prior_state")
    return result


def oidc_ownership_failures(envelopes: list[tuple[str, dict[str, Any]]]) -> list[str]:
    """Unconditional ownership prohibition, stronger than identity mutation denial."""
    return [
        f"{location}: {resource.get('address', '<unknown>')}: managed IAM OIDC provider ownership is forbidden"
        for location, resource in envelopes
        if resource["type"] == OIDC_RESOURCE_TYPE and resource.get("mode") != "data"
    ]


def proxmox_access_ownership_failures(
    envelopes: list[tuple[str, dict[str, Any]]], root: str, mode: str
) -> list[str]:
    """Normal automation must never become a writer of its own permissions."""
    return [
        f"{location}: {resource.get('address', '<unknown>')}: Proxmox access/global-control ownership requires the independent proxmox-access root"
        for location, resource in envelopes
        if resource["type"] in PROXMOX_ACCESS_TYPES | PROXMOX_OWNER_CONTROL_TYPES and resource.get("mode") != "data"
        and (root != "proxmox-access" or mode != "normal")
    ]


def approved_snippet_import_replacement(
    resource: dict[str, Any], approved: set[tuple[str, str, tuple[str, ...]]]
) -> bool:
    """The file importer cannot reconstruct source_raw; admit only exact approvals.

    Never allow create-before-destroy on the same path: the subsequent delete
    would remove the newly uploaded file. Other import mutations remain refused.
    """
    change = resource["change"]
    before, after = change.get("before"), change.get("after")
    if (
        not isinstance(before, dict) or not isinstance(after, dict)
        or change.get("actions") != ["delete", "create"]
        or not isinstance(resource.get("address"), str)
    ):
        return False
    source = after.get("source_raw")
    return (
        resource["type"] == "proxmox_virtual_environment_file"
        and (resource["address"], resource["type"], tuple(change["actions"])) in approved
        and all(
            isinstance(before.get(key), str) and bool(before[key]) and before[key] == after.get(key)
            for key in ("node_name", "datastore_id")
        )
        and before.get("content_type") == after.get("content_type") == "snippets"
        and isinstance(source, list) and len(source) == 1 and isinstance(source[0], dict)
        and isinstance(before.get("file_name"), str) and bool(before["file_name"])
        and before["file_name"] == source[0].get("file_name")
        and isinstance(source[0].get("data"), str)
    )


def known_identity_result(value: Any) -> bool:
    """Unknown masks may contain booleans and nested containers, not truthy guesses."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, dict):
        return all(known_identity_result(item) for item in value.values())
    if isinstance(value, list):
        return all(known_identity_result(item) for item in value)
    return False


def complete_for_identity_approval(plan: dict[str, Any]) -> bool:
    if "complete" in plan:
        return plan["complete"] is True
    # OpenTofu 1.12/1.13 saved-plan JSON omits `complete` in format_version 1.2:
    # a successful, non-deferred plan from a reviewed OpenTofu line is complete;
    # reject unknown producer or format versions until reviewed.
    version = plan.get("terraform_version")
    if plan.get("format_version") != "1.2" or not isinstance(version, str):
        return False
    return any(
        version.startswith(prefix)
        and (patch := version[len(prefix):]).isascii()
        and patch.isdigit()
        for prefix in REVIEWED_OMITTED_COMPLETE_LINES
    )


def validate_identity_approval(
    approval: dict[str, Any] | None,
    plan: dict[str, Any],
    *,
    mode: str,
    plan_root: str,
    saved_plan_sha256: str | None,
) -> set[tuple[str, str, tuple[str, ...]]]:
    if approval is None:
        return set()
    if mode != "normal" or plan_root != "aws-foundation" or not is_valid_sha256(saved_plan_sha256):
        raise ValueError("identity approval requires a normal-mode saved-plan SHA-256 digest")
    if not complete_for_identity_approval(plan) or plan.get("errored") is not False or plan.get("deferred_changes"):
        raise ValueError("identity approval requires a complete, error-free, non-deferred plan")
    if (
        not isinstance(approval, dict)
        or set(approval) != IDENTITY_APPROVAL_KEYS
        or approval["root"] != plan_root
        or approval["saved_plan_sha256"] != saved_plan_sha256
        or not isinstance(approval["identity_mutations"], list)
    ):
        raise ValueError("identity approval must match the exact saved plan")
    entries: set[tuple[str, str, tuple[str, ...]]] = set()
    for item in approval["identity_mutations"]:
        if not isinstance(item, dict) or set(item) != {"address", "type", "actions"} or (
            not isinstance(item["address"], str) or not isinstance(item["type"], str) or
            not isinstance(item["actions"], list)
        ):
            raise ValueError("identity approval contains a malformed resource/action")
        identity = (item["address"], item["type"])
        actions = item["actions"]
        if identity not in ACME_IDENTITY_CREATES or actions != ["create"]:
            raise ValueError("identity approval permits only creation of the dedicated ACME identity")
        entry = (*identity, tuple(actions))
        if entry in entries:
            raise ValueError("identity approval contains duplicate resources")
        entries.add(entry)
    if plan.get("resource_drift"):
        raise ValueError("identity approval cannot mask provider drift")
    actual: set[tuple[str, str, tuple[str, ...]]] = set()
    for item in plan.get("resource_changes", []):
        if not isinstance(item, dict) or not isinstance(item.get("type"), str):
            raise ValueError("identity approval requires well-formed resources")
        if not item["type"].startswith(("aws_iam_", "aws_rolesanywhere_")) or item.get("mode") == "data":
            continue
        change = item.get("change")
        if not isinstance(change, dict) or not isinstance(change.get("actions"), list) or not all(
            isinstance(action, str) for action in change["actions"]
        ) or not isinstance(item.get("address"), str):
            raise ValueError("identity approval requires well-formed identity changes")
        if change["actions"] in (["no-op"], ["read"]):
            continue
        entry = (item["address"], item["type"], tuple(change["actions"]))
        if entry in actual:
            raise ValueError("identity approval contains duplicate plan resources")
        actual.add(entry)
    if not actual or entries != actual:
        raise ValueError("identity approval must enumerate every identity mutation, and no others")
    return entries


def known_acme_create_unknowns(resource_type: str, value: Any, after: dict[str, Any]) -> bool:
    scalar_unknowns = {
        "aws_iam_user": {"arn", "id", "unique_id"},
        "aws_iam_policy": {"arn", "id", "policy_id", "attachment_count", "name_prefix"},
        "aws_iam_user_policy_attachment": {"id", "policy_arn"},
    }
    if not isinstance(value, dict):
        return False
    # The pinned provider emits empty unknown masks for known tag maps and a
    # computed policy name_prefix alongside the explicit, known policy name.
    metadata = {"tags", "tags_all"} if resource_type in {"aws_iam_user", "aws_iam_policy"} else set()
    if set(value) - scalar_unknowns[resource_type] - metadata:
        return False
    if resource_type in {"aws_iam_user", "aws_iam_policy"}:
        if after.get("tags") != {"System": "home-lab-tail-ingress"} or after.get("tags_all") != {
            "ManagedBy": "OpenTofu", "System": "home-lab-tail-ingress"
        }:
            return False
    if resource_type == "aws_iam_policy" and after.get("name_prefix") is not None:
        return False
    return all(
        item is True if key in scalar_unknowns[resource_type] else item == {}
        for key, item in value.items()
    )


def controller_identity_failures(
    plan: dict[str, Any], envelopes: list[tuple[str, dict[str, Any]]],
    approved: set[tuple[str, str, tuple[str, ...]]] | None = None,
) -> list[str]:
    approved = approved or set()
    failures: list[str] = []
    # Absent flags support older complete plan documents; explicit uncertainty
    # cannot be used to hide identity work deferred by the plan producer.
    if ("complete" in plan and plan["complete"] is not True) or (
        "errored" in plan and plan["errored"] is not False
    ):
        failures.append("incomplete/errored plan cannot establish safe identity convergence")
    for location, resource in envelopes:
        identity = resource["type"].startswith(("aws_iam_", "aws_rolesanywhere_"))
        if identity and resource.get("mode") != "data":
            label = f"{location}: {resource.get('address', '<unknown>')}: managed IAM/Roles Anywhere"
            if not isinstance(resource.get("address"), str) or not resource["address"]:
                failures.append(f"{label} tracking address is missing or malformed")
                continue
            if resource.get("mode") != "managed":
                failures.append(f"{label} mode is missing or unrecognized")
                continue
            if location == "deferred_changes":
                failures.append(f"{label} deferred identity change is forbidden")
                continue
            if location not in {"resource_changes", "resource_drift"}:
                continue  # Retained ownership alone is permitted (unlike OIDC).
            change = resource.get("change")
            if not isinstance(change, dict):
                failures.append(f"{label} malformed identity change")
                continue
            actions = change.get("actions")
            if resource.get("previous_address") is not None:
                failures.append(f"{label} identity tracking move requires owner intervention")
            elif change.get("importing") is not None:
                failures.append(f"{label} identity import is forbidden")
            elif actions not in (["no-op"], ["read"]):
                entry = (resource["address"], resource["type"], tuple(actions)) if isinstance(actions, list) and all(
                    isinstance(action, str) for action in actions
                ) else None
                before, after = change.get("before"), change.get("after")
                expected_name = ACME_IDENTITY_NAME if resource["type"] == "aws_iam_user" else ACME_IDENTITY_NAME + "-dns01"
                valid_create = (
                    entry is not None and entry[:2] in ACME_IDENTITY_CREATES and actions == ["create"]
                    and before is None and isinstance(after, dict)
                    and (after.get("name") == expected_name if resource["type"] != "aws_iam_user_policy_attachment"
                         else after.get("user") == ACME_IDENTITY_NAME)
                    and known_acme_create_unknowns(resource["type"], change.get("after_unknown", {}), after)
                    and (resource["type"] != "aws_iam_user_policy_attachment" or (
                        after.get("policy_arn") is None and
                        change.get("after_unknown", {}).get("policy_arn") is True
                    ))
                    and (resource["type"] != "aws_iam_policy" or isinstance(after.get("policy"), str))
                )
                if location != "resource_changes" or entry not in approved or not valid_create or (
                    not known_identity_result(change.get("after_sensitive", {})) or
                    not known_identity_result(change.get("before_sensitive", {}))
                ):
                    failures.append(f"{label} identity mutation, drift, or unknown actions are forbidden")
            elif not known_identity_result(change.get("after_unknown", {})):
                failures.append(f"{label} unknown or malformed identity result")
            elif "before" not in change or not isinstance(change.get("after"), dict) or (
                actions == ["no-op"] and change.get("before") != change["after"]
            ) or (actions == ["read"] and change.get("before") is not None
                  and not isinstance(change["before"], dict)):
                failures.append(f"{label} malformed or inconsistent identity read/no-op")
        # Preserve existing data/import/protected-field admission, but never let
        # malformed change envelopes crash or fall into an empty-actions shortcut.
        if location in {"resource_changes", "resource_drift", "deferred_changes"}:
            change = resource.get("change")
            if not isinstance(change, dict) or not isinstance(change.get("actions"), list) or not all(
                isinstance(action, str) for action in change["actions"]
            ):
                failures.append(f"{location}: malformed change/actions envelope")
    return failures


def validate_deletion_approval(
    approval: dict[str, Any] | None,
    plan: dict[str, Any],
    *,
    saved_plan_sha256: str | None,
) -> set[tuple[str, str, tuple[str, ...]]]:
    if approval is None:
        return set()
    if not is_valid_sha256(saved_plan_sha256):
        raise ValueError("deletion approval requires a saved-plan SHA-256 digest")
    if plan.get("complete", True) is not True or plan.get("errored", False) is not False or plan.get("deferred_changes"):
        raise ValueError("deletion approval requires a complete, error-free, non-deferred plan")
    if (
        not isinstance(approval, dict)
        or set(approval) != DELETION_APPROVAL_KEYS
        or approval["saved_plan_sha256"] != saved_plan_sha256
        or not isinstance(approval["deletions"], list)
    ):
        raise ValueError("deletion approval must match the exact saved plan")
    entries: set[tuple[str, str, tuple[str, ...]]] = set()
    for item in approval["deletions"]:
        if not isinstance(item, dict) or set(item) != {"address", "type", "actions"} or (
            not isinstance(item["address"], str) or not item["address"] or
            not isinstance(item["type"], str) or not item["type"] or
            item["actions"] not in (["delete"], ["delete", "create"], ["create", "delete"])
        ):
            raise ValueError("deletion approval contains a malformed resource/action")
        entry = (item["address"], item["type"], tuple(item["actions"]))
        if entry in entries:
            raise ValueError("deletion approval contains duplicate resources")
        entries.add(entry)
    actual = {
        (item["address"], item["type"], tuple(item["change"]["actions"]))
        for item in plan.get("resource_changes", [])
        if "delete" in item["change"]["actions"]
    }
    if any("delete" in item["change"]["actions"] for item in plan.get("resource_drift", [])):
        raise ValueError("deletion approval cannot mask independently drifted resources")
    if not actual or entries != actual:
        raise ValueError("deletion approval must enumerate every destructive action, and no others")
    return entries


def expected_proxmox_boot_growth_readback(item: dict[str, Any]) -> bool:
    """Only the clock and empty-list normalization in the disabled agent wait."""
    change = item["change"]
    before, after = change.get("before"), change.get("after")
    if (
        item.get("mode") != "managed" or change["actions"] != ["update"]
        or not isinstance(before, dict) or not isinstance(after, dict)
        or before.get("node_name") != "proxmox"
        or not known_identity_result(change.get("after_unknown", {}))
    ):
        return False
    if (item.get("address"), item["type"]) == (
        "proxmox_virtual_environment_time.node", "proxmox_virtual_environment_time",
    ):
        fields = {("local_time",), ("utc_time",)}
        return bool(changed_keys(before, after)) and changed_keys(before, after) <= fields and all(
            isinstance(side.get(field), str) for side in (before, after) for field, in fields
        )
    if (item.get("address"), item["type"]) != (VM_ADDRESS, VM_RESOURCE_TYPE) or before.get("vm_id") != 100:
        return False
    wait = ("agent", "0", "wait_for_ip", "0")
    fields = {(*wait, "cidrs"), (*wait, "interfaces")}
    changed = changed_keys(before, after)
    return (
        bool(changed) and changed <= fields
        and all(value_at_path(side, (*wait, "disabled")) is True for side in (before, after))
        and all(value_at_path(before, field) is None and value_at_path(after, field) == [] for field in changed)
    )


def validate_vm_boot_growth_approval(
    approval: dict[str, Any],
    plan: dict[str, Any],
    *,
    mode: str,
    plan_root: str,
    saved_plan_sha256: str | None,
    has_other_overrides: bool = False,
) -> tuple[int, int]:
    if plan_root != "proxmox" or mode != "normal" or has_other_overrides:
        raise ValueError("boot growth requires the standalone Proxmox approval")
    if not is_valid_sha256(saved_plan_sha256):
        raise ValueError("boot growth requires a saved-plan SHA-256 digest")
    if (
        not isinstance(approval, dict)
        or set(approval) != BOOT_GROWTH_APPROVAL_KEYS
        or approval["saved_plan_sha256"] != saved_plan_sha256
    ):
        raise ValueError("boot growth approval must match the exact saved plan")
    old, new = approval["from_gib"], approval["to_gib"]
    if type(old) is not int or type(new) is not int or not 64 <= old < new:
        raise ValueError("boot disk can only grow from its adopted size in whole GiB")
    if (
        plan.get("format_version") != "1.2" or plan.get("complete", True) is not True
        or plan.get("errored") is not False or plan.get("applyable", True) is not True
        or plan.get("deferred_changes")
        or any(change.get("actions") != ["no-op"] for change in plan.get("output_changes", {}).values())
    ):
        raise ValueError("boot growth requires a complete plan without deferrals or output changes")
    if not all(expected_proxmox_boot_growth_readback(item) for item in plan.get("resource_drift", [])):
        raise ValueError("boot growth cannot mask provider drift beyond known clock and disabled-agent readback")
    resources = plan.get("resource_changes", [])
    if any(item.get("previous_address") or "importing" in item["change"] for item in resources):
        raise ValueError("boot growth cannot move or import resources")
    changes = [item for item in resources if item["change"]["actions"] != ["no-op"]]
    if len(changes) != 1:
        raise ValueError("boot growth requires exactly one resource change")
    item, = changes
    change = item["change"]
    if (
        item.get("address") != VM_ADDRESS or item.get("type") != VM_RESOURCE_TYPE
        or item.get("mode") != "managed" or change["actions"] != ["update"]
        or not known_identity_result(change.get("after_unknown", {}))
    ):
        raise ValueError("boot growth must be a known in-place update to the adopted VM")
    before, after = change.get("before"), change.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict) or (
        before.get("vm_id") != 100 or before.get("node_name") != "proxmox"
        or before.get("protection") is not True or before.get("boot_order") != ["scsi3", "net0"]
    ):
        raise ValueError("VM 100 identity, boot order, and protection must be preserved")
    disks = before.get("disk")
    disk_identity = {
        "interface": "scsi3", "datastore_id": "local-lvm", "path_in_datastore": "vm-100-disk-2",
        "serial": "HOME-LAB-DEBIAN-64G", "file_format": "raw",
    }
    if (
        not isinstance(disks, list) or not all(isinstance(disk, dict) for disk in disks)
        or [disk.get("interface") for disk in disks] != ["scsi1", "scsi2", "scsi3"]
        or any(disks[2].get(key) != value for key, value in disk_identity.items())
    ):
        raise ValueError("boot growth must preserve the adopted disk identities and bus ordering")
    expected_after = {**before, "disk": [*disks[:2], {**disks[2], "size": new}]}
    if type(disks[2].get("size")) is not int or disks[2]["size"] != old or (
        json.dumps(after, sort_keys=True) != json.dumps(expected_after, sort_keys=True)
    ):
        raise ValueError("the only VM change must be the exact approved boot disk growth")
    return old, new


def _evaluate_plan_envelopes(
    plan: dict[str, Any],
    envelopes: list[tuple[str, dict[str, Any]]],
    *,
    mode: str = "normal",
    plan_root: str = "unknown",
    saved_plan_sha256: str | None = None,
    allow_entries: set[str] | None = None,
    import_only_entries: set[str] | None = None,
    deletion_approval: dict[str, Any] | None = None,
    identity_approval: dict[str, Any] | None = None,
    boot_growth_approval: dict[str, Any] | None = None,
    has_other_boot_growth_overrides: bool = False,
) -> PolicyResult:
    try:
        approved_identity = validate_identity_approval(
            identity_approval, plan, mode=mode, plan_root=plan_root, saved_plan_sha256=saved_plan_sha256
        )
    except (ValueError, TypeError, KeyError) as error:
        return PolicyResult(False, failures=(f"invalid identity approval: {error}",))
    identity_failures = controller_identity_failures(plan, envelopes, approved_identity)
    if identity_failures:
        suffix = (
            "; owner intervention required: independently verify source/state/plan, "
            "complete owner bootstrap or repair, and refresh/verify retained identity tracking before resuming"
        )
        return PolicyResult(
            False,
            failures=tuple(f"{failure}{suffix}" for failure in sorted(set(identity_failures))),
        )
    allow = allow_entries or set()
    import_only = import_only_entries or set()
    if boot_growth_approval is not None:
        other_overrides = has_other_boot_growth_overrides or bool(
            allow or import_only or deletion_approval is not None or identity_approval is not None
        )
        try:
            old, new = validate_vm_boot_growth_approval(
                boot_growth_approval,
                plan,
                mode=mode,
                plan_root=plan_root,
                saved_plan_sha256=saved_plan_sha256,
                has_other_overrides=other_overrides,
            )
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            return PolicyResult(False, failures=(f"invalid boot growth approval: {error}",))
        return PolicyResult(True, message=f"plan policy passed: VM 100 scsi3 in-place growth {old} to {new} GiB")
    try:
        approved = validate_deletion_approval(
            deletion_approval, plan, saved_plan_sha256=saved_plan_sha256
        )
    except (ValueError, TypeError, KeyError) as error:
        return PolicyResult(False, failures=(f"invalid deletion approval: {error}",))
    if mode == "vm-start-prerequisite":
        if approved:
            return PolicyResult(False, failures=("VM-start prerequisite cannot approve deletions",))
        failure = vm_start_prerequisite_failure(plan)
        if failure:
            return PolicyResult(False, failures=(failure,))
        return PolicyResult(True, message="plan policy passed: mode=vm-start-prerequisite actions=1")

    failures: list[str] = []
    observed_actions = 0
    for resource in plan.get("resource_changes", []):
        address = resource.get("address", "<unknown>")
        resource_type = resource.get("type", "")
        change = resource.get("change", {})
        actions = change.get("actions", [])
        importing = change.get("importing") is not None

        if importing:
            observed_actions += 1
            if address not in allow and address not in import_only:
                failures.append(f"{address}: import is not explicitly allowlisted")
            elif actions != ["no-op"] and not (
                address in allow and approved_snippet_import_replacement(resource, approved)
            ):
                failures.append(f"{address}: import must be read-only or an exactly approved snippet replacement")
            continue
        if actions in ([], ["no-op"], ["read"]):
            continue
        observed_actions += 1
        if resource_type == "tailscale_acl" and address not in allow:
            failures.append(f"{address}: Tailscale policy mutation requires an explicit reviewed allowlist")
            continue
        if resource_type in {
            "proxmox_virtual_environment_vm",
            "proxmox_virtual_environment_container",
        } and "create" in actions and (
            "delete" not in actions or (address, resource_type, tuple(actions)) not in approved
        ):
            failures.append(f"{address}: compute creation is forbidden; replacement requires exact saved-plan approval")
            continue
        if "delete" in actions:
            if (address, resource_type, tuple(actions)) not in approved:
                failures.append(f"{address}: deletion/replacement requires exact saved-plan approval")
            continue
        before = change.get("before")
        after = change.get("after")
        changed = changed_keys(before, after)
        sensitive = sorted(
            ".".join(path)
            for path in changed
            if (
                any(part in SENSITIVE_FIELDS for part in path)
                or (
                    address == VM_ADDRESS
                    and resource_type == VM_RESOURCE_TYPE
                    and bool(path)
                    and path[0] in VM_BOOT_LIFECYCLE_FIELDS
                )
            )
            and not safe_protection_enable(before, after, path)
        )
        unknown_sensitive: list[str] = []
        if address == VM_ADDRESS and resource_type == VM_RESOURCE_TYPE:
            unknown = change.get("after_unknown", {})
            if not isinstance(unknown, dict):
                unknown_sensitive.append("after_unknown")
            else:
                unknown_sensitive.extend(
                    key
                    for key, value in unknown.items()
                    if key in VM_BOOT_LIFECYCLE_FIELDS | SENSITIVE_FIELDS and contains_unknown(value)
                )
        if sensitive:
            failures.append(f"{address}: protected field change: {', '.join(sensitive)}")
        if unknown_sensitive:
            failures.append(f"{address}: protected fields must be known: {', '.join(sorted(unknown_sensitive))}")
        if address in allow:
            continue

        lower_type = resource_type.lower()
        if any(marker in lower_type for marker in STORAGE_RESOURCE_MARKERS):
            failures.append(f"{address}: storage mutation requires an explicit reviewed allowlist")
        if resource_type in PROXMOX_ACCESS_TYPES | PROXMOX_CONTROL_TYPES:
            failures.append(f"{address}: Proxmox control-plane mutation requires an explicit reviewed allowlist")
        if any(marker in lower_type for marker in NETWORK_RESOURCE_MARKERS):
            failures.append(f"{address}: network/control-plane mutation requires an explicit reviewed allowlist")

    if failures:
        return PolicyResult(False, failures=tuple(sorted(set(failures))))
    return PolicyResult(True, message=f"plan policy passed: mode={mode} actions={observed_actions}")


def evaluate_plan(
    plan: Any,
    *,
    mode: str = "normal",
    plan_root: str = "unknown",
    saved_plan_sha256: str | None = None,
    allow_entries: set[str] | None = None,
    import_only_entries: set[str] | None = None,
    deletion_approval: dict[str, Any] | None = None,
    identity_approval: dict[str, Any] | None = None,
    boot_growth_approval: dict[str, Any] | None = None,
    has_other_boot_growth_overrides: bool = False,
) -> PolicyResult:
    """Evaluate a parsed OpenTofu plan JSON object in-process."""
    try:
        envelopes = resource_envelopes(plan)
    except (ValueError, RecursionError) as error:
        return PolicyResult(
            False,
            failures=(f"malformed plan; owner intervention required to verify identity tracking: {error}",),
        )
    # Ownership invariants precede EVERY controller mode, allowlist and import/no-op shortcut.
    ownership_failures = oidc_ownership_failures(envelopes) + proxmox_access_ownership_failures(
        envelopes, plan_root, mode
    )
    if ownership_failures:
        return PolicyResult(False, failures=tuple(sorted(set(ownership_failures))))
    return _evaluate_plan_envelopes(
        plan,
        envelopes,
        mode=mode,
        plan_root=plan_root,
        saved_plan_sha256=saved_plan_sha256,
        allow_entries=allow_entries,
        import_only_entries=import_only_entries,
        deletion_approval=deletion_approval,
        identity_approval=identity_approval,
        boot_growth_approval=boot_growth_approval,
        has_other_boot_growth_overrides=has_other_boot_growth_overrides,
    )


def inspect_plan_text(plan_text: str, args: argparse.Namespace, *, repo_root: Path = REPO_ROOT) -> PolicyResult:
    """Thin IO adapter: parse plan JSON and private approval files, then evaluate."""
    try:
        plan = json.loads(plan_text, object_pairs_hook=reject_duplicate_keys)
        envelopes = resource_envelopes(plan)
    except (ValueError, RecursionError) as error:
        return PolicyResult(
            False,
            failures=(f"malformed plan; owner intervention required to verify identity tracking: {error}",),
        )
    ownership_failures = oidc_ownership_failures(envelopes) + proxmox_access_ownership_failures(
        envelopes, args.plan_root, args.mode
    )
    if ownership_failures:
        return PolicyResult(False, failures=tuple(sorted(set(ownership_failures))))
    identity_approval = None
    if args.approve_identity_file is not None:
        try:
            identity_approval = load_private_approval(
                args.approve_identity_file,
                label="identity approval",
                digest=args.saved_plan_sha256,
                expected_keys=IDENTITY_APPROVAL_KEYS,
                repo_root=repo_root,
            )
        except (OSError, ValueError, TypeError, KeyError) as error:
            return PolicyResult(False, failures=(f"invalid identity approval: {error}",))
    boot_growth_approval = None
    if args.approve_vm_boot_growth_file is not None:
        if args.plan_root != "proxmox" or args.mode != "normal" or any((
            args.allow_change_file, args.approve_deletion_file, args.approve_identity_file,
        )):
            return PolicyResult(False, failures=("invalid boot growth approval: boot growth requires the standalone Proxmox approval",))
        try:
            boot_growth_approval = load_private_approval(
                args.approve_vm_boot_growth_file,
                label="boot growth approval",
                digest=args.saved_plan_sha256,
                expected_keys=BOOT_GROWTH_APPROVAL_KEYS,
                repo_root=repo_root,
            )
        except (OSError, ValueError, TypeError, KeyError) as error:
            return PolicyResult(False, failures=(f"invalid boot growth approval: {error}",))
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
    import_only: set[str] = set()
    if args.allow_change_file is not None:
        allow, import_only = parse_allow_entries(args.allow_change_file.read_text())
    return _evaluate_plan_envelopes(
        plan,
        envelopes,
        mode=args.mode,
        plan_root=args.plan_root,
        saved_plan_sha256=args.saved_plan_sha256,
        allow_entries=allow,
        import_only_entries=import_only,
        deletion_approval=deletion_approval,
        identity_approval=identity_approval,
        boot_growth_approval=boot_growth_approval,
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
