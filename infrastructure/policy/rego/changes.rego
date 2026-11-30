package policy.changes

import data.policy.envelopes
import data.policy.ownership

vm_address := "proxmox_virtual_environment_vm.debian"

vm_resource_type := "proxmox_virtual_environment_vm"

deletion_approval_keys := {"saved_plan_sha256", "deletions"}

sensitive_fields := {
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

vm_boot_lifecycle_fields := {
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

storage_resource_markers := {"zfs", "filesystem", "disk", "mount", "storage", "s3_bucket"}

network_resource_markers := {"firewall", "network", "acl", "ruleset", "federated_identity"}

proxmox_control_types := {
	"proxmox_virtual_environment_dns",
	"proxmox_virtual_environment_time",
	"proxmox_cluster_options",
	"proxmox_virtual_environment_cluster_options",
	"proxmox_virtual_environment_file",
}

proxmox_all_control_types := ownership.proxmox_access_types | proxmox_control_types

compute_types := {
	"proxmox_virtual_environment_vm",
	"proxmox_virtual_environment_container",
}

allow_set := {a | some a in object.get(input.context, "allow", [])}

# --- Deletion approval validation ---

has_deletion_approval if {
	input.context.deletion_approval != null
}

deletion_approval_errors contains "invalid deletion approval: deletion approval requires a saved-plan SHA-256 digest" if {
	has_deletion_approval
	not envelopes.is_valid_sha256(input.context.saved_plan_sha256)
}

deletion_approval_errors contains "invalid deletion approval: deletion approval requires a complete, error-free, non-deferred plan" if {
	has_deletion_approval
	envelopes.is_valid_sha256(input.context.saved_plan_sha256)
	not plan_ready_for_deletion
}

plan_ready_for_deletion if {
	object.get(input.plan, "complete", true) == true
	object.get(input.plan, "errored", false) == false
	count(object.get(input.plan, "deferred_changes", [])) == 0
}

deletion_approval_errors contains "invalid deletion approval: deletion approval must match the exact saved plan" if {
	has_deletion_approval
	envelopes.is_valid_sha256(input.context.saved_plan_sha256)
	plan_ready_for_deletion
	not deletion_envelope_matches
}

deletion_envelope_matches if {
	a := input.context.deletion_approval
	is_object(a)
	object.keys(a) == deletion_approval_keys
	a.saved_plan_sha256 == input.context.saved_plan_sha256
	is_array(a.deletions)
}

valid_deletion_item(item) if {
	is_object(item)
	object.keys(item) == {"address", "type", "actions"}
	is_string(item.address)
	item.address != ""
	is_string(item.type)
	item.type != ""
	item.actions in {["delete"], ["delete", "create"], ["create", "delete"]}
}

deletion_approval_errors contains "invalid deletion approval: deletion approval contains a malformed resource/action" if {
	has_deletion_approval
	envelopes.is_valid_sha256(input.context.saved_plan_sha256)
	plan_ready_for_deletion
	deletion_envelope_matches
	some item in input.context.deletion_approval.deletions
	not valid_deletion_item(item)
}

deletion_approval_errors contains "invalid deletion approval: deletion approval contains duplicate resources" if {
	has_deletion_approval
	envelopes.is_valid_sha256(input.context.saved_plan_sha256)
	plan_ready_for_deletion
	deletion_envelope_matches
	dels := input.context.deletion_approval.deletions
	every item in dels {
		valid_deletion_item(item)
	}
	entries := {[item.address, item.type, item.actions] | some item in dels}
	count(entries) != count(dels)
}

deletion_approval_errors contains "invalid deletion approval: deletion approval cannot mask independently drifted resources" if {
	has_deletion_approval
	envelopes.is_valid_sha256(input.context.saved_plan_sha256)
	plan_ready_for_deletion
	deletion_envelope_matches
	some item in object.get(input.plan, "resource_drift", [])
	"delete" in item.change.actions
}

actual_deletions := {
	[item.address, item.type, item.change.actions] |
	some item in object.get(input.plan, "resource_changes", [])
	"delete" in item.change.actions
}

deletion_approval_errors contains "invalid deletion approval: deletion approval must enumerate every destructive action, and no others" if {
	has_deletion_approval
	envelopes.is_valid_sha256(input.context.saved_plan_sha256)
	plan_ready_for_deletion
	deletion_envelope_matches
	dels := input.context.deletion_approval.deletions
	every item in dels {
		valid_deletion_item(item)
	}
	entries := {[item.address, item.type, item.actions] | some item in dels}
	count(entries) == count(dels)
	not exact_deletion_match(entries)
}

exact_deletion_match(entries) if {
	count(actual_deletions) > 0
	entries == actual_deletions
}

approved_deletions := {
	[item.address, item.type, item.actions] |
	has_deletion_approval
	count(deletion_approval_errors) == 0
	some item in input.context.deletion_approval.deletions
}

# --- Resource change guardrails ---

is_active_resource(r) if {
	object.get(r.change, "importing", null) == null
	not (object.get(r.change, "actions", []) in {[], ["no-op"], ["read"]})
}

# Imports must be explicitly allowlisted and read-only (no-op).
failures contains sprintf("%s: import is not explicitly allowlisted", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	object.get(r.change, "importing", null) != null
	addr := object.get(r, "address", "<unknown>")
	not (addr in allow_set)
}

failures contains sprintf("%s: import must be read-only", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	object.get(r.change, "importing", null) != null
	addr := object.get(r, "address", "<unknown>")
	addr in allow_set
	r.change.actions != ["no-op"]
}

# Tailscale ACL
failures contains sprintf("%s: Tailscale policy mutation requires an explicit reviewed allowlist", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_active_resource(r)
	r.type == "tailscale_acl"
	addr := object.get(r, "address", "<unknown>")
	not (addr in allow_set)
}

# Compute creation / replacement
failures contains sprintf("%s: compute creation is forbidden; replacement requires exact saved-plan approval", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_active_resource(r)
	r.type in compute_types
	"create" in r.change.actions
	addr := object.get(r, "address", "<unknown>")
	not compute_replacement_approved(r, addr)
}

compute_replacement_approved(r, addr) if {
	"delete" in r.change.actions
	[addr, r.type, r.change.actions] in approved_deletions
}

is_unallowed_tailscale_acl(r) if {
	r.type == "tailscale_acl"
	not (object.get(r, "address", "<unknown>") in allow_set)
}

is_compute_create(r) if {
	r.type in compute_types
	"create" in r.change.actions
}

# General deletion / replacement
failures contains sprintf("%s: deletion/replacement requires exact saved-plan approval", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_active_resource(r)
	not is_unallowed_tailscale_acl(r)
	not is_compute_create(r)
	"delete" in r.change.actions
	addr := object.get(r, "address", "<unknown>")
	not ([addr, r.type, r.change.actions] in approved_deletions)
}

# Non-destructive updates / creates: protected fields, unknown protected fields, allowlists.
is_update_or_non_compute_create(r) if {
	is_active_resource(r)
	not is_unallowed_tailscale_acl(r)
	not is_compute_create(r)
	not ("delete" in r.change.actions)
}

safe_protection_enable(before, after, p) if {
	count(p) > 0
	p[count(p) - 1] == "protection"
	bmap := envelopes.path_map(before)
	amap := envelopes.path_map(after)
	envelopes.map_get(bmap, p) == false
	envelopes.map_get(amap, p) == true
}

is_sensitive_changed_path(_, p) if {
	some part in p
	part in sensitive_fields
}

is_sensitive_changed_path(r, p) if {
	object.get(r, "address", null) == vm_address
	r.type == vm_resource_type
	count(p) > 0
	p[0] in vm_boot_lifecycle_fields
}

sensitive_changed_field_names(r) := sort([concat(".", envelopes.path_to_strings(p)) |
	some p in envelopes.changed_paths(object.get(r.change, "before", null), object.get(r.change, "after", null))
	is_sensitive_changed_path(r, p)
	not safe_protection_enable(object.get(r.change, "before", null), object.get(r.change, "after", null), p)
])

failures contains sprintf("%s: protected field change: %s", [addr, concat(", ", fields)]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_update_or_non_compute_create(r)
	addr := object.get(r, "address", "<unknown>")
	fields := sensitive_changed_field_names(r)
	count(fields) > 0
}

vm_unknown_sensitive_fields(r) := ["after_unknown"] if {
	object.get(r, "address", null) == vm_address
	r.type == vm_resource_type
	not is_object(object.get(r.change, "after_unknown", {}))
} else := sort([k |
	object.get(r, "address", null) == vm_address
	r.type == vm_resource_type
	unknown := object.get(r.change, "after_unknown", {})
	is_object(unknown)
	some k, v in unknown
	k in (vm_boot_lifecycle_fields | sensitive_fields)
	envelopes.contains_unknown(v)
])

failures contains sprintf("%s: protected fields must be known: %s", [addr, concat(", ", fields)]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_update_or_non_compute_create(r)
	addr := object.get(r, "address", "<unknown>")
	fields := vm_unknown_sensitive_fields(r)
	count(fields) > 0
}

failures contains sprintf("%s: storage mutation requires an explicit reviewed allowlist", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_update_or_non_compute_create(r)
	addr := object.get(r, "address", "<unknown>")
	not (addr in allow_set)
	lower_t := lower(r.type)
	some marker in storage_resource_markers
	contains(lower_t, marker)
}

failures contains sprintf("%s: Proxmox control-plane mutation requires an explicit reviewed allowlist", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_update_or_non_compute_create(r)
	addr := object.get(r, "address", "<unknown>")
	not (addr in allow_set)
	r.type in proxmox_all_control_types
}

failures contains sprintf("%s: network/control-plane mutation requires an explicit reviewed allowlist", [addr]) if {
	some r in object.get(input.plan, "resource_changes", [])
	is_update_or_non_compute_create(r)
	addr := object.get(r, "address", "<unknown>")
	not (addr in allow_set)
	lower_t := lower(r.type)
	some marker in network_resource_markers
	contains(lower_t, marker)
}
