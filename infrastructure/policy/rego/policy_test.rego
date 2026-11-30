package main_test

import data.main

base_context := {
	"plan_root": "unknown",
	"saved_plan_sha256": null,
	"allow": [],
	"deletion_approval": null,
}

sample_digest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

other_digest := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

make_res(kind, actions) := {
	"address": sprintf("module.owner.%s.item[0]", [kind]),
	"type": kind,
	"mode": "managed",
	"change": {"actions": actions, "before": {"id": "synthetic"}, "after": {"id": "synthetic"}},
}

has_deny(msgs, substr) if {
	some m in msgs
	contains(m, substr)
}

# --- General admission & deletion approval ---

test_noop_plan_passes if {
	count(main.deny) == 0 with input as {
		"plan": {"complete": true, "errored": false, "resource_changes": []},
		"context": base_context,
	}
}

test_deletion_denied_by_default_and_accepted_with_exact_approval if {
	res := {
		"address": `authentik_application.applications["omada"]`,
		"type": "authentik_application",
		"mode": "managed",
		"change": {"actions": ["delete"], "before": {"uuid": "omada-id"}, "after": null},
	}
	plan := {"complete": true, "errored": false, "resource_changes": [res]}

	has_deny(main.deny, "deletion/replacement requires exact saved-plan approval") with input as {"plan": plan, "context": base_context}

	approval := {
		"saved_plan_sha256": sample_digest,
		"deletions": [{"address": res.address, "type": res.type, "actions": ["delete"]}],
	}
	ok_ctx := object.union(base_context, {"saved_plan_sha256": sample_digest, "deletion_approval": approval})
	count(main.deny) == 0 with input as {"plan": plan, "context": ok_ctx}

	# Mismatched digest, incomplete plan, drift, or extra unapproved deletion all deny.
	count(main.deny) > 0 with input as {"plan": plan, "context": object.union(ok_ctx, {"saved_plan_sha256": other_digest})}
	count(main.deny) > 0 with input as {"plan": object.union(plan, {"complete": false}), "context": ok_ctx}
	count(main.deny) > 0 with input as {"plan": object.union(plan, {"resource_drift": [res]}), "context": ok_ctx}

	extra_plan := object.union(plan, {"resource_changes": [res, make_res("authentik_provider_proxy", ["delete"])]})
	count(main.deny) > 0 with input as {"plan": extra_plan, "context": ok_ctx}
}

test_deletion_approval_cannot_bypass_iam_gate if {
	iam := {
		"address": "aws_iam_role.bad",
		"type": "aws_iam_role",
		"mode": "managed",
		"change": {"actions": ["delete"], "before": {"id": "1"}, "after": null},
	}
	ctx := object.union(base_context, {
		"saved_plan_sha256": sample_digest,
		"deletion_approval": {
			"saved_plan_sha256": sample_digest,
			"deletions": [{"address": iam.address, "type": iam.type, "actions": ["delete"]}],
		},
	})
	has_deny(main.deny, "owner intervention required") with input as {
		"plan": {"complete": true, "errored": false, "resource_changes": [iam]},
		"context": ctx,
	}
}

# --- Unconditional OIDC ownership boundary ---

test_oidc_ownership_denied_across_all_envelopes if {
	oidc := {
		"address": "aws_iam_openid_connect_provider.bad",
		"type": "aws_iam_openid_connect_provider",
		"mode": "managed",
		"change": {"actions": ["no-op"], "before": {}, "after": {}},
	}
	allow_ctx := object.union(base_context, {"allow": [oidc.address]})
	expected := "managed IAM OIDC provider ownership is forbidden"

	has_deny(main.deny, expected) with input as {"plan": {"resource_changes": [oidc]}, "context": allow_ctx}
	has_deny(main.deny, expected) with input as {"plan": {"resource_drift": [oidc]}, "context": allow_ctx}
	has_deny(main.deny, expected) with input as {"plan": {"deferred_changes": [{"resource_change": oidc}]}, "context": allow_ctx}

	nested := {"root_module": {"module_calls": {"id": {"module": {"child_modules": [{"resources": [oidc]}]}}}}}
	has_deny(main.deny, expected) with input as {"plan": {"configuration": nested}, "context": allow_ctx}
	has_deny(main.deny, expected) with input as {"plan": {"planned_values": nested}, "context": allow_ctx}
	has_deny(main.deny, expected) with input as {"plan": {"prior_state": {"values": nested}}, "context": allow_ctx}
}

test_oidc_data_lookup_and_payload_mentions_allowed if {
	data_oidc := {
		"address": "data.aws_iam_openid_connect_provider.shared",
		"type": "aws_iam_openid_connect_provider",
		"mode": "data",
		"change": {"actions": ["read"], "before": null, "after": {"url": "https://issuer.invalid"}},
	}
	count(main.deny) == 0 with input as {
		"plan": {
			"resource_changes": [data_oidc],
			"planned_values": {"root_module": {"resources": [data_oidc], "outputs": {"ref": {"type": "aws_iam_openid_connect_provider", "mode": "managed"}}}},
		},
		"context": base_context,
	}

	innocent := {
		"address": "example.item",
		"type": "example",
		"mode": "managed",
		"change": {"actions": ["create"], "before": null, "after": {"desc": {"type": "aws_iam_openid_connect_provider", "mode": "managed"}}},
	}
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [innocent]}, "context": base_context}
}

# --- Controller identity gate (AWS IAM & Roles Anywhere) ---

test_identity_mutations_imports_moves_drift_and_deferrals_denied if {
	for_types := ["aws_iam_role", "aws_iam_policy", "aws_rolesanywhere_profile", "aws_rolesanywhere_trust_anchor"]
	every kind in for_types {
		count(main.deny) > 0 with input as {"plan": {"resource_changes": [make_res(kind, ["update"])]}, "context": base_context}
		count(main.deny) > 0 with input as {"plan": {"resource_drift": [make_res(kind, ["update"])]}, "context": base_context}
		count(main.deny) > 0 with input as {"plan": {"deferred_changes": [{"resource_change": make_res(kind, ["no-op"])}]}, "context": base_context}
	}

	moved := object.union(make_res("aws_iam_role", ["no-op"]), {"previous_address": "aws_iam_role.old"})
	has_deny(main.deny, "owner intervention required") with input as {"plan": {"resource_changes": [moved]}, "context": base_context}

	imp := make_res("aws_iam_policy", ["no-op"])
	imp_with_flag := object.union(imp, {"change": object.union(imp.change, {"importing": {"id": "p"}})})
	has_deny(main.deny, "owner intervention required") with input as {"plan": {"resource_changes": [imp_with_flag]}, "context": base_context}

	# Safe managed no-op and read remain allowed; unknown or inconsistent results fail closed.
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [make_res("aws_iam_role", ["no-op"])]}, "context": base_context}
	read_ok := {
		"address": "aws_iam_role.ctrl",
		"type": "aws_iam_role",
		"mode": "managed",
		"change": {"actions": ["read"], "before": null, "after": {"id": "1"}, "after_unknown": {"tags": [false, {}]}},
	}
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [read_ok]}, "context": base_context}

	bad_unknown := object.union(read_ok, {"change": object.union(read_ok.change, {"after_unknown": {"policy": true}})})
	count(main.deny) > 0 with input as {"plan": {"resource_changes": [bad_unknown]}, "context": base_context}

	inconsistent_noop := {
		"address": "aws_iam_role.ctrl",
		"type": "aws_iam_role",
		"mode": "managed",
		"change": {"actions": ["no-op"], "before": {"id": "1"}, "after": {"id": "2"}},
	}
	count(main.deny) > 0 with input as {"plan": {"resource_changes": [inconsistent_noop]}, "context": base_context}

	# Incomplete / errored plans fail closed.
	noop_iam := make_res("aws_iam_role", ["no-op"])
	count(main.deny) > 0 with input as {"plan": {"complete": false, "resource_changes": [noop_iam]}, "context": base_context}
	count(main.deny) > 0 with input as {"plan": {"errored": true, "resource_changes": [noop_iam]}, "context": base_context}
	count(main.deny) > 0 with input as {"plan": null, "context": base_context}
}

# --- Proxmox ownership, hardware guards, Tailscale, imports, protection toggle ---

test_proxmox_access_ownership_and_hardware_guards if {
	acl := make_res("proxmox_virtual_environment_acl", ["no-op"])
	cluster := make_res("proxmox_virtual_environment_cluster_options", ["update"])

	pve_ctx := object.union(base_context, {"plan_root": "proxmox", "allow": [acl.address]})
	has_deny(main.deny, "independent proxmox-access root") with input as {"plan": {"resource_changes": [acl]}, "context": pve_ctx}

	owner_ctx := object.union(base_context, {"plan_root": "proxmox-access"})
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [acl]}, "context": owner_ctx}
	count(main.deny) > 0 with input as {"plan": {"resource_changes": [cluster]}, "context": owner_ctx}
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [cluster]}, "context": object.union(owner_ctx, {"allow": [cluster.address]})}

	vm_hw := {
		"address": "proxmox_virtual_environment_vm.debian",
		"type": "proxmox_virtual_environment_vm",
		"mode": "managed",
		"change": {
			"actions": ["update"],
			"before": {"disk": [{"interface": "scsi1"}]},
			"after": {"disk": [{"interface": "scsi1"}, {"interface": "scsi2"}]},
		},
	}
	has_deny(main.deny, "protected field change") with input as {"plan": {"resource_changes": [vm_hw]}, "context": object.union(base_context, {"allow": [vm_hw.address]})}
}

test_tailscale_acl_imports_and_protection_toggle if {
	acl := make_res("tailscale_acl", ["update"])
	count(main.deny) > 0 with input as {"plan": {"resource_changes": [acl]}, "context": base_context}
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [acl]}, "context": object.union(base_context, {"allow": [acl.address]})}

	imp := {
		"address": "example.imported",
		"type": "example",
		"mode": "managed",
		"change": {"actions": ["no-op"], "importing": {"id": "1"}, "before": {}, "after": {}},
	}
	count(main.deny) > 0 with input as {"plan": {"resource_changes": [imp]}, "context": base_context}
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [imp]}, "context": object.union(base_context, {"allow": [imp.address]})}

	imp_mut := object.union(imp, {"change": object.union(imp.change, {"actions": ["update"]})})
	has_deny(main.deny, "import must be read-only") with input as {"plan": {"resource_changes": [imp_mut]}, "context": object.union(base_context, {"allow": [imp.address]})}

	enable_prot := {
		"address": "proxmox_virtual_environment_vm.debian",
		"type": "proxmox_virtual_environment_vm",
		"mode": "managed",
		"change": {"actions": ["update"], "before": {"protection": false}, "after": {"protection": true}},
	}
	count(main.deny) == 0 with input as {"plan": {"resource_changes": [enable_prot]}, "context": base_context}

	disable_prot := object.union(enable_prot, {"change": {"actions": ["update"], "before": {"protection": true}, "after": {"protection": false}}})
	has_deny(main.deny, "protected field change: protection") with input as {"plan": {"resource_changes": [disable_prot]}, "context": base_context}
}
