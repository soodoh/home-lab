package policy.ownership

import data.policy.envelopes

oidc_resource_type := "aws_iam_openid_connect_provider"

proxmox_access_types := {
	"proxmox_acl",
	"proxmox_virtual_environment_acl",
	"proxmox_virtual_environment_role",
	"proxmox_virtual_environment_group",
	"proxmox_virtual_environment_user",
	"proxmox_user_token",
	"proxmox_virtual_environment_user_token",
}

proxmox_owner_control_types := {
	"proxmox_cluster_options",
	"proxmox_virtual_environment_cluster_options",
}

proxmox_owner_types := proxmox_access_types | proxmox_owner_control_types

# Unconditional OIDC ownership prohibition, stronger than identity mutation denial.
failures contains msg if {
	some env in envelopes.envelopes
	env.resource.type == oidc_resource_type
	object.get(env.resource, "mode", null) != "data"
	addr := object.get(env.resource, "address", "<unknown>")
	msg := sprintf("%s: %s: managed IAM OIDC provider ownership is forbidden", [env.location, addr])
}

# Normal automation must never become a writer of its own Proxmox permissions.
failures contains msg if {
	some env in envelopes.envelopes
	env.resource.type in proxmox_owner_types
	object.get(env.resource, "mode", null) != "data"
	input.context.plan_root != "proxmox-access"
	addr := object.get(env.resource, "address", "<unknown>")
	msg := sprintf(
		"%s: %s: Proxmox access/global-control ownership requires the independent proxmox-access root",
		[env.location, addr],
	)
}
