package policy.identity

import data.policy.envelopes

owner_suffix := "; owner intervention required: independently verify source/state/plan, complete owner bootstrap or repair, and refresh/verify retained identity tracking before resuming"

is_identity_type(t) if startswith(t, "aws_iam_")

is_identity_type(t) if startswith(t, "aws_rolesanywhere_")

identity_label(env) := sprintf("%s: %s: managed IAM/Roles Anywhere", [env.location, object.get(env.resource, "address", "<unknown>")])

is_non_data_identity(env) if {
	is_identity_type(env.resource.type)
	object.get(env.resource, "mode", null) != "data"
}

valid_address(resource) if {
	addr := object.get(resource, "address", null)
	is_string(addr)
	addr != ""
}

# Absent flags support older complete plan documents; explicit uncertainty fails closed.
raw_failures contains "incomplete/errored plan cannot establish safe identity convergence" if {
	"complete" in object.keys(input.plan)
	input.plan.complete != true
}

raw_failures contains "incomplete/errored plan cannot establish safe identity convergence" if {
	"errored" in object.keys(input.plan)
	input.plan.errored != false
}

raw_failures contains sprintf("%s tracking address is missing or malformed", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	not valid_address(env.resource)
}

raw_failures contains sprintf("%s mode is missing or unrecognized", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	object.get(env.resource, "mode", null) != "managed"
}

raw_failures contains sprintf("%s deferred identity change is forbidden", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location == "deferred_changes"
}

raw_failures contains sprintf("%s malformed identity change", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location in {"resource_changes", "resource_drift"}
	not is_object(object.get(env.resource, "change", null))
}

raw_failures contains sprintf("%s identity tracking move requires owner intervention", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location in {"resource_changes", "resource_drift"}
	is_object(object.get(env.resource, "change", null))
	object.get(env.resource, "previous_address", null) != null
}

raw_failures contains sprintf("%s identity import is forbidden", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location in {"resource_changes", "resource_drift"}
	is_object(object.get(env.resource, "change", null))
	object.get(env.resource, "previous_address", null) == null
	object.get(env.resource.change, "importing", null) != null
}

raw_failures contains sprintf("%s identity mutation, drift, or unknown actions are forbidden", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location in {"resource_changes", "resource_drift"}
	change := object.get(env.resource, "change", null)
	is_object(change)
	object.get(env.resource, "previous_address", null) == null
	object.get(change, "importing", null) == null
	not (object.get(change, "actions", null) in {["no-op"], ["read"]})
}

raw_failures contains sprintf("%s unknown or malformed identity result", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location in {"resource_changes", "resource_drift"}
	change := object.get(env.resource, "change", null)
	is_object(change)
	object.get(env.resource, "previous_address", null) == null
	object.get(change, "importing", null) == null
	object.get(change, "actions", null) in {["no-op"], ["read"]}
	not envelopes.known_identity_result(object.get(change, "after_unknown", {}))
}

raw_failures contains sprintf("%s malformed or inconsistent identity read/no-op", [identity_label(env)]) if {
	some env in envelopes.envelopes
	is_non_data_identity(env)
	valid_address(env.resource)
	env.resource.mode == "managed"
	env.location in {"resource_changes", "resource_drift"}
	change := object.get(env.resource, "change", null)
	is_object(change)
	object.get(env.resource, "previous_address", null) == null
	object.get(change, "importing", null) == null
	actions := object.get(change, "actions", null)
	actions in {["no-op"], ["read"]}
	envelopes.known_identity_result(object.get(change, "after_unknown", {}))
	not consistent_identity_noop_or_read(change, actions)
}

consistent_identity_noop_or_read(change, ["no-op"]) if {
	"before" in object.keys(change)
	is_object(object.get(change, "after", null))
	change.before == change.after
}

consistent_identity_noop_or_read(change, ["read"]) if {
	"before" in object.keys(change)
	is_object(object.get(change, "after", null))
	before_is_null_or_object(change.before)
}

before_is_null_or_object(v) if v == null

before_is_null_or_object(v) if is_object(v)

# Never let malformed change/actions envelopes crash or fall into an empty-actions shortcut.
raw_failures contains sprintf("%s: malformed change/actions envelope", [env.location]) if {
	some env in envelopes.envelopes
	env.location in {"resource_changes", "resource_drift", "deferred_changes"}
	not valid_change_actions_envelope(env.resource)
}

valid_change_actions_envelope(resource) if {
	c := object.get(resource, "change", null)
	is_object(c)
	actions := object.get(c, "actions", null)
	is_array(actions)
	every a in actions {
		is_string(a)
	}
}

failures contains sprintf("%s%s", [raw, owner_suffix]) if {
	some raw in raw_failures
}
