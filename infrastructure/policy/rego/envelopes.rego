package policy.envelopes

# Extract resource envelopes from OpenTofu plan JSON without walking arbitrary
# payload fields (outputs, expressions, change.before/after) that may resemble
# resource objects.

valid_module_calls_only(seg) if {
	count(seg) == 0
}

valid_module_calls_only(seg) if {
	count(seg) > 0
	(count(seg) % 3) == 0
	every idx in numbers.range(0, count(seg) - 1) {
		valid_mc_pos(seg, idx)
	}
}

valid_mc_pos(seg, idx) if {
	(idx % 3) == 0
	seg[idx] == "module_calls"
}

valid_mc_pos(seg, idx) if {
	(idx % 3) == 1
	is_string(seg[idx])
}

valid_mc_pos(seg, idx) if {
	(idx % 3) == 2
	seg[idx] == "module"
}

# Exact, non-recursive validation of a path from root_module to a nested module.
is_module_path(path) if {
	num_indices := [i | some i, v in path; is_number(v)]
	valid_segments(path, num_indices)
}

valid_segments(path, num_indices) if {
	count(num_indices) == 0
	valid_module_calls_only(path)
}

valid_segments(path, num_indices) if {
	count(num_indices) > 0
	every pos in numbers.range(0, count(num_indices) - 1) {
		start := segment_start(num_indices, pos)
		end := num_indices[pos]
		end > start
		path[end - 1] == "child_modules"
		valid_module_calls_only(array.slice(path, start, end - 1))
	}
	tail_start := num_indices[count(num_indices) - 1] + 1
	valid_module_calls_only(array.slice(path, tail_start, count(path)))
}

segment_start(_, 0) := 0

segment_start(num_indices, pos) := num_indices[pos - 1] + 1 if {
	pos > 0
}

format_module_location(base, path) := base if {
	count(path) == 0
}

format_module_location(base, path) := loc if {
	count(path) > 0
	parts := [part |
		some i, v in path
		part := module_loc_part(path, i, v)
		part != ""
	]
	loc := concat("/", array.concat([base], parts))
}

module_loc_part(path, i, v) := sprintf("child_modules/%d", [v]) if {
	is_number(v)
	i > 0
	path[i - 1] == "child_modules"
} else := sprintf("module.%s", [v]) if {
	is_string(v)
	i > 0
	path[i - 1] == "module_calls"
	(i + 1) < count(path)
	path[i + 1] == "module"
} else := ""

malformed_errors contains "plan: malformed plan object" if {
	not is_object(input.plan)
}

top_list_names := {"resource_changes", "resource_drift"}

module_roots contains {"name": name, "root": root} if {
	is_object(input.plan)
	some name in {"planned_values", "configuration"}
	root := input.plan[name].root_module
	is_object(root)
}

module_roots contains {"name": "prior_state", "root": root} if {
	is_object(input.plan)
	root := input.plan.prior_state.values.root_module
	is_object(root)
}

module_nodes contains {"loc": format_module_location(mr.name, path), "node": node} if {
	some mr in module_roots
	walk(mr.root, [path, node])
	is_module_path(path)
	is_object(node)
}

valid_resource_type(item) if {
	is_object(item)
	t := object.get(item, "type", null)
	is_string(t)
	t != ""
}

envelopes contains {"location": name, "resource": item} if {
	is_object(input.plan)
	some name in top_list_names
	some item in object.get(input.plan, name, [])
	valid_resource_type(item)
}

envelopes contains {"location": "deferred_changes", "resource": rc} if {
	is_object(input.plan)
	some item in object.get(input.plan, "deferred_changes", [])
	rc := object.get(item, "resource_change", null)
	valid_resource_type(rc)
}

envelopes contains {"location": mn.loc, "resource": item} if {
	some mn in module_nodes
	some item in object.get(mn.node, "resources", [])
	valid_resource_type(item)
}

# Shared helpers used across policy modules.
is_valid_sha256(v) if {
	is_string(v)
	regex.match("^[0-9a-f]{64}$", v)
}

has_invalid_identity_node(val) if {
	walk(val, [_, node])
	not is_object(node)
	not is_array(node)
	node != false
}

known_identity_result(val) if {
	not has_invalid_identity_node(val)
}

contains_unknown(val) if {
	walk(val, [_, leaf])
	leaf == true
}

same_container(a, b) if {
	is_object(a)
	is_object(b)
}

same_container(a, b) if {
	is_array(a)
	is_array(b)
	count(a) == count(b)
}

path_map(root) := {p: v | walk(root, [p, v])}

all_ancestors_same_container(p, _, _) if {
	count(p) == 0
}

all_ancestors_same_container(p, bmap, amap) if {
	count(p) > 0
	every i in numbers.range(0, count(p) - 1) {
		anc := array.slice(p, 0, i)
		same_container(bmap[anc], amap[anc])
	}
}

map_get(m, key) := m[key] if {
	key in object.keys(m)
} else := null

same_at(p, bmap, amap) if {
	map_get(bmap, p) == map_get(amap, p)
}

same_at(p, bmap, amap) if {
	p in object.keys(bmap)
	p in object.keys(amap)
	same_container(bmap[p], amap[p])
}

changed_paths(before, after) := {p |
	bmap := path_map(before)
	amap := path_map(after)
	some p in (object.keys(bmap) | object.keys(amap))
	all_ancestors_same_container(p, bmap, amap)
	not same_at(p, bmap, amap)
}

path_to_strings(p) := [s |
	some part in p
	s := format_path_part(part)
]

format_path_part(part) := sprintf("%d", [part]) if {
	is_number(part)
} else := part
