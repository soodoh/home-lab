package main

# Coupled components that share a release line must stay in lockstep across
# Compose, mise, and OpenTofu so Renovate only automerges once every side matches.

image_tag(img) := m[0][1] if {
	is_string(img)
	m := regex.find_all_string_submatch_n(`^[^@\s]+:([^@\s]+)(?:@|$)`, img, 1)
	count(m) == 1
}

normalize_version(v) := trim_prefix(v, "v")

minor_line(v) := m[0][1] if {
	is_string(v)
	m := regex.find_all_string_submatch_n(`^v?([0-9]+\.[0-9]+)(?:\.|$)`, v, 1)
	count(m) == 1
}

compose_service_tag(path, name) := normalize_version(image_tag(files[path].services[name].image))

tofu_provider_version(path, provider_name) := normalize_version(ver) if {
	some tf in object.get(files[path], "terraform", [])
	some rp in object.get(tf, "required_providers", [])
	ver := rp[provider_name].version
	is_string(ver)
}

mise_tool_version(tool_name) := normalize_version(entry) if {
	entry := files["mise.toml"].tools[tool_name]
	is_string(entry)
} else := normalize_version(entry.version) if {
	entry := files["mise.toml"].tools[tool_name]
	is_object(entry)
	is_string(entry.version)
}

# Authentik: server, worker, and ldap images must pin the exact same tag.
authentik_compose_path := "services/authentik.yml"
authentik_compose_services := ["authentik-server", "authentik-worker", "authentik-ldap"]

deny contains sprintf("version_parity: Authentik Compose images in %s must share one version, got %v", [authentik_compose_path, versions]) if {
	authentik_compose_path in object.keys(files)
	versions := {svc: compose_service_tag(authentik_compose_path, svc) |
		some svc in authentik_compose_services
		svc in object.keys(object.get(files[authentik_compose_path], "services", {}))
	}
	count(versions) > 1
	count({v | some v in versions}) > 1
}

# Authentik: both OpenTofu roots must pin the exact same provider version.
authentik_tofu_paths := [
	"infrastructure/tofu/authentik/versions.tf",
	"infrastructure/tofu/authentik-access/versions.tf",
]

deny contains sprintf("version_parity: Authentik OpenTofu roots must pin the same provider version, got %v", [versions]) if {
	versions := {path: tofu_provider_version(path, "authentik") |
		some path in authentik_tofu_paths
		path in object.keys(files)
	}
	count(versions) > 1
	count({v | some v in versions}) > 1
}

same_minor_line(a, b) if {
	minor_line(a) == minor_line(b)
}

# Authentik: Compose images and OpenTofu provider must stay on the same YYYY.MM minor line.
deny contains sprintf("version_parity: Authentik %s (%s) must match %s provider minor line (%s)", [svc, img_ver, path, prov_ver]) if {
	authentik_compose_path in object.keys(files)
	some svc in authentik_compose_services
	img_ver := compose_service_tag(authentik_compose_path, svc)
	some path in authentik_tofu_paths
	path in object.keys(files)
	prov_ver := tofu_provider_version(path, "authentik")
	not same_minor_line(img_ver, prov_ver)
}

# Komodo: core, periphery, and mise km CLI must share the exact same version.
komodo_compose_path := "komodo/compose.yml"

deny contains sprintf("version_parity: Komodo core (%s) and periphery (%s) must share one version", [core_ver, periphery_ver]) if {
	komodo_compose_path in object.keys(files)
	core_ver := compose_service_tag(komodo_compose_path, "komodo-core")
	periphery_ver := compose_service_tag(komodo_compose_path, "komodo-periphery")
	core_ver != periphery_ver
}

deny contains sprintf("version_parity: Komodo %s (%s) must match mise.toml km CLI (%s)", [svc, img_ver, cli_ver]) if {
	komodo_compose_path in object.keys(files)
	"mise.toml" in object.keys(files)
	some svc in ["komodo-core", "komodo-periphery"]
	img_ver := compose_service_tag(komodo_compose_path, svc)
	cli_ver := mise_tool_version("github:moghtech/komodo")
	img_ver != cli_ver
}

# BookOrbit: app and read-aloud worker must share the exact same version.
bookorbit_compose_path := "services/bookorbit.yml"

deny contains sprintf("version_parity: BookOrbit app (%s) and read-aloud worker (%s) must share one version", [app_ver, worker_ver]) if {
	bookorbit_compose_path in object.keys(files)
	app_ver := compose_service_tag(bookorbit_compose_path, "bookorbit")
	worker_ver := compose_service_tag(bookorbit_compose_path, "bookorbit-read-aloud-worker")
	app_ver != worker_ver
}

# Mindwtr: cloud backend and web app must share the exact same version.
apps_compose_path := "services/apps.yml"

deny contains sprintf("version_parity: Mindwtr cloud (%s) and app (%s) must share one version", [cloud_ver, app_ver]) if {
	apps_compose_path in object.keys(files)
	cloud_ver := compose_service_tag(apps_compose_path, "mindwtr-cloud")
	app_ver := compose_service_tag(apps_compose_path, "mindwtr-app")
	cloud_ver != app_ver
}
