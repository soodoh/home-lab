package main

# Global security boundaries across Compose, Traefik, and SOPS inputs.

# Traefik must never mount the Docker socket or enable the Docker provider.
deny contains sprintf("traefik: docker.sock must never be mounted into %s", [name]) if {
	"services/infra.yml" in object.keys(files)
	some name in {"traefik", "traefik-tailnet"}
	svc := object.get(infra_doc.services, name, {})
	some v in object.get(svc, "volumes", [])
	contains(json.marshal(v), "docker.sock")
}

deny contains sprintf("traefik: docker provider must remain disabled in %s", [path]) if {
	some path in {"services/data/traefik/traefik.yml", "services/data/traefik-tailnet/traefik.yml"}
	path in object.keys(files)
	"docker" in object.keys(object.get(files[path], "providers", {}))
}

# A deploy's git pull replaces route files with new inodes, which a single-file bind
# mount never sees; Traefik must watch a mounted directory instead.
deny contains sprintf("traefik: file provider in %s must watch a directory, not a single file", [path]) if {
	some path in {"services/data/traefik/traefik.yml", "services/data/traefik-tailnet/traefik.yml"}
	path in object.keys(files)
	file_provider := object.get(object.get(files[path], "providers", {}), "file", {})
	object.get(file_provider, "directory", "") == ""
}

reserved_private_subdomains := {"ts-control"}

tailnet_ui_private_subdomains := {sub |
	"services/data/traefik-tailnet/dynamic/routes.yml" in object.keys(files)
	routers := object.get(object.get(files["services/data/traefik-tailnet/dynamic/routes.yml"], "http", {}), "routers", {})
	some router_name, route in routers
	not endswith(router_name, "-api")
	matches := regex.find_all_string_submatch_n("Host\\(`([a-z0-9-]+)\\.ts\\.diloreto\\.com`\\)", object.get(route, "rule", ""), -1)
	some m in matches
	sub := m[1]
}

forbidden_public_private_subdomains := reserved_private_subdomains | tailnet_ui_private_subdomains

forbidden_public_host_rule(rule) if {
	regex.match(`ts\.diloreto\.com`, rule)
}

forbidden_public_host_rule(rule) if {
	some sub in forbidden_public_private_subdomains
	regex.match(sprintf(`(^|[^a-z0-9-])%s\.diloreto\.com`, [sub]), rule)
}

# Private/tailnet hosts must never appear in public Traefik routes.
deny contains sprintf("traefik-public: forbidden private host in router %s", [name]) if {
	"services/data/traefik/dynamic/routes.yml" in object.keys(files)
	routers := object.get(object.get(files["services/data/traefik/dynamic/routes.yml"], "http", {}), "routers", {})
	some name, route in routers
	forbidden_public_host_rule(object.get(route, "rule", ""))
}

deny contains "traefik-tailnet: publish only TCP 443 and 9443 on the reviewed Tailscale IPv4" if {
	"services/infra.yml" in object.keys(files)
	not valid_tailnet_https_binding
}

valid_tailnet_https_binding if {
	tail_ingress_ipv4 := files["infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json"].tail_ingress_ipv4
	net.cidr_contains("100.64.0.0/10", tail_ingress_ipv4)
	infra_doc.services["traefik-tailnet"].ports == [
		sprintf("%s:443:443/tcp", [tail_ingress_ipv4]),
		sprintf("%s:9443:9443/tcp", [tail_ingress_ipv4]),
	]
}

# tag:gha-agent may reach only the llm-ci port, so that entry point must serve
# CLIProxyAPI alone. A router without entryPoints would join every entry point.
tailnet_routes_path := "services/data/traefik-tailnet/dynamic/routes.yml"

tailnet_routers := object.get(object.get(files[tailnet_routes_path], "http", {}), "routers", {}) if {
	tailnet_routes_path in object.keys(files)
}

deny contains sprintf("traefik-tailnet: router %s must declare its entryPoints", [name]) if {
	some name, route in tailnet_routers
	count(object.get(route, "entryPoints", [])) == 0
}

deny contains sprintf("traefik-tailnet: router %s must not use the llm-ci entry point", [name]) if {
	some name, route in tailnet_routers
	"llm-ci" in object.get(route, "entryPoints", [])
	not llm_ci_router(route)
}

llm_ci_router(route) if {
	route.entryPoints == ["llm-ci"]
	route.rule == "Host(`llm.ts.diloreto.com`) && (PathPrefix(`/v1/`) || PathPrefix(`/v1beta/`))"
	route.service == "cli-proxy-api"
	not "middlewares" in object.keys(route)
}

llm_ci_router(route) if {
	route.entryPoints == ["llm-ci"]
	route.rule == "Host(`llm.ts.diloreto.com`) && Path(`/v1/provider-status`)"
	route.service == "cli-proxy-usage-status"
	not "middlewares" in object.keys(route)
}

# AWS static credentials must never be injected via Compose environment variables.
deny contains sprintf("compose: forbidden AWS credential env var %s in %s (%s)", [key, name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	env_names := service_env_names(svc)
	some key in {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}
	key in env_names
}

deny contains sprintf("traefik-tailnet: unexpected AWS_SHARED_CREDENTIALS_FILE in infra service %s", [name]) if {
	"services/infra.yml" in object.keys(files)
	some name, svc in object.get(infra_doc, "services", {})
	name != "traefik-tailnet"
	"AWS_SHARED_CREDENTIALS_FILE" in service_env_names(svc)
}

# Committed SOPS files must never contain unencrypted secret values.
is_sops_encrypted(val) if {
	is_string(val)
	regex.match(`^ENC\[AES256_GCM,`, val)
}

deny contains sprintf("sops: %s key %s must be encrypted", [path, key]) if {
	some path, doc in files
	regex.match(`\.sops\.(yaml|json)$`, path)
	some key, val in doc
	key != "sops"
	walk(val, [_, leaf])
	not is_object(leaf)
	not is_array(leaf)
	not is_sops_encrypted(leaf)
}

# Authentik non-secret desired inventory must never grant superuser or embed secrets.
authentik_desired_path := "infrastructure/tofu/authentik/desired.json"

deny contains sprintf("authentik: managed group %s must not be superuser", [name]) if {
	authentik_desired_path in object.keys(files)
	some name, group in object.get(files[authentik_desired_path], "groups", {})
	group.is_superuser == true
}

deny contains sprintf("authentik: desired.json must not contain secret field %s", [key]) if {
	authentik_desired_path in object.keys(files)
	walk(files[authentik_desired_path], [_, node])
	is_object(node)
	some key in {"client_secret", "cookie_secret", "password", "token"}
	key in object.keys(node)
}

# Credential files must stay under /etc/docker-compose/credentials/, root-owned, and non-world-accessible.
credentials_path := "services/credentials.json"

valid_credential_sources := {"production", "authentik", "cli_proxy"}

deny contains sprintf("credentials: unsafe path or permissions for %s", [entry.path]) if {
	credentials_path in object.keys(files)
	some entry in object.get(files[credentials_path], "files", [])
	not valid_credential_file(entry)
}

valid_credential_file(entry) if {
	startswith(entry.path, "/etc/docker-compose/credentials/")
	entry.owner == "0"
	regex.match(`^0[0-7]{2}0$`, entry.mode)
}

deny contains sprintf("credentials: invalid source or selector for %s", [entry.path]) if {
	credentials_path in object.keys(files)
	some entry in object.get(files[credentials_path], "files", [])
	not valid_credential_selector(entry)
}

valid_credential_selector(entry) if {
	has_key := "key" in object.keys(entry)
	has_template := "template" in object.keys(entry)
	has_key != has_template
	source := object.get(entry, "source", "production")
	source in valid_credential_sources
}

compose_referenced_credential_paths := {file |
	some path in included_compose_paths
	path in object.keys(files)
	some _, secret in object.get(files[path], "secrets", {})
	file := object.get(secret, "file", "")
	is_string(file)
	startswith(file, "/etc/docker-compose/credentials/")
} | {src |
	some path in included_compose_paths
	path in object.keys(files)
	some _, svc in object.get(files[path], "services", {})
	some vol in object.get(svc, "volumes", [])
	src := compose_volume_source(vol)
	startswith(src, "/etc/docker-compose/credentials/")
}

compose_volume_source(vol) := split(vol, ":")[0] if {
	is_string(vol)
} else := vol.source if {
	is_object(vol)
	is_string(vol.source)
} else := ""

declared_credential_paths := {entry.path |
	credentials_path in object.keys(files)
	some entry in object.get(files[credentials_path], "files", [])
}

deny contains sprintf("credentials: Compose mounts undeclared credential file %s", [path]) if {
	"docker-compose.yml" in object.keys(files)
	credentials_path in object.keys(files)
	some path in compose_referenced_credential_paths
	not path in declared_credential_paths
}

deny contains sprintf("credentials: declared credential file %s is not referenced by Compose", [path]) if {
	"docker-compose.yml" in object.keys(files)
	credentials_path in object.keys(files)
	some path in declared_credential_paths
	not path in compose_referenced_credential_paths
}

# Each manifest entry names exactly the Compose services that mount its file, and
# those that share a mounting service's namespaces, so credential publication
# recreates the right consumers when the file changes. A container joined to a
# recreated container's network or PID namespace loses it and cannot restart.
compose_service_secret_source(ref) := ref if {
	is_string(ref)
} else := ref.source if {
	is_object(ref)
	is_string(ref.source)
} else := ""

credential_mounts_by_path[file] contains name if {
	some path in included_compose_paths
	path in object.keys(files)
	secrets := object.get(files[path], "secrets", {})
	some name, svc in object.get(files[path], "services", {})
	some ref in object.get(svc, "secrets", [])
	secret := object.get(secrets, compose_service_secret_source(ref), {})
	file := object.get(secret, "file", "")
	startswith(file, "/etc/docker-compose/credentials/")
}

credential_mounts_by_path[file] contains name if {
	some path in included_compose_paths
	path in object.keys(files)
	some name, svc in object.get(files[path], "services", {})
	some vol in object.get(svc, "volumes", [])
	file := compose_volume_source(vol)
	startswith(file, "/etc/docker-compose/credentials/")
}

compose_namespace_parents(svc) := {trim_prefix(mode, "service:") |
	some key in ["network_mode", "pid", "ipc"]
	mode := object.get(svc, key, "")
	is_string(mode)
	startswith(mode, "service:")
}

credential_consumers_by_path[file] contains name if {
	some file, mounted in credential_mounts_by_path
	some name in mounted
}

credential_consumers_by_path[file] contains name if {
	some path in included_compose_paths
	path in object.keys(files)
	some name, svc in object.get(files[path], "services", {})
	some parent in compose_namespace_parents(svc)
	some file, mounted in credential_mounts_by_path
	parent in mounted
}

deny contains sprintf("credentials: consumers of %s must be %v, not %v", [entry.path, sort(mounted), sort(declared)]) if {
	"docker-compose.yml" in object.keys(files)
	credentials_path in object.keys(files)
	some entry in object.get(files[credentials_path], "files", [])
	mounted := object.get(credential_consumers_by_path, entry.path, set())
	declared := {c | some c in object.get(entry, "consumers", [])}
	mounted != declared
}

deny contains sprintf("credentials: %s may only be rotated by db_passwords", [entry.path]) if {
	credentials_path in object.keys(files)
	some entry in object.get(files[credentials_path], "files", [])
	rotated_by := object.get(entry, "rotated_by", "db_passwords")
	rotated_by != "db_passwords"
}

# Container runtime hardening contracts across all Compose services (including standalone Komodo).
privileged_allowed_services := {"t3code-dind"}

no_new_privileges_exempt_services := {"wolf", "t3code-dind"}

cap_drop_exempt_services := {"wolf", "komodo-periphery", "t3code-dind"}

host_network_allowed_services := {"homeassistant", "wolf"}

deny contains sprintf("compose_hardening: %s (%s) must not run privileged", [name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	not name in privileged_allowed_services
	object.get(svc, "privileged", false) == true
}

deny contains sprintf("compose_hardening: %s (%s) must enable no-new-privileges:true", [name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	not name in no_new_privileges_exempt_services
	not has_no_new_privileges(svc)
}

has_no_new_privileges(svc) if {
	some opt in object.get(svc, "security_opt", [])
	opt == "no-new-privileges:true"
}

deny contains sprintf("compose_hardening: %s (%s) must drop ALL capabilities", [name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	not name in cap_drop_exempt_services
	not drops_all_caps(svc)
}

drops_all_caps(svc) if {
	some cap in object.get(svc, "cap_drop", [])
	upper(cap) == "ALL"
}

deny contains sprintf("compose_hardening: %s (%s) must declare mem_limit", [name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	not has_valid_mem_limit(svc)
}

has_valid_mem_limit(svc) if {
	lim := object.get(svc, "mem_limit", null)
	is_string(lim)
	count(trim_space(lim)) > 0
}

has_valid_mem_limit(svc) if {
	lim := object.get(svc, "mem_limit", null)
	is_number(lim)
	lim > 0
}

deny contains sprintf("compose_hardening: %s (%s) must declare positive pids_limit", [name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	not has_valid_pids_limit(svc)
}

has_valid_pids_limit(svc) if {
	lim := object.get(svc, "pids_limit", null)
	is_number(lim)
	lim > 0
}

deny contains sprintf("compose_hardening: %s (%s) must not use host networking", [name, path]) if {
	some path in all_pinned_compose_paths
	some name, svc in object.get(files[path], "services", {})
	not name in host_network_allowed_services
	object.get(svc, "network_mode", "") == "host"
}
