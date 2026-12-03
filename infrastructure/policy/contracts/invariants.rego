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

# Private/tailnet hosts must never appear in public Traefik routes.
deny contains sprintf("traefik-public: forbidden private host in router %s", [name]) if {
	"services/data/traefik/routes.yml" in object.keys(files)
	routers := object.get(object.get(files["services/data/traefik/routes.yml"], "http", {}), "routers", {})
	some name, route in routers
	regex.match(`(omada|proxmox|zwave|ts-control|sonarr-4k|prowlarr|qb|radarr|sonarr)\.diloreto\.com|ts\.diloreto\.com`, object.get(route, "rule", ""))
}

deny contains "traefik-tailnet: publish only TCP 443 on the reviewed Tailscale IPv4" if {
	"services/infra.yml" in object.keys(files)
	not valid_tailnet_https_binding
}

valid_tailnet_https_binding if {
	tail_ingress_ipv4 := files["infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json"].tail_ingress_ipv4
	net.cidr_contains("100.64.0.0/10", tail_ingress_ipv4)
	infra_doc.services["traefik-tailnet"].ports == [sprintf("%s:443:443/tcp", [tail_ingress_ipv4])]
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
	not (path in declared_credential_paths)
}

deny contains sprintf("credentials: declared credential file %s is not referenced by Compose", [path]) if {
	"docker-compose.yml" in object.keys(files)
	credentials_path in object.keys(files)
	some path in declared_credential_paths
	not (path in compose_referenced_credential_paths)
}
