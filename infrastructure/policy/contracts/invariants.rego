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
	regex.match(`(omada|proxmox|zwave|ts-control|sonarr-4k)\.diloreto\.com|ts\.diloreto\.com`, object.get(route, "rule", ""))
}

# AWS static credentials must never be injected via Compose environment variables.
deny contains sprintf("compose: forbidden AWS credential env var %s in %s (%s)", [key, name, path]) if {
	some path in included_compose_paths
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
	endswith(path, ".sops.yaml")
	some key, val in doc
	key != "sops"
	walk(val, [_, leaf])
	not is_object(leaf)
	not is_array(leaf)
	not is_sops_encrypted(leaf)
}
