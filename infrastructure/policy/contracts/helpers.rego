package main

files := {item.path: item.contents | some item in input}

infra_doc := files["services/infra.yml"]

included_compose_paths := [trim_prefix(p, "./") | some p in files["docker-compose.yml"].include; is_string(p)]

service_network_names(service) := {n | some n in service.networks} if {
	is_array(service.networks)
} else := object.keys(service.networks) if {
	is_object(service.networks)
} else := set()

service_env_names(service) := {split(entry, "=")[0] |
	some entry in service.environment
	is_string(entry)
} if {
	is_array(service.environment)
} else := object.keys(service.environment) if {
	is_object(service.environment)
} else := set()

required_contract_files := {
	"docker-compose.yml",
	"services/apps.yml",
	"services/authentik.yml",
	"services/bookorbit.yml",
	"services/cli-proxy-api.yml",
	"services/hass.yml",
	"services/infra.yml",
	"services/nextcloud.yml",
	"services/servarr.yml",
	"services/uchiyomi-x.yml",
	"services/data/traefik/traefik.yml",
	"services/data/traefik/routes.yml",
	"services/data/traefik-tailnet/traefik.yml",
	"services/data/traefik-tailnet/routes.yml",
	"services/data/gost/tailscale-control.yml",
	"services/data/wolf/security.json",
	"infrastructure/tofu/omada/desired.json",
	"infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json",
	"ansible/inventory/host_vars/docker-host.yml",
	"secrets/production.sops.yaml",
}

deny contains sprintf("contracts: required file %s missing from full-bundle evaluation", [path]) if {
	data.require_full_bundle == true
	some path in required_contract_files
	not (path in object.keys(files))
}

has_omada_pem if {
	is_string(data.omada_pem)
}

has_borgmatic_config if {
	is_string(data.borgmatic_config)
}

deny contains "contracts: required raw text input omada_pem missing from full-bundle evaluation" if {
	data.require_full_bundle == true
	not has_omada_pem
}

deny contains "contracts: required raw text input borgmatic_config missing from full-bundle evaluation" if {
	data.require_full_bundle == true
	not has_borgmatic_config
}
