package main_test

import data.main

wolf_source := "ghcr.io/games-on-whales/es-de:edge"

sample_sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

valid_wolf_pin := {"source": wolf_source, "image": sprintf("%s@sha256:%s", [wolf_source, sample_sha])}

wolf_input(doc) := [{"path": "services/data/wolf/security.json", "contents": doc}]

test_wolf_pins_accepts_exact_reference if {
	count(main.deny) == 0 with input as wolf_input({"image_pins": [valid_wolf_pin]})
}

test_wolf_pins_refuses_unpinned_uppercase_or_retargeted_images if {
	bad_images := [
		wolf_source,
		sprintf("%s@sha256:short", [wolf_source]),
		sprintf("%s@sha256:%s", [wolf_source, upper(sample_sha)]),
		sprintf("ghcr.io/untrusted/es-de:edge@sha256:%s", [sample_sha]),
	]
	every img in bad_images {
		count(main.deny) > 0 with input as wolf_input({"image_pins": [{"source": wolf_source, "image": img}]})
	}
}

test_wolf_pins_refuses_duplicate_sources if {
	count(main.deny) > 0 with input as wolf_input({"image_pins": [valid_wolf_pin, valid_wolf_pin]})
}

test_wolf_pins_refuses_missing_or_invalid_shapes if {
	bad_docs := [{}, {"image_pins": []}, {"image_pins": "invalid"}, {"image_pins": [null]}]
	every doc in bad_docs {
		count(main.deny) > 0 with input as wolf_input(doc)
	}
}

test_compose_image_pins_enforces_tag_and_digest if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	ok_svc := {"path": "services/sample.yml", "contents": {"services": {"app": {"image": sprintf("example/app:1.2.3@sha256:%s", [sample_sha])}}}}
	count(main.deny) == 0 with input as [compose_root, ok_svc]

	unpinned := {"path": "services/sample.yml", "contents": {"services": {"app": {"image": "example/app:1.2.3"}}}}
	count(main.deny) > 0 with input as [compose_root, unpinned]

	digest_only := {"path": "services/sample.yml", "contents": {"services": {"app": {"image": sprintf("example/app@sha256:%s", [sample_sha])}}}}
	count(main.deny) > 0 with input as [compose_root, digest_only]
}

test_missing_expected_keys_fail_closed if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	ok_svc := {"path": "services/sample.yml", "contents": {"services": {"app": {"image": sprintf("example/app:1.2.3@sha256:%s", [sample_sha])}}}}
	host_missing_count := {"path": "ansible/inventory/host_vars/docker-host.yml", "contents": {}}
	count(main.deny) > 0 with input as [compose_root, ok_svc, host_missing_count]

	empty_public_routes := {"path": "services/data/traefik/routes.yml", "contents": {}}
	"traefik-public: router set does not match allowlist" in main.deny with input as [empty_public_routes]
	"traefik-public: backend URL mismatch for hass" in main.deny with input as [empty_public_routes]

	empty_tailnet_routes := {"path": "services/data/traefik-tailnet/routes.yml", "contents": {}}
	"traefik-tailnet: router allowlist mismatch" in main.deny with input as [empty_tailnet_routes]
}

test_full_bundle_requires_all_contract_files_and_text_inputs if {
	"contracts: required file services/data/traefik/routes.yml missing from full-bundle evaluation" in main.deny with input as [] with data.require_full_bundle as true
	"contracts: required file services/infra.yml missing from full-bundle evaluation" in main.deny with input as [] with data.require_full_bundle as true
	"contracts: required file services/apps.yml missing from full-bundle evaluation" in main.deny with input as [] with data.require_full_bundle as true
	"contracts: required raw text input omada_pem missing from full-bundle evaluation" in main.deny with input as [] with data.require_full_bundle as true
}

test_root_compose_refuses_top_level_services if {
	root_with_svc := {"path": "docker-compose.yml", "contents": {"include": [], "services": {"rogue": {"image": "unpinned:latest"}}}}
	"compose: root docker-compose.yml must declare services via included files" in main.deny with input as [root_with_svc]
}

test_root_compose_refuses_non_string_include_entries if {
	root_with_obj := {"path": "docker-compose.yml", "contents": {"include": [{"path": "./services/sample.yml"}]}}
	"compose: docker-compose.yml include entries must be string paths" in main.deny with input as [root_with_obj]
}

test_infra_list_environment_aws_var_refused if {
	infra := {
		"path": "services/infra.yml",
		"contents": {"services": {"omada": {"environment": ["TZ=UTC", "AWS_ACCESS_KEY_ID=leaked"]}}},
	}
	"traefik-tailnet: unexpected AWS env var in infra service omada" in main.deny with input as [infra]
}

test_bookorbit_guard_requires_books_host if {
	bookorbit := {
		"path": "services/bookorbit.yml",
		"contents": {
			"services": {"bookorbit": {
				"environment": {"APP_URL": "https://books.diloreto.com", "DISABLE_LOCAL_AUTH": "true"},
				"networks": ["bookorbit-arr", "bookorbit-db", "bookorbit-ingress", "egress"],
			}},
			"networks": {
				"bookorbit-ingress": {"internal": true},
				"bookorbit-db": {"internal": true},
				"bookorbit-arr": {"internal": true},
			},
		},
	}
	routes := {
		"path": "services/data/traefik/routes.yml",
		"contents": {"http": {"routers": {
			"books": {"rule": "Host(`books.diloreto.com`)"},
			"books-deny-local-auth": {
				"rule": "Host(`wrong.diloreto.com`) && PathRegexp(`^/api/v1/users`)",
				"service": "noop@internal",
				"entryPoints": ["websecure"],
				"priority": 100,
			},
		}}},
	}
	"bookorbit: isolation or local-auth guard policy mismatch" in main.deny with input as [bookorbit, routes]
}

test_traefik_long_syntax_docker_sock_volume_refused if {
	infra := {
		"path": "services/infra.yml",
		"contents": {"services": {
			"traefik": {"volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]},
			"traefik-tailnet": {"volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]},
		}},
	}
	"traefik-public: docker.sock must never be mounted into traefik" in main.deny with input as [infra]
	"traefik-tailnet: docker.sock must never be mounted into traefik-tailnet" in main.deny with input as [infra]
}
