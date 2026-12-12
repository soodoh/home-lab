package main_test

import data.main

sample_sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

hardened_app_base := {
	"image": sprintf("example/app:1.2.3@sha256:%s", [sample_sha]),
	"security_opt": ["no-new-privileges:true"],
	"cap_drop": ["ALL"],
	"mem_limit": "256m",
	"pids_limit": 128,
}

test_compose_image_pins_enforces_tag_and_digest if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	ok_svc := {"path": "services/sample.yml", "contents": {"services": {"app": hardened_app_base}}}
	count(main.deny) == 0 with input as [compose_root, ok_svc]

	unpinned := {"path": "services/sample.yml", "contents": {"services": {"app": object.union(hardened_app_base, {"image": "example/app:1.2.3"})}}}
	count(main.deny) > 0 with input as [compose_root, unpinned]

	digest_only := {"path": "services/sample.yml", "contents": {"services": {"app": object.union(hardened_app_base, {"image": sprintf("example/app@sha256:%s", [sample_sha])})}}}
	count(main.deny) > 0 with input as [compose_root, digest_only]
}

test_root_compose_refuses_top_level_services if {
	root_with_svc := {"path": "docker-compose.yml", "contents": {"include": [], "services": {"rogue": {"image": "unpinned:latest"}}}}
	"compose: root docker-compose.yml must declare services via included files" in main.deny with input as [root_with_svc]
}

test_root_compose_refuses_non_string_include_entries if {
	root_with_obj := {"path": "docker-compose.yml", "contents": {"include": [{"path": "./services/sample.yml"}]}}
	"compose: docker-compose.yml include entries must be string paths" in main.deny with input as [root_with_obj]
}

test_traefik_docker_sock_volume_refused if {
	infra := {
		"path": "services/infra.yml",
		"contents": {"services": {
			"traefik": {"volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}]},
			"traefik-tailnet": {"volumes": ["/var/run/docker.sock:/var/run/docker.sock:ro"]},
		}},
	}
	"traefik: docker.sock must never be mounted into traefik" in main.deny with input as [infra]
	"traefik: docker.sock must never be mounted into traefik-tailnet" in main.deny with input as [infra]
}

traefik_static(provider) := {"path": "services/data/traefik/traefik.yml", "contents": {"providers": {"file": provider}}}

test_traefik_file_provider_requires_a_watched_directory if {
	refusal := "traefik: file provider in services/data/traefik/traefik.yml must watch a directory, not a single file"
	refusal in main.deny with input as [traefik_static({"filename": "/etc/traefik/routes.yml"})]
	not refusal in main.deny with input as [traefik_static({"directory": "/etc/traefik/dynamic"})]
}

test_traefik_public_refuses_private_hosts if {
	tailnet_routes := {
		"path": "services/data/traefik-tailnet/dynamic/routes.yml",
		"contents": {"http": {"routers": {
			"prowlarr": {"rule": "Host(`prowlarr.ts.diloreto.com`)"},
			"llm": {"rule": "Host(`llm.ts.diloreto.com`)"},
			"uchiyomi-x": {"rule": "Host(`x.ts.diloreto.com`)"},
			"seerr-api": {"rule": "Host(`seerr.ts.diloreto.com`) && PathPrefix(`/api/v1/`)"},
		}}},
	}
	routes := {
		"path": "services/data/traefik/dynamic/routes.yml",
		"contents": {"http": {"routers": {
			"leak": {"rule": "Host(`omada.ts.diloreto.com`)"},
			"arr-leak": {"rule": "Host(`prowlarr.diloreto.com`)"},
			"llm-leak": {"rule": "Host(`llm.diloreto.com`)"},
			"short-leak": {"rule": "Host(`x.diloreto.com`)"},
			"control-leak": {"rule": "Host(`ts-control.diloreto.com`)"},
			"seerr-public": {"rule": "Host(`seerr.diloreto.com`)"},
			"matrix-public": {"rule": "Host(`matrix.diloreto.com`)"},
		}}},
	}
	denials := main.deny with input as [tailnet_routes, routes]
	"traefik-public: forbidden private host in router leak" in denials
	"traefik-public: forbidden private host in router arr-leak" in denials
	"traefik-public: forbidden private host in router llm-leak" in denials
	"traefik-public: forbidden private host in router short-leak" in denials
	"traefik-public: forbidden private host in router control-leak" in denials
	not "traefik-public: forbidden private host in router seerr-public" in denials
	not "traefik-public: forbidden private host in router matrix-public" in denials
}

test_aws_credential_env_vars_refused if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/infra.yml"]}}
	infra := {
		"path": "services/infra.yml",
		"contents": {"services": {"omada": {"image": sprintf("example/omada:1.0.0@sha256:%s", [sample_sha]), "environment": ["TZ=UTC", "AWS_ACCESS_KEY_ID=leaked"]}}},
	}
	"compose: forbidden AWS credential env var AWS_ACCESS_KEY_ID in omada (services/infra.yml)" in main.deny with input as [compose_root, infra]
}

test_sops_refuses_plaintext_secret if {
	sops := {
		"path": "secrets/production.sops.yaml",
		"contents": {"API_KEY": "plaintext-oops", "sops": {"version": "3.13.3"}},
	}
	"sops: secrets/production.sops.yaml key API_KEY must be encrypted" in main.deny with input as [sops]
}

test_traefik_tailnet_requires_only_reviewed_tcp_bind if {
	tfvars := {
		"path": "infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json",
		"contents": {"tail_ingress_ipv4": "100.116.163.42"},
	}
	message := "traefik-tailnet: publish only TCP 443 and 9443 on the reviewed Tailscale IPv4"
	good := ["100.116.163.42:443:443/tcp", "100.116.163.42:9443:9443/tcp"]
	infra := {"path": "services/infra.yml", "contents": {"services": {"traefik-tailnet": {"ports": good}}}}
	not message in main.deny with input as [infra, tfvars]
	message in main.deny with input as [infra]
	every ports in [
		["443:443"],
		["0.0.0.0:443:443/tcp"],
		["192.168.1.10:443:443/tcp"],
		["100.116.163.42:443:443/tcp"],
		["100.116.163.42:443:443/tcp", "9443:9443/tcp"],
		["100.116.163.42:443:443/tcp", "0.0.0.0:9443:9443/tcp"],
		array.concat(good, ["100.116.163.42:443:443/udp"]),
	] {
		bad := {"path": "services/infra.yml", "contents": {"services": {"traefik-tailnet": {"ports": ports}}}}
		message in main.deny with input as [bad, tfvars]
	}
}

tailnet_routes(routers) := {"path": "services/data/traefik-tailnet/dynamic/routes.yml", "contents": {"http": {"routers": routers}}}

test_llm_ci_entry_point_serves_only_cli_proxy_api if {
	llm_ci := {"rule": "Host(`llm.ts.diloreto.com`) && (PathPrefix(`/v1/`) || PathPrefix(`/v1beta/`))", "entryPoints": ["llm-ci"], "service": "cli-proxy-api"}
	llm_ci_usage := {"rule": "Host(`llm.ts.diloreto.com`) && Path(`/v1/provider-status`)", "entryPoints": ["llm-ci"], "service": "cli-proxy-usage-status"}
	komodo := {"rule": "Host(`komodo.ts.diloreto.com`)", "entryPoints": ["tailnet"], "service": "komodo"}
	count(main.deny) == 0 with input as [tailnet_routes({"llm-ci": llm_ci, "llm-ci-usage": llm_ci_usage, "komodo": komodo})]

	"traefik-tailnet: router komodo must declare its entryPoints" in main.deny with input as [tailnet_routes({"komodo": object.remove(komodo, ["entryPoints"])})]
	every name, route in {
		"komodo": object.union(komodo, {"entryPoints": ["tailnet", "llm-ci"]}),
		"other-host": object.union(llm_ci, {"rule": "Host(`komodo.ts.diloreto.com`)"}),
		"path-widened": object.union(llm_ci, {"rule": "Host(`llm.ts.diloreto.com`) || Host(`komodo.ts.diloreto.com`)"}),
		"management-path": object.union(llm_ci, {"rule": "Host(`llm.ts.diloreto.com`)"}),
		"other-service": object.union(llm_ci, {"service": "komodo"}),
		"both-entry-points": object.union(llm_ci, {"entryPoints": ["tailnet", "llm-ci"]}),
		"with-middleware": object.union(llm_ci, {"middlewares": ["strip@file"]}),
		"usage-wrong-path": object.union(llm_ci_usage, {"rule": "Host(`llm.ts.diloreto.com`) && PathPrefix(`/v8/management/`)"}),
	} {
		sprintf("traefik-tailnet: router %s must not use the llm-ci entry point", [name]) in main.deny with input as [tailnet_routes({name: route})]
	}
}

test_komodo_aws_credential_env_var_refused if {
	komodo := {
		"path": "komodo/compose.yml",
		"contents": {"services": {"komodo-core": {
			"image": sprintf("example/komodo:1.0.0@sha256:%s", [sample_sha]),
			"environment": {"AWS_SECRET_ACCESS_KEY": "synthetic"},
		}}},
	}
	"compose: forbidden AWS credential env var AWS_SECRET_ACCESS_KEY in komodo-core (komodo/compose.yml)" in main.deny with input as [komodo]
}

test_sops_json_refuses_nested_plaintext_secret if {
	sops := {
		"path": "secrets/example.sops.json",
		"contents": {"smtp": {"token": "plaintext-oops"}, "sops": {"version": "3.13.3"}},
	}
	"sops: secrets/example.sops.json key smtp must be encrypted" in main.deny with input as [sops]
}

test_authentik_desired_refuses_superuser_and_secrets if {
	bad := {
		"path": "infrastructure/tofu/authentik/desired.json",
		"contents": {
			"groups": {"jellyfin": {"is_superuser": true}},
			"oauthProviders": {"app": {"client_secret": "oops"}},
		},
	}
	"authentik: managed group jellyfin must not be superuser" in main.deny with input as [bad]
	"authentik: desired.json must not contain secret field client_secret" in main.deny with input as [bad]
}

test_credentials_refuses_world_readable_or_outside_path if {
	bad := {
		"path": "services/credentials.json",
		"contents": {"files": [
			{"path": "/etc/docker-compose/credentials/a", "key": "A", "owner": "0", "mode": "0644"},
			{"path": "/tmp/outside", "key": "B", "owner": "0", "mode": "0400"},
			{"path": "/etc/docker-compose/credentials/bad-src", "source": "unknown", "key": "C", "owner": "0", "mode": "0400"},
		]},
	}
	"credentials: unsafe path or permissions for /etc/docker-compose/credentials/a" in main.deny with input as [bad]
	"credentials: unsafe path or permissions for /tmp/outside" in main.deny with input as [bad]
	"credentials: invalid source or selector for /etc/docker-compose/credentials/bad-src" in main.deny with input as [bad]
}

test_credentials_bidirectional_compose_manifest_invariant if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	sample := {
		"path": "services/sample.yml",
		"contents": {
			"services": {"app": object.union(hardened_app_base, {
				"secrets": ["s1"],
				"volumes": [{"type": "bind", "source": "/etc/docker-compose/credentials/bind-cfg", "target": "/cfg"}],
			})},
			"secrets": {"s1": {"file": "/etc/docker-compose/credentials/secret-a"}},
		},
	}
	matching_creds := {
		"path": "services/credentials.json",
		"contents": {"files": [
			{"path": "/etc/docker-compose/credentials/secret-a", "key": "SECRET_A", "owner": "0", "mode": "0400", "consumers": ["app"]},
			{"path": "/etc/docker-compose/credentials/bind-cfg", "template": "services/data/cfg.j2", "owner": "0", "mode": "0400", "consumers": ["app"]},
		]},
	}
	count(main.deny) == 0 with input as [compose_root, sample, matching_creds]

	drifted_creds := {
		"path": "services/credentials.json",
		"contents": {"files": [
			{"path": "/etc/docker-compose/credentials/orphan-b", "key": "ORPHAN_B", "owner": "0", "mode": "0400"},
			{"path": "/etc/docker-compose/credentials/bind-cfg", "template": "services/data/cfg.j2", "owner": "0", "mode": "0400"},
		]},
	}
	"credentials: Compose mounts undeclared credential file /etc/docker-compose/credentials/secret-a" in main.deny with input as [compose_root, sample, drifted_creds]
	"credentials: declared credential file /etc/docker-compose/credentials/orphan-b is not referenced by Compose" in main.deny with input as [compose_root, sample, drifted_creds]
}

test_compose_hardening_invariants if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	unhardened := {
		"path": "services/sample.yml",
		"contents": {"services": {"app": {
			"image": sprintf("example/app:1.2.3@sha256:%s", [sample_sha]),
			"privileged": true,
			"network_mode": "host",
		}}},
	}
	denials := main.deny with input as [compose_root, unhardened]
	"compose_hardening: app (services/sample.yml) must not run privileged" in denials
	"compose_hardening: app (services/sample.yml) must enable no-new-privileges:true" in denials
	"compose_hardening: app (services/sample.yml) must drop ALL capabilities" in denials
	"compose_hardening: app (services/sample.yml) must declare mem_limit" in denials
	"compose_hardening: app (services/sample.yml) must declare positive pids_limit" in denials
	"compose_hardening: app (services/sample.yml) must not use host networking" in denials

	exempt_wolf := {
		"path": "services/sample.yml",
		"contents": {"services": {"wolf": {
			"image": sprintf("example/wolf:1.0.0@sha256:%s", [sample_sha]),
			"network_mode": "host",
			"mem_limit": "4g",
			"pids_limit": 512,
		}}},
	}
	count(main.deny) == 0 with input as [compose_root, exempt_wolf]

	exempt_dind := {
		"path": "services/sample.yml",
		"contents": {"services": {"t3code-dind": {
			"image": sprintf("docker:29.10.2-dind-rootless@sha256:%s", [sample_sha]),
			"privileged": true,
			"mem_limit": "16g",
			"pids_limit": 2048,
		}}},
	}
	count(main.deny) == 0 with input as [compose_root, exempt_dind]
}

test_credential_consumers_must_match_compose_mounts if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	sample := {"path": "services/sample.yml", "contents": {
		"secrets": {"app_token": {"file": "/etc/docker-compose/credentials/app-token"}},
		"services": {
			"app": object.union(hardened_app_base, {"secrets": ["app_token"]}),
			"worker": object.union(hardened_app_base, {
				"secrets": [{"source": "app_token", "target": "token"}],
				"volumes": ["/etc/docker-compose/credentials/worker.env:/run/worker.env:ro"],
			}),
		},
	}}
	token := {"path": "/etc/docker-compose/credentials/app-token", "key": "A", "owner": "0", "mode": "0400"}
	env := {"path": "/etc/docker-compose/credentials/worker.env", "key": "B", "owner": "0", "mode": "0400"}

	good := {"path": "services/credentials.json", "contents": {"files": [
		object.union(token, {"consumers": ["app", "worker"]}),
		object.union(env, {"consumers": ["worker"]}),
	]}}
	count({m | some m in main.deny; startswith(m, "credentials:")}) == 0 with input as [compose_root, sample, good]

	missing := {"path": "services/credentials.json", "contents": {"files": [
		object.union(token, {"consumers": ["app"]}),
		object.union(env, {"consumers": ["worker"]}),
	]}}
	"credentials: consumers of /etc/docker-compose/credentials/app-token must be [\"app\", \"worker\"], not [\"app\"]" in main.deny with input as [compose_root, sample, missing]

	absent := {"path": "services/credentials.json", "contents": {"files": [
		token,
		object.union(env, {"consumers": ["worker"]}),
	]}}
	some m in main.deny with input as [compose_root, sample, absent]
	startswith(m, "credentials: consumers of /etc/docker-compose/credentials/app-token")
}

test_credential_consumers_include_namespace_dependents if {
	compose_root := {"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}}
	sample := {"path": "services/sample.yml", "contents": {
		"secrets": {"app_token": {"file": "/etc/docker-compose/credentials/app-token"}},
		"services": {
			"app": object.union(hardened_app_base, {"secrets": ["app_token"]}),
			"sidecar": object.union(hardened_app_base, {"network_mode": "service:app"}),
			"watcher": object.union(hardened_app_base, {"pid": "service:app"}),
		},
	}}
	token := {"path": "/etc/docker-compose/credentials/app-token", "key": "A", "owner": "0", "mode": "0400"}

	good := {"path": "services/credentials.json", "contents": {"files": [
		object.union(token, {"consumers": ["app", "sidecar", "watcher"]}),
	]}}
	count({m | some m in main.deny; startswith(m, "credentials:")}) == 0 with input as [compose_root, sample, good]

	mounts_only := {"path": "services/credentials.json", "contents": {"files": [
		object.union(token, {"consumers": ["app"]}),
	]}}
	"credentials: consumers of /etc/docker-compose/credentials/app-token must be [\"app\", \"sidecar\", \"watcher\"], not [\"app\"]" in main.deny with input as [compose_root, sample, mounts_only]
}

test_credential_rotation_owner_is_db_passwords if {
	bad := {"path": "services/credentials.json", "contents": {"files": [{
		"path": "/etc/docker-compose/credentials/db", "key": "DB", "owner": "0", "mode": "0400",
		"consumers": ["db"], "rotated_by": "someone",
	}]}}
	"credentials: /etc/docker-compose/credentials/db may only be rotated by db_passwords" in main.deny with input as [bad]
}

ingress_bundle(app_networks, routers, provider) := [
	{"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}},
	{"path": "services/sample.yml", "contents": {
		"services": {
			"traefik": {"networks": ["app-ingress", "auth-ingress", "edge"]},
			"traefik-tailnet": {"networks": ["auth-ingress"]},
			"authentik-server": {"networks": ["auth-ingress", "admin-ingress"]},
			"app": {"container_name": "app-container", "networks": app_networks},
		},
		"networks": {
			"app-ingress": {"internal": true, "ipam": {"config": [{"subnet": "172.26.40.0/29"}]}},
			"admin-ingress": {"internal": true, "ipam": {"config": [{"subnet": "172.26.41.0/29"}]}},
			"auth-ingress": {"internal": true, "ipam": {"config": [{"subnet": "172.26.42.0/29"}]}},
			"edge": {"ipam": {"config": [{"subnet": "172.31.0.0/16"}]}},
		},
	}},
	{"path": "services/data/traefik/dynamic/routes.yml", "contents": {"http": {
		"routers": routers,
		"middlewares": {"app-auth": {"forwardAuth": {"address": "http://authentik-server:9000/outpost.goauthentik.io/auth/traefik"}}},
		"services": {
			"authentik": {"loadBalancer": {"servers": [{"url": "http://authentik-server:9000"}]}},
			"app": {"loadBalancer": {"servers": [{"url": "http://app-container:8080"}]}},
			"lan": {"loadBalancer": {"servers": [{"url": "https://192.168.0.10:8006"}]}},
		},
	}}},
	{"path": "services/data/traefik-tailnet/dynamic/routes.yml", "contents": {"http": {"routers": {}, "services": {}}}},
	{"path": "infrastructure/tofu/authentik/desired.json", "contents": {"proxyProviders": {"app": provider}}},
]

ingress_denials(bundle) := {m | some m in main.deny with input as bundle; startswith(m, "ingress:")}

proxy_provider := {"mode": "proxy", "external_host": "https://app.example.test", "internal_host": "http://app:8080"}

gated_proxy_routers := {"app": {"rule": "Host(`app.example.test`)", "service": "authentik"}}

test_ingress_accepts_reachable_backends_and_gated_proxy_provider if {
	count(ingress_denials(ingress_bundle(["app-ingress", "admin-ingress"], gated_proxy_routers, proxy_provider))) == 0
}

test_ingress_refuses_route_backend_without_shared_network if {
	denials := ingress_denials(ingress_bundle(["admin-ingress"], gated_proxy_routers, proxy_provider))
	denials == {"ingress: traefik cannot reach app-container for route service app"}
}

test_ingress_refuses_unreachable_proxy_provider_backend if {
	denials := ingress_denials(ingress_bundle(["app-ingress"], gated_proxy_routers, proxy_provider))
	denials == {"ingress: authentik-server cannot reach app for proxy provider app"}
}

test_ingress_refuses_ungated_proxy_provider_route if {
	ungated := {"app": {"rule": "Host(`app.example.test`)", "service": "app"}}
	denials := ingress_denials(ingress_bundle(["app-ingress", "admin-ingress"], ungated, proxy_provider))
	denials == {"ingress: Authentik proxy provider app has no gated catch-all route for app.example.test"}
}

test_ingress_forward_auth_provider_requires_authentik_middleware if {
	provider := object.union(proxy_provider, {"mode": "forward_single"})
	path_route := {"rule": "Host(`app.example.test`) && PathPrefix(`/api/`)", "service": "app"}
	gated := {"app": {"rule": "Host(`app.example.test`)", "service": "app", "middlewares": ["app-auth"]}, "app-api": path_route}
	count(ingress_denials(ingress_bundle(["app-ingress"], gated, provider))) == 0

	ungated := {"app": {"rule": "Host(`app.example.test`)", "service": "app"}, "app-api": path_route}
	denials := ingress_denials(ingress_bundle(["app-ingress"], ungated, provider))
	denials == {"ingress: Authentik forward_single provider app has no gated catch-all route for app.example.test"}
}

test_ingress_refuses_overlapping_subnets if {
	bundle := ingress_bundle(["app-ingress", "admin-ingress"], gated_proxy_routers, proxy_provider)
	overlapping := json.patch(bundle, [{
		"op": "replace",
		"path": "/1/contents/networks/admin-ingress/ipam/config/0/subnet",
		"value": "172.26.40.0/28",
	}])
	"ingress: subnet 172.26.40.0/28 of admin-ingress overlaps 172.26.40.0/29 of app-ingress" in ingress_denials(overlapping)
}

icc_bundle(url) := [
	{"path": "docker-compose.yml", "contents": {"include": ["./services/sample.yml"]}},
	{"path": "services/sample.yml", "contents": {
		"services": {
			"app": {"environment": {"WORKER_URL": url}, "networks": ["egress", "private"]},
			"worker": {"container_name": "worker-container", "networks": {
				"egress": {},
				"private": {"aliases": ["worker-internal"]},
			}},
		},
		"networks": {
			"egress": {"driver_opts": {"com.docker.network.bridge.enable_icc": "false"}},
			"private": {"internal": true},
		},
	}},
]

test_ingress_refuses_env_urls_resolving_across_icc_off_bridges if {
	count(ingress_denials(icc_bundle("http://worker-internal:8787"))) == 0
	ingress_denials(icc_bundle("http://worker:8787")) == {"ingress: app reaches worker over ICC-off egress; use an alias on a shared ICC-on network"}
	ingress_denials(icc_bundle("http://worker-container:8787")) == {"ingress: app reaches worker-container over ICC-off egress; use an alias on a shared ICC-on network"}
}

version_parity_denials(bundle) := {m | some m in main.deny with input as bundle; startswith(m, "version_parity:")}

tofu_authentik_versions(path, ver) := {
	"path": path,
	"contents": {"terraform": [{"required_providers": [{"authentik": {
		"source": "registry.terraform.io/goauthentik/authentik",
		"version": ver,
	}}]}]},
}

authentik_parity_bundle(server_tag, worker_tag, ldap_tag, app_prov, access_prov) := [
	{"path": "services/authentik.yml", "contents": {"services": {
		"authentik-server": {"image": sprintf("ghcr.io/goauthentik/server:%s@sha256:%s", [server_tag, sample_sha])},
		"authentik-worker": {"image": sprintf("ghcr.io/goauthentik/server:%s@sha256:%s", [worker_tag, sample_sha])},
		"authentik-ldap": {"image": sprintf("ghcr.io/goauthentik/ldap:%s@sha256:%s", [ldap_tag, sample_sha])},
	}}},
	tofu_authentik_versions("infrastructure/tofu/authentik/versions.tf", app_prov),
	tofu_authentik_versions("infrastructure/tofu/authentik-access/versions.tf", access_prov),
]

test_version_parity_authentik_images_and_provider if {
	# Matching exact tags and same YYYY.MM minor line pass, including independent patch versions.
	count(version_parity_denials(authentik_parity_bundle("2026.11.0", "2026.11.0", "2026.11.0", "2026.11.0", "2026.11.0"))) == 0
	count(version_parity_denials(authentik_parity_bundle("2026.11.2", "2026.11.2", "2026.11.2", "2026.11.0", "2026.11.0"))) == 0

	# Skew between server/worker/ldap images is refused.
	img_skew := version_parity_denials(authentik_parity_bundle("2026.11.1", "2026.11.1", "2026.11.0", "2026.11.0", "2026.11.0"))
	count(img_skew) == 1

	# Skew between Authentik OpenTofu roots is refused.
	root_skew := version_parity_denials(authentik_parity_bundle("2026.11.0", "2026.11.0", "2026.11.0", "2026.11.1", "2026.11.0"))
	count(root_skew) == 1

	# Minor-line skew between Compose images and OpenTofu provider is refused.
	minor_skew := version_parity_denials(authentik_parity_bundle("2026.12.0", "2026.12.0", "2026.12.0", "2026.11.0", "2026.11.0"))
	"version_parity: Authentik authentik-server (2026.12.0) must match infrastructure/tofu/authentik/versions.tf provider minor line (2026.11.0)" in minor_skew
	"version_parity: Authentik authentik-ldap (2026.12.0) must match infrastructure/tofu/authentik-access/versions.tf provider minor line (2026.11.0)" in minor_skew
}

test_version_parity_komodo_core_periphery_and_cli if {
	good := [
		{"path": "komodo/compose.yml", "contents": {"services": {
			"komodo-core": {"image": sprintf("ghcr.io/moghtech/komodo-core:2.3.4@sha256:%s", [sample_sha])},
			"komodo-periphery": {"image": sprintf("ghcr.io/moghtech/komodo-periphery:2.3.4@sha256:%s", [sample_sha])},
		}}},
		{"path": "mise.toml", "contents": {"tools": {"github:moghtech/komodo": {"version": "2.3.4", "bin": "km"}}}},
	]
	count(version_parity_denials(good)) == 0

	cli_behind := [
		{"path": "komodo/compose.yml", "contents": {"services": {
			"komodo-core": {"image": sprintf("ghcr.io/moghtech/komodo-core:2.3.5@sha256:%s", [sample_sha])},
			"komodo-periphery": {"image": sprintf("ghcr.io/moghtech/komodo-periphery:2.3.5@sha256:%s", [sample_sha])},
		}}},
		{"path": "mise.toml", "contents": {"tools": {"github:moghtech/komodo": {"version": "2.3.4", "bin": "km"}}}},
	]
	"version_parity: Komodo komodo-core (2.3.5) must match mise.toml km CLI (2.3.4)" in version_parity_denials(cli_behind)

	periphery_behind := [
		{"path": "komodo/compose.yml", "contents": {"services": {
			"komodo-core": {"image": sprintf("ghcr.io/moghtech/komodo-core:2.3.5@sha256:%s", [sample_sha])},
			"komodo-periphery": {"image": sprintf("ghcr.io/moghtech/komodo-periphery:2.3.4@sha256:%s", [sample_sha])},
		}}},
		{"path": "mise.toml", "contents": {"tools": {"github:moghtech/komodo": {"version": "2.3.5", "bin": "km"}}}},
	]
	"version_parity: Komodo core (2.3.5) and periphery (2.3.4) must share one version" in version_parity_denials(periphery_behind)
}

test_version_parity_bookorbit_and_mindwtr_pairs if {
	bookorbit_ok := [{"path": "services/bookorbit.yml", "contents": {"services": {
		"bookorbit": {"image": sprintf("ghcr.io/bookorbit/bookorbit:3.12.0@sha256:%s", [sample_sha])},
		"bookorbit-read-aloud-worker": {"image": sprintf("ghcr.io/bookorbit/bookorbit-read-aloud-worker:3.12.0@sha256:%s", [sample_sha])},
	}}}]
	count(version_parity_denials(bookorbit_ok)) == 0

	bookorbit_skew := [{"path": "services/bookorbit.yml", "contents": {"services": {
		"bookorbit": {"image": sprintf("ghcr.io/bookorbit/bookorbit:3.13.0@sha256:%s", [sample_sha])},
		"bookorbit-read-aloud-worker": {"image": sprintf("ghcr.io/bookorbit/bookorbit-read-aloud-worker:3.12.0@sha256:%s", [sample_sha])},
	}}}]
	version_parity_denials(bookorbit_skew) == {"version_parity: BookOrbit app (3.13.0) and read-aloud worker (3.12.0) must share one version"}

	mindwtr_ok := [{"path": "services/apps.yml", "contents": {"services": {
		"mindwtr-cloud": {"image": sprintf("ghcr.io/dongdongbh/mindwtr-cloud:1.3.9@sha256:%s", [sample_sha])},
		"mindwtr-app": {"image": sprintf("ghcr.io/dongdongbh/mindwtr-app:1.3.9@sha256:%s", [sample_sha])},
	}}}]
	count(version_parity_denials(mindwtr_ok)) == 0

	mindwtr_skew := [{"path": "services/apps.yml", "contents": {"services": {
		"mindwtr-cloud": {"image": sprintf("ghcr.io/dongdongbh/mindwtr-cloud:1.4.0@sha256:%s", [sample_sha])},
		"mindwtr-app": {"image": sprintf("ghcr.io/dongdongbh/mindwtr-app:1.3.9@sha256:%s", [sample_sha])},
	}}}]
	version_parity_denials(mindwtr_skew) == {"version_parity: Mindwtr cloud (1.4.0) and app (1.3.9) must share one version"}
}
