package main

# Public Traefik static, routing, TLS/HSTS, NAT, and ACME backup contracts.

public_traefik_static := files["services/data/traefik/traefik.yml"]

public_traefik_http := files["services/data/traefik/routes.yml"].http

public_authentik_hosts := {
	"auth", "ddns", "frigate", "openfit",
	"prowlarr", "qb", "radarr", "sabnzbd",
	"seerr", "shelfmark", "sonarr", "gost",
}

public_direct_hosts := {
	"hass": "hass",
	"vaultwarden": "vaultwarden",
	"watch": "jellyfin",
	"books": "books",
	"nextcloud": "nextcloud",
	"todo": "mindwtr-app",
	"todo-api": "mindwtr-cloud",
	"todo-auth": "authentik",
	"karaoke": "karaoke",
	"comics": "uchiyomi",
}

public_expected_routers := object.union(
	{h: "authentik" | some h in public_authentik_hosts},
	public_direct_hosts,
)

public_traefik_router_allowlist_ok if {
	object.keys(public_traefik_http.routers) == (object.keys(public_expected_routers) | {"books-deny-local-auth"})
}

deny contains "traefik-public: router set does not match allowlist" if {
	"services/data/traefik/routes.yml" in object.keys(files)
	not public_traefik_router_allowlist_ok
}

deny contains sprintf("traefik-public: forbidden private host in router %s", [name]) if {
	"services/data/traefik/routes.yml" in object.keys(files)
	some name, route in public_traefik_http.routers
	regex.match(`(omada|proxmox|zwave|ts-control|sonarr-4k)\.diloreto\.com|ts\.diloreto\.com`, route.rule)
}

valid_public_route_by_name(name, expected_svc) if {
	route := public_traefik_http.routers[name]
	valid_public_route(name, route, expected_svc)
}

deny contains sprintf("traefik-public: router %s violates host/entrypoint/service/middleware policy", [name]) if {
	"services/data/traefik/routes.yml" in object.keys(files)
	some name, expected_svc in public_expected_routers
	not valid_public_route_by_name(name, expected_svc)
}

valid_public_route(name, route, expected_svc) if {
	route.entryPoints == ["websecure"]
	route.service == expected_svc
	startswith(public_traefik_http.services[expected_svc].loadBalancer.servers[0].url, "http://")
	valid_public_route_rule(name, route)
	valid_public_route_middlewares(name, route)
}

valid_public_route_rule(name, _) if name in {"todo-api", "todo-auth"}

valid_public_route_rule(name, route) if {
	not (name in {"todo-api", "todo-auth"})
	route.rule == sprintf("Host(`%s.diloreto.com`)", [name])
}

valid_public_route_middlewares("todo", route) if {
	route.middlewares == ["mindwtr-web-auth"]
}

valid_public_route_middlewares(name, route) if {
	name != "todo"
	not ("middlewares" in object.keys(route))
}

public_expected_service_urls := {
	"authentik": "http://authentik-server:9000",
	"hass": "http://172.30.0.1:8123",
	"books": "http://bookorbit:3000",
	"uchiyomi": "http://gluetun-comics:3000",
	"mindwtr-app": "http://mindwtr-app:5173",
	"mindwtr-cloud": "http://mindwtr-cloud:8787",
}

valid_public_service_url(svc, expected_url) if {
	public_traefik_http.services[svc].loadBalancer.servers[0].url == expected_url
}

deny contains sprintf("traefik-public: backend URL mismatch for %s", [svc]) if {
	"services/data/traefik/routes.yml" in object.keys(files)
	some svc, expected_url in public_expected_service_urls
	not valid_public_service_url(svc, expected_url)
}

# Books isolation & local-auth guard
books_blocked_paths := [
	"/api/v1/auth/setup",
	"/api/v1/auth/login",
	"/api/v1/auth/register",
	"/api/v1/users",
	"/api/v1/users/shared",
	"/api/v1/users/42/reset-password",
	"/api/v1/auth/magic-links/token",
	"/api/v1/users%252fshared",
]

books_allowed_paths := [
	"/oauth2-callback",
	"/api/v1/auth/oidc/authentik/start",
	"/api/v1/kobo/example/v1/library/sync",
	"/api/v1/auth/login-options",
]

books_guard_patterns := [p |
	"services/data/traefik/routes.yml" in object.keys(files)
	guard := public_traefik_http.routers["books-deny-local-auth"]
	some match in regex.find_all_string_submatch_n("PathRegexp\\(`([^`]+)`\\)", guard.rule, -1)
	p := match[1]
]

bookorbit_policy_ok if {
	model := files["services/bookorbit.yml"]
	app := model.services.bookorbit
	guard := public_traefik_http.routers["books-deny-local-auth"]
	app.environment.APP_URL == "https://books.diloreto.com"
	app.environment.DISABLE_LOCAL_AUTH == "true"
	not ("ports" in object.keys(app))
	service_network_names(app) == {"bookorbit-arr", "bookorbit-db", "bookorbit-ingress", "egress"}
	model.networks["bookorbit-ingress"] == {"internal": true}
	model.networks["bookorbit-db"].internal == true
	model.networks["bookorbit-arr"].internal == true
	guard.service == "noop@internal"
	guard.entryPoints == ["websecure"]
	startswith(guard.rule, "Host(`books.diloreto.com`) && ")
	guard.priority > count(public_traefik_http.routers.books.rule)
}

deny contains "bookorbit: isolation or local-auth guard policy mismatch" if {
	"services/bookorbit.yml" in object.keys(files)
	"services/data/traefik/routes.yml" in object.keys(files)
	not bookorbit_policy_ok
}

deny contains sprintf("bookorbit: local-auth guard failed to block %s", [p]) if {
	"services/data/traefik/routes.yml" in object.keys(files)
	some p in books_blocked_paths
	not any_books_pattern_matches(p)
}

deny contains sprintf("bookorbit: local-auth guard unexpectedly blocked %s", [p]) if {
	"services/data/traefik/routes.yml" in object.keys(files)
	some p in books_allowed_paths
	any_books_pattern_matches(p)
}

any_books_pattern_matches(p) if {
	some pat in books_guard_patterns
	regex.match(pat, p)
}

# Mindwtr web auth vs native API routing
mindwtr_traefik_ok if {
	host := "Host(`todo.diloreto.com`)"
	public_traefik_http.routers.todo.rule == host
	public_traefik_http.routers["todo-api"].rule == sprintf("%s && (Path(`/v1`) || PathPrefix(`/v1/`))", [host])
	public_traefik_http.routers["todo-auth"].rule == sprintf("%s && PathPrefix(`/outpost.goauthentik.io/`)", [host])
	public_traefik_http.routers["todo-auth"].priority > public_traefik_http.routers["todo-api"].priority
	public_traefik_http.middlewares["mindwtr-web-auth"] == {
		"forwardAuth": {
			"address": "http://authentik-server:9000/outpost.goauthentik.io/auth/traefik",
			"trustForwardHeader": false,
			"authRequestHeaders": ["Cookie"],
		},
	}
}

deny contains "traefik-public: Mindwtr router or forwardAuth middleware mismatch" if {
	"services/data/traefik/routes.yml" in object.keys(files)
	not mindwtr_traefik_ok
}

# Public TLS, HTTP/3, redirects, HSTS, provider isolation
public_traefik_static_ok if {
	e := public_traefik_static.entryPoints
	e.web.address == ":80"
	e.web.http.redirections.entryPoint == {"to": "websecure", "scheme": "https", "permanent": true}
	e.websecure.address == ":443"
	e.websecure.http3 == {}
	e.websecure.http.middlewares == ["hsts@file"]
	public_traefik_http.middlewares.hsts == {"headers": {"stsSeconds": 15552000}}
	e.websecure.http.tls.certResolver == "letsencrypt"
	public_traefik_static.certificatesResolvers.letsencrypt.acme.httpChallenge.entryPoint == "web"
	public_traefik_static.certificatesResolvers.letsencrypt.acme.storage == "/data/acme.json"
	public_traefik_static.providers.file.filename == "/etc/traefik/routes.yml"
	not ("docker" in object.keys(public_traefik_static.providers))
}

deny contains "traefik-public: static entrypoint, TLS, HTTP/3, or HSTS config mismatch" if {
	"services/data/traefik/traefik.yml" in object.keys(files)
	"services/data/traefik/routes.yml" in object.keys(files)
	not public_traefik_static_ok
}

# Public Traefik Compose, NAT forwards & Borgmatic acme.json coverage
expected_public_traefik_ports := [
	"${INTERNAL_HOST_IP:?Set INTERNAL_HOST_IP in .env}:18080:80/tcp",
	"${INTERNAL_HOST_IP:?Set INTERNAL_HOST_IP in .env}:18443:443/tcp",
	"${INTERNAL_HOST_IP:?Set INTERNAL_HOST_IP in .env}:18443:443/udp",
]

public_traefik_compose_ok if {
	svc := infra_doc.services.traefik
	vols := {v | some v in svc.volumes}
	svc.ports == expected_public_traefik_ports
	service_network_names(svc) == {
		"auth-ingress", "bookorbit-ingress", "comics-ingress", "media-public-ingress",
		"mindwtr-ingress", "nextcloud-ingress", "traefik-egress", "vaultwarden-ingress",
	}
	svc.networks["traefik-egress"].ipv4_address == "172.30.0.250"
	svc.networks["nextcloud-ingress"].ipv4_address == "172.26.4.2"
	infra_doc.networks.egress.driver_opts["com.docker.network.bridge.enable_icc"] == "false"
	"/srv/home-lab-state/traefik-data:/data" in vols
	"./data/traefik/traefik.yml:/etc/traefik/traefik.yml:ro" in vols
	"./data/traefik/routes.yml:/etc/traefik/routes.yml:ro" in vols
}

deny contains "traefik-public: Compose networks, ports, volumes, or ICC policy mismatch" if {
	"services/infra.yml" in object.keys(files)
	not public_traefik_compose_ok
}

deny contains "traefik-public: docker.sock must never be mounted into traefik" if {
	"services/infra.yml" in object.keys(files)
	some v in infra_doc.services.traefik.volumes
	contains(json.marshal(v), "docker.sock")
}

omada_port_forwards_ok if {
	forwards := files["infrastructure/tofu/omada/desired.json"].port_forwards
	by_port := {rule.external_port: rule | some rule in forwards}
	object.keys(by_port) == {"80", "443"}
	by_port["80"].forward_port == "18080"
	by_port["443"].forward_port == "18443"
	by_port["443"].protocol == "tcp_udp"
}

deny contains "omada: port_forwards do not match Traefik NAT ports" if {
	"infrastructure/tofu/omada/desired.json" in object.keys(files)
	not omada_port_forwards_ok
}

borgmatic_acme_ok if {
	contains(data.borgmatic_config, "/srv/home-lab-state/traefik-data/acme.json")
	not contains(data.borgmatic_config, "  - /srv/home-lab-state/traefik-data\n")
	contains(data.borgmatic_config, "  - /srv/home-lab-state/traefik-tailnet-data/acme.json")
	not contains(data.borgmatic_config, "  - /srv/home-lab-state/traefik-tailnet-data\n")
}

deny contains "borgmatic: traefik acme.json backup scope mismatch" if {
	is_string(data.borgmatic_config)
	not borgmatic_acme_ok
}
