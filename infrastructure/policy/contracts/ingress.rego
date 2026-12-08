package main

# App ingress joins: Compose networks, both Traefik route files and Authentik
# desired state must agree on how each exposed app is reached and gated.

ingress_compose_paths := {p | some p in included_compose_paths} | {"komodo/compose.yml"}

ingress_routes_by_instance := {
	"traefik": "services/data/traefik/dynamic/routes.yml",
	"traefik-tailnet": "services/data/traefik-tailnet/dynamic/routes.yml",
}

# Compose network keys resolve to Docker network names through each file's `name:`.
ingress_network_name(path, key) := object.get(object.get(object.get(files[path], "networks", {}), key, {}), "name", key)

ingress_service_networks(path, svc) := {ingress_network_name(path, key) | some key in svc.networks} if {
	is_array(svc.networks)
} else := {ingress_network_name(path, key) | some key, _ in svc.networks} if {
	is_object(svc.networks)
} else := set()

ingress_service_aliases(svc) := {alias |
	is_object(svc.networks)
	some _, attachment in svc.networks
	is_object(attachment)
	some alias in object.get(attachment, "aliases", [])
}

ingress_services[name] := {
	"networks": ingress_service_networks(path, svc),
	"hosts": ({name, object.get(svc, "container_name", name)} | ingress_service_aliases(svc)),
} if {
	some path in ingress_compose_paths
	path in object.keys(files)
	some name, svc in object.get(files[path], "services", {})
}

ingress_network_defs[name] := def if {
	some path in ingress_compose_paths
	path in object.keys(files)
	some key, def in object.get(files[path], "networks", {})
	is_object(def)
	not object.get(def, "external", false)
	name := ingress_network_name(path, key)
}

ingress_subnets contains [name, subnet] if {
	some name, def in ingress_network_defs
	some config in object.get(object.get(def, "ipam", {}), "config", [])
	subnet := object.get(config, "subnet", "")
	subnet != ""
}

ingress_url_host(url) := m[1] if {
	m := regex.find_all_string_submatch_n(`^[a-z]+://\[?([^/:\]]+)`, url, 1)[0]
}

ingress_is_ip(host) if regex.match(`^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$`, host)

ingress_routes_installed if {
	"docker-compose.yml" in object.keys(files)
	every _, path in ingress_routes_by_instance {
		path in object.keys(files)
	}
}

# A container reaches a host when they share a network, or, for an IP, through
# a network whose subnet holds it or any non-internal (routed) network.
ingress_reaches(from, host) if {
	not ingress_is_ip(host)
	some name, target in ingress_services
	host in target.hosts
	count(ingress_services[from].networks & target.networks) > 0
}

ingress_reaches(from, host) if {
	ingress_is_ip(host)
	some [network, subnet] in ingress_subnets
	network in ingress_services[from].networks
	net.cidr_contains(subnet, host)
}

ingress_reaches(from, host) if {
	ingress_is_ip(host)
	some network in ingress_services[from].networks
	def := object.get(ingress_network_defs, network, {})
	not object.get(def, "internal", false)
}

deny contains sprintf("ingress: %s cannot reach %s for route service %s", [instance, host, service]) if {
	ingress_routes_installed
	some instance, path in ingress_routes_by_instance
	some service, def in object.get(object.get(files[path], "http", {}), "services", {})
	some server in object.get(object.get(def, "loadBalancer", {}), "servers", [])
	host := ingress_url_host(server.url)
	not ingress_reaches(instance, host)
}

# Authentik proxy providers: the host's catch-all router must hand every request
# to Authentik (proxy) or carry an Authentik forward-auth middleware (forward_single).
ingress_provider_host(provider) := m[1] if {
	m := regex.find_all_string_submatch_n(`^https://([^/:]+)`, provider.external_host, 1)[0]
}

ingress_catch_all(instance, host) := router if {
	path := ingress_routes_by_instance[instance]
	some _, router in object.get(object.get(files[path], "http", {}), "routers", {})
	trim_space(router.rule) == sprintf("Host(`%s`)", [host])
}

ingress_authentik_forward_auth(instance, name) if {
	path := ingress_routes_by_instance[instance]
	middleware := files[path].http.middlewares[trim_suffix(name, "@file")]
	startswith(middleware.forwardAuth.address, "http://authentik-server:9000/outpost.goauthentik.io/")
}

ingress_gated("proxy", host) if {
	some instance, _ in ingress_routes_by_instance
	ingress_catch_all(instance, host).service == "authentik"
}

ingress_gated("forward_single", host) if {
	some instance, _ in ingress_routes_by_instance
	some name in object.get(ingress_catch_all(instance, host), "middlewares", [])
	ingress_authentik_forward_auth(instance, name)
}

ingress_desired := files["infrastructure/tofu/authentik/desired.json"]

deny contains sprintf("ingress: Authentik %s provider %s has no gated catch-all route for %s", [provider.mode, key, host]) if {
	ingress_routes_installed
	some key, provider in object.get(ingress_desired, "proxyProviders", {})
	host := ingress_provider_host(provider)
	not ingress_gated(provider.mode, host)
}

deny contains sprintf("ingress: authentik-server cannot reach %s for proxy provider %s", [host, key]) if {
	ingress_routes_installed
	some key, provider in object.get(ingress_desired, "proxyProviders", {})
	provider.mode == "proxy"
	host := ingress_url_host(provider.internal_host)
	not ingress_reaches("authentik-server", host)
}

deny contains sprintf("ingress: subnet %s of %s overlaps %s of %s", [a_subnet, a, b_subnet, b]) if {
	some [a, a_subnet] in ingress_subnets
	some [b, b_subnet] in ingress_subnets
	a < b
	net.cidr_intersects(a_subnet, b_subnet)
}

# Docker DNS may answer a service or container name with its address on a shared
# ICC-off bridge, where traffic is dropped. A Compose environment URL must reach
# such a peer through an alias declared only on a shared ICC-on network.
ingress_icc_off_networks := {name |
	some name, def in ingress_network_defs
	object.get(object.get(def, "driver_opts", {}), "com.docker.network.bridge.enable_icc", "true") == "false"
}

ingress_env_values(svc) := [substring(entry, indexof(entry, "=") + 1, -1) | some entry in svc.environment; is_string(entry); contains(entry, "=")] if {
	is_array(svc.environment)
} else := [value | some _, value in svc.environment] if {
	is_object(svc.environment)
} else := []

deny contains sprintf("ingress: %s reaches %s over ICC-off %s; use an alias on a shared ICC-on network", [from, host, network]) if {
	some from_path in ingress_compose_paths
	from_path in object.keys(files)
	some from, svc in object.get(files[from_path], "services", {})
	some value in ingress_env_values(svc)
	is_string(value)
	host := ingress_url_host(value)
	some target_path in ingress_compose_paths
	target_path in object.keys(files)
	some target, target_svc in object.get(files[target_path], "services", {})
	target != from
	host in {target, object.get(target_svc, "container_name", target)}
	some network in ((ingress_service_networks(from_path, svc) & ingress_service_networks(target_path, target_svc)) & ingress_icc_off_networks)
}
