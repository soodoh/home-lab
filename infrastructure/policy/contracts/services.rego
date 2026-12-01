package main

# Mindwtr service, secret, and Borgmatic coverage
mindwtr_compose_ok if {
	apps := files["services/apps.yml"]
	cloud := apps.services["mindwtr-cloud"]
	app := apps.services["mindwtr-app"]
	cloud.networks == ["mindwtr-ingress"]
	app.networks == ["mindwtr-ingress"]
	not ("ports" in object.keys(cloud))
	not ("ports" in object.keys(app))
	apps.networks["mindwtr-ingress"].internal == true
	not ("MINDWTR_CLOUD_AUTH_TOKENS" in object.keys(cloud.environment))
	cloud.environment.MINDWTR_CLOUD_AUTH_TOKENS_FILE == "/run/secrets/mindwtr_cloud_tokens"
	cloud.user == "0:0"
	cloud.secrets == ["mindwtr_cloud_tokens"]
	cloud.environment.MINDWTR_CLOUD_CORS_ORIGIN == "https://todo.diloreto.com"
	cloud.environment.MINDWTR_CLOUD_DATA_DIR == "/data"
	cloud.volumes == [{
		"type": "bind",
		"source": "/srv/home-lab-state/mindwtr-data",
		"target": "/data",
		"bind": {"create_host_path": false},
	}]
	app.depends_on == {"mindwtr-cloud": {"condition": "service_healthy"}}
}

deny contains "mindwtr: Compose service, network, or secret boundary mismatch" if {
	"services/apps.yml" in object.keys(files)
	not mindwtr_compose_ok
}

deny contains "mindwtr: SOPS secret MINDWTR_CLOUD_AUTH_TOKENS must be encrypted" if {
	"secrets/production.sops.yaml" in object.keys(files)
	val := object.get(files["secrets/production.sops.yaml"], "MINDWTR_CLOUD_AUTH_TOKENS", "")
	not regex.match(`^ENC\[AES256_GCM,`, val)
}

mindwtr_borgmatic_ok if {
	contains(data.borgmatic_config, "  - /srv/home-lab-state/mindwtr-data")
	contains(data.borgmatic_config, "  - /srv/home-lab-state/mindwtr-data/.locks")
}

deny contains "mindwtr: Borgmatic backup must include mindwtr-data and exclude .locks" if {
	is_string(data.borgmatic_config)
	not mindwtr_borgmatic_ok
}

# GOST authenticated relay boundary
gost_relay_ok if {
	gost := files["services/data/gost/tailscale-control.yml"]
	proxy := files["services/infra.yml"].services["tailscale-control-proxy"]
	not ("bypasses" in object.keys(gost))
	count(gost.services) == 1
	gost.services[0].name == "tailscale-control-proxy"
	not ("bypass" in object.keys(gost.services[0]))
	gost.services[0].handler.type == "http"
	gost.services[0].listener.type == "ws"
	gost.services[0].listener.metadata.path == "/tailscale-control"
	proxy.dns == ["100.100.100.100", "1.1.1.1"]
	not ("ports" in object.keys(proxy))
}

deny contains "gost: relay config, Compose service, or route boundary mismatch" if {
	"services/data/gost/tailscale-control.yml" in object.keys(files)
	"services/infra.yml" in object.keys(files)
	not gost_relay_ok
}
