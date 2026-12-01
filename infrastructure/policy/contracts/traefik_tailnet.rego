package main

# Private Tailnet Traefik static, routing, Compose, AWS secret, and Omada cert contracts.

tailnet_traefik_static := files["services/data/traefik-tailnet/traefik.yml"]

tailnet_traefik_http := files["services/data/traefik-tailnet/routes.yml"].http

tailnet_traefik_static_ok if {
	e := tailnet_traefik_static.entryPoints
	acme := tailnet_traefik_static.certificatesResolvers.tailnet.acme
	object.keys(e) == {"tailnet"}
	e.tailnet.address == ":443/tcp"
	e.tailnet.http.tls.certResolver == "tailnet"
	acme.dnsChallenge.provider == "route53"
	acme.storage == "/data/acme.json"
	not ("caServer" in object.keys(acme))
	not ("httpChallenge" in object.keys(acme))
	tailnet_traefik_static.providers.file.filename == "/etc/traefik/routes.yml"
	not ("docker" in object.keys(tailnet_traefik_static.providers))
}

deny contains "traefik-tailnet: static TLS/Route53 config mismatch" if {
	"services/data/traefik-tailnet/traefik.yml" in object.keys(files)
	not tailnet_traefik_static_ok
}

tailnet_traefik_compose_ok if {
	ip := files["infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json"].tail_ingress_ipv4
	priv := infra_doc.services["traefik-tailnet"]
	vols := {v | some v in priv.volumes}
	not ("network_mode" in object.keys(priv))
	priv.ports == [sprintf("%s:443:443/tcp", [ip])]
	priv.networks == [
		"traefik-tailnet-egress", "auth-ingress", "arr-ingress",
		"cli-proxy-ingress", "comics-ingress", "omada-ingress",
	]
	infra_doc.services.omada.networks == ["egress", "omada-ingress"]
	infra_doc.networks["omada-ingress"].internal == true
	priv.image == infra_doc.services.traefik.image
	"/srv/home-lab-state/traefik-tailnet-data:/data" in vols
	"./data/traefik-tailnet/traefik.yml:/etc/traefik/traefik.yml:ro" in vols
	"./data/traefik-tailnet/routes.yml:/etc/traefik/routes.yml:ro" in vols
	"./data/traefik-tailnet/omada.pem:/etc/traefik/omada.pem:ro" in vols
	not ("AWS_ACCESS_KEY_ID" in service_env_names(priv))
	not ("AWS_SECRET_ACCESS_KEY" in service_env_names(priv))
	priv.environment.AWS_SHARED_CREDENTIALS_FILE == "/run/secrets/traefik_tailnet_aws_credentials"
	priv.secrets == ["traefik_tailnet_aws_credentials"]
	priv.environment.AWS_HOSTED_ZONE_ID == "Z07741203I5VR48TBSMSA"
	priv.environment.AWS_REGION == "us-east-1"
}

deny contains "traefik-tailnet: Compose ports, networks, volumes, or AWS secret isolation mismatch" if {
	"services/infra.yml" in object.keys(files)
	"infrastructure/tofu/aws-foundation/tail-ingress.auto.tfvars.json" in object.keys(files)
	not tailnet_traefik_compose_ok
}

deny contains "traefik-tailnet: docker.sock must never be mounted into traefik-tailnet" if {
	"services/infra.yml" in object.keys(files)
	some v in infra_doc.services["traefik-tailnet"].volumes
	contains(json.marshal(v), "docker.sock")
}

deny contains sprintf("traefik-tailnet: unexpected service %s attached to omada-ingress", [name]) if {
	"services/infra.yml" in object.keys(files)
	some name, svc in infra_doc.services
	not (name in {"omada", "traefik-tailnet"})
	"omada-ingress" in service_network_names(svc)
}

deny contains sprintf("traefik-tailnet: unexpected AWS env var in infra service %s", [name]) if {
	"services/infra.yml" in object.keys(files)
	some name, svc in infra_doc.services
	name != "traefik-tailnet"
	env_names := service_env_names(svc)
	some key in {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SHARED_CREDENTIALS_FILE"}
	key in env_names
}

tailnet_direct_routers := {
	"omada": "omada",
	"llm": "cli-proxy-api",
	"proxmox": "proxmox",
	"zwave": "authentik",
	"mousehole": "authentik",
}

tailnet_api_routers := {
	"sonarr-api": "v3",
	"radarr-api": "v3",
	"prowlarr-api": "v1",
}

tailnet_tls := {"certResolver": "tailnet", "domains": [{"main": "*.ts.diloreto.com"}]}

tailnet_traefik_router_allowlist_ok if {
	object.keys(tailnet_traefik_http.routers) == (object.keys(tailnet_direct_routers) | object.keys(tailnet_api_routers) | {"uchiyomi-x"})
}

deny contains "traefik-tailnet: router allowlist mismatch" if {
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	not tailnet_traefik_router_allowlist_ok
}

valid_tailnet_direct_router(name, expected_svc) if {
	r := tailnet_traefik_http.routers[name]
	r.rule == sprintf("Host(`%s.ts.diloreto.com`)", [name])
	r.entryPoints == ["tailnet"]
	r.service == expected_svc
	r.tls == tailnet_tls
}

deny contains sprintf("traefik-tailnet: direct router %s mismatch", [name]) if {
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	some name, expected_svc in tailnet_direct_routers
	not valid_tailnet_direct_router(name, expected_svc)
}

valid_tailnet_api_router(name, ver) if {
	host := trim_suffix(name, "-api")
	r := tailnet_traefik_http.routers[name]
	r.rule == sprintf("Host(`%s.ts.diloreto.com`) && (Path(`/api/%s`) || PathPrefix(`/api/%s/`))", [host, ver, ver])
	r.entryPoints == ["tailnet"]
	r.service == name
	r.tls == tailnet_tls
}

deny contains sprintf("traefik-tailnet: API router %s mismatch", [name]) if {
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	some name, ver in tailnet_api_routers
	not valid_tailnet_api_router(name, ver)
}

uchiyomi_x_route_ok if {
	r := tailnet_traefik_http.routers["uchiyomi-x"]
	port := files["services/uchiyomi-x.yml"].services["uchiyomi-x"].environment.PORT
	r.rule == "Host(`x.ts.diloreto.com`)"
	r.entryPoints == ["tailnet"]
	r.tls == tailnet_tls
	r.service == "uchiyomi-x"
	tailnet_traefik_http.services["uchiyomi-x"].loadBalancer.servers == [{"url": sprintf("http://gluetun-comics:%s", [port])}]
}

deny contains "traefik-tailnet: Uchiyomi X router or backend port mismatch" if {
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	"services/uchiyomi-x.yml" in object.keys(files)
	not uchiyomi_x_route_ok
}

tailnet_expected_plain_services := {
	"cli-proxy-api": "http://cli-proxy-api:8317",
	"authentik": "http://authentik-server:9000",
	"sonarr-api": "http://gluetun:8989",
	"radarr-api": "http://gluetun:7878",
	"prowlarr-api": "http://gluetun:9696",
}

tailnet_backends_ok if {
	object.keys(tailnet_traefik_http.services) == {
		"authentik", "cli-proxy-api", "omada", "proxmox",
		"sonarr-api", "radarr-api", "prowlarr-api", "uchiyomi-x",
	}
	object.keys(tailnet_traefik_http.serversTransports) == {"omada-backend", "proxmox-lan"}
	tailnet_traefik_http.services.omada.loadBalancer.serversTransport == "omada-backend"
	tailnet_traefik_http.services.omada.loadBalancer.servers[0].url == "https://omada:8043"
	tailnet_traefik_http.serversTransports["omada-backend"] == {
		"rootCAs": ["/etc/traefik/omada.pem"],
		"serverName": "Omada",
		"disableHTTP2": true,
	}
	tailnet_traefik_http.serversTransports["proxmox-lan"] == {"insecureSkipVerify": true}
	tailnet_traefik_http.services.proxmox.loadBalancer.serversTransport == "proxmox-lan"
	tailnet_traefik_http.services.proxmox.loadBalancer.servers[0].url == "https://192.168.0.123:8006"
}

deny contains "traefik-tailnet: backend services or serversTransports mismatch" if {
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	not tailnet_backends_ok
}

valid_tailnet_plain_service(name, expected_url) if {
	lb := tailnet_traefik_http.services[name].loadBalancer
	lb.servers[0].url == expected_url
	not ("serversTransport" in object.keys(lb))
}

deny contains sprintf("traefik-tailnet: plain backend %s mismatch", [name]) if {
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	some name, expected_url in tailnet_expected_plain_services
	not valid_tailnet_plain_service(name, expected_url)
}

# Pinned Omada backend X.509 certificate verification
expected_omada_fp := "BA98A1D1F188B982B81F1ED0BCC164355EFB922BF840B56D1A2C51F0AF428956"

omada_cert_ok if {
	server_name := tailnet_traefik_http.serversTransports["omada-backend"].serverName
	[verified, certs] := crypto.x509.parse_and_verify_certificates(concat("\n", [data.omada_pem, data.omada_pem]))
	body := regex.replace(data.omada_pem, "-----(BEGIN|END) CERTIFICATE-----|\\s+", "")
	fp := upper(crypto.sha256(base64.decode(body)))
	cert := certs[0]
	count(certs) == 1
	verified == true
	server_name in cert.DNSNames
	fp == expected_omada_fp
	time.parse_rfc3339_ns(cert.NotAfter) > time.now_ns()
}

deny contains "traefik-tailnet: pinned omada.pem certificate failed verification, SAN, fingerprint, or expiry check" if {
	is_string(data.omada_pem)
	"services/data/traefik-tailnet/routes.yml" in object.keys(files)
	not omada_cert_ok
}

tailnet_auxiliary_services_ok if {
	zwave := files["services/hass.yml"].services.zwave
	cli := files["services/cli-proxy-api.yml"]
	zwave.ports == ["127.0.0.1:3000:3000"]
	zwave.networks == ["hass", "hass-ingress"]
	cli.services["cli-proxy-api"].networks == ["egress", "cli-proxy-ingress"]
	cli.networks["cli-proxy-ingress"].internal == true
}

deny contains "traefik-tailnet: zwave or cli-proxy-api network exposure mismatch" if {
	"services/hass.yml" in object.keys(files)
	"services/cli-proxy-api.yml" in object.keys(files)
	not tailnet_auxiliary_services_ok
}
