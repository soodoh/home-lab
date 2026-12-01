package main

# Databases, caches, and internal-only services stay off routable egress.

authentik_isolation_ok if {
	doc := files["services/authentik.yml"]
	doc.services.postgres.networks == ["authentik-db"]
	doc.networks["authentik-db"].internal == true
	doc.services["authentik-worker"].networks == ["authentik-db", "authentik-egress"]
	doc.services["authentik-ldap"].networks == ["authentik-outpost", "jellyfin-auth"]
	doc.networks["authentik-outpost"].internal == true
	not ("ports" in object.keys(doc.services["authentik-server"]))
	"auth-ingress" in service_network_names(doc.services["authentik-server"])
	"hass-ingress" in service_network_names(doc.services["authentik-server"])
}

deny contains "authentik: internal database/outpost network isolation mismatch" if {
	"services/authentik.yml" in object.keys(files)
	not authentik_isolation_ok
}

nextcloud_isolation_ok if {
	doc := files["services/nextcloud.yml"]
	doc.services.nextcloud.environment.TRUSTED_PROXIES == "172.26.4.2"
	doc.services["nextcloud-db"].networks == ["nextcloud-data"]
	doc.services["nextcloud-redis"].networks == ["nextcloud-data"]
	doc.networks["nextcloud-data"].internal == true
	doc.networks["nextcloud-ingress"].internal == true
}

deny contains "nextcloud: trusted proxy or internal network isolation mismatch" if {
	"services/nextcloud.yml" in object.keys(files)
	not nextcloud_isolation_ok
}

servarr_isolation_ok if {
	doc := files["services/servarr.yml"]
	doc.services.shelfmark.network_mode == "service:gluetun-shelfmark"
	not ("network_mode" in object.keys(doc.services.seerr))
	doc.services.unpackerr.networks == ["arr-internal"]
	doc.networks["arr-internal"].internal == true
	doc.networks["shelfmark-ingress"].internal == true
	doc.networks["shelfmark-arr"].internal == true
	doc.networks["comics-ingress"].internal == true
	"arr-ingress" in service_network_names(doc.services.gluetun)
}

deny contains "servarr: internal network isolation mismatch" if {
	"services/servarr.yml" in object.keys(files)
	not servarr_isolation_ok
}
