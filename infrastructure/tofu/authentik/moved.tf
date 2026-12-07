# Proxy providers are keyed by their application slug instead of legacy
# Authentik primary keys. Remove these blocks once the rekeyed state is applied
# and a fresh plan is a verified no-op.
moved {
  from = authentik_provider_proxy.providers["2"]
  to   = authentik_provider_proxy.providers["frigate"]
}

moved {
  from = authentik_provider_proxy.providers["7"]
  to   = authentik_provider_proxy.providers["sonarr"]
}

moved {
  from = authentik_provider_proxy.providers["11"]
  to   = authentik_provider_proxy.providers["prowlarr"]
}

moved {
  from = authentik_provider_proxy.providers["13"]
  to   = authentik_provider_proxy.providers["qbittorrent"]
}

moved {
  from = authentik_provider_proxy.providers["17"]
  to   = authentik_provider_proxy.providers["seerr"]
}

moved {
  from = authentik_provider_proxy.providers["19"]
  to   = authentik_provider_proxy.providers["radarr"]
}

moved {
  from = authentik_provider_proxy.providers["20"]
  to   = authentik_provider_proxy.providers["zwave"]
}

moved {
  from = authentik_provider_proxy.providers["25"]
  to   = authentik_provider_proxy.providers["ddns-updater"]
}

moved {
  from = authentik_provider_proxy.providers["29"]
  to   = authentik_provider_proxy.providers["karaoke-eternal"]
}
