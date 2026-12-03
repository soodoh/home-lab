# Converge Seerr's Sonarr, Radarr, and Jellyfin connections from the shared
# SOPS and Jellyfin API-key authorities.
resource "seerr_radarr_server" "default" {
  name                   = "Radarr"
  hostname               = "gluetun"
  port                   = 7878
  api_key                = var.radarr_api_key
  use_ssl                = false
  base_url               = ""
  quality_profile_id     = 7
  quality_profile_name   = "SQP-1 (1080p)"
  active_directory       = "/data/movies/1080p"
  is_4k                  = false
  minimum_availability   = "released"
  tags                   = []
  is_default             = true
  sync_enabled           = false
  prevent_search         = false
  tag_requests_with_user = false
}

resource "seerr_sonarr_server" "default" {
  name                   = "Sonarr"
  hostname               = "gluetun"
  port                   = 8989
  api_key                = var.sonarr_api_key
  use_ssl                = false
  base_url               = ""
  quality_profile_id     = 1
  quality_profile_name   = "WEB-1080p"
  active_directory       = "/data/tv_shows/1080p"
  active_anime_directory = "/data/anime/1080p"
  tags                   = []
  anime_tags             = []
  is_4k                  = false
  is_default             = true
  enable_season_folders  = false
  sync_enabled           = false
  prevent_search         = false
  tag_requests_with_user = false
  extra_payload_json = jsonencode({
    animeSeriesType        = "standard"
    activeAnimeProfileId   = 7
    activeAnimeProfileName = "Remux-1080p - Anime"
  })
}

resource "seerr_jellyfin_settings" "default" {
  ip                           = "jellyfin-internal"
  port                         = 8096
  use_ssl                      = false
  url_base                     = ""
  external_hostname            = "https://watch.diloreto.com"
  jellyfin_forgot_password_url = ""
  api_key                      = jellyfin_api_key.seerr.access_token
}

import {
  to = seerr_radarr_server.default
  id = "0"
}

import {
  to = seerr_sonarr_server.default
  id = "0"
}

import {
  to = seerr_jellyfin_settings.default
  id = "jellyfin"
}
