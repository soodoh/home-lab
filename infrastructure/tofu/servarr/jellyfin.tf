# Manage Jellyfin API keys used by downstream media services.
# Note: The LDAP-Auth plugin (958aad66-3784-4d2a-b89a-a7b6fab6e25c) embeds
# mutable runtime LdapUsers mappings inside its plugin configuration JSON, and
# jellyfin_plugin_configuration replaces the entire plugin config on update.
# Keep LDAP-Auth out of jellyfin_plugin_configuration so enrolled family users
# are never unlinked on LDAP bind-password rotation.
resource "jellyfin_api_key" "seerr" {
  app_name = "Seerr"
}

import {
  to = jellyfin_api_key.seerr
  id = "Seerr"
}
