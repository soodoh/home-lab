locals {
  # Only the logical server names become instance keys, never the actual node identities.
  managed_servers = var.tailscale_enable_management ? toset(nonsensitive(keys(var.tailscale_servers))) : toset([])
}

# This resource exclusively owns all tailnet DNS settings. Custom public records
# under ts.diloreto.com remain owned by the AWS foundation root.
resource "tailscale_dns_configuration" "tailnet" {
  count = var.tailscale_enable_management ? 1 : 0

  magic_dns          = true
  override_local_dns = false
  search_paths       = []
}

resource "tailscale_tailnet_settings" "tailnet" {
  count = var.tailscale_enable_management ? 1 : 0

  acls_externally_managed_on                  = var.tailscale_settings.acls_externally_managed_on
  acls_external_link                          = var.tailscale_settings.acls_external_link
  devices_approval_on                         = var.tailscale_settings.devices_approval_on
  devices_auto_updates_on                     = var.tailscale_settings.devices_auto_updates_on
  devices_key_duration_days                   = var.tailscale_settings.devices_key_duration_days
  users_approval_on                           = var.tailscale_settings.users_approval_on
  users_role_allowed_to_join_external_tailnet = var.tailscale_settings.users_role_allowed_to_join_external_tailnet
  regional_routing_on                         = var.tailscale_settings.regional_routing_on
  posture_identity_collection_on              = var.tailscale_settings.posture_identity_collection_on

  # HTTPS and flow logging are outside this resource's declared ownership until
  # their API reads and independently approved credential scopes are qualified.
  depends_on = [tailscale_acl.policy]
}

data "tailscale_device" "servers" {
  for_each = local.managed_servers

  name = var.tailscale_servers[each.key].name

  lifecycle {
    postcondition {
      condition     = self.node_id == var.tailscale_servers[each.key].node_id
      error_message = "The server name must resolve to its reviewed node ID; re-enrollment requires independent identity review."
    }
  }
}

resource "tailscale_device_tags" "servers" {
  for_each = local.managed_servers

  device_id = data.tailscale_device.servers[each.key].node_id
  tags      = [local.tags[each.key]]

  depends_on = [tailscale_acl.policy]
}

# One OIDC trust for every soodoh repository's `agents` environment, which
# GitHub releases to `main` alone: only such a job may mint preauthorized auth
# keys for tag:gha-agent, and tailscale/github-action marks them ephemeral. A
# new agent repository needs only that environment, not a new credential. The
# owner created it in the admin console because the apply client holds no tag
# that owns tag:gha-agent; it was imported. The audience and client ID are not
# secret.
resource "tailscale_federated_identity" "gha_agent" {
  count = var.tailscale_enable_management ? 1 : 0

  description = "GitHub Actions agents"
  issuer      = "https://token.actions.githubusercontent.com"
  subject     = "repo:soodoh@18269267/*:environment:agents"
  scopes      = ["auth_keys"]
  tags        = [local.tags.gha_agent]

  # The tag must exist in the policy before a credential can assign it.
  depends_on = [tailscale_acl.policy]
}
