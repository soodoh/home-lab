# tailscale/github-action inputs (oauth-client-id, audience), shared by every
# agent repository.
output "gha_agent_federated_identity" {
  value = {
    for identity in tailscale_federated_identity.gha_agent : "github-actions" => {
      oauth_client_id = identity.id
      audience        = identity.audience
    }
  }
}
