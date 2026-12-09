# tailscale/github-action inputs (oauth-client-id, audience) per agent repository.
output "gha_agent_federated_identities" {
  value = {
    for repo, identity in tailscale_federated_identity.gha_agent : repo => {
      oauth_client_id = identity.id
      audience        = identity.audience
    }
  }
}
