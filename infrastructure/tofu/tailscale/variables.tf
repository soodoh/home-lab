variable "tailscale_enable_management" {
  type    = bool
  default = false
}

variable "tailscale_settings" {
  description = "Reviewed tailnet settings; host auto-update preferences remain Ansible-owned."
  nullable    = false
  type = object({
    acls_externally_managed_on                  = bool
    acls_external_link                          = string
    devices_approval_on                         = bool
    devices_auto_updates_on                     = bool
    devices_key_duration_days                   = number
    users_approval_on                           = bool
    users_role_allowed_to_join_external_tailnet = string
    regional_routing_on                         = bool
    posture_identity_collection_on              = bool
  })

  validation {
    condition = (
      var.tailscale_settings.devices_key_duration_days >= 1 &&
      var.tailscale_settings.devices_key_duration_days <= 180 &&
      floor(var.tailscale_settings.devices_key_duration_days) == var.tailscale_settings.devices_key_duration_days &&
      contains(["none", "admin", "member"], var.tailscale_settings.users_role_allowed_to_join_external_tailnet)
    )
    error_message = "Key duration must be a whole number from 1 to 180 days, and external-tailnet access must be none, admin or member."
  }
}

variable "tailscale_gha_agent_repositories" {
  description = "Repositories whose GitHub Actions OIDC tokens may enroll ephemeral tag:gha-agent nodes."
  type        = list(string)
  nullable    = false

  validation {
    condition = (
      length(var.tailscale_gha_agent_repositories) > 0 &&
      length(distinct(var.tailscale_gha_agent_repositories)) == length(var.tailscale_gha_agent_repositories) &&
      alltrue([for repo in var.tailscale_gha_agent_repositories : can(regex("^soodoh/[A-Za-z0-9._-]+$", repo))])
    )
    error_message = "Agent repositories must be distinct, exact soodoh/<repository> names without wildcards."
  }
}

variable "tailscale_servers" {
  description = "Reviewed permanent server names and stable node IDs; never discover and automatically authorize replacement nodes."
  nullable    = false
  sensitive   = true
  type = object({
    docker_host = object({ name = string, node_id = string })
    proxmox     = object({ name = string, node_id = string })
  })

  validation {
    condition = (
      alltrue([
        for server in values(var.tailscale_servers) :
        endswith(server.name, ".ts.net") && can(regex("^[A-Za-z0-9]+CNTRL$", server.node_id))
      ]) &&
      length(toset([for server in values(var.tailscale_servers) : server.name])) == 2 &&
      length(toset([for server in values(var.tailscale_servers) : server.node_id])) == 2
    )
    error_message = "Both permanent servers require distinct full MagicDNS names and stable node IDs."
  }
}

variable "tailscale_owner_identity" {
  type      = string
  nullable  = false
  sensitive = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@github$", var.tailscale_owner_identity))
    error_message = "The policy requires the reviewed GitHub owner identity."
  }
}

variable "tailscale_owner_ssh_users" {
  type      = list(string)
  nullable  = false
  sensitive = true

  validation {
    condition = (
      length(var.tailscale_owner_ssh_users) > 0 &&
      length(distinct(var.tailscale_owner_ssh_users)) == length(var.tailscale_owner_ssh_users) &&
      alltrue([for user in var.tailscale_owner_ssh_users : can(regex("^[a-z][a-z0-9._-]*$", user)) && user != "root"])
    )
    error_message = "Owner self-SSH requires distinct named local users and must never admit root."
  }
}
