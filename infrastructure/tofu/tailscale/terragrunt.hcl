include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

locals {
  sops_enabled = get_env("SOPS_AGE_KEY_FILE", "") != "" && contains(include.root.locals.sops_commands, get_terraform_command())
  inventory    = local.sops_enabled ? jsondecode(sops_decrypt_file("${get_terragrunt_dir()}/../../../secrets/tailnet.sops.json")) : null
}

inputs = jsondecode(local.sops_enabled ? jsonencode({
  tailscale_servers         = local.inventory.servers
  tailscale_owner_identity  = local.inventory.owner_identity
  tailscale_owner_ssh_users = local.inventory.owner_ssh_users
}) : "{}")
