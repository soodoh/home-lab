# Decrypts SOPS inputs in memory via Terragrunt when SOPS_AGE_KEY_FILE is set
# on commands that evaluate inputs (plan, refresh, import, render), without
# writing plaintext tfvars files or injecting decrypted secrets into TF_VAR_*
# during apply, init, validate, show, output, or state commands.
include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

locals {
  sops_enabled = get_env("SOPS_AGE_KEY_FILE", "") != "" && contains(include.root.locals.sops_commands, get_terraform_command())
  secrets_dir  = abspath("${get_terragrunt_dir()}/../../../secrets")
  production   = local.sops_enabled ? yamldecode(sops_decrypt_file("${local.secrets_dir}/production.sops.yaml")) : {}
  clients      = local.sops_enabled ? yamldecode(sops_decrypt_file("${local.secrets_dir}/download-clients.sops.yaml")) : {}
  servarr      = local.sops_enabled ? yamldecode(sops_decrypt_file("${local.secrets_dir}/servarr.sops.yaml")) : {}
}

inputs = jsondecode(
  local.sops_enabled ? jsonencode({
    sonarr_api_key       = local.production["SONARR_API_KEY"]
    radarr_api_key       = local.production["RADARR_API_KEY"]
    prowlarr_api_key     = local.production["PROWLARR_API_KEY"]
    seerr_api_key        = local.production["SEERR_API_KEY"]
    jellyfin_api_key     = local.production["JELLYFIN_API_KEY"]
    qbittorrent_username = local.clients["qbittorrent_username"]
    qbittorrent_password = local.clients["qbittorrent_password"]
    root_folders         = local.servarr["root_folders"]
    indexer_secrets      = local.servarr["indexers"]
  }) : "{}"
)
