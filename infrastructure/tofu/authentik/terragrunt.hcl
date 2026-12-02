# Decrypts Authentik SOPS inputs in memory via Terragrunt when management and
# SOPS_AGE_KEY_FILE are enabled on commands that evaluate inputs (plan, refresh,
# import, render), without writing plaintext JSON files to disk or injecting
# decrypted secrets into TF_VAR_* during apply, init, validate, show, output,
# or state commands. Always toggle management via
# TF_VAR_authentik_enable_management=true (not -var).
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  management_enabled = get_env("TF_VAR_authentik_enable_management", "false") == "true"
  sops_key_file      = get_env("SOPS_AGE_KEY_FILE", "")
  authentik_token    = get_env("AUTHENTIK_TOKEN", "")
  tf_authentik_token = get_env("TF_VAR_authentik_token", "")
  sops_commands      = ["plan", "refresh", "import", "render"]
  provider_commands  = ["plan", "apply", "refresh", "import", "render"]
  sops_enabled       = local.management_enabled && local.sops_key_file != "" && contains(local.sops_commands, get_terraform_command())
  token_enabled      = local.management_enabled && local.authentik_token != "" && contains(local.provider_commands, get_terraform_command())
  token_conflict     = local.management_enabled && local.tf_authentik_token != "" && local.tf_authentik_token != local.authentik_token
}

terraform {
  before_hook "forbid_conflicting_authentik_token" {
    commands = ["plan", "apply", "refresh", "import"]
    execute = [
      "python3",
      "-c",
      "import sys; sys.exit('DENY: TF_VAR_authentik_token conflicts with AUTHENTIK_TOKEN; export only AUTHENTIK_TOKEN')",
    ]
    if = local.token_conflict
  }

  before_hook "require_authentik_sops_key" {
    commands = ["plan", "refresh", "import"]
    execute = [
      "python3",
      "-c",
      "import sys; sys.exit('DENY: SOPS_AGE_KEY_FILE is required when TF_VAR_authentik_enable_management=true')",
    ]
    if = local.management_enabled && local.sops_key_file == ""
  }
}

inputs = merge(
  jsondecode(
    local.token_enabled ? jsonencode({
      authentik_token = local.authentik_token
    }) : "{}"
  ),
  jsondecode(
    local.sops_enabled ? jsonencode({
      authentik_client_secrets = jsondecode(sops_decrypt_file("${get_terragrunt_dir()}/client-secrets.sops.json"))
      authentik_signing_keys   = jsondecode(sops_decrypt_file("${get_terragrunt_dir()}/signing-keys.sops.json"))
    }) : "{}"
  ),
)
