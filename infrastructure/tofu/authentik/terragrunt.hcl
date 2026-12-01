# Decrypts Authentik SOPS inputs in memory via Terragrunt when management and
# SOPS_AGE_KEY_FILE are enabled on commands that evaluate inputs (plan, refresh,
# import, render), without writing plaintext JSON files to disk or injecting
# decrypted secrets into TF_VAR_* during apply, init, validate, show, output,
# or state commands. Forwards AUTHENTIK_URL and AUTHENTIK_TOKEN into provider
# inputs so the readability before_hook and OpenTofu always use the same
# identity. Always toggle management via TF_VAR_authentik_enable_management=true
# (not -var) so hooks stay active.
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  repo_root          = abspath("${get_terragrunt_dir()}/../../..")
  management_enabled = get_env("TF_VAR_authentik_enable_management", "false") == "true"
  sops_key_file      = get_env("SOPS_AGE_KEY_FILE", "")
  authentik_url      = get_env("AUTHENTIK_URL", "")
  authentik_token    = get_env("AUTHENTIK_TOKEN", "")
  tf_authentik_url   = get_env("TF_VAR_authentik_url", "")
  tf_authentik_token = get_env("TF_VAR_authentik_token", "")
  sops_commands      = ["plan", "refresh", "import", "render"]
  provider_commands  = ["plan", "apply", "refresh", "import", "render"]
  sops_enabled       = local.management_enabled && local.sops_key_file != "" && contains(local.sops_commands, get_terraform_command())
  provider_enabled   = local.management_enabled && local.authentik_url != "" && local.authentik_token != "" && contains(local.provider_commands, get_terraform_command())
  provider_conflict = local.management_enabled && (
    (local.tf_authentik_url != "" && local.tf_authentik_url != local.authentik_url) ||
    (local.tf_authentik_token != "" && local.tf_authentik_token != local.authentik_token)
  )
}

terraform {
  before_hook "forbid_conflicting_authentik_provider_env" {
    commands = ["plan", "apply", "refresh", "import"]
    execute = [
      "python3",
      "-c",
      "import sys; sys.exit('DENY: TF_VAR_authentik_url/TF_VAR_authentik_token conflict with AUTHENTIK_URL/AUTHENTIK_TOKEN; export only AUTHENTIK_URL and AUTHENTIK_TOKEN')",
    ]
    if = local.provider_conflict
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

  before_hook "check_authentik_secret_readability" {
    commands = ["plan", "apply", "refresh", "import"]
    execute = [
      "python3",
      "${local.repo_root}/scripts/check-authentik-secret-readability.py",
    ]
    if = local.management_enabled
  }
}

inputs = merge(
  jsondecode(
    local.provider_enabled ? jsonencode({
      authentik_url   = local.authentik_url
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
