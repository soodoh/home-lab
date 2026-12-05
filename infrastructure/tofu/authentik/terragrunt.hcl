# Decrypts Authentik SOPS inputs in memory via Terragrunt when SOPS_AGE_KEY_FILE
# is set on commands that evaluate inputs (plan, refresh, import, render),
# without writing plaintext JSON files to disk or injecting decrypted secrets
# into TF_VAR_* during apply, init, validate, show, output, or state commands.
include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

locals {
  sops_key_file     = get_env("SOPS_AGE_KEY_FILE", "")
  authentik_token   = get_env("AUTHENTIK_TOKEN", "")
  provider_commands = ["plan", "apply", "refresh", "import", "render"]
  sops_enabled      = local.sops_key_file != "" && contains(include.root.locals.sops_commands, get_terraform_command())
  token_enabled     = local.authentik_token != "" && contains(local.provider_commands, get_terraform_command())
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
      authentik_identities     = jsondecode(sops_decrypt_file("${get_terragrunt_dir()}/identities.sops.json"))
      authentik_signing_keys   = jsondecode(sops_decrypt_file("${get_terragrunt_dir()}/signing-keys.sops.json"))
    }) : "{}"
  ),
)
