include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

locals {
  sops_enabled = get_env("SOPS_AGE_KEY_FILE", "") != "" && contains(include.root.locals.sops_commands, get_terraform_command())
}

inputs = local.sops_enabled ? {
  omada_inventory = jsondecode(sops_decrypt_file("${get_terragrunt_dir()}/../../../secrets/omada.sops.json"))
} : {}
