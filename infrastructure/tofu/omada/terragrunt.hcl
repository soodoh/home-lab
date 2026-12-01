# Exports fresh Omada controller state before plan/refresh/import when
# management is enabled. Always toggle management via
# TF_VAR_omada_enable_management=true (not -var) so the export before_hook
# stays active.
include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  repo_root          = abspath("${get_terragrunt_dir()}/../../..")
  management_enabled = get_env("TF_VAR_omada_enable_management", "false") == "true"
  export_path        = get_env("TF_VAR_omada_export_path", "")
}

terraform {
  before_hook "require_omada_management_env" {
    commands = ["plan", "refresh", "import"]
    execute = [
      "python3",
      "-c",
      "import sys; sys.exit('DENY: set TF_VAR_omada_enable_management=true (not -var) when TF_VAR_omada_export_path is set')",
    ]
    if = !local.management_enabled && local.export_path != ""
  }

  before_hook "require_omada_export_path" {
    commands = ["plan", "refresh", "import"]
    execute = [
      "python3",
      "-c",
      "import sys; sys.exit('DENY: TF_VAR_omada_export_path is required when TF_VAR_omada_enable_management=true')",
    ]
    if = local.management_enabled && local.export_path == ""
  }

  before_hook "export_omada_state" {
    commands = ["plan", "refresh", "import"]
    execute = [
      "python3",
      "${local.repo_root}/scripts/export-omada-state.py",
      "--domain-file",
      "${get_terragrunt_dir()}/domain.auto.tfvars.json",
      "--output",
      local.export_path,
    ]
    if = local.management_enabled && local.export_path != ""
  }
}
