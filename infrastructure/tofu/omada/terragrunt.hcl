include "root" {
  path = find_in_parent_folders("root.hcl")
}

locals {
  management_enabled = get_env("TF_VAR_omada_enable_management", "false") == "true"
  omada_url          = get_env("OMADA_URL", "")
  omada_endpoint     = jsondecode(file("${get_terragrunt_dir()}/domain.auto.tfvars.json")).omada_domain.endpoint
}

terraform {
  before_hook "require_omada_origin" {
    commands = ["plan", "apply", "refresh", "import"]
    execute  = ["python3", "-c", "import sys; sys.exit('DENY: OMADA_URL must match the reviewed Omada domain endpoint for apply or Omada management')"]
    if       = (local.management_enabled || get_terraform_command() == "apply" || local.omada_url != "") && trimsuffix(local.omada_url, "/") != trimsuffix(local.omada_endpoint, "/")
  }
}
