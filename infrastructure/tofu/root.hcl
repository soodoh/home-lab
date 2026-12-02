terraform_binary = "tofu"

locals {
  tofu_parent_dir = get_parent_terragrunt_dir()
  repo_root       = dirname(dirname(local.tofu_parent_dir))
  root_name       = basename(get_terragrunt_dir())

  # Owner-only roots must never read TF_BACKEND_BUCKET.
  owner_bucket_envs = {
    "authentik-access" = "AUTHENTIK_ACCESS_BACKEND_BUCKET"
    "proxmox-access"   = "PROXMOX_ACCESS_BACKEND_BUCKET"
  }

  backend_bucket_env = lookup(local.owner_bucket_envs, local.root_name, "TF_BACKEND_BUCKET")
  backend_bucket     = get_env(local.backend_bucket_env, "")
  plan_file          = get_env("HOME_LAB_PLAN_FILE", "")
  saved_plan_exists  = startswith(local.plan_file, "/") && try(fileexists(local.plan_file), false)
}

terraform {
  source = "${local.repo_root}//infrastructure/tofu/${local.root_name}"

  # Keep relative cross-directory reads (policy/proxmox-firewall.json,
  # local-controller/roles-anywhere-ca.pem, services/data/wolf/security.json,
  # authentik/desired.json) working while never copying secrets or caches.
  exclude_from_copy = [
    ".git/**",
    ".github/**",
    ".local/**",
    ".reconcile/**",
    ".ruff_cache/**",
    ".worktrees/**",
    "ansible/**",
    "controller/**",
    "docs/**",
    "node_modules/**",
    "recovery/**",
    "scripts/**",
    "secrets/**",
    "**/.terraform/**",
    "**/.terragrunt-cache/**",
    "**/__pycache__/**",
    "**/*.sops.*",
    "**/*.tfstate",
    "**/*.tfstate.*",
    "**/*.tfplan",
    "**/.env",
    "**/*.env",
  ]

  extra_arguments "init_lockfile_readonly" {
    commands  = ["init"]
    arguments = ["-lockfile=readonly"]
  }

  extra_arguments "init_backend_bucket" {
    commands  = ["init"]
    arguments = local.backend_bucket != "" ? ["-backend-config=bucket=${local.backend_bucket}"] : []
  }

  extra_arguments "plan_out" {
    commands  = ["plan"]
    arguments = local.plan_file != "" ? ["-out=${local.plan_file}"] : []
  }

  before_hook "require_saved_plan_for_apply" {
    commands = ["apply"]
    execute  = ["python3", "-c", "import sys; sys.exit('DENY: HOME_LAB_PLAN_FILE must name an existing absolute plan file for apply')"]
    if       = !local.saved_plan_exists
  }

  extra_arguments "apply_saved_plan" {
    commands  = ["apply"]
    arguments = local.saved_plan_exists ? [local.plan_file] : []
  }
}
