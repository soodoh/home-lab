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

  extra_arguments "apply_saved_plan" {
    commands  = ["apply"]
    arguments = local.plan_file != "" ? [local.plan_file] : []
  }

  after_hook "conftest_inspect_plan" {
    commands = ["plan"]
    execute = [
      "python3",
      "${local.repo_root}/scripts/inspect-tofu-plan",
      "--hook",
      "plan",
      "--root-dir",
      get_terragrunt_dir(),
    ]
  }

  before_hook "require_conftest_inspected_plan" {
    commands = ["apply"]
    execute = [
      "python3",
      "${local.repo_root}/scripts/inspect-tofu-plan",
      "--hook",
      "apply",
      "--root-dir",
      get_terragrunt_dir(),
    ]
  }
}
