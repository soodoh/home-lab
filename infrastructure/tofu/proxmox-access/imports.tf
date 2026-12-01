# Discover live roles natively: scoped node/inspection roles can be created on
# their first owner-approved activation, or imported if they already exist.
variable "enable_imports" {
  type        = bool
  default     = true
  description = "Enable declarative import blocks (disable only for offline mock-provider tofu test runs)."
}

data "proxmox_virtual_environment_roles" "existing" {
  count = var.enable_imports ? 1 : 0
}

import {
  for_each = var.enable_imports ? {
    for name, privileges in local.access.roles : name => privileges
    if contains(data.proxmox_virtual_environment_roles.existing[0].role_ids, name)
  } : {}
  to = proxmox_virtual_environment_role.automation[each.key]
  id = each.key
}

import {
  # The three original token bindings are adopted; scoped node/storage grants are
  # explicit creates requiring independent owner review, not guessed imports.
  for_each = var.enable_imports ? {
    for name in ["apply", "plan", "plan_disk_inspect"] : name => local.access.acls[name]
  } : {}
  to = proxmox_acl.automation[each.key]
  id = "${each.value.path}?${local.access.tokens[each.value.token].user_id}!${local.access.tokens[each.value.token].token_name}?${each.value.role_id}"
}

import {
  for_each = var.enable_imports ? toset(["cluster"]) : toset([])
  to       = proxmox_cluster_options.cluster
  id       = each.value
}
