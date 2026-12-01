# Operational adoption stays separate from disposable mock-provider plans.
variable "enable_imports" {
  type        = bool
  default     = true
  description = "Enable declarative import blocks (disable only for offline mock-provider tofu test runs)."
}

import {
  for_each = var.enable_imports && var.proxmox_firewall_enable_management ? { cluster = "cluster" } : {}
  to       = proxmox_virtual_environment_cluster_firewall.policy[0]
  id       = each.value
}

import {
  for_each = var.enable_imports && var.proxmox_firewall_enable_management ? { cluster = "cluster" } : {}
  to       = proxmox_virtual_environment_firewall_rules.cluster[0]
  id       = each.value
}
