# Imports record ownership; they do not authorize an apply. In particular, the
# file resource cannot reconstruct source_raw on import and proposes replacement.
variable "enable_imports" {
  type        = bool
  default     = true
  description = "Enable declarative import blocks (disable only for offline mock-provider tofu test runs)."
}

import {
  for_each = var.enable_imports ? toset(["local"]) : toset([])
  to       = proxmox_storage_directory.local
  id       = each.value
}

import {
  for_each = var.enable_imports ? toset(["local-lvm"]) : toset([])
  to       = proxmox_storage_lvmthin.local
  id       = each.value
}

import {
  for_each = var.enable_imports ? toset(["storage"]) : toset([])
  to       = proxmox_storage_zfspool.storage
  id       = each.value
}

import {
  for_each = var.enable_imports ? toset(["lan"]) : toset([])
  to       = proxmox_network_linux_bridge.lan
  id       = "${local.node}:${var.proxmox_vm.network.bridge}"
}

import {
  for_each = var.enable_imports ? toset(["node"]) : toset([])
  to       = proxmox_virtual_environment_dns.node
  id       = local.node
}

import {
  for_each = var.enable_imports ? toset(["node"]) : toset([])
  to       = proxmox_virtual_environment_time.node
  id       = local.node
}

import {
  for_each = var.enable_imports ? local.cloud_init_snippets : {}
  to       = proxmox_virtual_environment_file.cloud_init[each.key]
  id       = "${local.node}/${proxmox_storage_directory.local.id}:snippets/${each.value}"
}
