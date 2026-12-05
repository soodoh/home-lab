locals {
  desired           = jsondecode(file("${path.module}/desired.json"))
  site_name         = var.omada_inventory.site_name
  wireless_networks = local.desired.wireless_networks
  reservations      = { for entry in var.omada_inventory.reservations : entry.mac => entry }
  port_forwards     = local.desired.port_forwards
}

provider "omada" {
  url             = var.omada_domain.endpoint
  skip_tls_verify = false
}

resource "omada_network" "lan" {
  site              = local.site_name
  name              = local.desired.network.name
  vlan_id           = local.desired.network.vlan_id
  purpose           = "interface"
  gateway_subnet    = local.desired.network.gateway_subnet
  dhcp_enabled      = local.desired.network.dhcp_enabled
  dhcp_start        = local.desired.network.dhcp_start
  dhcp_end          = local.desired.network.dhcp_end
  dhcp_options      = local.desired.network.dhcp_options
  isolation         = local.desired.network.isolation
  igmp_snoop_enable = local.desired.network.igmp_snoop_enable
  ipv6              = local.desired.network.ipv6
  dhcp_dns_mode     = local.desired.network.dhcp_dns_mode
  dhcp_lease_time   = local.desired.network.dhcp_lease_time
}

resource "omada_dhcp_reservation" "reservation" {
  # Retain the existing MAC-keyed resource addresses in protected state and plans.
  for_each = toset(nonsensitive(keys(local.reservations)))

  site       = local.site_name
  network_id = omada_network.lan.id
  mac        = upper(replace(local.reservations[each.key].mac, ":", "-"))
  ip         = local.reservations[each.key].ip
  name       = local.reservations[each.key].name
  enable     = local.reservations[each.key].enable
}

resource "omada_port_forward" "port_forward" {
  for_each = local.port_forwards

  site          = local.site_name
  name          = each.value.name
  enable        = each.value.enable
  external_port = each.value.external_port
  forward_ip    = each.value.forward_ip
  forward_port  = each.value.forward_port
  protocol      = each.value.protocol
  wan_port_ids  = each.value.wan_port_ids
  dmz           = each.value.dmz
}
