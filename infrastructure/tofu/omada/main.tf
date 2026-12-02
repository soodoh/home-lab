locals {
  desired           = jsondecode(file("${path.module}/desired.json"))
  site_name         = var.omada_domain.site_name
  wireless_networks = var.omada_enable_management ? local.desired.wireless_networks : {}
  reservations      = var.omada_enable_management ? local.desired.reservations : {}
  port_forwards     = var.omada_enable_management ? local.desired.port_forwards : {}
}

provider "omada" {
  url             = var.omada_enable_management ? var.omada_domain.endpoint : "https://omada.invalid"
  username        = var.omada_enable_management ? null : "disabled"
  password        = var.omada_enable_management ? null : "disabled"
  skip_tls_verify = false
}

resource "omada_network" "lan" {
  count = var.omada_enable_management ? 1 : 0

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
  for_each = local.reservations

  site       = local.site_name
  network_id = omada_network.lan[0].id
  mac        = upper(replace(each.key, ":", "-"))
  ip         = each.value.ip
  name       = each.value.name
  enable     = each.value.enable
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
