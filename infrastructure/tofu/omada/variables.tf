variable "omada_domain" {
  type = object({
    controller_version = string
    endpoint           = string
    network_name       = string
  })

  validation {
    condition = (
      var.omada_domain.controller_version != "" &&
      startswith(var.omada_domain.endpoint, "https://") &&
      trimspace(var.omada_domain.network_name) != ""
    )
    error_message = "The Omada domain requires a controller version, HTTPS endpoint, and network."
  }
}

variable "omada_inventory" {
  description = "Private site and device inventory from secrets/omada.sops.json."
  nullable    = false
  sensitive   = true
  type = object({
    site_name   = string
    gateway_mac = string
    ssid_names  = map(string)
    reservations = list(object({
      mac    = string
      ip     = string
      name   = string
      enable = bool
    }))
  })

  validation {
    condition = (
      trimspace(var.omada_inventory.site_name) != "" &&
      can(regex("^([0-9A-F]{2}-){5}[0-9A-F]{2}$", var.omada_inventory.gateway_mac)) &&
      alltrue([for name in values(var.omada_inventory.ssid_names) : trimspace(name) != ""]) &&
      length(distinct([for entry in var.omada_inventory.reservations : entry.mac])) == length(var.omada_inventory.reservations) &&
      alltrue([for entry in var.omada_inventory.reservations : can(regex("^([0-9a-f]{2}:){5}[0-9a-f]{2}$", entry.mac))])
    )
    error_message = "Provide a site, gateway MAC, SSID names and uniquely addressed DHCP reservations in the private inventory."
  }

  validation {
    condition     = toset(keys(var.omada_inventory.ssid_names)) == local.wireless_network_policy_keys
    error_message = "Private Omada SSID name keys must exactly match the wireless network policy keys."
  }
}
