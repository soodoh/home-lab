mock_provider "omada" {}

variables {
  omada_inventory = {
    site_name   = "Test site"
    gateway_mac = "02-00-00-00-00-01"
    ssid_names  = { for key in keys(jsondecode(file("desired.json")).wireless_networks) : key => "Test Wi-Fi" }
    reservations = [{
      mac    = "02:00:00:00:00:02"
      ip     = "192.0.2.2"
      name   = "Test device"
      enable = true
    }]
  }
}

run "private_inventory_preserves_addressing_and_public_policy" {
  command = plan

  assert {
    condition = (
      omada_network.lan.site == "Test site" &&
      omada_gateway.site.mac == "02-00-00-00-00-01" &&
      alltrue([for ssid in values(omada_wireless_network.ssid) : ssid.name == "Test Wi-Fi" && ssid.site == "Test site"]) &&
      omada_notification_settings.site.alert_email_enable
    )
    error_message = "Private site identity and SSID names must feed the existing resources without changing alert policy."
  }

  assert {
    condition = (
      toset(keys(omada_dhcp_reservation.reservation)) == toset(["02:00:00:00:00:02"]) &&
      omada_dhcp_reservation.reservation["02:00:00:00:00:02"].mac == "02-00-00-00-00-02" &&
      omada_dhcp_reservation.reservation["02:00:00:00:00:02"].name == "Test device" &&
      omada_dhcp_reservation.reservation["02:00:00:00:00:02"].ip == "192.0.2.2"
    )
    error_message = "DHCP reservations must retain their MAC-keyed address and use the encrypted device details."
  }
}
