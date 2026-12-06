mock_provider "omada" {}

variables {
  omada_inventory = {
    site_name   = "Test site"
    gateway_mac = "02-00-00-00-00-01"
    ssid_names  = { for key in keys(jsondecode(file("desired.json")).wireless_networks) : key => "SSID ${key}" }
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
      omada_notification_settings.site.alert_email_enable
    )
    error_message = "Private site identity must feed the existing resources without changing alert policy."
  }

  assert {
    condition = (
      toset(keys(omada_wireless_network.ssid)) == toset(keys(jsondecode(file("desired.json")).wireless_networks)) &&
      alltrue([for key, ssid in omada_wireless_network.ssid :
        ssid.name == "SSID ${key}" && ssid.site == "Test site" &&
        ssid.wlan_group_id == jsondecode(file("desired.json")).wireless_networks[key].wlan_group_id
      ])
    )
    error_message = "Each SSID must retain its policy-keyed address and WLAN group while receiving its corresponding private name."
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

run "missing_private_ssid_key_is_refused" {
  command = plan

  variables {
    omada_inventory = {
      site_name    = "Test site"
      gateway_mac  = "02-00-00-00-00-01"
      ssid_names   = {}
      reservations = []
    }
  }

  expect_failures = [var.omada_inventory]
}

run "surplus_private_ssid_key_is_refused" {
  command = plan

  variables {
    omada_inventory = {
      site_name   = "Test site"
      gateway_mac = "02-00-00-00-00-01"
      ssid_names = merge(
        { for key in keys(jsondecode(file("desired.json")).wireless_networks) : key => "SSID ${key}" },
        { extra-test-ssid = "Unlisted test Wi-Fi" },
      )
      reservations = []
    }
  }

  expect_failures = [var.omada_inventory]
}
