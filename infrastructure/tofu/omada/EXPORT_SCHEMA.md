# Omada ownership and live export input

`domain.auto.tfvars.json` selects the controller endpoint and LAN.
`desired.json` declares public policy, and `secrets/omada.sops.json` supplies
the site name, SSID names, gateway MAC and DHCP reservation inventory. Terragrunt
reads the encrypted inventory in memory. These inputs are reviewed Git authority;
never regenerate them as a routine planning step. Resource settings come from
Git, not the live export. Unexpected
settings produce a drift plan to investigate, not permission to copy them into Git.

## Selective ownership

The selected site owns the LAN, every DHCP reservation and port forward, and the
listed SSIDs. SSID IDs, reservation MACs and port-forward IDs are stable resource
address keys. Reservation MACs remain visible in protected state and plan
addresses, not in public source. Changing a key or WLAN-group identity needs a reviewed migration,
not an accidental replacement. The gateway is bound to its reviewed device MAC.

The root also manages these explicitly configured settings:

- LAN isolation, IPv6 enablement, IGMP snooping, DHCP DNS mode and lease duration.
- Wi-Fi bands, security mode/version/encryption, visibility, VLAN/guest status,
  roaming/PMF and multicast behavior. The untagged SSID reports VLAN ID `0` through
  the provider; do not substitute its default `1` during adoption.
- Disabled UPnP, managed-device SSH/cross-subnet access, and both SNMP versions.
- Automatic firmware upgrades, mesh and fast-roaming site policy.
- Existing enabled attack-defense controls, including the existing WAN-ping
  response. Adoption is not a security-policy change; do not invert that setting.
- Gateway hardware offload and LLDP. Do not configure the gateway's IGMP attributes:
  site proxy/IGMP ownership belongs to `omada_iptv` alone.
- Site IGMP proxy/version and disabled IPTV. The controller reports selected IPTV
  port flags even while IPTV is disabled; preserve those latent IDs, not an empty
  list. They do not activate IPTV while `enable` is false.
- Global alert/event email, batching delays and webhook delivery controls.

The controller also exposes alert-email enablement through the site-settings
`alert.enable` field, read as `omada_site_settings.alert_enable`. Leave that
attribute unset: `omada_notification_settings.alert_email_enable` is the sole
configured writer. After a notification update, independently review any
refresh-only state reconciliation of the computed mirror before declaring a
zero-drift follow-up plan; do not introduce a second desired setting or write
site settings to clear the observed difference.

IPTV writes on controller `6.3.0.45` are not qualified for preserving WAN
selection and MLD configuration. Provider `0.13.0`, like `0.11.10`, omits the observed
`igmpSetting.wanPortId` and `mldSetting` from its IPTV PUT. Read-only adoption
does not establish how the controller handles those omissions. Qualify
preservation under separate write approval or fix the provider before changing
IGMP/IPTV configuration; do not assume omission means preservation.

Unset optional/computed attributes are not desired authority. Provider defaults
still apply where documented; require an import-only plan with **zero** controller
updates before adopting resources. Wi-Fi `psk` is deliberately omitted: updates
preserve the existing key, but its write-only interface cannot detect password
drift. Do not export or put Wi-Fi/SNMP credentials in Git.

Individual alert/event selector maps are intentionally not declared here. Provider
v0.13.0 refreshes only selector keys already in state; declaring even matching
sparse maps during import causes an update. Review any future selector adoption
separately instead of calling it a no-op import. Unlisted selectors remain intact.
SMTP and administrator account alert recipients are managed directly in the Omada
UI (persisted in Omada's backed-up MongoDB), not this root. Provider notification
writes do not establish recipient configuration.

Other sites/networks, WLAN-group configuration, WAN configuration, AP names/radios
and switch configuration remain outside this ownership boundary.

## Provider upgrade scope

The [0.12.0 release](https://github.com/wncservices/terraform-provider-omada/releases/tag/v0.12.0)
fixes untagged-SSID creation and adds authenticator-app MFA login, access-point
configuration, controller settings and gateway-less VLAN creation. The
[0.13.0 release](https://github.com/wncservices/terraform-provider-omada/releases/tag/v0.13.0)
adds firmware schedules and rejects unsafe zero-tag port-profile updates. These
capabilities do not authorize new ownership, firmware updates or account changes;
this root still owns only the explicitly declared resources.

The IPTV and notification clients and resources in `0.13.0` are unchanged from
`0.11.10`; the
[IPTV writer](https://github.com/wncservices/terraform-provider-omada/blob/v0.13.0/internal/omada/iptv.go)
and [notification writer](https://github.com/wncservices/terraform-provider-omada/blob/v0.13.0/internal/omada/notification.go)
still have the boundaries above. The new
[controller-settings resource](https://github.com/wncservices/terraform-provider-omada/blob/v0.13.0/docs/resources/controller_settings.md)
explicitly excludes SMTP. Neither native SMTP ownership nor account-derived
recipient visibility is repaired by upgrading the provider. Require a fresh
whole-root zero-change plan for a maintenance upgrade; new resources need
separate adoption and write qualification.
