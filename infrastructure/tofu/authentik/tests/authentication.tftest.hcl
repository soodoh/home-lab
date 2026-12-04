# Every operation, including imports and cleanup, uses a mocked provider.
# Fixtures contain deliberately invalid, synthetic secret material only.
mock_provider "authentik" {
  # Authentik's provider/user IDs are numeric strings, unlike mock defaults.
  mock_resource "authentik_provider_proxy" {
    defaults = { id = "1000" }
  }
  mock_resource "authentik_provider_oauth2" {
    defaults = { id = "2000" }
  }
  mock_resource "authentik_provider_ldap" {
    defaults = { id = "3000" }
  }
  mock_resource "authentik_user" {
    defaults = { id = "6000" }
  }
}

run "authentication_and_onboarding_preserve_behavior" {
  command = apply

  variables {
    authentik_client_secrets = jsondecode(file("tests/fixtures/client-secrets.json"))
    authentik_signing_keys   = jsondecode(file("tests/fixtures/signing-keys.json"))
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-1"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-2"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-3"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.application_users["redacted-member-3"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-4"]
    values = { pk = 5004 }
  }

  override_resource {
    target = authentik_certificate_key_pair.signing["bookorbit-oidc"]
    values = { id = "synthetic-bookorbit-signer" }
  }

  override_resource {
    target = authentik_certificate_key_pair.signing["vaultwarden-oidc"]
    values = { id = "synthetic-vaultwarden-signer" }
  }

  assert {
    condition = (
      authentik_provider_oauth2.providers["bookorbit"].signing_key == authentik_certificate_key_pair.signing["bookorbit-oidc"].id &&
      authentik_provider_oauth2.providers["bookorbit"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["bookorbit"].sub_mode == "user_uuid" &&
      toset(authentik_provider_oauth2.providers["bookorbit"].grant_types) == toset(["authorization_code"]) &&
      length(authentik_provider_oauth2.providers["bookorbit"].allowed_redirect_uris) == 2 &&
      alltrue([for redirect in authentik_provider_oauth2.providers["bookorbit"].allowed_redirect_uris :
        redirect.matching_mode == "strict" && redirect.redirect_uri_type == "authorization"
      ]) &&
      toset([for redirect in authentik_provider_oauth2.providers["bookorbit"].allowed_redirect_uris : redirect.url]) == toset([
        "https://books.diloreto.com/oauth2-callback",
        "bookorbit://oauth2-callback",
      ]) &&
      tostring(authentik_application.applications["bookorbit"].protocol_provider) == authentik_provider_oauth2.providers["bookorbit"].id &&
      !authentik_application.applications["bookorbit"].meta_hide &&
      authentik_application.applications["bookorbit"].meta_launch_url == "https://books.diloreto.com/" &&
      length([for binding in values(local.application_policy_bindings) : binding if binding.application_slug == "bookorbit"]) == 1 &&
      authentik_policy_binding.application_access["d8de5f8e-3eed-410d-85f4-661d300731ad"].group == authentik_group.managed["book-users"].id &&
      toset(authentik_group.managed["book-users"].users) == toset([5003, 5004])
    )
    error_message = "BookOrbit must have its own signed OIDC client, only the exact web and native callbacks, and only the two Books Users."
  }

  assert {
    condition = (
      local.existing_groups["uchiyomi-users"].pk == "4106b8a4-8f89-474a-89c2-401fb860a409" &&
      tostring(authentik_application.applications["uchiyomi"].protocol_provider) == authentik_provider_oauth2.providers["uchiyomi"].id &&
      authentik_policy_binding.application_access["e46b4d46-4c10-4351-8a21-0f473c558813"].group == authentik_group.managed["uchiyomi-users"].id &&
      toset(authentik_group.managed["uchiyomi-users"].users) == toset([5000, 5001, 5003]) &&
      authentik_provider_oauth2.providers["uchiyomi"].include_claims_in_id_token &&
      authentik_provider_oauth2.providers["uchiyomi"].signing_key == authentik_certificate_key_pair.signing["uchiyomi-oidc"].id &&
      authentik_certificate_key_pair.signing["uchiyomi-oidc"].certificate_data == "${trimspace(file("${path.module}/uchiyomi-oidc.pem"))}\n" &&
      toset(authentik_provider_oauth2.providers["uchiyomi"].grant_types) == toset(["authorization_code"])
    )
    error_message = "Uchiyomi must use a signed authorization-code client gated to its existing three-member group."
  }

  assert {
    condition = (
      toset(keys(data.authentik_user.application_users)) == toset(["redacted-member-3"]) &&
      authentik_policy_binding.application_access["e9a17f74-73d4-4144-811a-81cdbfa3ba32"].user == 5003 &&
      authentik_policy_binding.application_access["e9a17f74-73d4-4144-811a-81cdbfa3ba32"].group == null &&
      authentik_policy_binding.application_access["e9a17f74-73d4-4144-811a-81cdbfa3ba32"].target == authentik_application.applications["uchiyomi-x"].uuid &&
      tostring(authentik_application.applications["uchiyomi-x"].protocol_provider) == authentik_provider_oauth2.providers["uchiyomi-x"].id &&
      authentik_provider_oauth2.providers["uchiyomi-x"].signing_key == authentik_certificate_key_pair.signing["uchiyomi-x-oidc"].id &&
      authentik_certificate_key_pair.signing["uchiyomi-x-oidc"].certificate_data == "${trimspace(file("${path.module}/uchiyomi-x-oidc.pem"))}\n"
    )
    error_message = "Uchiyomi X has its own signed provider and grants access to redacted-member-3 directly, without a group."
  }

  assert {
    condition = (
      authentik_policy_binding.application_access["b2764125-7664-4001-b951-a7018f33a795"].group == authentik_group.managed["app-operators"].id &&
      authentik_policy_binding.application_access["b2764125-7664-4001-b951-a7018f33a795"].target == authentik_application.applications["komodo"].uuid &&
      tostring(authentik_application.applications["komodo"].protocol_provider) == authentik_provider_oauth2.providers["komodo"].id &&
      authentik_provider_oauth2.providers["komodo"].signing_key == authentik_certificate_key_pair.signing["komodo-oidc"].id &&
      authentik_certificate_key_pair.signing["komodo-oidc"].certificate_data == "${trimspace(file("${path.module}/komodo-oidc.pem"))}\n" &&
      toset(authentik_provider_oauth2.providers["komodo"].grant_types) == toset(["authorization_code"])
    )
    error_message = "Komodo must use a signed authorization-code client gated to App Operators."
  }

  assert {
    condition = (
      authentik_provider_oauth2.providers["hermes"].signing_key == authentik_certificate_key_pair.signing["hermes-oidc"].id &&
      authentik_certificate_key_pair.signing["hermes-oidc"].certificate_data == "${trimspace(file("${path.module}/hermes-oidc.pem"))}\n" &&
      authentik_provider_oauth2.providers["hermes"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["hermes"].sub_mode == "user_uuid" &&
      authentik_provider_oauth2.providers["hermes"].include_claims_in_id_token &&
      toset(authentik_provider_oauth2.providers["hermes"].grant_types) == toset(["authorization_code", "refresh_token"]) &&
      contains(authentik_provider_oauth2.providers["hermes"].property_mappings, "cbbb63aa-2eac-45b6-a979-c5cde850a462") &&
      length(authentik_provider_oauth2.providers["hermes"].allowed_redirect_uris) == 1 &&
      authentik_provider_oauth2.providers["hermes"].allowed_redirect_uris[0].matching_mode == "strict" &&
      authentik_provider_oauth2.providers["hermes"].allowed_redirect_uris[0].redirect_uri_type == "authorization" &&
      authentik_provider_oauth2.providers["hermes"].allowed_redirect_uris[0].url == "https://hermes.diloreto.com/auth/callback" &&
      tostring(authentik_application.applications["hermes"].protocol_provider) == authentik_provider_oauth2.providers["hermes"].id &&
      !authentik_application.applications["hermes"].meta_hide &&
      authentik_application.applications["hermes"].meta_launch_url == "https://hermes.diloreto.com/" &&
      length([for binding in values(local.application_policy_bindings) : binding if binding.application_slug == "hermes"]) == 1 &&
      authentik_policy_binding.application_access["da4e5ce1-840b-46a2-b643-97c17ba1c9c5"].group == authentik_group.managed["hermes-users"].id &&
      toset(authentik_group.managed["hermes-users"].users) == toset([5003, 5004])
    )
    error_message = "Hermes must have its own signed OIDC client with refresh_token and offline_access for Hermex, exact web callback, and only redacted-member-3 and redacted-member-4."
  }

  assert {
    condition = (
      length(authentik_certificate_key_pair.signing) == 6 &&
      authentik_certificate_key_pair.signing["bookorbit-oidc"].id != authentik_certificate_key_pair.signing["vaultwarden-oidc"].id &&
      authentik_certificate_key_pair.signing["bookorbit-oidc"].certificate_data == "${trimspace(file("${path.module}/bookorbit-oidc.pem"))}\n" &&
      authentik_certificate_key_pair.signing["bookorbit-oidc"].key_data == "${trimspace(var.authentik_signing_keys.certificates["bookorbit-oidc"].private_key)}\n"
    )
    error_message = "Managed signers must remain separately owned and supplied from their encrypted authority."
  }

  assert {
    condition = (
      alltrue([for key, provider in authentik_provider_oauth2.providers :
        provider.client_secret == var.authentik_client_secrets.oauthProviders[key].client_secret
      ]) &&
      authentik_certificate_key_pair.certificates["jellyfin-ldap"].key_data == local.client_secrets.ldap.certificate_private_key &&
      authentik_user.service_accounts["jellyfin-ldap-bind"].password == local.client_secrets.ldap.bind_password &&
      authentik_rbac_permission_role.ldap_directory_search["jellyfin"].permission == local.desired.ldapSearchPermissions["jellyfin"].permission
    )
    error_message = "Evaluated resources must use the protected OAuth/LDAP authority and the reviewed directory permission."
  }

  assert {
    condition     = authentik_stage_identification.managed["default-authentication-identification"].webauthn_stage == authentik_stage_authenticator_validate.custom["passwordless-webauthn"].id
    error_message = "Identification must reference the owned passwordless validator."
  }

  assert {
    condition     = authentik_stage_identification.managed["default-authentication-identification"].passwordless_flow == authentik_flow.custom["passwordless-authentication"].uuid
    error_message = "Identification must preserve its existing passwordless flow selection."
  }

  assert {
    condition     = length(authentik_stage_authenticator_validate.custom["passwordless-webauthn"].configuration_stages) == 1 && toset(authentik_stage_authenticator_validate.custom["passwordless-webauthn"].configuration_stages) == toset([authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].id])
    error_message = "Passwordless configuration must reference the owned WebAuthn setup stage."
  }

  assert {
    condition     = authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].resident_key_requirement == "required" && authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].max_attempts == 3
    error_message = "Passkey enrollment must retain resident keys and its attempt limit."
  }

  assert {
    condition     = authentik_stage_authenticator_validate.custom["default-authentication-mfa-validation"].not_configured_action == "skip" && length(authentik_stage_authenticator_validate.custom["default-authentication-mfa-validation"].configuration_stages) == 0
    error_message = "Adoption must not introduce mandatory MFA enrollment."
  }

  assert {
    condition     = !authentik_group.managed["jellyfin"].is_superuser && length(authentik_group.managed["jellyfin"].users) == 5 && toset(authentik_group.managed["jellyfin"].users) == toset([for username in local.group_usernames_by_key["jellyfin"] : data.authentik_user.group_members[username].pk])
    error_message = "Group membership must resolve all declared independent users without elevation."
  }

  assert {
    condition = alltrue([for key, members in {
      "jellyfin"          = [5000, 5001, 5002, 5003, 5004]
      "karaoke-users"     = [5000, 5001, 5002, 5003, 5004]
      "book-users"        = [5003, 5004]
      "camera-viewers"    = [5003, 5004]
      "vaultwarden-users" = [5003, 5004]
      "app-operators"     = [5003]
    } : toset(authentik_group.managed[key].users) == toset(members)])
    error_message = "Application entitlements must grant the exact reviewed user sets, including negative membership cases."
  }

  assert {
    condition = alltrue([for group_key, binding_key in {
      "karaoke-users"     = "b3104c79-adca-4847-b398-aaa7130cf25a"
      "book-users"        = "d8de5f8e-3eed-410d-85f4-661d300731ad"
      "camera-viewers"    = "9fcefd65-0127-45d3-8d48-31e7e0804683"
      "vaultwarden-users" = "182dbb79-78ab-4144-9625-8b042e985eaa"
    } : authentik_policy_binding.application_access[binding_key].group == authentik_group.managed[group_key].id && authentik_policy_binding.application_access[binding_key].user == null && !authentik_policy_binding.application_access[binding_key].negate])
    error_message = "New application grants must depend on the managed groups, not direct-user exceptions."
  }

  assert {
    condition     = alltrue([for group in authentik_group.managed : !group.is_superuser && length(group.parents) == 0 && length(group.roles) == 0])
    error_message = "Access groups must never inherit administrator privileges or acquire management roles."
  }

  assert {
    condition     = alltrue([for key in ["01d9c9fd-76de-4dc9-a0bf-01601f45fd40", "0c1517fe-5ed3-4333-a266-6ae6cd055860", "1176cdca-c642-4ab2-8fbb-b6eac0c6747b", "1997e1fe-2984-44b9-9bfe-db909b7f3460", "22bba89f-b249-414e-930a-a134dc186e32", "2d15e29a-fcae-4d1d-92ce-5a91ec3cd729", "34040ade-1660-472a-b829-b5312fafea04", "393d7558-4e7b-4613-b760-14771a750c40", "3fd79f0a-54bc-4e79-8f2d-1199d52319b9", "51edd5fa-d699-4811-b67e-6d85356fc452", "55c6d390-dc40-49cf-b2a2-3a869a23b298", "7a201cfb-c8c5-422e-9804-9771e4827999", "a6a50029-e999-4bfa-8ece-737ed5ec8ebc", "b2764125-7664-4001-b951-a7018f33a795", "e1f79e5c-85e3-47f1-b94c-c49cb4442f05"] : authentik_policy_binding.application_access[key].group == authentik_group.managed["app-operators"].id])
    error_message = "Every reviewed operator application must use the redacted-member-3-only group without depending on Authentik administration."
  }

  assert {
    condition     = authentik_application.applications["dispatcharr"].protocol_provider == tonumber(authentik_provider_proxy.providers["dispatcharr"].id) && authentik_provider_proxy.providers["dispatcharr"].mode == "proxy" && authentik_provider_proxy.providers["dispatcharr"].external_host == "https://iptv.ts.diloreto.com" && authentik_provider_proxy.providers["dispatcharr"].internal_host == "http://dispatcharr:9191" && authentik_policy_binding.application_access["393d7558-4e7b-4613-b760-14771a750c40"].target == authentik_application.applications["dispatcharr"].uuid
    error_message = "Dispatcharr must be reachable only through its private tailnet operator-gated embedded Authentik proxy."
  }

  assert {
    condition     = authentik_application.applications["mousehole"].protocol_provider == tonumber(authentik_provider_proxy.providers["mousehole"].id) && authentik_provider_proxy.providers["mousehole"].mode == "proxy" && authentik_provider_proxy.providers["mousehole"].external_host == "https://mousehole.ts.diloreto.com" && authentik_provider_proxy.providers["mousehole"].internal_host == "http://gluetun:5010" && authentik_policy_binding.application_access["0c1517fe-5ed3-4333-a266-6ae6cd055860"].target == authentik_application.applications["mousehole"].uuid
    error_message = "Mousehole must be reachable only through its private tailnet operator-gated embedded Authentik proxy."
  }

  assert {
    condition = alltrue([
      for slug, cfg in {
        "prowlarr"    = { provider_key = "11", external_host = "https://prowlarr.ts.diloreto.com", internal_host = "http://gluetun:9696" }
        "qbittorrent" = { provider_key = "13", external_host = "https://qb.ts.diloreto.com", internal_host = "http://gluetun:8081" }
        "radarr"      = { provider_key = "19", external_host = "https://radarr.ts.diloreto.com", internal_host = "http://gluetun:7878" }
        "sonarr"      = { provider_key = "7", external_host = "https://sonarr.ts.diloreto.com", internal_host = "http://gluetun:8989" }
      } : authentik_application.applications[slug].protocol_provider == tonumber(authentik_provider_proxy.providers[cfg.provider_key].id) &&
      authentik_application.applications[slug].meta_launch_url == cfg.external_host &&
      authentik_provider_proxy.providers[cfg.provider_key].mode == "proxy" &&
      authentik_provider_proxy.providers[cfg.provider_key].external_host == cfg.external_host &&
      authentik_provider_proxy.providers[cfg.provider_key].internal_host == cfg.internal_host
    ])
    error_message = "Arr and downloader UIs must be reachable only through private tailnet embedded Authentik proxies."
  }

  assert {
    condition     = authentik_provider_proxy.providers["17"].internal_host == "http://seerr:5055"
    error_message = "Seerr must route to its dedicated container outside Gluetun."
  }

  assert {
    condition = alltrue([
      for key, binding in authentik_policy_binding.application_access :
      contains([for group in authentik_group.managed : group.id], binding.group) && binding.user == null
      if local.application_policy_bindings[key].application_slug != "uchiyomi-x"
    ])
    error_message = "Other human applications must retain their group-only access grants."
  }

  assert {
    condition     = !authentik_stage_invitation.managed["enrollment-invitation"].continue_flow_without_invitation && authentik_flow_stage_binding.custom["enrollment-invitation"].order == 1 && authentik_flow_stage_binding.custom["enrollment-login"].order == 100
    error_message = "Onboarding must start with a mandatory invitation and end with login."
  }

  assert {
    condition     = authentik_stage_user_write.managed["enrollment-write"].create_users_group == authentik_group.managed["jellyfin"].id && authentik_stage_user_write.managed["enrollment-write"].user_creation_mode == "always_create" && !authentik_stage_user_write.managed["enrollment-write"].create_users_as_inactive
    error_message = "Onboarding must create active users in the owned application group."
  }

  assert {
    condition     = alltrue([for stage in authentik_stage_prompt.managed : length(stage.validation_policies) == 0]) && authentik_policy_password.managed["password-change"].length_min == 8 && authentik_policy_password.managed["password-change"].check_zxcvbn
    error_message = "Adoption must preserve, not silently strengthen, existing password-policy attachment."
  }

  assert {
    condition     = jsondecode(authentik_system_settings.managed["default"].flags).core_default_app_access && authentik_brand.managed["default"].flow_authentication == data.authentik_flow.referenced["default-authentication-flow"].id
    error_message = "Effective system defaults and the brand's authentication selector must be preserved."
  }

  assert {
    condition = (
      authentik_provider_oauth2.providers["47"].access_token_validity == "minutes=15" &&
      authentik_provider_oauth2.providers["47"].refresh_token_validity == "days=30" &&
      authentik_provider_oauth2.providers["47"].refresh_token_threshold == "hours=1"
    )
    error_message = "Vaultwarden access tokens must outlast Bitwarden's five-minute refresh window without changing refresh-token policy."
  }

  assert {
    condition     = authentik_provider_oauth2.providers["47"].signing_key == authentik_certificate_key_pair.signing["vaultwarden-oidc"].id
    error_message = "Vaultwarden OIDC must use its dedicated OpenTofu-managed signing certificate."
  }

  assert {
    condition     = authentik_certificate_key_pair.signing["vaultwarden-oidc"].certificate_data == "${trimspace(file("${path.module}/vaultwarden-oidc.pem"))}\n" && authentik_certificate_key_pair.signing["vaultwarden-oidc"].key_data == "${trimspace(var.authentik_signing_keys.certificates["vaultwarden-oidc"].private_key)}\n"
    error_message = "PEM comparison must match the pinned reader's appended newline without rotating material."
  }
}

run "invalid_client_secrets_fail_preconditions" {
  command = plan

  variables {
    authentik_client_secrets = jsondecode(file("tests/fixtures/invalid-client-secrets.json"))
    authentik_signing_keys   = jsondecode(file("tests/fixtures/signing-keys.json"))
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-1"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-2"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-3"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-4"]
    values = { pk = 5004 }
  }

  expect_failures = [
    authentik_provider_oauth2.providers,
    authentik_certificate_key_pair.certificates,
    authentik_user.service_accounts,
    check.oauth_client_secrets,
  ]
}

run "invalid_signing_keys_fail_preconditions" {
  command = plan

  variables {
    authentik_client_secrets = jsondecode(file("tests/fixtures/client-secrets.json"))
    authentik_signing_keys   = jsondecode(file("tests/fixtures/invalid-signing-keys.json"))
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-1"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-2"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-3"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-4"]
    values = { pk = 5004 }
  }

  expect_failures = [
    authentik_certificate_key_pair.signing,
    check.signing_key_custody,
  ]
}

run "invalid_authentik_url_refused" {
  command = plan

  variables {
    authentik_url            = "https://other.example.invalid"
    authentik_client_secrets = jsondecode(file("tests/fixtures/client-secrets.json"))
    authentik_signing_keys   = jsondecode(file("tests/fixtures/signing-keys.json"))
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-1"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-2"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-3"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["redacted-member-4"]
    values = { pk = 5004 }
  }

  expect_failures = [
    var.authentik_url,
  ]
}
