# Every operation, including imports and cleanup, uses a mocked provider.
# Synthetic secret inputs are derived directly from desired.json keys so adding
# or retiring an OIDC application requires no static fixture churn.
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

variables {
  authentik_identities = {
    membership_sets = {
      uchiyomi  = ["test-media", "test-operator", "test-reader"]
      family    = ["test-operator", "test-media", "test-family", "test-partner", "test-reader"]
      personal  = ["test-operator", "test-partner"]
      operators = ["test-operator"]
    }
    direct_users = {
      openstudy  = "test-operator"
      uchiyomi-x = "test-operator"
    }
  }
  authentik_client_secrets = {
    schemaVersion = 2
    oauthProviders = {
      for key in keys(jsondecode(file("desired.json")).oauthProviders) :
      key => { client_secret = "synthetic-${key}-client-secret-not-valid" }
    }
    ldap = {
      bind_password           = "synthetic-offline-test-bind-password-not-a-live-credential"
      certificate_private_key = "-----BEGIN PRIVATE KEY-----\nsynthetic-offline-test-ldap-key-not-valid-PEM\n-----END PRIVATE KEY-----"
    }
  }
  authentik_signing_keys = {
    schemaVersion = 1
    certificates = {
      for key in keys(jsondecode(file("desired.json")).signingCertificates) :
      key => { private_key = "-----BEGIN PRIVATE KEY-----\nsynthetic-${key}-test-key-not-valid-PEM\n-----END PRIVATE KEY-----" }
    }
  }
}

run "authentication_and_onboarding_preserve_behavior" {
  command = apply

  override_data {
    target = data.authentik_user.group_members["test-reader"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["test-media"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["test-family"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["test-operator"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.application_users["uchiyomi-x"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.application_users["openstudy"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["test-partner"]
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

  # Structural OAuth2 invariants across every managed OIDC provider
  assert {
    condition = alltrue([
      for key, cfg in local.oauth_providers : (
        authentik_provider_oauth2.providers[key].client_secret == var.authentik_client_secrets.oauthProviders[key].client_secret &&
        alltrue([for r in authentik_provider_oauth2.providers[key].allowed_redirect_uris : r.matching_mode == "strict"]) &&
        (try(cfg.signing_certificate_ref, null) == null
          ? true
          : authentik_provider_oauth2.providers[key].signing_key == authentik_certificate_key_pair.signing[cfg.signing_certificate_ref].id
        )
      )
    ])
    error_message = "Every OAuth2 provider must bind its encrypted client_secret, use strict redirect matching, and reference its owned signing key."
  }

  # Structural application-to-provider wiring across OAuth2, proxy, and LDAP apps
  assert {
    condition = alltrue([
      for slug, app in local.applications : (
        app.provider_type == "oauth2"
        ? tostring(authentik_application.applications[slug].protocol_provider) == authentik_provider_oauth2.providers[tostring(app.provider_id)].id
        : app.provider_type == "proxy"
        ? authentik_application.applications[slug].protocol_provider == tonumber(authentik_provider_proxy.providers[tostring(app.provider_id)].id)
        : authentik_application.applications[slug].protocol_provider == tonumber(authentik_provider_ldap.providers[tostring(app.provider_id)].id)
      )
    ])
    error_message = "Every managed application must wire to its declared OAuth2, proxy, or LDAP provider."
  }

  # Structural signing-certificate custody invariant across all managed signers
  assert {
    condition = (
      length(authentik_certificate_key_pair.signing) == length(local.desired.signingCertificates) &&
      authentik_certificate_key_pair.signing["bookorbit-oidc"].id != authentik_certificate_key_pair.signing["vaultwarden-oidc"].id &&
      alltrue([
        for key, cert in local.desired.signingCertificates : (
          authentik_certificate_key_pair.signing[key].certificate_data == "${trimspace(file("${path.module}/${cert.certificate_file}"))}\n" &&
          authentik_certificate_key_pair.signing[key].key_data == "${trimspace(var.authentik_signing_keys.certificates[key].private_key)}\n"
        )
      ])
    )
    error_message = "Every managed signing key pair must match its committed PEM certificate and encrypted private key with trailing newline."
  }

  # Structural LDAP authority and directory permission invariant
  assert {
    condition = (
      authentik_certificate_key_pair.certificates["jellyfin-ldap"].key_data == local.client_secrets.ldap.certificate_private_key &&
      authentik_user.service_accounts["jellyfin-ldap-bind"].password == local.client_secrets.ldap.bind_password &&
      authentik_rbac_permission_role.ldap_directory_search["jellyfin"].permission == local.desired.ldapSearchPermissions["jellyfin"].permission
    )
    error_message = "Evaluated LDAP resources must use the protected authority and reviewed directory permission."
  }

  # Structural group and access-binding invariants across all managed groups
  assert {
    condition = alltrue([
      for key, group in authentik_group.managed : (
        !group.is_superuser &&
        length(group.parents) == 0 &&
        length(group.roles) == 0 &&
        toset(group.users) == toset([for username in local.group_usernames_by_key[key] : data.authentik_user.group_members[username].pk])
      )
    ])
    error_message = "Managed access groups must never elevate privileges and must resolve all declared member users."
  }

  assert {
    condition = alltrue([
      for key, binding in authentik_policy_binding.application_access : (
        contains([for group in authentik_group.managed : group.id], binding.group) &&
        binding.user == null &&
        !binding.negate
      )
      if !contains(["uchiyomi-x", "openstudy"], local.application_policy_bindings[key].application_slug)
    ])
    error_message = "Every human application except uchiyomi-x and openstudy must grant access solely through a non-negated managed group."
  }

  # Targeted exception: Uchiyomi X and OpenStudy grant direct-user access to one
  # designated person each, without a group
  assert {
    condition = (
      toset(keys(data.authentik_user.application_users)) == toset(["uchiyomi-x", "openstudy"]) &&
      alltrue([
        for slug in ["uchiyomi-x", "openstudy"] : (
          data.authentik_user.application_users[slug].username == "test-operator" &&
          length([for b in values(local.application_policy_bindings) : b if b.application_slug == slug]) == 1
        )
      ]) &&
      alltrue([
        for key, binding in authentik_policy_binding.application_access : (
          binding.user == 5003 &&
          binding.group == null &&
          !binding.negate &&
          binding.target == authentik_application.applications[local.application_policy_bindings[key].application_slug].uuid
        )
        if contains(["uchiyomi-x", "openstudy"], local.application_policy_bindings[key].application_slug)
      ])
    )
    error_message = "Uchiyomi X and OpenStudy must each grant access to their designated person directly, without a group."
  }

  # Targeted exception: BookOrbit exact web + native callbacks and strict two-member group
  assert {
    condition = (
      authentik_provider_oauth2.providers["bookorbit"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["bookorbit"].sub_mode == "user_uuid" &&
      toset(authentik_provider_oauth2.providers["bookorbit"].grant_types) == toset(["authorization_code"]) &&
      toset([for r in authentik_provider_oauth2.providers["bookorbit"].allowed_redirect_uris : r.url]) == toset([
        "https://books.diloreto.com/oauth2-callback",
        "bookorbit://oauth2-callback",
      ]) &&
      !authentik_application.applications["bookorbit"].meta_hide &&
      authentik_application.applications["bookorbit"].meta_launch_url == "https://books.diloreto.com/" &&
      toset(authentik_group.managed["book-users"].users) == toset([5003, 5004])
    )
    error_message = "BookOrbit must retain its exact web and native callbacks and two-member Books Users group."
  }

  # Targeted exception: Nextcloud OIDC strict callbacks, backchannel logout, and two-member Nextcloud Users group
  assert {
    condition = (
      authentik_provider_oauth2.providers["nextcloud"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["nextcloud"].sub_mode == "user_uuid" &&
      authentik_provider_oauth2.providers["nextcloud"].include_claims_in_id_token &&
      toset(authentik_provider_oauth2.providers["nextcloud"].grant_types) == toset(["authorization_code"]) &&
      authentik_provider_oauth2.providers["nextcloud"].logout_method == "backchannel" &&
      authentik_provider_oauth2.providers["nextcloud"].logout_uri == "https://nextcloud.diloreto.com/apps/user_oidc/backchannel-logout/authentik" &&
      toset([for r in authentik_provider_oauth2.providers["nextcloud"].allowed_redirect_uris : "${r.redirect_uri_type}:${r.url}"]) == toset([
        "authorization:https://nextcloud.diloreto.com/apps/user_oidc/code",
        "logout:https://nextcloud.diloreto.com",
      ]) &&
      !authentik_application.applications["nextcloud"].meta_hide &&
      authentik_application.applications["nextcloud"].meta_launch_url == "https://nextcloud.diloreto.com/" &&
      toset(authentik_group.managed["nextcloud-users"].users) == toset([5003, 5004])
    )
    error_message = "Nextcloud must keep strict authorization/logout URIs, backchannel logout, and the two personal members in Nextcloud Users."
  }

  # Targeted exception: OpenFit OIDC strict callback and App Operators-only App Operators binding
  assert {
    condition = (
      authentik_provider_oauth2.providers["openfit"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["openfit"].sub_mode == "user_uuid" &&
      authentik_provider_oauth2.providers["openfit"].include_claims_in_id_token &&
      toset(authentik_provider_oauth2.providers["openfit"].grant_types) == toset(["authorization_code"]) &&
      toset([for r in authentik_provider_oauth2.providers["openfit"].allowed_redirect_uris : "${r.redirect_uri_type}:${r.url}"]) == toset([
        "authorization:https://openfit.diloreto.com/api/auth/callback/authentik",
      ]) &&
      !authentik_application.applications["openfit"].meta_hide &&
      authentik_application.applications["openfit"].meta_launch_url == "https://openfit.diloreto.com" &&
      length([for b in values(local.application_policy_bindings) : b if b.application_slug == "openfit"]) == 1 &&
      alltrue([
        for key, binding in authentik_policy_binding.application_access : (
          binding.group == authentik_group.managed["app-operators"].id &&
          binding.user == null &&
          !binding.negate
        )
        if local.application_policy_bindings[key].application_slug == "openfit"
      ])
    )
    error_message = "OpenFit must use confidential authorization_code OIDC with exact Better Auth callback and App Operators-only App Operators access."
  }

  # Targeted exception: OpenStudy OIDC strict callback
  assert {
    condition = (
      authentik_provider_oauth2.providers["openstudy"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["openstudy"].sub_mode == "user_uuid" &&
      authentik_provider_oauth2.providers["openstudy"].include_claims_in_id_token &&
      toset(authentik_provider_oauth2.providers["openstudy"].grant_types) == toset(["authorization_code"]) &&
      toset([for r in authentik_provider_oauth2.providers["openstudy"].allowed_redirect_uris : "${r.redirect_uri_type}:${r.url}"]) == toset([
        "authorization:https://study.diloreto.com/api/auth/callback/oidc",
      ]) &&
      !authentik_application.applications["openstudy"].meta_hide &&
      authentik_application.applications["openstudy"].meta_launch_url == "https://study.diloreto.com"
    )
    error_message = "OpenStudy must use confidential authorization_code OIDC with its exact callback."
  }

  # Targeted exception: qui OIDC strict callback and App Operators-only binding
  assert {
    condition = (
      authentik_provider_oauth2.providers["qui"].client_type == "confidential" &&
      authentik_provider_oauth2.providers["qui"].sub_mode == "user_uuid" &&
      authentik_provider_oauth2.providers["qui"].include_claims_in_id_token &&
      toset(authentik_provider_oauth2.providers["qui"].grant_types) == toset(["authorization_code"]) &&
      toset([for r in authentik_provider_oauth2.providers["qui"].allowed_redirect_uris : "${r.redirect_uri_type}:${r.url}"]) == toset([
        "authorization:https://qui.ts.diloreto.com/api/auth/oidc/callback",
      ]) &&
      !authentik_application.applications["qui"].meta_hide &&
      authentik_application.applications["qui"].meta_launch_url == "https://qui.ts.diloreto.com" &&
      length([for b in values(local.application_policy_bindings) : b if b.application_slug == "qui"]) == 1 &&
      alltrue([
        for key, binding in authentik_policy_binding.application_access : (
          binding.group == authentik_group.managed["app-operators"].id &&
          binding.user == null &&
          !binding.negate
        )
        if local.application_policy_bindings[key].application_slug == "qui"
      ])
    )
    error_message = "qui must use confidential authorization_code OIDC with its exact callback and App Operators-only access."
  }

  # Targeted exception: Vaultwarden token validity outlasts Bitwarden's 5-minute refresh window
  assert {
    condition = (
      authentik_provider_oauth2.providers["vaultwarden"].access_token_validity == "minutes=15" &&
      authentik_provider_oauth2.providers["vaultwarden"].refresh_token_validity == "days=30" &&
      authentik_provider_oauth2.providers["vaultwarden"].refresh_token_threshold == "hours=1"
    )
    error_message = "Vaultwarden access tokens must outlast Bitwarden's five-minute refresh window without changing refresh-token policy."
  }

  # Targeted security check: key entitlement groups preserve exact negative membership
  assert {
    condition = alltrue([for key, members in {
      "jellyfin"          = [5000, 5001, 5002, 5003, 5004]
      "karaoke-users"     = [5000, 5001, 5002, 5003, 5004]
      "book-users"        = [5003, 5004]
      "nextcloud-users"   = [5003, 5004]
      "camera-viewers"    = [5003, 5004]
      "vaultwarden-users" = [5003, 5004]
      "app-operators"     = [5003]
    } : toset(authentik_group.managed[key].users) == toset(members)])
    error_message = "Application entitlements must grant the exact reviewed user sets, including negative membership cases."
  }

  # Targeted proxy isolation: Arr, downloader, and Mousehole UIs stay on tailnet-only Gluetun proxies; Seerr stays outside Gluetun
  assert {
    condition = (
      alltrue([
        for slug, cfg in {
          "mousehole"   = { provider_key = "mousehole", external_host = "https://mousehole.ts.diloreto.com", internal_host = "http://gluetun:5010" }
          "prowlarr"    = { provider_key = "prowlarr", external_host = "https://prowlarr.ts.diloreto.com", internal_host = "http://gluetun:9696" }
          "qbittorrent" = { provider_key = "qbittorrent", external_host = "https://qb.ts.diloreto.com", internal_host = "http://gluetun:8081" }
          "radarr"      = { provider_key = "radarr", external_host = "https://radarr.ts.diloreto.com", internal_host = "http://gluetun:7878" }
          "sonarr"      = { provider_key = "sonarr", external_host = "https://sonarr.ts.diloreto.com", internal_host = "http://gluetun:8989" }
        } : authentik_provider_proxy.providers[cfg.provider_key].mode == "proxy" &&
        authentik_provider_proxy.providers[cfg.provider_key].external_host == cfg.external_host &&
        authentik_provider_proxy.providers[cfg.provider_key].internal_host == cfg.internal_host
      ]) &&
      authentik_provider_proxy.providers["seerr"].internal_host == "http://seerr:5055"
    )
    error_message = "Arr, downloader, and Mousehole UIs must stay on tailnet Gluetun proxies while Seerr stays outside Gluetun."
  }

  # Authentication, passkey, onboarding, password-policy, and system-default invariants
  assert {
    condition = (
      authentik_stage_identification.managed["default-authentication-identification"].webauthn_stage == authentik_stage_authenticator_validate.custom["passwordless-webauthn"].id &&
      authentik_stage_identification.managed["default-authentication-identification"].passwordless_flow == authentik_flow.custom["passwordless-authentication"].uuid &&
      toset(authentik_stage_authenticator_validate.custom["passwordless-webauthn"].configuration_stages) == toset([authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].id]) &&
      authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].resident_key_requirement == "required" &&
      authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].max_attempts == 3 &&
      authentik_stage_authenticator_validate.custom["default-authentication-mfa-validation"].not_configured_action == "skip" &&
      length(authentik_stage_authenticator_validate.custom["default-authentication-mfa-validation"].configuration_stages) == 0
    )
    error_message = "Passwordless WebAuthn authentication and optional MFA behavior must be preserved."
  }

  assert {
    condition = (
      !authentik_stage_invitation.managed["enrollment-invitation"].continue_flow_without_invitation &&
      authentik_flow_stage_binding.custom["enrollment-invitation"].order == 1 &&
      authentik_flow_stage_binding.custom["enrollment-login"].order == 100 &&
      authentik_stage_user_write.managed["enrollment-write"].create_users_group == authentik_group.managed["jellyfin"].id &&
      authentik_stage_user_write.managed["enrollment-write"].user_creation_mode == "always_create" &&
      !authentik_stage_user_write.managed["enrollment-write"].create_users_as_inactive
    )
    error_message = "Onboarding must start with a mandatory invitation, create active Jellyfin users, and end with login."
  }

  assert {
    condition = (
      alltrue([for stage in authentik_stage_prompt.managed : length(stage.validation_policies) == 0]) &&
      authentik_policy_password.managed["password-change"].length_min == 8 &&
      authentik_policy_password.managed["password-change"].check_zxcvbn &&
      jsondecode(authentik_system_settings.managed["default"].flags).core_default_app_access &&
      authentik_brand.managed["default"].flow_authentication == data.authentik_flow.referenced["default-authentication-flow"].id
    )
    error_message = "Password policy attachment, system defaults, and brand authentication flow must be preserved."
  }
}

run "invalid_client_secrets_fail_preconditions" {
  command = plan

  variables {
    authentik_client_secrets = {
      schemaVersion = 2
      oauthProviders = merge(
        {
          for key in keys(jsondecode(file("desired.json")).oauthProviders) :
          key => { client_secret = "synthetic-${key}-client-secret-not-valid" }
        },
        {
          bookorbit = { client_secret = "REPLACE-DURING-BOOTSTRAP" }
        }
      )
      ldap = {
        bind_password           = "too-short"
        certificate_private_key = "not-a-pem-private-key"
      }
    }
  }

  override_data {
    target = data.authentik_user.group_members["test-reader"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["test-media"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["test-family"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["test-operator"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["test-partner"]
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
    authentik_signing_keys = {
      schemaVersion = 1
      certificates = merge(
        {
          for key in keys(jsondecode(file("desired.json")).signingCertificates) :
          key => { private_key = "-----BEGIN PRIVATE KEY-----\nsynthetic-${key}-test-key-not-valid-PEM\n-----END PRIVATE KEY-----" }
        },
        {
          bookorbit-oidc = { private_key = "not-a-pem-private-key" }
        }
      )
    }
  }

  override_data {
    target = data.authentik_user.group_members["test-reader"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["test-media"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["test-family"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["test-operator"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["test-partner"]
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
    authentik_url = "https://other.example.invalid"
  }

  override_data {
    target = data.authentik_user.group_members["test-reader"]
    values = { pk = 5000 }
  }

  override_data {
    target = data.authentik_user.group_members["test-media"]
    values = { pk = 5001 }
  }

  override_data {
    target = data.authentik_user.group_members["test-family"]
    values = { pk = 5002 }
  }

  override_data {
    target = data.authentik_user.group_members["test-operator"]
    values = { pk = 5003 }
  }

  override_data {
    target = data.authentik_user.group_members["test-partner"]
    values = { pk = 5004 }
  }

  expect_failures = [
    var.authentik_url,
  ]
}
