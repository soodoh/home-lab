locals {
  desired = jsondecode(file("${path.module}/desired.json"))
  client_secrets = var.authentik_enable_management && var.authentik_client_secrets != null ? var.authentik_client_secrets : {
    schemaVersion  = 0
    oauthProviders = {}
    ldap = {
      bind_password           = ""
      certificate_private_key = ""
    }
  }

  applications                         = var.authentik_enable_management ? local.desired.applications : {}
  existing_applications                = { for key, value in local.applications : key => value if value.import_existing }
  application_policy_bindings          = var.authentik_enable_management ? local.desired.applicationPolicyBindings : {}
  existing_application_policy_bindings = { for key, value in local.application_policy_bindings : key => value if value.pk != null }
  authenticator_validate_stages        = var.authentik_enable_management ? local.desired.authenticatorValidateStages : {}
  certificates                         = var.authentik_enable_management ? local.desired.certificates : {}
  custom_blueprints                    = var.authentik_enable_management ? local.desired.customBlueprints : {}
  custom_flows                         = var.authentik_enable_management ? local.desired.customFlows : {}
  existing_custom_flows                = { for key, value in local.custom_flows : key => value if value.import_existing }
  flow_stage_bindings                  = var.authentik_enable_management ? local.desired.flowStageBindings : {}
  existing_flow_stage_bindings         = { for key, value in local.flow_stage_bindings : key => value if value.import_existing }
  ldap_providers                       = var.authentik_enable_management ? local.desired.ldapProviders : {}
  ldap_search_permissions              = var.authentik_enable_management ? local.desired.ldapSearchPermissions : {}
  oauth_providers                      = { for key, provider in local.desired.oauthProviders : key => provider if var.authentik_enable_management }
  existing_oauth_providers             = { for key, value in local.oauth_providers : key => value if value.pk != null }
  outposts                             = var.authentik_enable_management ? toset(keys(local.desired.outposts)) : toset([])
  existing_outposts = var.authentik_enable_management ? toset([
    for key, value in local.desired.outposts : key if value.import_existing
  ]) : toset([])
  proxy_providers              = var.authentik_enable_management ? local.desired.proxyProviders : {}
  existing_proxy_providers     = { for key, value in local.proxy_providers : key => value if value.import_existing }
  rbac_roles                   = var.authentik_enable_management ? local.desired.rbacRoles : {}
  scope_mappings               = var.authentik_enable_management ? local.desired.scopeMappings : {}
  service_accounts             = var.authentik_enable_management ? local.desired.serviceAccounts : {}
  service_application_bindings = var.authentik_enable_management ? local.desired.serviceApplicationBindings : {}
}

provider "authentik" {
  url      = var.authentik_url
  token    = var.authentik_token
  insecure = false
}

check "desired_inventory" {
  assert {
    condition = (
      local.desired.schemaVersion == 6 &&
      length(local.desired.applications) > 0 &&
      (!var.authentik_enable_management || length(local.desired.retainedOAuthProviders) == 0)
    )
    error_message = "The enabled Authentik inventory must use the reviewed schema with non-empty applications and no retained orphaned OAuth providers."
  }
}

check "application_access_coverage" {
  assert {
    condition = !var.authentik_enable_management || (
      toset(concat(
        [for binding in values(local.application_policy_bindings) : binding.application_slug],
        [for binding in values(local.service_application_bindings) : binding.application_slug]
      )) == toset(keys(local.applications)) &&
      toset([
        for application in values(local.applications) : tostring(application.provider_id)
        if application.provider_type == "proxy"
      ]) == toset(keys(local.proxy_providers)) &&
      toset([
        for application in values(local.applications) : tostring(application.provider_id)
        if application.provider_type == "oauth2"
      ]) == toset(keys(local.oauth_providers)) &&
      toset([
        for application in values(local.applications) : tostring(application.provider_id)
        if application.provider_type == "ldap"
      ]) == toset(keys(local.ldap_providers))
    )
    error_message = "Every managed application must have an access binding, and every managed provider must be referenced by an application."
  }
}

check "desired_import_boundaries" {
  assert {
    condition = (
      alltrue([
        for application in values(local.desired.applications) :
        application.import_existing == (application.uuid != null)
      ]) &&
      alltrue([
        for provider in values(local.desired.proxyProviders) :
        provider.import_existing == (provider.pk != null)
      ]) &&
      alltrue([
        for outpost in values(local.desired.outposts) :
        outpost.import_existing == (outpost.pk != null)
      ])
    )
    error_message = "Only observed Authentik applications, proxy providers, and outposts with live IDs may be imported."
  }
}

check "provider_ownership" {
  assert {
    condition = !var.authentik_enable_management || alltrue([
      for application in values(local.applications) :
      application.provider_type == "proxy" ?
      contains(keys(local.proxy_providers), tostring(application.provider_id)) :
      application.provider_type == "oauth2" ?
      contains(keys(local.oauth_providers), tostring(application.provider_id)) :
      application.provider_type == "ldap" &&
      contains(keys(local.ldap_providers), tostring(application.provider_id))
    ])
    error_message = "Every managed application must reference a managed proxy, OAuth2, or LDAP provider."
  }
}

check "outpost_provider_ownership" {
  assert {
    condition = !var.authentik_enable_management || (
      alltrue([
        for outpost in values(local.desired.outposts) :
        outpost.type == "ldap" ? alltrue([
          for provider_ref in outpost.provider_refs :
          contains(keys(local.ldap_providers), provider_ref)
          ]) : alltrue([
          for provider_ref in outpost.provider_refs :
          contains(keys(local.proxy_providers), provider_ref)
        ])
      ]) &&
      toset(flatten([
        for outpost in values(local.desired.outposts) :
        outpost.type == "proxy" ? outpost.provider_refs : []
      ])) == toset(keys(local.proxy_providers))
    )
    error_message = "Managed outposts must reference managed providers, and proxy outposts must cover every proxy provider."
  }
}

check "oauth_signing_ownership" {
  assert {
    condition = alltrue([
      for provider in values(local.desired.oauthProviders) :
      try(provider.signing_certificate_ref, null) == null ? true :
      provider.signing_key == null && contains(keys(local.desired.signingCertificates), provider.signing_certificate_ref)
    ])
    error_message = "A managed signing reference must name an owned certificate, without a fabricated or competing signing-key ID."
  }
}

check "oauth_client_secrets" {
  assert {
    condition = !var.authentik_enable_management || (
      try(local.client_secrets.schemaVersion, null) == 2 &&
      try(toset(keys(local.client_secrets.oauthProviders)), toset([])) == toset(keys(local.oauth_providers)) &&
      alltrue([
        for provider in values(try(local.client_secrets.oauthProviders, {})) :
        trimspace(try(provider.client_secret, "")) != "" && trimspace(try(provider.client_secret, "")) != "REPLACE-DURING-BOOTSTRAP"
      ]) &&
      length(trimspace(try(local.client_secrets.ldap.bind_password, ""))) >= 48 &&
      can(regex("^-----BEGIN (RSA |EC )?PRIVATE KEY-----", try(local.client_secrets.ldap.certificate_private_key, "")))
    )
    error_message = "The decrypted SOPS input must contain one non-placeholder client_secret for every OAuth2 provider, a >=48-character LDAP bind_password, and a PEM LDAP private key."
  }
}

data "authentik_stage" "default_authentication_login" {
  count = var.authentik_enable_management ? 1 : 0
  name  = "default-authentication-login"
}

data "authentik_stage" "default_authentication_password" {
  count = var.authentik_enable_management ? 1 : 0
  name  = "default-authentication-password"
}

data "authentik_flow" "default_provider_invalidation" {
  count = var.authentik_enable_management ? 1 : 0
  slug  = "default-provider-invalidation-flow"
}

resource "authentik_property_mapping_provider_scope" "scope_mappings" {
  for_each = local.scope_mappings

  name        = each.value.name
  scope_name  = each.value.scope_name
  description = each.value.description
  expression  = each.value.expression
}

resource "authentik_provider_proxy" "providers" {
  for_each = local.proxy_providers

  name                          = each.value.name
  authentication_flow           = each.value.authentication_flow
  authorization_flow            = each.value.authorization_flow
  invalidation_flow             = each.value.invalidation_flow
  internal_host                 = each.value.internal_host
  external_host                 = each.value.external_host
  internal_host_ssl_validation  = each.value.internal_host_ssl_validation
  skip_path_regex               = each.value.skip_path_regex
  basic_auth_enabled            = each.value.basic_auth_enabled
  basic_auth_username_attribute = each.value.basic_auth_user_attribute
  basic_auth_password_attribute = each.value.basic_auth_password_attribute
  intercept_header_auth         = each.value.intercept_header_auth
  mode                          = each.value.mode
  cookie_domain                 = each.value.cookie_domain
  access_token_validity         = each.value.access_token_validity
  refresh_token_validity        = each.value.refresh_token_validity
  jwt_federation_sources        = each.value.jwt_federation_sources
  jwt_federation_providers      = each.value.jwt_federation_providers

  lifecycle {
    precondition {
      condition = contains(
        [
          for application in values(local.applications) : tostring(application.provider_id)
          if application.provider_type == "proxy"
        ],
        each.key
      )
      error_message = "Every managed proxy provider must be referenced by a managed application."
    }
  }
}

resource "authentik_provider_oauth2" "providers" {
  for_each = local.oauth_providers

  name                       = each.value.name
  authentication_flow        = each.value.authentication_flow
  authorization_flow         = each.value.authorization_flow
  invalidation_flow          = each.value.invalidation_flow
  client_id                  = each.value.client_id
  client_secret              = try(local.client_secrets.oauthProviders[each.key].client_secret, "")
  client_type                = each.value.client_type
  allowed_redirect_uris      = each.value.allowed_redirect_uris
  access_code_validity       = each.value.access_code_validity
  access_token_validity      = each.value.access_token_validity
  refresh_token_validity     = each.value.refresh_token_validity
  refresh_token_threshold    = each.value.refresh_token_threshold
  include_claims_in_id_token = each.value.include_claims_in_id_token
  issuer_mode                = each.value.issuer_mode
  sub_mode                   = each.value.sub_mode
  property_mappings = [
    for mapping in each.value.property_mappings :
    mapping == local.desired.scopeMappings["vaultwarden-email"].pk ?
    authentik_property_mapping_provider_scope.scope_mappings["vaultwarden-email"].id : mapping
  ]
  signing_key = (
    try(each.value.signing_certificate_ref, null) != null ?
    authentik_certificate_key_pair.signing[each.value.signing_certificate_ref].id :
    each.value.signing_key
  )
  encryption_key           = each.value.encryption_key
  grant_types              = each.value.grant_types
  logout_method            = each.value.logout_method
  logout_uri               = each.value.logout_uri
  jwt_federation_sources   = each.value.jwt_federation_sources
  jwt_federation_providers = each.value.jwt_federation_providers

  # The plan identity must have change_oauth2provider permission to read the
  # current secret; the preparation step refuses a masked read. Unlike the
  # previous ignore_changes rule, a changed SOPS value can now plan rotation.
  lifecycle {
    precondition {
      condition = (
        try(local.client_secrets.schemaVersion, null) == 2 &&
        trimspace(try(local.client_secrets.oauthProviders[each.key].client_secret, "")) != "" &&
        trimspace(try(local.client_secrets.oauthProviders[each.key].client_secret, "")) != "REPLACE-DURING-BOOTSTRAP"
      )
      error_message = "Every OAuth2 provider requires a non-placeholder client_secret from schemaVersion 2 client-secrets input."
    }
    precondition {
      condition = contains(
        [
          for application in values(local.applications) : tostring(application.provider_id)
          if application.provider_type == "oauth2"
        ],
        each.key
      )
      error_message = "Every managed OAuth2 provider must be referenced by a managed application."
    }
  }
}

resource "authentik_certificate_key_pair" "certificates" {
  for_each = local.certificates

  name             = each.value.name
  certificate_data = file("${path.module}/${each.value.certificate_file}")
  key_data         = try(local.client_secrets.ldap.certificate_private_key, "")

  lifecycle {
    precondition {
      condition = (
        try(local.client_secrets.schemaVersion, null) == 2 &&
        can(regex("^-----BEGIN (RSA |EC )?PRIVATE KEY-----", try(local.client_secrets.ldap.certificate_private_key, "")))
      )
      error_message = "LDAP certificate requires a PEM private key from schemaVersion 2 client-secrets input."
    }
  }
}

resource "authentik_provider_ldap" "providers" {
  for_each = local.ldap_providers

  name             = each.value.name
  base_dn          = each.value.base_dn
  bind_flow        = authentik_flow.custom[each.value.bind_flow_ref].uuid
  unbind_flow      = data.authentik_flow.default_provider_invalidation[0].id
  bind_mode        = each.value.bind_mode
  search_mode      = each.value.search_mode
  certificate      = authentik_certificate_key_pair.certificates[each.value.certificate_ref].id
  tls_server_name  = each.value.tls_server_name
  mfa_support      = each.value.mfa_support
  uid_start_number = each.value.uid_start_number
  gid_start_number = each.value.gid_start_number

  lifecycle {
    precondition {
      condition = contains(
        [
          for application in values(local.applications) : tostring(application.provider_id)
          if application.provider_type == "ldap"
        ],
        each.key
      )
      error_message = "Every managed LDAP provider must be referenced by a managed application."
    }
  }
}

resource "authentik_application" "applications" {
  for_each = local.applications

  name  = each.value.name
  slug  = each.value.slug
  group = each.value.group
  protocol_provider = (
    each.value.provider_type == "proxy" ?
    authentik_provider_proxy.providers[tostring(each.value.provider_id)].id :
    each.value.provider_type == "oauth2" ?
    authentik_provider_oauth2.providers[tostring(each.value.provider_id)].id :
    authentik_provider_ldap.providers[tostring(each.value.provider_id)].id
  )
  backchannel_providers = each.value.backchannel_provider_ids
  meta_launch_url       = each.value.meta_launch_url
  meta_icon             = each.value.meta_icon
  meta_description      = each.value.meta_description
  meta_publisher        = each.value.meta_publisher
  policy_engine_mode    = each.value.policy_engine_mode
  open_in_new_tab       = each.value.open_in_new_tab
  meta_hide             = each.value.meta_hide

  lifecycle {
    precondition {
      condition = contains(
        concat(
          [for binding in values(local.application_policy_bindings) : binding.application_slug],
          [for binding in values(local.service_application_bindings) : binding.application_slug]
        ),
        each.key
      )
      error_message = "Every managed application must have at least one policy or service access binding."
    }
  }
}

data "authentik_user" "application_users" {
  for_each = toset(compact([for binding in values(local.application_policy_bindings) : try(binding.user_ref, null)]))
  username = each.key
}

resource "authentik_policy_binding" "application_access" {
  for_each = local.application_policy_bindings

  target         = authentik_application.applications[each.value.application_slug].uuid
  policy         = each.value.policy
  group          = try(each.value.group_ref, null) != null ? authentik_group.managed[each.value.group_ref].id : try(local.group_ids_by_pk[each.value.group], each.value.group)
  user           = try(each.value.user_ref, null) != null ? data.authentik_user.application_users[each.value.user_ref].pk : each.value.user
  order          = each.value.order
  enabled        = each.value.enabled
  negate         = each.value.negate
  failure_result = each.value.failure_result
  timeout        = each.value.timeout

  lifecycle {
    precondition {
      condition = try(each.value.group_ref, null) == null ? true : (
        each.value.group == null && each.value.policy == null && each.value.user == null &&
        try(each.value.user_ref, null) == null && contains(keys(local.groups), each.value.group_ref)
      )
      error_message = "A symbolic group binding must target exactly one managed group."
    }
    precondition {
      condition = try(each.value.user_ref, null) == null ? true : (
        each.value.group == null && each.value.policy == null && each.value.user == null &&
        try(each.value.group_ref, null) == null
      )
      error_message = "An exact-user binding must not grant access through a group or policy."
    }
  }
}

resource "authentik_rbac_role" "roles" {
  for_each = local.rbac_roles

  name = each.value.name
}

resource "authentik_user" "service_accounts" {
  for_each = local.service_accounts

  username  = each.value.username
  name      = each.value.name
  path      = each.value.path
  type      = each.value.type
  is_active = each.value.is_active
  roles     = [for role_ref in each.value.role_refs : authentik_rbac_role.roles[role_ref].id]
  password = (
    each.value.password_ref == "ldap-bind" ?
    try(local.client_secrets.ldap.bind_password, "") : null
  )

  lifecycle {
    precondition {
      condition = each.value.password_ref != "ldap-bind" || (
        try(local.client_secrets.schemaVersion, null) == 2 &&
        length(trimspace(try(local.client_secrets.ldap.bind_password, ""))) >= 48
      )
      error_message = "LDAP bind service account requires a bind_password of at least 48 characters from schemaVersion 2 client-secrets input."
    }
  }
}

resource "authentik_rbac_permission_role" "ldap_directory_search" {
  for_each = local.ldap_search_permissions

  # The pinned provider cannot assign an object permission to the LDAP
  # provider's numeric primary key on Authentik 2026.8. This global permission
  # is held only by the dedicated bind role; Jellyfin is the only LDAP provider.
  role       = authentik_rbac_role.roles[each.value.role_ref].id
  permission = each.value.permission
}

resource "authentik_policy_binding" "service_application_access" {
  for_each = local.service_application_bindings

  target         = authentik_application.applications[each.value.application_slug].uuid
  user           = authentik_user.service_accounts[each.value.user_ref].id
  order          = each.value.order
  enabled        = each.value.enabled
  negate         = each.value.negate
  failure_result = each.value.failure_result
  timeout        = each.value.timeout
}

resource "authentik_outpost" "outposts" {
  for_each = local.outposts

  name = local.desired.outposts[each.key].name
  type = local.desired.outposts[each.key].type
  protocol_providers = local.desired.outposts[each.key].type == "ldap" ? [
    for provider_ref in local.desired.outposts[each.key].provider_refs : authentik_provider_ldap.providers[provider_ref].id
    ] : [
    for provider_ref in local.desired.outposts[each.key].provider_refs : authentik_provider_proxy.providers[provider_ref].id
  ]
  config = jsonencode(local.desired.outposts[each.key].config)
}

resource "authentik_flow" "custom" {
  for_each = local.custom_flows

  name               = each.value.name
  title              = each.value.title
  slug               = each.value.slug
  designation        = each.value.designation
  authentication     = each.value.authentication
  background         = each.value.background
  compatibility_mode = each.value.compatibility_mode
  denied_action      = each.value.denied_action
  layout             = each.value.layout
  policy_engine_mode = each.value.policy_engine_mode
}

resource "authentik_stage_authenticator_validate" "custom" {
  for_each = local.authenticator_validate_stages

  name                  = each.value.name
  not_configured_action = each.value.not_configured_action
  configuration_stages = [
    for stage in each.value.configuration_stages :
    stage == local.desired.webauthnStages["default-authenticator-webauthn-setup"].pk ?
    authentik_stage_authenticator_webauthn.managed["default-authenticator-webauthn-setup"].id : stage
  ]
  device_classes                = each.value.device_classes
  email_otp_throttling_factor   = each.value.email_otp_throttling_factor
  last_auth_threshold           = each.value.last_auth_threshold
  sms_otp_throttling_factor     = each.value.sms_otp_throttling_factor
  static_otp_throttling_factor  = each.value.static_otp_throttling_factor
  totp_otp_throttling_factor    = each.value.totp_otp_throttling_factor
  webauthn_allowed_device_types = each.value.webauthn_allowed_device_types
  webauthn_hints                = each.value.webauthn_hints
  webauthn_user_verification    = each.value.webauthn_user_verification
}

resource "authentik_flow_stage_binding" "custom" {
  for_each = local.flow_stage_bindings

  target                  = authentik_flow.custom[each.value.flow_ref].uuid
  stage                   = local.managed_stage_ids[each.value.stage_ref]
  order                   = each.value.order
  evaluate_on_plan        = each.value.evaluate_on_plan
  invalid_response_action = each.value.invalid_response_action
  policy_engine_mode      = each.value.policy_engine_mode
  re_evaluate_policies    = each.value.re_evaluate_policies
}

# Use database-backed blueprints only for custom configuration that has no
# typed provider resource. A blueprint must never overlap the resources above.
resource "authentik_blueprint" "custom" {
  for_each = local.custom_blueprints

  name    = each.value.name
  content = file("${path.module}/${each.value.content_file}")
  context = jsonencode(each.value.context)
  enabled = each.value.enabled
}

output "jellyfin_ldap_bind_password" {
  description = "Generated Authentik app password used only by Jellyfin for LDAP directory searches."
  value       = var.authentik_enable_management ? try(local.client_secrets.ldap.bind_password, null) : null
  sensitive   = true
}

output "jellyfin_ldap_outpost_id" {
  description = "Authentik LDAP outpost identifier used to retrieve its deployment token without exposing it in plans."
  value       = var.authentik_enable_management ? authentik_outpost.outposts["jellyfin-ldap"].id : null
}
