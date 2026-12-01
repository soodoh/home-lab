# Keep declarative adoption separate from resource configuration.
# OpenTofu mock-provider tests disable imports via enable_imports = false.
variable "enable_imports" {
  type        = bool
  default     = true
  description = "Enable declarative import blocks (disable only for offline mock-provider tofu test runs)."
}

import {
  for_each = var.enable_imports ? local.scope_mappings : {}
  to       = authentik_property_mapping_provider_scope.scope_mappings[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.existing_proxy_providers : {}
  to       = authentik_provider_proxy.providers[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.existing_oauth_providers : {}
  to       = authentik_provider_oauth2.providers[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.existing_applications : {}
  to       = authentik_application.applications[each.key]
  id       = each.key
}

import {
  for_each = var.enable_imports ? local.existing_application_policy_bindings : {}
  to       = authentik_policy_binding.application_access[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.existing_outposts : toset([])
  to       = authentik_outpost.outposts[each.value]
  id       = local.desired.outposts[each.value].pk
}

import {
  for_each = var.enable_imports ? local.existing_custom_flows : {}
  to       = authentik_flow.custom[each.key]
  id       = each.value.slug
}

import {
  for_each = var.enable_imports ? local.authenticator_validate_stages : {}
  to       = authentik_stage_authenticator_validate.custom[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.existing_flow_stage_bindings : {}
  to       = authentik_flow_stage_binding.custom[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.custom_blueprints : {}
  to       = authentik_blueprint.custom[each.key]
  id       = each.value.id
}

import {
  for_each = var.enable_imports ? local.existing_groups : {}
  to       = authentik_group.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.identification_stages : {}
  to       = authentik_stage_identification.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.webauthn_stages : {}
  to       = authentik_stage_authenticator_webauthn.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.invitation_stages : {}
  to       = authentik_stage_invitation.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.prompt_fields : {}
  to       = authentik_stage_prompt_field.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.prompt_stages : {}
  to       = authentik_stage_prompt.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.user_write_stages : {}
  to       = authentik_stage_user_write.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.user_login_stages : {}
  to       = authentik_stage_user_login.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.password_policies : {}
  to       = authentik_policy_password.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.brands : {}
  to       = authentik_brand.managed[each.key]
  id       = each.value.pk
}

import {
  for_each = var.enable_imports ? local.system_settings : {}
  to       = authentik_system_settings.managed[each.key]
  id       = "system_settings"
}

import {
  for_each = var.enable_imports ? local.existing_signing_certificates : {}
  to       = authentik_certificate_key_pair.signing[each.key]
  id       = each.value.pk
}
