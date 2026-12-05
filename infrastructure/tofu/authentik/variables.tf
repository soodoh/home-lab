variable "authentik_client_secrets" {
  type        = any
  description = "Decrypted Authentik OAuth/LDAP client secrets passed in memory by Terragrunt sops_decrypt_file."
  default     = null
  sensitive   = true
}

variable "authentik_signing_keys" {
  type        = any
  description = "Decrypted Authentik signing certificate private keys passed in memory by Terragrunt sops_decrypt_file."
  default     = null
  sensitive   = true
}

variable "authentik_identities" {
  description = "Environment-specific human memberships and exact-user bindings from identities.sops.json."
  sensitive   = true
  nullable    = false
  type = object({
    membership_sets = map(list(string))
    direct_users    = map(string)
  })

  validation {
    condition = alltrue([
      for members in values(var.authentik_identities.membership_sets) :
      length(members) > 0 && length(members) == length(distinct(members)) &&
      alltrue([for name in members : trimspace(name) != ""])
      ]) && alltrue([
      for name in values(var.authentik_identities.direct_users) : trimspace(name) != ""
    ])
    error_message = "Membership sets must be nonempty and distinct, and usernames must not be blank."
  }
}

variable "authentik_url" {
  type    = string
  default = "https://auth.diloreto.com"

  validation {
    condition     = trimsuffix(var.authentik_url, "/") == "https://auth.diloreto.com"
    error_message = "authentik_url must be https://auth.diloreto.com."
  }
}

variable "authentik_token" {
  type      = string
  default   = "disabled-not-a-credential"
  sensitive = true
  ephemeral = true
}
