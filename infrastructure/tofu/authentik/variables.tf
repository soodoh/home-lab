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
