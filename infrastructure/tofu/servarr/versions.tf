terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    sonarr = {
      source  = "registry.terraform.io/devopsarr/sonarr"
      version = "3.6.0"
    }
    radarr = {
      source  = "registry.terraform.io/devopsarr/radarr"
      version = "2.6.0"
    }
    prowlarr = {
      source  = "registry.terraform.io/devopsarr/prowlarr"
      version = "3.2.2"
    }
    seerr = {
      source  = "registry.terraform.io/josh-archer/seerr"
      version = "2.4.10"
    }
    jellyfin = {
      source  = "registry.terraform.io/thephaseless/jellyfin"
      version = "0.9.0"
    }
  }

  backend "s3" {
    key          = "home-lab/servarr/tofu.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}
