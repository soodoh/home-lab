locals {
  tags = {
    docker_host = "tag:docker-host"
    proxmox     = "tag:proxmox"
    gha_agent   = "tag:gha-agent"
    tofu_apply  = "tag:tofu-apply"
  }
  owner_identity = var.tailscale_owner_identity
  wolf_security  = jsondecode(file("${path.module}/../../../services/data/wolf/security.json"))

  policy = {
    # The apply client carries tag:tofu-apply. A credential may set only tags
    # its own tags own, so this lets OpenTofu tag the servers and create or
    # change the agent identity. No device carries tag:tofu-apply, and it has
    # no grants.
    tagOwners = {
      (local.tags.tofu_apply)  = ["autogroup:admin"]
      (local.tags.docker_host) = ["autogroup:admin", local.tags.tofu_apply]
      (local.tags.proxmox)     = ["autogroup:admin", local.tags.tofu_apply]
      (local.tags.gha_agent)   = ["autogroup:admin", local.tags.tofu_apply]
    }

    grants = [
      {
        src = ["autogroup:owner", "autogroup:admin"]
        dst = [local.tags.docker_host]
        ip  = ["tcp:22", "tcp:443", "tcp:8043", "tcp:9443"]
      },
      {
        src = ["autogroup:owner"]
        dst = [local.tags.docker_host]
        ip = concat(
          [for port in local.wolf_security.tcp_ports : "tcp:${port}"],
          [for port in local.wolf_security.udp_ports : "udp:${port}"],
        )
      },
      {
        src = ["autogroup:owner"]
        dst = ["autogroup:self"]
        ip  = ["tcp:22"]
      },
      {
        src = ["autogroup:owner", "autogroup:admin"]
        dst = [local.tags.proxmox]
        ip  = ["tcp:22", "tcp:8006"]
      },
      {
        src = [local.tags.docker_host]
        dst = [local.tags.proxmox]
        ip  = ["tcp:8006"]
      },
      # Ephemeral GitHub Actions agents reach only Traefik's CLIProxyAPI-only port.
      {
        src = [local.tags.gha_agent]
        dst = [local.tags.docker_host]
        ip  = ["tcp:9443"]
      },
    ]

    ssh = [
      {
        action = "accept"
        src    = ["autogroup:owner"]
        dst    = [local.tags.docker_host]
        users  = ["docker"]
      },
      {
        action = "accept"
        src    = ["autogroup:owner", "autogroup:admin"]
        dst    = [local.tags.docker_host]
        users  = ["ansible-deploy"]
      },
      {
        action = "accept"
        src    = ["autogroup:owner"]
        dst    = ["autogroup:self"]
        users  = var.tailscale_owner_ssh_users
      },
      {
        action = "accept"
        src    = ["autogroup:owner"]
        dst    = [local.tags.proxmox]
        users  = ["proxmox"]
      },
      {
        action = "accept"
        src    = ["autogroup:owner", "autogroup:admin"]
        dst    = [local.tags.proxmox]
        users  = ["ansible-deploy"]
      },
    ]

    tests = [
      {
        src   = local.tags.docker_host
        proto = "tcp"
        accept = [
          "${local.tags.proxmox}:8006",
        ]
        deny = [
          "${local.tags.proxmox}:22",
          "${local.tags.proxmox}:8007",
        ]
      },
      {
        src   = local.owner_identity
        proto = "tcp"
        accept = concat([
          "${local.owner_identity}:22",
          "${local.tags.docker_host}:443",
          "${local.tags.docker_host}:8043",
          "${local.tags.docker_host}:9443",
        ], [for port in local.wolf_security.tcp_ports : "${local.tags.docker_host}:${port}"])
        deny = [
          "${local.tags.docker_host}:8443",
          "${local.tags.docker_host}:8444",
        ]
      },
      {
        src    = local.owner_identity
        proto  = "udp"
        accept = [for port in local.wolf_security.udp_ports : "${local.tags.docker_host}:${port}"]
        deny   = ["${local.tags.docker_host}:5353"]
      },
      {
        src   = local.tags.proxmox
        proto = "tcp"
        deny = concat(
          ["${local.tags.docker_host}:443"],
          [for port in local.wolf_security.tcp_ports : "${local.tags.docker_host}:${port}"],
        )
      },
      {
        src   = local.tags.proxmox
        proto = "udp"
        deny  = [for port in local.wolf_security.udp_ports : "${local.tags.docker_host}:${port}"]
      },
      {
        src    = local.tags.gha_agent
        proto  = "tcp"
        accept = ["${local.tags.docker_host}:9443"]
        deny = concat(
          [
            "${local.tags.docker_host}:22",
            "${local.tags.docker_host}:443",
            "${local.tags.docker_host}:8043",
            "${local.tags.docker_host}:8317",
            "${local.tags.docker_host}:8443",
            "${local.tags.docker_host}:8444",
            "${local.tags.proxmox}:22",
            "${local.tags.proxmox}:8006",
            "${local.tags.proxmox}:9443",
          ],
          [for port in local.wolf_security.tcp_ports : "${local.tags.docker_host}:${port}"],
        )
      },
      {
        src   = local.tags.gha_agent
        proto = "udp"
        deny  = [for port in local.wolf_security.udp_ports : "${local.tags.docker_host}:${port}"]
      },
    ]

    sshTests = [
      {
        src  = local.tags.docker_host
        dst  = [local.tags.proxmox]
        deny = ["ansible-deploy", "root", "proxmox", "docker"]
      },
      {
        src    = local.owner_identity
        dst    = [local.tags.docker_host]
        accept = ["docker", "ansible-deploy"]
        deny   = ["proxmox", "root"]
      },
      {
        src    = local.owner_identity
        dst    = [local.owner_identity]
        accept = var.tailscale_owner_ssh_users
        deny   = ["root"]
      },
      {
        src    = local.owner_identity
        dst    = [local.tags.proxmox]
        accept = ["proxmox", "ansible-deploy"]
        deny   = ["docker", "root"]
      },
      {
        src  = local.tags.gha_agent
        dst  = [local.tags.docker_host, local.tags.proxmox]
        deny = ["ansible-deploy", "root", "proxmox", "docker"]
      },
    ]
  }

  policy_json = jsonencode(local.policy)
}

resource "tailscale_acl" "policy" {
  count = var.tailscale_enable_management ? 1 : 0

  # Preserve the existing state marking; saved plans and state remain private.
  acl                        = nonsensitive(local.policy_json)
  overwrite_existing_content = false
  reset_acl_on_destroy       = false
}
