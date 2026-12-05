mock_provider "tailscale" {}

variables {
  tailscale_owner_identity  = "test-owner@github"
  tailscale_owner_ssh_users = ["test-desktop", "test-laptop"]
  tailscale_servers = {
    docker_host = { name = "docker-host.example.ts.net", node_id = "nDockerTestCNTRL" }
    proxmox     = { name = "proxmox.example.ts.net", node_id = "nProxmoxTestCNTRL" }
  }
}

override_data {
  target = data.tailscale_device.servers["docker_host"]
  values = { node_id = "nDockerTestCNTRL" }
}

override_data {
  target = data.tailscale_device.servers["proxmox"]
  values = { node_id = "nProxmoxTestCNTRL" }
}

run "docker_host_receives_only_pve_api_not_ssh" {
  command = plan

  variables {
    tailscale_enable_management = true
  }

  assert {
    condition = length([
      for rule in jsondecode(tailscale_acl.policy[0].acl).ssh : rule
      if contains(rule.src, "tag:docker-host")
    ]) == 0
    error_message = "Docker host must not authorize any machine-originated SSH login."
  }

  assert {
    condition = length([
      for test in jsondecode(tailscale_acl.policy[0].acl).sshTests : test
      if test.src == "tag:docker-host" && test.dst == ["tag:proxmox"] &&
      toset(test.deny) == toset(["root", "ansible-deploy", "proxmox", "docker"])
    ]) == 1
    error_message = "Live policy validation must deny all SSH deployment identities from the Docker host."
  }

  assert {
    condition = length([
      for grant in jsondecode(tailscale_acl.policy[0].acl).grants : grant
      if grant.src == ["tag:docker-host"] && grant.dst == ["tag:proxmox"] &&
      toset(grant.ip) == toset(["tcp:8006"])
    ]) == 1
    error_message = "Docker host may reach only the Proxmox API port (TCP 8006)."
  }

  assert {
    condition = length([
      for test in jsondecode(tailscale_acl.policy[0].acl).tests : test
      if test.src == "tag:docker-host" && contains(try(test.accept, []), "tag:proxmox:8006") &&
      contains(try(test.deny, []), "tag:proxmox:22") && contains(try(test.deny, []), "tag:proxmox:8007")
    ]) == 1
    error_message = "The live network policy must admit only PVE API while denying SSH and unrelated ports."
  }
}
