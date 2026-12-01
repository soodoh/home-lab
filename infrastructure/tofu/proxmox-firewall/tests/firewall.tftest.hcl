mock_provider "proxmox" {}

variables {
  enable_imports                     = false
  proxmox_endpoint                   = "https://proxmox.example.invalid:8006/api2/json"
  proxmox_firewall_enable_management = true
}

run "cluster_firewall_enforces_default_deny_and_reviewed_rules" {
  command = plan

  assert {
    condition     = length(proxmox_virtual_environment_firewall_rules.cluster[0].rule) == 6
    error_message = "Cluster firewall must retain exactly the 6 reviewed inbound rules."
  }

  assert {
    condition = alltrue([
      for rule in proxmox_virtual_environment_firewall_rules.cluster[0].rule :
      rule.action == "ACCEPT" && rule.type == "in" && contains(["22", "2049", "8006", "41641"], rule.dport)
    ])
    error_message = "Cluster firewall rules must allow only reviewed SSH, NFS, PVE API, and Tailscale WireGuard ports."
  }

  assert {
    condition = (
      proxmox_virtual_environment_cluster_firewall.policy[0].enabled &&
      proxmox_virtual_environment_cluster_firewall.policy[0].input_policy == "DROP"
    )
    error_message = "Cluster firewall must preserve the enabled default-deny inbound boundary."
  }
}
