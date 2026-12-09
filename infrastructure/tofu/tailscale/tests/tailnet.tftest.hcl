mock_provider "tailscale" {}

variables {
  tailscale_owner_identity    = "test-owner@github"
  tailscale_owner_ssh_users   = ["test-desktop", "test-laptop"]
  tailscale_enable_management = true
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

run "magicdns_without_dns_takeover" {
  command = plan

  assert {
    condition = (
      tailscale_dns_configuration.tailnet[0].magic_dns &&
      !tailscale_dns_configuration.tailnet[0].override_local_dns &&
      length(tailscale_dns_configuration.tailnet[0].search_paths) == 0 &&
      try(length(tailscale_dns_configuration.tailnet[0].nameservers), 0) == 0 &&
      try(length(tailscale_dns_configuration.tailnet[0].split_dns), 0) == 0
    )
    error_message = "MagicDNS must stay enabled without taking over public or split DNS resolution."
  }
}

run "git_owned_policy_preserves_tailnet_preferences" {
  command = plan

  assert {
    condition = (
      tailscale_tailnet_settings.tailnet[0].acls_externally_managed_on &&
      tailscale_tailnet_settings.tailnet[0].acls_external_link == "https://github.com/soodoh/home-lab/blob/main/infrastructure/tofu/tailscale/main.tf"
    )
    error_message = "Policy editing must be external and link to its desired Git source."
  }

  assert {
    condition = (
      !tailscale_tailnet_settings.tailnet[0].devices_approval_on &&
      tailscale_tailnet_settings.tailnet[0].devices_auto_updates_on &&
      tailscale_tailnet_settings.tailnet[0].devices_key_duration_days == 180 &&
      tailscale_tailnet_settings.tailnet[0].users_approval_on &&
      tailscale_tailnet_settings.tailnet[0].users_role_allowed_to_join_external_tailnet == "admin" &&
      !tailscale_tailnet_settings.tailnet[0].regional_routing_on &&
      !tailscale_tailnet_settings.tailnet[0].posture_identity_collection_on
    )
    error_message = "External policy management must not change the reviewed tailnet approval, expiry, update, routing or posture settings."
  }
}

run "owner_self_ssh_uses_private_identities" {
  command = plan

  assert {
    condition = length([
      for rule in jsondecode(tailscale_acl.policy[0].acl).ssh : rule
      if rule.src == ["autogroup:owner"] && rule.dst == ["autogroup:self"] &&
      toset(rule.users) == toset(["test-desktop", "test-laptop"])
    ]) == 1
    error_message = "Only the configured local usernames may be used for owner self-SSH."
  }

  assert {
    condition = length([
      for test in jsondecode(tailscale_acl.policy[0].acl).sshTests : test
      if test.src == "test-owner@github" && test.dst == ["test-owner@github"] &&
      toset(try(test.accept, [])) == toset(["test-desktop", "test-laptop"]) && contains(test.deny, "root")
    ]) == 1
    error_message = "The upstream policy test must use the configured owner identity and deny root."
  }
}

run "only_reviewed_servers_receive_their_policy_tags" {
  command = plan

  assert {
    condition = (
      toset(keys(tailscale_device_tags.servers)) == toset(["docker_host", "proxmox"]) &&
      tailscale_device_tags.servers["docker_host"].device_id == "nDockerTestCNTRL" &&
      tailscale_device_tags.servers["proxmox"].device_id == "nProxmoxTestCNTRL" &&
      tailscale_device_tags.servers["docker_host"].tags == toset(["tag:docker-host"]) &&
      tailscale_device_tags.servers["proxmox"].tags == toset(["tag:proxmox"])
    )
    error_message = "Only the two pinned permanent server identities may receive their respective policy tags; CI and personal nodes are not managed."
  }
}

run "gha_agents_reach_only_the_ci_llm_port" {
  command = plan

  assert {
    condition = (
      jsondecode(tailscale_acl.policy[0].acl).tagOwners["tag:gha-agent"] == ["autogroup:admin", "tag:tofu-apply"] &&
      length([
        for grant in jsondecode(tailscale_acl.policy[0].acl).grants : grant
        if contains(grant.src, "tag:gha-agent")
        ]) == 1 && length([
        for grant in jsondecode(tailscale_acl.policy[0].acl).grants : grant
        if grant.src == ["tag:gha-agent"] && grant.dst == ["tag:docker-host"] && grant.ip == ["tcp:9443"]
      ]) == 1
    )
    error_message = "GitHub Actions agents may hold exactly one grant: the Docker host's CLIProxyAPI-only TCP 9443."
  }

  assert {
    condition = alltrue([
      for grant in jsondecode(tailscale_acl.policy[0].acl).grants :
      !contains(grant.dst, "tag:gha-agent") && !contains(grant.dst, "*")
    ])
    error_message = "No grant may reach GitHub Actions agent nodes."
  }

  assert {
    condition = length([
      for rule in jsondecode(tailscale_acl.policy[0].acl).ssh : rule
      if contains(rule.src, "tag:gha-agent")
    ]) == 0
    error_message = "GitHub Actions agents must not authorize any Tailscale SSH login."
  }

  assert {
    condition = length([
      for test in jsondecode(tailscale_acl.policy[0].acl).tests : test
      if test.src == "tag:gha-agent" && test.proto == "tcp" && test.accept == ["tag:docker-host:9443"] &&
      length(setsubtract(toset([
        "tag:docker-host:22", "tag:docker-host:443", "tag:docker-host:8043",
        "tag:docker-host:47984", "tag:docker-host:47989", "tag:docker-host:48010",
        "tag:proxmox:22", "tag:proxmox:8006",
      ]), toset(test.deny))) == 0
    ]) == 1
    error_message = "Live policy validation must admit TCP 9443 and refuse SSH, private ingress, Omada, Wolf and Proxmox for agents."
  }

  assert {
    condition = length([
      for test in jsondecode(tailscale_acl.policy[0].acl).tests : test
      if test.src == "tag:gha-agent" && test.proto == "udp" &&
      toset(test.deny) == toset(["tag:docker-host:47999", "tag:docker-host:48100", "tag:docker-host:48200"])
    ]) == 1
    error_message = "Live policy validation must refuse every Wolf UDP port for agents."
  }

  assert {
    condition = length([
      for test in jsondecode(tailscale_acl.policy[0].acl).sshTests : test
      if test.src == "tag:gha-agent" && toset(test.dst) == toset(["tag:docker-host", "tag:proxmox"]) &&
      toset(test.deny) == toset(["ansible-deploy", "root", "proxmox", "docker"])
    ]) == 1
    error_message = "Live policy validation must deny every SSH identity to agents."
  }
}

run "the_apply_client_tag_owns_tags_but_reaches_nothing" {
  command = plan

  assert {
    condition = (
      jsondecode(tailscale_acl.policy[0].acl).tagOwners["tag:tofu-apply"] == ["autogroup:admin"] &&
      alltrue([
        for tag in ["tag:docker-host", "tag:proxmox", "tag:gha-agent"] :
        jsondecode(tailscale_acl.policy[0].acl).tagOwners[tag] == ["autogroup:admin", "tag:tofu-apply"]
      ])
    )
    error_message = "Only admins own tag:tofu-apply, and it owns exactly the server and agent tags."
  }

  assert {
    condition = length([
      for grant in jsondecode(tailscale_acl.policy[0].acl).grants : grant
      if contains(grant.src, "tag:tofu-apply") || contains(grant.dst, "tag:tofu-apply")
      ]) == 0 && length([
      for rule in jsondecode(tailscale_acl.policy[0].acl).ssh : rule
      if contains(rule.src, "tag:tofu-apply") || contains(rule.dst, "tag:tofu-apply")
    ]) == 0
    error_message = "tag:tofu-apply is for the apply client only and must have no network or SSH access."
  }
}

run "gha_agent_credential_enrolls_only_tagged_nodes_from_agents_environments" {
  command = plan

  assert {
    condition = (
      length(tailscale_federated_identity.gha_agent) == 1 &&
      tailscale_federated_identity.gha_agent[0].issuer == "https://token.actions.githubusercontent.com" &&
      tailscale_federated_identity.gha_agent[0].subject == "repo:soodoh@18269267/*:environment:agents" &&
      tailscale_federated_identity.gha_agent[0].scopes == toset(["auth_keys"]) &&
      tailscale_federated_identity.gha_agent[0].tags == toset(["tag:gha-agent"])
    )
    error_message = "Only soodoh agents-environment jobs may mint auth keys, and only for tag:gha-agent."
  }
}

run "same_name_replacement_is_refused" {
  command = plan

  variables {
    tailscale_servers = {
      docker_host = { name = "docker-host.example.ts.net", node_id = "nDockerTestCNTRL" }
      proxmox     = { name = "proxmox.example.ts.net", node_id = "nPreviouslyEnrolledCNTRL" }
    }
  }

  expect_failures = [data.tailscale_device.servers["proxmox"]]
}

run "duplicate_server_identity_is_refused" {
  command = plan

  variables {
    tailscale_servers = {
      docker_host = { name = "docker-host.example.ts.net", node_id = "nDuplicateCNTRL" }
      proxmox     = { name = "proxmox.example.ts.net", node_id = "nDuplicateCNTRL" }
    }
  }

  expect_failures = [var.tailscale_servers]
}

run "invalid_key_duration_is_refused" {
  command = plan

  variables {
    tailscale_settings = merge(var.tailscale_settings, { devices_key_duration_days = 0 })
  }

  expect_failures = [var.tailscale_settings]
}

run "management_disabled_has_no_resources" {
  command = plan

  variables {
    tailscale_enable_management = false
  }

  assert {
    condition = (
      length(tailscale_acl.policy) == 0 &&
      length(tailscale_dns_configuration.tailnet) == 0 &&
      length(tailscale_tailnet_settings.tailnet) == 0 &&
      length(tailscale_device_tags.servers) == 0 &&
      length(data.tailscale_device.servers) == 0 &&
      length(tailscale_federated_identity.gha_agent) == 0
    )
    error_message = "The existing management gate must disable all provider ownership and server discovery."
  }
}
