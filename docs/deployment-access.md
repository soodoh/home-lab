# Deployment access

## Manual controller path

Manual deployment reaches both managed hosts through Tailscale SSH. The production
inventory reads their MagicDNS names from `secrets/tailnet.sops.json` on the
controller using `SOPS_AGE_KEY_FILE`, pins the existing host-key aliases and
sends no OpenSSH identity. Gather the key before remote inventory use; do not
print resolved inventory. Tailscale policy maps authorized owner and administrator devices to
the local `ansible-deploy` account; the account has noninteractive root escalation for
Ansible.

The hosts do not accept a deployment public key through native OpenSSH. The
`tailscale_deploy_access` role preserves the local account and sudo policy and
verifies that native public-key, password, keyboard-interactive and root login
remain disabled, including in check mode. It does not manage authorized keys or
SSH daemon configuration. Keep independent console access available before
changing Tailscale, networking or host SSH policy.

The desired deployment network policy is limited to:

| Source | Destination | Ports |
| --- | --- | --- |
| Owner and administrator devices | Docker host | TCP 22, private ingress 443, direct Omada TLS 8043 and CLIProxyAPI 9443 |
| Owner and administrator devices | Proxmox host | TCP 22 and TCP 8006 |
| Docker host | Proxmox host | TCP 8006; SSH remains denied |
| GitHub Actions agents (ephemeral `tag:gha-agent`) | Docker host | TCP 9443, private Traefik's CLIProxyAPI-only entry point; everything else denied |

Snapshot control is a systemd socket-activated bounded JSON worker, not a login
or general network proxy. The listener pins the Proxmox Tailscale IPv4 and binds
to `tailscale0`; tailnet policy admits only the Docker-host tag. The separately
managed Proxmox firewall admits this port only from that peer's pinned Tailscale
IPv4 `/32`, not from the whole tailnet or LAN. The client uses
the pinned peer IP over WireGuard directly. No SSH account, key, password, SFTP,
forwarding or sudo authority is delegated. A restricted login shell would not by
itself constrain every SSH channel. Qualify the actual interface/peer denial and
worker/NFS lifecycle before relying on it; mocked manager/policy tests do not
establish live enforcement. Socket installation, scoped tailnet apply and
backup-runtime installation are separate approved steps.
See [snapshot lifecycle](operations.md#zfs-snapshot-authority-and-expiry).

Application credentials remain separate from network admission. The tracked Omada
interface uses the system-trusted private Traefik hostname from local controllers.
Adding an ingress requires fresh backup/ownership checks and separate host/policy
approval. The work Mac's system PAC is off; reported client access does not qualify
browser routing.

## Host-local scheduled deployment

The Docker host is both the scheduled executor and deployment destination. Komodo
Core and Periphery run there as the standalone stack in `komodo/compose.yml`;
`komodo/resources.toml` declares the `home-lab` stack and the
`morning-compose-deploy` procedure, which deploys public `main` daily at 06:00
Pacific. Komodo does not use Tailscale SSH, hold provider credentials or decrypt
SOPS: it reads the Ansible-rendered `production.env` and credential files through
read-only Periphery mounts. See [automatic updates](operations.md#automatic-compose-updates).

Before each deploy, Komodo's `pre_deploy` runs routine backup admission (the
installed `backup-admission routine` check), then Compose `pull` and `up` run under
the host lock (`with-host-lock --wait 300`). The 05:00 Borgmatic timer runs
independently; a backup never triggers a deploy and a manual backup is not a
deployment step. There is no missed-run alert.

Credential, secret-binding and host-configuration changes are not part of the
scheduled deploy: render them with `site.yml --tags compose -e mutation_confirmed=true`
from the same revision before Komodo deploys it.

## Native tailnet ownership

The [`tailscale` root](../infrastructure/tofu/tailscale/tailnet.tf) declares native
provider ownership of the complete DNS configuration, reviewed tailnet settings,
permanent server tag assignments and the
[GitHub Actions agent](security.md#github-actions-agent-boundary) federated
identity, in addition to the access policy.
[`tailnet.sops.json`](../secrets/tailnet.sops.json) pins server names and stable
node IDs and supplies the owner identity and local SSH usernames. Ansible and the
Proxmox provider reuse those server names. A same-name replacement is refused until
its identity is independently reviewed. Personal nodes are not managed by the
permanent-server resources.

MagicDNS stays enabled without global nameservers, extra search domains, split
DNS or overriding clients' local DNS. Do not add individual DNS resources alongside
`tailscale_dns_configuration`: they would introduce competing writers. The pinned
provider labels this unified DNS resource alpha; review its readback and plans
carefully. Public `*.ts.diloreto.com` records remain AWS-owned.

Tailnet settings retain device approval off, user approval on, 180-day key duration,
admin-only external-tailnet joining and the existing tailnet auto-update default
on. Ansible owns the two servers' local auto-update opt-out, installation, SSH
preferences and deployment accounts. Regional routing and posture identity
collection stay off. HTTPS and flow-logging settings are not declared until their
API reads and scopes are independently qualified. The desired ACL-management flag
prevents console policy edits and links to the Git policy source.

Before adoption, observe current identities, DNS and settings and review an
import-only saved plan against the remote backend. Keep bootstrap inputs and exact
import approvals in the private controller session, not Git. Adopt existing
settings before separately planning desired changes; the inspector refuses imports
combined with updates. Preserve independent console access and require fresh
observation, separate apply approval and a no-op plan afterward, as described in
[operations](operations.md#plan-and-apply-opentofu-resources).

The plan client needs `dns:read`, `feature_settings:read`, `devices:core:read`,
`federated_keys:read` and policy read scope. The separate apply client needs `dns`,
`feature_settings`, `devices:core`, `federated_keys` and policy authority for the
permanent servers, and the tag `tag:tofu-apply`. A credential may set only tags
its own tags own; `tag:tofu-apply` owns `tag:docker-host`, `tag:proxmox` and
`tag:gha-agent` and has no network access. Credentials and scope grants remain
independently owned; never revoke or alter them based merely on removal of an
unrelated deployment identity.

Removing a provider declaration must produce a reviewed destroy plan, not a
manual state deletion. Exact-plan deletion approval and independent consumer
review remain required. See [deletion review](operations.md#deletion-and-replacement).

CI validates the complete root and runs native mock-provider tests against the
production definitions and desired inputs. They cover DNS, settings, permanent
tags, identity replacement refusal, the agent grant and federated identity, and
the management gate. Live state changes still require a remote-backed plan.

## GitHub merge protection

`controller/github-compose-ruleset.json` preserves default-branch deletion
protection and requires a PR, an up-to-date successful Actions `validate` check,
resolved review threads and no force pushes. Zero mandatory human approvals permits
routine Compose, admitted tooling and non-major provider source automerge;
major/data changes and qBittorrent minor upgrades still require operator review.
The unchanged `validate` check name aggregates candidate-source and host-Python
compatibility lanes and refuses failed, cancelled or skipped lanes. See the
[dependency policy](operations.md#controller-dependency-updates).
Provider applies and controller installation remain independently approved.
Keep repository squash merge and auto-merge enabled.

This repository's GitHub Actions validates source only. It requires no deployment
environment, SOPS secret, OIDC deployment grant or Tailscale federation. Changes to host-local
controller code and dependencies remain manually installed after their own review,
even if their source pins automerge into main. The daily job still executes only
the installed implementation; no CI job refreshes it or applies provider changes.
