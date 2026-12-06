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
| Owner and administrator devices | Docker host | TCP 22, private ingress 443, and direct Omada TLS 8043 |
| Owner and administrator devices | Proxmox host | TCP 22 and TCP 8006 |
| Docker host | Proxmox host | TCP 8006; SSH remains denied |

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

Komodo owns Compose convergence on the Docker host. The `morning-compose-deploy`
procedure runs at 06:00 Pacific and invokes the same full `DeployStack` action
as the UI/CLI. The independent 05:00 Borgmatic timer does not trigger deployment;
manual backups do not trigger it either. The host-root dispatcher checks Backup
admission and active ownership under Host lock before invoking native Compose.
Routine convergence reuses the active render for the same source or a compatible
pinned image-only change, with a still-fresh local capture and Proton mirror.
Activation of a newly staged render requires strict admission. See [automatic updates](operations.md#automatic-compose-updates).

Komodo fetches the public `soodoh/home-lab` application source. GitHub branch
protection and source CI govern admission to `main`; the host guard checks local
fetched immutable objects and exact active or ready provenance, not a GitHub API
receipt. The scheduled path does not SSH to itself, need a GitHub deploy key,
receive provider credentials, or decrypt SOPS. An approved controller renders
and stages nonroutine revisions separately. Do not install a host age identity
for scheduled deployment. See [Komodo's trust boundary](security.md#automatic-compose-deployment-credentials)
and the [pre-rollout gate](operations.md#automatic-compose-updates) before
activating the schedule or using the guard for manual Deploy.

## Native tailnet ownership

The [`tailscale` root](../infrastructure/tofu/tailscale/tailnet.tf) declares native
provider ownership of the complete DNS configuration, reviewed tailnet settings
and permanent server tag assignments, in addition to the access policy.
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

The plan client needs `dns:read`, `feature_settings:read`, `devices:core:read` and
policy read scope. The separate apply client needs `dns`, `feature_settings`,
`devices:core` and policy authority for the permanent servers. Credentials and
scope grants remain independently owned; never revoke or alter them based merely
on removal of an unrelated deployment identity.

Removing a provider declaration must produce a reviewed destroy plan, not a
manual state deletion. Exact-plan deletion approval and independent consumer
review remain required. See [deletion review](operations.md#deletion-and-replacement).

CI validates the complete root and runs native mock-provider tests against the
production definitions and desired inputs. They cover DNS, settings, permanent
tags, identity replacement refusal and the management gate. Live state changes
still require a remote-backed plan.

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

GitHub Actions validates source only. It requires no deployment environment,
SOPS secret, OIDC deployment grant or Tailscale federation. Changes to the installed host guard and its dependencies require separate review
and installation, even if their source pins automerge into main. Neither Komodo
convergence nor CI updates the guard or applies provider changes.
