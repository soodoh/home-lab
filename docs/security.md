# Security boundary

## Protected output

[Proxmox access ownership](proxmox-ownership.md#independent-access-ownership) is
separate from normal provider automation: owner-only state grants and ephemeral
owner provider credentials are required to manage the existing roles/token ACLs.
The desired normal automation grants exclude direct access-management authority:
`Sys.Modify` is scoped to `/nodes/proxmox`, not `/` or `/access`. Global cluster
options remain owner-only; cluster-firewall mutations also require independent
owner Proxmox apply credentials. The plan-token storage-read exception grants
`Datastore.Allocate` only at the three existing storage IDs: PVE requires it for
configuration reads and snippet visibility, but it also permits volume/snippet
deletion. Treat the plan credential as mutating, not read-only. Changes require
independent owner risk approval;
declarations and observation do not themselves authorize a grant change.
Native snippet uploads retain Tailscale SSH without deployment keys; pre-pin the
provider's exact
node FQDN because it accepts unknown host keys.

Never print or commit:

- decrypted SOPS values or resolved Compose configuration;
- OpenTofu state, plan JSON or saved plans;
- provider tokens, recovery credentials or bundle plaintext;
- private application paths, filenames or user content from recovery output.

Use `no_log: true`, private temporary directories and bounded summaries. Remove
private temporary output when the current run ends.

## Secrets

`secrets/production.sops.yaml` is the structured encrypted application source. The repo's production
Nextcloud sender local part is encrypted there. Separate encrypted inventories
for LiveSync, Omada, tailnet, Authentik and the Wolf backup profile keep personal values
out of current source. Omada inventory and the Tailscale ACL preserve their
existing provider sensitivity markings so an encryption-only refactor does not
trigger live resource writes. Treat all plans, state, backups and resolved
service configuration as private regardless of OpenTofu redaction. CI uses
synthetic identities and has no production age key.
Omada SMTP settings and administrator account alert recipients are configured
directly in the Omada controller UI and persisted in Omada's backed-up MongoDB.
Authentik OAuth client secrets are instead authoritative in
`infrastructure/tofu/authentik/client-secrets.sops.json`. Site convergence reads
that source on the controller to render Home Assistant's protected `!secret`
entry and Vaultwarden's protected client-secret file.
Only the public Vaultwarden client ID
is added to Compose's interpolation environment, from Authentik's reviewed `desired.json`.
Dedicated OIDC RSA signing keys (BookOrbit, Uchiyomi, Uchiyomi X and Vaultwarden)
have separate authority in `infrastructure/tofu/authentik/signing-keys.sops.json`.
Public certificates are not secret. Private-key exports must be readable by the
plan identity, and both decrypted secret inputs, state and plans remain protected;
see [Authentik ownership](authentik-ownership.md).

Compose deployment decrypts SOPS inputs through `community.sops` on the controller; provide
the age identity through `SOPS_AGE_KEY_FILE`. The identity is never copied into Git
or to deployment artifacts. For scheduled local deployment the approved Docker-host
controller receives a separately protected root-only age file through systemd credentials. For a local controller, separate plan/apply provider
identities may be exported from a mode-0600 gitignored `.env` or a protected
credential store. The local file is persistent plaintext: protect it independently,
never commit or log it, and rotate credentials if it is exposed. The dedicated
tailnet Traefik ACME access key is held as ciphertext in
`secrets/production.sops.yaml` and rendered into a root-only AWS shared
credentials file. Only private Traefik mounts it; public ingress must never
inherit it. [`services/credentials.json`](../services/credentials.json) declares
raw/structured credential files, actual host reader permissions and the explicit
remaining interpolation inputs. Openfit is excluded: its two secrets remain in
the protected `production.env` and its container environment. Other migrated
inputs use existing application/image file interfaces. Hermes and Paperclip read
some secrets only from their environment, so their Compose start commands export
the mounted files before exec'ing the image's own entrypoint or command.
LinuxServer and PostgreSQL still export file contents inside the process tree;
file delivery is not universal memory or log redaction. Host files are plaintext,
individually mounted read-only and included in encrypted backup/recovery scope.
See the [delivery audit](compose-secrets.md) for native readers and caveats. Staging and production certificates have separate
root-only ACME stores; both production stores and account private keys are in
the encrypted complete backup. Staging stores remain excluded. Production TLS and tailnet grants do not prove CI/application authentication
or UDP/HTTP3 negative paths; verify these
against current live state before relying on them. Non-AWS provider runs read
capability-specific environment variables directly in the private controller
shell without writing plaintext credential files to disk. Proxmox disk
and USB identities are reviewed in Git; fresh read-only host observation must
match them before planning Proxmox changes.

The repository may contain public age recipients, public certificates and CA
certificates when they are trust inputs rather than proof of a completed action.
The Omada provider and export helper use `omada.ts.diloreto.com` on tailnet
TCP 443 and strictly verify private Traefik's publicly trusted certificate.
For the separate backend hop, private Traefik trusts only the observed Omada
self-signed public certificate in `services/data/traefik-tailnet/omada.pem` and
verifies its `Omada` DNS name over a dedicated two-container Docker bridge.
No Omada private key enters Git or the controller. Before deployment, compare
the live backend certificate fingerprint and SAN against the committed trust
input; certificate rotation must update the reviewed trust input before the
old one expires (October 2028). A mismatch must fail closed; do not disable
backend or client-side TLS verification, substitute a LAN/tailnet address, or
restore a hostname alias.

## BookOrbit account and device access

Authentik provisions identity only. Grant library access separately, with empty
default grants and no linking by username. Device sync credentials are separate
from OIDC. Issue one credential per device under its owner, limit sync to the
owner’s selected collections, and revoke lost devices and offboarded sessions.
Never log or publish token-bearing sync URLs.

## Mindwtr access

Authentik gates the web UI at `todo.diloreto.com`, not Cloud sync clients.
`/v1/*` reaches Mindwtr Cloud without web forward-auth; regular API and sync
requests require the fixed Cloud token. A calendar feed created through the
authenticated API uses its own revocable URL token at `/v1/calendar/<token>.ics`.
Treat that URL as a secret; do not require the fixed token on the feed route.
Unknown and revoked feed URLs must not return task data.

## CLIProxyAPI tailnet boundary

Private Traefik terminates HTTPS for CLIProxyAPI at `llm.ts.diloreto.com`
on tailnet TCP 443; the old Tailscale Serve port 8444 is closed. Traefik
reaches `cli-proxy-api:8317` on the dedicated internal `cli-proxy-ingress`
bridge; the existing host binding remains limited to 127.0.0.1:8317.
The API key and separate full-privilege management key are age-encrypted in
`secrets/cli-proxy-api.sops.yaml` and rendered only to a root-owned protected
runtime config. The management UI has no account-only role: its key can read,
replace or delete OAuth auth files and change settings. Treat UI settings edits
as drift from Git and SOPS. OAuth refresh/session files in the bind mount are
sensitive and intentionally enter the encrypted local/NFS/Proton backup chain.
Never expose the OAuth callback port on any host network interface. The public `gost.diloreto.com` WebSocket proxy has no destination whitelist and
relays all traffic reachable from the Docker host's `egress` network once
authenticated. Authentik
gates the proxy handshake with the existing service-account app password; the
API and management keys remain separate service credentials. The proxy
credential permits attempts to reach any destination reachable from the Docker
host's `egress` network, including public Internet destinations and private
routes such as Omada, Proxmox, Z-Wave and Uchiyomi X. Omada and Proxmox use
native logins; Z-Wave retains its Authentik group binding, and Uchiyomi X
admits only the exact user from encrypted inventory through its own OIDC client.
The relay handshake does not authenticate a backend. Tailscale evaluates
relay egress as the Docker-host node, not the work Mac. GOST cannot filter paths inside HTTPS tunnels. Treat loss of the proxy credential as loss
of this network boundary and revoke it as described below.

## GitHub Actions agent boundary

Claude Code agent jobs in `soodoh/openbudget`, `soodoh/openfit` and
`soodoh/openstudy` join the tailnet as ephemeral, preauthorized
`tag:gha-agent` nodes and call CLIProxyAPI at
`https://llm.ts.diloreto.com:9443`. Tailscale grants are per port, not per
hostname, and TCP 443 also serves Komodo, Proxmox, Omada and the other
private routes. So agents get only the Docker host's TCP 9443: private
Traefik's `llm-ci` entry point, published only on the Tailscale IPv4, whose
single router sends `llm.ts.diloreto.com` to CLIProxyAPI. Owner and
administrator devices may also use it for checks. The ingress
contracts refuse any other router on it, and every private router must name
its entry points. No grant reaches agent nodes. The policy `tests` refuse
agents SSH, 443, Omada's 8043, the Wolf ports and Proxmox on every policy
write; no host firewall is involved, since Docker publishes the port and
Tailscale enforces the grant.

One federated identity in the `tailscale` root serves every agent repository.
The subject pins the owner's immutable account ID (18269267), so each agent
repository must use GitHub's immutable OIDC subject format; the bootstrap in
`soodoh/agent-workflows` turns it on. A renamed or reclaimed `soodoh` login
cannot match.
GitHub's OIDC token for `repo:soodoh@18269267/*:environment:agents` exchanges only for
`auth_keys` tokens limited to `tag:gha-agent`. No Tailscale secret exists to
leak; the client ID and audience are not secret. Only jobs in a soodoh
repository's `agents` environment can join. Only the owner can create that
environment, and its deployment-branch policy admits `main` alone, so a
workflow edited on a branch can neither join nor read the agent secrets. Fork
pull requests receive no OIDC token.

Agents authenticate with `GITHUB_ACTIONS_CLI_PROXY_API_KEY`, a secret in the
three public repositories. CLIProxyAPI cannot scope it: it reaches the paid
OpenRouter aliases. Port 9443 routes only `/v1/` paths, so CLIProxyAPI's
management UI and API are not reachable there. Anyone who can make an agent job run arbitrary code
can read the key. Watch OpenRouter spend, and revoke the key if it is misused
([rotation](operations.md#cliproxyapi-client-keys)); removing the federated
identities or the grant cuts tailnet access.

## Paperclip agent boundary

Paperclip runs in passwordless `local_trusted` mode, which listens only on the
container's loopback and gives board (owner) access to loopback peers it can
attribute to a non-agent process. `paperclip-gate` shares Paperclip's network
and PID namespaces as UID 1000 and forwards only the fixed
`paperclip-ingress` address to loopback; Authentik's embedded outpost admits
the single operator from encrypted identities before reaching it. A forwarder
without the shared PID namespace, or running as another UID, receives no board
access. Do not attach other services to `paperclip-ingress`: anything that
reaches the forwarder is the board. `paperclip-llm-gate` shares only the
network namespace and forwards Paperclip's loopback port 8317 to CLIProxyAPI,
which agents already reach over `paperclip-llm`; it adds no destination.

Paperclip's board/agent separation is not a security boundary. Agents run
Claude Code without prompts as the server's UID, can read the server's
environment and secrets directory, and can obtain board access through the
forwarder or by detaching from their run. The boundaries are external: a
fine-grained GitHub token limited to the agent repositories, no Docker socket
or host mounts beyond Paperclip state, and the `inet home_lab_paperclip`
nftables table, which runs before Docker's own rules:

- From `br-paperclip` it drops every private, tailnet, Docker-bridge and host
  destination. Agents keep public internet access. `paperclip` pins public
  resolvers, because the host's resolvers include Tailscale's
  `100.100.100.100`, which the fence drops.
- On `br-pc-ingress` only `authentik-server`, pinned at `172.26.34.2`, may open
  connections, and only to `paperclip-gate`. Agents cannot reach Authentik's
  listeners there, which would bypass Traefik and let them choose the
  forwarded client address. Same-bridge filtering depends on `br_netfilter`,
  which the role asserts.
- It drops host-bound traffic from all four bridges, because internal Docker
  bridges still give the host a gateway address.

Native Ansible owns only that table and its systemd unit, and keeps the general
flush-ruleset `nftables.service` disabled; never flush Docker or Tailscale rules.
The verify play proves each drop, the outpost's path to the gate and public
egress.

CLIProxyAPI cannot scope a client key, so Paperclip's dedicated key is
separately revocable but not limited to the Claude subscription: it reaches the
paid OpenRouter aliases, and `paperclip-llm` exposes the management API, still
protected by its own secret. Managed Claude Code settings restrict agents to
the subscription models, which keeps honest runs off OpenRouter but does not
stop an agent that calls the proxy directly. Watch OpenRouter spend, and
revoke the key from `secrets/cli-proxy-api.sops.yaml` if it is misused. Paperclip passes its own environment, `DATABASE_URL` included, to agent
processes. Managed settings blank it for Claude Code so a project's tests or
migrations cannot reach `paperclip-db` by accident; a deliberate agent can
still read the server's environment and reach the database. Treat anything
bound to an agent, and every Paperclip company secret, as exposed to every
agent.

## Automatic Compose deployment credentials

Scheduled deployment holds no decryption authority. Komodo Periphery deploys
public `main` using Compose credential files and `production.env` that an operator
rendered earlier with Ansible; it mounts `/etc/docker-compose` read-only, never the
age identity. Komodo's own OIDC client secret and database credentials are
converged by `configure-komodo.yml` from SOPS on the controller.

Periphery has the Docker socket, so it is root-equivalent on the Docker host. Its
other host mounts are read-only: the host lock and installed host commands, the
Borgmatic and Proton mirror stamp directories used by backup admission (the Proton
state directory also holds its rclone configuration), and the rendered Compose
credentials. This repository's GitHub Actions validates source without deployment
secrets or Tailscale federation. See [local deployment access](deployment-access.md#host-local-scheduled-deployment).

## SSH and privilege

[`ansible/inventory/hosts.yml`](../ansible/inventory/hosts.yml) fixes the Tailscale
MagicDNS names, `ansible-deploy` users, host-key aliases and credential-free OpenSSH
client policy. Tailscale authenticates the source identity and Tailscale SSH maps it
to the local account; native authorized keys remain absent. Host changes use Ansible
become. See [deployment access](deployment-access.md) for the manual controller
path and the protected host-local scheduled controller.

Observe independent console access before work that can change Tailscale, networking,
firewall, storage or boot behavior.

## Tailscale coordination proxy

The public `gost.diloreto.com` endpoint reaches GOST only through the
Authentik embedded proxy. Authentik intercepts HTTP Basic credentials on the
WebSocket handshake and authorizes only the `gost-proxy-user` service account's
exact application binding. Its `gost-proxy` app password is created manually,
has no expiry, and is stored only as age ciphertext in the work-Mac dotfiles
profile; it is not a Compose or OpenTofu input. Revoke the `gost-proxy` app
password in Authentik and terminate active WebSockets when immediate
invalidation is required.

GOST has no published host port, no reusable server-side credential and no
destination whitelist: once Authentik admits the WebSocket handshake, GOST
relays all traffic reachable from the Docker host's `egress` network (including
public Internet destinations, tailnet peers and LAN hosts reachable from that
bridge). Docker's default DNS cannot resolve MagicDNS. Only GOST
uses `100.100.100.100` for peer names and the host-observed `1.1.1.1` fallback
for public names; site convergence checks the resolver pair
and host's current DNS. Do not disable client TLS verification or remove
Authentik's identity gate. A stolen relay credential grants authenticated
HTTP/CONNECT proxy egress through the Docker host's identity, including
arbitrary Internet destinations and private application routes, subject to
application authentication and Tailscale/host firewall policy. Proxmox needs its native
login; Z-Wave and Uchiyomi X remain Authentik-protected. The bridged private
Traefik reaches Authentik's embedded proxy at `authentik-server:9000` without a host port;
Z-Wave's UI port 8091 has no published host binding. Docker publishes private
Traefik's TCP 443 and 9443 only on the reviewed Docker-host Tailscale IPv4.

## Wolf container authority

Wolf intentionally controls the production rootful Docker daemon. Its compromise
can compromise the entire application host; image pins, pairing and ingress rules
reduce exposure, not that authority. GPU sharing remains unchanged. Steam's
application-specific capabilities and seccomp/AppArmor exceptions are not removed
without a qualified gaming test.

[`security.json`](../services/data/wolf/security.json) owns the six
streaming/control ports and interface/subnet policy. Native Ansible owns only
the `inet home_lab_wolf` nftables table and its systemd unit. Never flush
Docker/Tailscale rules or enable the packaged general `nftables.service` with
its default flush-ruleset configuration. The scoped unit is required before
Docker starts on subsequent boots; stopping it leaves its rules in place. Its
earlier INPUT hook allows loopback, `192.168.0.0/24` on `ens18`, and Tailscale
ingress. Tailscale separately admits those ports only for owner devices, not CI
or administrator-only identities. IPv6 LAN streaming is not admitted. Shared
mDNS port 5353 is unchanged and is not granted over tailnet; this policy does not
hide LAN discovery or authenticate a backend. App definitions, paired clients,
certificates and profile data remain Wolf-owned and backed up.

## OpenTofu state and plans

Active roots use remote S3 backends. Run `tofu init` and a fresh plan for every
session. Keep saved plans in a private temporary directory and never log or commit
raw plan output. Critical stateful resources are protected with native OpenTofu
`lifecycle { prevent_destroy = true }`.

A local-state-only root is not deployable. Migrate or retire its ownership before
removing local state.

Authentik omits OAuth client secrets unless the caller has provider `change`
permission. The independently managed shared refresh role grants this only on
managed OAuth providers, including new ones via Initial Permissions. It also
allows export of managed certificate private keys. Protect both provider tokens
as mutating credentials; the plan token is not read-only. Keep provider reads,
saved plans and state private. The preflight checks OAuth secrets and signing
keys without printing their values.

The ordinary apply token can change application access and managed authentication
configuration, including shared login stages and singleton settings. Saved-plan
inspection gates the normal workflow, not calls made with a stolen token. Keep
the separate [RBAC owner credential](operations.md#authentik-controller-permissions)
out of ordinary plans, applies and CI. The controller roles cannot grant
themselves permissions through this policy. When admitting the roles, verify
other effective grants and independent recovery access as well.

The Arr applications expose only one full-privilege API key per instance. The
owner explicitly accepts a narrow exception to separate plan/apply provider
identities for the Servarr root: both operations use that same key, solely from
a fresh mode-0700 controller session prepared from protected SOPS, with a
reviewed saved plan and separately approved apply. This does **not** make a
plan read-only; protect the controller accordingly. The qBittorrent
connection secrets become sensitive OpenTofu resource attributes, so protect
remote state and private plans in addition to the encrypted SOPS sources.
Private Arr provider routes should forward only native API paths over tailnet
HTTPS. The native API key remains essential authorization: the GOST relay can
attempt private `*.ts.diloreto.com:443` routes after its own
handshake, so a private hostname or relay authentication alone is insufficient.

## Recovery material

Borg passphrases, Proton credentials, age identities and encrypted recovery bundles
belong in independent protected storage. Bundle metadata contains only identities
freshly observed from the selected live repository chain. It does not contain or
hash historical Git receipts.
