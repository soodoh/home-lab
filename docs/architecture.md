# Architecture and authority

## Sources of truth

| Concern | Authority |
| --- | --- |
| Desired resources and host configuration | Reviewed Git source |
| Current host and application state | Fresh Proxmox/Docker-host observation |
| Current provider state | Fresh provider reads and plans |
| Provider-resource ownership | OpenTofu remote state |
| Active mutation or recovery | Host-local lock, journal and before-image |
| Secrets and recovery payloads | SOPS or independent protected storage |
| Historical explanation | Git, review and CI history |

Observation output is transient. It may authorize only the run that produced it,
and mutation must revalidate relevant conditions after acquiring ownership.

## Boundaries

### Git

Git contains declarative configuration, version/digest pins, policy, schemas for
reusable interfaces, and synthetic tests. It does not contain saved plans, state,
receipts, historical observations or completed transaction records.

A digest in Git identifies desired bytes. It does not prove those bytes are live.

### Controllers

A controller checkout and its caches are disposable. A valid workflow works from a
fresh clone with current credentials and network access. `.local/`, `.reconcile/`,
provider caches and captured browser output are never inputs to another run.
The Docker host's root-owned implementation and pinned dependencies are managed
host software, separate from mutable application checkouts and historical observations.
Komodo fetches application source into its stack checkout; the installed host
dispatcher admits and publishes reviewed Git objects into a stable project path.
It reads the fetched objects in a private Git repository, not through the
Periphery clone's mutable Git configuration or worktree filters. Neither the
dispatcher nor Backup admission executes from the Selected application source.
Periphery's pre-existing raw Docker socket is root-equivalent; the guard covers
normal Komodo Compose invocations, not a compromised Periphery.

### Managed hosts

A host may retain state needed to make an interrupted mutation safe. A nonterminal
owner, journal or before-image remains authoritative until an operator observes and
resolves it. Terminal records receive bounded retention and are not copied into Git.

### OpenTofu

Every active provider root uses a remote backend. Planning refreshes that state
against the provider. Saved plans are short-lived private files bound to one reviewed
run; they are destroyed after apply, refusal or abandonment.

### Recovery

Git defines recovery groups and recovery tooling. Snapshot IDs, repository IDs,
current artifact identities and tool identities are discovered live. Recovery
credentials and encrypted bundles live outside Git.

## Durable design decisions

- The existing hosts are adopted through Tailscale SSH and Ansible privilege
  escalation; there is no custom controller state machine or native deployment key.
  Komodo schedules Compose convergence at 06:00 Pacific on the Docker host;
  GitHub Actions validates source but holds no deployment secrets or host-access
  identity. The 05:00 Host backup capture timer runs independently; neither
  scheduled nor manual capture triggers deployment. Komodo holds the Host lock
  through Backup admission, native Compose pull and convergence, Mount readback
  and precise retirement. Routine image-only convergence uses the active render;
  a newly approved render requires strict Backup admission.
- Ansible renders a complete candidate without changing live Compose inputs.
  Komodo publishes only a compatible Selected application source and remains
  the sole Compose stack owner. It retains a protected nonterminal journal and
  before-images on interruption. Git revert followed by convergence is
  configuration rollback, not data rollback. Nextcloud OIDC is separate native
  `occ` convergence: it checks the exact active publication, selected identity
  and mounted credential under Host lock for each command.
- Omada remote state owns the default LAN, its DHCP reservations and all
  port-forwarding rules in the selected site. Reviewed `desired.json` supplies
  their settings; a fresh private controller export supplies import identities and
  checks completeness, never desired settings. Declarative import blocks preserve
  bootstrap from an empty state without imperative state scripts. The local
  controller uses private Traefik at `omada.ts.diloreto.com` with public TLS
  trust; future CI runners are intended to use the same route, but their real
  path is not yet verified. Private Traefik runs on Docker bridges and publishes
  TCP 443 only on the reviewed Tailscale IPv4. Its Omada backend uses a dedicated
  two-container bridge and verifies the observed self-signed Omada certificate;
  Omada's forced HTTPS redirect requires this encrypted backend hop. Device
  adoption and port exposure require fresh live checks, not an old cutover report.
- The Proxmox root declares the VM, all three existing disk attachments, PCI/USB
  mappings, PVE storage registrations, management bridge, node DNS/timezone and
  native cloud-init snippet files. Global cluster keyboard/MAC settings belong
  to the independent owner-only access root because their write privilege also
  permits role-definition changes. Normal node-modification privilege is scoped
  at `/nodes/proxmox`, not `/`. The existing
  boot disk is managed without a whole-disk ignore. Provider list positions follow
  native import order (`scsi1`, `scsi2`, `scsi3`) without moving PVE bus attachments.
  State repair and new ownership require independent approval and fresh provider
  readback; declarations alone do not establish ownership. [Proxmox ownership](proxmox-ownership.md) defines
  the independent owner-only access root, snippet lifecycle/readback and remaining
  host/provider gaps. Native Proxmox services persist the firewall policy; the
  observer reads the API and requires the reviewed policy, exact rule order, default
  forward policy and both backends to match. A separate `proxmox-firewall` OpenTofu
  root owns the adopted cluster policy without inheriting the VM/hardware root's
  provider-planned updates. Both resources were imported with a remote-backed no-op
  plan; subsequent changes require separately reviewed firewall plans. The provider
  does not round-trip PVE's omitted default forward policy, so only that attribute
  is ignored by OpenTofu and independently enforced by the host observer. Ansible
  is never a second firewall writer.
- Data recovery stages into a new private directory before any production decision.
- External Nextcloud user data is outside the managed Borgmatic recovery group and must
  be handled independently.
- Host-side autonomous rollback may outlive a controller only where loss of
  connectivity could otherwise strand the host.
- `gost.diloreto.com` is an authenticated WebSocket transport for the
  work Mac's proxied traffic. Traefik terminates public TLS, Authentik admits
  only the `gost-proxy-user` service account, and the GOST service has no
  destination bypass/whitelist so it relays all traffic reachable from the
  Docker host's `egress` network (public Internet, tailnet and LAN
  destinations). Private routes such as `*.ts.diloreto.com` still require their
  own application authorization: Proxmox uses native login; Z-Wave retains its
  Authentik group gate via the existing embedded proxy; future services need
  explicit private routers and their own authorization. Tailscale evaluates
  relay egress as the Docker-host node, not the work Mac. GOST alone uses the
  host-observed MagicDNS and public resolvers because Docker's default DNS
  cannot resolve tailnet peers.
