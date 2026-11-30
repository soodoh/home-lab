# Outstanding work

This lists unresolved **decisions**, not migration receipts. Reobserve the host,
remote state, provider and backup repositories before acting; Git history is not
proof of current state.

## Proxmox host and provisioning qualification

Native control-plane ownership does not qualify cold guest provisioning,
reinitialization or storage activation. Preserve independently tested console
access, verify affected-data recovery and inspect current consumers before
separately reviewing those operations. Native snippet readback does not remove
legacy credentials from a running guest.

ZFS topology/property drift, the storage `mountpoint` setting, complete APT
repository/signing-key policy and the firewall's omitted forward-policy readback
remain outside the pinned provider's complete coverage. Preserve native host
observation and Ansible/systemd ownership rather than adding competing or
experimental writers. See [Proxmox ownership](proxmox-ownership.md) for the durable
boundaries and API gaps.

## Physical Kobo continuity

Physical-device resume and native annotation continuity require separate verification.
Before changing or re-syncing either device, take
a fresh protected backup of configuration, SQLite/WAL state, downloaded books and
annotations; inspect a working copy and preserve originals until the owner
separately approves disposal. Device backups are outside the managed `books`
Borgmatic scope; verify their existence before relying on them.

Kobo entitlements and KEPUB conversion can differ between catalog servers. Qualify duplicates/deletions, selections, collections,
statuses, percentages, exact resume passages, annotations and round-trip progress
on one backed-up device before the second. Stored percentages and archived annotations do not prove exact resume or
native annotation parity. Never automatically reset or delete device content.
For disposable qualification work, follow the [workspace lifecycle](../AGENTS.md).

## Recovery activation

[Recovery](../recovery/README.md) supports fresh snapshot discovery and verified
private staging, **not** production data activation. A reusable activation
procedure must define writer exclusion, database validation, external storage,
before-images, rollback and post-activation health before production restore.

## Proton Drive initial mirror qualification

Confirm completion of the initial `home-lab-borg-proton-sync.service` upload
to `proton-backup:Backups/home-lab-borg`, run `home-lab-borg-proton-check.service`,
and perform a test `rclone copy` + `borg check` from Proton Drive before deleting
the retired historical Restic repositories (`/mnt/games/restic/home-lab`,
`/mnt/storage/restic/home-lab`, and Proton `Backups/home-lab-restic`).

## Authentik notification recipient policy

Decide whether `default-notify-configuration-warning` should notify administrators
or be intentionally suppressed. Its recipient policy is outside the Authentik
adoption scope. Reobserve the live rule, event-user destination and policy bindings
before proposing a separately approved notification change.

## Host-local deployment qualification

Observe the first wall-clock timer activation as operational follow-up. Native
timer tests and a successful live composed backup/deployment chain establish
ordering and execution, but do not themselves observe the scheduled activation.
Verify terminal backup phases, exact-SHA CI admission, unchanged manual-backup
behavior, healthy convergence and cleanup without automatically clearing failed
production ownership. Preserve independent custody of the host decryption identity.

## CI operational integration

Wire the useful dormant controller tests into CI:

- `scripts/controller/test-gost-relay-boundary.test.cjs`;
- `scripts/controller/test-mindwtr-service.test.cjs`;
- `scripts/controller/test-traefik-ingress.test.cjs`;
- `scripts/controller/test-traefik-tailnet.test.cjs`;
- the controller-only cases in `scripts/controller/test-proxmox-controller-observer.py`.

Keep native APT cases separately opt-in: they require the approved, isolated Linux
fixture, not a deployment host. Source/configuration tests do not replace live
application access or negative-path qualification.

## VFIO recovery ownership

Before retiring or re-adopting the VFIO recovery source, independently inspect the
installed Proxmox helper, policy, consumers and retained owners. The repository
helper has no declarative installation entrypoint; do not infer nonuse from that
absence or delete the recovery path merely to tidy the checkout. Resolve installed
and source identities before choosing an owner and qualifying recovery behavior.

## Deferred ingress qualifications

Private-route UDP/HTTP3 negatives remain unqualified. Test these against
fresh live state before relying on those boundaries. System PAC on the work Mac
is off; its reported CLIProxyAPI/Omada access is not a browser-path test.
