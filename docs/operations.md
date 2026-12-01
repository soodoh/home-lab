# Operations

Git defines desired state; hosts and provider APIs define current state; remote
OpenTofu state defines provider ownership. Start each decision from a reviewed
checkout and **fresh** observation. Prior runs, migration notes and plan digests
are not admission evidence. This runbook is for current operation, not a ledger
of completed cutovers. See [architecture](architecture.md),
[security](security.md), [recovery](../recovery/README.md) and
[outstanding work](migrations.md).

## Prepare a disposable controller

Follow the [workspace lifecycle](../AGENTS.md) for disposable controller artifacts
and retained recovery material.

Use a clean checkout and run `mise install --locked` (using the tracked
`mise.toml` and dual-platform `mise.lock`) to install the pinned `tofu`,
`terragrunt`, `conftest`, `sops`, `age`, `jq`, and `shellcheck` binaries
alongside Ansible, Docker Compose, Python and the pinned JavaScript tooling.
Establish authenticated Tailscale access and separate
plan/apply credentials from protected storage. A local mode-0600 gitignored
`.env` based on [`.env.example`](../.env.example) is an option, but it holds
persistent plaintext credentials: protect it independently and never commit it.
Only source a trusted local file, if needed:

```sh
set -a
. ./.env
set +a
git status --short
tailscale status
python3 scripts/check-source-boundaries.py
python3 scripts/check-compose-image-pins.py
```

A dirty checkout, failed boundary check or unreviewed lockfile change is a
refusal. Neither Ansible nor OpenTofu loads `.env` automatically. Provide
`SOPS_AGE_KEY_FILE` from protected storage; validate Compose without printing
resolved values:

```sh
ansible-playbook -i 'localhost,' -c local ansible/playbooks/check-compose-with-sops.yml
```

For non-AWS providers, keep a **new private workspace** outside Git for saved
plans, exports and deletion approvals, and destroy it at the end of the run.
Load only the capability-specific provider credentials needed for the current
phase (plan vs apply) into your private shell environment; never write plaintext
credential files to disk or carry session artifacts between runs:

```sh
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/home-lab-provider.XXXXXXXX")
chmod 0700 "$work"
trap 'rm -rf "$work"' EXIT
```

Protect the workspace and its saved plans, exports and approvals; never
print decrypted SOPS, resolved Compose, provider state or plan JSON. Run the
native validators applicable to changed files (see [README](../README.md) and
CI). When reviewing a provider version/lock update, include both the Linux CI
runner and local Mac platforms in the native lock refresh, for example:

```sh
tofu -chdir=infrastructure/tofu/authentik providers lock \
  -platform=linux_amd64 -platform=darwin_arm64
```

Review the selected versions and signed checksums before committing. A ZIP (`zh:`)
checksum alone cannot validate the unpacked Linux package; its platform-specific
`h1:` must also be tracked for subsequent commands after read-only initialization.
Keep CI's `-lockfile=readonly`; do not remove the lock or disable checksum checks.

Focused backup/recovery checks are `python3 scripts/test-borgmatic-backup.py`
and (on Linux with `borgbackup`, `borgmatic`, and `sqlite3`)
`python3 scripts/test-borgmatic-native-restore`.

### Controller dependency updates

Renovate tracks shared Ansible tooling in
[`controller/requirements.txt`](../controller/requirements.txt) and additional
validation dependencies in
[`controller/requirements-ci.txt`](../controller/requirements-ci.txt).
Workflow annotations track the Renovate validator. GitHub Actions retain full
commit SHA pins with version comments; the native manager also tracks Python and
OpenTofu setup inputs. Keep collection names and versions adjacent in
`ansible/collections/requirements.yml`; intervening comments prevent native
Renovate extraction.

Renovate uses three explicit automatic source-maintenance groups, each requiring
an up-to-date successful combined `validate` CI check:

- **Routine Compose images:** the approved application-image policy described below;
  qBittorrent patch/digest updates have separate automatic PRs, while its minor/major
  updates retain tracker-compatibility review.
- **Development and CI tooling:** non-major CI validators, the Renovate validator,
  versioned Action references, JavaScript development dependencies, shared
  `ansible-core`, the three declared Ansible collections, Python/OpenTofu workflow
  inputs, Node's `.nvmrc` and Bun's `packageManager` pin, OpenTofu root runtime
  constraints and the SOPS release/checksum pair. Runtime constraints resolve
  against OpenTofu releases, not Terraform. Arbitrary Action inputs, runner changes,
  reusable workflows and branch refs are not admitted. SOPS and Action
  same-version digest updates are admitted; other unclassified updates are not.
- **OpenTofu providers:** non-major provider versions and their native lock updates.
  CI retains read-only initialization, validation and policy/mock tests. A private
  native lock refresh verifies existing unpacked hashes for Linux amd64 and Mac
  arm64; newly published ZIP hashes for unrelated platforms need not be committed.
  Missing supported-platform hashes fail CI rather than silently repairing the PR.
  Automerge authorizes neither a live plan nor an apply.

CI's candidate lane installs the pinned Node/Bun runtimes and frozen Bun lockfile
without install scripts, then runs the full source suite. The independent
host-compatibility lane uses `controller/host-python-version` with candidate
Ansible/collections, admission/source-selection tests, native systemd/ownership
fixtures and a real inert Docker writer. Its SOPS fixture downloads the actual
checksum-pinned Linux amd64 binary through the installation role, round-trips
synthetic JSON/YAML through `community.sops` and rejects an unrelated age identity.
Neither lane receives production secrets or provider credentials. The protected
`validate` check runs even when a lane fails, is cancelled or skips, and succeeds
only when all source, host-compatibility, native-recovery and repository-owned
application qualification jobs succeed. The host Python line is not Renovate-managed:
advance it only after a fresh host observation and separately reviewed runtime
upgrade. This is a Linux compatibility test, not a replica of every host package.

Run local tooling checks with `bun install --frozen-lockfile --ignore-scripts` and
`bun run test:javascript`. Run the SOPS fixture only on local Linux amd64 as root,
with the declared collections and `age-keygen` installed:
`ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook -i 'localhost,' -c local ansible/tests/controller-sops.yml`.
It uses and removes a private temporary workspace, never production keys.

Renovate assigns exactly one category label per PR; it does not add a generic
`dependencies` label:

| Label | Scope | Merge policy |
| --- | --- | --- |
| `compose-routine` | Admitted non-major images and existing Wolf channel digests | Automatic; grouped except qBittorrent patch/digest PRs |
| `tooling-routine` | Admitted controller, runtime, development and CI source pins above | Grouped, automatic |
| `compose-manual` | Image majors, qBittorrent minors, unadmitted floating/prerelease images and Wolf tag/repository changes | Ungrouped, manual |
| `tooling-manual` | Tooling majors and otherwise unadmitted non-image dependencies | Ungrouped, manual |
| `tofu-provider` | OpenTofu providers, not runtime constraints | Non-majors grouped/automatic; majors ungrouped/manual |

Unadmitted updates and major releases remain separate manual PRs. Non-major is
not a compatibility guarantee, particularly for Python/Ansible and pre-1.0
providers. Installing or refreshing the host controller still requires separate
review and approval even when its source pins automerge. The SOPS release tag
and Linux amd64 SHA-256 in `ansible/roles/compose_schedule/defaults/main.yml`
must stay adjacent and download-time checksum verification remains mandatory.
Restic/rclone host pins remain coordinated manual changes, not independent Renovate
updates. Tooling/provider pins are outside the admitted application archive, but
a merged revision whose exact main-push CI is incomplete or unsuccessful makes
that daily deployment skip; the scheduler never falls back to an older green
revision. Grouping limits CI churn; it does not guarantee the daily run will find
completed CI or provide a missed-deployment alert.

## Observe before deciding

```sh
export ANSIBLE_CONFIG=ansible/ansible.cfg
ansible-playbook ansible/playbooks/observe-hosts.yml
ansible-playbook ansible/playbooks/observe-compose.yml
ansible-playbook ansible/playbooks/observe-backups.yml
ansible-playbook ansible/playbooks/observe-proxmox.yml
ansible-playbook ansible/playbooks/observe-proxmox-packages.yml
```

Run the relevant observer afresh before **each** plan or host apply. Backup
observation never creates a backup. Select admission according to reviewed risk:

- **Routine upgrades:** require a complete local recovery set on `/mnt/games` less
  than 48 hours old under the current scope and policy. It may identify an earlier
  routine deployment.
- **Data/storage/schema changes, deletion or incompatible upgrades:** the owned
  mutation interface creates a fresh, complete local recovery set bound to the
  exact acquired owner and the accepted artifact. It does not wait for either
  replica of that capture. Fresh local protection is not approval to destroy
  data or proof that startup is reversible. Review recovery and the acceptable
  loss window separately, including whether the exact pre-change backup must
  exist off-host before proceeding.

Both modes require a verified copy of a complete daily capture on **each** of NFS
and Proton. Each copy's original **capture time** must be no more than 48 hours
old, measured against the current time, not upload completion or the newest local
capture. An earlier scope/policy or artifact can satisfy this replica floor, not
current local protection. Replicas may be in flight or have a failed last run
without blocking work. Missing, stale or unverifiable replicas (including an
inaccessible inventory, wrong identity or ambiguous ancestry) fail closed.

For routine observation use
`ansible-playbook ansible/playbooks/observe-backups.yml -e restic_backup_admission=routine`.
Writer exclusion, interruption journals, unknown ownership, tool identities,
policy/scope and freshness checks remain blockers in both modes. Convergence
revalidates admission under the exact acquired production owner; that exception
never admits another owner's lock. A fresh observation is current-run input,
not standing approval. A successful strict operation publishes the post-change
capture cutoff before releasing its exact acquired owner, even if no changes
were reported. Routine admission then requires a newer complete local capture.
Matching copies prove coverage of a capture, not of subsequent application writes.
Git revert restores configuration,
**not data**.

Unknown locks, interruption journals, mounts, keys, owners, service counts or
repository identities are refusals. Inspect them on the authoritative host.
Keep nonterminal locks, journals and before-images until live inspection resolves
them. Observation output is current-run input, not a Git artifact.

## Plan and apply OpenTofu resources

Active remote-backed roots under `infrastructure/tofu/` are `authentik`,
`aws-foundation`, `omada`, `proxmox`, `proxmox-firewall`, `servarr` and `tailscale`.
The declared `proxmox-access` and `authentik-access` roots are owner-only and
require independent backend and provider admission; never initialize them with
ordinary controller credentials.
[Proxmox ownership](proxmox-ownership.md) describes new adoption, native snippet
replacement/readback and the host boundaries that remain outside the provider.
Initialize against the **remote S3 backend**, refresh against the provider,
review the whole saved plan and apply only that plan with the separate apply
identity. A new plan after apply must have zero proposed changes. Never target
around a policy refusal or drop a tracked resource from state merely to avoid a
destroy.

Terragrunt (`infrastructure/tofu/root.hcl`) drives OpenTofu with
`-lockfile=readonly`, wires the S3 backend bucket, decrypts Servarr SOPS
inputs in memory when `SOPS_AGE_KEY_FILE` is set, and runs Conftest Rego
policy hooks (`infrastructure/policy/rego/`) automatically on `plan` and
`apply`. Owner-only roots (`proxmox-access`, `authentik-access`) ignore
`TF_BACKEND_BUCKET`, require their independent owner bucket env var, and
remain excluded unless `HOME_LAB_OWNER_ROOT=true` is set:

```sh
root=infrastructure/tofu/proxmox # choose the reviewed root
work=$(mktemp -d "$provider_session/plan.XXXXXX")
chmod 0700 "$work"
: "${TF_BACKEND_BUCKET:?load the current plan credential environment first}"
export TG_DOWNLOAD_DIR="$work/tg-cache"
export HOME_LAB_PLAN_FILE="$work/plan"
terragrunt init --working-dir "$root"
terragrunt plan --working-dir "$root" -- -input=false
# After separate review and loading apply credentials:
terragrunt apply --working-dir "$root" -- -input=false
```

Pass an optional deletion approval file to Terragrunt hooks via
`HOME_LAB_APPROVE_DELETION_FILE`. Direct
`tofu` + `scripts/inspect-tofu-plan` (which evaluates the same Conftest
Rego policies over stdin) remains supported.

Use only a currently reviewed allowlist, never a standing migration waiver.
An ordinary allowlist does **not** authorize deletion. For Omada, Terragrunt's
`export_omada_state` `before_hook` runs `scripts/export-omada-state.py --domain-file ...`
before `plan` when `TF_VAR_omada_enable_management=true` (always toggle via
`TF_VAR_*`, not `-var`, so Terragrunt hooks stay active), writing a fresh
private export to `TF_VAR_omada_export_path` (an absolute path inside your private
workspace outside Git) and comparing every identity against `desired.json`. The export validates ownership of the LAN, reservations, port forwards, SSIDs/WLAN
groups and gateway; its settings are not desired state. See the
[selective ownership boundary](../infrastructure/tofu/omada/EXPORT_SCHEMA.md),
including write-only Wi-Fi credentials and notification-selector import limits. Drift against Git is a refusal to investigate,
not a reason to copy live settings into Git. For Proxmox, the host observer must
compare live disk/USB topology, sealed host expectations and
[`expected-hardware.json`](../infrastructure/tofu/proxmox/expected-hardware.json)
before plan/apply; reobserve after topology changes. For ordinary snippet plans
and after any snippet apply, also run
`ansible-playbook ansible/playbooks/observe-proxmox-cloud-init.yml`: native file
resources do not compare remote content. An intentional Git snippet change needs
private before-image inspection and explicit replacement review, not an ignored
hash mismatch. Never update expected hardware automatically from an unexplained
observation. The Proxmox cluster
firewall has its own root and ordered policy; the host observer separately
checks the provider's non-round-tripping default forward policy. Preserve
independent console access for network, boot and storage changes.

### Deletion and replacement

Removing a declaration should produce an explicit destroy plan. The inspector
denies deletions/replacements by default, not forever: after live ownership,
consumers, recovery and protected state before-image have been checked, the
owner privately reviews the **entire** saved plan, including unrelated changes,
then creates a mode-0600 approval **outside Git**, bound to the exact plan digest:

```json
{
  "saved_plan_sha256": "<digest printed by inspect-tofu-plan>",
  "deletions": [
    { "address": "<exact resource address>", "type": "<resource type>", "actions": ["delete"] }
  ]
}
```

Enumerate **every** destructive action and its exact sequence; replacement may
be `["delete", "create"]` or `["create", "delete"]`. Run the default inspector
first, then rerun it on the **same saved plan** with
`--approve-deletion-file="$work/delete-approval.json"` and the same policy
arguments. Approval does not bypass IAM identity/ownership, incomplete plans,
drift or VM-start prerequisites and does not itself authorize an apply. Obtain a
separate human confirmation before applying the inspected plan. A new plan needs
a new approval. Afterward verify provider reality and a fresh no-op plan.

### Authentik controller permissions

Use the independent [`authentik-access`](../infrastructure/tofu/authentik-access)
root for the one-time controller access setup or a separately approved permission
policy change. Do not run it as part of normal Authentik deployment or on a
schedule. Keep its locked `home-lab/authentik-access/tofu.tfstate`
in a separately owner-controlled S3 bucket. Excluding the key from ordinary
state grants is not sufficient if an ordinary identity can administer the bucket.
Use a clean reviewed checkout, a private workspace (`$work` below), protected
owner storage credentials and the ephemeral `TF_VAR_authentik_access_owner_token`.
The bucket name and optional `AUTHENTIK_ACCESS_AWS_PROFILE` selector may be
saved in the gitignored `.env`; keep the owner token out of it. Select the owner
AWS identity only in the dedicated owner session, with no inherited ordinary AWS
credentials, and verify the caller and bucket authority afresh. Supply the
independently admitted Authentik credential for each phase; never use an ordinary
controller token, pass the owner token on the command line, or give it to CI.
Verify recovery login and backup first. Serialize access-root plans and applies
against normal Authentik applies and administrator edits.

```sh
root=infrastructure/tofu/authentik-access
export TF_DATA_DIR="$work/access-data"
if [ -n "${AUTHENTIK_ACCESS_AWS_PROFILE:-}" ]; then
  export AWS_PROFILE="$AUTHENTIK_ACCESS_AWS_PROFILE"
fi
aws sts get-caller-identity
: "${AUTHENTIK_ACCESS_BACKEND_BUCKET:?load the independent owner backend environment}"
tofu -chdir="$root" init -lockfile=readonly -backend-config="bucket=$AUTHENTIK_ACCESS_BACKEND_BUCKET"
```

For adoption, identify existing roles, controller service accounts and templates
by exact live ID and verify their assignments, other effective grants and consumers
against the [ownership boundary](authentik-ownership.md#controller-permissions).
After backend initialization, preserve the protected state version (or confirm
there is no state yet). With separate approval, use native **state-only** imports
for existing objects before making any permission changes. For example, with the
observed IDs in your private session:

```sh
tofu -chdir="$root" import -input=false 'authentik_rbac_role.controller["apply"]' "$apply_role_uuid"
tofu -chdir="$root" import -input=false 'authentik_rbac_initial_permissions.controller["apply"]' "$apply_template_id"
tofu -chdir="$root" import -input=false 'authentik_user.controller["apply"]' "$apply_user_id"
```

Use `refresh` for the shared role and its template, and `plan` for the plan
service account. Import only existing objects; plan creation for an absent
template. Reobserve the imports and review a fresh full saved plan separately.
Do not recreate existing roles or accounts, or use a combined import-and-update to
bypass plan review.

Compare scoped grants with the app root's state ownership and live IDs. For
already-owned objects without a pinned primary key that still need owner grants,
commit `authentik_access_adopted_object_ids` in the access root's
`adopted-objects.auto.tfvars.json` as a `"collection/key": "native-id"` map. Never
copy raw state or infer an ID from a display-name collision. Uncreated objects
need no adopted IDs; Initial Permissions grant access when the normal apply
identity creates them. Keep admitted scoped IDs in Git until their tracked grants
are deliberately removed. The native provider attaches an already-present grant
idempotently; a planned grant create is not evidence the live grant was absent.

```sh
tofu -chdir="$root" plan -input=false -out="$work/access.plan"
TOFU_PLAN_CHDIR="$root" scripts/inspect-tofu-plan "$work/access.plan"
```

Privately review the complete saved plan, including role, model, ID and grant
scope. Follow [deletion review](#deletion-and-replacement) when applicable. After
separate owner approval and loading the admitted owner apply credentials, apply
only the saved plan and require a fresh access-root no-op:

```sh
tofu -chdir="$root" apply -input=false "$work/access.plan"
tofu -chdir="$root" plan -input=false -detailed-exitcode # must exit 0
unset TF_VAR_authentik_access_owner_token TF_DATA_DIR
```

Then independently verify an ordinary Authentik no-op with the normal plan token
and verify that the normal identities cannot change their own grants. Revoke any
owner token issued only for this change. Leave the access root dormant with its
reviewed declarations and remote state intact; deleting either is not cleanup of
a one-time run. Do not use the owner token to hide ordinary provider permission
failures.

When replacing broader legacy grants, install the scoped grants and Initial
Permissions first. Verify the ordinary Authentik plan is a no-op using each
controller token before revoking anything. Inspect all effective roles for both
accounts, not just the two roles managed by this root.

OpenTofu only revokes **tracked** grants. To revoke an existing untracked grant
through OpenTofu, first track the exact role, permission, and scope tuple using
the native resource in reviewed private supplemental configuration. Verify it is
already present immediately before applying that adoption; never re-grant a
missing legacy permission. Keep transition declarations out of Git. After
read-back and normal plan verification, remove the supplemental declarations and
review the resulting destroy plan separately. Do not delete entire roles or drop
state to accomplish the revocation. Afterward, verify no unrelated access changed
and both controller tokens still work without the removed grants. Reconcile a new
model before the normal root creates objects of that type. For removal, keep the live grants through the
approved application destroy, then apply the access-root plan deleting any now
obsolete tracked grants. Native Initial Permissions can leave untracked orphan
ACLs when their objects disappear; those are not active grants or tracked state.

### Authentik OAuth client-secret rotation

Plan only after the owner has admitted the Git permissions profile. An Authentik
view-only identity does not receive OAuth secrets, so a secret plan would otherwise
propose false updates even if the encrypted value is already live. Protect the
plan token as a mutating credential. `infrastructure/tofu/authentik/terragrunt.hcl`
decrypts `client-secrets.sops.json` and `signing-keys.sops.json` in memory via
Terragrunt's native `sops_decrypt_file()` (zero plaintext files on disk) and runs
`scripts/check-authentik-secret-readability.py` in a `before_hook` before `plan`/`apply`
to verify all existing managed OAuth secret reads, every owned signing-certificate
private-key read, and live login-stage binding values that the pinned provider
cannot read back. Supply `SOPS_AGE_KEY_FILE`, `AUTHENTIK_URL`, and `AUTHENTIK_TOKEN`
in your private session; use the same SOPS revision for the saved
plan and any consumer update. [Authentik ownership](authentik-ownership.md) defines
membership, shared stages, system defaults and the certificate-discovery boundary. The apply token remains separate. Vaultwarden's
protected client-secret file and Home Assistant's existing `!secret` entry derive
from the same Authentik SOPS client secrets during site convergence. Do not
assume an Authentik plan or apply makes a consumer switch atomic; verify a fresh
OIDC login and a no-op plan before declaring rotation complete.
A new provider or signing certificate has no imported ID. After creation, the
preflight discovers it by exact client ID or certificate name and checks the
read granted by Initial Permissions. Verify the newly created identities are
visible to the plan token and that the next full plan is a no-op. An unexpected
create for an already-owned object is a refusal to investigate, not permission
to recreate it or to broaden the token's grants.

### Uchiyomi authentication, libraries and imports

Uchiyomi uses Authentik OIDC only and creates accounts on the first successful
sign-in for members of `Uchiyomi Users`. Local signup, password sign-in, and
manual user creation by an Uchiyomi admin are disabled. Grant new user access
through the Git-owned Authentik group, not the Uchiyomi admin panel.

Paul signs in first so the `App Operators` claim can bootstrap the administrator,
then sets **Admin → Members → New accounts** to no shared libraries before the
other users sign in. For existing members, revoke shared library access
individually; changing the signup default does not update them. Private
libraries remain available to their owners.

Each account enables **Profile → General → Privacy → Add to my private library
by default** before adding content. This preference starts off and cannot be
set for everyone through a server setting. Leave shared libraries empty: the
pinned release does not have a global shared-library off switch and administrators
retain shared access. Verify privacy with separate member sessions, not just the
admin console. OIDC-only accounts depend on Authentik for recovery and MFA.

For a Suwayomi import, first reinstall the required extensions from reviewed
repositories in **Admin → Sources**. Import the `.tachibk` or `.proto.gz` as the
intended owner, select **Private library** and **Mark chapters I’ve read**, and
review exact-source matches before committing the batch. Read markers are not
full history or page-level resume. The native import does not ingest downloaded
chapters. Do not mount a legacy download tree under `/library`: normal scans
can publish it as shared. Test attaching a copied archive to the correct private
series, or use Uchiyomi to fetch the chapter. Public Uchiyomi keeps its database,
config and private uploads in local state. Its managed download path is
`/mnt/storage/media/uchiyomi/downloads` on the NFS mount; check that filesystem's
free space before bulk downloads. Uchiyomi X retains its own local storage.

See the pinned [usage guide](https://github.com/AngeloSha/uchiyomi/blob/v0.108.1/docs/USAGE.md#private-libraries)
for reader settings, update/download rules, offline reading and tracker options.

### Uchiyomi X on the tailnet

Uchiyomi X at `https://x.ts.diloreto.com` uses the existing tailnet DNS and
private TLS listener. Like the other private sites, its listener can also be
reached through the authenticated GOST relay; that does not authenticate to
Uchiyomi. Do not add a public router. Verify reachability on the private
listener and denial at public ingress.

This instance starts empty. It shares VPN egress only; its OIDC client, library,
user state, cache, solver and engine are independent. Authentik binds access only
to `paul`. `App Operators` maps in-app admin privileges and is not a login grant.
Verify Paul's OIDC login and a non-member denial without changing the public
comics access group. Recovery uses the separate `comics-x` group.

### BookOrbit local storage and recovery

Keep BookOrbit's writable `/libraries` and `/data` on local application-state
storage. Do not mount the NFS library or the shared download roots into
BookOrbit. Only the two dedicated native request categories are mounted read-only.
Define the shared catalog root at `/libraries/books`. Do not scan the
parent `/libraries` as a library. PostgreSQL has its own private network and local
data directory.
Do not load production library data until a complete capture and private
`bookorbit` restore have been qualified. BookOrbit stays online: its native
PostgreSQL dump runs during a verified stable interval for `bookorbit-data`
(including Shelfmark's shared `book-dock`) and `bookorbit-media`, while
Shelfmark's own state is captured online from the local state snapshot. The
database directory is an estimate input, not a physical restore source.

BookOrbit’s first-use setup is host-only with no published port. Public ingress
at `books.diloreto.com` denies password sign-in, manual account creation,
password reset, and magic links denied at ingress. Use the native Authentik
issuer `https://auth.diloreto.com/application/o/bookorbit/` with `openid profile
email`. Enable first-login provisioning, leave username linking off, and keep
default library grants empty. Promote Paul explicitly after his first sign-in
and grant Sarabeth access to the shared Books library. Require a tested, Authentik-linked
superuser before setting `DISABLE_LOCAL_AUTH=true`; keep denying shared accounts
and magic links at ingress. Offboarding also requires revoking the native app
sessions and device credentials. Keep setup credentials and Kobo bearer URLs
out of logs and change records.

### BookOrbit native requests

The acquisition proxy listens only on the private BookOrbit bridge and forwards
selected Prowlarr, qBittorrent and SABnzbd API routes into Gluetun. It has no host
port, external ingress, Docker socket or credentials of its own. The two
`/acquisition` mounts are read-only, dedicated completed-download roots. Clients
use category `bookorbit`, disable hardlinks and keep originals. Categories and
read-only mounts are not an authorization boundary for the upstream client APIs.

A data-class Compose deployment creates the two category directories on the
observed NFS mount and converges qBittorrent's native WebUI policy **before** the
proxy starts. Only IPv4 loopback (Gluetun namespace hooks) and the Arr bridge's
host gateway (Ansible maintenance) bypass native auth. The Authentik-protected
qBittorrent UI now also needs its native login. Existing queue entries are not
changed. qBittorrent is configured to use category paths for new manual-mode
adds that do not specify a save path; check downstream Arr and Shelfmark behavior
for new downloads, since this is a client-wide preference, not an automatic
Torrent Management mode change.

Ansible reads `PROWLARR_API_KEY` from `secrets/production.sops.yaml` and the
qBittorrent login and SABnzbd key from `secrets/download-clients.sops.yaml`.
BookOrbit encrypts the credentials it stores using the stable
`BOOKORBIT_REQUEST_ENCRYPTION_KEY` mounted via its native `_FILE` reader. No
acquisition credentials enter Compose interpolation or new OpenTofu resources.

Before activation, use a signed-in BookOrbit session to enable native API keys
and issue a dedicated **Read and write** key with only **App settings** and
**Administrator** off. Prefer an identity with no library access; do not grant
`Manage users` or store a browser session. Add the key to
`secrets/production.sops.yaml` as `BOOKORBIT_CONVERGENCE_API_KEY` using SOPS, never
in shell history. The controller uses it only against the verified Books HTTPS
endpoint, without following redirects. Manual Compose publication of the
acquisition proxy refuses to proceed without first testing this credential.
Keep the token present once active; to replace it, issue a second
key in the UI, converge and verify from the reviewed SOPS revision, then revoke
the old one. BookOrbit API keys cannot mint their own successors.

On a reviewed manual Compose convergence, Ansible creates the native categories
if absent, refuses to repoint existing mismatched categories, and updates the
three managed BookOrbit connection records in place. It explicitly resubmits
SOPS credential values because BookOrbit's API masks stored secrets. A successful
update alone is not proof: the role runs the native connection tests and explicitly
syncs the Prowlarr catalog. The automatic image-only lane does not write BookOrbit
settings or apply credential rotations. Do not change the encryption key during a
provider key rotation: changing it requires resubmitting **all** encrypted request
credentials, including any app-owned records, after the restart.

New Prowlarr sources are disabled until reviewed in BookOrbit. Keep automatic grabs
off and SABnzbd disabled until independently qualified. For activation, use an
approved or synthetic title to verify a Prowlarr search, qBittorrent download into
its dedicated category, import into the intended permitted library, and continued
seeding from the original. Confirm unauthenticated qBittorrent API access from the
acquisition bridge fails, unrelated Gluetun and management routes are unreachable,
and both operator access and other application downloads still work. Qualify SABnzbd
with an approved test before enabling it. No native test submits a download during
Ansible convergence.

### Shelfmark acquisition and seeding

Shelfmark at `shelfmark.diloreto.com` uses Authentik's operator-only embedded
proxy and trusted username/group headers; `App Operators` maps to Shelfmark admin.
It shares Gluetun's VPN namespace and publishes no host port. Ansible merges
Prowlarr's key and Hardcover's `HARDCOVER_API_KEY` from `production.sops.yaml`
and qBittorrent's login/SABnzbd's key from `download-clients.sops.yaml` into
native protected JSON settings. Store the raw Hardcover token from
`https://hardcover.app/account/api`, without `Bearer ` or whitespace; edit it
with `sops edit secrets/production.sops.yaml` for subsequent rotations. No new
credential authority or OpenTofu resource is introduced. Compose/site deployment
and native download-client credential convergence run the same consumer role.
A narrow resync is available after fresh host/Compose/strict-backup admission:

```sh
ansible-playbook ansible/playbooks/converge-shelfmark.yml --check
# Review the check and obtain separate approval:
ansible-playbook ansible/playbooks/converge-shelfmark.yml -e shelfmark_apply_confirmed=true
```

Ansible owns connection fields/client selectors, folder output, both destinations
(`/book-dock`), ebook/audio naming (`none`), both torrent hardlink flags
(`false`), torrent action (`keep`) and qBittorrent categories (`shelfmark` and
`shelfmark-audiobooks`). These acquisition fields live in native `downloads.json`
and `prowlarr_clients.json`, without competing Compose environment defaults.
Indexers, source enablement (including `HARDCOVER_ENABLED`), format preferences,
naming templates, Hardcover sort/list settings and the Usenet action are preserved.
Clear
Shelfmark's qBittorrent API-key field so it cannot override the managed login.
Check mode compares native files and tests desired settings/credentials using
isolated private copies, including a read-only SQLite snapshot of user overrides,
without writing live settings or restarting. Divergent per-user overrides refuse
convergence rather than silently bypassing policy or deleting user preferences.
Apply stops only Shelfmark when managed settings or file permissions differ,
guards against concurrent edits, atomically merges files as UID/GID 1000 mode
0600, starts it and verifies effective values for the instance and every user,
including absence of environment policy overrides, with native connection tests and
Hardcover's read-only `me` query. Its connection test updates user metadata only
in the isolated verification copy, never live settings. No downloads are
submitted. Failure retains production ownership for inspection; do not
blindly restart or reset settings. Settings remain in the backed-up `/config`
directory, not Compose environment or OpenTofu state. Treat edits to managed
fields in the UI as drift; other fields remain application-owned.
Use qBittorrent categories `shelfmark` and `shelfmark-audiobooks`, without changing
other applications' categories or existing torrents.

Shelfmark copies ebooks and audiobooks to `/book-dock`, which is BookOrbit’s
unassigned Dock. Keep automatic finalization off and select the destination
library during review. The download tree is mounted read-only, and Shelfmark
does not hardlink seeded files. Verify with a synthetic or approved title, not
an arbitrary live download.

### Omada SMTP and recipients

[Omada mail](omada-mail.md) uses a separate SOPS authority and native Ansible
API SMTP convergence, not Compose interpolation or an invented password-file
reader. Recipients are derived from independently owned administrator account email
addresses and alert subscriptions; notification PATCH does not configure them.
Review account changes separately and require the observed destination set to match
SOPS before SMTP convergence. Use `observe-omada-mail.yml` with a fresh private plan credential session;
`converge-omada-mail.yml --check` also validates host, Compose and backup admission.
A separately approved apply uses the apply identity under the production host
lock. SMTP is controller-wide; the recipient prerequisite is observed in the
reviewed site. Notification toggles remain provider-owned and must be preserved.
The mail role never writes notification or account documents. Serialize SMTP
convergence against account changes, manual edits and OpenTofu notification applies;
rereading cannot eliminate a concurrent-edit race.

The API masks the SMTP token. Public-settings convergence cannot prove secret
synchronization; an approved token-only rotation needs its explicit flag. Opt-in
tests use the reread controller settings, not a transient desired token, and
successful submission does not prove mailbox delivery. Keep the old token valid
until receipt is independently verified. Failed convergence retains the host
lock; inspect live state and preserve private evidence rather than automatically
rolling back or clearing ownership. SMTP native writes and test behavior still
require live qualification on the first separately approved activation.

### Download-client credential rotation and Arr provider ownership

For the Servarr root, use the [documented one-key Arr provider exception](security.md#opentofu-state-and-plans): there is no separate read-only Arr API key. Supply a protected
`SOPS_AGE_KEY_FILE` and run Terragrunt against `infrastructure/tofu/servarr`;
`servarr/terragrunt.hcl` decrypts the SOPS inputs in memory via `sops_decrypt_file()`
and passes them as `TF_VAR_*` without writing plaintext `.tfvars.json` files to disk.
Protect the saved plan and remote state; never print their contents. Do not initialize a new state key
until its AWS state-key/IAM grants have independent owner approval. Reobserve
hosts, Compose, backups and provider APIs, privately inspect the **whole**
saved plan, and reject unreviewed imports, replacements or deletion.

On an explicitly approved credential change, plan the Arr resources **before**
rotating qBittorrent/SABnzbd. Then run
`ansible-playbook ansible/playbooks/converge-download-clients.yml -e download_client_apply_confirmed=true`
under the observed host/backup admission: it takes the production host lock,
changes only credentials that differ, verifies persistence/authentication and
syncs Shelfmark and configured BookOrbit from those same authorities before
releasing ownership. BookOrbit’s scoped key is checked before provider changes.
Immediately apply the reviewed saved Arr plan using the separate apply
confirmation, then test every Sonarr, Radarr and Prowlarr download
client and require a fresh no-op plan. These cross-application changes are **not
atomic**: do not call a partial rotation complete or automatically restore an
old credential when an apply fails. Preserve the lock and private evidence
until live ownership and connectivity are resolved. An Arr application's
**own** API key has a different order: `production.sops.yaml` is its single
desired source for Compose and provider inputs. On an approved key rotation,
converge Compose first so the application accepts the new key and Shelfmark
and configured BookOrbit consume it, then prepare a
**new** private provider session and saved plan using that same SOPS revision;
a saved plan made with the old provider key is not reusable. Prowlarr's
application integration may briefly have the old key until its OpenTofu update.
Verify all other consumers and do not claim a partial rotation complete.
The Prowlarr indexers remain the sole writer of downstream synchronized
indexers; Recyclarr remains the sole writer of its profiles and custom formats. Media catalogs are not
OpenTofu-owned. Arr host settings are not provider-owned: Compose owns runtime
ports/API-key injection, while native login settings remain in backed-up app
databases; the provider host resource overlaps those owners and cannot read
back the existing password. Disabled metadata providers remain application
defaults, not managed resources.

### VPN transport and torrent connectability

Gluetun uses Proton WireGuard with native secret-file readers for
`WIREGUARD_PRIVATE_KEY` and `WIREGUARD_ADDRESSES`, both owned by
`secrets/production.sops.yaml`. Generate a Proton WireGuard configuration with
NAT-PMP enabled and moderate NAT disabled; import the raw `[Interface]`
`PrivateKey` and **only IPv4 entries** from `Address` without logging them.
Proton may include IPv6 entries, which this deployment does not support. Native
credential preflight rejects incompatible addresses before writing files.
Compose limits selection to port-forwarding-capable servers and retains the
reviewed country filter.
A country filter does not guarantee that a replacement exit belongs to the
ASN permitted by the MAM session.

The port-forward hook validates the assigned port, waits boundedly for
qBittorrent, updates its native listening port and verifies API readback.
Test this behavior with `python3 scripts/test-gluetun-hooks.py`.

After a transport or server change, independently test the VPN **outbound** IP
and assigned port from outside the VPN, verify Mousehole's dynamic seedbox
status at `https://mousehole.ts.diloreto.com` and check MAM after the next
permitted tracker announce/recheck. A NAT-PMP allocation or a successful MAM
session update is not proof of connectability. If the provider forwards on a
different IP, do not hardcode that address or assume MAM accepts an announce-IP
override. Changing the VPN transport is a candidate remedy that requires the
same live verification. Never repeatedly rotate exits or bypass MAM's IP-change
cooldown to obtain a passing check.

### MAM sessions (Mousehole and Prowlarr)

Mousehole (`https://mousehole.ts.diloreto.com`, tailnet-only behind Authentik
`App Operators` SSO) and Prowlarr each own a **separate** UI-managed MAM session
persisted in Restic-backed state (`/srv/home-lab-state/mousehole-data` and
`/srv/home-lab-state/prowlarr-data`). Neither session is stored in SOPS or
converged by OpenTofu/Ansible.

- **Mousehole:** Create an ASN-locked session in MAM Preferences → Security with
  **Allow session to set dynamic seedbox IP** enabled, and paste it into
  Mousehole's UI. Mousehole periodically polls MAM's dynamic seedbox API to
  register VPN IP changes and keep its own cookie refreshed. Mousehole must
  share `service:gluetun` to observe and register the VPN exit IP; containers on
  Gluetun's networks are an accepted lateral trust boundary while
  `MOUSEHOLE_INSECURE_ALLOW_NO_AUTH=true` is used behind Authentik SSO (native
  `MOUSEHOLE_AUTH_PASSWORD_FILE` can be enabled if double authentication is
  later desired).
- **Prowlarr:** Create a separate ASN-locked session in MAM Preferences →
  Security (dynamic seedbox permission not required) and paste it into
  Prowlarr's MyAnonamouse indexer UI. The `home-lab-prowlarr-mam-keepalive.timer`
  systemd timer runs confined under `DynamicUser=true` and systemd
  `LoadCredential=` and refreshes Prowlarr's cached cookie twice weekly via a
  lightweight empty-query Prowlarr search (never `/test`, which clears cached
  cookies). Test its behavior with `python3 scripts/test-prowlarr-mam-keepalive.py`.

### Independently owned AWS identities

The normal inspector refuses all managed IAM/Roles Anywhere changes, imports,
moves, deferrals and drift. A controller apply role cannot update its own IAM policy.
Any externally owner-updated IAM document needs a separately reviewed **state-
only** reconciliation: preserve the remote state-object version, save and
privately inspect a `tofu plan -refresh-only`, approve only the exact state
delta, apply that saved refresh-only plan with locking, reobserve live identity,
and require a fresh normal no-op plan. Do not use a targeted normal plan to hide
identity drift. A failed Route 53 create may leave a live record tainted; after
independent live/state review and owner approval, native `tofu untaint` with
locking can reconcile that marker before a fresh zero-change plan. Do not apply
an unintended record replacement. Verify the Docker-host Tailscale IPv4 against
the committed ingress record and the public hosted-zone ID and externally owned
ACME-user boundary against AWS on every relevant change. Runtime ACME keys belong
in SOPS, not OpenTofu state. The DDNS credential may have other live consumers;
never revoke it based on removal of an old ingress route.

## Converge managed hosts

[`site.yml`](../ansible/playbooks/site.yml) owns the complete Docker-host
convergence: it observes active Compose, acquires the production host lock,
checks Tailscale identity and GOST DNS, converges locale availability, SSH access,
backup tools and units, Docker maintenance and the complete committed Compose project, then
observes the result. Site convergence uses strict backup admission before host
changes. Source publication uses native rsync with checksums, delayed atomic
file replacement and deletion, preserving unchanged file/directory inodes.
Publication is **not** atomic across the whole tree. A complete source
before-image and the production lock remain until convergence succeeds.
A small read-only mount observer compares inode/metadata identities for managed
source and credential mounts, never secret contents or digests. Only declared
consumers of changed mounts are explicitly recreated; native Compose's
`recreate: auto` handles model/image/environment changes and removes orphans.
Mutable application-state mounts are excluded, not a restart signal. Unchanged
services are not restarted just because another image changed. Check mode
validates active state; do not apply after a refused observation or check.
Do not claim a changed artifact is backed up until strict admission succeeds.

```sh
ansible-playbook ansible/playbooks/site.yml --check
# Review the current output and obtain host approval before applying.
ansible-playbook ansible/playbooks/site.yml -e wolf_security_console_confirmed=true
```

[`configure-host-locales.yml`](../ansible/playbooks/configure-host-locales.yml)
is a locale-only interface using the same production lock and strict backup
admission. Run it with `--limit docker-host --check`, then, after review, with
`--limit docker-host -e host_locales_apply_confirmed=true`. It generates
`en_US.UTF-8` without changing system locale defaults or restarting services.
The read-only behavior test is `ansible/tests/host-locales.yml`.

Site convergence includes the scoped Wolf firewall and app-image pins. Confirm
independent Proxmox console access before supplying the console flag. For a
narrow security change, first review and apply the Tailscale root's owner-only
Wolf grant, then observe hosts, Compose and strict backups afresh:

```sh
ansible-playbook ansible/playbooks/converge-wolf-security.yml --check
# After review, with verified console access and no active Wolf sessions or lobbies:
ansible-playbook ansible/playbooks/converge-wolf-security.yml \
  -e wolf_security_apply_confirmed=true -e wolf_security_console_confirmed=true
```

The narrow interface does not publish a Compose source artifact. It changes only
native firewall configuration and backed-up Wolf image assignments, briefly
stopping Wolf when a pin changes. Verify native packet allow/deny behavior,
owner-tailnet access and other service health; qualify a real Moonlight session
before declaring streaming behavior verified. The namespace behavior test is
`ansible/tests/wolf-firewall.yml`; assignment tests use synthetic data in
`ansible/tests/wolf-image-pins.yml`; writer-exclusion response tests are in
`ansible/tests/wolf-admission.yml`. These are not production migration receipts.
On failure, inspect the retained production lock and root-only
`/var/lib/home-lab-wolf-security.*` before-image; do not clear them or infer safe
rollback from a Git revert. A fresh backup is needed before claiming the changed
application settings are backed up.

`configure-backups.yml` is a narrower existing-host interface: it validates
adopted files and journal under production/backup ownership, then converges
reviewed policy and runners without bootstrapping repositories or running a
backup. [`policy.json`](../services/data/restic/policy.json), native Restic
files-from/excludes and systemd units define recurring behavior; the runner is
only the writer-consistency adapter. `deploy-compose.yml` is a narrower
Compose-only interface requiring `compose_native_apply_confirmed=true`. Prefer
it for an independently reviewed service upgrade; use `site.yml` for full host
convergence. The default change class is `data` (strict admission). Selecting
`compose_native_change_class=routine` attests the compatibility review above or
admission under the explicitly approved automatic policy below; image-only does
not automatically mean low risk:

```sh
ansible-playbook ansible/playbooks/deploy-compose.yml --check
# From reviewed committed source, after release/data compatibility review:
ansible-playbook ansible/playbooks/deploy-compose.yml \
  -e compose_native_apply_confirmed=true -e compose_native_change_class=routine
```

The host must have native rsync installed. An interrupted publication preserves host-local
`/srv/docker-compose/previous`: inspect the lock, journal and before-image
before retrying. Do not delete host-local artifacts merely because a controller
session ended. [Recovery](../recovery/README.md) currently supports private
staging, not production activation.

### Wolf startup and memory containment

`services/gaming.yml` caps the Wolf streaming container at 4 GiB RAM with no
additional swap allowance. Docker-socket-launched game/application containers are
siblings and do not inherit that limit. Qualify the cap with representative
streaming workloads, not idle memory alone.

The managed `services/data/wolf/supervisord.conf` preserves PulseAudio startup
ordering and native signal handling, but invokes `start-wolf` before every Wolf
process start, including supervisor restarts. The pinned Wolf crash reader does
not validate frame-count/frame reads. The small adapter bypasses that reader by
moving any pending `cfg/backtrace.dump` to `cfg/backtrace.previous.dump` before
executing Wolf. Only the latest quarantined diagnostic is retained; its contents
are not logged. Unexpected file types or a failed move refuse startup. Settings,
pairing keys and application data are untouched. Keep the image-declared runtime
volume: spawned applications need its host-visible sockets.

Review the supervisor configuration when changing the image's process model.
Remove the workaround only after a replacement image passes empty/truncated-dump
startup and internal-restart tests. Run `python3 scripts/test-wolf-start.py` and
`shellcheck services/data/wolf/start-wolf`; also qualify native supervisor startup
in an isolated, memory-limited container before deployment. API/health checks do
not qualify a real Moonlight audio/video/input session.

### Docker image cleanup

`home-lab-docker-image-prune.timer` runs weekly on Sunday at 04:00 host-local
Pacific time, with up to 30 minutes of randomized delay and persistent catch-up.
Under the production and backup locks, it delegates to native
`docker image prune --all --force`: all images unreferenced by any container
are eligible, regardless of age. If an active backup holds the backup lock,
pruning defers cleanly (`docker_image_prune=deferred reason=backup_lock_active`)
without acquiring production ownership; a missing backup lock or an existing
production or reconciliation lock still fails closed with an explicit refusal. Containers, volumes and build cache are not
pruned. Missing deployment images are pulled by digest from their registry;
unused images are not a rollback archive. Registry availability is required
for a cache miss, and restoring an older image does not restore application data.
Image downgrades still require a reviewed manual deployment; the automatic lane
refuses them. The host maintenance role is installed through `site.yml`, not
the daily Compose-only convergence.

### Automatic Compose updates

The approved standing policy groups **versioned Compose minor, patch and
digest updates, including databases but excluding qBittorrent**, plus these
**digest-only Wolf channel updates**, into one Renovate PR:

- `ghcr.io/games-on-whales/wolf:stable` in `services/gaming.yml`;
- `ghcr.io/games-on-whales/wolf-ui:main`, `ghcr.io/games-on-whales/steam:edge`
  and `ghcr.io/games-on-whales/es-de:edge` in `services/data/wolf/security.json`.

The spawned images use Renovate's custom manager but join the same routine group.
Their repositories and tags remain fixed. Major releases, other floating or
prerelease images, and Wolf tag/repository changes remain manual. Non-Compose
tooling and provider source pins may automerge under their separate policies
above; host runtime/deployment tooling remains separately reviewed and installed.
Version/channel tags and exact digests stay pinned. PostgreSQL non-major updates
join the routine group; genuine major updates remain separate manual PRs rather
than being suppressed by a current-major ceiling.

qBittorrent always has its own PRs. Patch and digest updates automerge after CI;
minor and major upgrades require manual merge after checking private-tracker client
compatibility. `separateMinorPatch: true` keeps an unapproved minor upgrade from
holding back patches to the current minor line. Once a minor upgrade is explicitly
merged, its subsequent patches inherit the same automatic policy; there is no fixed
5.2.x ceiling or scraped MAM approval check. A manually merged minor upgrade can
enter the existing daily non-major deployment lane; majors and downgrades still
require manual deployment. qBittorrent uses strict semantic versioning to reject
legacy Ubuntu tags such as `20.04.1`, plus exclusions for year-style tags such as
`2026.10.1` and the obsolete
`14.3.9` alias (last pushed in 2022). These are not application upgrades. The narrow
alias exclusion is not a v5/v6 ceiling; other genuine major releases remain eligible.
This broad policy explicitly accepts non-major application/database startup risk
and unclassified release risk from Wolf's `stable`, UI `main` and spawned-app
`edge` channels. Their digest updates are treated as routine minor/patch-equivalent
changes for admission, but can contain breaking behavior without a version signal.
Neither classification nor a pinned digest proves that a release is migration-free
or reversible.
Exclude a known migration from the automatic lane and review recovery separately.
There is no automatic data rollback; production recovery activation remains unqualified.

Renovate requests GitHub-native squash auto-merge for the three admitted source
groups and the separate qBittorrent patch/digest PRs. GitHub may merge at any hour
once the required `validate` CI check passes and the branch is up-to-date,
without waiting for another Renovate run. Keep the
repository's Allow auto-merge setting and strict required-check rules enabled;
Renovate configuration alone does not enforce those platform gates. Deployment
is a separate once-daily host operation, not a push side effect. Registry age
checks are best-effort: Docker Hub supports them, whereas GHCR and other registries
without timestamps do not. The explicit
`timestamp-optional` setting avoids indefinitely blocking those updates; it does
**not** provide a three-day cooldown there.

The existing 05:00 host-local Pacific backup timer activates
`home-lab-morning.target` through the shared full timer definition. Systemd does
not allow its `Unit=` trigger dependency to be replaced through a drop-in. Backup
reconfiguration preserves the installed destination; the separately approved
scheduler interface selects the morning or backup-only target. The morning target
waits only for complete local capture, then invokes routine deployment. NFS/Proton
reconciliation has an independent hourly/boot timer and a local-success trigger;
deployment does not wait for transfers. Admission still verifies a recent copy
on each destination. Manual backup/replication commands never trigger deployment.

Deployment begins when local capture terminates, **at whatever time that is**,
without a clock cutoff or missed-run alert. Active local capture, unresolved
journals or staging, unknown owners, missing/freshness-deficient local coverage
and inconsistent identities block admission. Only the known morning timer under
the exact validated scheduled owner receives the narrow running-timer exception.
The existing daily timer's `Persistent=false` remains unchanged; the independent
replication timer is persistent. Admission does not require current-boot trigger
or job timestamps: reboot clears them, and this nonpersistent daily timer has no
durable trigger stamp. Completed Restic snapshots supply durable daily-scope and
freshness evidence, with the current-policy/artifact, owner and replica checks for
the requested admission class. Live timer/calendar, active-writer and failed-local
checks remain mandatory. This does not prove a wall-clock timer firing; observe
that separately rather than creating a timestamp file or triggering a backup just
to populate service history.

The root-owned installed controller executes
[`deploy-compose-automatic.yml`](../ansible/playbooks/deploy-compose-automatic.yml)
locally. Native Ansible Git fetches current main into a private disposable checkout,
freezes its SHA and uses anonymous GitHub API reads to require the newest successful
completed main-push CI run for **exactly** that revision. Numeric repository, owner
and workflow identities in [`compose-updates.json`](../controller/compose-updates.json)
are independently reviewed, not discovered and silently accepted. API errors or
unqualified CI leave production unchanged until a later daily cycle.

The installed controller implementation, inventory, scripts and dependencies never
self-update from the selected checkout. The shared Compose module routes selected
application source to its nested readers; standalone roles retain independent
source selection. Executable code and backup policy remain installed-controller
inputs, never selected application source. After a manually approved backup
policy/runtime change, establish current-policy coverage and separately refresh
the installed controller from reviewed, published source before retrying routine
deployment. An older controller must refuse `reviewed_source_drift`; do not edit
individual installed files or relax source identity checks to bypass it.

Proton admission metadata reads have a bounded three-minute command budget for
backend startup and authenticated inventory reads; local commands retain their
one-minute budget. Timeouts still fail closed and retain ownership. These read
budgets do not extend capture, replication or service stop limits.

The existing production/backup locks
exclude manual applies and backup writers; Compose images are pre-pulled without
stopping services. Native Ansible retries a failed pre-pull up to three times with
a ten-second delay for transient registry failures. Exhausted retries still refuse
publication and retain ownership; they never restart services or clear locks. Failures retain
production ownership and any source before-image for inspection; never automatically
clear a failed lock. Controller scratch and systemd credential copies are cleaned
without deleting host recovery material.

Automatic deployment pre-classifies the selected Git archive against the host's
accepted source archive before acquiring production ownership, so non-routine
commits on `main` refuse cleanly without stranding the production lock or
running unnecessary backup reads; it then re-verifies admission under
production ownership before publication. It refuses additions/deletions, configuration
or secret changes, image identity/variant changes, majors, downgrades and floating
or prerelease image updates, except for the exact Wolf channel digest-only
exceptions above. Both old and new references must retain their approved repository,
tag and source path. In `security.json`, only the three declared `image` digests may
change: source identities, pin membership/order, firewall settings and all other
bytes remain unchanged. Only versioned non-major image-field changes, these Wolf
exceptions or unchanged source qualify for routine backup admission. Thus a manually
merged major/configuration change mixed into latest main does not inherit routine approval.
Moving an existing floating/prerelease image to a versioned stable tag still needs
a separately reviewed manual deployment to establish the accepted baseline; it
does not inherit routine approval. The read-only adapter never extracts archives
or prints source contents.

Before accepting the source archive, Compose convergence applies spawned pins
through the shared image-only Wolf role, never the firewall installation role.
Changed assignments require an idle Wolf (no sessions or lobbies), private config
ownership, a protected before-image and verified stop/edit/restart readback.
Unchanged assignments do not require an idle writer or restart it. Compose images
are pre-pulled; spawned images are pulled by Wolf on use. Pin convergence does not
launch games or qualify first-use compatibility. Failures retain production
ownership and recovery material rather than accepting unapplied source.

The daily backup remains at 05:00 host-local Pacific time. No per-PR full backup
is added. Fresh local coverage under the current scope/policy admits routine
updates, even after earlier routine deployments; the existing backup observer
revalidates it under the acquired production owner. Active writers, failed local
units and interruption journals remain blockers. Only the next matching complete
chain proves three-copy coverage of the changed artifact.

For an independently reviewed major, data or configuration change, use the existing
manual playbook interface with strict admission and explicit approval bound to the
reviewed checkout. Host tooling, controller code, scheduler, credential authority,
OS packages, network/storage/firewall configuration and provider changes remain
separately approved; do not schedule `site.yml` or OpenTofu applies.

Install or refresh the pinned controller only from clean, reviewed, **committed and
published** source, after fresh host/Compose/strict-backup observation:

```sh
ansible-playbook ansible/playbooks/configure-compose-schedule.yml --check
# Review and separately approve the host changes and decryption grant:
ansible-playbook ansible/playbooks/configure-compose-schedule.yml \
  -e compose_schedule_apply_confirmed=true
```

Check mode admits platform, clean revision, live state and protected key metadata,
and simulates packages, directories and units. Fetching the controller, installing
pinned dependencies/SOPS and copying the decryption identity are explicit apply-only
boundaries: first-install prerequisites and protected parent directories do not yet
exist during a check. A passed check is not proof those deferred installs succeeded.

The configuration interface installs native Git, pinned Ansible/collections/SOPS,
root-only decryption authority and the systemd composition; it reloads definitions
but never starts a backup or deployment. `compose_schedule_enabled=false` removes
only deployment from the timer, returning its destination to the backup-only daily target.
Use that approved backup-only configuration to inhibit automatic deployment
without disabling daily backups; preserve and inspect any existing production
owner before interrupting or retrying a running apply.
See [local controller setup](deployment-access.md#host-local-scheduled-deployment).

Focused tests are `python3 scripts/test-compose-upgrade-admission.py` and
`python3 scripts/test-compose-source-selection.py` (source selection and controller
installation admission). `python3 scripts/test-apply-lock-clearance.py` checks
clearance inputs locally; CI also exercises root-owned manual and scheduled lock
clearance on synthetic paths with `HOME_LAB_LOCK_TEST_DISPOSABLE=true`.
CI also runs `scripts/test-deployment-interfaces.py` as root with
`HOME_LAB_LOCK_TEST_DISPOSABLE=true` on disposable Linux: it exercises native
acquisition/adoption, shared admission, selected-source wiring, managed publication
and the Wolf image-update lifecycle through their caller-facing interfaces. Native
file operations and a synthetic Unix socket exercise admission, recreation ordering
and failure retention with controlled Docker responses. The isolated
`ansible/tests/wolf-image-restart.yml` fixture also exercises the changed image-only
interface against a real inert container. Neither fixture qualifies Wolf streaming
or production recovery. Never run these fixtures on a managed host.
CI additionally runs
`sudo env HOME_LAB_SYSTEMD_TEST_DISPOSABLE=true "$(command -v python3)" scripts/test-compose-schedule-systemd.py`
on its disposable Linux runner, exercising actual timer ordering, manual-backup
independence, credential/runtime cleanup, existing unit-state admission and the
shared Ansible timer renderer. Rendering backup configuration never silently
activates deployment from an inventory flag or detaches an installed schedule. Never run that fixture on a managed
host. Use native Renovate validation, actionlint, Ansible syntax/lint, systemd unit
verification and Compose validation for related configuration changes.

### Backup runtime and downtime

The complete recovery set is defined by
[`policy.json`](../services/data/restic/policy.json). There is one local capture,
not application generations or mixed-age admission. Online captures have their
own times; the remaining writers share a capture window and one ZFS snapshot.
The manifest records those windows, not a globally atomic recovery point.
The runner and read-only observer verify the installed Restic snapshot evidence
module before using it. Independent restore still verifies snapshot metadata
without the installed runtime.
The runner resolves one Restic capture plan per fresh capture from the installed
controller's policy and declared Compose inventory. Conflicting scope refuses
before staging or writer interruption. Capacity estimates, copy and mount
selection, and the manifest use that plan; native source checks still apply.
Ready retries use the bound policy and saved evidence, not current Compose
membership.

Authentik and BookOrbit stay online. Each native PostgreSQL dump runs
during a verified stable interval for its copied companion files (media, custom
templates and certificates for Authentik; `bookorbit-data` and
`bookorbit-media` for BookOrbit, including Shelfmark's shared `book-dock`
bind mount inside `bookorbit-data`). Concurrent database-only writes are
allowed; observed companion-file changes retry the pair together before the
shared snapshot window. Nextcloud and `nextcloud-cron` stay running under native
Nextcloud maintenance mode (`occ maintenance:mode --on`, verified on Apache's
`status.php`, then drained of active cron, host-inspected write file handles
and MariaDB sessions across two quiet samples) across the MariaDB dump and both
snapshots, with maintenance mode re-verified active before exit.
Because Apache stays up, an in-flight request that began before OPcache
revalidated maintenance mode and spends longer than the quiet-sample interval
on CPU or network I/O between writes is not blocked at the worker level; after
`occ maintenance:mode --off`, Apache may also continue serving maintenance
responses for up to its OPcache revalidation interval (60 seconds).
Vaultwarden and OpenFit stay online: native SQLite backups capture committed WAL
data without copying live journals. A single native backup step
avoids repeated restarts on read-only WAL heap-indexes. A write-free interval
across companion files is verified using inode/size/mtime/ctime inventories;
databases and durable journals additionally use private content fingerprints.
SQLite's own WAL metadata changes and SHM reader coordination are not application
writes. Read-only WAL cache epochs make `PRAGMA data_version` unsuitable as the
write signal here. Fingerprints never enter output or retained metadata.
Concurrent writes cause a bounded retry, never an automatic service stop or a
falsely complete recovery set.
Only declared application databases are converted; user attachments remain opaque
files even when their names or bytes resemble SQLite or JSON.
Jellyfin uses its native archive. Mosquitto stays online and flushes persistence
with native `SIGUSR1`; capture waits for its fresh atomic database replacement.
An intentionally stopped Mosquitto is copied without starting or signalling it.

Gluetun and FlareSolverr remain running. Gluetun's JSON/cookie store and DDNS's JSON store use bounded validated stable
reads. Curl generation comments may precede the cookie jar's Netscape header.
Mindwtr's JSON documents and opaque attachments use a verified stable tree;
its native `.locks` SQLite shards are runtime coordination, not recovery data,
and are excluded from both copying and stability checks. qBittorrent and SABnzbd stay online; the local snapshot preserves their last
persisted queue and state, not in-memory progress that a graceful shutdown would
flush. Download payloads are outside this backup. Recyclarr's selected
settings file is read under the existing production/capture exclusion.
Omada stays online. Its existing data root is read from the immutable local
snapshot, keeping MongoDB's WiredTiger files and journal together with Omada's
keystore. The excluded device firmware cache and pre-upgrade tar are unchanged.
This captures persisted state as after an abrupt shutdown; it does not flush
in-memory changes or contact devices.
Sonarr, Radarr, Prowlarr, Seerr, Karaoke Eternal, Home Assistant, Z-Wave JS UI,
Shelfmark, Frigate, Uchiyomi and Uchiyomi X stay online. Their existing state trees are
read only from the local snapshot (with Frigate exports and public Uchiyomi
downloads read from the ZFS snapshot), not copied from live mounts. This is
crash-consistent capture: it preserves embedded databases (SQLite/WAL and
Suwayomi H2) and companion files together, not a transaction with storage
outside these trees. The frozen Z-Wave JSON and JSONL state is
checked for torn writes before completion. ZHA and Z-Wave native backup
freshness checks still apply; Restic does not signal or reset either radio.

After the online captures, the runner records one interruption journal, enters
and drains Nextcloud maintenance mode (and stops any reviewed pause set, which
is currently empty), completes the MariaDB export, flushes NFS and local state,
and takes one snapshot per storage backend before exiting maintenance mode. Restic reads those snapshots and the selected live games directories
through private read-only mounts at their archive paths, without copying those
files into staging. Native exports, online companion files and capture metadata
still use the private workspace. Interrupted captures retain their receipts for
safe retry or inspection.

Wolf stays running and gaming does not defer a backup. The explicit live paths
cover Wolf settings and pairing data, ROMs, and the configured ES-DE, RetroArch,
Dolphin, RPCS3 and xemu state. Steam installations, userdata and Proton prefixes
are not captured; Steam/Rockstar saves depend on their own cloud services. The
read-only view protects the live source against Restic writes, not against
concurrent writes by emulators. Live emulator saves are best-effort, including on
an upload retry; the ext4 and ZFS views still use their original receipts. Review
backup scope when adding an emulator or changing its data directory.

All recorded writers resume before Restic mounts or reads the snapshot. Nextcloud
must also pass native `occ status`. Only the approved Nextcloud data, public
Uchiyomi downloads and Frigate exports are mounted read-only at their existing
archive paths, alongside
the selected application state paths on the local snapshot. These roots are not counted toward staging
capacity. Missing or unexpected sources fail closed. The shared pause can
lengthen an individual application's outage even if total backup time falls.
Compare `shutdown`,
`final_copy_local`, `sql_exports`, `zfs_snapshot`, `state_snapshot`,
`restart`, `interruption_shared`, `online_capture_total` and `restic_backup` on
successive captures.

Previously stopped services stay stopped. Restart/health checks finish
**before** Restic scanning or replication. Gluetun's namespace clients resume only
after VPN health when recovering a previously recorded interruption. The normal
capture no longer restarts the VPN. Nextcloud cron uses a reaping init and `SIGTERM`,
not the image's Apache `SIGWINCH`. OpenFit uses a reaping init and a small
read-only startup adapter: the pinned Nitro handler closes connections but leaves
background handles alive, so the adapter awaits that native async handler before
exiting Bun. Unknown shutdown interfaces refuse startup; remove the adapter once
a pinned upstream replacement passes native lifecycle qualification without it.
Mindwtr runs its signal-handling server directly instead of through Bun's workspace runner.
Startup health checks retain their normal recurring intervals but use a short
startup interval. Qualify these with synthetic pinned-image fixtures:
`BACKUP_CONTAINER_TESTS=true python3 scripts/test-backup-container-lifecycle.py`.
The test requires a disposable Docker context and never mounts production data.

A durable interruption journal records the previous running
set and the strict capture's production-owner digest. Boot recovery may resume
that set only when the journal matches the retained owner; it never releases
production ownership or resumes deployment. Unowned daily captures can recover
without a production lock. Mismatched/missing owners require inspection, and
restart/health failures retain the journal. Successful service recovery removes
only the interruption journal, leaving incomplete staging for inspection.

CLIProxyAPI and both ingress services stay online. ACME stores use bounded,
validated stable JSON reads rather than interrupting the API access path.
Short private auth-file reads cooperate with existing
Codex per-file locks, validate JSON and retry unstable reads boundedly. Other
provider/in-place writers can still race. Token expiry, rotation and revocation
remain external authorization risks that no backup can remove.

Staging is `/mnt/games/home-lab-backup/capture`, below a root-only parent. Source
mount/repository identities, radio-backup freshness and a conservative native
`du`/free-space check run before interruption. The local state source is pinned
to its filesystem UUID, filesystem type and exact mountpoint, not a boot-assigned
`/dev/sdX` name. Device renumbering is harmless; another filesystem, a missing
mount or a fallback directory still refuses capture. The estimate budgets twice
selected source usage plus a 20 GiB reserve. Qualify the actual database-export/snapshot/restart window and full captured-file
restore before installation; do not silently drop Nextcloud files or select
RAM-backed staging. The conservative space budget still includes user data for
encrypted repository growth even though that data is no longer physically copied
into staging.

A ready capture can retry Restic without another application stop/copy/restart.
Before reopening or releasing snapshot-backed sources, the required ZFS and
local-state receipts must match the ready manifest. A missing or mismatched
receipt retains staging for inspection; no live substitute is allowed. The
explicitly live Wolf and ROM paths are read again. Incomplete captures are never
reused.
Only an exit-0 backup whose immutable source identity still matches is marked
complete. Cleanup of a ready capture as complete requires one completed local
snapshot matching the manifest's capture token, policy, artifact and any
acquired owner identity. A conflicting or ambiguous completion retains staging
for inspection. After exact completion is rediscovered, the temporary NFS
mount/export and snapshots are removed before staging is deleted. A lost
cleanup acknowledgement can be retried without reopening those sources.
Restic tags the exact provisional snapshot under its native exclusive lock, with
only a short retry for other native readers. Managed replica jobs cannot delay
this tag: they use a read-only local repository mount and Restic's source-only
`copy --no-lock`. This does not bypass the destination's native write lock. It is
safe on the source because copy jobs select already-published snapshots by ID
and hold the shared repository gate until they stop. Final tagging changes only
the provisional snapshot ID, which replica jobs never select. Use managed
maintenance for any source deletion or repacking; do not run native destructive
commands outside the exclusive gate at `/run/lock/home-lab-restic-repositories.lock`.
Failures still retain ready staging for bounded retries without interrupting
transfers or repeating application capture. Services are already running.

Hourly/boot systemd activation discovers missing copies from complete captures
and historical unformatted daily snapshots, oldest first, with bounded per-copy
retries. Transfers use separate locks, never the production/capture lock. Replica
services expose device metadata for native filesystem-UUID checks, but a closed
device policy and capability restrictions deny raw-device access and creation. Source
retention is deferred while any eligible snapshot lacks either copy; investigate
capacity pressure rather than discarding the only copy. Native retention applies
bounded daily/weekly/monthly counts to legacy and complete history, deleting only
removed sources' exact destination copies. A copy cannot stand for two sources.
Before source expiry, a protected
`/var/lib/home-lab-restic/retention.json` journal binds exact source/copy IDs to
all three repository identities. Local maintenance resumes pending deletions
first, preserving copies whose sources still exist and skipping already absent
copies. It removes the journal only after verifying replica deletion; failures
retain it, and tool convergence refuses replacement until maintenance completes
or live inspection resolves the journal. Incomplete, unknown and conflicting
formatted captures remain protected for inspection, not eligible for replication
or expiry. Conflicting format tags also exclude a capture from admission and
block completed cleanup of its exact staging. During retention, a conflict
suspends expiry in its native snapshot group for that pass so it cannot take
the place of a valid capture; unrelated groups remain eligible.
Maintenance waits for the exclusive repository gate instead of failing on healthy
readers; capture/copy use its shared side. Its 24-hour native systemd timeout
budgets an existing 12-hour copy plus maintenance. Waiting for that gate does not
block admission; active maintenance holds the backup lock and unresolved retention
journals still block. If an owner is active when maintenance gets the gate, or
retention finds a not-yet-copied snapshot, maintenance defers rather than failing;
review repeated deferrals and capacity before retrying. Ordinary deployments do
not stop replication.

Stop managed replica units through systemd. Their mixed kill mode signals only
the runner initially; it forwards one interrupt to its isolated Restic child and
keeps repository coordination until cleanup finishes. The rclone backend stays
available for native Restic lock removal. Cancellation and a failed stop never
start a replacement copy. A hung owned process group can still require escalation
within the existing five-minute unit stop budget; retain any resulting repository
locks for fresh inspection, never automatic unlock or forced deletion.

The Proton repository URL embeds rclone's native chunker overlay: 3 MiB physical
chunks, SHA-1 transport hashes, simple JSON metadata, the reviewed chunk naming
format (numbered from 1), rename transactions and `fail_hard=true`. Restic encryption/integrity and
local/NFS storage formats are unchanged. Existing unchunked objects remain
readable through the overlay; new composite objects require it for all discovery,
copy, check, retention and recovery operations. These are durable storage-format
settings, not per-run tuning. Do not change them without a reviewed migration.
Interrupted writes may leave hidden temporary chunks consuming provider quota.
Never age-delete raw objects or purge the repository to remove them. Inspect
provider capacity and qualify native cleanup or migration to a separately verified
logical copy; a successful logical check alone does not prove no orphaned objects
remain. Chunker reads metadata lazily: a listing may not detect a missing final
chunk or a metadata object with all pieces absent. Structural listing errors must
fail closed, but actual reads and native Restic index/pack/data verification remain
essential; listings alone never prove integrity. The overlay does not qualify an
offsite baseline until live copy and independent restore verification succeed.
Tool convergence fences new copy jobs, stops managed transfer units cleanly,
then requires the exclusive repository gate before replacement. A directly
launched copy that is still running refuses the update rather than being killed;
inspect it and the retained production owner/fence before resuming. Copy callers
check the fence and load policy under the shared gate. After complete convergence,
the fence is removed and the timer restored. Interrupted tool updates retain their
fence and production owner for host inspection. Never force-unlock a repository.

### Snapshot authority and expiry

`configure-zfs-backup-snapshots.yml --check` previews the storage-host capability;
apply requires `zfs_backup_snapshot_apply_confirmed=true`. It installs a native
systemd socket listener on the pinned Proxmox Tailscale IPv4, TCP **2444**, bound
also to **tailscale0**. Binding to an IP alone is not an interface boundary.
Each accepted connection executes one fixed root-owned worker with bounded JSON
input, response, time and connection counts. No login account, sudo grant, shell,
SFTP, proxy or forwarding service is added. The worker permits only the fixed `storage/docker` dataset and the pinned local
state LV, not arbitrary datasets, volumes, paths, forced removal, rollback, or
release of foreign holds. Convergence
refuses pending snapshots, changed peer addresses and foreign/broader listeners;
failures retain the exact host owner. Installation does not create snapshots or
change tailnet policy.

The listener is a late-starting socket wanted by `multi-user.target`, after and
requiring `tailscaled.service`. It disables the default early-socket dependencies
and explicitly retains shutdown conflict/ordering. An early `sockets.target`
listener waiting for Tailscale creates a cycle through `basic.target`, which can
cause systemd to discard Tailscale's startup job without marking it failed.
Changed-unit installation uses native `systemctl reenable` to remove the old
startup link, then reloads systemd and restarts only this bounded listener. It
never restarts Tailscale or changes its authentication. Native offline systemd
boot/shutdown transaction tests reject cycle diagnostics even when verification
exits zero. A live graph check is not a substitute for later attended boot
qualification; do not reboot a recovering pool just to qualify socket ordering.

Separately review/apply the scoped tailnet plan, then configure the Docker backup
runtime. Only the Docker-host tag receives TCP 2444 (control) and TCP 2445
(read-only NBD data); its Proxmox SSH access remains denied. The separately owned
Proxmox cluster firewall must admit both ports only from the pinned Docker-host
Tailscale IPv4 `/32`, preserving default-deny input.
Review its separate saved plan and retain independent console access; do not
replace the firewall policy with an untracked host command. WireGuard supplies transport authentication/encryption; the policy pins
the peer IPv4 directly, without DNS discovery, keys or passwords. The worker uses
the host mount namespace so ZFS automount/NFS publication survives a connection's
exit; do not add filesystem-namespace sandboxing without qualifying that lifecycle.
Qualify the real socket's interface binding, allowed/denied peers and full NFS
lifecycle before activation; a mocked manager or policy plan is not proof.
The adapter pins the native dataset GUID and shares only the approved subtrees
of one snapshot, each read-only with subtree checking, to `192.168.0.100`. It
never enables `crossmnt`, changes permanent exports or exposes the whole snapshot.
The Docker runner checks the broker's exact scope before stopping writers. Install
the separately reviewed storage broker first, with no outstanding backup snapshots,
then install the Docker backup runtime. Before admitting the expanded path, verify
all real NFS mounts, writer recovery, a complete capture with replicas, and a
selective restore that includes the newly mounted roots. Peer/client-IP replacement
requires reviewed source changes.

The storage broker checks the local thin pool and verifies the origin, owner,
and exact LV ID. It opens the socket on demand for one read-only capture. The
Docker runner checks the partition table and ext4 UUID. On the Docker host,
ext4 journal replay is limited to a disposable 1 GiB copy-on-write overlay;
the remote snapshot and the live filesystem remain untouched. No filesystem
freeze is issued. Unknown holders, a missing receipt, or an interrupted detach
leave the capture for inspection. Do not remove `/mnt/games/home-lab-backup/state-attachment`
or reuse `/dev/nbd15` until the exact snapshot, mapping, readers, and writer
recovery have been verified. Clean captures detach before publication and release
both snapshots after Restic marks the capture complete.

New ZFS snapshots require an ONLINE pool by default. The root-controlled
`zfs_backup_snapshot_allow_degraded_capture` option explicitly permits DEGRADED
backup-first capture; it does not report the pool as healthy. In both modes the
pool must be writable and report no known data errors. Failed observations,
FAULTED/UNAVAIL/SUSPENDED states, overmounted or nested source roots and less than 20 GiB
available on the source dataset still refuse creation. The worker rechecks these
conditions at creation; callers cannot request their own exception. Existing
owned sources remain available for safe recovery/cleanup if admission later fails.
This initial reserve is not a bound on later shared-dataset churn. Native backup
read errors remain fatal to completion; degraded admission is not permission to
repair, clear errors, scrub or reconfigure the pool.

`home-lab-restic-snapshot-cleanup.timer` inspects at boot/hourly under the native
capture/repository locks. Active capture/maintenance defers cleanup. It detects
orphaned native Restic source readers, refuses any retained production owner, and
requires successful journal recovery plus native Nextcloud readiness before
abandoning failed snapshots aged **72 hours**. Automatic retries do not reopen
expired inputs; an already active reader is not killed at the cutoff. It discards only the matching
unqualified retry set, never marks it complete, and leaves other snapshots,
original data and intentional stopped states alone. Completed captures can clean
up immediately. Unknown provenance, failed recovery, busy snapshots, inaccessible
hosts or mismatched state retain evidence and fail the unit for inspection.

Expiry is therefore a safe cleanup target, **not** an unconditional hard TTL.
The shared-dataset snapshot retains overwritten/deleted blocks from all of
`storage/docker`, not just Nextcloud. Inspect native ZFS space usage and failed
cleanup units; delivery of an external notification is not configured by this
interface. Dedicated dataset isolation remains a separately approved migration.

ZHA's native network backup must be present/fresh in protected `zigbee.db`.
The separately approved `configure-radio-backups.yml` interface enables native
Z-Wave JS UI store/NVM backups at 04:00/04:15, retaining seven versions, before
05:00 capture. Approval covers hardening the adopted UID/GID 1000 store to
mode 0700 and its settings to 0600, preserving ownership and unrelated settings.
The private directory also protects future native settings replacements and
backup files even if the application writes them with a broader file mode.
Unknown owners, writable modes, links or an unresolved before-image refuse
convergence; do not bypass those guards or repair unfamiliar state automatically.
It restarts only a previously running Z-Wave service, waits for its native
websocket listener and requires exact merged settings readback before removing
the private before-image and releasing ownership. Permission-only convergence
does not restart an unchanged service. Enabling a schedule is not proof of actual
fresh NVM output. NVM capture can briefly suspend radio
traffic; replacement recovery remains hardware/firmware-dependent. Use supported
ZHA migration and native Z-Wave recovery tools.

See [recovery](../recovery/README.md) for coverage, format-aware private staging,
native import boundaries and remaining production qualifications.

Docker must publish private Traefik TCP 443 only on the currently reviewed
Docker-host Tailscale IPv4; the bridged container listens on TCP 443. Public
Traefik must own only the listed public routes and the reviewed TCP 18080 / TCP+UDP 18443 host ports forwarded by Omada from WAN
80/443. Its HTTP-01 resolver needs public TCP 80. Verify exact live forwarding,
port ownership, strict TLS, listed/unlisted hosts, HSTS, HTTP redirects,
WebSockets, and public UDP/HTTP3 from appropriate clients before an ingress
change. Proxmox's private route uses its fixed LAN address on TCP 8006 with a
backend-only certificate verification exception for its untrusted native
certificate. Omada's private backend now uses a dedicated Docker bridge with
its observed self-signed certificate pinned as a trust input; compare the live
certificate fingerprint and SAN before changing the host and after a rotation.
Z-Wave's private route reaches Authentik on the proxy bridge without publishing
its UI port 8091 or Authentik port 9000. Check Proxmox's native login and
Z-Wave's Authentik group gate (including denial) and WebSocket flows before
removing Proxmox's obsolete Authentik resources with a reviewed destroy plan.
The public names must no longer reach either UI.
[Ingress headers](ingress-headers.md) records the current HSTS policy.
Keep private and public production ACME stores protected; both are in complete
capture, including account private keys. Reissuance remains subject to CA limits;
restored keys are not permission to run competing ACME writers. GOST is an authenticated
transport allowing all egress-reachable traffic, **not** authorization for
private backends: test Authentik's unauthenticated denial as well as real
client credentials. Private-route UDP/HTTP3 negatives
must not be called verified until exercised
in the current environment. Before revoking any credential, inspect independent
consumers rather than relying on age or past migrations.

## Maintain Proxmox

### Motherboard SATA link-power persistence

[`configure-proxmox-sata-power.yml`](../ansible/playbooks/configure-proxmox-sata-power.yml)
installs the native udev rule for motherboard SATA controller `0000:0d:00.0`,
additionally pinned to PCI vendor/device `1022:43f6`. It sets
`link_power_management_policy=max_performance` on that controller's `scsi_host`
add events, without depending on boot-assigned host numbers or affecting the
add-in controller. A changed PCI topology requires independent review, not an
automatically broadened match.

```sh
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/configure-proxmox-sata-power.yml --check
# After fresh observation, recovery review, independent console access and approval:
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/configure-proxmox-sata-power.yml \
  -e proxmox_sata_power_apply_confirmed=true -e proxmox_sata_power_console_confirmed=true
```

The guarded apply validates the rule with `udevadm verify`, installs it atomically
and reloads udev rules only when needed. It does **not** trigger existing devices,
write runtime sysfs settings, reboot, restart applications or repair ZFS. An
already active runtime setting does not install boot persistence; a Git commit or
scheduled Compose deployment does not run this host playbook. Check mode is
read-only and does not prove installation or a future boot's event processing.
After an independently approved reboot, inspect the actual controller ancestry,
link policies and kernel errors to qualify persistence. Keep a runtime experiment
separate from the persistent rule, and do not bypass backup admission or clear
faulted devices through this interface.

### Package and service maintenance

```sh
ansible-playbook ansible/playbooks/observe-proxmox.yml
ansible-playbook ansible/playbooks/observe-proxmox-packages.yml
ansible-playbook ansible/playbooks/configure-proxmox-maintenance.yml --check
ansible-playbook ansible/playbooks/maintain-proxmox-packages.yml --check
```

The desired Proxmox apply grant scopes `Sys.Modify` to `/nodes/proxmox`.
Global cluster options are owner-only in `proxmox-access`; cluster-firewall writes
in `proxmox-firewall` also need separately approved independent owner Proxmox
apply credentials. Its normal audited plan token remains
usable. Do not restore global `Sys.Modify` to ordinary automation to get an apply
past a permission failure.

For normal Proxmox provider plans, supply `PROXMOX_VE_API_TOKEN` from the protected
`PROXMOX_PLAN_TOKEN`, switching to `PROXMOX_APPLY_TOKEN` only for a separately
approved saved-plan apply. Native snippet uploads additionally require the
[credential-free SSH and verified FQDN pin](proxmox-ownership.md#snippet-lifecycle-and-ssh).
Boot-disk/storage/node/snippet declarations are not permission to mutate or import
production resources; review their complete remote-backed plan first. The deployment
preserves the bridge's implicit MTU through its committed null variable; an explicit
MTU configuration and network reload need separate review.

Reboots use `ansible/playbooks/reboot-proxmox.yml` with explicit reboot, backup
and independent-console confirmations and fresh host/package/backup observation.
The default refuses a degraded pool. For an independently approved diagnostic
reboot, `proxmox_reboot_degraded_confirmed=true` acknowledges the increased risk;
it is not repair authority. Native OpenZFS JSON must show a writable ONLINE or
DEGRADED pool with no known data errors, ordinary mirrors with online survivors,
and no active scrub/resilver. Unsupported topology or unreadable evidence refuses
shutdown. All backup/copy/maintenance and routine-deployment writers must be idle.
After reboot, pool and mirror/leaf GUID membership must match and every previously
online member must remain online; acknowledged existing degradation may remain.
New degradation, missing survivors or known data errors fails verification and
retains attended recovery. No fault clearing, offlining, scrub or replacement is
performed. Recovered disk communication still needs separate SMART/kernel review;
reboot success is not disk health or a repaired pool.

Networking,
firewall, storage and boot changes require independent console access. The
cluster firewall is OpenTofu-owned, **not** a second Ansible writer; its native
host observer checks rule order and both backends. New state-key or IAM grants
need independent AWS owner approval. For any import, confirm remote state and
live ownership before admitting a no-op import; neither a committed import block
nor an old adoption report is permission to repeat an import.

## Operation ownership and cleanup

`/var/lib/iac-ansible-production.lock` serializes production host mutation;
backup writers use `/run/lock/home-lab-backup.lock`. The `apply_lock` module emits
`apply_lock_owner_sha256` only after successful guarded acquisition or explicit
adoption. Shared backup admission consumes that identity and rechecks the live
owner; callers must not reconstruct it, override it or resume past acquisition.
The non-cacheable output is cleared on every lock invocation, including refusal,
check mode and release; it is not a durable receipt. Existing release inputs and
success-only placement are unchanged. Never delete an owner just because its
controller has gone: inspect its process and journal first.
[`clear-failed-apply-lock.yml`](../ansible/playbooks/clear-failed-apply-lock.yml)
removes only one separately inspected terminal owner. Supply its exact
`iac_failed_lock_expected_operation` and review a check run before confirming
clearance with `iac_lock_clear_confirmed=true`. Manual controller records default
to `iac_failed_lock_expected_controller=ansible-deploy`; for an inspected scheduled
controller record, explicitly set `iac_failed_lock_expected_controller=root` in
both the check and confirmed run. First verify the owning process/service is
terminal and resolve any journal or source before-image; never clear a live owner.

Controller caches and `.local/` / `.reconcile/` are scratch, not evidence. Before
removing ignored state, confirm no live owner/journal remains, every active
OpenTofu root refreshes from its remote backend, no resource is owned only by
local state, and independent custody exists for required credentials and
recovery payloads. Then remove private per-run work rather than archiving it.

Package, Tailscale, provider and non-routine image updates remain reviewed changes.
Only the approved routine Compose policy above authorizes automatic convergence;
image tags do not override tracked digest pins. Sonarr,
Radarr's `downloadPropersAndRepacks: doNotPrefer` lives in their
backed-up application databases, not Compose. Verify it in each application
after restore; do not start a real download merely to test that setting.
