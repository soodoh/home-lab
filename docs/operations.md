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
`terragrunt`, `conftest`, `sops`, `age`, `jq`, `shellcheck`, and `km` binaries
alongside Ansible, Docker Compose, Python and the pinned JavaScript tooling.
On macOS, the upstream `km` binary loads Homebrew's `openssl@3` keg
(`/opt/homebrew/opt/openssl@3`), which mise does not install with it; the
workstation dotfiles declare that formula.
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
infrastructure/policy/test-contracts.sh
```

A dirty checkout, failed boundary check or unreviewed lockfile change is a
refusal. The [ingress contracts](../infrastructure/policy/contracts/ingress.rego)
join Compose networks, both Traefik route files and Authentik desired state:
every route backend shares a network with its Traefik instance, every Authentik
proxy or forward-auth provider's host has a gated catch-all route, proxy-mode
backends are reachable from `authentik-server`, Compose subnets do not
overlap, and Compose environment URLs never name a peer that shares an ICC-off
bridge (use an alias on a private bridge). Neither Ansible nor OpenTofu loads `.env` automatically. Provide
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
  `ansible-core`, the three declared Ansible collections, the pinned Borgmatic
  PyPI release in `ansible/roles/borgmatic_backup/defaults/main.yml` (exercised
  by `native-recovery` CI), Python/OpenTofu workflow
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
Ansible/collections and exercises backup helpers, Compose credential rendering
(including synthetic SOPS decryption and inventory validation).
Neither lane receives production secrets or provider credentials. The protected
`validate` check runs even when a lane fails, is cancelled or skips, and succeeds
only when all source, host-compatibility, native-recovery and repository-owned
application qualification jobs succeed. The host Python line is not Renovate-managed:
advance it only after a fresh host observation and separately reviewed runtime
upgrade. This is a Linux compatibility test, not a replica of every host package.

Run local tooling checks with `bun install --frozen-lockfile --ignore-scripts` and
`bunx lefthook validate`. Run the synthetic Compose and SOPS checks with
`python3 scripts/controller/test-compose-credential-files.py` using the declared
collections, Docker Compose, rsync, SOPS, and `age-keygen`.

Renovate assigns exactly one category label per PR; it does not add a generic
`dependencies` label:

| Label | Scope | Merge policy |
| --- | --- | --- |
| `compose-routine` | Admitted non-major images and existing Wolf channel digests | Automatic; grouped except qBittorrent patch/digest PRs (Authentik and Jellyfin patches/digests included) |
| `tooling-routine` | Admitted controller, runtime, development and CI source pins above | Grouped, automatic |
| `compose-manual` | Image majors, qBittorrent minors, Authentik minors/majors paired with `goauthentik/authentik`, Jellyfin minors/majors paired with `ThePhaseless/jellyfin`, unadmitted floating/prerelease images and Wolf tag/repository changes | Manual (Authentik + provider, Jellyfin + provider and BookOrbit app + read-aloud worker majors each grouped; others ungrouped) |
| `tooling-manual` | Tooling majors and otherwise unadmitted non-image dependencies | Ungrouped, manual |
| `tofu-provider` | OpenTofu providers, not runtime constraints | Non-majors grouped/automatic (except `goauthentik/authentik` and `ThePhaseless/jellyfin` minors paired with their images); majors ungrouped/manual |

Unadmitted updates and major releases remain separate manual PRs. Non-major is
not a compatibility guarantee, particularly for Python/Ansible and pre-1.0
providers. Host tooling updates still require separate review and approval
when source pins automerge. Host installation of Borgmatic (via
`site.yml --tags backups`) and Borg/rclone host packages remain separately
reviewed host changes even when Borgmatic's non-major source pin automerges.

## Observe before deciding

```sh
export ANSIBLE_CONFIG=ansible/ansible.cfg
ansible-playbook ansible/playbooks/observe.yml
# Select only the relevant observers when appropriate:
ansible-playbook ansible/playbooks/observe.yml --tags hosts,compose,backups,proxmox,proxmox-packages
```

Run the relevant observer afresh before **each** plan or host apply. Backup
observation never creates a backup. The observer checks archive freshness for
both `games` and `nfs` (24 hours in strict mode, 48 in routine mode by default)
and the Proton mirror success timestamp (48 hours). For routine observation use
`ansible-playbook ansible/playbooks/observe.yml --tags backups -e borgmatic_backup_observe_admission=routine`.

Before data-class Compose changes, the deployment playbook makes a fresh
Borgmatic capture under `host.lock` and then checks backup freshness. This is
not approval to destroy data or proof that startup is reversible. Review the
acceptable loss window, required off-host coverage, and absence of conflicting
writers separately. Git revert restores configuration, **not data**.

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
destroy. The S3 backend does not take its region from the selected AWS profile;
set `AWS_REGION=us-east-1` (the state buckets' region, as in `.env.example`) for
ordinary and owner-only roots, or `init` fails with `Missing region value`.

Terragrunt (`infrastructure/tofu/root.hcl`) drives OpenTofu with
`-lockfile=readonly`, wires the S3 backend bucket, and decrypts SOPS
inputs in memory when `SOPS_AGE_KEY_FILE` is set. Critical stateful resources
(VM 100, Proxmox storage registrations, and the S3 state bucket) are guarded
with native OpenTofu `lifecycle { prevent_destroy = true }`. Owner-only roots (`proxmox-access`, `authentik-access`) ignore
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

Until a pinned Authentik provider supports the running 2026.11 server, its
`authentik_system_settings` read fails (`no value given for required property
flows_refresh_others`). Plan and apply the `authentik` root with
`-exclude=authentik_system_settings.managed` after `--`; the settings stay
tracked but unenforced. Remove this note with the provider update, and review
the first full plan.

For Omada, the provider binds the reviewed `omada_domain.endpoint` from
`domain.auto.tfvars.json` directly when managing resources with Terragrunt.
`desired.json` and `domain.auto.tfvars.json` define public policy; the age-encrypted
`secrets/omada.sops.json` supplies site and device inventory. OpenTofu state detects drift. See the
[selective ownership boundary](../infrastructure/tofu/omada/EXPORT_SCHEMA.md),
including write-only Wi-Fi credentials and notification-selector import limits. Drift against Git is a refusal to investigate,
not a reason to copy live settings into Git. For Proxmox, OpenTofu owns the VM hardware mappings against
[`expected-hardware.json`](../infrastructure/tofu/proxmox/expected-hardware.json)
and cloud-init snippets; `ansible-playbook ansible/playbooks/observe.yml --tags proxmox`
checks live required services and ZFS pool health. Never update expected hardware
automatically from an unexplained observation. The Proxmox cluster
firewall has its own root and ordered policy; the host observer separately
checks the provider's non-round-tripping default forward policy. Preserve
independent console access for network, boot and storage changes.

### Deletion and replacement

Removing a declaration should produce an explicit destroy plan. Before approving
a destructive plan, verify live ownership, consumers, recovery, and protected
state before-images, then privately review the **entire** saved plan (including
unrelated changes). Critical stateful resources carry native OpenTofu
`lifecycle { prevent_destroy = true }` so accidental deletions fail at plan
time unless explicitly removed in a reviewed change.
Obtain separate human confirmation before applying the inspected plan. A new plan
needs a new approval. Afterward verify provider reality and a fresh no-op plan.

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
Terragrunt's native `sops_decrypt_file()` (zero plaintext files on disk). Supply `SOPS_AGE_KEY_FILE` and `AUTHENTIK_TOKEN`
in your private session (OpenTofu binds and validates `https://auth.diloreto.com` natively); use the same SOPS revision for the saved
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

### Hermes authentication and Hermex iOS

Hermes (`https://hermes.diloreto.com`) runs `nousresearch/hermes-agent` in
supervised gateway + dashboard mode (`HERMES_DASHBOARD=1`, port `9119`) behind
Traefik on the dedicated `hermes-ingress` bridge (`172.26.29.0/29`). It uses
Authentik's self-hosted OIDC provider (`https://auth.diloreto.com/application/o/hermes/`)
exclusively (`HERMES_DASHBOARD_OIDC_*`); basic auth and Nous Portal OAuth are
unconfigured, and Hermes has no local user accounts or manual user creation.
Access is gated solely by the Git-owned `Hermes Users` Authentik group.
Because Hermes is single-operator, admitted users share one
workspace under `/srv/home-lab-state/hermes-data`.

The Authentik `hermes` client secret and `HERMES_CLI_PROXY_API_KEY` (Hermes's
own key in `secrets/cli-proxy-api.sops.yaml`) are rendered as credential files.
Hermes reads them only from its environment, so its Compose entrypoint exports
them as `HERMES_DASHBOARD_OIDC_CLIENT_SECRET` and `OPENAI_API_KEY` (alongside
`OPENAI_BASE_URL=http://cli-proxy-api-internal:8317/v1` over the internal
`hermes-llm` bridge) and then execs the image's entrypoint, which must stay PID 1.
When a Hermes update changes the image's `ENTRYPOINT`, update that exec. Ensure `dashboard.trusted_proxies` in
`/srv/home-lab-state/hermes-data/config.yaml` includes `172.26.29.0/29` for
`Secure` OAuth cookies when initializing a fresh workspace.

To connect Hermex 2.0+ on iOS, enter `https://hermes.diloreto.com` as the server
URL and complete **Sign In with Browser** through Authentik; Hermex completes
native PKCE via Hermes's `/auth/native/*` broker and rotates sessions with
Authentik refresh tokens (`offline_access`).

### Paperclip on the tailnet

Paperclip (`https://paperclip.ts.diloreto.com`) has no public router. Private
Traefik hands every request to Authentik's embedded outpost, which admits only
the `paperclip` direct user from encrypted identities and proxies to
`paperclip-gate`; Paperclip itself has no login. See the
[agent boundary](security.md#paperclip-agent-boundary) before changing its
networks, mode or forwarder. The `paperclip` tag converges the network fence.
Once Komodo has deployed Paperclip, the verify play checks the Authentik gate,
the forwarder's board access, public egress and every fenced destination.

Agents use the image's Claude Code through CLIProxyAPI on the Claude
subscription, through a Paperclip "Messages API" connection. Paperclip owns the
credentials its agents use: a selected connection replaces any server
environment, and its custom endpoints accept plain HTTP only on loopback. So
`paperclip-llm-gate` forwards `http://127.0.0.1:8317` inside Paperclip's network
namespace to CLIProxyAPI, and the connection holds Paperclip's dedicated key.
The verify play checks that the relay reaches CLIProxyAPI. That key also reaches
OpenRouter, so managed settings limit Claude Code to the three subscription
models below; see the [agent boundary](security.md#paperclip-agent-boundary).
Git-owned
[managed settings and `CLAUDE.md`](../services/data/paperclip/claude/), the
[shared skills plugin](../services/data/paperclip/claude-plugin/) and the
[system git identity](../services/data/paperclip/gitconfig) are mounted
outside `/paperclip`, whose entrypoint re-owns everything beneath it. Update the
copied skills from the dotfiles profile deliberately; they are not synced.

After the first deployment, configure the application-owned state:

1. Under **Connectors**, connect **Messages API** to `http://127.0.0.1:8317`
   with Paperclip's key, sent as a Bearer token, and the models
   `claude-opus-5-5`, `claude-sonnet-5-5` and `claude-haiku-5-5`. Copy the key
   without printing it:
   `sops -d --extract '["PAPERCLIP_CLI_PROXY_API_KEY"]' secrets/cli-proxy-api.sops.yaml | pbcopy`.
   Choose it for each agent under **Advanced / Custom Gateway**, not a
   subscription sign-in, and run the agent's test.
2. Create a fine-grained GitHub token for the owner, limited to the agent
   repositories, with read/write contents, pull requests and issues (workflows
   only if agents edit CI) and no administration. Store it as the company
   secret `GH_TOKEN`, which Paperclip also uses to clone private repositories,
   and bind it to each agent's `GH_TOKEN` environment variable.
3. Create `claude_local` agents with an explicit CLIProxyAPI subscription model:
   `claude-opus-5-5` at high effort for planning and review,
   `claude-sonnet-5-5` at high effort for engineering and `claude-haiku-5-5`
   for routine watchers. Per-task overrides can change model and effort.
4. Protect each agent repository's default branch so changes arrive by pull
   request.

Paperclip keeps its database in `paperclip-db`, a dedicated PostgreSQL
container, rather than its embedded server. Borgmatic dumps it with the other
databases, and `borgmatic restore` restores it. Paperclip's own dumps are
disabled because agents could alter them. The rest of
`/srv/home-lab-state/paperclip`, including the local secrets key, is backed up
as files. Paperclip accepts its database only as `DATABASE_URL`, so Compose
builds it from the rotated password file; the final `exec` must follow the
image's CMD. `db_passwords` rotates the password and restarts `paperclip`,
`paperclip-db`, `paperclip-gate` and `paperclip-llm-gate`, which share the
server's namespaces. Generate `PAPERCLIP_DB_PASSWORD` as letters and digits only, since
it is embedded unencoded in the URL:

```sh
sops set secrets/production.sops.yaml '["PAPERCLIP_DB_PASSWORD"]' "\"$(openssl rand -hex 32)\""
```

Renovate opens Paperclip updates as manual pull requests: read the release
notes for migrations, breaking changes and a changed CMD before merging.
Compose points the server's runner verifier at the image's provider pack
(`PAPERCLIP_ACPX_PROVIDER_PACKAGE_ROOT`), because the official image fails
every Claude Runner agent's test otherwise
([#18557](https://github.com/paperclipai/paperclip/issues/18557)). Remove both
variables once a release includes the upstream fix, #20710.

### Obsidian Self-hosted LiveSync

LiveSync (`https://livesync.diloreto.com`) runs official Apache CouchDB 3.x
(`services/livesync.yml`) as non-root UID/GID `5984:5984` on a read-only root
filesystem behind public Traefik on the dedicated internal `livesync-ingress`
bridge (`172.26.31.0/29`). Non-secret CouchDB settings (single-node mode,
stable instance UUID, `require_valid_user`, request/document limits, and
Obsidian CORS origins) are committed in `services/data/livesync/10-livesync.ini`.
The server administrator password and cookie auth secret are rendered from
`secrets/production.sops.yaml` into `/etc/docker-compose/credentials/livesync-credentials.ini`
(mode `0440`, group `5984`) and mounted read-only under `/opt/couchdb/etc/local.d/`.

Public ingress blocks Fauxton (`/_utils`) and server/cluster admin paths
(`/_node`, `/_cluster_setup`, `/_users`, `/_all_dbs`, etc.) with a higher-priority
`noop@internal` router. CouchDB publishes no host ports; administrative convergence reaches the
container over the internal `livesync-ingress` bridge via the `livesync`
Ansible role:

```sh
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/site.yml --tags livesync --check
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/site.yml --tags livesync -e mutation_confirmed=true
```

`secrets/livesync.sops.json` supplies the non-admin CouchDB users and
their vault database memberships. Each vault database has a `_security`
document listing only its authorized users in both `admins.names` and `members.names`
(leaving `members` empty in CouchDB would expose the database to every authenticated
user). Shared vaults (`obsidian-shared`) should use a separate E2EE passphrase from
personal vaults. Because non-admin accounts
cannot delete or recreate databases, initial Obsidian onboarding must use the
**Join / Fetch** flow ("I am adding a device to an existing synchronisation
setup" / **Join this device**), choosing **Compare time and take newer** and
**Keep local files even if deleted on remote**, rather than **Rebuild**. Skip
the plugin's admin-only "Detect and Fix CouchDB issues" check; server settings
are owned declaratively in Git.

### Uchiyomi authentication, libraries and imports

Uchiyomi uses Authentik OIDC only and creates accounts on the first successful
sign-in for members of `Uchiyomi Users`. Local signup, password sign-in, and
manual user creation by an Uchiyomi admin are disabled. Grant new user access
through the Git-owned Authentik group, not the Uchiyomi admin panel.

The designated operator signs in first so the `App Operators` claim can bootstrap the administrator,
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
to the exact user from encrypted inventory. `App Operators` maps in-app admin
privileges and is not a login grant. Verify the bound user's OIDC login and an
unbound-user denial without changing the public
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
and `bookorbit-media`. The
database directory is an estimate input, not a physical restore source.

BookOrbit’s first-use setup is host-only with no published port. Public ingress
at `books.diloreto.com` denies password sign-in, manual account creation,
password reset, and magic links denied at ingress. Use the native Authentik
issuer `https://auth.diloreto.com/application/o/bookorbit/` with `openid profile
email`. Enable first-login provisioning, leave username linking off, and keep
default library grants empty. Promote the designated operator explicitly after
first sign-in and grant shared-library access only to its intended members.
Require a tested, Authentik-linked
superuser before setting `DISABLE_LOCAL_AUTH=true`; keep denying shared accounts
and magic links at ingress. Offboarding also requires revoking the native app
sessions and device credentials. Keep setup credentials and Kobo bearer URLs
out of logs and change records.

`bookorbit-read-aloud-worker` aligns audiobooks with EPUBs for BookOrbit's
read-aloud jobs on the CPU (`READ_ALOUD_CTC_DEVICE=cpu`). The app and worker
both join the ICC-off `egress` bridge, so the app uses the
`bookorbit-read-aloud-worker-internal` alias, which resolves only on the internal
`bookorbit-read-aloud` bridge. Both read the shared
`BOOKORBIT_READ_ALOUD_WORKER_TOKEN` through `READ_ALOUD_WORKER_TOKEN_FILE`, and
neither may also set `READ_ALOUD_WORKER_TOKEN`. Its `/libraries` (read-only) and
`/data/read-aloud` mounts must keep the app's container paths. The worker joins
`egress` to download each language's speech model on first use. Its
`bookorbit-data/read-aloud` job and model folder is excluded from backup. Keep its
image on the app's release; Renovate groups both. GPU inference (`webgpu` with
`/dev/dri` and render group 991) is possible but not enabled.

### BookOrbit native requests

BookOrbit connects to Prowlarr and qBittorrent over the private BookOrbit bridge
into Gluetun. The `/acquisition/qbittorrent` mount is a read-only, dedicated
completed-download root. qBittorrent uses category `bookorbit`, disables
hardlinks and keeps originals. Categories and read-only mounts are not an
authorization boundary for the upstream client APIs.

A data-class Compose deployment ensures the category directory on the observed
NFS mount and converges qBittorrent's native WebUI policy **before** acquisition
is enabled. Only IPv4 loopback (Gluetun namespace hooks) and the Arr bridge's
host gateway (Ansible maintenance) bypass native auth. The Authentik-protected
qBittorrent UI now also needs its native login. Existing queue entries are not
changed. qBittorrent is configured to use category paths for new manual-mode
adds that do not specify a save path; check downstream Arr behavior
for new downloads, since this is a client-wide preference, not an automatic
Torrent Management mode change.

Ansible reads `PROWLARR_API_KEY` from `secrets/production.sops.yaml` and the
qBittorrent login from `secrets/download-clients.sops.yaml`.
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

On a reviewed manual Compose convergence, Ansible creates the native qBittorrent
category if absent, refuses to repoint an existing mismatched category, and updates
the two managed BookOrbit connection records in place. It explicitly resubmits
SOPS credential values because BookOrbit's API masks stored secrets. A successful
update alone is not proof: the role runs the native connection tests and explicitly
syncs the Prowlarr catalog. The automatic image-only lane does not write BookOrbit
settings or apply credential rotations. Do not change the encryption key during a
provider key rotation: changing it requires resubmitting **all** encrypted request
credentials, including any app-owned records, after the restart.

New Prowlarr sources are disabled until reviewed in BookOrbit. Keep automatic grabs
off until independently qualified. For activation, use an approved or synthetic
title to verify a Prowlarr search, qBittorrent download into its dedicated
category, import into the intended permitted library, and continued seeding from
the original. Confirm unauthenticated qBittorrent API access from the acquisition
bridge fails, unrelated Gluetun and management routes are unreachable, and both
operator access and other application downloads still work. No native test submits
a download during Ansible convergence.

### Omada SMTP and recipients

Omada SMTP settings and administrator account alert recipients are managed
directly in the Omada UI and persisted in Omada's backed-up MongoDB. Notification
toggles remain provider-owned in OpenTofu.

### Download-client credential rotation and Arr provider ownership

For the Servarr root, use the [documented one-key Arr provider exception](security.md#opentofu-state-and-plans): there is no separate read-only Arr API key. Supply a protected
`SOPS_AGE_KEY_FILE` and run Terragrunt against `infrastructure/tofu/servarr`;
`servarr/terragrunt.hcl` decrypts the SOPS inputs in memory via `sops_decrypt_file()`
and passes them as `TF_VAR_*` without writing plaintext `.tfvars.json` files to disk.
Protect the saved plan and remote state; never print their contents. Do not initialize a new state key
until its AWS state-key/IAM grants have independent owner approval. Reobserve
hosts, Compose, backups and provider APIs, privately inspect the **whole**
saved plan, and reject unreviewed imports, replacements or deletion.

On an explicitly approved credential change, run
`ansible-playbook ansible/playbooks/converge-download-clients.yml -e download_client_apply_confirmed=true`
after fresh host/backup observation (or select individual seams via
`--tags download-clients`, `--tags bookorbit`, `--tags prowlarr-sync`, or
`--tags jellyfin-ldap`). It updates native qBittorrent credentials and
BookOrbit's qBittorrent category,
converges BookOrbit's connections and Authentik OIDC client secret via its
admin API (until upstream [`bookorbit/bookorbit#802`](https://github.com/bookorbit/bookorbit/issues/802)
supports native `_FILE` OIDC configuration), triggers Prowlarr
`ApplicationIndexerSync` for Sonarr/Radarr, and selectively merges Jellyfin's
`LDAP-Auth` plugin settings while preserving runtime `LdapUsers` mappings.
BookOrbit’s scoped key is checked before provider changes.
Then run Terragrunt `plan` and `apply` against `infrastructure/tofu/servarr`
(covering Sonarr, Radarr, Prowlarr, Seerr, and Jellyfin's `Seerr` API key) and
require a fresh no-op plan. These cross-application changes are **not
atomic**: do not call a partial rotation complete or automatically restore an
old credential when an apply fails. Preserve private evidence
until live ownership and connectivity are resolved. An Arr application's
**own** API key has a different order: `production.sops.yaml` is its single
desired source for Compose and provider inputs. On an approved key rotation,
converge Compose first so the application accepts the new key (and Recyclarr,
Unpackerr, and `prowlarr-mam-keepalive` receive updated secret files), run
`converge-download-clients.yml` (`--tags bookorbit,prowlarr-sync`) so BookOrbit
and Prowlarr's synced Sonarr/Radarr indexers receive the new key immediately,
and then prepare a **new** private provider session and saved plan against
`infrastructure/tofu/servarr` using that same SOPS revision; a saved plan made
with the old provider key is not reusable. Verify all other consumers and do
not claim a partial rotation complete.
The Prowlarr indexers remain the sole writer of downstream synchronized
indexers; Recyclarr remains the sole writer of its profiles and custom formats. Media catalogs are not
OpenTofu-owned. Arr host settings are not provider-owned: Compose owns runtime
ports/API-key injection, while native login settings remain in backed-up app
databases; the provider host resource overlaps those owners and cannot read
back the existing password. Disabled metadata providers remain application
defaults, not managed resources.

### Mosquitto credentials and live database password rotation

Mosquitto (`services/data/mosquitto/mosquitto.conf`) uses
`per_listener_settings true` with two listeners: port `1883` (`allow_anonymous false`,
`/mosquitto/data/passwd`) for Frigate and LAN IoT devices, and port `1884`
published strictly on host loopback (`127.0.0.1:1884`) with `allow_anonymous true`
for host-networked Home Assistant. `site.yml --tags mosquitto` (also included in
`--tags compose`) renders `/srv/home-lab-state/mosquitto-data/data/passwd`
idempotently from `FRIGATE_MQTT_USER`/`FRIGATE_MQTT_PASSWORD` (and optional
`MOSQUITTO_IOT_USER`/`MOSQUITTO_IOT_PASSWORD`) in `secrets/production.sops.yaml`
and reloads Mosquitto via `SIGHUP`.

PostgreSQL (`authentik-postgres`, `bookorbit-db`, `paperclip-db`) and MariaDB (`nextcloud-db`)
ignore `*_PASSWORD_FILE` after initial database creation, and Nextcloud writes
its DB password into `config.php` at bootstrap. After rotating a database
password in `secrets/production.sops.yaml`, run the approval-gated playbook.
`site.yml` refuses to change those credential files; the rotation playbook
updates the database first and then restarts the manifest's consumers of the
changed passwords:

```sh
ansible-playbook ansible/playbooks/rotate-db-passwords.yml --check
ansible-playbook ansible/playbooks/rotate-db-passwords.yml -e db_password_rotation_confirmed=true
```

It rotates out-of-sync in-database roles via local Unix-socket / mounted-root
auth over stdin (and updates Nextcloud `config.php` atomically via PHP before
verifying `occ status`), then re-renders Compose credential files and restarts
only the affected database and application containers.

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
persisted in Borgmatic-backed state (`/srv/home-lab-state/mousehole-data` and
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
convergence: Tailscale identity and GOST DNS, locale and SSH access, backup
tools and units, Docker maintenance, Compose credentials and runtime paths, then
a final observation. Komodo owns Compose stack deployment.

Every `site.yml` run that touches the Docker host, whatever its tags, first passes
[mutation admission](../ansible/roles/mutation_admission/tasks/main.yml):
`-e mutation_confirmed=true` (not needed under `--check`), Borgmatic backup
admission, and live Compose observation. Untagged runs also capture a fresh
backup and admit strictly; tag-scoped runs admit against the routine window.
Mutating roles refuse to run without that admission, so tag selection cannot
skip it. Proxmox-only and `verify`-only selections do not touch the Docker host
and skip it. Check mode validates active state; do not apply after a refused
observation or check. Do not claim a changed artifact is backed up until strict
admission succeeds.

Only a host with no Borgmatic or running stack yet may add
`-e mutation_admission_bootstrap=true`, which keeps operator confirmation but
skips backup and Compose evidence. Never use it on a running host.

```sh
ansible-playbook ansible/playbooks/site.yml --check
# Review the current output and obtain host approval before applying.
ansible-playbook ansible/playbooks/site.yml -e mutation_confirmed=true -e wolf_security_console_confirmed=true
```

For locale-only convergence, run `ansible-playbook ansible/playbooks/site.yml --tags locales --check`,
then repeat with `-e mutation_confirmed=true` after review and approval. It generates
`en_US.UTF-8` without changing system locale defaults or restarting services.

Site convergence includes the scoped Wolf protocol-port firewall. Confirm
independent Proxmox console access before supplying the console flag. For a
narrow firewall change, first review and apply the Tailscale root's owner-only
Wolf grant, then converge the firewall:

```sh
ansible-playbook ansible/playbooks/site.yml --tags wolf --check
# After review, with verified console access:
ansible-playbook ansible/playbooks/site.yml --tags wolf -e mutation_confirmed=true \
  -e wolf_security_console_confirmed=true
```

Verify native packet allow/deny behavior, owner-tailnet access and other service
health; qualify a real Moonlight session before declaring streaming behavior verified.

Use `ansible-playbook ansible/playbooks/site.yml --tags backups --check` to
preview Borgmatic packages, configuration, hooks, Proton sync, and systemd timers.
Repeat with `-e mutation_confirmed=true` after approval. Tag-scoped runs admit
against the routine backup window and do not capture a fresh backup.
The controller decrypts `secrets/wolf-backup.sops.json` when rendering the
root-only Borgmatic configuration. Scheduled captures and read-only observations
use the installed configuration; they do not decrypt this inventory.
[`config.yaml.j2`](../ansible/roles/borgmatic_backup/templates/config.yaml.j2)
and the Borgmatic systemd units define recurring capture, pruning, integrity
checks, and offsite mirroring. Komodo (`komodo/resources.toml`) owns Compose
stack convergence from `main`; use `site.yml` (or `--tags compose`) to render
SOPS credentials, provision runtime paths, and prune retired credential files
before triggering a Komodo deploy. When a change adds or changes SOPS bindings,
runtime paths or `production.env` variables, merge it, render from `main`, then
deploy:

```sh
ansible-playbook ansible/playbooks/site.yml --tags compose --check
ansible-playbook ansible/playbooks/site.yml --tags compose -e mutation_confirmed=true
```

Rendering ahead of the deployed revision is safe: Ansible reads the deployed
Compose files as plain YAML, restarts credential consumers with `docker restart`
and keeps retired credential files until no deployed container mounts them, so
it never runs Compose with values from another revision. Komodo is the only
Compose caller with `production.env`, and it deploys `main`, whose variables
match the rendered file. Do not redeploy an older revision afterwards: variables
it still names may no longer be rendered.

After merging reviewed changes to `main`, trigger a Compose deploy through the
Komodo Web UI (`https://komodo.ts.diloreto.com`), let the scheduled
`morning-compose-deploy` procedure converge daily at 06:00 Pacific, or use the
pinned `km` CLI (`km deploy stack home-lab`, authenticated via
`KOMODO_CLI_HOST`, `KOMODO_CLI_KEY`, and `KOMODO_CLI_SECRET`), then observe live
Compose health on `docker-host`.

After an interrupted deployment, inspect live Compose state and preserve any
recovery artifacts before retrying. [Recovery](../recovery/README.md) currently
supports private staging, not production activation.

### CLIProxyAPI OpenRouter catalog

The Ansible Compose preparation fetches OpenRouter's authenticated text catalog
using `OPENROUTER_API_KEY` from `secrets/cli-proxy-api.sops.yaml`. It generates
`openrouter/<vendor>/<model>` routes from the returned IDs (OpenRouter-native
IDs such as `openrouter/free` retain their names) and excludes batch-only variants.
Existing OAuth routes are unchanged; only explicit `openrouter/` routes use the
shared OpenRouter key. Anyone with the gateway key can use the exposed paid
models, so use an OpenRouter key with an appropriate spend limit and guardrails.

Ansible keeps the config root-only and bind-mounted read-only. A failed or
empty catalog aborts rendering before replacing the last good config. To
refresh, run `site.yml --tags compose`, then deploy through Komodo. The model
list's digest in `production.env` makes Compose recreate CLIProxyAPI when the
catalog changes; an unchanged catalog does not trigger recreation. Config or
key changes alone change the rendered credential file, so `site.yml --tags compose`
restarts CLIProxyAPI as that file's consumer. Komodo-only deploys, including the
morning schedule, reuse the last Ansible-rendered catalog. After deployment,
check `/v1/models` with the gateway key and verify a prefixed model routes as
intended. Prefer exact IDs in Pi and Claude Code to distinguish upstreams.

### CLIProxyAPI client keys

CLIProxyAPI does not issue keys: it accepts any value listed under
`access.api-keys` in
[`config.yaml.j2`](../services/data/cli-proxy-api/config.yaml.j2). Each client
has its own `<CLIENT>_CLI_PROXY_API_KEY` in `secrets/cli-proxy-api.sops.yaml`.
The `sops_authority` key rules require the dotfiles, Hermes, Paperclip and
GitHub Actions keys, and the load refuses two keys with the same value. To add a
client, generate a key, then list it in the template, the key rules and the
distinct group, and deliver it to the client:

```sh
openssl rand -hex 32 | jq -Rs 'rtrimstr("\n")' |
  sops set --value-stdin secrets/cli-proxy-api.sops.yaml '["<CLIENT>_CLI_PROXY_API_KEY"]'
```

To revoke or rotate a key, remove or replace its value, run `site.yml --tags compose`
and deploy the client that uses it. Rotating the dotfiles key also requires
updating `CLIPROXYAPI_API_KEY` in the dotfiles' encrypted mise credentials;
rotating Paperclip's key requires reconnecting its Messages API connection with
the new value. Rotating the GitHub Actions key requires replacing the
`AGENT_PROXY_API_KEY` secret in each agent repository's `agents` environment,
without printing it:

```sh
for repo in openbudget openfit openstudy; do
  sops -d --extract '["GITHUB_ACTIONS_CLI_PROXY_API_KEY"]' secrets/cli-proxy-api.sops.yaml |
    gh secret set AGENT_PROXY_API_KEY --repo "soodoh/$repo" --env agents
done
```

Treat keys added in the management UI as drift from Git and SOPS.

### GitHub Actions agents on the tailnet

Claude Code agent jobs in `soodoh/openbudget`, `soodoh/openfit` and
`soodoh/openstudy` reach CLIProxyAPI on private Traefik's port 9443; see the
[agent boundary](security.md#github-actions-agent-boundary). The `tailscale`
root owns `tag:gha-agent`, its single grant and one federated identity shared
by every repository's `agents` environment. Apply it before deploying, then
render and deploy the proxy key and Traefik port:

```sh
ansible-playbook ansible/playbooks/site.yml --tags compose --check
ansible-playbook ansible/playbooks/site.yml --tags compose -e mutation_confirmed=true
km deploy stack home-lab
```

Store the `oauth_client_id` and `audience` from
`terragrunt output --working-dir infrastructure/tofu/tailscale gha_agent_federated_identity`
in each agent repository as the repository variables `TS_OAUTH_CLIENT_ID` and `TS_AUDIENCE`, and the proxy
key as the `agents` environment secret `AGENT_PROXY_API_KEY` (above); the
workflows live in [`soodoh/agent-workflows`](https://github.com/soodoh/agent-workflows).
The agent job runs in the `agents` environment with `permissions: id-token: write`,
then `tailscale/github-action` v4 with `oauth-client-id`, `audience` and
`tags: tag:gha-agent`, which enrolls a preauthorized ephemeral node, and
`ANTHROPIC_BASE_URL=https://llm.ts.diloreto.com:9443`. After deployment,
`site.yml` checks both CLIProxyAPI ports from the host; from an owner device,
`/v1/models` on port 9443 must answer 200 with the key and 401 without it.

The apply client holds no tag that owns `tag:gha-agent`, so Tailscale refuses
to let it create the identity ("requested tags are invalid or not permitted").
The owner creates it in the admin console (Trust credentials → Credential →
OpenID Connect; issuer GitHub, subject `repo:soodoh@18269267/*:environment:agents`,
Auth Keys write, tag `tag:gha-agent`) and imports it with the apply identity:
`terragrunt import --working-dir infrastructure/tofu/tailscale -- 'tailscale_federated_identity.gha_agent[0]' <client ID>`.
A new agent repository needs no Tailscale change.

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
The unit runs `docker image prune --all --force` through
`with-host-lock --skip`. If another participant holds the lock, pruning defers
cleanly with exit 0. All images unreferenced by any
container are eligible, regardless of age. Containers, volumes and build cache
are not pruned. Missing deployment images are pulled by digest from their registry;
unused images are not a rollback archive. Registry availability is required
for a cache miss, and restoring an older image does not restore application data.
Image downgrades still require a reviewed manual deployment. The host maintenance
role is installed through `site.yml --tags docker-maintenance`, not Compose deployment.

### Automatic Compose updates

The approved standing policy groups **versioned Compose minor, patch and
digest updates, including databases but excluding qBittorrent**, plus
**digest-only updates to `ghcr.io/games-on-whales/wolf:stable`** in
`services/gaming.yml`, into one Renovate PR. Major releases, other floating or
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
merged, its subsequent patches inherit the same automatic source-merge policy;
there is no fixed 5.2.x ceiling or scraped MAM approval check. Majors and
downgrades still require reviewed manual deployment. qBittorrent uses strict
semantic versioning to reject legacy Ubuntu tags such as `20.04.1`, plus
exclusions for year-style tags such as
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
Renovate configuration alone does not enforce those platform gates. Komodo's
`morning-compose-deploy` procedure deploys `main` daily at 06:00 Pacific; a push
does not trigger deployment immediately, and manual deploys remain available in
the Komodo UI.

The 05:00 host-local Pacific Borgmatic timer runs backups independently of
Compose deployments. Komodo's `morning-compose-deploy` procedure runs daily at
06:00 Pacific (`schedule_enabled = true` in `komodo/resources.toml`).
A successful backup does not trigger a deploy. Komodo's `pre_deploy` runs the
installed `backup-admission routine` check, the same
[template](../ansible/roles/borgmatic_backup/templates/backup-admission.j2)
Ansible observation runs: the local Borgmatic success stamp and the Proton mirror
sync stamp must both be within 48 hours. A stale Proton mirror therefore stops
the scheduled deploy. Compose `pull` and `up` then run under the host lock.
Komodo does not repeat the per-repository archive check or Ansible credential
rendering.

Because Komodo cannot recreate its own `komodo-core` and `komodo-periphery`
containers mid-deploy, updates to the standalone Komodo stack
(`komodo/compose.yml` and `komodo/resources.toml`), bootstrap, and Komodo OIDC
client-secret rotation are converged manually with `configure-komodo.yml` (or
`ansible-playbook ansible/playbooks/site.yml --tags komodo`):

```sh
ansible-playbook ansible/playbooks/configure-komodo.yml --check
# Review and separately approve convergence; supply the protected SOPS age key:
ansible-playbook ansible/playbooks/configure-komodo.yml -e mutation_confirmed=true
```

Check mode does not start Komodo or decrypt its OIDC credential. Use the
manual Compose interface for independently reviewed major, data or
configuration changes. Do not schedule `site.yml` or OpenTofu applies.

### Backup runtime and downtime

The complete recovery set is defined by
[`config.yaml.j2`](../ansible/roles/borgmatic_backup/templates/config.yaml.j2)
and executed by `home-lab-borgmatic-daily.service` (scheduled daily at 05:00)
against two local Borg repositories: `/mnt/games/borg` (`games`) and
`/mnt/storage/borg` (`nfs`). `home-lab-borg-proton-sync.service`
(scheduled daily at 06:00, running as unprivileged `proton-backup`) mirrors the
verified local `games` Borg repository to Proton Drive via `rclone` with a
stall-recovery watchdog, and `home-lab-borg-proton-check.service` runs monthly
`borg-proton-sync --mode check` (`rclone check --one-way`) remote integrity
checks through the same local-repository and clock-skew freshness guard.

All services except Nextcloud remain online during capture:

- **PostgreSQL, MariaDB, MongoDB, and SQLite databases** are captured online via Borgmatic 2.x's
  native hooks (`/opt/borgmatic/bin/borgmatic`): `postgresql_databases` streams
  uncompressed custom-format `pg_dump` exports via `docker exec` for Authentik,
  BookOrbit, Uchiyomi, and Uchiyomi-X; `mariadb_databases` streams the Nextcloud
  MariaDB dump directly over the local bridge (`container: nextcloud-db`) via
  host `mariadb-client` and Borgmatic's native `{credential file ...}` reader; `mongodb_databases` streams
  an online `mongodump --archive` for Omada via the pinned `mongo` image resolved
  from the running `komodo-mongo` container (`--pull=never`); and `sqlite_databases` captures Vaultwarden, OpenFit, Home Assistant,
  Zigbee/ZHA, Sonarr, Radarr, Prowlarr, Seerr, Frigate, Karaoke Eternal,
  and Jellyfin while their live `.db*` files are excluded from raw
  directory scans.
- **Suwayomi (`uchiyomi-engine` / `uchiyomi-x-engine`)** runs its native daily
  scheduled backups (`BACKUP_INTERVAL=1`, `BACKUP_TIME=04:00`, `BACKUP_TTL=7`)
  into its data directory, which Borgmatic archives directly.
- **Pre/post create hooks** run via native Borgmatic `commands:`
  (`before`/`after: configuration`, scoped to `when: [create]`):
  - Mosquitto `SIGUSR1` persistence flush;
  - Nextcloud maintenance mode (`occ maintenance:mode --on` / `--off`) around
    archive creation (`create` runs before `prune compact check` so maintenance
    mode exits as soon as archival finishes).
- **Live state and media paths** (Nextcloud data, public Uchiyomi downloads,
  Frigate exports, Wolf settings/ROMs/emulator saves, ACME stores, Compose
  source and credentials) are read directly by Borg. Mindwtr's `.locks`
  directory, emulator caches/Steam binaries, and backup repository directories
  themselves are excluded. Live emulator saves are best-effort.

`home-lab-borgmatic-daily.service` runs as `root:root` and holds the host lock
through `with-host-lock --wait 300` across separate
`create --stats` and `prune compact check` runs and `last-success.json`
stamp update. Borgmatic's native `umask: 0027` combined with setgid (`2750
root:proton-backup`) on `/mnt/games/borg/home-lab` keeps the local `games`
repository group-readable for the Proton mirror while `/mnt/storage/borg/home-lab`
remains `root:root`. Fresh Ansible capture (`tasks/fresh.yml`) takes the same
lock through `last-success.json` stamp update.
Retention keeps 7 daily, 5 weekly, and 12 monthly archives, with weekly repository
checks, biweekly archive checks, and monthly data checks (`check_last: 3`).

Verify fresh native radio backups before relying on them for recovery. ZHA's
native network backup must be present/fresh in protected `zigbee.db`. Check
Z-Wave JS UI's store/NVM backups through the native interface; there is no
separate Ansible radio backup playbook. NVM capture can briefly suspend radio
traffic, and replacement recovery remains hardware/firmware-dependent. Use
supported ZHA migration and native Z-Wave recovery tools.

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

`site.yml --tags proxmox-sata-power` installs the native udev rule for motherboard
SATA controller `0000:0d:00.0`, additionally pinned to PCI vendor/device `1022:43f6`. It sets
`link_power_management_policy=max_performance` on that controller's `scsi_host`
add events, without depending on boot-assigned host numbers or affecting the
add-in controller. A changed PCI topology requires independent review, not an
automatically broadened match.

```sh
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/site.yml --tags proxmox-sata-power --check
# After fresh observation, recovery review, independent console access and approval:
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/site.yml --tags proxmox-sata-power \
  -e proxmox_sata_power_apply_confirmed=true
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
ansible-playbook ansible/playbooks/observe.yml --tags proxmox
ansible-playbook ansible/playbooks/site.yml --tags proxmox-maintenance --check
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

Reboots use `ansible/playbooks/reboot-proxmox.yml` (`-e proxmox_reboot_confirmed=true`)
after confirming console access and fresh host/package/backup observation. It verifies
VM 100 is running with `onboot: 1`, Docker-host backup units are inactive, and the
ZFS `storage` pool is writable with no known data errors or active scrub/resilver.
The default refuses a degraded pool; for an independently approved diagnostic reboot,
`proxmox_reboot_degraded_confirmed=true` acknowledges the increased risk without
clearing errors or repairing disks. It shuts down VM 100 cleanly, runs Ansible's
native `reboot`, re-runs `proxmox_observe`, and waits for VM 100 to come back online.

Networking,
firewall, storage and boot changes require independent console access. The
cluster firewall is OpenTofu-owned, **not** a second Ansible writer; its native
host observer checks rule order and both backends. New state-key or IAM grants
need independent AWS owner approval. For any import, confirm remote state and
live ownership before admitting a no-op import; neither a committed import block
nor an old adoption report is permission to repeat an import.

## Operation ownership and cleanup

The host lock is one module: `/usr/local/libexec/home-lab/with-host-lock`
([template](../ansible/roles/host_primitives/templates/with-host-lock.j2)) takes
an exclusive `flock` on `/var/lib/home-lab/host.lock`, refuses a missing or
symlinked lock file without creating it, and either waits (`--wait SECONDS`) or
skips with exit 0 (`--skip`) before running its command. Borgmatic captures, Docker
image prune, Ansible's credential restarts and Komodo's Compose `pull`/`up` (through
periphery's read-only mount of the command) all use it. A lock releases
when the holding processes exit; the file remaining on disk is normal. Never
remove or replace it to interrupt a writer: a new inode would not share the
existing lock. This does not serialize Ansible's other changes or record failed
operations. Keep other writers idle during reviewed changes and inspect live
state, journals and before-images before retrying a failed operation.

Controller caches and `.local/` / `.reconcile/` are scratch, not evidence. Before
removing ignored state, confirm no live owner/journal remains, every active
OpenTofu root refreshes from its remote backend, no resource is owned only by
local state, and independent custody exists for required credentials and
recovery payloads. Then remove private per-run work rather than archiving it.

Package, Tailscale, provider and non-routine image updates remain reviewed changes.
The automatic source-merge policy does not enable deployment by itself; image
tags do not override tracked digest pins. Sonarr,
Radarr's `downloadPropersAndRepacks: doNotPrefer` lives in their
backed-up application databases, not Compose. Verify it in each application
after restore; do not start a real download merely to test that setting.
