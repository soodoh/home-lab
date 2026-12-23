# Authentik ownership

The `infrastructure/tofu/authentik` root defines application/provider configuration,
access bindings, custom authentication and invitation-enrollment flows, their
supporting stages, application-access groups, password-change policy, default brand
selectors and provider-exposed system settings. Remote S3 state defines ownership;
import IDs and desired values are not proof that adoption has completed. Follow
[operations](operations.md) for fresh observation, complete saved-plan review,
separate apply approval and a subsequent no-op plan.

Run `tofu -chdir=infrastructure/tofu/authentik test` (after `tofu init -backend=false`)
for native offline behavioral checks using OpenTofu's mock-provider framework
with synthetic fixtures directly in place. These tests do not replace a live,
remote-backed plan.

## Directory and onboarding

Application-access membership is Git-owned. The age-encrypted `identities.sops.json`
contains the `family`, `personal`, `uchiyomi` and `operators` username lists and
the exact-user targets. Each `groups.*.membership_set` selects one of those lists. Native provider data sources resolve independently owned users;
the root never creates or changes those accounts, their passwords or their
personal authenticators. These are flat groups with no parents or superuser status.

| Access group | Membership set | Applications |
| --- | --- | --- |
| Jellyfin (existing media entitlement) | family | Jellyfin, Seerr |
| Karaoke Users | family | Karaoke Eternal |
| Books Users | personal | BookOrbit |
| Nextcloud Users | personal | Nextcloud |
| Uchiyomi Users | uchiyomi | Uchiyomi |
| Camera Viewers | personal | Frigate |
| Vaultwarden Users | personal | Vaultwarden |
| App Operators | operators | DDNS Updater, Frigate, Home Assistant, Karaoke Eternal, Komodo, Mindwtr, Mousehole, Openfit, Prowlarr, qBittorrent, qui, Radarr, Sonarr, Vaultwarden, Z-Wave |

BookOrbit has its own confidential authorization-code client and supplied RSA
signer. Its only access binding is `Books Users`; it does not inherit the
operator group or assign BookOrbit roles from token claims. Keep the stable
`bookorbit` issuer and subject. Allow only the exact authorization callbacks
`https://books.diloreto.com/oauth2-callback` for browsers and
`bookorbit://oauth2-callback` for the native app.
Uchiyomi has a separate create-only OIDC application, client and signer in the
same authorities. `Uchiyomi Users` controls login, and the signed `App Operators`
group claim maps the in-app admin role. Uchiyomi X has a separate OIDC client
and signer and a single exact-user login binding. Its `App Operators` claim
maps the in-app admin role, not access; neither another operator nor an
Authentik administrator gains access by group membership. These grants do not
alter Authentik administrator membership.
Removing any managed application/provider requires explicit reviewed destroy
actions, never orphaned state entries.

`App Operators` grants application access, not in-application administrator roles,
except when Uchiyomi maps its signed OIDC group claim to its native admin role.
`authentik Admins` and its independently administered membership grant Authentik
administration only; application bindings do not reference that group. Shared
applications combine their specific access group and `App Operators` using `any`
(OR). Jellyfin and Seerr retain the media group rather than an operator binding.
Direct-user exceptions are not retained alongside entitlement groups: they
would bypass membership removal.
GOST keeps its separate exact service-account binding.

Nextcloud has its own confidential authorization-code OIDC client and supplied
RSA signer (`nextcloud-oidc.pem`), with backchannel logout and strict
authorization/post-logout redirect URIs. Its only access binding is
`Nextcloud Users` (`personal`); Nextcloud maps `preferred_username` with
`unique-uid=0` and `group-provisioning=0` so existing user IDs, data ownership,
and the designated operator's local Nextcloud `admin` membership remain
preserved while Authentik and Nextcloud's group-whitelist login gate restrict
access to `Nextcloud Users`. Independent recovery remains available via `occ`
over Tailscale SSH.

OpenFit has its own confidential authorization-code OIDC client and supplied
RSA signer (`openfit-oidc.pem`), allowing only the exact Better Auth callback
`https://openfit.diloreto.com/api/auth/callback/authentik`. Its only access
binding is `App Operators` (`operators`). OpenFit runs as non-root UID/GID
`1000:1000` with `OPENFIT_DISABLE_REGISTRATION=true`,
`OPENFIT_DISABLE_EMAIL_PASSWORD_REGISTRATION=true`,
`OPENFIT_OIDC_1_ALLOW_ACCOUNT_CREATION=false`, no `OPENFIT_ADMIN_USER`/
`OPENFIT_ADMIN_PASSWORD_FILE` local seeding, and a Traefik
`openfit-deny-local-auth` rule blocking local email sign-in/sign-up/registration
endpoints on public ingress.

OpenStudy (`https://study.diloreto.com`) has its own confidential
authorization-code client and supplied RSA signer (`openstudy-oidc.pem`), with
the exact Better Auth callback `https://study.diloreto.com/api/auth/callback/oidc`.
Its only access binding is one exact user, `direct_users.openstudy` in
`identities.sops.json`. OpenStudy creates a User for anyone Authentik admits, so
this binding is what limits who can use it: to admit someone else, change the
binding, not the app. It runs in `oidc` mode, which turns its local sign-in off.
`OPENSTUDY_OIDC_ISSUER` keeps Authentik's trailing slash because OpenStudy
compares it exactly. Do not change the issuer, client ID or origin once Users exist.

qui (`https://qui.ts.diloreto.com`), the tailnet-only qBittorrent UI, has its own
confidential authorization-code client and supplied RSA signer (`qui-oidc.pem`),
with the exact callback `https://qui.ts.diloreto.com/api/auth/oidc/callback`. Its
only access binding is `App Operators`. qui gives every admitted identity full
control of qBittorrent, so this binding is the authorization boundary. Its local
setup is off, and Traefik's `qui-deny-local-auth` rule blocks its password login,
which only Ansible uses.

The [controller source check](../scripts/controller/test-authentik-tofu-foundation.py)
checks Nextcloud's discovery URL and OpenFit's, OpenStudy's and qui's issuers against each Authentik
application's `slug` and its linked per-provider OAuth client in the same
checkout. It also checks Nextcloud's and OpenFit's configured client IDs, both
apps' strict redirects, and that Compose does not inject OpenFit's client secret
as a raw environment variable. `authentik` in the Nextcloud backchannel logout
and OpenFit callback paths is the app-local identifier, not the public issuer
slug. The [credential-delivery test](../scripts/controller/test-compose-credential-files.py)
verifies that OpenFit's real startup script fails closed without its mounted
secret files and that UID `1000` in the pinned OpenFit image reads both
Ansible-rendered secret files via `OPENFIT_BETTER_AUTH_SECRET_FILE` and
`OPENFIT_OIDC_1_CLIENT_SECRET_FILE`.

These tests do not compare live Authentik or deployed application state. Review
provider and consumer changes together and verify live sign-in separately after
deployment.

Every username must resolve to a distinct user. Managed application groups carry
no Authentik RBAC roles; administrator/break-glass memberships remain independently
administered. Group updates send a complete membership list:
serialize applies against manual membership edits and review removals as access
changes, even when the resource itself is not being deleted. After invitation
enrollment, add the admitted user's username to desired membership before the next
apply; otherwise Git-authoritative convergence will propose removing that new
member. Adding a user to `family` grants both media and karaoke entitlements;
review the complete access matrix when changing a shared membership set. Enrollment's runtime addition is not a persistent membership authority.

The invitation-enrollment flow requires an invitation before collecting account
fields, creates active external users in Jellyfin, then logs them in. Individual
invitations are transient and are not OpenTofu-owned. The identification stage has
no public enrollment link. Enrollment prompt stages deliberately retain their
existing empty password-validation-policy lists; adoption does not attach the
password-change policy to onboarding or strengthen authentication implicitly.

The shared identification stage references the owned passwordless validation stage.
WebAuthn setup requires resident keys and keeps its configured attempt limit.
Default MFA validation retains `not_configured_action = "skip"`; owning that stage
does not make MFA enrollment mandatory. Unchanged shared password/login stages and
stock flows remain data-source references rather than additional writers. The
identification stage also retains its owned passwordless-flow selector.

Provider 2026.8.0 writes login-stage `network_binding` and `geoip_binding` but
omits both from its reader. Lifecycle exclusions avoid false import updates,
so a clean plan cannot verify either field. Compare both live values to Git
independently. Remove these exclusions only with a provider version that
round-trips the fields and a fresh complete plan.

## System and notification boundaries

The default brand's supported selectors and all provider-exposed system settings
are explicit desired state. In particular, the effective `core_default_app_access`
flag is preserved rather than inherited from the provider's different default.
Application access bindings remain separately owned and must still be evaluated.

The pinned provider does not expose the native system settings `base_url` and
`impersonation_require_reason`, or the brand's `flow_request` and `flow_user_switch`
fields. These remain Authentik-owned; do not claim complete ownership of their
containing native documents. SMTP/runtime configuration and outpost container
execution remain Compose/SOPS-owned. Stock mappings, built-in source, internal JWT
certificate and routine schedules remain native-owned. Notification rules are
outside this root; a change to their recipient policy requires separate approval.

## Signing material

Dedicated OIDC signing certificates (`bookorbit-oidc.pem`,
`komodo-oidc.pem`, `nextcloud-oidc.pem`, `openfit-oidc.pem`, `openstudy-oidc.pem`, `qui-oidc.pem`,
`uchiyomi-oidc.pem`, `uchiyomi-x-oidc.pem`, and `vaultwarden-oidc.pem`) are
public certificate material
whose private keys are authoritative in the separately encrypted
`signing-keys.sops.json`, decrypted in memory by Terragrunt's native
`sops_decrypt_file()` into `var.authentik_signing_keys`. The provider's private-key
read must succeed before planning; its reader silently omits key data on an
unsuccessful private-key export, which would otherwise cause a false update.
Keep remote state, saved plans and all decrypted inputs protected. Configuration
preserves the native export representation and adds the pinned reader's newline.
API-created material is trimmed on ingestion; keep the supplied public PEM and
encrypted private-key text trimmed to match their respective exports. Representation
qualification must prove identical certificate/key content and a fresh no-op plan,
not apply an unexplained rewrite.

OAuth client secrets and the LDAP bind/TLS material retain their independent
`client-secrets.sops.json` authority. Any signing-key rotation is a separate
reviewed change requiring consumer/JWKS and fresh-login verification. The
certificate resource manages supplied material, not issuance or automatic renewal.
Removing a managed certificate or declaration must produce a reviewed destroy
plan, never an orphaned state entry.

## Controller permissions

The owner-only [`authentik-access` OpenTofu root](../infrastructure/tofu/authentik-access)
owns the two controller service accounts (`home-lab-opentofu-plan` and
`home-lab-opentofu-apply`), their two controller roles, their exact role
assignments, their declared global and object grants, and their native
[Initial Permissions](https://docs.goauthentik.io/users-sources/access-control/initial_permissions/).
The normal controller identities must not be able to modify these accounts, roles,
grants, or state. Token issuance remains independently bootstrapped. Assign
`home-lab-opentofu-authentik-apply` only to `home-lab-opentofu-apply` and
`home-lab-opentofu-managed-group-read` (the shared refresh role) only to
`home-lab-opentofu-plan` and `home-lab-opentofu-apply`; neither account belongs
to any group, and neither role may be assigned to a group. Independently verify
all effective grants; OpenTofu manages tracked grants, not arbitrary manual grants
added directly to a role outside state. See [owner operations](operations.md#authentik-controller-permissions).

Applications have model-wide lifecycle grants. Other admitted models get global
`add` where needed and object-scoped writes. Existing objects get scoped grants
by the IDs pinned in [`desired.json`](../infrastructure/tofu/authentik/desired.json)
or independently adopted by exact ID. Initial Permissions gives newly created
objects their scoped grants automatically; the shared refresh role must already
be on the apply account when it creates them. Stock lookup dependencies and
provider-exposed singleton settings retain explicit permissions. New applications,
bindings, groups, providers and signers of an admitted type need no per-object
owner run. Adding a model is a reviewed access-root change.

Application-group membership and binding writes do not extend to Authentik admins.
Managed certificates allow private-key export to both controller accounts, not
for independently owned certificates. The shared refresh role has scoped OAuth
provider `change` because Authentik hides client secrets without it. The plan
credential is therefore mutating; see [security](security.md#opentofu-state-and-plans).
Blueprint writes, RBAC assignment, admin groups, controller roles and accounts,
and human users' write access are outside ordinary apply authority. Changes that
need role assignment or dedicated service-identity creation/removal (including
LDAP search-role grants) require independent owner review of the exact saved plan
and an owner-run apply; routine updates to the declared service accounts remain
object-scoped. Permission to delete is not approval to delete: inspect and
approve every destructive OpenTofu plan separately.
