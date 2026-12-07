# Home-lab deployment

Deployment distinguishes the reviewed application source chosen for a run from
the controller and host primitives that converge, lock, and back up production
state.

## Deployment & credentials

**Selected application source**:
The reviewed application configuration and encrypted credential authorities
chosen for one deployment.

**Credential authority**:
One named encrypted secret source (production, Authentik OIDC, download
clients, or CLI proxy) decrypted on demand into non-cacheable play facts. Its
key rules (`sops_authority_key_rules`) are checked once at decryption, so
consumers only check that the keys they need are present.
_Avoid_: secret file, vault, env blob

**Credential manifest**:
The declarative mapping between encrypted credential authorities and the
host-resident secret files mounted into Compose containers.
_Avoid_: secret list, binding config

**Managed publication**:
Replacement of deployment-owned application configuration and credentials,
including refreshing the running consumers affected by those replacements.

**Host lock**:
The single exclusive lock on the Docker host that serializes Compose mutations,
database-password recreations, Borgmatic captures, and image pruning.
_Avoid_: deploy lock, mutex file

**Mutation admission**:
The pre-change gate required before an interactive host mutation: explicit
operator confirmation, backup admission, and live Compose observation. Every
mutating role requires the admission in the same play, whatever tags are selected.
_Avoid_: preflight boilerplate, safety check

**Owner-bound mutation**:
A Docker-host change executed inside one continuous production ownership
window: active state observation, host-lock acquisition, backup admission, the
mutation itself, and post-change verification.

**Private provider session**:
A fresh, mode-0700 temporary directory outside Git created for one non-AWS
OpenTofu run to hold decrypted credentials and plan inputs, never reused across
runs.

**Wolf image-update lifecycle**:
The admitted change of Wolf's persisted application image references, complete
only when its writer is healthy and the changed configuration is verified.

## Backup & recovery

**Host backup capture**:
One host-locked Borgmatic archive run covering declared application state and
database dumps, followed by local-success publication.
_Avoid_: backup script, snapshot job

**Backup admission**:
A current-run decision that both local Borgmatic repositories and the offsite
Proton Drive mirror satisfy the age window for the requested admission class
(strict or routine). Ansible observation and Komodo deploys share one stamp check.
_Avoid_: freshness check, backup receipt

**Offsite mirror**:
The guarded rclone copy of the local games Borg repository to Proton Drive,
admitted only when the local repository and recent local capture stamp are
present and fresh.
_Avoid_: cloud backup, replica sync
