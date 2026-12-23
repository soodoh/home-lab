# Recyclarr configuration

Compose mounts `configs/`, `includes/`, `custom-formats/` and `settings.yml`
read-only from Git. Native state and resource checkouts remain in `/srv/home-lab-state/recyclarr-data`;
API keys come from the separate `/config/secrets.yml` credential mount.
Recyclarr remains the sole writer of Arr quality profiles and custom formats.
Restic and the `media` recovery group include these live configuration directories
under `/srv/docker-compose/current/services/data/recyclarr`.

The local includes deliberately retain the existing named profiles, quality
ordering and score sets. They are native Recyclarr configuration, not downloaded
include-template IDs or guide-backed profiles: adopting guide-backed profiles
would also change Radarr language selection and enable additional format groups.
Upstream include provenance is recorded in each file; their MIT license is here.
Custom-format definitions and their default scores still follow TRaSH Guides.
Review the complete `recyclarr sync --preview` before approving a normal sync.

Sonarr's two profiles share one instance-wide `series` quality definition. An
anime profile does not have independent size limits.

URLs retain native `!env_var` references, and API keys retain native `!secret`
references. Configuration changes require reviewed deployment; editing the
shadowed appdata `configs` or `includes` directories is not convergence.

## Anime dual audio

An upgrade must not replace Japanese + English audio with anything else in the
1080p tier. Sonarr compares quality before score, so Bluray and WEB 1080p share
one quality group. `custom-formats/sonarr` holds the formats TRaSH does not have:

- `dual-audio-unlabelled` scores files by their actual audio languages. TRaSH's
  format only reads the release name, which Sonarr can lose after a rename. The
  two exclude each other; keep the label regex identical in all copies.
- `dual-audio-bluray*` keep dual Bluray ahead of dual WEB.
- `dual-audio-*-offset` cancel the LQ and AV1 penalties for files already
  imported with both languages. New releases from those groups stay rejected.
  Add a group to the LQ offset after manually importing its dual files.
- `non-english-dual-groups` rejects groups whose `DUAL` means Portuguese.

Lower resolutions remain separate, so a 1080p release still replaces a 480p dual
file. Manual imports bypass all scoring. Recyclarr reads local formats at start;
restart it after changing them.
