# Recovery

Recovery uses native **Borgmatic / BorgBackup** archives stored in three locations:

1. **Local primary (SSD):** `/mnt/games/borg/home-lab`
2. **Local secondary (NFS/ZFS):** `/mnt/storage/borg/home-lab`
3. **Offsite mirror (Proton Drive via direct rclone sync):** `Backups/home-lab-borg`

The [managed Borgmatic template](../ansible/roles/borgmatic_backup/templates/config.yaml.j2) defines the captured files, exclusions and native PostgreSQL, MariaDB, MongoDB and SQLite database hooks. Inspect the chosen archive rather than assuming it contains every application file or that older archives use the current layout.

Retention is configured in `ansible/roles/borgmatic_backup/templates/config.yaml.j2` (`keep_daily: 7`, `keep_weekly: 5`, `keep_monthly: 12`) with weekly repository checks, biweekly archive checks, and monthly full cryptographic data verification.

## Credentials required for recovery

Recover these from independent offline custody (never stored in Git):

- Borg repository passphrase (on `docker-host`: `/etc/home-lab/borg/passphrase`)
- Exported Borg repokeys (belt-and-suspenders if a repo `config` file is damaged; normal restores need only the passphrase)
- Proton Drive `rclone.conf` (needed only when recovering from Proton Drive)
- SOPS `age` identity (for decrypting tracked secrets in Git)

## Managed Compose publication coverage

Managed Borgmatic capture includes rendered `/etc/docker-compose/production.env`,
`/etc/docker-compose/credentials`, and `/etc/komodo/secrets`. It does not include
installed Compose source or the active record, journal, and before-images under
`/var/lib/home-lab/publication`. Recover the reviewed Compose revision and SOPS
ciphertext from Git, using the independently held age identity. If publication
was interrupted, preserve nonterminal journals and before-images in protected
storage on the host until [live inspection](../docs/operations.md#managed-publication)
resolves the transaction. An archive alone cannot recover exact publication
state or prove which revision was active.

## 1. Observe current backups

```sh
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/observe.yml --tags backups
```

This uses the installed Backup admission checker: `games` must be at most 24h
old in strict (the default) or 48h in routine, and both `nfs` and the Proton
mirror stamp at `/var/lib/proton-backup/last-sync.json` must be at most 48h old
in either class. Admission refuses missing, stale or invalid evidence, and
timestamps more than the allowed 0.5h into the future after age rounding. The
Komodo dispatcher requests a fresh decision under Host lock (routine for
compatible active source, strict for a newly approved render). A still-fresh
prior Proton mirror qualifies independently of
whether today's mirror has run. This observation does not start a capture or
prove restore integrity. See [operations](../docs/operations.md#automatic-compose-updates)
for installation and Periphery qualification.

## 2. Stage a private restore from local or NFS

Run these commands in a root shell on the backup host. Use an existing root-owned, non-symlink directory at `/srv/home-lab-recovery/` with mode `0700`; confirm it has enough free space for the intended extraction. The example uses `games`; for NFS, change both `repo` to `/mnt/storage/borg/home-lab` and `label` to `nfs` before listing.

```sh
umask 077
repo=/mnt/games/borg/home-lab
label=games
export BORG_PASSCOMMAND='cat /etc/home-lab/borg/passphrase'
borg list --json "$repo"
```

Choose the exact archive name (`name` in the output) for the recovery point. List that archive's contents into a private workspace before extracting it:

```sh
archive='<exact archive name from the listing>'
work=$(mktemp -d /srv/home-lab-recovery/borg-restore-XXXXXXXX) || exit 1
borg list --json-lines "${repo}::${archive}" > "$work/archive-members.jsonl" || exit 1
```

Inspect `archive-members.jsonl` privately. Its `path` values are archive-relative (no leading slash). For Wolf, find the profile actually recorded under `mnt/games/wolf/profile-data/` and identify the settings and saves you need. The current Wolf profile selection may differ; it does not tell you which profile is in an old archive. Only the selected profile subtrees are captured; exclusions such as RetroArch thumbnails and adjacent profiles should not be expected there. Live emulator saves are best-effort.

Extract the same archive from the same repository, into an empty private directory. The command extracts the full archive; to limit it, append `--path` with an archive-relative path from the listing.

```sh
mkdir -m 0700 "$work/extracted" || exit 1
/opt/borgmatic/bin/borgmatic --config /etc/borgmatic/config.yaml extract \
  --repository "$label" \
  --archive "$archive" \
  --destination "$work/extracted"
```

## 3. Recover from Proton Drive (offsite)

Proton Drive holds a direct `rclone` mirror of `/mnt/games/borg/home-lab` (no chunker overlay required). Pull the repository to a private local directory first, then verify and extract with stock `borg`:

```sh
umask 077
work=$(mktemp -d /srv/home-lab-recovery/proton-restore-XXXXXXXX)
chmod 0700 "$work"

RCLONE_CONFIG=/path/to/rclone.conf rclone copy \
  "proton-backup:Backups/home-lab-borg" \
  "$work/repo"

BORG_PASSCOMMAND="cat /path/to/borg-passphrase" borg check "$work/repo"
BORG_PASSCOMMAND="cat /path/to/borg-passphrase" borg list "$work/repo"
mkdir -m 0700 "$work/extracted"
(cd "$work/extracted" && BORG_PASSCOMMAND="cat /path/to/borg-passphrase" borg extract "$work/repo::<archive-name>")
```

## 4. Inspect the staged restore

Check the staged files against the archive listing. Keep the listing, profile identifiers, credentials and recovered data private. For a native SQLite SQL dump identified in the listing, load it into a fresh database **in staging** and confirm `PRAGMA integrity_check;` returns `ok`.

The native recovery test covers selected Wolf settings and a save, excluded thumbnails and an adjacent profile, and a synthetic SQLite dump. It uses disposable local repositories; it does not verify live save consistency, the offsite mirror or production activation. Do not copy staged files over live paths or import into live databases as part of this procedure.
