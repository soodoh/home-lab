# Recovery

Recovery uses native **Borgmatic / BorgBackup** archives stored in three locations:

1. **Local primary (SSD):** `/mnt/games/borg/home-lab`
2. **Local secondary (NFS/ZFS):** `/mnt/storage/borg/home-lab`
3. **Offsite mirror (Proton Drive via rclone chunker):** `Backups/home-lab-borg`

Each daily run captures all application files, 15 online SQLite SQL dumps (via Borgmatic's native `sqlite_databases` hook), and 9 on-demand exports under `/var/lib/borgmatic/exports/`:

- `databases/authentik.dump` — PostgreSQL custom format (`pg_restore`)
- `databases/bookorbit.dump` — PostgreSQL custom format (`pg_restore`)
- `databases/uchiyomi.dump` & `databases/uchiyomi-x.dump` — PostgreSQL custom format (`pg_restore`)
- `databases/omada.mongo.archive` — MongoDB `mongodump --archive` (`mongorestore --archive`)
- `databases/nextcloud.sql` — MariaDB logical SQL dump (captured under `occ maintenance:mode --on`)
- `native/jellyfin.zip` — Jellyfin native backup archive
- `native/uchiyomi-engine.tachibk` & `native/uchiyomi-x-engine.tachibk` — Suwayomi native backup archives
- `manifest.json` — capture timestamp, Compose artifact SHA-256, and export byte counts

Retention is configured in `ansible/roles/borgmatic_backup/templates/config.yaml.j2` (`keep_daily: 7`, `keep_weekly: 5`, `keep_monthly: 12`) with weekly repository checks, biweekly archive checks, and monthly full cryptographic data verification.

## Credentials required for recovery

Recover these from independent offline custody (never stored in Git):

- Borg repository passphrase (on `docker-host`: `/etc/home-lab/borg/passphrase`)
- Exported Borg repokeys (belt-and-suspenders if a repo `config` file is damaged; normal restores need only the passphrase)
- Proton Drive `rclone.conf` (needed only when recovering from Proton Drive)
- SOPS `age` identity (for decrypting tracked secrets in Git)

## 1. Observe current backups

```sh
ANSIBLE_CONFIG=ansible/ansible.cfg ansible-playbook ansible/playbooks/observe-backups.yml
```

This checks the latest archive age on `games` and `nfs` (default max 24h strict / 48h routine) and the Proton mirror timestamp at `/var/lib/borg-proton/last-sync.json` (default max 48h).

## 2. Stage a private restore from local or NFS

Stage into a new private root-owned directory under `/srv/home-lab-recovery/`:

```sh
umask 077
target=$(mktemp -d /srv/home-lab-recovery/borg-restore-XXXXXXXX)
chmod 0700 "$target"

# List archives
sudo borgmatic --config /etc/borgmatic/config.yaml rlist --repository games

# Extract full archive or selected paths
sudo borgmatic --config /etc/borgmatic/config.yaml extract \
  --repository games \
  --archive latest \
  --destination "$target" \
  --path var/lib/borgmatic/exports \
  --path borgmatic/sqlite_databases \
  --path etc/docker-compose/credentials
```

For quick read-only browsing (e.g., recovering a single deleted Nextcloud file/folder):

```sh
sudo borgmatic --config /etc/borgmatic/config.yaml mount \
  --repository games --archive latest --mount-point /mnt/borg-browse
# ...copy needed files, then:
sudo borgmatic --config /etc/borgmatic/config.yaml umount --mount-point /mnt/borg-browse
```

## 3. Recover from Proton Drive (offsite)

Proton Drive holds an `rclone` 3 MiB chunker mirror of `/mnt/games/borg/home-lab`. Pull the repository to a private local directory first, then verify and extract with stock `borg`:

```sh
umask 077
work=$(mktemp -d /srv/home-lab-recovery/proton-restore-XXXXXXXX)
chmod 0700 "$work"

RCLONE_CONFIG=/path/to/rclone.conf rclone copy \
  ":chunker,remote='proton-backup:Backups',chunk_size=3MiB,hash_type=sha1,meta_format=simplejson,start_from=1,name_format=*.rclone_chunk.###,transactions=rename,fail_hard=true:home-lab-borg" \
  "$work/repo"

BORG_PASSCOMMAND="cat /path/to/borg-passphrase" borg check "$work/repo"
BORG_PASSCOMMAND="cat /path/to/borg-passphrase" borg list "$work/repo"
mkdir -m 0700 "$work/extracted"
(cd "$work/extracted" && BORG_PASSCOMMAND="cat /path/to/borg-passphrase" borg extract "$work/repo::<archive-name>")
```

## 4. Restoring databases & activation notes

- **PostgreSQL (`authentik`, `bookorbit`, `uchiyomi`, `uchiyomi-x`):** Restore `databases/*.dump` into an empty compatible Postgres database using `pg_restore`, and restore companion media/config directories from the same archive.
- **Nextcloud:** Import `databases/nextcloud.sql` into an empty MariaDB database and restore `nextcloud-config`, `nextcloud-custom-apps`, `nextcloud-themes`, and `/mnt/storage/media/nextcloud/data`. Because `config.php` is captured while maintenance mode is active, verify database and files before running `docker exec -u www-data nextcloud php occ maintenance:mode --off`.
- **SQLite apps:** Reload `borgmatic/sqlite_databases/localhost/<name>` into a fresh file with `sqlite3 <target.db> < <dump>` (without stale `-wal`/`-shm` files) and verify `PRAGMA integrity_check;`.
- **Omada:** Restore `databases/omada.mongo.archive` with `mongorestore --archive` alongside `omada-data/data/keystore`.
- **Jellyfin & Suwayomi:** Use Jellyfin's backup restore facility with `native/jellyfin.zip`, and Suwayomi's restore with `native/uchiyomi*-engine.tachibk`.
- **Production activation:** Keep staging private, stop writers before swapping production data, preserve before-images, and verify application health before removing staged recovery workspaces.
