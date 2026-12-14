#!/usr/bin/env bash
# Encrypted Vaultwarden backup: consistent SQLite snapshot + keys + attachments,
# tarred and encrypted with age to a public key. The private key that can
# decrypt it is kept OFFLINE (never in this vault, never on this host).
#
# Plaintext only ever exists in /dev/shm (RAM) and is removed on exit.
# Needs: sqlite3, age, tar. Run as root (systemd timer: vw-backup.timer).
set -Eeuo pipefail
umask 077

DATA_DIR=${DATA_DIR:-/opt/vaultwarden/data}
BACKUP_DIR=${BACKUP_DIR:-/var/backups/vaultwarden}
AGE_RECIPIENTS=${AGE_RECIPIENTS:-/etc/vaultwarden-backup/recipients.txt}
KEEP_DAYS=${KEEP_DAYS:-30}
# Optional off-host copy, rsync syntax: backup@nas.example:/srv/backups/vaultwarden/
REMOTE=${REMOTE:-}

die() { echo "vw-backup: $*" >&2; exit 1; }

for bin in sqlite3 age tar; do
  command -v "$bin" >/dev/null || die "$bin is not installed"
done
[[ -f "$DATA_DIR/db.sqlite3" ]] || die "no database at $DATA_DIR/db.sqlite3"
[[ -s "$AGE_RECIPIENTS" ]] || die "no age recipients file at $AGE_RECIPIENTS"

mkdir -p "$BACKUP_DIR"
ts=$(date -u +%Y%m%dT%H%M%SZ)
out="$BACKUP_DIR/vaultwarden-$ts.tar.age"
work=$(mktemp -d /dev/shm/vw-backup.XXXXXX)
trap 'rm -rf -- "$work"; rm -f -- "$out.partial"' EXIT

# 1. Database: online backup API, safe while Vaultwarden is running (WAL mode).
sqlite3 "$DATA_DIR/db.sqlite3" ".timeout 10000" ".backup '$work/db.sqlite3'"
check=$(sqlite3 "$work/db.sqlite3" "PRAGMA integrity_check;")
[[ "$check" == "ok" ]] || die "integrity check failed on snapshot: $check"

# 2. Everything else that matters. rsa_key* signs logins (lose it and every
#    client must log in again); attachments/sends hold encrypted files.
#    config.json exists only once the admin page has saved settings, and
#    attachments/sends only once used, so each is copied only if present.
shopt -s nullglob
for item in "$DATA_DIR"/rsa_key* "$DATA_DIR"/config.json "$DATA_DIR"/attachments "$DATA_DIR"/sends; do
  [[ -e "$item" ]] || continue
  cp -a -- "$item" "$work/"
done
shopt -u nullglob
ls "$work"/rsa_key* >/dev/null 2>&1 \
  || echo "vw-backup: WARNING: no rsa_key in $DATA_DIR; after a restore every client must log in again" >&2

# 3. Record what is inside, so a restore test can compare.
{
  echo "created_utc=$ts"
  echo "host=$(hostname -f 2>/dev/null || hostname)"
  echo "users=$(sqlite3 "$work/db.sqlite3" 'SELECT count(*) FROM users;')"
  echo "ciphers=$(sqlite3 "$work/db.sqlite3" 'SELECT count(*) FROM ciphers;')"
  echo "organizations=$(sqlite3 "$work/db.sqlite3" 'SELECT count(*) FROM organizations;')"
} > "$work/MANIFEST"

# 4. Encrypt straight from RAM to disk.
tar -C "$work" -cf - . | age -R "$AGE_RECIPIENTS" -o "$out.partial"
mv -- "$out.partial" "$out"
(cd "$BACKUP_DIR" && sha256sum "${out##*/}" > "${out##*/}.sha256")   # relative name: still checks after copying elsewhere

# 5. Retention.
find "$BACKUP_DIR" -maxdepth 1 -name 'vaultwarden-*.tar.age*' -mtime +"$KEEP_DAYS" -delete

# 6. Off-host copy (encrypted, so any storage will do, Nextcloud included).
if [[ -n "$REMOTE" ]]; then
  rsync -a --chmod=F600 -- "$out" "$out.sha256" "$REMOTE"
fi

echo "vw-backup: wrote $out ($(du -h "$out" | cut -f1)); $(grep -E '^(users|ciphers)=' "$work/MANIFEST" | tr '\n' ' ')"
