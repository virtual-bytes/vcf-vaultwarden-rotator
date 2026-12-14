#!/usr/bin/env bash
# Restore or test-restore a Vaultwarden backup made by vw-backup.sh.
#
#   vw-restore.sh --verify  <backup.tar.age> <age-identity-file>
#       Decrypt into RAM, check the database and print the manifest.
#       Touches nothing. Run this monthly.
#
#   vw-restore.sh --restore <backup.tar.age> <age-identity-file>
#       Stop the container, move the current data dir aside
#       (data.pre-restore-<time>), put the backup in place, start again.
#
# The identity file is the offline age private key. Bring it in on a USB
# stick, or type it into a file under /dev/shm, and remove it afterwards.
set -Eeuo pipefail
umask 077

COMPOSE_DIR=${COMPOSE_DIR:-/opt/vaultwarden}
DATA_DIR=${DATA_DIR:-$COMPOSE_DIR/data}
# Owner of the restored data: the vaultwarden system user (as in .env).
VW_UID=${VW_UID:-$(id -u vaultwarden 2>/dev/null || echo 1000)}
VW_GID=${VW_GID:-$(id -g vaultwarden 2>/dev/null || echo 1000)}

die() { echo "vw-restore: $*" >&2; exit 1; }
usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

[[ $# -eq 3 ]] || usage
mode=$1 backup=$2 identity=$3
[[ "$mode" == "--verify" || "$mode" == "--restore" ]] || usage
[[ -f "$backup" ]] || die "no such backup: $backup"
[[ -f "$identity" ]] || die "no such identity file: $identity"
for bin in sqlite3 age tar; do
  command -v "$bin" >/dev/null || die "$bin is not installed"
done

if [[ -f "$backup.sha256" ]]; then
  (cd "$(dirname "$backup")" && sha256sum -c --quiet "$(basename "$backup").sha256") \
    || die "checksum mismatch: $backup"
fi

work=$(mktemp -d /dev/shm/vw-restore.XXXXXX)
trap 'rm -rf -- "$work"' EXIT

age -d -i "$identity" "$backup" | tar -C "$work" -xf -
[[ -f "$work/db.sqlite3" ]] || die "backup has no db.sqlite3"
check=$(sqlite3 "$work/db.sqlite3" "PRAGMA integrity_check;")
[[ "$check" == "ok" ]] || die "integrity check failed: $check"

echo "--- manifest"
cat "$work/MANIFEST" 2>/dev/null || echo "(none)"
echo "--- found now"
echo "users=$(sqlite3 "$work/db.sqlite3" 'SELECT count(*) FROM users;')"
echo "ciphers=$(sqlite3 "$work/db.sqlite3" 'SELECT count(*) FROM ciphers;')"
echo "organizations=$(sqlite3 "$work/db.sqlite3" 'SELECT count(*) FROM organizations;')"
ls "$work"/rsa_key* >/dev/null 2>&1 || echo "WARNING: no rsa_key in backup; clients will need to log in again"

if [[ "$mode" == "--verify" ]]; then
  echo "vw-restore: verify OK, nothing changed."
  exit 0
fi

read -r -p "Replace $DATA_DIR with this backup? Type RESTORE: " answer
[[ "$answer" == "RESTORE" ]] || die "aborted"

docker compose --project-directory "$COMPOSE_DIR" stop vaultwarden
if [[ -d "$DATA_DIR" ]]; then
  aside="$DATA_DIR.pre-restore-$(date -u +%Y%m%dT%H%M%SZ)"
  mv -- "$DATA_DIR" "$aside"
  echo "vw-restore: previous data kept at $aside"
fi
mkdir -p "$DATA_DIR"
rm -f -- "$work/MANIFEST"
cp -a -- "$work"/. "$DATA_DIR"/
chown -R "$VW_UID:$VW_GID" "$DATA_DIR"
chmod 700 "$DATA_DIR"
docker compose --project-directory "$COMPOSE_DIR" up -d vaultwarden
echo "vw-restore: restored and started. Log in from a client to confirm."
