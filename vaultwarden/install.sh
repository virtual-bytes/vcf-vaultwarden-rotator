#!/usr/bin/env bash
# Root setup for Vaultwarden on a Debian/Ubuntu Docker host.
#
#   cp vaultwarden/.env.example vaultwarden/.env   # fill it in
#   sudo bash vaultwarden/install.sh
#
# Safe to run again (also after updating this repo): it reinstalls compose.yaml
# and the backup scripts, but never overwrites an existing .env, secrets.env,
# backup.env or the data directory.
set -Eeuo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)
DEST=${DEST:-/opt/vaultwarden}
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
command -v docker >/dev/null || { echo "Docker is not installed" >&2; exit 1; }
getent group docker >/dev/null || { echo "no 'docker' group on this host" >&2; exit 1; }

echo "== packages"
DEBIAN_FRONTEND=noninteractive apt-get install -y -q sqlite3 age rsync >/dev/null
echo "sqlite3 $(sqlite3 --version | cut -d' ' -f1), age $(age --version)"

echo "== system user"
if ! id vaultwarden >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
          --shell /usr/sbin/nologin vaultwarden
fi
VW_UID=$(id -u vaultwarden); VW_GID=$(id -g vaultwarden)
echo "vaultwarden = $VW_UID:$VW_GID"

echo "== $DEST"
install -d -m 755 -o root -g root "$DEST"
install -m 644 -o root -g root "$SRC/compose.yaml" "$DEST/compose.yaml"
install -m 644 -o root -g root "$SRC/secrets.env.example" "$DEST/secrets.env.example"
if [[ ! -f "$DEST/.env" ]]; then
  [[ -f "$SRC/.env" ]] || { echo "create $SRC/.env from .env.example first" >&2; exit 1; }
  install -m 660 -o root -g docker "$SRC/.env" "$DEST/.env"
else
  echo "$DEST/.env exists, kept"
fi
# The container runs as the vaultwarden user. .env is editable by the docker
# group (which is root-equivalent on this host anyway), so day-to-day changes
# such as closing signups need no sudo.
new=$(sed -e "s/^VW_UID=.*/VW_UID=$VW_UID/" -e "s/^VW_GID=.*/VW_GID=$VW_GID/" "$DEST/.env")
printf '%s\n' "$new" > "$DEST/.env"
chown root:docker "$DEST/.env"; chmod 660 "$DEST/.env"
install -d -m 700 -o "$VW_UID" -g "$VW_GID" "$DEST/data"

echo "== backup scripts and timer"
install -m 750 -o root -g root "$SRC/backup/vw-backup.sh" "$SRC/backup/vw-restore.sh" /usr/local/sbin/
install -d -m 700 -o root -g root /etc/vaultwarden-backup /var/backups/vaultwarden
if [[ ! -f /etc/vaultwarden-backup/backup.env ]]; then
  cat > /etc/vaultwarden-backup/backup.env <<EOF
DATA_DIR=$DEST/data
BACKUP_DIR=/var/backups/vaultwarden
KEEP_DAYS=30
# REMOTE=backup@nas.example.com:/srv/backups/vaultwarden/
EOF
  chmod 600 /etc/vaultwarden-backup/backup.env
fi
install -m 644 -o root -g root "$SRC/systemd/vw-backup.service" "$SRC/systemd/vw-backup.timer" /etc/systemd/system/
systemctl daemon-reload
if [[ -s /etc/vaultwarden-backup/recipients.txt ]]; then
  systemctl enable --now vw-backup.timer
  echo "backup timer enabled"
else
  echo "backup timer NOT enabled yet: put your age PUBLIC key in /etc/vaultwarden-backup/recipients.txt, then"
  echo "  sudo systemctl enable --now vw-backup.timer"
fi

echo "== done. Start it (any docker-group user):"
echo "  docker compose --project-directory $DEST up -d"
