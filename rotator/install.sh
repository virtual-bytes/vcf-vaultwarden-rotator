#!/usr/bin/env bash
# Install vcf-rotator on an internal admin host that reaches BOTH VCF Operations
# (and SDDC Manager, for import) and your Vaultwarden server.
#
#   sudo bash rotator/install.sh /path/to/root-ca.pem
#
# Installs the Bitwarden CLI (pinned, from npm) if missing, a vcf-rotator system
# user, the script, config templates and systemd units. Safe to re-run: never
# overwrites config.toml, bw.env or ca.pem. Does NOT enable the timer.
set -Eeuo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
BW_VERSION=${BW_VERSION:-2026.11.2}
CA=${1:-}
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

python3 -c 'import sys; assert sys.version_info >= (3, 11), "needs Python 3.11+"'

if ! command -v bw >/dev/null; then
  command -v npm >/dev/null || { echo "npm not found: install Node.js 22+ or the standalone bw build" >&2; exit 1; }
  npm install -g --no-fund --no-audit "@bitwarden/cli@$BW_VERSION"
fi
BW=$(command -v bw)
echo "bw $(NODE_NO_WARNINGS=1 "$BW" --version 2>/dev/null) at $BW"

id vcf-rotator >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/vcf-rotator \
  --no-create-home --shell /usr/sbin/nologin vcf-rotator
install -d -m 755 -o root -g root /opt/vcf-rotator
install -m 644 -o root -g root "$SRC/vcf_rotator.py" /opt/vcf-rotator/vcf_rotator.py
install -d -m 750 -o root -g vcf-rotator /etc/vcf-rotator
install -d -m 700 -o vcf-rotator -g vcf-rotator /var/lib/vcf-rotator /var/lib/vcf-rotator/bw

if [[ ! -f /etc/vcf-rotator/config.toml ]]; then
  install -m 640 -o root -g vcf-rotator "$SRC/config.example.toml" /etc/vcf-rotator/config.toml
  sed -i "s|^bw_binary = .*|bw_binary = \"$BW\"|" /etc/vcf-rotator/config.toml
fi
[[ -f /etc/vcf-rotator/bw.env ]] || install -m 600 -o root -g root "$SRC/bw.env.example" /etc/vcf-rotator/bw.env
if [[ -n "$CA" && ! -f /etc/vcf-rotator/ca.pem ]]; then
  openssl x509 -in "$CA" -noout >/dev/null || { echo "$CA is not a PEM certificate" >&2; exit 1; }
  install -m 644 -o root -g root "$CA" /etc/vcf-rotator/ca.pem
  echo "CA installed: $(openssl x509 -in /etc/vcf-rotator/ca.pem -noout -subject)"
  echo "              $(openssl x509 -in /etc/vcf-rotator/ca.pem -noout -fingerprint -sha256)"
fi
[[ -f /etc/vcf-rotator/ca.pem ]] || echo "WARNING: no /etc/vcf-rotator/ca.pem yet: rerun with the CA file as argument"

install -m 644 -o root -g root "$SRC/systemd/vcf-rotator.service" "$SRC/systemd/vcf-rotator.timer" /etc/systemd/system/
systemctl daemon-reload

cat <<EOF

Installed. Next (see docs/rotator.md):
  1. sudo -e /etc/vcf-rotator/config.toml      vault server, VCF Ops and SDDC Manager hosts
  2. sudo bash rotator/tools/set-bw-password.sh <service-account-email>
     after putting BW_CLIENTID / BW_CLIENTSECRET in /etc/vcf-rotator/bw.env
  3. sudo bash rotator/tools/run-as-service.sh ids      -> sudo bash rotator/tools/set-ids.sh <collection> <item>
  4. sudo bash rotator/tools/run-as-service.sh probe
  5. sudo bash rotator/tools/run-as-service.sh import --dry-run --ask-login
  6. one test item: run --dry-run, then run --item <id> --force
  7. sudo systemctl enable --now vcf-rotator.timer   (only after Vaultwarden backups work)
EOF
