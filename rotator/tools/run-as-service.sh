#!/usr/bin/env bash
# Install the current vcf_rotator.py, then run one command as the vcf-rotator
# service user with its secrets.
#   sudo bash rotator/tools/run-as-service.sh ids|probe|status|import|run|resolve|reset ...
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
if ! cmp -s "$SRC/vcf_rotator.py" /opt/vcf-rotator/vcf_rotator.py; then
  install -m 644 -o root -g root "$SRC/vcf_rotator.py" /opt/vcf-rotator/vcf_rotator.py
  echo "(installed updated vcf_rotator.py)"
fi
exec systemd-run --quiet --pty --wait --collect --uid=vcf-rotator --gid=vcf-rotator \
  -p EnvironmentFile=/etc/vcf-rotator/bw.env -p UMask=0077 \
  -E HOME=/var/lib/vcf-rotator -E VCF_ROTATOR_CONFIG=/etc/vcf-rotator/config.toml \
  -E NODE_NO_WARNINGS=1 \
  /usr/bin/python3 /opt/vcf-rotator/vcf_rotator.py "$@"
