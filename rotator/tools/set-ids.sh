#!/usr/bin/env bash
# Write collection_id and ops_credential_item into /etc/vcf-rotator/config.toml.
#   sudo bash rotator/tools/set-ids.sh <collection-uuid> <ops-login-item-uuid>
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
[[ $# -eq 2 && $1 =~ $uuid && $2 =~ $uuid ]] || { echo "usage: set-ids.sh <collection-uuid> <item-uuid>" >&2; exit 2; }
F=/etc/vcf-rotator/config.toml
sed -i -e "s|^collection_id = .*|collection_id = \"$1\"|" \
       -e "s|^ops_credential_item = .*|ops_credential_item = \"$2\"|" "$F"
grep -E '^(collection_id|ops_credential_item) = ' "$F"
