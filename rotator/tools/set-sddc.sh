#!/usr/bin/env bash
# Add or update the [sddc] section in /etc/vcf-rotator/config.toml.
#   sudo bash rotator/tools/set-sddc.sh <sddc-manager-fqdn> [credential-item-uuid]
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
[[ $# -ge 1 ]] || { echo "usage: set-sddc.sh <sddc-manager-fqdn> [item-uuid]" >&2; exit 2; }
HOST=$1; ITEM=${2:-CHANGE-ME}
[[ "$ITEM" == CHANGE-ME || "$ITEM" =~ $uuid ]] || { echo "item id must be a uuid" >&2; exit 2; }
F=/etc/vcf-rotator/config.toml
python3 - "$F" "$ITEM" "$HOST" <<'EOF'
import re, sys
path, item, host = sys.argv[1:]
text = open(path).read()
section = f'[sddc]\nhost = "{host}"\ncredential_item = "{item}"\n'
cur = re.search(r'(?ms)^\[sddc\]\n.*?(?=^\[|\Z)', text)
keep = re.search(r'(?m)^auto_sync\s*=.*$', cur.group(0)) if cur else None
if keep:                                   # keep the operator's auto_sync choice
    section += keep.group(0) + "\n"
if re.search(r'(?m)^\[sddc\]', text):
    text = re.sub(r'(?ms)^\[sddc\]\n.*?(?=^\[|\Z)', section + "\n", text)
else:
    text = text.rstrip("\n") + "\n\n" + section
open(path, "w").write(text)
EOF
sed -n '/^\[sddc\]/,/^$/p' "$F"
