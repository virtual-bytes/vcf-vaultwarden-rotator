#!/usr/bin/env bash
# Check /etc/vcf-rotator without printing any secret.
#   sudo bash rotator/tools/check-config.sh
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
ok=1
echo "== /etc/vcf-rotator/bw.env  ($(stat -c '%U:%G %a' /etc/vcf-rotator/bw.env))"
for k in BW_CLIENTID BW_CLIENTSECRET BW_PASSWORD; do
  line=$(grep -E "^${k}=" /etc/vcf-rotator/bw.env | tail -1)
  v=${line#*=}; v=${v%\"}; v=${v#\"}
  if [[ -z "$line" || -z "$v" ]]; then echo "  $k: MISSING"; ok=0
  elif [[ "$v" == *CHANGE-ME* ]]; then echo "  $k: still CHANGE-ME"; ok=0
  elif [[ "$v" =~ [[:space:]]$ || "$v" =~ ^[[:space:]] ]]; then echo "  $k: set, but has leading/trailing spaces"; ok=0
  else
    case $k in
      BW_CLIENTID) [[ "$v" =~ ^user\.[0-9a-f-]{36}$ ]] && echo "  $k: set (user.<uuid> format ok)" \
                   || { echo "  $k: set, but not in user.<uuid> format"; ok=0; } ;;
      *) echo "  $k: set" ;;
    esac
  fi
done
[[ $(grep -cE '^(BW_CLIENTID|BW_CLIENTSECRET|BW_PASSWORD)=' /etc/vcf-rotator/bw.env) -eq 3 ]] || { echo "  duplicate or missing lines"; ok=0; }

echo "== /etc/vcf-rotator/config.toml  ($(stat -c '%U:%G %a' /etc/vcf-rotator/config.toml))"
python3 - <<'EOF' || ok=0
import tomllib, sys
c = tomllib.load(open("/etc/vcf-rotator/config.toml", "rb"))
bad = 0
for sec, key in (("vault","server"),("vault","collection_id"),("vault","ops_credential_item"),("vault","bw_binary"),("ops","host"),("ops","ca_bundle")):
    v = str(c.get(sec, {}).get(key, ""))
    flag = "  <-- fill in" if (not v or "CHANGE-ME" in v) else ""
    bad |= bool(flag)
    print(f"  [{sec}] {key} = {v}{flag}")
sys.exit(1 if bad else 0)
EOF
[[ $ok -eq 1 ]] && echo "RESULT: complete" || echo "RESULT: incomplete"
