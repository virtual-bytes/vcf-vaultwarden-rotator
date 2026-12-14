#!/usr/bin/env bash
# Set BW_PASSWORD in /etc/vcf-rotator/bw.env safely:
#   1. you type the master password (hidden)
#   2. it is tested by logging in to the vault (throwaway CLI data dir)
#   3. only if that works, it is written to bw.env (quoted for systemd)
#   4. the value systemd hands the service is compared with what you typed
# Never prints the password or a session key.
#   sudo bash rotator/tools/set-bw-password.sh <service-account-email>
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
EMAIL=${1:?usage: set-bw-password.sh <service-account-email>}
F=/etc/vcf-rotator/bw.env
SERVER=$(python3 -c 'import tomllib;print(tomllib.load(open("/etc/vcf-rotator/config.toml","rb"))["vault"]["server"])') \
  || { echo "cannot read [vault] server from /etc/vcf-rotator/config.toml" >&2; exit 1; }

read -rsp "Master password for $EMAIL (hidden): " PW; echo
read -rp  "Authenticator code if two-step login is on (else Enter): " CODE
[[ -n "$PW" ]] || { echo "empty password, nothing changed"; exit 1; }

D=$(mktemp -d); trap 'BITWARDENCLI_APPDATA_DIR=$D bw logout >/dev/null 2>&1; rm -rf "$D"; unset PW' EXIT
export BITWARDENCLI_APPDATA_DIR=$D NODE_NO_WARNINGS=1 BW_NOINTERACTION=true
bw config server "$SERVER" >/dev/null 2>&1
args=(login "$EMAIL" --passwordenv BWTEST --raw)
[[ -n "$CODE" ]] && args+=(--method 0 --code "$CODE")
if ! err=$(BWTEST="$PW" bw "${args[@]}" 2>&1 >/dev/null); then
  echo "Vault rejected it: $(printf '%s\n' "$err" | grep -v '^\s*$' | tail -1)"
  echo "bw.env NOT changed."; exit 1
fi
echo "Vault login with this password: OK"

# Quote for systemd EnvironmentFile: "..." with \ and " escaped; $ is literal there.
q=${PW//\\/\\\\}; q=${q//\"/\\\"}
cp -p "$F" "$F.bak"
grep -v '^BW_PASSWORD=' "$F.bak" > "$F.new"
printf 'BW_PASSWORD="%s"\n' "$q" >> "$F.new"
chmod 600 "$F.new"; chown root:root "$F.new"; mv "$F.new" "$F"

want=$(printf %s "$PW" | sha256sum | cut -d' ' -f1)
got=$(systemd-run --quiet --pipe --wait --collect --uid=vcf-rotator -p EnvironmentFile="$F" \
      /bin/sh -c 'printf %s "$BW_PASSWORD" | sha256sum' | cut -d' ' -f1)
if [[ "$want" == "$got" ]]; then
  rm -f "$F.bak"
  echo "bw.env updated; the service receives exactly the password you typed."
else
  mv "$F.bak" "$F"
  echo "Mismatch after writing: bw.env restored to its previous content."; exit 1
fi

# Drop the rotator's cached login so it starts clean with the right password.
rm -rf /var/lib/vcf-rotator/bw/* 2>/dev/null
echo "Cleared the rotator's cached vault login."
