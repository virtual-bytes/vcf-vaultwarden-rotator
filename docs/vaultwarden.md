# Vaultwarden: private vault for infrastructure accounts

A Bitwarden-compatible vault, reachable only from your LAN/VPN, with encrypted
backups and a way back in when the infrastructure it runs on is down.

## Design choices

| Choice | Why |
|---|---|
| Runs on the reverse proxy's Docker network, no host port | Only the proxy can reach it. |
| Internal DNS only; proxy access list allows LAN/VPN, denies everything else | Even if the proxy's 443 is reachable from the internet, a forged `Host:` header gets 403. |
| Non-root (`vaultwarden` system user), read-only root filesystem, all capabilities dropped | Limits what a compromised container can do. |
| **No** SSO/forward-auth proxy in front | It breaks the Bitwarden apps and CLI, and the vault must open when the identity provider is the thing that's broken. Protection is the master password plus FIDO2/TOTP. |
| SQLite | One small file to back up and restore in an emergency. |
| Admin page off; secrets in an optional `secrets.env` | Vaultwarden 1.37.5+ refuses to start on an *empty* `SMTP_HOST`, so unset settings are left out, never empty. |
| Icon downloads off | Otherwise the server fetches every URL in the vault, publishing your infra hostnames in its outbound traffic. |
| Backups encrypted to an **offline** `age` key | The key that opens the backups must not live in the vault it backs up. |

**The vault runs on the infrastructure whose passwords it holds.** If the hypervisor,
the Docker host or the proxy is down, so is the server. Covering that:
1. Bitwarden desktop and mobile apps keep an encrypted offline copy you can unlock
   without the server. Keep two devices logged in.
2. A monthly password-protected export on offline media (step 9).
3. A break-glass kit (step 10).

## 1. Install

Prerequisites: a Debian/Ubuntu Docker host with Compose v2 and a reverse proxy container
(Nginx Proxy Manager, Traefik, Caddy …) on a Docker network.

```bash
cp vaultwarden/.env.example vaultwarden/.env
$EDITOR vaultwarden/.env      # VW_VERSION, VW_HOSTNAME, NPM_NETWORK (the proxy's Docker network)
sudo bash vaultwarden/install.sh
```

`install.sh` installs `sqlite3 age rsync` and creates the `vaultwarden` system user. It
sets up `/opt/vaultwarden`: `.env` is root:docker 660, so docker-group admins can close
signups without sudo, and `data/` is vaultwarden 700. It also installs the backup
scripts and units. It never overwrites `.env`, `secrets.env` or data. Set
`VW_SIGNUPS_ALLOWED=true` for now; step 5 closes it again.

## 2. DNS (internal only)

Create an A record for `VW_HOSTNAME` in your **internal** DNS, pointing at the
reverse proxy. Do not publish it in public DNS. For example, on a Windows DNS server:

```powershell
Add-DnsServerResourceRecordA -ZoneName example.com -Name vault -IPv4Address 10.0.0.10
```

## 3. Start it

```bash
cd /opt/vaultwarden
docker compose config --quiet && docker compose up -d
docker compose ps            # wait for "healthy"
docker port vaultwarden      # must print nothing: no published port
```

## 4. Reverse proxy

Nginx Proxy Manager example (other proxies: same ideas):
- Proxy host `vault.example.com` → `http://vaultwarden:8080`
- **Websockets: on** (live sync), Block Common Exploits: on, Cache Assets: off
- SSL: a certificate via the **DNS challenge** (works without a public record), Force SSL,
  HTTP/2, HSTS. The name appears in Certificate Transparency logs; a wildcard
  certificate avoids that.
- Access list: **allow** LAN/admin/VPN ranges, **deny** all.

Checks:
- From inside: `curl -sI https://vault.example.com/alive` → 200
- From outside, if the proxy is internet-facing: `curl -skI -H 'Host: vault.example.com' https://<public-ip>/` → 403

## 5. Your account, then close signups

1. Open the vault URL and create your account. Use a long passphrase you've never used elsewhere.
2. Settings → Security → **Two-step login**: FIDO2/WebAuthn plus TOTP as a backup. Save the recovery code.
3. Settings → Security → **Keys**: KDF Argon2id.
4. Set `VW_SIGNUPS_ALLOWED=false` in `/opt/vaultwarden/.env`, then run `docker compose up -d`.
   `https://vault.example.com/api/config` should then show `"disableUserRegistration": true`.

To open signups briefly later (e.g. for a service account), flip the same setting and
re-run `up -d`.

**Admin page, only when needed:**

```bash
docker run --rm -it vaultwarden/server:<VW_VERSION> /vaultwarden hash --preset owasp
```

Put `ADMIN_TOKEN='$argon2id$...'` (in **single quotes**) into `/opt/vaultwarden/secrets.env`
(root:docker 640), then `docker compose up -d`, use `/admin`, delete the line, and run `up -d` again.

## 6. Organization and collections

Create an organization (e.g. `Infra`) so a second admin can be added later. For the
rotator, create a collection (e.g. `VCF`). Suggested others:

| Collection | Examples |
|---|---|
| `Break-glass` | domain admin, DSRM, management-host ESX root, iDRAC/IPMI, `administrator@vsphere.local` |
| `VCF` | everything the rotator and `import` manage |
| `Network` | firewalls, switches, VPN |
| `Identity` | directory service accounts, IdP admin and recovery |
| `External` | DNS/registrar, ISP, API keys |

## 7. Migrating from Nextcloud Passwords (optional)

Do everything in RAM (`/dev/shm`), so plaintext never touches a disk.

1. Nextcloud Passwords → More → Backup and Restore → **Export** as CSV with **header line**
   → save to `/dev/shm/nc.csv`.
2. Convert it:
   ```bash
   python3 -I vaultwarden/tools/ncpasswords-to-bitwarden.py /dev/shm/nc.csv /dev/shm/bw.csv --org --reprompt
   ```
3. Organization → Import data → **Bitwarden (csv)**. Spot-check, then `shred -u /dev/shm/nc.csv /dev/shm/bw.csv`.
4. Empty and disable the old app, and rotate the critical credentials: treat them as possibly exposed.

## 8. Backups

```bash
# On an OFFLINE machine: the backup key pair. Print the private key, copy it to 2 USB sticks.
age-keygen -o vw-backup-key.txt
grep 'public key' vw-backup-key.txt        # age1...
```

On the Vaultwarden host:

```bash
echo 'age1...' | sudo tee /etc/vaultwarden-backup/recipients.txt
sudo -e /etc/vaultwarden-backup/backup.env      # optional REMOTE=backup@nas:/srv/backups/vaultwarden/
sudo systemctl enable --now vw-backup.timer
sudo systemctl start vw-backup.service && journalctl -u vw-backup -n 5
```

Each backup is a consistent SQLite snapshot plus keys and attachments, tarred and
encrypted to the public key. Plaintext exists only in `/dev/shm`. Because it's
encrypted, any off-host target will do.

**Monthly restore test** (offline key brought in on USB):

```bash
sudo vw-restore.sh --verify /var/backups/vaultwarden/vaultwarden-<time>.tar.age /media/usb/vw-backup-key.txt
```

`--restore` does the real thing and keeps the old data dir as `data.pre-restore-<time>`.

## 9. Monthly offline export

Tools → Export → **.json (Encrypted)** → **Password protected**, for the organization
and your personal vault. Store it on the offline USB sticks. Any Bitwarden client can
open it without your server.

## 10. Break-glass kit

Put a sealed envelope in a safe, with a second copy elsewhere:
- vault URL, account email, master password
- 2FA recovery code
- printed `age` private key, and where the backups are
- the export password
- which devices hold an offline copy

## 11. Upgrades

```bash
sudo systemctl start vw-backup.service      # backup first
# read the release notes, set VW_VERSION in /opt/vaultwarden/.env
docker compose --project-directory /opt/vaultwarden pull
docker compose --project-directory /opt/vaultwarden up -d
```

After updating this repo, re-run `sudo bash vaultwarden/install.sh`. It refreshes
`compose.yaml` and the scripts, and keeps your settings.

## Checklist

- [ ] `VW_SIGNUPS_ALLOWED=false`, no `ADMIN_TOKEN` in `secrets.env`
- [ ] FIDO2 + TOTP on, recovery code in the kit
- [ ] No public DNS record; proxy access list denies everything outside LAN/VPN (403 test passed)
- [ ] `docker port vaultwarden` prints nothing
- [ ] Backup timer running, first `--verify` passed, off-host copy arriving
- [ ] Two devices with an offline copy
