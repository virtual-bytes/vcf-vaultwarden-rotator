# vcf-rotator: setup

The rotator runs on an **internal admin host** that can reach:
- VCF Operations (HTTPS 443)
- SDDC Manager (HTTPS 443, for `import` and `sync`)
- your Vaultwarden server

Don't run it on an internet-facing web server. Don't run it on the Vaultwarden host
either: that would put the vault's encrypted data and its unlock secret on one machine.
See [design.md](design.md).

Requirements: Python 3.11+, Node.js 22+ (for the Bitwarden CLI) and systemd.

## 1. Install

```bash
sudo bash rotator/install.sh /path/to/root-ca.pem
```

The CA is the root that signed your VCF Operations and SDDC Manager certificates.
Compare its fingerprint, printed by the installer, against a copy you trust. Then:

```bash
sudo -e /etc/vcf-rotator/config.toml     # [vault] server, [ops] host, [sddc] host
```

## 2. Vault service account

The rotator logs in to Vaultwarden as its **own** account, never as yours.

1. Open signups briefly (`VW_SIGNUPS_ALLOWED=true`, then `up -d`). Register e.g.
   `vcf-rotator@example.com` with a long random master password, saved in *your* vault.
   Close signups again.
2. As yourself, in your organization:
   - **Members** → invite `vcf-rotator@example.com` as **User**. Without SMTP, Vaultwarden
     auto-accepts the invite for existing accounts. Then **Confirm** it.
   - Open the member → **Collections** tab → your VCF collection → **Can edit**. The invite
     dialog doesn't always save collection access, so check this tab.
3. Log in as the service account → Settings → Security → **Keys** → *View API key*.
   Put `client_id` and `client_secret` into `/etc/vcf-rotator/bw.env` (`sudo -e`).
4. Set the master password with a check:
   ```bash
   sudo bash rotator/tools/set-bw-password.sh vcf-rotator@example.com
   ```
   It asks for the password (hidden), proves it by logging in to the vault, and only then
   writes `bw.env` (quoted for systemd). It confirms the service receives exactly that value.

The API key logs in, and the master password decrypts. A wrong master password shows up
as `bw unlock failed: Cryptography error, The decryption operation failed`.

## 3. VCF Operations API login: use a LOCAL user

In VCF Operations → Administration → Control Panel → **Access Control**, create a **local**
user (e.g. `vcf-rotator`). Give it a role that can use Fleet Management password
management: a cloned role with only that permission is best, Administrator works. Leave
"Require password change at next login" unchecked.

> Directory users usually reach VCF Operations 9.1 through **VCF SSO** (Identity Broker).
> In testing, `POST /suite-api/api/auth/token/acquire` with `authSource: "VCF SSO"` returned
> **401**, so the API login needs a local user.

Create a vault item in the VCF collection, e.g. `VCF Ops API (vcf-rotator)`:
- Username: the local user, e.g. `vcf-rotator`
- Password: its password
- No `auth_source` field. For a local user, leave it out or set it to `Local Account`.
- Custom field `rotation` = `off`

Test the login in the VCF Ops UI first ("Local Account").

## 4. Point the config at the collection and item

```bash
sudo bash rotator/tools/run-as-service.sh ids        # collections + items the service account sees
sudo bash rotator/tools/set-ids.sh <collection-id> <ops-login-item-id>
sudo bash rotator/tools/check-config.sh              # prints set/missing, never values
```

`run-as-service.sh` installs the current `vcf_rotator.py` from the repo, then runs the
command as the `vcf-rotator` user with its secrets.

## 5. Probe (read-only)

```bash
sudo bash rotator/tools/run-as-service.sh probe
```

It lists every VCF password account: appliance, user, status, expiry and account key.
It also shows how vault items with `rotation=auto` map to them. If the VCF Ops login
fails, VCF Operations' own error message is printed.

## 6. Seed the vault: `import`

VCF Operations never returns password values; its API only accepts them when setting
one. The current passwords come from SDDC Manager instead:

```bash
sudo bash rotator/tools/run-as-service.sh import --dry-run --ask-login
sudo bash rotator/tools/run-as-service.sh import --ask-login
```

- `--ask-login` asks for an SDDC Manager admin login (hidden), uses it once, and stores
  it nowhere. Alternatively, `[sddc] credential_item` can name a vault item.
- Each VCF account becomes one item with its current password, `rotation=off`,
  `vcf_appliance`, `vcf_account_key` and a link to the host.
- SDDC Manager can't return some accounts: its own `root`/`vcf`/`admin@local`, VCF
  Operations, Cloud Proxy and Services Runtime. Those become empty items marked
  *password needed*.
- Existing items are never overwritten; a mismatch is reported. Rotator-managed items
  and VCF `svc-*` service accounts are skipped.

## 7. Opt items in

Rotation is per item, via custom fields:

| Field | Value |
|---|---|
| `rotation` | `auto`: rotated on schedule · `manual`: only when you request a password · anything else: never touched by `run` |
| `vcf_appliance` | FQDN exactly as `probe` lists it |
| `vcf_credential_type` | only if one user has several accounts on one appliance |
| `rotate_days` | optional, default 90 |
| `password_length` | optional, default 20 (vCenter `root` max 20) |
| `requested_password` | optional, hidden: set exactly this password on the next run (see section 9) |

The login username is the account name. The password must be the **current** one:
VCF Operations checks it as `currentPassword`.

**Keep these manual**, without `rotation=auto`: management-host ESX `root`,
`administrator@vsphere.local`, SDDC Manager `admin@local`, the rotator's own VCF Ops
login, and directory admin/DSRM. Accounts SDDC Manager already rotates on a schedule
stay with SDDC Manager (one tool per account): leave them at `rotation=off` and let
`sync` keep their vault copy current.

## 8. First rotation

Use a low-risk account, e.g. an NSX Edge `audit` user:

```bash
sudo bash rotator/tools/run-as-service.sh run --dry-run
sudo bash rotator/tools/run-as-service.sh run --item <id> --force
sudo bash rotator/tools/run-as-service.sh status
```

Then log in with the new password from the vault, and check that the item's password
history holds the old one.

> VCF 9.1 accepts only `# @ $ ^ * !` as special characters. Anything else is rejected
> with HTTP 400 (error 1513). The default `specials = "@!#$^*"` matches that.

## 9. Both directions: `sync` and requested passwords

The rotator writes vault → VCF. Two additions cover the cases where the password is
decided elsewhere.

### VCF → vault: `sync`

When a password changes outside the rotator (VCF Operations UI, SDDC Manager's own
rotation or remediation), VCF Operations reports the change time but never the
password. SDDC Manager's `GET /v1/credentials` does return it, for the accounts SDDC
Manager manages. `sync` compares every item in the collection with SDDC Manager:

```bash
sudo bash rotator/tools/run-as-service.sh sync --dry-run --ask-login
sudo bash rotator/tools/run-as-service.sh sync --ask-login
```

| Result | When | What happens |
|---|---|---|
| `in-sync` | vault = SDDC Manager | nothing |
| `updated` | they differ **and** VCF reports a password change newer than the vault's | vault takes SDDC Manager's password; the old one goes to password history; alert |
| `differs` | they differ, but nothing shows VCF changed after the vault | **nothing written**; reported (and alerted for rotator-managed items). A person may have updated the vault on purpose, or SDDC Manager may be stale |
| `completed` / `undone` | an interrupted rotation (`needs-check`, both passwords kept) | SDDC Manager holds the pending password → rotation finished; it holds the current one, the rotation started over `task_timeout_minutes` + 15 min ago and VCF reports no change since → the pending one moves to the password history. Without that evidence: `unknown`, nothing changed |
| `confirmed` | `needs-check` item whose vault password SDDC Manager confirms | state back to `ok` |
| `filled` | empty vault item | filled from SDDC Manager |
| `unknown` | SDDC Manager holds several different passwords, or neither of the two | reported; check by hand |
| `not-in-sddc` | SDDC Manager doesn't manage the account | nothing (VCF Operations, its own local accounts, …) |

"Newer than the vault's" means VCF's `lastPasswordUpdateTimestamp` is more than 10
minutes after the latest of: the rotator's last rotation, the last VCF change the vault
caught up with, and, for items the rotator doesn't track, the item's last edit.

To run it automatically before every rotation, store an SDDC Manager login in the vault
and turn it on:

```toml
[sddc]
host = "sddc-manager.example.com"
credential_item = "<vault item id>"     # tools/set-sddc.sh sets both
auto_sync = true
```

`run` then syncs the rotator-managed items first. If SDDC Manager can't be reached, it
logs and alerts, and rotation goes on (the drift check still guards every rotation).
Note what storing that login means: see [design.md](design.md#threat-model).

> **Check once on your system:** after the first rotation, `sync --dry-run` should show
> that item as `in-sync`. That confirms SDDC Manager records password changes made
> through VCF Operations. If it shows `differs`, keep `auto_sync` off.

### Vault → VCF: `requested_password`

To set a password you chose, rather than a generated one, add a **hidden** custom field
`requested_password` to the item, with the password. The item needs `rotation=auto`, or
`rotation=manual` for accounts that should only ever change on request. The next `run`
(or `run --item <id>`) sets it through the same write-ahead path as a rotation:

- It's checked first: at least 8 characters, only letters, digits and `[rotation]
  specials`. Otherwise the item goes to `failed` and VCF isn't called. VCF then applies
  its own per-component policy.
- Success: it becomes the item's password, the old one goes to history, and the field is
  removed.
- VCF rejects it: the old password stays, the item is `failed`, and the field is kept.
  Fix or change it, then `reset --item <id>`.

`status` shows `requested` for items that have one waiting.

## 10. Schedule

Only after Vaultwarden backups and a restore test work (once accounts rotate, the vault
holds the only copy of their passwords):

```bash
sudo -e /etc/vcf-rotator/config.toml       # [alert] webhook, e.g. an n8n or ntfy URL
sudo systemctl enable --now vcf-rotator.timer     # weekdays 09:15
journalctl -u vcf-rotator -n 50
```

Operations, states and recovery: [operations.md](operations.md).
