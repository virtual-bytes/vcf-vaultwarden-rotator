# Operations and recovery

All commands below run as:

```bash
sudo bash rotator/tools/run-as-service.sh <command>
```

| Command | Effect |
|---|---|
| `status` | Rotation state of every item in the collection |
| `probe` | Read-only: both logins, every VCF account, how items map |
| `ids` | Read-only: collections and items the service account sees |
| `import [--dry-run] [--ask-login]` | Seed items from SDDC Manager |
| `run [--dry-run]` | Rotate every due item and push requested passwords, at most `max_per_run` per run; with `auto_sync`, sync first |
| `sync [--dry-run] [--item ID] [--ask-login]` | VCF → vault: compare items with SDDC Manager, update only on evidence (see rotator.md §9) |
| `run --item ID --force` | Rotate one item now |
| `resolve --item ID --keep current\|pending` | Record which password works after a manual check |
| `reset --item ID` | Clear `failed` / `needs-check` after fixing the cause |

## How one rotation works

```
1. new password -> item field pending_password, state=pending  (written, then read back)
2. PUT .../accounts/{key}/password {currentPassword, newPassword} -> requestId saved on the item
3. poll GET /suite-api/api/workflows/requests/{id}
     COMPLETED -> login.password = new, old -> password history, state=ok, last_rotated=now
     FAILED    -> pending dropped, old password stays, state=failed, alert
     timeout   -> stays pending with the request id; the next run finishes it
   network drop / 5xx on step 2 -> state=needs-check, BOTH passwords kept, alert
```

## How a sync works

```
for each item with vcf_appliance (protected logins skipped):
  SDDC Manager password P  (GET /v1/credentials, by host + user [+ credential type])
  interrupted rotation?  P = pending -> finish it    P = current -> drop pending
  P = vault password     -> in-sync (a needs-check item goes back to ok)
  vault empty            -> fill
  VCF change time > what the vault knows + 10 min -> vault = P, old -> history
  otherwise              -> differs: report, write nothing
```

## States

| State | Meaning | What you do |
|---|---|---|
| `ok` | Vault matches VCF | nothing |
| `pending` | VCF task running (`pending_request_id` set) | nothing; the next run finishes it |
| `failed` | VCF refused; the old password is still valid | fix the cause (`last_error`), then `reset` |
| `needs-check` | Outcome unknown, or changed outside the rotator | see below |

### needs-check after an interrupted rotation

The item holds the old password (`login.password`) **and** the new one (`pending_password`).
If SDDC Manager manages the account, `sync --item <id>` can decide it for you:
`completed` when SDDC Manager holds the new password. It calls the rotation `undone` only
once it started more than `task_timeout_minutes` + 15 minutes ago and VCF reports no
password change since it started; before that it answers `unknown` and changes nothing,
because VCF may still be applying it. Anything dropped, by `undone` or by
`resolve --keep current`, goes to the item's password history, never away.
Otherwise try both, then record which one works:

```bash
... resolve --item <id> --keep pending     # the new one works
... resolve --item <id> --keep current     # the old one still works
```

### needs-check: "changed in VCF … outside this tool"

VCF reports a `lastPasswordUpdateTimestamp` newer than the vault's `last_rotated`, so
someone changed the password elsewhere: the UI, SDDC Manager, or by hand. VCF was not
called. If SDDC Manager manages the account, `sync --item <id>` takes the current
password from it and clears the state. Otherwise put the real current password in the
item, then run `reset` (it records VCF's change time as known).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `bw unlock failed: … decryption operation failed` | `BW_PASSWORD` isn't the service account's master password. Use `tools/set-bw-password.sh`. |
| `ids` lists no collection | The service account isn't confirmed in the organization, or has no access to the collection (member → Collections tab → Can edit). |
| `ids` lists the collection but no items | The item was never saved on *this* server: check that the client's server URL is your vault. |
| `VCF Operations login failed … authSource 'VCF SSO': HTTP 401` | Directory/SSO user. Use a local VCF Operations user (see rotator.md). |
| `… "The provided username/password or token is not valid"` | Wrong local username or password in the item. Test in the VCF Ops UI with "Local Account". |
| `password update rejected: HTTP 400 … Special characters allowed` | `[rotation] specials` contains characters VCF refuses. Use `@!#$^*`. |
| `HTTP 400 … current password is incorrect` | The item's password isn't current. Fix the item, then `reset`. |
| `CERTIFICATE_VERIFY_FAILED` | `ca_bundle` isn't the root that signed VCF Ops / SDDC Manager. |
| `sync differs …` | Vault and SDDC Manager disagree, with no VCF change to explain it. Log in with each password; put the working one in the vault. If SDDC Manager's is stale, remediate the credential in SDDC Manager. |
| `auto_sync skipped: …` | SDDC Manager login or query failed; rotation went on without sync. Check `[sddc] credential_item` and the account's role (ADMIN is needed to read passwords). |
| `requested_password may only contain …` | The requested password has characters VCF refuses. Change it, then `reset`. |
| `another vcf-rotator is running` | The timer is mid-run; wait. A lock file in `/var/lib/vcf-rotator` prevents overlap. |

## Upgrades

- **This repo:** `git pull`. The next `run-as-service.sh` call installs the new
  `vcf_rotator.py` by itself. Re-run `rotator/install.sh` for new units or templates; it
  keeps your config.
- **VCF:** after an upgrade, compare `/suite-api/doc/openapi/v3/public-api.json` on VCF
  Operations with the paths in `config.toml`, and run `probe`.
- **Bitwarden CLI:** `sudo npm install -g @bitwarden/cli@<version>`, then `probe`.
- **Before any change:** run a Vaultwarden backup first.
