# Design and security model

## Why this exists

VCF Operations 9.1 manages passwords for VCF components through fleet or instance
policies, and **does not store them**: break-glass passwords included, they're never
returned by any API. Vault integration is through a plugin, and the certified one is
CyberArk's. There is no published plugin interface for other vaults.

What the public API does offer (from the OpenAPI spec VCF Operations serves):
- `POST /suite-api/api/fleet-management/password-management/accounts/query`: accounts
  with appliance, user, status, expiry and `lastPasswordUpdateTimestamp`. No passwords.
- `PUT /suite-api/api/fleet-management/password-management/accounts/{key}/password`:
  takes `{currentPassword, newPassword}` and returns a `WorkflowRequest`.
- `GET /suite-api/api/workflows/requests/{id}`: the task state
  (`CREATED`, `IN_PROGRESS`, `COMPLETED`, `FAILED`) plus `errorCause[]`.

So the vault must be the source of truth, and the tool that sets a password must hold
it. SDDC Manager's `GET /v1/credentials` *does* return current values for the accounts it
manages: `import` uses it to seed the vault, and `sync` to bring the vault back in line
after changes made outside the rotator.

## Guarantees

1. **Write-ahead.** The new password is saved in the vault and read back before VCF is
   called. If the vault write fails, VCF is never contacted.
2. **No loss on ambiguity.** If the PUT's outcome is unknown (timeout, connection drop,
   a cut-off or unreadable reply, 5xx), both passwords stay in the item and it's flagged
   `needs-check`. A pending password is never deleted: whenever it is set aside (VCF
   refused it, `resolve --keep current`, `sync` calls the rotation `undone`), it moves to
   the item's password history.
3. **No blind retries.** `failed` and `needs-check` items are skipped until a human acts.
4. **Out-of-band detection.** A VCF change newer than the vault's knowledge stops the
   rotation before VCF is called.
5. **Bounded blast radius.** `max_per_run`, an opt-in field per item, and a weekday-only timer.
6. **Sync overwrites only on evidence.** `sync` replaces a vault password only when VCF
   reports a change newer than anything the vault knows (including a person's last edit
   of an unmanaged item). Every other mismatch is reported, not resolved. The replaced
   password goes to the item's password history. An interrupted rotation is called
   `undone` only after the VCF task timeout plus a margin, and only if VCF reports no
   change since it started.
7. **A chosen password gets the same path.** `requested_password` goes through the same
   write-ahead, rollback and `needs-check` handling as a generated one, after a local
   character check.
8. **Secrets stay out of argv, logs and alerts.** `bw` gets secrets via env and stdin.
   Error text from VCF and SDDC Manager is cut to its message, and every password the
   tool holds or sent is removed from it, and from every log line, alert and
   `last_error`, before they leave the process. Tests assert that no secret appears in any
   `bw` command line or in output, including when the server quotes the password back.

## Threat model

| Asset | Where | Protection |
|---|---|---|
| Vault data | Vaultwarden DB | Client-side encryption; the server never sees plaintext |
| Service account API key + master password | `/etc/vcf-rotator/bw.env` on the rotator host | root 600; the account sees **one** collection |
| VCF Ops API login | vault item | Local VCF Ops user, ideally with a role limited to password management |
| SDDC Manager admin login | not stored (`--ask-login`); a vault item only with `auto_sync` | With `auto_sync` the rotator host can read every password SDDC Manager manages, and act as an SDDC Manager admin. Use a dedicated local account, and leave `auto_sync` off if that is more than the host should hold |
| Backups | anywhere | `age`-encrypted to an offline key |

**Compromise of the rotator host** exposes the VCF collection, which is the passwords it
rotates, plus whatever the VCF Ops API login can do. Treat that host like a management
jump host: internal, patched, few admins, no other services.

**Why not run it on the Vaultwarden host?** That host stores the encrypted DB, and
`bw.env` holds the key that decrypts the collection. On one host, a single compromise
yields both.

**Why not on an internet-facing web server?** For the same reason, with a larger attack
surface.

## What to keep manual

The vault runs on the infrastructure whose passwords it holds. Keep the accounts you'd
need to rebuild that infrastructure **out of rotation**, and in a sealed offline
break-glass kit:
- ESX `root` on the hosts that run vCenter, NSX, VCF Operations and the vault
- `administrator@vsphere.local`
- SDDC Manager `admin@local`
- the rotator's own VCF Operations login
- directory admin / DSRM

## Not covered

- VCF Operations has no read-back. For accounts SDDC Manager manages, `sync` resolves an
  interrupted rotation or an outside change; for the rest (VCF Operations itself, Cloud
  Proxy, …) only testing both passwords can (`needs-check`).
- `sync` assumes SDDC Manager's credential store follows changes made through VCF
  Operations. Check that once on your system (rotator.md §9).
- Accounts SDDC Manager can't return (its own local accounts, VCF Operations, Cloud
  Proxy, Services Runtime) must be seeded by hand.
- `svc-*` service accounts are VCF-managed and deliberately out of scope.
