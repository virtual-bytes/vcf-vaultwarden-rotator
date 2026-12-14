# vcf-vaultwarden-rotator

![Rotated by VCF, kept in Vaultwarden: password rotation before and after](docs/images/banner.png)

Keep VMware Cloud Foundation 9.1 infrastructure passwords in a **private, self-hosted
Vaultwarden**, and rotate them through the **VCF Operations password-management API**.

In VCF 9.1, VCF Operations manages component passwords (ESX, vCenter, NSX, SDDC
Manager, VCF Operations, …) but **does not store them**. Whatever sets a new password
has to keep it. The certified vault integration is CyberArk's. This project does the
same job for Vaultwarden (Bitwarden-compatible), using only public APIs.

```
            ┌───────────── vault item (rotation=auto) ─────────────┐
            │ 1. new password -> vault first (write-ahead)         │
 vcf-rotator│ 2. PUT .../accounts/{key}/password  ───────────────▶ VCF Operations ──▶ ESX / vCenter / NSX ...
            │ 3. task COMPLETED -> new password becomes current    │
            └─ failure or doubt: nothing lost, item flagged, alert ┘

 import:  SDDC Manager GET /v1/credentials ──▶ one vault item per VCF account (current password)
 sync:    SDDC Manager GET /v1/credentials ──▶ vault, where VCF changed a password outside the rotator
 requested_password field in the vault     ──▶ VCF, through the same safe path as a rotation
```

## What's in here

| Path | What |
|---|---|
| [`vaultwarden/`](vaultwarden/) | Hardened Docker Compose deployment (non-root, read-only, no published port, behind your reverse proxy), encrypted backups with `age`, restore and restore test, Nextcloud Passwords → Bitwarden CSV converter |
| [`rotator/`](rotator/) | `vcf_rotator.py` (Python 3.11+, stdlib only + Bitwarden CLI), config templates, systemd service/timer, install and helper scripts |
| [`tests/`](tests/) | End-to-end tests against mock VCF Operations / SDDC Manager (HTTPS) and a mock `bw` |
| [`docs/`](docs/) | [Vaultwarden setup](docs/vaultwarden.md) · [Rotator setup](docs/rotator.md) · [Operations and recovery](docs/operations.md) · [Design and security model](docs/design.md) |

## Features

- **Crash-safe rotation.** The new password is in the vault before VCF sees it. A timeout,
  dropped connection or crash never loses a password. The item is marked `needs-check`
  with both passwords kept.
- **Never retries blindly.** `failed` and `needs-check` items wait for a human, so a broken
  account is never hammered into lockout. `max_per_run` limits how much changes at once.
- **Detects out-of-band changes.** If VCF reports a password change the vault didn't
  make (UI, SDDC Manager, by hand), the item is flagged and VCF is not called.
- **`import`** seeds the vault from SDDC Manager with the *current* passwords, as one item
  per VCF account. It never overwrites existing items.
- **Both directions.** `sync` brings the vault back in line from SDDC Manager when a
  password changed outside the rotator (only when VCF's change time proves the vault is
  behind; anything else is reported). A `requested_password` field pushes a password you
  chose to VCF.
- **No secrets in argv, logs or alerts.** Bitwarden CLI input goes through env and stdin;
  plaintext only in RAM.
- **Opt-in per item:** only items with `rotation=auto` are rotated on schedule;
  `rotation=manual` items change only on request.

## Quick start

Read [docs/vaultwarden.md](docs/vaultwarden.md) and [docs/rotator.md](docs/rotator.md)
first. In short:

```bash
git clone https://github.com/virtual-bytes/vcf-vaultwarden-rotator.git && cd vcf-vaultwarden-rotator

# 1. Vaultwarden on a Docker host behind your reverse proxy
cp vaultwarden/.env.example vaultwarden/.env && $EDITOR vaultwarden/.env
sudo bash vaultwarden/install.sh
docker compose --project-directory /opt/vaultwarden up -d

# 2. Rotator on an internal admin host that reaches VCF Ops + SDDC Manager + the vault
sudo bash rotator/install.sh /path/to/your-root-ca.pem
sudo bash rotator/tools/run-as-service.sh probe
sudo bash rotator/tools/run-as-service.sh import --dry-run --ask-login
```

## Tested with

| Component | Version |
|---|---|
| VMware Cloud Foundation | 9.1 (VCF Operations password management, SDDC Manager 9.1 API) |
| Vaultwarden | 1.37.5 |
| Bitwarden CLI | 2026.11.2 |
| Host OS | Ubuntu 26.04 LTS, Python 3.14 |

## Status and support

This is a community project. **It is not affiliated with, endorsed or supported by
Broadcom/VMware, Bitwarden or the Vaultwarden project.** The certified VCF vault
integration is CyberArk's. Use this at your own risk, start with non-critical accounts,
and keep break-glass credentials manual and offline (see [docs/design.md](docs/design.md)).

VMware, VMware Cloud Foundation and VCF are trademarks of Broadcom. Bitwarden is a
trademark of Bitwarden Inc.

## Running the tests

```bash
python3 tests/test_rotator.py        # needs openssl; no network, no real VCF
```

## License

[MIT](LICENSE)
