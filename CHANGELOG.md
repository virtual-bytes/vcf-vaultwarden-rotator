# Changelog

## 0.2.1 (2026-12-13)

First public release on GitHub. Fixes from an independent security review (H1, M1, M2):

- `sync` no longer drops the pending password of an interrupted rotation just because
  SDDC Manager still shows the old one. It calls a rotation `undone` only after the VCF
  task timeout plus 15 minutes, and only if VCF reports no change since it started;
  otherwise `unknown`. Items still `pending` are left to `run`. A pending password that is
  set aside (`undone`, `resolve --keep current`, VCF refused it) now moves to the item's
  password history instead of being deleted.
- A cut-off reply, a non-JSON reply or a non-numeric `rotate_days` / `password_length`
  no longer ends the run with a traceback. The PUT case is flagged `needs-check`; every
  error alerts, and the other items still run.
- Error text from VCF and SDDC Manager is cut to its message fields, and any password the
  tool holds or sent is replaced with `[redacted]` in log lines, alerts and `last_error`.
- Fix: `vw-backup.sh` failed on a fresh install. It copied `config.json`,
  `attachments` and `sends` unconditionally, and they don't exist until the admin
  page has saved settings or a file was attached. They're now copied only if present,
  with a warning if `rsa_key*` is missing.
- GitHub Actions CI (compile, tests, shellcheck), Dependabot for actions, and private
  vulnerability reporting in `SECURITY.md`.

## 0.2.0 (2026-12-13)

- `sync`: VCF → vault. Compares items with SDDC Manager's current passwords and
  updates the vault only when VCF reports a change newer than the vault's; finishes or
  undoes interrupted rotations; reports every other mismatch. Optional
  `[sddc] auto_sync` runs it before each `run`.
- `requested_password`: vault → VCF. Sets a password you chose through the same
  write-ahead path as a rotation, after a local character check.
- `rotation=manual`: never rotated on schedule, only on request.
- `status` shows waiting requests.
- Tested against a live VCF 9.1 fleet: a password rotated in SDDC Manager reached the
  vault with `sync`, and the vault password logged in.

## 0.1.0 (2026-12-13)

First public release.

- Vaultwarden deployment: hardened Compose file, install script, `age`-encrypted
  backups with restore and restore test, Nextcloud Passwords converter.
- `vcf_rotator.py`: crash-safe rotation through the VCF Operations 9.1
  password-management API (write-ahead, `needs-check`, no blind retries), detection of
  changes made outside the tool, `probe`, `status`, `ids`, `resolve`, `reset`.
- `import`: seeds vault items with current passwords from SDDC Manager
  (`GET /v1/credentials`), never overwriting existing items; `--ask-login` keeps the
  SDDC Manager login out of storage.
- Password generator restricted to the special characters VCF 9.1 accepts (`#@$^*!`).
- End-to-end tests with HTTPS mocks of VCF Operations and SDDC Manager and a mock
  Bitwarden CLI.
