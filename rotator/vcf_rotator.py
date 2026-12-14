#!/usr/bin/env python3
"""vcf-rotator: rotate VCF component passwords through the VCF Operations 9.1
password-management API, with Vaultwarden as the source of truth.

VCF Operations 9.1 does not store passwords, so whoever sets a new one must
keep it. This tool generates the new password, writes it to the vault BEFORE
it touches VCF (write-ahead), asks VCF Operations to apply it, and only then
makes it the item's password. A crash at any point leaves both the old and the
new password in the vault, plus enough state to finish or undo the rotation.

Commands
  import [--dry-run]        seed vault items for every VCF account with its CURRENT
                            password from SDDC Manager (GET /v1/credentials); new
                            items get rotation=off; existing items are never
                            overwritten (accounts SDDC Manager lacks: empty items)
  ids                       read-only: collections and login items the service
                            account can see, with their ids (for config.toml)
  probe                     read-only: log in to both sides, show VCF accounts
                            and how vault items map to them
  status                    rotation state of every managed vault item
  run [--dry-run]           rotate every item that is due, and push requested
                            passwords; with [sddc] auto_sync, sync first
  run --item ID --force     rotate one item now
  sync [--dry-run] [--item ID]
                            VCF -> vault: compare every item with SDDC Manager;
                            update the vault only where VCF reports a change
                            newer than the vault's, finish or undo interrupted
                            rotations; report every other mismatch
  resolve --item ID --keep current|pending
                            after a manual check, record which password works
  reset --item ID           clear a 'failed' state after fixing the cause

Vault items (in the configured collection) opt in with custom fields:
  rotation        = auto            rotated on schedule, requests pushed
                  = manual          never on schedule; requests pushed
                  (anything else: never touched by run)
  vcf_appliance   = <FQDN as VCF Operations lists it>
  vcf_credential_type = <optional, e.g. SSH or API, when one user has several>
  rotate_days     = <optional, default from config>
  password_length = <optional, default from config; vCenter root max 20>
  requested_password = <optional, hidden: vault -> VCF, the next run sets
                    exactly this password instead of a generated one>
The login username is the account's user name. The tool writes:
  vcf_account_key, rotation_state, last_rotated, last_error,
  pending_password (hidden), pending_request_id, pending_since,
  vcf_change_acknowledged

API shapes verified against the OpenAPI spec served by VCF Operations 9.1
(/suite-api/doc/openapi/v3/public-api.json) and the SDDC Manager 9.1 API reference.

Passwords never appear in logs, arguments or alerts. Python 3.11+, stdlib
only, plus the Bitwarden CLI (`bw`).
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import fcntl
import getpass
import http.client
import json
import logging
import os
import secrets
import ssl
import string
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("vcf-rotator")

DONE_STATES = {"COMPLETED", "SUCCEEDED", "SUCCESS"}
FAILED_STATES = {"FAILED", "ERROR", "CANCELLED", "CANCELED", "ABORTED"}

F_ROTATION = "rotation"
F_APPLIANCE = "vcf_appliance"
F_CTYPE = "vcf_credential_type"
F_KEY = "vcf_account_key"
F_DAYS = "rotate_days"
F_LEN = "password_length"
F_STATE = "rotation_state"
F_LAST = "last_rotated"
F_ERR = "last_error"
F_PENDING = "pending_password"
F_REQ = "pending_request_id"
F_SINCE = "pending_since"
F_SEEN = "vcf_change_acknowledged"     # VCF lastPasswordUpdateTimestamp (ms) the vault has caught up with
F_WANT = "requested_password"          # vault -> VCF: set exactly this password next run
MANAGED_MODES = ("auto", "manual")
DRIFT_TOLERANCE_S = 600
UNDO_MARGIN_S = 900          # on top of task_timeout_minutes before sync may call a rotation undone

FIELD_TEXT, FIELD_HIDDEN = 0, 1


class RotatorError(Exception):
    pass


class AmbiguousError(RotatorError):
    """The request may or may not have reached VCF (timeout, connection lost)."""


# ---------------------------------------------------------------- secrets

_SECRETS: set[str] = set()
REDACTED = "[redacted]"


def remember_secret(value: str | None) -> None:
    """Register a secret in hand, so scrub() removes it from any text that leaves
    the process (log lines, alerts, last_error). Also its JSON- and URL-escaped forms."""
    if not value or len(value) < 6:          # short values would redact ordinary words
        return
    _SECRETS.update({value, json.dumps(value)[1:-1], urllib.parse.quote(value, safe=""),
                     urllib.parse.quote_plus(value)})


def scrub(text: object) -> str:
    out = str(text)
    for sec in sorted(_SECRETS, key=len, reverse=True):
        if sec in out:
            out = out.replace(sec, REDACTED)
    return out


class ScrubFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if _SECRETS:
            record.msg, record.args = scrub(record.getMessage()), None
        return True


def error_text(raw: bytes) -> str:
    """One short line from an API error body: the known message keys of a JSON body,
    else the start of the text. Secrets the tool sent are removed."""
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if isinstance(data, dict):
        text = " ".join(str(data[k]) for k in ("message", "errorMessage", "errorCode", "apiErrorCode")
                        if data.get(k))
    else:
        text = raw[:1000].decode(errors="replace")
    return scrub(" ".join(text.split()))[:300]


def int_field(item: dict, name: str, default: object) -> int:
    raw = field(item, name) or str(default)
    try:
        value = int(raw)
    except ValueError:
        raise RotatorError(f"field {name} must be a whole number, not '{raw[:20]}'") from None
    if value <= 0:
        raise RotatorError(f"field {name} must be above 0, not {value}")
    return value


# --------------------------------------------------------------------- config

DEFAULTS = {
    "vault": {"bw_binary": "bw", "appdata_dir": "/var/lib/vcf-rotator/bw"},
    "ops": {
        "verify_tls": True,
        "ca_bundle": "",
        "auth_source": "",
        "token_path": "/suite-api/api/auth/token/acquire",
        "token_release_path": "/suite-api/api/auth/token/release",
        "auth_scheme": "OpsToken",
        "accounts_query_path": "/suite-api/api/fleet-management/password-management/accounts/query",
        "password_update_path": "/suite-api/api/fleet-management/password-management/accounts/{key}/password",
        "request_status_path": "/suite-api/api/workflows/requests/{id}",
        "page_size": 100,
        "poll_seconds": 10,
        "task_timeout_minutes": 30,
        "http_timeout_seconds": 60,
    },
    "rotation": {
        "default_days": 90,
        "default_length": 20,
        "specials": "@!#$^*",        # VCF 9.1: "Special characters allowed: #, @, $, ^, *, !"
        "max_per_run": 5,
    },
    "alert": {"webhook": ""},
    "sddc": {"host": "", "credential_item": "", "auto_sync": False},
}


def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        user = tomllib.load(f)
    cfg = {k: dict(v) for k, v in DEFAULTS.items()}
    for section, values in user.items():
        cfg.setdefault(section, {}).update(values)
    for key in ("server", "collection_id", "ops_credential_item"):
        if not cfg["vault"].get(key):
            raise RotatorError(f"config: [vault] {key} is required")
    if not cfg["ops"].get("host"):
        raise RotatorError("config: [ops] host is required")
    return cfg


# ---------------------------------------------------------------- password gen

def generate_password(length: int, specials: str) -> str:
    """At least one lower, upper, digit and special; starts with a letter;
    no character three times in a row."""
    if length < 12:
        raise RotatorError("password_length below 12 is not allowed")
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits, specials]
    alphabet = "".join(classes)
    while True:
        chars = [secrets.choice(string.ascii_letters)]
        chars += [secrets.choice(c) for c in classes]
        chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
        tail = chars[1:]
        for i in range(len(tail) - 1, 0, -1):          # Fisher-Yates with secrets
            j = secrets.randbelow(i + 1)
            tail[i], tail[j] = tail[j], tail[i]
        pw = chars[0] + "".join(tail)
        if all(any(ch in c for ch in pw) for c in classes) and not any(
            pw[i] == pw[i + 1] == pw[i + 2] for i in range(len(pw) - 2)
        ):
            return pw


def check_requested(pw: str, specials: str) -> str | None:
    """Local sanity check of a requested password; VCF applies its own policy
    per component on top. Returns a reason (never the password) or None."""
    allowed = set(string.ascii_letters + string.digits + specials)
    if len(pw) < 8:
        return "requested_password is shorter than 8 characters"
    if any(ch not in allowed for ch in pw):
        return f"requested_password may only contain letters, digits and {specials} (what VCF accepts)"
    return None


# ---------------------------------------------------------------- bitwarden

class Vault:
    """Thin wrapper over the Bitwarden CLI. Secrets go through env and stdin,
    never argv."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.bw = cfg["bw_binary"]
        self.env = dict(os.environ)
        self.env["BITWARDENCLI_APPDATA_DIR"] = cfg["appdata_dir"]
        self.env.setdefault("BW_NOINTERACTION", "true")
        for var in ("BW_CLIENTID", "BW_CLIENTSECRET", "BW_PASSWORD"):
            if not self.env.get(var):
                raise RotatorError(f"{var} is not set (see /etc/vcf-rotator/bw.env)")
            remember_secret(self.env[var])
        os.makedirs(cfg["appdata_dir"], mode=0o700, exist_ok=True)

    def _bw(self, *args: str, stdin: str | None = None, session: bool = True) -> str:
        env = self.env if session else {k: v for k, v in self.env.items() if k != "BW_SESSION"}
        p = subprocess.run([self.bw, *args], input=stdin, capture_output=True, text=True,
                           env=env, timeout=300)
        if p.returncode != 0:
            msg = (p.stderr or p.stdout).strip().splitlines()
            raise RotatorError(f"bw {args[0]} failed: {msg[-1] if msg else p.returncode}")
        return p.stdout

    def open(self) -> None:
        status = json.loads(self._bw("status", session=False))
        if status.get("status") == "unauthenticated":
            if (status.get("serverUrl") or "").rstrip("/") != self.cfg["server"].rstrip("/"):
                self._bw("config", "server", self.cfg["server"], session=False)
            self._bw("login", "--apikey", session=False)
        elif (status.get("serverUrl") or "").rstrip("/") != self.cfg["server"].rstrip("/"):
            raise RotatorError(f"bw is logged in to {status.get('serverUrl')}, not {self.cfg['server']}")
        try:
            self.env["BW_SESSION"] = self._bw("unlock", "--passwordenv", "BW_PASSWORD", "--raw").strip()
        except RotatorError:
            # Cached login may be stale (e.g. master password changed since): log in afresh once.
            self._bw("logout", session=False)
            self._bw("login", "--apikey", session=False)
            self.env["BW_SESSION"] = self._bw("unlock", "--passwordenv", "BW_PASSWORD", "--raw").strip()
        self._bw("sync")

    def close(self) -> None:
        try:
            self._bw("lock")
        except RotatorError:
            pass
        self.env.pop("BW_SESSION", None)

    def list_items(self) -> list[dict]:
        return json.loads(self._bw("list", "items", "--collectionid", self.cfg["collection_id"]))

    def get_item(self, item_id: str) -> dict:
        return json.loads(self._bw("get", "item", item_id))

    def create_item(self, item: dict) -> dict:
        encoded = base64.b64encode(json.dumps(item).encode()).decode()
        return json.loads(self._bw("create", "item", stdin=encoded))

    def list_collections(self) -> list[dict]:
        return json.loads(self._bw("list", "collections"))

    def save_item(self, item: dict) -> dict:
        encoded = base64.b64encode(json.dumps(item).encode()).decode()
        return json.loads(self._bw("edit", "item", item["id"], stdin=encoded))


def field(item: dict, name: str, default: str = "") -> str:
    for f in item.get("fields") or []:
        if f.get("name") == name:
            return f.get("value") if f.get("value") is not None else default
    return default


def set_field(item: dict, name: str, value: str | None, hidden: bool = False) -> None:
    fields = [f for f in (item.get("fields") or []) if f.get("name") != name]
    if value is not None:
        fields.append({"name": name, "value": value, "type": FIELD_HIDDEN if hidden else FIELD_TEXT})
    item["fields"] = fields


def label(item: dict) -> str:
    return f"{item.get('name')} [{(item.get('login') or {}).get('username')}@{field(item, F_APPLIANCE)}]"


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


# ---------------------------------------------------------------- VCF Ops API

class Ops:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.base = f"https://{cfg['host']}"
        if cfg["verify_tls"]:
            self.ctx = ssl.create_default_context(cafile=cfg["ca_bundle"] or None)
        else:
            log.warning("TLS verification is OFF for VCF Operations")
            self.ctx = ssl._create_unverified_context()
        self.token: str | None = None

    def _call(self, method: str, path: str, body: dict | None = None, auth: bool = True):
        for k, v in (body or {}).items():
            if "password" in k.lower() and isinstance(v, str):
                remember_secret(v)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"{self.cfg['auth_scheme']} {self.token}")
        try:
            with urllib.request.urlopen(req, context=self.ctx,
                                        timeout=self.cfg["http_timeout_seconds"]) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            try:
                raw = e.read(4096)
            except Exception:                                # a broken error body is still an error
                raw = b""
            return e.code, {"_error": error_text(raw)}
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError,
                http.client.HTTPException) as e:            # incl. IncompleteRead: the reply was cut off
            raise AmbiguousError(f"{method} {path}: {scrub(e)}") from e
        except ValueError as e:                              # a 2xx reply that is not JSON
            raise AmbiguousError(f"{method} {path}: unreadable reply ({type(e).__name__})") from e

    def login(self, username: str, password: str, auth_source: str = "") -> None:
        body = {"username": username, "password": password}
        source = (auth_source or self.cfg["auth_source"] or "").strip()
        if source.lower() not in ("", "local", "local account", "local users", "localusers"):
            body["authSource"] = source        # local VCF Ops users log in without one
        status, data = self._call("POST", self.cfg["token_path"], body, auth=False)
        if status != 200 or "token" not in data:
            detail = " ".join(str(data.get("_error", "")).split())[:300]
            who = f"user '{username}'" + (f", authSource '{body['authSource']}'" if "authSource" in body else "")
            raise RotatorError(f"VCF Operations login failed for {who}: HTTP {status} {detail}".rstrip())
        self.token = data["token"]

    def logout(self) -> None:
        if self.token:
            try:
                self._call("POST", self.cfg["token_release_path"])
            except RotatorError:
                pass
            self.token = None

    def accounts(self) -> list[dict]:
        out, page = [], 0
        size = int(self.cfg["page_size"])
        while True:
            path = f"{self.cfg['accounts_query_path']}?page={page}&pageSize={size}"
            status, data = self._call("POST", path, {})
            if status != 200:
                raise RotatorError(f"accounts query failed: HTTP {status} {data.get('_error', '')}")
            batch = find_accounts(data)
            out += batch
            total = find_total(data)
            if len(batch) < size or (total is not None and len(out) >= total):
                return out
            page += 1

    def update_password(self, key: str, current: str, new: str) -> str:
        path = self.cfg["password_update_path"].format(key=urllib.parse.quote(key, safe=""))
        status, data = self._call("PUT", path, {"currentPassword": current, "newPassword": new})
        if status in (200, 201, 202):
            req_id = data.get("requestId") or data.get("id") or (data.get("request") or {}).get("id")
            if not req_id:
                raise AmbiguousError(f"HTTP {status} but no request id in response (keys: {sorted(data)})")
            return str(req_id)
        if status >= 500:
            raise AmbiguousError(f"password update: HTTP {status} {data.get('_error', '')}")
        raise RotatorError(f"password update rejected: HTTP {status} {data.get('_error', '')}")

    def request_state(self, req_id: str) -> tuple[str, str]:
        path = self.cfg["request_status_path"].format(id=urllib.parse.quote(req_id, safe=""))
        status, data = self._call("GET", path)
        if status != 200:
            raise AmbiguousError(f"request {req_id}: HTTP {status}")
        state = str(data.get("state") or data.get("status") or "UNKNOWN").upper()
        causes = [c.get("message") or c.get("exceptionMessage") or ""
                  for c in (data.get("errorCause") or []) if isinstance(c, dict)]
        msg = "; ".join(c for c in causes if c) or data.get("requestReason") or ""
        return state, scrub(" ".join(str(msg).split()))[:300]

    def wait(self, req_id: str) -> tuple[str, str]:
        deadline = time.monotonic() + 60 * float(self.cfg["task_timeout_minutes"])
        while True:
            state, msg = self.request_state(req_id)
            if state in DONE_STATES or state in FAILED_STATES:
                return state, msg
            if time.monotonic() > deadline:
                return state, "still running at timeout"
            time.sleep(float(self.cfg["poll_seconds"]))


class Sddc(Ops):
    """SDDC Manager API: only the token call and GET /v1/credentials."""

    def __init__(self, host: str, ops_cfg: dict):
        cfg = dict(ops_cfg, host=host, auth_scheme="Bearer")
        super().__init__(cfg)

    def login(self, username: str, password: str, auth_source: str = "") -> None:
        status, data = self._call("POST", "/v1/tokens", {"username": username, "password": password}, auth=False)
        if status not in (200, 201) or not data.get("accessToken"):
            detail = " ".join(str(data.get("_error", "")).split())[:300]
            raise RotatorError(f"SDDC Manager login failed for user '{username}': HTTP {status} {detail}".rstrip())
        self.token = data["accessToken"]

    def logout(self) -> None:
        self.token = None

    def credentials(self) -> list[dict]:
        status, data = self._call("GET", "/v1/credentials?pageSize=0")
        if status != 200:
            raise RotatorError(f"SDDC Manager credentials query failed: HTTP {status} {data.get('_error', '')}")
        return [c for c in (data.get("elements") or []) if isinstance(c, dict)]


class SddcCreds:
    """SDDC Manager credentials grouped by (host, user), with a short-host-name
    fallback (SDDC Manager sometimes lists hosts without their domain)."""

    def __init__(self, creds: list[dict]):
        self.by: dict[tuple[str, str], list[dict]] = {}
        for c in creds:
            host = str((c.get("resource") or {}).get("resourceName") or "").lower()
            user = str(c.get("username") or "")
            if host and user:
                self.by.setdefault((host, user), []).append(c)
        self.short: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for host, user in self.by:
            self.short.setdefault((host.split(".")[0], user), []).append((host, user))

    def key(self, fqdn: str, user: str) -> tuple[str, str] | None:
        k = (fqdn.lower(), user)
        if k in self.by:
            return k
        alt = self.short.get((fqdn.lower().split(".")[0], user), [])
        return alt[0] if len(alt) == 1 else None

    def passwords(self, fqdn: str, user: str, ctype: str = "") -> tuple[set[str], int]:
        """Distinct non-empty passwords SDDC Manager holds for the account, and
        how many credential records matched."""
        k = self.key(fqdn, user)
        found = self.by.get(k, []) if k else []
        if ctype:
            found = [c for c in found if str(c.get("credentialType") or "").lower() == ctype.lower()]
        return {c["password"] for c in found if c.get("password")}, len(found)


def find_accounts(data) -> list[dict]:
    """Response shape is not formally documented: collect every dict that
    carries a passwordAccountKey."""
    found = []
    def walk(x):
        if isinstance(x, dict):
            if "passwordAccountKey" in x:
                found.append(x)
            else:
                for v in x.values():
                    walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(data)
    return found


def find_total(data) -> int | None:
    if isinstance(data, dict):
        for k in ("totalCount", "total", "totalElements"):
            if isinstance(data.get(k), int):
                return data[k]
        for v in data.values():
            if isinstance(v, dict):
                t = find_total(v)
                if t is not None:
                    return t
    return None


def acct_appliance(a: dict) -> str:
    for k in ("applianceFqdn", "fqdn", "hostname", "hostName", "applianceName"):
        if a.get(k):
            return str(a[k])
    return ""


def acct_user(a: dict) -> str:
    return str(a.get("userName") or a.get("username") or a.get("accountName") or "")


def acct_updated(a: dict) -> int | None:
    v = a.get("lastPasswordUpdateTimestamp")
    return int(v) if isinstance(v, (int, float)) and v > 0 else None


def iso_to_epoch(value: str) -> float | None:
    try:
        when = dt.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.timezone.utc)
    return when.timestamp()


def ms_iso(ms: int) -> str:
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).replace(microsecond=0).isoformat()


def acct_ctype(a: dict) -> str:
    return str(a.get("credentialType") or a.get("accountType") or "")


# ---------------------------------------------------------------- alerts

def alert(cfg: dict, event: str, item: dict | None, detail: str) -> None:
    detail = scrub(detail)
    payload = {"source": "vcf-rotator", "event": event, "detail": detail[:500]}
    if item:
        payload.update(item=item.get("name"), appliance=field(item, F_APPLIANCE),
                       user=(item.get("login") or {}).get("username"))
    log.warning("ALERT %s: %s %s", event, payload.get("item", ""), detail)
    url = cfg["alert"].get("webhook")
    if not url:
        return
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:                                    # alerting must not break a run
        log.error("alert webhook failed: %s", e)


# ---------------------------------------------------------------- rotation

class Rotator:
    def __init__(self, cfg: dict, vault: Vault, ops: Ops, dry_run: bool = False):
        self.cfg, self.vault, self.ops, self.dry = cfg, vault, ops, dry_run
        self._accounts: list[dict] | None = None
        self.sddc: SddcCreds | None = None          # set when SDDC Manager was read (sync)

    # -- helpers
    def managed(self) -> list[dict]:
        return [i for i in self.vault.list_items()
                if i.get("type") == 1 and field(i, F_ROTATION).lower() in MANAGED_MODES]

    def accounts(self) -> list[dict]:
        if self._accounts is None:
            self._accounts = self.ops.accounts()
        return self._accounts

    def resolve_key(self, item: dict) -> str:
        key = field(item, F_KEY)
        if key:
            return key
        user = (item.get("login") or {}).get("username") or ""
        appl, ctype = field(item, F_APPLIANCE).lower(), field(item, F_CTYPE).lower()
        hits = [a for a in self.accounts()
                if acct_appliance(a).lower() == appl and acct_user(a) == user
                and (not ctype or acct_ctype(a).lower() == ctype)]
        if len(hits) != 1:
            raise RotatorError(f"{len(hits)} VCF accounts match {user}@{appl}"
                               + (f" type {ctype}" if ctype else "")
                               + ("; set vcf_credential_type" if len(hits) > 1 else ""))
        return str(hits[0]["passwordAccountKey"])

    def account(self, key: str) -> dict | None:
        return next((a for a in self.accounts() if str(a.get("passwordAccountKey")) == key), None)

    def drift(self, item: dict, key: str) -> str | None:
        """Was the password changed in VCF after the vault last knew about it?"""
        acct = self.account(key)
        changed = acct_updated(acct) if acct else None
        if not changed:
            return None
        known = [iso_to_epoch(field(item, F_LAST)) or 0.0]
        seen = field(item, F_SEEN)
        if seen.isdigit():
            known.append(int(seen) / 1000)
        if max(known) == 0.0:
            return None                    # never rotated by this tool: nothing to compare
        if changed / 1000 > max(known) + DRIFT_TOLERANCE_S:
            return (f"password was changed in VCF at {ms_iso(changed)}, outside this tool; "
                    "the vault copy may be stale. Run sync, or update the vault password, then: reset --item ID")
        return None

    def vcf_changed(self, item: dict) -> int | None:
        """VCF's lastPasswordUpdateTimestamp (ms) for the item's account, if VCF Ops lists it."""
        try:
            acct = self.account(self.resolve_key(item))
        except RotatorError:
            return None
        return acct_updated(acct) if acct else None

    @staticmethod
    def vault_known(item: dict) -> float:
        """Latest time (epoch s) the vault is known to hold the live password:
        the rotator's own last rotation, the last VCF change it caught up with,
        and, for items the rotator does not track, the item's last edit (a
        person may have updated it on purpose)."""
        known = [iso_to_epoch(field(item, F_LAST)) or 0.0]
        seen = field(item, F_SEEN)
        if seen.isdigit():
            known.append(int(seen) / 1000)
        tracked = max(known) > 0 and field(item, F_ROTATION).lower() in MANAGED_MODES
        if not tracked:
            known.append(iso_to_epoch(item.get("revisionDate") or "") or 0.0)
        return max(known)

    def due(self, item: dict) -> bool:
        if field(item, F_WANT):
            return True                                    # a requested password waits
        if field(item, F_ROTATION).lower() != "auto":
            return False                                   # manual: only on request
        last = field(item, F_LAST)
        if not last:
            return True
        days = int_field(item, F_DAYS, self.cfg["rotation"]["default_days"])
        try:
            when = dt.datetime.fromisoformat(last)
        except ValueError:
            return True
        if when.tzinfo is None:
            when = when.replace(tzinfo=dt.timezone.utc)
        return dt.datetime.now(dt.timezone.utc) - when >= dt.timedelta(days=days)

    def save(self, item: dict) -> dict:
        return self.vault.save_item(item)

    # -- state transitions
    def replace_password(self, item: dict, new: str) -> dict:
        """Make `new` the item's password and save; the old one goes to the
        item's password history."""
        old = item["login"].get("password") or ""
        item["login"]["password"] = new
        saved = self.save(item)
        hist = [h.get("password") for h in (saved.get("passwordHistory") or [])]
        if old and old != new and old not in hist:        # older bw versions don't add it
            saved["passwordHistory"] = [{"lastUsedDate": now_iso(), "password": old}] + \
                                       (saved.get("passwordHistory") or [])
            saved = self.save(saved)
        return saved

    @staticmethod
    def keep_in_history(item: dict, pw: str) -> None:
        """Put a password into the item's password history (saved with the item),
        so taking it out of a field never loses it."""
        if not pw or pw == (item.get("login") or {}).get("password"):
            return
        hist = item.get("passwordHistory") or []
        if pw not in [h.get("password") for h in hist]:
            item["passwordHistory"] = [{"lastUsedDate": now_iso(), "password": pw}] + hist

    def commit(self, item: dict) -> None:
        """Pending password is live in VCF: make it the item's password."""
        new = field(item, F_PENDING)
        if field(item, F_WANT) == new:
            set_field(item, F_WANT, None)                 # the request is done
        for name in (F_PENDING, F_REQ, F_SINCE, F_ERR):
            set_field(item, name, None)
        set_field(item, F_STATE, "ok")
        set_field(item, F_LAST, now_iso())
        self.replace_password(item, new)
        log.info("rotated: %s", label(item))

    def abandon(self, item: dict, state: str, error: str) -> None:
        """VCF did not apply the pending password: keep the old one as the password.
        The pending one moves to the password history, never deleted."""
        self.keep_in_history(item, field(item, F_PENDING))
        for name in (F_PENDING, F_REQ, F_SINCE):
            set_field(item, name, None)
        set_field(item, F_STATE, state)
        set_field(item, F_ERR, scrub(f"{now_iso()} {error}")[:500])
        self.save(item)

    def mark(self, item: dict, state: str, error: str) -> None:
        """Keep everything (old + pending password) for a human to decide."""
        set_field(item, F_STATE, state)
        set_field(item, F_ERR, scrub(f"{now_iso()} {error}")[:500])
        self.save(item)

    # -- recovery of an interrupted rotation
    def recover(self, item: dict) -> bool:
        """Returns False when the item needs attention."""
        req = field(item, F_REQ)
        if not req:
            msg = ("interrupted before VCF confirmed the request; check which password "
                   "works (current or pending_password), then run: resolve --keep current|pending")
            if not self.dry:
                self.mark(item, "needs-check", msg)
            alert(self.cfg, "needs-check", item, msg)
            return False
        state, detail = self.ops.request_state(req)
        log.info("resuming %s: request %s is %s", label(item), req, state)
        if self.dry:
            return True
        if state in DONE_STATES:
            self.commit(item)
        elif state in FAILED_STATES:
            self.abandon(item, "failed", f"VCF request {req} {state}: {detail}")
            alert(self.cfg, "failed", item, f"VCF request {state}: {detail}")
            return False
        return True                      # still running: next run looks again

    # -- one rotation
    def rotate(self, item: dict) -> bool:
        """Returns False when the rotation failed or needs attention."""
        key = self.resolve_key(item)
        if field(item, F_KEY) != key and not self.dry:
            set_field(item, F_KEY, key)
            item = self.save(item)
        drift = self.drift(item, key)
        if drift:
            if not self.dry:
                self.mark(item, "needs-check", drift)
            alert(self.cfg, "drift", item, drift)
            return False
        current = (item.get("login") or {}).get("password") or ""
        if not current:
            raise RotatorError("item has no current password")
        requested = field(item, F_WANT)
        remember_secret(current)
        remember_secret(requested)
        if requested:
            bad = check_requested(requested, self.cfg["rotation"]["specials"])
            if bad:
                if not self.dry:
                    self.mark(item, "failed", f"{bad}; VCF was not contacted")
                alert(self.cfg, "failed", item, bad)
                return False
            if requested == current:
                log.info("%s: requested_password is already the current password", label(item))
                if not self.dry:
                    set_field(item, F_WANT, None)
                    self.save(item)
                return True
        length = int_field(item, F_LEN, self.cfg["rotation"]["default_length"])
        if self.dry:
            what = "set the requested password on" if requested else f"rotate (length {length})"
            log.info("DRY RUN would %s %s (account key %s)", what, label(item), key)
            return True
        new = requested or generate_password(length, self.cfg["rotation"]["specials"])
        remember_secret(new)

        # 1. write-ahead: the new password is in the vault before VCF sees it
        set_field(item, F_PENDING, new, hidden=True)
        set_field(item, F_SINCE, now_iso())
        set_field(item, F_STATE, "pending")
        set_field(item, F_REQ, None)
        item = self.save(item)
        if field(self.vault.get_item(item["id"]), F_PENDING) != new:
            self.abandon(item, "failed", "write-ahead check failed; VCF was not contacted")
            alert(self.cfg, "failed", item, "write-ahead check failed; VCF was not contacted")
            return False

        # 2. ask VCF to apply it
        try:
            req = self.ops.update_password(key, current, new)
        except AmbiguousError as e:
            self.mark(item, "needs-check", f"update call outcome unknown: {e}")
            alert(self.cfg, "needs-check", item, str(e))
            return False
        except RotatorError as e:
            self.abandon(item, "failed", str(e))
            alert(self.cfg, "failed", item, str(e))
            return False
        set_field(item, F_REQ, req)
        item = self.save(item)

        # 3. wait for the task, then commit or roll back
        state, detail = self.ops.wait(req)
        if state in DONE_STATES:
            self.commit(item)
            return True
        if state in FAILED_STATES:
            self.abandon(item, "failed", f"VCF request {req} {state}: {detail}")
            alert(self.cfg, "failed", item, f"VCF request {state}: {detail}")
            return False
        log.warning("%s: request %s still %s; will resume next run", label(item), req, state)
        return True

    # -- VCF -> vault
    def sync_item(self, item: dict) -> tuple[str, str]:
        """Bring one vault item in line with SDDC Manager where that is safe.
        Returns (action, detail); detail never holds a password."""
        assert self.sddc is not None
        user = (item.get("login") or {}).get("username") or ""
        appl = field(item, F_APPLIANCE)
        if not appl or appl == "-":
            return "skip", "no vcf_appliance field"
        state = field(item, F_STATE)
        if state == "pending":
            return "skip", "rotation in progress; run resumes or flags it"
        pwds, n = self.sddc.passwords(appl, user, field(item, F_CTYPE))
        if not n:
            return "not-in-sddc", "SDDC Manager does not hold this account"
        if len(pwds) != 1:
            return "unknown", f"SDDC Manager holds {len(pwds)} different passwords for it; check by hand"
        live = next(iter(pwds))
        current = (item.get("login") or {}).get("password") or ""
        pending = field(item, F_PENDING)
        changed = self.vcf_changed(item)
        would = "would " if self.dry else ""

        if pending:                                   # an interrupted rotation
            if live == pending:
                if not self.dry:
                    if changed:
                        set_field(item, F_SEEN, str(changed))
                    self.commit(item)
                return would + "completed", "SDDC Manager holds the pending password: rotation finished"
            if live == current:
                why = self.undo_blocker(item, changed)
                if why:
                    return "unknown", (f"SDDC Manager still holds the old password, but {why}; check "
                                       "which password works, then: resolve --keep current|pending")
                if not self.dry:
                    self.keep_in_history(item, pending)
                    for name in (F_PENDING, F_REQ, F_SINCE, F_ERR):
                        set_field(item, name, None)
                    set_field(item, F_STATE, "ok")
                    self.save(item)
                return would + "undone", ("SDDC Manager holds the current password: the unused pending "
                                          "one moved to the password history")
            return "unknown", "SDDC Manager holds neither the current nor the pending password"

        if live == current:
            if state == "needs-check":
                if not self.dry:
                    set_field(item, F_STATE, "ok")
                    set_field(item, F_ERR, None)
                    if changed:
                        set_field(item, F_SEEN, str(changed))
                    self.save(item)
                return would + "confirmed", "SDDC Manager holds the vault password: needs-check cleared"
            return "in-sync", ""

        if not current:
            if not self.dry:
                if changed:
                    set_field(item, F_SEEN, str(changed))
                self.replace_password(item, live)
            return would + "filled", "empty vault item filled from SDDC Manager"

        if not changed or changed / 1000 <= self.vault_known(item) + DRIFT_TOLERANCE_S:
            return "differs", ("vault and SDDC Manager differ, and VCF reports no password change "
                               "newer than the vault's; NOT changed (check by hand)")
        if not self.dry:
            set_field(item, F_SEEN, str(changed))
            if state == "needs-check":
                set_field(item, F_STATE, "ok")
                set_field(item, F_ERR, None)
            self.replace_password(item, live)
        return would + "updated", f"changed in VCF at {ms_iso(changed)}; vault updated from SDDC Manager"

    def undo_blocker(self, item: dict, changed: int | None) -> str | None:
        """Why an interrupted rotation can't be called 'never applied' yet, or None.
        SDDC Manager showing the old password is not enough on its own: VCF may still
        be applying the change, or SDDC Manager may not have caught up."""
        since = iso_to_epoch(field(item, F_SINCE))
        if not since:
            return "the rotation's start time is unknown"
        wait_s = 60 * float(self.cfg["ops"]["task_timeout_minutes"]) + UNDO_MARGIN_S
        if time.time() - since < wait_s:
            return f"the rotation started less than {round(wait_s / 60)} minutes ago and may still apply"
        if changed and changed / 1000 >= since - DRIFT_TOLERANCE_S:
            return f"VCF reports a password change at {ms_iso(changed)}, after the rotation started"
        return None

    def sync(self, items: list[dict]) -> dict[str, int]:
        protected = {self.cfg["vault"]["ops_credential_item"], self.cfg["sddc"].get("credential_item")}
        counts: dict[str, int] = {}
        for item in items:
            if item.get("type") != 1 or item.get("id") in protected:
                continue
            try:
                action, detail = self.sync_item(self.vault.get_item(item["id"]))
            except RotatorError as e:
                action, detail = "error", scrub(e)
            except Exception as e:                       # one odd item must not stop the sync
                action, detail = "error", f"unexpected {type(e).__name__}: {scrub(e)}"
            counts[action] = counts.get(action, 0) + 1
            level = logging.WARNING if action in ("differs", "unknown", "error") else logging.INFO
            if action not in ("in-sync", "skip", "not-in-sddc") or log.isEnabledFor(logging.DEBUG):
                log.log(level, "sync %-14s %s%s", action, label(item), f": {detail}" if detail else "")
            if not self.dry and action in ("updated", "completed", "undone", "confirmed", "filled"):
                alert(self.cfg, "synced", item, f"{action}: {detail}")
            elif not self.dry and action in ("differs", "unknown") and \
                    field(item, F_ROTATION).lower() in MANAGED_MODES:
                alert(self.cfg, "sync-" + action, item, detail)
        return counts

    # -- commands
    def run(self, only: str | None = None, force: bool = False) -> int:
        problems, rotated = 0, 0
        limit = int(self.cfg["rotation"]["max_per_run"])
        items = [self.vault.get_item(only)] if only else self.managed()
        if only and field(items[0], F_ROTATION).lower() not in MANAGED_MODES:
            log.error("%s: rotation field is not 'auto' or 'manual'", label(items[0]))
            return 1
        if self.sddc is not None:
            counts = self.sync(items)
            log.info("sync from SDDC Manager: %s", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
            items = [self.vault.get_item(only)] if only else self.managed()
        for item in items:
            name = label(item)
            state = field(item, F_STATE)
            try:
                if state == "pending":
                    if not self.recover(item):
                        problems += 1
                    continue
                if state in ("failed", "needs-check"):
                    log.warning("skipping %s: state %s (%s)", name, state, field(item, F_ERR))
                    problems += 1
                    continue
                if not (force or self.due(item)):
                    continue
                if rotated >= limit:
                    log.info("max_per_run (%d) reached; %s waits for the next run", limit, name)
                    continue
                if not self.rotate(self.vault.get_item(item["id"])):
                    problems += 1
                rotated += 1
            except AmbiguousError as e:
                problems += 1
                log.error("%s: %s", name, e)
                if not self.dry:
                    self.flag_interrupted(item, str(e))
                    alert(self.cfg, "error", item, str(e))
            except RotatorError as e:
                problems += 1
                log.error("%s: %s", name, e)
                if not self.dry:
                    alert(self.cfg, "error", item, str(e))
            except Exception as e:                       # a bug or odd reply must not stop the other items
                problems += 1
                msg = f"unexpected {type(e).__name__}: {scrub(e)}"
                log.error("%s: %s", name, msg)
                if not self.dry:
                    self.flag_interrupted(item, msg)
                    alert(self.cfg, "error", item, msg)
        return 1 if problems else 0

    def flag_interrupted(self, item: dict, why: str) -> None:
        """After an error mid-rotation: if a pending password is in the vault but no
        request id, VCF may or may not have it, so flag the item for a human."""
        try:
            fresh = self.vault.get_item(item["id"])
            if field(fresh, F_STATE) == "pending" and field(fresh, F_PENDING) and not field(fresh, F_REQ):
                self.mark(fresh, "needs-check", f"interrupted, outcome unknown: {why}")
        except Exception as e:
            log.error("%s: could not flag the item: %s", label(item), scrub(e))


def cmd_ids(vault: Vault) -> int:
    cols = json.loads(vault._bw("list", "collections"))
    orgs = {o["id"]: o.get("name") for o in json.loads(vault._bw("list", "organizations"))}
    print("Collections the service account can see (-> collection_id):")
    for c in sorted(cols, key=lambda c: c.get("name") or ""):
        print(f"  {c['id']}  {orgs.get(c.get('organizationId'), '?')} / {c.get('name')}")
    if not cols:
        print("  none: is vcf-rotator confirmed in the org with access to the collection?")
    print("\nLogin items (-> ops_credential_item is the VCF Ops API login):")
    for i in sorted(json.loads(vault._bw("list", "items")), key=lambda i: i.get("name") or ""):
        if i.get("type") == 1:
            print(f"  {i['id']}  {i.get('name')}  user={(i.get('login') or {}).get('username')}"
                  f"  rotation={field(i, F_ROTATION) or '-'}  auth_source={field(i, 'auth_source') or '-'}")
    return 0


def cmd_import(rot: "Rotator", sddc: Sddc, dry_run: bool) -> int:
    """Seed one vault item per VCF account with its current password from SDDC Manager."""
    cfg, vault = rot.cfg, rot.vault
    col_id = cfg["vault"]["collection_id"]
    col = next((c for c in vault.list_collections() if c.get("id") == col_id), None)
    if not col or not col.get("organizationId"):
        raise RotatorError(f"collection {col_id} not visible to the service account")
    org_id = col["organizationId"]
    protected = {cfg["vault"]["ops_credential_item"], cfg["sddc"]["credential_item"]}

    # Current passwords from SDDC Manager, grouped by (host, user).
    index = SddcCreds(sddc.credentials())
    creds = index.by                       # entries are popped as VCF Ops accounts claim them

    def sddc_for(fqdn: str, user: str) -> list[dict]:
        key = index.key(fqdn, user)
        return creds.pop(key) if key and key in creds else []

    # Existing vault items in the collection.
    existing: dict[tuple[str, str], dict] = {}
    for it in vault.list_items():
        if it.get("type") == 1 and it.get("id") not in protected:
            k = (field(it, F_APPLIANCE).lower(), (it.get("login") or {}).get("username") or "")
            existing.setdefault(k, it)

    targets = [(acct_appliance(a), acct_user(a), str(a.get("passwordAccountKey") or ""),
                str(a.get("appliance") or ""), True) for a in rot.accounts()]
    rows, today = [], dt.date.today().isoformat()

    def plan(fqdn: str, user: str, key: str, kind: str, in_ops: bool, found: list[dict]):
        pwds = {c.get("password") for c in found if c.get("password")}
        types = ",".join(sorted({str(c.get("credentialType")) for c in found})) or "-"
        pw = next(iter(pwds)) if len(pwds) == 1 else None
        if len(pwds) > 1:
            why = f"SDDC Manager holds {len(pwds)} different passwords ({types}); check which is current"
        elif pw is None:
            why = "password needed: SDDC Manager does not hold this account"
        else:
            why = f"imported {today} from SDDC Manager ({types})"
        if not in_ops:
            why += "; not in VCF Ops password management, so the rotator cannot rotate it"
        it = existing.get((fqdn.lower(), user))
        if it:
            if field(it, F_ROTATION).lower() in MANAGED_MODES or field(it, F_STATE):
                return ("managed", fqdn, user, "rotator owns it; untouched", None)
            cur = (it.get("login") or {}).get("password")
            if not cur and pw:
                return ("fill", fqdn, user, why, (it, pw))
            if cur and pw and cur != pw:
                return ("differs", fqdn, user, "vault password differs from SDDC Manager; NOT changed", None)
            return ("exists", fqdn, user, "already in the vault", None)
        name = f"{fqdn.split('.')[0]} {user}"
        fields = [{"name": F_ROTATION, "value": "off", "type": FIELD_TEXT},
                  {"name": F_APPLIANCE, "value": fqdn, "type": FIELD_TEXT}]
        if key:
            fields.append({"name": F_KEY, "value": key, "type": FIELD_TEXT})
        new = {"organizationId": org_id, "collectionIds": [col_id], "folderId": None, "type": 1,
               "name": name, "notes": f"{kind} account. {why}.", "favorite": False, "reprompt": 0,
               "fields": fields,
               "login": {"username": user, "password": pw, "totp": None,
                         "uris": [{"match": None, "uri": f"https://{fqdn}"}]}}
        return ("create" if pw else "create-empty", fqdn, user, why, new)

    for fqdn, user, key, kind, in_ops in targets:
        rows.append(plan(fqdn, user, key, kind, in_ops, sddc_for(fqdn, user)))
    skipped_service = 0
    for (host, user), found in sorted(creds.items()):            # SDDC-only accounts
        # VCF-internal service/system accounts (svc-*): SDDC Manager returns no
        # password for them and VCF manages them itself. Never seed those.
        if all(str(c.get("accountType", "")).upper() in ("SERVICE", "SYSTEM") or not c.get("password")
               for c in found):
            skipped_service += 1
            continue
        kind = str((found[0].get("resource") or {}).get("resourceType") or "")
        rows.append(plan(host, user, "", kind, False, found))

    counts: dict[str, int] = {}
    for action, fqdn, user, why, payload in rows:
        counts[action] = counts.get(action, 0) + 1
        if not dry_run and payload is not None:
            if action == "fill":
                it, pw = payload
                it["login"]["password"] = pw
                vault.save_item(it)
            else:
                vault.create_item(payload)
        print(f"  {('would ' if dry_run and payload is not None else '') + action:20} {fqdn:42} {user:28} {why}")
    if skipped_service:
        counts["skipped (VCF service accounts)"] = skipped_service
    print("\n" + ("DRY RUN, nothing written. " if dry_run else "") +
          ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    return 1 if counts.get("differs") else 0


def cmd_status(vault: Vault) -> int:
    rows = []
    for i in vault.list_items():
        if i.get("type") != 1:
            continue
        rows.append((i.get("name") or "", field(i, F_ROTATION) or "-", field(i, F_STATE) or "-",
                     field(i, F_LAST) or "never",
                     "yes" if field(i, F_PENDING) else ("requested" if field(i, F_WANT) else ""),
                     field(i, F_ERR)[:60]))
    w = [max(len(r[c]) for r in rows + [("item", "rotation", "state", "last rotated", "pending", "")])
         for c in range(5)]
    print(f"{'item':<{w[0]}}  {'rotation':<{w[1]}}  {'state':<{w[2]}}  {'last rotated':<{w[3]}}  {'pending':<{w[4]}}  last error")
    for r in rows:
        print(f"{r[0]:<{w[0]}}  {r[1]:<{w[1]}}  {r[2]:<{w[2]}}  {r[3]:<{w[3]}}  {r[4]:<{w[4]}}  {r[5]}")
    return 0


def cmd_probe(rot: Rotator) -> int:
    accts = rot.accounts()
    print(f"VCF Operations: {len(accts)} password accounts")
    if accts:
        print("  fields in an account record:", ", ".join(sorted(accts[0])))
    for a in sorted(accts, key=lambda a: (str(a.get("appliance")), acct_appliance(a), acct_user(a))):
        exp = a.get("expiryDate")
        exp = dt.datetime.fromtimestamp(exp / 1000, dt.timezone.utc).date().isoformat() if isinstance(exp, (int, float)) and exp > 0 else "-"
        print(f"  {str(a.get('appliance', '')):16} {acct_appliance(a):40} {acct_user(a):28} {acct_ctype(a):8}"
              f" {str(a.get('status', '')):9} expires {exp:10}  key={a.get('passwordAccountKey')}")
    print("\nVault items with rotation=auto or manual:")
    for item in rot.managed():
        try:
            key = rot.resolve_key(item)
            print(f"  OK    {label(item)} -> {key}")
        except RotatorError as e:
            print(f"  FIX   {label(item)}: {e}")
    return 0


def cmd_sync(rot: Rotator, only: str | None) -> int:
    items = [rot.vault.get_item(only)] if only else rot.vault.list_items()
    counts = rot.sync(items)
    print(("DRY RUN, nothing written. " if rot.dry else "") +
          ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    return 1 if any(counts.get(k) for k in ("differs", "unknown", "error")) else 0


def connect_sddc(cfg: dict, vault: Vault, host: str | None, ask: bool) -> Sddc:
    sc = cfg["sddc"]
    host = host or sc.get("host")
    if not host:
        raise RotatorError("SDDC Manager host: pass --sddc-host or set [sddc] host")
    sddc = Sddc(host, cfg["ops"])
    item_id = sc.get("credential_item") or ""
    if ask or not item_id or "CHANGE-ME" in item_id:
        if not sys.stdin.isatty():
            raise RotatorError("no [sddc] credential_item and no terminal to ask for the login")
        user = input(f"SDDC Manager ({host}) admin user: ").strip()
        sddc.login(user, getpass.getpass("Password (hidden): "))
    else:
        sitem = vault.get_item(item_id)
        sddc.login(sitem["login"]["username"], sitem["login"]["password"])
    return sddc


def cmd_resolve(rot: Rotator, item_id: str, keep: str) -> int:
    item = rot.vault.get_item(item_id)
    if not field(item, F_PENDING):
        log.error("%s has no pending password", label(item))
        return 1
    if keep == "pending":
        rot.commit(item)
    else:
        rot.abandon(item, "ok", "resolved manually: current password kept")
    log.info("%s resolved (%s)", label(item), keep)
    return 0


def cmd_reset(rot: Rotator, item_id: str) -> int:
    item = rot.vault.get_item(item_id)
    if field(item, F_PENDING):
        log.error("%s still has a pending password: use resolve first", label(item))
        return 1
    set_field(item, F_STATE, "ok")
    set_field(item, F_ERR, None)
    try:
        acct = rot.account(rot.resolve_key(item))
        if acct and acct_updated(acct):
            set_field(item, F_SEEN, str(acct_updated(acct)))
    except RotatorError as e:
        log.warning("%s: could not read VCF change time (%s)", label(item), e)
    rot.save(item)
    log.info("%s reset to ok", label(item))
    return 0


# ---------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vcf-rotator", description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", default=os.environ.get("VCF_ROTATOR_CONFIG", "/etc/vcf-rotator/config.toml"))
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ids")
    p_imp = sub.add_parser("import")
    p_imp.add_argument("--dry-run", action="store_true")
    p_imp.add_argument("--sddc-host", help="SDDC Manager FQDN (default: [sddc] host)")
    p_imp.add_argument("--ask-login", action="store_true",
                       help="type the SDDC Manager login now (hidden) instead of reading a vault item")
    sub.add_parser("probe")
    sub.add_parser("status")
    p_run = sub.add_parser("run")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--item")
    p_run.add_argument("--force", action="store_true")
    p_syn = sub.add_parser("sync")
    p_syn.add_argument("--dry-run", action="store_true")
    p_syn.add_argument("--item")
    p_syn.add_argument("--sddc-host", help="SDDC Manager FQDN (default: [sddc] host)")
    p_syn.add_argument("--ask-login", action="store_true",
                       help="type the SDDC Manager login now (hidden) instead of reading a vault item")
    p_res = sub.add_parser("resolve")
    p_res.add_argument("--item", required=True)
    p_res.add_argument("--keep", required=True, choices=["current", "pending"])
    p_rst = sub.add_parser("reset")
    p_rst.add_argument("--item", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "run" and args.force and not args.item:
        ap.error("--force needs --item")

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(message)s")
    for handler in logging.getLogger().handlers:
        handler.addFilter(ScrubFilter())
    try:
        cfg = load_config(args.config)
    except (OSError, tomllib.TOMLDecodeError, RotatorError) as e:
        log.error("config %s: %s", args.config, e)
        return 2
    state_dir = os.path.dirname(cfg["vault"]["appdata_dir"].rstrip("/")) or "."
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    lock = open(os.path.join(state_dir, "rotator.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log.error("another vcf-rotator is running")
        return 1

    try:
        vault = Vault(cfg["vault"])
        ops = Ops(cfg["ops"])
    except (RotatorError, OSError, ssl.SSLError) as e:
        log.error("%s", e)
        return 2
    try:
        vault.open()
        if args.cmd == "status":
            return cmd_status(vault)
        if args.cmd == "ids":
            return cmd_ids(vault)
        cred = vault.get_item(cfg["vault"]["ops_credential_item"])
        ops.login(cred["login"]["username"], cred["login"]["password"], field(cred, "auth_source"))
        rot = Rotator(cfg, vault, ops, dry_run=getattr(args, "dry_run", False))
        if args.cmd == "probe":
            return cmd_probe(rot)
        if args.cmd in ("import", "sync"):
            sddc = connect_sddc(cfg, vault, args.sddc_host, args.ask_login)
            try:
                if args.cmd == "import":
                    return cmd_import(rot, sddc, args.dry_run)
                rot.sddc = SddcCreds(sddc.credentials())
                return cmd_sync(rot, args.item)
            finally:
                sddc.logout()
        if args.cmd == "run":
            if cfg["sddc"].get("auto_sync"):
                try:                       # a failed sync must not block rotation: drift checks still guard
                    if "CHANGE-ME" in (cfg["sddc"].get("credential_item") or "CHANGE-ME"):
                        raise RotatorError("auto_sync needs [sddc] credential_item (a vault item)")
                    sddc = connect_sddc(cfg, vault, None, False)
                    rot.sddc = SddcCreds(sddc.credentials())
                    sddc.logout()
                except Exception as e:
                    log.error("auto_sync skipped: %s", scrub(e))
                    alert(cfg, "sync-error", None, str(e))
            return rot.run(only=args.item, force=args.force)
        if args.cmd == "resolve":
            return cmd_resolve(rot, args.item, args.keep)
        if args.cmd == "reset":
            return cmd_reset(rot, args.item)
        return 2
    except RotatorError as e:
        log.error("%s", e)
        alert(cfg, "run-error", None, str(e))
        return 1
    except Exception as e:                               # last resort: never fail silently
        log.error("unexpected %s: %s", type(e).__name__, scrub(e))
        alert(cfg, "run-error", None, f"unexpected {type(e).__name__}: {e}")
        return 1
    finally:
        ops.logout()
        vault.close()


if __name__ == "__main__":
    sys.exit(main())
