#!/usr/bin/env python3
"""Convert a Nextcloud Passwords CSV export into a Bitwarden CSV import file.

Nextcloud: Passwords app > More > Backup and Restore > Export > CSV, with
"Include header line" on. Any column set works: columns are matched by header
name, and anything not recognised is kept as a custom field instead of dropped.

    python3 -I ncpasswords-to-bitwarden.py /dev/shm/nc.csv /dev/shm/bw.csv --org --reprompt

--org      write the organization format (collections column) instead of the
           personal-vault format (folder column).
--reprompt mark every item "master password re-prompt".

Both files contain every password in plain text. Keep them in /dev/shm (RAM),
and `shred -u` them once the import is checked.
"""
import argparse
import csv
import io
import os
import sys

# Header names seen in Nextcloud Passwords exports (any language set to
# English), lower-cased. First match wins.
ALIASES = {
    "name": ["label", "name", "title"],
    "username": ["username", "user", "login", "user name"],
    "password": ["password", "pass"],
    "url": ["url", "website", "uri", "link"],
    "notes": ["notes", "note", "comment", "description"],
    "folder": ["folder", "folder label", "foldername", "folder name", "path"],
    "tags": ["tags", "tag", "tag labels"],
    "favorite": ["favorite", "favourite", "starred"],
    "totp": ["totp", "otp", "otpauth", "2fa", "one-time password"],
}

# Metadata that means nothing to Bitwarden; not carried over.
SKIP = {
    "id", "revision", "uuid", "hash", "cse type", "csetype", "cse key", "csekey",
    "sse type", "ssetype", "status", "status code", "statuscode", "shared",
    "editable", "hidden", "trashed", "created", "updated", "edited",
    "client", "share", "share id", "folder id", "parent",
}

TRUE = {"1", "true", "yes", "y", "on"}

PERSONAL_HEADER = ["folder", "favorite", "type", "name", "notes", "fields", "reprompt",
                   "login_uri", "login_username", "login_password", "login_totp"]
ORG_HEADER = ["collections", "type", "name", "notes", "fields", "reprompt",
              "login_uri", "login_username", "login_password", "login_totp"]


def map_columns(header):
    lower = [h.strip().lower() for h in header]
    mapping, used = {}, set()
    for key, names in ALIASES.items():
        for n in names:
            if n in lower and lower.index(n) not in used:
                mapping[key] = lower.index(n)
                used.add(lower.index(n))
                break
    extras = [(i, header[i].strip()) for i, h in enumerate(lower)
              if i not in used and h and h not in SKIP]
    return mapping, extras


def convert(rows, org, reprompt):
    header = rows[0]
    mapping, extras = map_columns(header)
    if "password" not in mapping or "name" not in mapping:
        sys.exit(f"Could not find label and password columns in header: {header}\n"
                 "Export again with 'Include header line' on.")

    def get(row, key):
        i = mapping.get(key)
        return row[i].strip() if i is not None and i < len(row) else ""

    out = []
    for n, row in enumerate(rows[1:], start=2):
        if not any(c.strip() for c in row):
            continue
        fields = []
        tags = get(row, "tags")
        if tags:
            fields.append(f"tags: {tags}")
        for i, label in extras:
            if i < len(row) and row[i].strip():
                value = row[i].strip().replace("\r\n", " ").replace("\n", " ")
                fields.append(f"{label}: {value}")

        folder = get(row, "folder").strip("/")
        name = get(row, "name") or get(row, "url") or f"Imported item {n}"
        item = {
            "type": "login",
            "name": name,
            "notes": get(row, "notes"),
            "fields": "\n".join(fields),
            "reprompt": "1" if reprompt else "0",
            "login_uri": get(row, "url"),
            "login_username": get(row, "username"),
            "login_password": get(row, "password"),
            "login_totp": get(row, "totp"),
        }
        if org:
            item["collections"] = folder
        else:
            item["folder"] = folder
            item["favorite"] = "1" if get(row, "favorite").lower() in TRUE else ""
        out.append(item)
    return out, mapping, extras


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="Nextcloud Passwords CSV export (with header line)")
    ap.add_argument("output", help="Bitwarden CSV to write")
    ap.add_argument("--org", action="store_true", help="organization import format")
    ap.add_argument("--reprompt", action="store_true", help="set master password re-prompt on every item")
    ap.add_argument("--delimiter", default=None, help="input delimiter (default: detect)")
    args = ap.parse_args()

    with open(args.input, newline="", encoding="utf-8-sig") as f:
        text = f.read()
    delim = args.delimiter
    if delim is None:
        try:
            delim = csv.Sniffer().sniff(text.splitlines()[0], delimiters=",;\t").delimiter
        except (csv.Error, IndexError):
            delim = ","
    rows = list(csv.reader(io.StringIO(text), delimiter=delim))
    if len(rows) < 2:
        sys.exit("Input has no rows.")

    items, mapping, extras = convert(rows, args.org, args.reprompt)

    if not args.output.startswith("/dev/shm/"):
        print("WARNING: output is not under /dev/shm; plain-text passwords will touch disk.",
              file=sys.stderr)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=ORG_HEADER if args.org else PERSONAL_HEADER,
                           quoting=csv.QUOTE_MINIMAL)
        w.writeheader()
        w.writerows(items)

    header = rows[0]
    print(f"Converted {len(items)} items -> {args.output}", file=sys.stderr)
    print("Mapped: " + ", ".join(f"{k}<-'{header[i]}'" for k, i in mapping.items()), file=sys.stderr)
    if extras:
        print("Kept as custom fields: " + ", ".join(l for _, l in extras), file=sys.stderr)
    no_pw = sum(1 for i in items if not i["login_password"])
    if no_pw:
        print(f"Note: {no_pw} items have no password.", file=sys.stderr)


if __name__ == "__main__":
    main()
