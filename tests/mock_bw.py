#!/usr/bin/env python3
"""Minimal stand-in for the Bitwarden CLI. State in $MOCKBW_DB (JSON).
Logs every argv to $MOCKBW_ARGV so tests can check no secret is passed there.
Like older bw versions, it does NOT add password history on edit. Like the
server, it stamps revisionDate on every create/edit."""
import base64, datetime as dt, json, os, sys

db_path, argv_log = os.environ["MOCKBW_DB"], os.environ["MOCKBW_ARGV"]
with open(argv_log, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
db = json.load(open(db_path))
a = sys.argv[1:]

def save():
    json.dump(db, open(db_path, "w"), indent=1)

def stamp(item):
    item["revisionDate"] = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")

def need_session():
    if os.environ.get("BW_SESSION") != "mock-session":
        print("Vault is locked.", file=sys.stderr); sys.exit(1)

cmd = a[0]
if cmd == "status":
    print(json.dumps({"status": db["status"], "serverUrl": db.get("server")}))
elif cmd == "config":
    db["server"] = a[2]; save(); print("Saved setting `config`.")
elif cmd == "login":
    assert os.environ.get("BW_CLIENTID") and os.environ.get("BW_CLIENTSECRET")
    db["status"] = "locked"; save(); print("You are logged in!")
elif cmd == "unlock":
    if os.environ.get(a[a.index("--passwordenv") + 1]) != db["master"]:
        print("Invalid master password.", file=sys.stderr); sys.exit(1)
    print("mock-session")
elif cmd == "logout":
    db["status"] = "unauthenticated"; save(); print("You have logged out.")
elif cmd in ("sync", "lock"):
    print("ok")
elif cmd == "list" and a[1] == "collections":
    need_session(); print(json.dumps([{"id": "col-vcf", "organizationId": "org-1", "name": "VCF (managed)"}]))
elif cmd == "list" and a[1] == "organizations":
    need_session(); print(json.dumps([{"id": "org-1", "name": "Infra"}]))
elif cmd == "list" and "--collectionid" not in a:
    need_session(); print(json.dumps(db["items"]))
elif cmd == "list":
    need_session()
    col = a[a.index("--collectionid") + 1]
    print(json.dumps([i for i in db["items"] if col in i.get("collectionIds", [])]))
elif cmd == "get":
    need_session()
    hit = [i for i in db["items"] if i["id"] == a[2]]
    if not hit:
        print("Not found.", file=sys.stderr); sys.exit(1)
    print(json.dumps(hit[0]))
elif cmd == "create":
    need_session()
    new = json.loads(base64.b64decode(sys.stdin.read()))
    db.setdefault("seq", 0); db["seq"] += 1
    new["id"] = f"i-new{db['seq']}"; stamp(new)
    db["items"].append(new); save(); print(json.dumps(new))
elif cmd == "edit":
    need_session()
    if os.environ.get("MOCKBW_FAIL_EDIT"):
        print("Server error", file=sys.stderr); sys.exit(1)
    new = json.loads(base64.b64decode(sys.stdin.read())); stamp(new)
    db["items"] = [new if i["id"] == a[2] else i for i in db["items"]]
    save(); print(json.dumps(new))
else:
    print("unknown", cmd, file=sys.stderr); sys.exit(2)
