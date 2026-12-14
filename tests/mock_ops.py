#!/usr/bin/env python3
"""Minimal HTTPS stand-in for the VCF Operations 9.1 password-management API.
Response shapes follow the VCF Operations 9.1 OpenAPI spec
(VcfPasswordAccountsResponse, WorkflowRequest) and SDDC Manager's /v1/tokens and
/v1/credentials.
State in argv[1] (JSON), re-read on every request so tests can change modes.
Per-account "mode": ok | reject | drop (applies, then drops the connection)
| fail (task FAILED, not applied) | stuck (task RUNNING until mode becomes ok)
| echo400 (rejects, quoting the submitted password in the error)
| truncate (applies, then cuts the reply short) | html200 (applies, replies 200 with HTML)."""
import json, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

STATE, CERT, KEY, PORT = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
lock = threading.Lock()

def load(): return json.load(open(STATE))

def apply(s, acct, new):
    """VCF applies a password; SDDC Manager's credential store follows, as in VCF 9."""
    acct["password"] = new
    acct["lastPasswordUpdateTimestamp"] = int(time.time() * 1000)
    for c in s.get("sddc_creds", []):
        if (c["resource"]["resourceName"].lower() == acct["applianceFqdn"].lower()
                and c["username"] == acct["userName"]
                and c.get("credentialType", acct["credentialType"]) == acct["credentialType"]):
            c["password"] = new
def save(s): json.dump(s, open(STATE, "w"), indent=1)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n)) if n else {}

    def authed(self, s):
        return self.headers.get("Authorization") == "OpsToken tok-123"

    def do_POST(self):
        with lock:
            s, u, b = load(), urlparse(self.path), self.body()
            if u.path == "/suite-api/api/auth/token/acquire":
                if b == {"username": "svc-rotator", "password": s["api_password"]}:
                    return self.send(200, {"token": "tok-123", "validity": 0})
                return self.send(401, {"message": "bad login"})
            if u.path == "/v1/tokens":
                if b == {"username": "admin@local", "password": s.get("sddc_password")}:
                    return self.send(201, {"accessToken": "sddc-tok", "refreshToken": {"id": "r"}})
                return self.send(401, {"message": "bad sddc login"})
            if u.path == "/suite-api/api/auth/token/release":
                return self.send(200, {})
            if not self.authed(s):
                return self.send(401, {"message": "no token"})
            if u.path.endswith("/password-management/accounts/query"):
                q = parse_qs(u.query); page, size = int(q["page"][0]), int(q["pageSize"][0])
                accts = [{k: v for k, v in a.items() if k not in ("password", "mode")}
                         for a in s["accounts"]]
                return self.send(200, {"links": [], "pageInfo": {"totalCount": len(accts), "page": page,
                                                                   "pageSize": size},
                                       "vcfPasswordAccounts": accts[page * size:(page + 1) * size]})
            self.send(404, {})

    def do_PUT(self):
        with lock:
            s, u, b = load(), urlparse(self.path), self.body()
            if not self.authed(s):
                return self.send(401, {})
            key = u.path.split("/accounts/")[1].split("/")[0]
            acct = next(a for a in s["accounts"] if a["passwordAccountKey"] == key)
            if b.get("currentPassword") != acct["password"]:
                return self.send(400, {"message": "current password is incorrect"})
            mode = acct.get("mode", "ok")
            if mode == "reject":
                return self.send(400, {"message": "password does not meet policy"})
            if mode == "echo400":
                return self.send(400, {"message": f"newPassword '{b['newPassword']}' does not meet policy",
                                       "detail": b["newPassword"], "httpStatusCode": 400})
            s["seq"] += 1; rid = f"req-{s['seq']}"
            s["requests"][rid] = {"key": key, "new": b["newPassword"], "mode": mode, "polls": 0}
            if mode in ("ok", "drop", "truncate", "html200"):
                apply(s, acct, b["newPassword"])
            save(s)
            if mode == "truncate":                    # applied; the reply is cut off mid-body
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "500"); self.end_headers()
                self.wfile.write(b'{"requestId"'); self.wfile.flush()
                self.close_connection = True
                return
            if mode == "html200":                     # applied; a proxy answers with an HTML page
                raw = b"<html><body>Gateway says hello</body></html>"
                self.send_response(200); self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
                return
            if mode == "drop":
                self.close_connection = True
                self.connection.shutdown(2)   # applied, but the client never hears back
                return
            self.send(200, {"requestId": rid, "state": "CREATED", "category": "VCF_PASSWORD_MANAGEMENT",
                            "requestName": "Update password", "requestType": "VCF_PASSWORD_UPDATE"})

    def do_GET(self):
        with lock:
            s, u = load(), urlparse(self.path)
            if u.path == "/v1/credentials":
                if self.headers.get("Authorization") != "Bearer sddc-tok":
                    return self.send(401, {})
                return self.send(200, {"elements": s.get("sddc_creds", []),
                                       "pageMetadata": {"pageNumber": 0, "pageSize": 0,
                                                        "totalElements": len(s.get("sddc_creds", [])), "totalPages": 1}})
            if not self.authed(s):
                return self.send(401, {})
            rid = u.path.rsplit("/", 1)[1]
            r = s["requests"].get(rid)
            if not r:
                return self.send(404, {})
            acct = next(a for a in s["accounts"] if a["passwordAccountKey"] == r["key"])
            r["polls"] += 1
            if r["mode"] == "stuck" and acct.get("mode") == "ok":   # test released it
                r["mode"] = "ok"; apply(s, acct, r["new"])
            state = {"ok": "COMPLETED" if r["polls"] > 1 else "IN_PROGRESS", "drop": "COMPLETED",
                     "fail": "FAILED", "stuck": "IN_PROGRESS"}[r["mode"]]
            save(s)
            body = {"requestId": rid, "state": state, "category": "VCF_PASSWORD_MANAGEMENT",
                    "requestName": "Update password", "requestType": "VCF_PASSWORD_UPDATE"}
            if state == "FAILED":
                body["errorCause"] = [{"message": "SSH connection refused", "messageId": "PWD-001"}]
            self.send(200, body)

srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CERT, KEY)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("ready", flush=True)
srv.serve_forever()
