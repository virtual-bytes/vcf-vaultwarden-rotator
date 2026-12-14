#!/usr/bin/env python3
"""End-to-end tests: real vcf_rotator.py against mock_ops.py (HTTPS, cert
verified) and mock_bw.py.   python3 tests/test_rotator.py"""
import datetime as dt, json, os, shutil, socket, subprocess, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROT = os.path.join(HERE, "..", "rotator", "vcf_rotator.py")
COL = "col-vcf"


def item(iid, name, user, pw, appliance, **extra):
    vals = {"rotation": "auto", "vcf_appliance": appliance, **extra}
    fields = [{"name": k, "value": v, "type": 0} for k, v in vals.items()]
    return {"id": iid, "type": 1, "name": name, "collectionIds": [COL],
            "login": {"username": user, "password": pw}, "fields": fields, "passwordHistory": None}


def f(it, name):
    return next((x["value"] for x in it.get("fields") or [] if x["name"] == name), None)


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="vcfrot-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        cls.cert, cls.key = os.path.join(cls.d, "c.pem"), os.path.join(cls.d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", cls.key, "-out", cls.cert], check=True, capture_output=True)
        s = socket.socket(); s.bind(("127.0.0.1", 0)); cls.port = s.getsockname()[1]; s.close()
        cls.ops_state = os.path.join(cls.d, "ops.json")
        json.dump({"api_password": "api-secret-1", "seq": 0, "requests": {}, "accounts": []},
                  open(cls.ops_state, "w"))
        cls.srv = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_ops.py"), cls.ops_state,
                                    cls.cert, cls.key, str(cls.port)], stdout=subprocess.PIPE, text=True)
        assert cls.srv.stdout.readline().strip() == "ready"

    @classmethod
    def tearDownClass(cls):
        cls.srv.terminate(); cls.srv.wait(); shutil.rmtree(cls.d)

    def setUp(self):
        accts = [
            {"passwordAccountKey": "k-esx1", "appliance": "ESX", "applianceFqdn": "esx01.lab", "userName": "root", "credentialType": "SSH", "status": "ACTIVE", "password": "Esx-Old-111!"},
            {"passwordAccountKey": "k-vc-root", "applianceFqdn": "vc01.lab", "userName": "root", "credentialType": "SSH", "status": "ACTIVE", "password": "Vc-Old-222!"},
            {"passwordAccountKey": "k-nsx-admin", "applianceFqdn": "nsx01.lab", "userName": "admin", "credentialType": "API", "status": "ACTIVE", "password": "Nsx-Old-333!"},
            {"passwordAccountKey": "k-nsx-admin-ssh", "applianceFqdn": "nsx01.lab", "userName": "admin", "credentialType": "SSH", "status": "ACTIVE", "password": "Nsx-Ssh-444!"},
        ] + [{"passwordAccountKey": f"k-filler{i}", "applianceFqdn": f"h{i}.lab", "userName": "root",
              "credentialType": "SSH", "status": "ACTIVE", "password": "x"} for i in range(5)]
        s = json.load(open(self.ops_state)); s["accounts"] = accts; s["requests"] = {}
        s["sddc_password"] = "sddc-secret-1"
        s["sddc_creds"] = [self.sddc_cred(a["applianceFqdn"], a["userName"], a["password"], a["credentialType"])
                           for a in accts[:4]]
        json.dump(s, open(self.ops_state, "w"))
        self.vault = os.path.join(self.d, "vault.json")
        self.argv = os.path.join(self.d, "argv.log")
        open(self.argv, "w").close()
        json.dump({"status": "unauthenticated", "server": None, "master": "svc-master-pw", "items": [
            item("i-ops", "VCF Ops API", "svc-rotator", "api-secret-1", "-", rotation="off"),
            item("i-sddc", "SDDC admin", "admin@local", "sddc-secret-1", "-", rotation="off"),
            item("i-esx1", "esx01 root", "root", "Esx-Old-111!", "esx01.lab"),
            item("i-vc", "vc01 root", "root", "Vc-Old-222!", "vc01.lab", password_length="20"),
            item("i-nsx", "nsx01 admin", "admin", "Nsx-Old-333!", "nsx01.lab", vcf_credential_type="API"),
        ]}, open(self.vault, "w"))
        self.cfg = os.path.join(self.d, "config.toml")
        open(self.cfg, "w").write(f'''
[vault]
server = "https://vault.test"
collection_id = "{COL}"
ops_credential_item = "i-ops"
bw_binary = "{os.path.join(self.d, 'bw')}"
appdata_dir = "{os.path.join(self.d, 'appdata', 'bw')}"
[ops]
host = "127.0.0.1:{self.port}"
ca_bundle = "{self.cert}"
page_size = 3
poll_seconds = 0.05
task_timeout_minutes = 0.01
[rotation]
max_per_run = 5
[sddc]
host = "127.0.0.1:{self.port}"
credential_item = "i-sddc"
''')
        wrapper = os.path.join(self.d, "bw")
        open(wrapper, "w").write(f"#!/bin/sh\nexec {sys.executable} {os.path.join(HERE, 'mock_bw.py')} \"$@\"\n")
        os.chmod(wrapper, 0o755)

    # -- helpers
    def run_rot(self, *args, **env):
        e = dict(os.environ, MOCKBW_DB=self.vault, MOCKBW_ARGV=self.argv,
                 BW_CLIENTID="user.x", BW_CLIENTSECRET="client-secret", BW_PASSWORD="svc-master-pw", **env)
        p = subprocess.run([sys.executable, ROT, "--config", self.cfg, *args], env=e,
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def vitem(self, iid):
        return next(i for i in json.load(open(self.vault))["items"] if i["id"] == iid)

    def opw(self, key):
        return next(a for a in json.load(open(self.ops_state))["accounts"] if a["passwordAccountKey"] == key)["password"]

    def set_mode(self, key, mode):
        s = json.load(open(self.ops_state))
        for a in s["accounts"]:
            if a["passwordAccountKey"] == key:
                a["mode"] = mode
        json.dump(s, open(self.ops_state, "w"))

    def patch_item(self, iid, password=None, **fields):
        """Edit a vault item directly (as a person would in the web vault)."""
        db = json.load(open(self.vault))
        for it in db["items"]:
            if it["id"] == iid:
                if password is not None:
                    it["login"]["password"] = password
                for k, v in fields.items():
                    it["fields"] = [x for x in it["fields"] if x["name"] != k]
                    if v is not None:
                        it["fields"].append({"name": k, "value": v, "type": 1 if "password" in k else 0})
        json.dump(db, open(self.vault, "w"))

    def sddc_set(self, host, user, pw):
        """SDDC Manager's credential store shows pw (without VCF changing anything)."""
        s = json.load(open(self.ops_state))
        for c in s["sddc_creds"]:
            if c["resource"]["resourceName"] == host and c["username"] == user:
                c["password"] = pw
        json.dump(s, open(self.ops_state, "w"))

    def change_in_vcf(self, key, pw, ago_s=3600):
        """Someone changed the password in VCF (and so in SDDC Manager) ago_s seconds ago."""
        s = json.load(open(self.ops_state))
        for a in s["accounts"]:
            if a["passwordAccountKey"] == key:
                a["password"] = pw
                a["lastPasswordUpdateTimestamp"] = int((time.time() - ago_s) * 1000)
                for c in s["sddc_creds"]:
                    if (c["resource"]["resourceName"], c["username"], c["credentialType"]) == \
                            (a["applianceFqdn"], a["userName"], a["credentialType"]):
                        c["password"] = pw
        json.dump(s, open(self.ops_state, "w"))

    def assert_no_secret_leak(self, out):
        secrets = {"Esx-Old-111!", "Vc-Old-222!", "Nsx-Old-333!", "svc-master-pw", "client-secret", "api-secret-1",
                   "sddc-secret-1", "Changed-By-Hand-9!", "My#Chosen#Pw42!"}
        for i in json.load(open(self.vault))["items"]:
            secrets.add(i["login"]["password"])
            for x in i.get("fields") or []:
                if x["name"] == "pending_password":
                    secrets.add(x["value"])
        argv = open(self.argv).read()
        for sec in secrets:
            self.assertNotIn(sec, argv, "secret passed on a bw command line")
            self.assertNotIn(sec, out, "secret printed in output")

    # -- tests
    def test_probe_maps_items(self):
        rc, out = self.run_rot("probe")
        self.assertEqual(rc, 0, out)
        self.assertIn("9 password accounts", out)            # paging: 3 pages of 3
        self.assertIn("OK    esx01 root", out)
        self.assertIn("-> k-nsx-admin\n", out)               # credential type disambiguates
        self.assert_no_secret_leak(out)

    def test_dry_run_changes_nothing(self):
        before = open(self.vault).read()
        rc, out = self.run_rot("run", "--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("DRY RUN would rotate"), 3)
        self.assertEqual(json.load(open(self.vault))["items"], json.loads(before)["items"])
        self.assertEqual(self.opw("k-esx1"), "Esx-Old-111!")

    def test_rotate_all_due(self):
        rc, out = self.run_rot("run")
        self.assertEqual(rc, 0, out)
        for iid, key, old in (("i-esx1", "k-esx1", "Esx-Old-111!"), ("i-vc", "k-vc-root", "Vc-Old-222!"),
                              ("i-nsx", "k-nsx-admin", "Nsx-Old-333!")):
            it = self.vitem(iid)
            self.assertEqual(it["login"]["password"], self.opw(key), iid)
            self.assertNotEqual(it["login"]["password"], old)
            self.assertEqual(it["passwordHistory"][0]["password"], old)
            self.assertEqual(f(it, "rotation_state"), "ok")
            self.assertEqual(f(it, "vcf_account_key"), key)
            self.assertIsNone(f(it, "pending_password"))
            self.assertIsNotNone(f(it, "last_rotated"))
            self.assertLessEqual(len(it["login"]["password"]), 20)
        self.assertEqual(self.opw("k-nsx-admin-ssh"), "Nsx-Ssh-444!")   # the other admin untouched
        self.assert_no_secret_leak(out)
        rc, out = self.run_rot("run")                                    # nothing due now
        self.assertEqual(rc, 0, out)
        self.assertNotIn("rotated:", out)

    def test_rejected_keeps_old_password(self):
        self.set_mode("k-esx1", "reject")
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], "Esx-Old-111!")
        self.assertEqual(self.opw("k-esx1"), "Esx-Old-111!")
        self.assertEqual(f(it, "rotation_state"), "failed")
        self.assertIsNone(f(it, "pending_password"))
        self.assertIn("does not meet policy", f(it, "last_error"))
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")      # failed items are skipped
        self.assertIn("skipping", out)
        self.set_mode("k-esx1", "ok")
        self.assertEqual(self.run_rot("reset", "--item", "i-esx1")[0], 0)
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.vitem("i-esx1")["login"]["password"], self.opw("k-esx1"))

    def test_task_failed_rolls_back(self):
        self.set_mode("k-vc-root", "fail")
        rc, out = self.run_rot("run", "--item", "i-vc", "--force")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-vc")
        self.assertEqual(it["login"]["password"], "Vc-Old-222!")
        self.assertEqual(self.opw("k-vc-root"), "Vc-Old-222!")
        self.assertIn("SSH connection refused", f(it, "last_error"))    # from errorCause[].message

    def test_dropped_connection_needs_check_then_resolve(self):
        self.set_mode("k-esx1", "drop")                       # VCF applied it, client never heard
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "needs-check")
        self.assertEqual(f(it, "pending_password"), self.opw("k-esx1"))   # new password not lost
        self.assertEqual(it["login"]["password"], "Esx-Old-111!")
        rc, out = self.run_rot("run")
        self.assertIn("skipping esx01 root", out)            # never retried blindly
        rc, out = self.run_rot("resolve", "--item", "i-esx1", "--keep", "pending")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], self.opw("k-esx1"))
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assertEqual(it["passwordHistory"][0]["password"], "Esx-Old-111!")

    def test_stuck_task_resumes_next_run(self):
        self.set_mode("k-nsx-admin", "stuck")
        rc, out = self.run_rot("run", "--item", "i-nsx", "--force")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-nsx")
        self.assertEqual(f(it, "rotation_state"), "pending")
        self.assertTrue(f(it, "pending_request_id"))
        self.assertEqual(it["login"]["password"], "Nsx-Old-333!")
        self.set_mode("k-nsx-admin", "ok")                   # task finishes in VCF
        rc, out = self.run_rot("run")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-nsx")
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assertEqual(it["login"]["password"], self.opw("k-nsx-admin"))
        self.assertNotEqual(it["login"]["password"], "Nsx-Old-333!")

    def test_vault_write_failure_never_touches_vcf(self):
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force", MOCKBW_FAIL_EDIT="1")
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.opw("k-esx1"), "Esx-Old-111!")
        self.assertEqual(json.load(open(self.ops_state))["requests"], {})

    def test_changed_outside_rotator_is_caught(self):
        two_days_ago = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)).isoformat()
        db = json.load(open(self.vault))
        for it in db["items"]:
            if it["id"] == "i-esx1":
                it["fields"] += [{"name": "last_rotated", "value": two_days_ago, "type": 0},
                                 {"name": "rotate_days", "value": "1", "type": 0}]
        json.dump(db, open(self.vault, "w"))
        s = json.load(open(self.ops_state))                  # someone changed it in VCF an hour ago
        for a in s["accounts"]:
            if a["passwordAccountKey"] == "k-esx1":
                a["lastPasswordUpdateTimestamp"] = int((time.time() - 3600) * 1000)
                a["password"] = "Changed-By-Hand-9!"
        json.dump(s, open(self.ops_state, "w"))
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "needs-check")
        self.assertIn("outside this tool", f(it, "last_error"))
        self.assertEqual(json.load(open(self.ops_state))["requests"], {})   # VCF not called
        db = json.load(open(self.vault))                     # human fixes the vault copy, resets
        for it in db["items"]:
            if it["id"] == "i-esx1":
                it["login"]["password"] = "Changed-By-Hand-9!"
        json.dump(db, open(self.vault, "w"))
        rc, out = self.run_rot("reset", "--item", "i-esx1")
        self.assertEqual(rc, 0, out)
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], self.opw("k-esx1"))
        self.assertEqual(it["passwordHistory"][0]["password"], "Changed-By-Hand-9!")
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")   # own rotation is not drift
        self.assertEqual(rc, 0, out)

    def test_max_per_run(self):
        txt = open(self.cfg).read().replace("max_per_run = 5", "max_per_run = 1")
        open(self.cfg, "w").write(txt)
        rc, out = self.run_rot("run")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("rotated:"), 1)
        self.assertIn("max_per_run (1) reached", out)

    def test_ids(self):
        rc, out = self.run_rot("ids")
        self.assertEqual(rc, 0, out)
        self.assertIn("col-vcf  Infra / VCF (managed)", out)
        self.assertIn("i-ops  VCF Ops API  user=svc-rotator  rotation=off", out)
        self.assert_no_secret_leak(out)

    def sddc_cred(self, host, user, pw, ctype="SSH"):
        return {"id": f"c-{host}-{user}-{ctype}", "credentialType": ctype, "accountType": "USER",
                "username": user, "password": pw, "resource": {"resourceName": host, "resourceType": "X"}}

    def test_import(self):
        s = json.load(open(self.ops_state))
        s["sddc_password"] = "sddc-secret-1"
        s["sddc_creds"] = [
            self.sddc_cred("esx01.lab", "root", "Esx-Old-111!"),                 # matches existing item -> exists
            self.sddc_cred("vc01.LAB", "root", "Vc-Different-9!"),              # existing item differs -> reported
            self.sddc_cred("nsx01.lab", "admin", "Nsx-Old-333!", "API"),        # NSX admin API+SSH same pw
            self.sddc_cred("nsx01.lab", "admin", "Nsx-Old-333!", "SSH"),
            self.sddc_cred("h0", "root", "Filler-0-pw!"),                       # short name match -> create
            self.sddc_cred("h1.lab", "root", "Filler-1a!", "SSH"),              # two different pw -> ambiguous
            self.sddc_cred("h1.lab", "root", "Filler-1b!", "API"),
            self.sddc_cred("backup.lab", "backup", "Backup-pw-7!"),             # SDDC-only account
            dict(self.sddc_cred("esx01.lab", "svc-vcf-esx01", None), accountType="SERVICE"),  # skipped
        ]
        json.dump(s, open(self.ops_state, "w"))
        v = json.load(open(self.vault))                   # vc01 and nsx01 not rotator-managed here
        for it in v["items"]:
            if it["id"] in ("i-vc", "i-nsx"):
                for x in it["fields"]:
                    if x["name"] == "rotation":
                        x["value"] = "off"
        json.dump(v, open(self.vault, "w"))
        before = json.load(open(self.vault))["items"]
        rc, out = self.run_rot("import", "--dry-run")
        self.assertEqual(json.load(open(self.vault))["items"], before, "dry run must not write")
        self.assertIn("DRY RUN", out)
        rc, out = self.run_rot("import")
        self.assertEqual(rc, 1, out)                      # 1 because one item differs
        self.assertIn("differs", out)
        db = {(f(i, "vcf_appliance"), i["login"]["username"]): i for i in json.load(open(self.vault))["items"]}
        self.assertEqual(db[("vc01.lab", "root")]["login"]["password"], "Vc-Old-222!")   # never overwritten
        h0 = db[("h0.lab", "root")]
        self.assertEqual(h0["login"]["password"], "Filler-0-pw!")
        self.assertEqual(f(h0, "rotation"), "off")
        self.assertEqual(f(h0, "vcf_account_key"), "k-filler0")
        self.assertEqual(h0["collectionIds"], ["col-vcf"])
        self.assertIsNone(db[("h1.lab", "root")]["login"]["password"])                 # ambiguous -> empty
        self.assertIn("2 different passwords", db[("h1.lab", "root")]["notes"])
        self.assertEqual(db[("nsx01.lab", "admin")]["id"], "i-nsx")                    # existing, same pw
        self.assertIn("exists", out)
        self.assertIsNone(db[("h2.lab", "root")]["login"]["password"])                 # not in SDDC -> empty
        self.assertIn("password needed", db[("h2.lab", "root")]["notes"])
        bk = db[("backup.lab", "backup")]
        self.assertEqual(bk["login"]["password"], "Backup-pw-7!")
        self.assertIn("cannot rotate", bk["notes"])
        self.assertNotIn(("-", "admin@local"), {k for k, i in db.items() if i["id"].startswith("i-new")})
        for sec in ("Filler-0-pw!", "Backup-pw-7!", "Vc-Different-9!", "sddc-secret-1", "Filler-1a!"):
            self.assertNotIn(sec, out)
            self.assertNotIn(sec, open(self.argv).read())
        self.assertNotIn(("esx01.lab", "svc-vcf-esx01"), db)
        self.assertIn("skipped (VCF service accounts): 1", out)
        rc2, out2 = self.run_rot("import")                # second run: idempotent, nothing new
        self.assertNotIn("create ", out2)

    # -- VCF -> vault (sync)
    def rotated_days_ago(self, iid, days=2):
        when = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()
        self.patch_item(iid, last_rotated=when, rotation_state="ok")

    def test_sync_updates_vault_after_vcf_change(self):
        self.rotated_days_ago("i-esx1")
        self.change_in_vcf("k-esx1", "Changed-By-Hand-9!")
        rc, out = self.run_rot("sync", "--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertIn("would updated", out)
        self.assertEqual(self.vitem("i-esx1")["login"]["password"], "Esx-Old-111!")
        rc, out = self.run_rot("sync")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], "Changed-By-Hand-9!")
        self.assertEqual(it["passwordHistory"][0]["password"], "Esx-Old-111!")
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assertTrue(f(it, "vcf_change_acknowledged"))
        self.assertIn("updated", out)
        self.assert_no_secret_leak(out)
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")   # no drift any more
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.vitem("i-esx1")["login"]["password"], self.opw("k-esx1"))

    def test_sync_never_overwrites_without_evidence(self):
        # vault and SDDC Manager differ, but VCF reports no change newer than the vault's
        self.rotated_days_ago("i-esx1", days=0)
        self.change_in_vcf("k-esx1", "Changed-By-Hand-9!", ago_s=2 * 86400)
        # unmanaged item edited by a person after the VCF change: their edit wins
        self.patch_item("i-vc", rotation="off")
        self.change_in_vcf("k-vc-root", "Vc-Sddc-Other-1!", ago_s=86400)
        db = json.load(open(self.vault))
        for it in db["items"]:
            if it["id"] == "i-vc":
                it["revisionDate"] = dt.datetime.now(dt.timezone.utc).isoformat()
        json.dump(db, open(self.vault, "w"))
        rc, out = self.run_rot("sync")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("sync differs"), 2, out)
        self.assertIn("ALERT sync-differs: esx01 root", out)   # managed item: alert
        self.assertNotIn("ALERT sync-differs: vc01", out)      # unmanaged: report only
        self.assertEqual(self.vitem("i-esx1")["login"]["password"], "Esx-Old-111!")
        self.assertEqual(self.vitem("i-vc")["login"]["password"], "Vc-Old-222!")
        self.assert_no_secret_leak(out)

    def test_sync_unmanaged_item_follows_vcf(self):
        self.patch_item("i-vc", rotation="off")
        db = json.load(open(self.vault))
        for it in db["items"]:
            if it["id"] == "i-vc":
                it["revisionDate"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)).isoformat()
        json.dump(db, open(self.vault, "w"))
        self.change_in_vcf("k-vc-root", "Changed-By-Hand-9!")    # e.g. SDDC Manager auto-rotation
        rc, out = self.run_rot("sync")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-vc")
        self.assertEqual(it["login"]["password"], "Changed-By-Hand-9!")
        self.assertIsNone(f(it, "rotation_state"))              # unmanaged: no rotator state added

    def test_sync_fills_empty_item(self):
        self.patch_item("i-nsx", password="", rotation="off")
        rc, out = self.run_rot("sync")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.vitem("i-nsx")["login"]["password"], "Nsx-Old-333!")  # API record only
        self.assertIn("filled", out)

    def test_sync_finishes_interrupted_rotation(self):
        self.set_mode("k-esx1", "drop")                         # applied in VCF, client never heard
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        self.assertEqual(f(self.vitem("i-esx1"), "rotation_state"), "needs-check")
        rc, out = self.run_rot("sync", "--item", "i-esx1")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertIn("completed", out)
        self.assertEqual(it["login"]["password"], self.opw("k-esx1"))
        self.assertNotEqual(it["login"]["password"], "Esx-Old-111!")
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assertIsNone(f(it, "pending_password"))

    def test_sync_undoes_rotation_that_never_applied(self):
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).replace(microsecond=0).isoformat()
        self.patch_item("i-esx1", pending_password="Never-Applied-1!", rotation_state="needs-check",
                        last_error="interrupted", pending_since=since)
        rc, out = self.run_rot("sync", "--item", "i-esx1")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertIn("undone", out)
        self.assertEqual(it["login"]["password"], "Esx-Old-111!")
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assertIsNone(f(it, "pending_password"))
        self.assertEqual(it["passwordHistory"][0]["password"], "Never-Applied-1!")   # moved, not deleted

    def test_sync_does_not_undo_without_evidence(self):
        # H1: VCF applied the new password, SDDC Manager has not caught up yet.
        self.set_mode("k-esx1", "drop")
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        live = self.opw("k-esx1")
        self.assertEqual(f(self.vitem("i-esx1"), "rotation_state"), "needs-check")
        self.sddc_set("esx01.lab", "root", "Esx-Old-111!")              # lagging SDDC Manager
        rc, out = self.run_rot("sync", "--item", "i-esx1")
        it = self.vitem("i-esx1")
        self.assertIn("sync unknown", out)
        self.assertNotIn("undone", out)
        self.assertEqual(f(it, "pending_password"), live)                # the live password is kept
        self.assertEqual(f(it, "rotation_state"), "needs-check")
        # an old rotation, but VCF reports a change after it started: still not undone
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).replace(microsecond=0).isoformat()
        self.patch_item("i-esx1", pending_since=since)
        rc, out = self.run_rot("sync", "--item", "i-esx1")
        self.assertIn("after the rotation started", out)
        self.assertEqual(f(self.vitem("i-esx1"), "pending_password"), live)
        self.assert_no_secret_leak(out)

    def test_auto_sync_leaves_pending_items_to_run(self):
        # H1 via auto_sync: an item left 'pending' with no request id goes to needs-check, not undone
        open(self.cfg, "a").write("auto_sync = true\n")
        self.patch_item("i-esx1", pending_password="Maybe-Applied-1!", rotation_state="pending")
        rc, out = self.run_rot("run", "--item", "i-esx1")
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "needs-check")
        self.assertEqual(f(it, "pending_password"), "Maybe-Applied-1!")
        self.assertNotIn("undone", out)

    def test_resolve_keep_current_keeps_pending_in_history(self):
        self.patch_item("i-esx1", pending_password="Not-Used-1!", rotation_state="needs-check")
        rc, out = self.run_rot("resolve", "--item", "i-esx1", "--keep", "current")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], "Esx-Old-111!")
        self.assertEqual(it["passwordHistory"][0]["password"], "Not-Used-1!")

    def test_bad_number_field_alerts_and_run_continues(self):
        # M1a: a typo in one item must not stop rotation of the others, and must alert
        self.patch_item("i-esx1", rotate_days="abc")
        self.rotated_days_ago("i-esx1")
        rc, out = self.run_rot("run")
        self.assertEqual(rc, 1, out)
        self.assertIn("rotate_days must be a whole number", out)
        self.assertIn("ALERT error: esx01 root", out)
        self.assertNotEqual(self.opw("k-vc-root"), "Vc-Old-222!")         # the others still rotated
        self.assertNotIn("Traceback", out)

    def test_cut_off_reply_is_needs_check(self):
        # M1b: VCF applied it, the reply body was cut short
        self.set_mode("k-esx1", "truncate")
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "needs-check")
        self.assertEqual(f(it, "pending_password"), self.opw("k-esx1"))
        self.assertIn("ALERT needs-check", out)
        self.assertNotIn("Traceback", out)
        self.assert_no_secret_leak(out)

    def test_non_json_reply_is_needs_check(self):
        self.set_mode("k-esx1", "html200")
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "needs-check")
        self.assertEqual(f(it, "pending_password"), self.opw("k-esx1"))
        self.assertIn("unreadable reply", out)
        self.assertNotIn("Traceback", out)

    def test_error_that_quotes_the_password_is_scrubbed(self):
        # M2: VCF rejects and quotes the new password; it must not reach log, alert or last_error
        self.patch_item("i-esx1", requested_password="My#Chosen#Pw42!")
        self.set_mode("k-esx1", "echo400")
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "failed")
        self.assertIn("[redacted]", f(it, "last_error"))
        self.assertNotIn("My#Chosen#Pw42!", f(it, "last_error"))
        self.assertNotIn("My#Chosen#Pw42!", out)
        self.assert_no_secret_leak(out)

    def test_auto_sync_in_run(self):
        open(self.cfg, "a").write("auto_sync = true\n")       # appended to [sddc]
        self.rotated_days_ago("i-esx1")
        self.patch_item("i-esx1", rotate_days="30")
        self.change_in_vcf("k-esx1", "Changed-By-Hand-9!")
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], "Changed-By-Hand-9!")
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assertEqual(json.load(open(self.ops_state))["requests"], {})   # synced, not rotated
        self.assert_no_secret_leak(out)

    def test_auto_sync_failure_does_not_block_rotation(self):
        open(self.cfg, "a").write("auto_sync = true\n")
        s = json.load(open(self.ops_state)); s["sddc_password"] = "rotated-elsewhere"
        json.dump(s, open(self.ops_state, "w"))
        rc, out = self.run_rot("run", "--item", "i-esx1", "--force")
        self.assertEqual(rc, 0, out)
        self.assertIn("auto_sync skipped", out)
        self.assertEqual(self.vitem("i-esx1")["login"]["password"], self.opw("k-esx1"))

    # -- vault -> VCF (requested password)
    def test_requested_password_is_pushed(self):
        self.rotated_days_ago("i-vc", days=0)                   # not due
        self.patch_item("i-vc", requested_password="My#Chosen#Pw42!")
        rc, out = self.run_rot("status")
        self.assertIn("requested", out)
        rc, out = self.run_rot("run", "--dry-run")
        self.assertIn("would set the requested password on vc01 root", out)
        rc, out = self.run_rot("run")
        self.assertEqual(rc, 0, out)
        it = self.vitem("i-vc")
        self.assertEqual(self.opw("k-vc-root"), "My#Chosen#Pw42!")
        self.assertEqual(it["login"]["password"], "My#Chosen#Pw42!")
        self.assertIsNone(f(it, "requested_password"))
        self.assertEqual(it["passwordHistory"][0]["password"], "Vc-Old-222!")
        self.assertEqual(f(it, "rotation_state"), "ok")
        self.assert_no_secret_leak(out)

    def test_manual_mode_only_pushes_requests(self):
        self.patch_item("i-esx1", rotation="manual")
        rc, out = self.run_rot("run")
        self.assertEqual(self.opw("k-esx1"), "Esx-Old-111!")    # never rotated on schedule
        self.patch_item("i-esx1", requested_password="My#Chosen#Pw42!")
        rc, out = self.run_rot("run")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.opw("k-esx1"), "My#Chosen#Pw42!")
        self.assertEqual(self.vitem("i-esx1")["login"]["password"], "My#Chosen#Pw42!")

    def test_requested_password_checked_before_vcf(self):
        self.patch_item("i-esx1", requested_password="Bad%Chars?here1")
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(f(it, "rotation_state"), "failed")
        self.assertIn("may only contain", f(it, "last_error"))
        self.assertNotIn("Bad%Chars", f(it, "last_error"))
        self.assertNotIn("Bad%Chars", out)
        self.assertEqual(json.load(open(self.ops_state))["requests"], {})

    def test_requested_password_rejected_by_vcf_is_kept(self):
        self.set_mode("k-esx1", "reject")
        self.patch_item("i-esx1", requested_password="My#Chosen#Pw42!")
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 1, out)
        it = self.vitem("i-esx1")
        self.assertEqual(it["login"]["password"], "Esx-Old-111!")
        self.assertEqual(f(it, "requested_password"), "My#Chosen#Pw42!")   # kept for a retry
        self.assertEqual(f(it, "rotation_state"), "failed")
        self.set_mode("k-esx1", "ok")
        self.assertEqual(self.run_rot("reset", "--item", "i-esx1")[0], 0)
        rc, out = self.run_rot("run", "--item", "i-esx1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.opw("k-esx1"), "My#Chosen#Pw42!")

    def test_status(self):
        rc, out = self.run_rot("status")
        self.assertEqual(rc, 0, out)
        self.assertIn("esx01 root", out)
        self.assert_no_secret_leak(out)

    def test_wrong_tls_ca_refuses(self):
        other = os.path.join(self.d, "other.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=x", "-keyout", os.path.join(self.d, "ok.pem"), "-out", other],
                       check=True, capture_output=True)
        txt = open(self.cfg).read().replace(self.cert, other)
        open(self.cfg, "w").write(txt)
        rc, out = self.run_rot("probe")
        self.assertEqual(rc, 1)
        self.assertIn("CERTIFICATE_VERIFY_FAILED", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
