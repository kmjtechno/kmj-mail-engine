"""Offline signed plan tests; ephemeral keys only, no network or Elite access."""
import copy
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "signed_transition", Path(__file__).with_name("elite-mail-public-signed-writer-transition.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

UID = 1234
PREFIX = f"add rule inet kmj_mail_public_egress candidate_output meta skuid {UID} "
OLD = ("create table inet kmj_mail_public_egress\n"
       "add chain inet kmj_mail_public_egress candidate_output { type filter hook output priority -154; policy accept; }\n"
       + PREFIX + "ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport { 3527, 3528, 3529, 3530, 3993, 3994, 38443 } ct direction reply ct state established accept\n"
       + PREFIX + "ip daddr 127.0.0.1 tcp dport { 55433, 7357 } accept\n"
       + PREFIX + "ip daddr 127.0.0.53 tcp dport 53 accept\n"
       + PREFIX + "meta nfproto ipv4 fib daddr type != unicast drop\n"
       + PREFIX + "ip daddr { 10.0.0.0/8, 192.168.0.0/16 } drop\n"
       + PREFIX + "meta nfproto ipv4 tcp dport 25 accept\n"
       + PREFIX + "drop\n").encode("ascii")
EVIDENCE = {k: f"{i+1:064x}" for i,k in enumerate((
    "driver_sha256","historical_grant_sha256","backup_witness_sha256",
    "mark_inventory_sha256","live_predecessor_sha256","maintenance_plan_sha256"))}
ATTEMPT = "kmj-mail-public-writer.Test1234"

class TransitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.key = cls.path / "test-key.pem"
        cls.pub = cls.path / "test-pub.pem"
        cls.run_ssl("genpkey","-algorithm","ED25519","-out",str(cls.key))
        cls.run_ssl("pkey","-in",str(cls.key),"-pubout","-out",str(cls.pub))
        cls.public = cls.pub.read_bytes()

    @staticmethod
    def run_ssl(*args):
        subprocess.run(["/usr/bin/openssl",*args],check=True,
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       timeout=10)

    def sign(self, raw):
        msg = self.path / "message"
        sig = self.path / "signature"
        msg.write_bytes(raw)
        self.run_ssl("pkeyutl","-sign","-rawin","-inkey",str(self.key),
                     "-in",str(msg),"-out",str(sig))
        return sig.read_bytes()

    def fixture(self):
        p = m.plans(OLD,m.digest(OLD),UID)
        doc = m.manifest_for(p,uid=UID,owner_key_sha=m.digest(self.public),
                evidence=EVIDENCE,attempt=ATTEMPT,issued=1000,expires=1300)
        return p,doc,m.journal.canonical(doc)

    def verify(self,raw,sig,**kw):
        args = dict(trusted_owner_key_sha=m.digest(self.public),historical=OLD,
                    predecessor_sha=m.digest(OLD),uid=UID,
                    expected_evidence=EVIDENCE,expected_attempt=ATTEMPT,now=1100)
        args.update(kw)
        return m.verify_signed_plan(raw,sig,self.public,**args)

    def test_exact_inverse_and_only_scoped_reply_added(self):
        p,_,_=self.fixture()
        rule=b"add rule inet kmj_mail_public_egress candidate_output "+m.pre.recovery_egress_reply_plan(UID)
        self.assertEqual(p["candidate"].replace(rule,b"",1),OLD)
        self.assertEqual(p["candidate"].count(rule),1)
        self.assertTrue(p["candidate"].endswith(rule+PREFIX.encode()+b"drop\n"))
        self.assertEqual(p["rollback_batch"],b"delete table inet kmj_mail_public_egress\n"+OLD)

    def test_real_signature_only_source_verified(self):
        _,_,raw=self.fixture()
        result=self.verify(raw,self.sign(raw))
        self.assertTrue(result["signature_verified"])
        for k in ("live_predecessor_verified","mark_exclusivity_verified",
                  "physical_writer_exclusion_verified","registry_write_authorized",
                  "host_mutation","public_cutover","production_ready"):
            self.assertIs(result[k],False)

    def test_tampered_signature(self):
        _,_,raw=self.fixture()
        sig=self.sign(raw)
        with self.assertRaises((m.Refused,m.journal.Refused)):
            self.verify(raw,bytes([sig[0]^1])+sig[1:])

    def test_signed_mutations_refused_even_with_valid_signature(self):
        _,doc,_=self.fixture()
        for key,value in (("public_cutover",True),("native_uid",True),
                          ("candidate_sha256","a"*64),("rollback_batch_sha256","b"*64),
                          ("conntrack_mark","0x00000000"),("scope","PUBLIC"),
                          ("attempt","kmj-mail-public-writer.Other123"),("expires_at",5000)):
            with self.subTest(key=key):
                changed=copy.deepcopy(doc);changed[key]=value
                raw=m.journal.canonical(changed)
                with self.assertRaises((m.Refused,m.journal.Refused)):
                    self.verify(raw,self.sign(raw))

    def test_expired_wrong_key_or_evidence(self):
        _,_,raw=self.fixture();sig=self.sign(raw)
        for args in ({"now":1300},{"trusted_owner_key_sha":"f"*64},
                     {"expected_evidence":{**EVIDENCE,"mark_inventory_sha256":"f"*64}}):
            with self.subTest(args=args),self.assertRaises((m.Refused,m.journal.Refused)):
                self.verify(raw,sig,**args)

    def test_noncanonical_manifest_and_predecessor(self):
        _,_,raw=self.fixture()
        with self.assertRaises((m.Refused,m.journal.Refused)):
            self.verify(raw+b" ",self.sign(raw+b" "))
        with self.assertRaises((m.Refused,m.pre.Refused)):
            m.plans(OLD.replace(b"priority -154",b"priority -155"),m.digest(OLD),UID)
        with self.assertRaises((m.Refused,m.pre.Refused)):
            m.plans(OLD[:-1],m.digest(OLD[:-1]),UID)

if __name__=="__main__":
    unittest.main()
