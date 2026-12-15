import copy
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("writer",Path(__file__).with_name("elite-mail-public-writer-journal.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def grant():
    return dict({k:"a"*64 for k in m.PINS},schema="KMJ_PUBLIC_WRITER_GRANT_V1",
        scope=m.SCOPE,host="KMJ-elite",source_sha=m.SOURCE,operation="apply",
        attempt="kmj-mail-public-writer.ABC12345",owner_public_key_sha256="b"*64,
        module_git_blobs={"elite-one.py":"c"*40,"elite-two.py":"d"*40},
        issued_at=1000,expires_at=1300,public_cutover=False)

def row():
    return {"schema":"KMJ_STATELESS_TLS_INTENT_V1","source_sha":m.SOURCE,
            "phase":"apply","certificate_id":"cert1","old_leaf_sha256":"a"*64,
            "expected_public_leaf_sha256":"b"*64,"public_cutover":False}

class WriterJournalTests(unittest.TestCase):
    def test_grant_expiry_drift_and_scope(self):
        g=grant()
        self.assertEqual(m.validate(m.canonical(g),g,1100),g)
        for change in ({"expires_at":1301},{"driver_sha256":"b"*64},
                       {"scope":"anything"},{"public_cutover":True},{"operation":"rollback"}):
            with self.subTest(change=change),self.assertRaises(m.Refused):
                m.validate(m.canonical(dict(g,**change)),g,1100)
        with self.assertRaises(m.Refused):
            m.validate(m.canonical(g),g,1300)
    def test_duplicate_nonfinite(self):
        for value in (b'{"x":1,"x":2}',b'{"x":NaN}'):
            with self.assertRaises(m.Refused):m.strict(value)
    def test_grant_signature_real_ed25519(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            key,pub,msg,sig=[p/n for n in ("private","public","message","signature")]
            def run(*args):
                subprocess.run(["/usr/bin/openssl",*args],check=True,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run("genpkey","-algorithm","ED25519","-out",str(key))
            run("pkey","-in",str(key),"-pubout","-out",str(pub))
            msg.write_bytes(m.canonical(grant()))
            run("pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(msg),"-out",str(sig))
            m.signature(pub.read_bytes(),msg.read_bytes(),sig.read_bytes())
            with self.assertRaises(m.Refused):
                m.signature(pub.read_bytes(),msg.read_bytes()+b" ",sig.read_bytes())
    def test_write_exclusive_and_fsync(self):
        # Actual filesystem operations in a disposable directory; root
        # ownership policy itself remains an independently tested host gate.
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                with patch.object(m,"read_at",side_effect=lambda *_:Path(d,"entry.json").read_bytes()), \
                     patch.object(m.os,"fsync",wraps=os.fsync) as sync:
                    m.write_new(fd,"entry.json",b"one")
                    self.assertEqual(sync.call_count,2)
                    with self.assertRaises(FileExistsError):m.write_new(fd,"entry.json",b"two")
                    self.assertEqual(Path(d,"entry.json").read_bytes(),b"one")
            finally:os.close(fd)
    def test_schema_secret_and_false_claims(self):
        m.safe_row(row())
        for change in ({"password":"x"},{"public_cutover":True},{"source_sha":"other"},
                       {"certificate_id":"-----BEGIN PRIVATE KEY-----"}):
            with self.assertRaises(m.Refused):m.safe_row(dict(row(),**change))
        receipt=dict(row(),schema="KMJ_STATELESS_TLS_COMPLETE_V1",
            certificate_readback_verified=True,registry_cas_supported=False,
            private_key_readback_verified=False,native_restart_verified=False,production_ready=False)
        m.safe_row(receipt)
        with self.assertRaises(m.Refused):m.safe_row(dict(receipt,native_restart_verified=True))
    def fixture(self,fd):
        r=object.__new__(m.Reservation)
        r.closed=False;r.poisoned=False;r.entries=[];r.raw=b"grant";r.jfd=fd
        r.check=lambda:m.need(not r.poisoned,"WRITER_LEASE_STATE")
        r.physical=lambda:True
        return r
    def test_journal_chain_and_tamper_poison(self):
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                r=self.fixture(fd)
                def read(_,name,*args):return Path(d,name).read_bytes()
                with patch.object(m,"read_at",side_effect=read):
                    self.assertTrue(r.journal(row()))
                    self.assertTrue(r.journal(row()))
                    a,b=[Path(d,n).read_bytes() for n in ("0001.json","0002.json")]
                    self.assertIsNone(m.strict(a)["previous_sha256"])
                    self.assertEqual(m.strict(b)["previous_sha256"],m.sha(a))
                    os.chmod(Path(d,"0001.json"),0o600)
                    Path(d,"0001.json").write_bytes(b"tampered")
                    with self.assertRaisesRegex(m.Refused,"JOURNAL_DRIFT"):r.guard()
                    self.assertTrue(r.poisoned)
                    with self.assertRaises(m.Refused):r.journal(row())
                    self.assertEqual(len(list(Path(d).iterdir())),2)
            finally:os.close(fd)
    def test_physical_loss_is_not_retryable(self):
        r=self.fixture(-1)
        r.physical=lambda:False
        with self.assertRaisesRegex(m.Refused,"PHYSICAL_EXCLUSION"):r.guard()
        self.assertTrue(r.poisoned)
        r.physical=lambda:True
        with self.assertRaisesRegex(m.Refused,"LEASE_STATE"):r.guard()
    def test_unknown_entry_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,"0001.json").write_bytes(b"uncertain prior write")
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                r=self.fixture(fd)
                with self.assertRaisesRegex(m.Refused,"UNEXPECTED_ENTRY"):r.journal(row())
                self.assertTrue(r.poisoned)
                self.assertEqual(Path(d,"0001.json").read_bytes(),b"uncertain prior write")
            finally:os.close(fd)
