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
        r.doc={"operation":"apply"}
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
                    complete=dict(row(),schema="KMJ_STATELESS_TLS_COMPLETE_V1",
                        certificate_readback_verified=True,registry_cas_supported=False,
                        private_key_readback_verified=False,native_restart_verified=False,
                        production_ready=False)
                    self.assertTrue(r.journal(complete))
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
    def test_duplicate_intent_poison_before_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:
                r=self.fixture(fd)
                with patch.object(m,"read_at",side_effect=lambda _,name,*args:Path(d,name).read_bytes()):
                    self.assertTrue(r.journal(row()))
                    first=Path(d,"0001.json").read_bytes()
                    with self.assertRaisesRegex(m.Refused,"INSPECTION_TRANSACTION_DRIFT"):
                        r.journal(row())
                    self.assertTrue(r.poisoned)
                    self.assertEqual(Path(d,"0001.json").read_bytes(),first)
                    self.assertFalse(Path(d,"0002.json").exists())
            finally:
                os.close(fd)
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


class JournalInspectionTests(unittest.TestCase):
    def chain(self, rows):
        result = []
        for i, value in enumerate(rows, 1):
            result.append(m.canonical({
                "schema": "KMJ_PUBLIC_WRITER_JOURNAL_ENTRY_V1",
                "sequence": i,
                "previous_sha256": m.sha(result[-1]) if result else None,
                "grant_sha256": "c"*64,
                "row": value,
            }))
        return result

    def inspect(self, rows, operation="apply", anchor=True):
        entries = self.chain(rows)
        return m.inspect_journal(entries, expected_grant_sha256="c"*64,
            operation=operation,
            expected_tail_sha256=m.sha(entries[-1]) if entries and anchor else None)

    def tls_rows(self, operation="apply"):
        first = dict(row(), phase=operation)
        complete = dict(first, schema="KMJ_STATELESS_TLS_COMPLETE_V1",
            certificate_readback_verified=True, registry_cas_supported=False,
            private_key_readback_verified=False, native_restart_verified=False,
            production_ready=False)
        return [first, complete]

    def listener_rows(self):
        spec = importlib.util.spec_from_file_location("listener",
            Path(__file__).with_name("elite-mail-public-stateless-listener-recovery.py"))
        listener = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(listener)
        before = {str(i): {"id":str(i), **value}
                  for i,value in enumerate(listener.private_specs().values())}
        current = copy.deepcopy(before)
        owned, rows = {}, []
        for i,(name,request) in enumerate(listener.proxy_specs().items(), 3):
            rid = str(i)
            digest = m.sha(m.canonical(current))
            common = {"source_sha":m.SOURCE,"name":name,"before_sha256":digest,
                      "public_cutover":False}
            rows.append(dict(common,schema="KMJ_STATELESS_LISTENER_CREATE_INTENT_V1",
                             requested=request))
            rows.append(dict(common,schema="KMJ_STATELESS_LISTENER_OWNED_V1",id=rid))
            current[rid] = {"id":rid, **request}
            owned[name] = rid
        rows.append({"schema":"KMJ_STATELESS_LISTENER_COMPLETE_V1","source_sha":m.SOURCE,
            "before":before,"after":current,"owned":owned,
            "registry_cas_supported":False,"public_cutover":False,"production_ready":False})
        return rows

    def test_empty_unanchored_never_grants_authority(self):
        result = self.inspect([])
        self.assertEqual(result["state"],"NO_JOURNAL_ENTRIES")
        self.assertFalse(result["tail_anchor_matched"])
        self.assertTrue(result["reconciliation_required"])
        self.assertFalse(result["replay_authorized"])
        self.assertFalse(result["reservation_release_authorized"])

    def test_complete_records_not_host_proof(self):
        for rows in (self.listener_rows()+self.tls_rows(),
                     self.tls_rows()+self.listener_rows()):
            result = self.inspect(rows)
            self.assertEqual(result["state"],"BOTH_COMPLETION_RECORDS_PRESENT")
            self.assertTrue(result["tail_anchor_matched"])
            for key in ("grant_signature_verified","physical_writer_exclusion_verified",
                        "registry_readback_verified","native_restart_verified",
                        "rollback_verified","replay_authorized",
                        "reservation_release_authorized","public_cutover","production_ready"):
                self.assertIs(result[key],False)
            self.assertTrue(result["reconciliation_required"])

    def test_every_interrupted_create_prefix_requires_reconciliation(self):
        rows = self.listener_rows()
        for n in range(1,len(rows)):
            with self.subTest(n=n):
                result = self.inspect(rows[:n])
                self.assertEqual(result["state"],"INCOMPLETE_TRANSACTION_RECONCILIATION_REQUIRED")
                self.assertFalse(result["listener_completion_record_present"])
                self.assertFalse(result["replay_authorized"])
        self.assertEqual(self.inspect(self.tls_rows()[:1])["state"],
                         "INCOMPLETE_TRANSACTION_RECONCILIATION_REQUIRED")

    def test_anchor_detects_truncation_and_rewritten_chain(self):
        entries = self.chain(self.tls_rows())
        expected = m.sha(entries[-1])
        for damaged in (entries[:1],list(reversed(entries)),
                        self.chain([dict(row(),certificate_id="different")] + self.tls_rows()[1:])):
            with self.subTest(damaged=len(damaged)),self.assertRaises(m.Refused):
                m.inspect_journal(damaged,expected_grant_sha256="c"*64,
                    operation="apply",expected_tail_sha256=expected)
        with self.assertRaises(m.Refused):
            m.inspect_journal(entries,expected_grant_sha256="d"*64,operation="apply")
        self.assertFalse(self.inspect(self.tls_rows(),anchor=False)["tail_anchor_matched"])

    def test_noncanonical_and_malformed_envelopes_refused(self):
        raw = self.chain([row()])[0]
        malformed = [raw.rstrip()+b"  \n",b'{"schema":"x","schema":"x"}',
                     m.canonical(dict(m.strict(raw),sequence=True)),
                     m.canonical(dict(m.strict(raw),row={"schema":[]}))]
        for entry in malformed:
            with self.subTest(entry=entry[:20]),self.assertRaises(m.Refused):
                m.inspect_journal([entry],expected_grant_sha256="c"*64,operation="apply")

    def test_reordered_and_duplicate_operations_refused(self):
        rows = self.listener_rows()
        for bad in ([rows[1]], [rows[0],rows[2]], rows[:2]+rows[:2],
                    rows[:-1]+[dict(rows[-1],owned={})],
                    self.tls_rows()+self.tls_rows(),
                    self.tls_rows()[:1]+rows):
            with self.subTest(count=len(bad)),self.assertRaises(m.Refused):
                self.inspect(bad)

    def test_receipt_cannot_rewrite_prior_state(self):
        rows = self.listener_rows()
        wrong = copy.deepcopy(rows)
        wrong[-1]["before"]["0"]["name"] = "unexpected"
        with self.assertRaises(m.Refused):
            self.inspect(wrong)
        wrong = copy.deepcopy(rows)
        wrong[1]["before_sha256"] = "f"*64
        with self.assertRaises(m.Refused):
            self.inspect(wrong)
        wrong = copy.deepcopy(rows)
        wrong[-1]["after"]["6"]["maxConnections"] = 999
        with self.assertRaises(m.Refused):
            self.inspect(wrong)

    def test_rollback_intents_are_not_destroy_acknowledgements(self):
        rows = [{"schema":"KMJ_STATELESS_LISTENER_DESTROY_INTENT_V1",
                 "source_sha":m.SOURCE,"name":name,"id":str(i),
                 "before_sha256":"a"*64,"public_cutover":False}
                for i,name in enumerate(reversed(m.PROXY_NAMES))]
        for n in range(1,5):
            result = self.inspect(rows[:n],operation="rollback")
            self.assertEqual(result["state"],"INCOMPLETE_TRANSACTION_RECONCILIATION_REQUIRED")
            self.assertFalse(result["rollback_verified"])
        complete = {"schema":"KMJ_STATELESS_LISTENER_ROLLBACK_COMPLETE_V1",
                    "record_sha256":"a"*64,"registry_readback_restored":True,
                    "native_restart_verified":False,"production_ready":False,
                    "public_cutover":False}
        result = self.inspect(rows+[complete]+self.tls_rows("rollback"),operation="rollback")
        self.assertEqual(result["state"],"BOTH_COMPLETION_RECORDS_PRESENT")
        self.assertFalse(result["rollback_verified"])
        with self.assertRaises(m.Refused):
            self.inspect(rows[:-1]+[complete],operation="rollback")
        with self.assertRaises(m.Refused):
            self.inspect(rows,operation="apply")


class ReservedSnapshotTests(unittest.TestCase):
    # Use real disposable files, lock, no-follow directory opens and Ed25519.
    # Only Elite hostname, fixed root path and root ownership are simulated.
    def fixture(self, stack):
        import stat
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        owner = root / "owner"
        etc = root / "etc"
        keys = root / "keys"
        attempt = owner / grant()["attempt"]
        for path in (owner, etc, keys, attempt):
            path.mkdir(mode=0o700)
        private = root / "test-key"
        pub = keys / "owner-ed25519.pub"
        sig = attempt / "writer-grant.sig"
        message = attempt / "writer-grant.json"
        def run(*args):
            subprocess.run(["/usr/bin/openssl", *args], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        run("genpkey", "-algorithm", "ED25519", "-out", str(private))
        run("pkey", "-in", str(private), "-pubout", "-out", str(pub))
        doc = dict(grant(), owner_public_key_sha256=m.sha(pub.read_bytes()))
        message.write_bytes(m.canonical(doc))
        run("pkeyutl", "-sign", "-rawin", "-inkey", str(private),
            "-in", str(message), "-out", str(sig))
        pins = dict(expected_grant_sha256=m.sha(message.read_bytes()),
            expected_owner_key_sha256=doc["owner_public_key_sha256"],operation="apply")
        marker = etc / m.MARKER
        marker.write_bytes(m.canonical({
            "schema":"KMJ_PUBLIC_WRITER_RESERVATION_V1",
            "grant_sha256":pins["expected_grant_sha256"],
            "attempt":attempt.name,"operation":"apply","public_cutover":False}))
        for path in (message,sig,marker,pub):
            path.chmod(0o400)
        def read_fixture(fd, name, modes, maximum=m.MAX_ENTRY):
            f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(f,"rb") as stream:
                st = os.fstat(stream.fileno())
                m.need(stat.S_ISREG(st.st_mode) and st.st_nlink==1
                    and stat.S_IMODE(st.st_mode) in modes and 0<st.st_size<=maximum,
                    "FIXTURE_FILE")
                return stream.read(maximum+1)
        def identity_fixture(fd,path,private=False):
            a,b = os.fstat(fd),path.lstat()
            m.need(stat.S_ISDIR(b.st_mode) and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino)
                   and (not private or stat.S_IMODE(b.st_mode)==0o700),"FIXTURE_DIR")
        stack.enter_context(patch.object(m,"ETC",etc))
        stack.enter_context(patch.object(m,"KEY",pub))
        stack.enter_context(patch.object(m,"Path",side_effect=lambda p:owner if p=="/root" else Path(p)))
        stack.enter_context(patch.object(m.os,"getuid",return_value=0))
        stack.enter_context(patch.object(m.os,"geteuid",return_value=0))
        stack.enter_context(patch.object(m.socket,"gethostname",return_value="KMJ-elite"))
        stack.enter_context(patch.object(m,"directory",side_effect=lambda p,*_:p.lstat()))
        stack.enter_context(patch.object(m,"_directory_identity",side_effect=identity_fixture))
        stack.enter_context(patch.object(m,"read_at",side_effect=read_fixture))
        return attempt,etc,marker,sig,pins

    def test_historical_marker_only_is_uncertain(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            attempt,etc,marker,sig,pins = self.fixture(stack)
            old = marker.read_bytes()
            result = m.capture_reserved_journal(attempt.name,**pins)
            self.assertTrue(result["historical_grant_signature_verified"])
            self.assertTrue(result["snapshot_readback_matched"])
            self.assertFalse(result["journal_directory_present"])
            self.assertFalse(result["live_grant_verified"])
            self.assertFalse(result["replay_authorized"])
            self.assertFalse(result["reservation_release_authorized"])
            self.assertTrue(result["reconciliation_required"])
            self.assertEqual(marker.read_bytes(),old)
            self.assertFalse((attempt/"writer-journal").exists())

    def test_active_writer_lock_refused_without_waiting(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            attempt,etc,marker,sig,pins = self.fixture(stack)
            fd = os.open(etc,os.O_RDONLY|os.O_DIRECTORY)
            try:
                m.fcntl.flock(fd,m.fcntl.LOCK_EX|m.fcntl.LOCK_NB)
                with self.assertRaisesRegex(m.Refused,"ACTIVE_RESERVATION"):
                    m.capture_reserved_journal(attempt.name,**pins)
            finally:
                os.close(fd)

    def test_actual_anchored_entry_capture(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            attempt,etc,marker,sig,pins = self.fixture(stack)
            journal=attempt/"writer-journal"
            journal.mkdir(mode=0o700)
            entry=m.canonical({"schema":"KMJ_PUBLIC_WRITER_JOURNAL_ENTRY_V1",
                "sequence":1,"previous_sha256":None,
                "grant_sha256":pins["expected_grant_sha256"],"row":row()})
            path=journal/"0001.json"
            path.write_bytes(entry);path.chmod(0o400)
            result=m.capture_reserved_journal(attempt.name,**pins,
                expected_tail_sha256=m.sha(entry))
            self.assertTrue(result["tail_anchor_matched"])
            self.assertEqual(result["entry_count"],1)
            self.assertEqual(result["state"],"INCOMPLETE_TRANSACTION_RECONCILIATION_REQUIRED")
            self.assertFalse(result["physical_writer_exclusion_verified"])
            self.assertEqual(path.read_bytes(),entry)
            with self.assertRaisesRegex(m.Refused,"TAIL_DRIFT"):
                m.capture_reserved_journal(attempt.name,**pins,expected_tail_sha256="d"*64)

    def test_symlink_and_entry_holes_refused(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            attempt,etc,marker,sig,pins = self.fixture(stack)
            journal=attempt/"writer-journal"
            journal.symlink_to(etc,target_is_directory=True)
            with self.assertRaises(m.Refused):
                m.capture_reserved_journal(attempt.name,**pins)
            journal.unlink()
            journal.mkdir(mode=0o700)
            (journal/"0002.json").write_bytes(b"not a first entry")
            with self.assertRaisesRegex(m.Refused,"ENTRY_SET"):
                m.capture_reserved_journal(attempt.name,**pins)

    def test_historical_signature_and_marker_drift_refused(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            attempt,etc,marker,sig,pins = self.fixture(stack)
            original=sig.read_bytes()
            sig.chmod(0o600);sig.write_bytes(bytes([original[0]^1])+original[1:]);sig.chmod(0o400)
            with self.assertRaisesRegex(m.Refused,"SIGNATURE_INVALID"):
                m.capture_reserved_journal(attempt.name,**pins)
            sig.chmod(0o600);sig.write_bytes(original);sig.chmod(0o400)
            marker.chmod(0o600);marker.write_bytes(b"drift");marker.chmod(0o400)
            with self.assertRaisesRegex(m.Refused,"MARKER_DRIFT"):
                m.capture_reserved_journal(attempt.name,**pins)

    def test_wrong_pin_and_non_elite_scope_refused(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            attempt,etc,marker,sig,pins = self.fixture(stack)
            with self.assertRaisesRegex(m.Refused,"PIN_DRIFT"):
                m.capture_reserved_journal(attempt.name,
                    **dict(pins,expected_owner_key_sha256="a"*64))
            with self.assertRaisesRegex(m.Refused,"SNAPSHOT_SCOPE"):
                m.capture_reserved_journal("../outside",**pins)
            with patch.object(m.socket,"gethostname",return_value="other-host"):
                with self.assertRaisesRegex(m.Refused,"ELITE_ROOT"):
                    m.capture_reserved_journal(attempt.name,**pins)
