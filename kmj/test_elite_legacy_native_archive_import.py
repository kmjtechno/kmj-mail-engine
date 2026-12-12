"""Synthetic-only tests of the owner archive import contract."""
import importlib.util
from pathlib import Path
import unittest
from test_elite_legacy_native_archive_contract import original,n

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

m=load("legacy_mail_contract","elite-legacy-mail-migration-contract.py")
a=load("native_archive_import","elite-legacy-native-archive-import.py")

class Transport:
    def __init__(self):
        self.rows={};self.blobs={};self.writes=[];self.downloaded=[];self.state=0
        self.role=None;self.foreign=False;self.uncertain=False;self.bad_upload=False
        self.folder_id="archive";self.change_folder=False
    def session(self):
        aid="owner";accounts={aid:{"isPersonal":True,"isReadOnly":False,
                      "accountCapabilities":{m.MAIL:{}}}}
        if self.foreign:accounts["staff"]=dict(accounts[aid])
        return {"username":n.OWNER_ADDRESS,"apiUrl":m.ORIGIN+"/jmap/",
                "uploadUrl":m.ORIGIN+"/jmap/upload/{accountId}/",
                "downloadUrl":m.ORIGIN+"/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
                "capabilities":{m.CORE:{},m.MAIL:{}},"primaryAccounts":{m.MAIL:aid},"accounts":accounts}
    def upload(self,raw):
        blob="blob"+str(len(self.blobs)+1);self.blobs[blob]=raw
        return {"accountId":"owner","blobId":blob,"type":"message/rfc822",
                "size":len(raw)+(1 if self.bad_upload else 0)}
    def download(self,blob,size):
        self.downloaded.append(blob);return self.blobs[blob]
    def call(self,method,args):
        assert args["accountId"]=="owner"
        if method=="Mailbox/get":
            doc={"state":"folder"+str(self.state),"notFound":[],"list":[
                {"id":"inbox","name":"Inbox","role":"inbox","parentId":None,
                 "myRights":{"mayReadItems":True,"mayAddItems":True}},
                {"id":self.folder_id,"name":n.MAILBOX_NAME,"role":self.role,"parentId":None,
                 "myRights":{"mayReadItems":True,"mayAddItems":True}}]}
        elif method=="Email/query":
            assert args["filter"]=={"inMailbox":self.folder_id}
            ids=[i for i,row in self.rows.items() if self.folder_id in row["mailboxIds"]]
            doc={"position":0,"total":len(ids),"ids":ids}
        elif method=="Email/get":
            doc={"state":str(self.state),"notFound":[],"list":[self.rows[i] for i in args["ids"]]}
        elif method=="Email/import":
            self.writes.append(args)
            assert args["ifInState"]==str(self.state)
            entry=args["emails"]["legacy"]
            assert entry["mailboxIds"]=={self.folder_id:True}
            eid="email"+str(self.state+1);old=str(self.state);self.state+=1
            self.rows[eid]=dict(entry,id=eid,size=len(self.blobs[entry["blobId"]]),
                                keywords=dict(entry["keywords"],**{"$hasnoattachment":True}))
            if self.uncertain:raise TimeoutError("uncertain result")
            doc={"oldState":old,"newState":str(self.state),"created":{"legacy":{"id":eid}}}
        else:raise AssertionError(method)
        return method,dict(doc,accountId="owner")

class ArchiveImportTests(unittest.TestCase):
    def setUp(self):
        draft=dict(original(5,7,"drafts"),sent_at=None)
        seen=dict(original(6,7,"sent"),read_at="2026-11-26T12:01:00Z")
        self.plan=n.plan([draft,seen,original(9,8)],7)
        self.t=Transport()
    def scan(self,raw):return {"status":"CLEAN","sha256":n.digest(raw)}
    def run_import(self,scan=None,lease=None,**kwargs):
        return a.import_archive(n,m,self.plan,self.t,scan or self.scan,lease or (lambda:True),**kwargs)
    def test_exact_owner_archive_preserves_draft_as_inert_copy_and_is_idempotent(self):
        # Unrelated existing Inbox content must not be read or modified.
        self.t.rows["unrelated"]={"mailboxIds":{"inbox":True},"blobId":"not-readable"}
        out=self.run_import()
        self.assertEqual(out["newly_imported"],2)
        self.assertEqual(out["foreign_copies_preserved_not_imported"],1)
        self.assertEqual([w["emails"]["legacy"]["keywords"] for w in self.t.writes],
                         [{},{"$seen":True}])
        self.assertNotIn("not-readable",self.t.downloaded)
        self.assertFalse(out["smtp_delivery"])
        self.assertFalse(out["production_cutover"])
        self.assertEqual(self.run_import()["already_imported"],2)
        self.assertEqual(len(self.t.writes),2)
    def test_budget_pause_verified_boundary_and_resume(self):
        allowed=iter((True,False))
        partial=self.run_import(before_write=lambda:next(allowed))
        self.assertEqual(partial["exact_archive_copies_verified"],1)
        self.assertEqual(partial["remaining_archive_copies"],1)
        self.assertTrue(partial["paused_at_verified_boundary"])
        final=self.run_import(before_write=lambda:True)
        self.assertEqual(final["exact_archive_copies_verified"],2)
        self.assertEqual(final["remaining_archive_copies"],0)
        self.assertEqual(len(self.t.writes),2)

    def test_wrong_owner_scope_or_role_folder_never_writes(self):
        self.t.foreign=True
        with self.assertRaises(m.Refused):self.run_import()
        self.t.foreign=False;self.t.role="inbox"
        with self.assertRaises(n.Refused):self.run_import()
        self.assertEqual(self.t.writes,[])
    def test_all_pending_scans_before_first_write(self):
        count=0
        def scan(raw):
            nonlocal count
            count+=1
            return self.scan(raw) if count==1 else {"status":"BLOCKED","sha256":n.digest(raw)}
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_SCAN_REQUIRED"):self.run_import(scan=scan)
        self.assertEqual(self.t.writes,[])
        self.assertEqual(self.t.blobs,{})
    def test_uncertain_mutation_never_replayed_within_run(self):
        self.t.uncertain=True
        with self.assertRaises(TimeoutError):self.run_import()
        self.assertEqual(len(self.t.writes),1)
        self.t.uncertain=False
        out=self.run_import()
        self.assertEqual(out["already_imported"],1)
        self.assertEqual(out["newly_imported"],1)
        self.assertEqual(len(self.t.writes),2)
    def test_bad_upload_or_missing_lease_refuses(self):
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_EXCLUSIVE_LEASE_LOST"):
            self.run_import(lease=lambda:False)
        self.t.bad_upload=True
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_UPLOAD_RECEIPT"):self.run_import()
        self.assertEqual(self.t.writes,[])
    def test_existing_unknown_content_or_flag_drift_refuses(self):
        self.run_import()
        self.t.rows["email1"]["keywords"]={"$draft":True}
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_EXACT_METADATA_READBACK"):self.run_import()
        self.assertEqual(len(self.t.writes),2)
    def test_archive_server_attachment_bit_conflict_refuses(self):
        self.run_import()
        self.t.rows["email1"]["keywords"]={"$hasattachment":True}
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_EXACT_METADATA_READBACK"):self.run_import()
        self.assertEqual(len(self.t.writes),2)
    def test_unread_archive_timestamp_drift_refuses_without_writes(self):
        self.run_import()
        self.t.rows["email1"]["receivedAt"]="2026-11-27T12:00:00Z"
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_EXACT_METADATA_READBACK"):
            self.run_import()
        self.assertEqual(len(self.t.writes),2)

    def test_duplicate_archive_mime_is_not_silently_reconciled(self):
        self.run_import()
        self.t.rows["duplicate"]=dict(self.t.rows["email1"],id="duplicate")
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_UNKNOWN_OR_DUPLICATE_MIME"):self.run_import()
        self.assertEqual(len(self.t.writes),2)

    def test_integer_keyword_or_mailbox_flags_are_not_boolean(self):
        self.run_import()
        self.t.rows["email2"]["keywords"]={"$seen":1}
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_EXACT_METADATA_READBACK"):
            self.run_import()
        self.t.rows["email2"]["keywords"]={"$seen":True}
        self.t.rows["email2"]["mailboxIds"]={"archive":1}
        with self.assertRaisesRegex(n.Refused,"ARCHIVE_TARGET_METADATA"):
            self.run_import()
        self.assertEqual(len(self.t.writes),2)

if __name__=="__main__":unittest.main()
