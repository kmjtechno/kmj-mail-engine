"""Deterministic fake transport; never opens sockets or reads real mail."""
import importlib.util
from pathlib import Path
import sys
import unittest
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(filename))
    obj=importlib.util.module_from_spec(spec);sys.modules[name]=obj;spec.loader.exec_module(obj)
    return obj
m=load("legacy_orchestration_contract","elite-legacy-mail-migration-contract.py")
o=load("legacy_orchestration","elite-legacy-mail-import-orchestration.py")
OWNER=123
RECIPIENT="user@example.test"
DATE="2026-11-27T12:00:00Z"
def plan():
    rows=[];projections=[]
    for i in (1,2):
        raw=b"From: sender@example.test\r\nTo: user@example.test\r\nSubject: synthetic\r\n\r\n"+str(i).encode()
        ev=f"00000000-0000-4000-8000-{i:012d}"
        rows.append({"event_id":ev,"owner_id":OWNER,"recipient":RECIPIENT,
                     "received_at":DATE,"raw_sha256":m.sha(raw),"raw_bytes":len(raw),"mime":raw})
        projections.append({"event_id":ev,"owner_id":OWNER,"recipient":RECIPIENT,"read_at":DATE if i==1 else None})
    return m.plan(rows,projections,OWNER,RECIPIENT,0)
def clean(raw):return {"status":"CLEAN","sha256":m.sha(raw)}
class Fake:
    def __init__(self):
        self.items={};self.blobs={};self.writes=0;self.uploads=0;self.lost=False;self.bad_blob=False
    def state(self):return "s"+str(self.writes)
    def session(self):
        return {"username":RECIPIENT,"apiUrl":m.ORIGIN+"/jmap/",
                "uploadUrl":m.ORIGIN+"/jmap/upload/{accountId}/",
                "downloadUrl":m.ORIGIN+"/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
                "capabilities":{m.CORE:{},m.MAIL:{}},"primaryAccounts":{m.MAIL:"a"},
                "accounts":{"a":{"isPersonal":True,"isReadOnly":False,"accountCapabilities":{m.MAIL:{}}}}}
    def call(self,method,args):
        if method=="Mailbox/get":
            result={"accountId":"a","notFound":[],"list":[{"id":"inbox","role":"inbox","myRights":{"mayAddItems":True}}]}
        elif method=="Email/query":
            result={"accountId":"a","position":0,"ids":list(self.items),"total":len(self.items)}
        elif method=="Email/get":
            result={"accountId":"a","notFound":[],"state":self.state(),"list":[dict(self.items[i]) for i in args["ids"]]}
        elif method=="Email/import":
            assert args["ifInState"]==self.state()
            entry=args["emails"]["legacy"];old=self.state();self.writes+=1
            eid="e"+str(self.writes)
            self.items[eid]={"id":eid,"blobId":entry["blobId"],"size":len(self.blobs[entry["blobId"]]),
                             "mailboxIds":entry["mailboxIds"],"keywords":dict(entry["keywords"],**{"$hasnoattachment":True}),"receivedAt":entry["receivedAt"]}
            if self.lost:raise TimeoutError("synthetic uncertain reply")
            result={"accountId":"a","oldState":old,"newState":self.state(),"created":{"legacy":{"id":eid}}}
        else:raise AssertionError("unexpected method")
        return method,result
    def upload(self,raw):
        self.uploads+=1;bid="b"+str(self.uploads);self.blobs[bid]=raw
        return {"accountId":"a","type":"message/rfc822","size":len(raw),"blobId":bid}
    def download(self,blob,size):
        raw=self.blobs[blob]
        return b"x"*len(raw) if self.bad_blob else raw
class ImportOrchestrationTests(unittest.TestCase):
    def test_complete_import_and_idempotent_resume(self):
        p=plan();f=Fake()
        first=o.import_verified(m,p,f,clean,lambda:True)
        self.assertEqual(first["exact_originals_verified"],2)
        self.assertEqual(first["newly_imported"],2)
        self.assertFalse(first["production_cutover"])
        second=o.import_verified(m,p,f,clean,lambda:True)
        self.assertEqual(second["newly_imported"],0)
        self.assertEqual(second["already_imported"],2)
        self.assertEqual(f.writes,2)
    def test_all_scans_before_any_upload(self):
        p=plan();f=Fake()
        def scan(raw):
            if raw.endswith(b"2"):return {"status":"BLOCKED","sha256":m.sha(raw)}
            return clean(raw)
        with self.assertRaises(m.Refused):o.import_verified(m,p,f,scan,lambda:True)
        self.assertEqual((f.uploads,f.writes),(0,0))
    def test_wrong_blob_never_imported(self):
        p=plan();f=Fake();f.bad_blob=True
        with self.assertRaises(m.Refused):o.import_verified(m,p,f,clean,lambda:True)
        self.assertEqual(f.writes,0)
    def test_uncertain_write_not_replayed_and_resume_reconciles(self):
        p=plan();f=Fake();f.lost=True
        with self.assertRaises(TimeoutError):o.import_verified(m,p,f,clean,lambda:True)
        self.assertEqual(f.writes,1)
        f.lost=False
        r=o.import_verified(m,p,f,clean,lambda:True)
        self.assertEqual(r["already_imported"],1)
        self.assertEqual(r["newly_imported"],1)
        self.assertEqual(f.writes,2)
    def test_lost_lease_fails_without_upload(self):
        p=plan();f=Fake()
        with self.assertRaises(m.Refused):o.import_verified(m,p,f,clean,lambda:False)
        self.assertEqual((f.uploads,f.writes),(0,0))
    def test_foreign_target_data_and_metadata_drift_block(self):
        p=plan();f=Fake()
        o.import_verified(m,p,f,clean,lambda:True)
        f.items["e1"]["keywords"]={}
        with self.assertRaises(m.Refused):o.import_verified(m,p,f,clean,lambda:True)
        self.assertEqual(f.writes,2)
class CombinedMigrationTests(unittest.TestCase):
    def setUp(self):
        from test_elite_legacy_native_archive_contract import original as native,n
        from test_elite_legacy_mail_migration_contract import original as inbound,projection
        import base64,json
        self.archive=n
        self.archive_importer=load("combined_archive_import","elite-legacy-native-archive-import.py")
        self.snapshot=load("combined_snapshot","elite-legacy-source-snapshot.py")
        row=inbound(1,owner=OWNER,recipient=n.OWNER_ADDRESS)
        exported={k:v for k,v in row.items() if k!="mime"}
        exported["mime_base64"]=base64.b64encode(row["mime"]).decode("ascii")
        doc={"schema":"KMJ_LEGACY_OWNER_SNAPSHOT_V1","consistency":"postgres_repeatable_read_only",
             "owner_id":OWNER,"recipient":n.OWNER_ADDRESS,"originals":[exported],
             "projections":[projection(row)],"native_rows":[native(5,OWNER,"drafts")],
             "foreign_original_count":0,"foreign_projection_count":0,"foreign_native_count":0,
             "production_cutover":False}
        raw=json.dumps(doc).encode()
        self.bundle=self.snapshot.admit(raw,m.sha(raw),OWNER,m,n)
        self.f=Fake()
        self.role=None
        self.lose_archive=False
        self.account="a"

    def peer(self,mode):
        fixture=self
        class Peer:
            def session(self):
                doc=fixture.f.session()
                doc["username"]=fixture.archive.OWNER_ADDRESS
                if mode=="archive" and fixture.account!="a":
                    doc["accounts"]={fixture.account:doc["accounts"]["a"]}
                    doc["primaryAccounts"][m.MAIL]=fixture.account
                return doc
            def call(self,method,args):
                assert args["accountId"]=="a"
                if method=="Mailbox/get":
                    rows=[{"id":"inbox","name":"Inbox","role":"inbox","parentId":None,
                           "myRights":{"mayReadItems":True,"mayAddItems":True}},
                          {"id":"archive","name":fixture.archive.MAILBOX_NAME,"role":fixture.role,
                           "parentId":None,"myRights":{"mayReadItems":True,"mayAddItems":True}}]
                    return method,{"accountId":"a","state":"folder"+fixture.f.state(),"notFound":[],"list":rows}
                if method=="Email/query" and mode=="archive":
                    assert args["filter"]=={"inMailbox":"archive"}
                    ids=[i for i,r in fixture.f.items.items() if "archive" in r["mailboxIds"]]
                    return method,{"accountId":"a","position":0,"ids":ids,"total":len(ids)}
                if method=="Email/import":
                    entry=args["emails"]["legacy"]
                    assert entry["mailboxIds"]=={mode:True}
                    fixture.f.lost=mode=="archive" and fixture.lose_archive
                return fixture.f.call(method,args)
            def upload(self,raw):return fixture.f.upload(raw)
            def download(self,blob,size):return fixture.f.download(blob,size)
        return Peer()

    def execute(self,**kwargs):
        run=getattr(o,"import_combined",None)
        self.assertTrue(callable(run),"combined Inbox/archive resume implementation missing")
        return run(m,self.archive,self.archive_importer,self.snapshot,self.bundle,
                   self.peer("inbox"),self.peer("archive"),clean,lambda:True,**kwargs)

    def test_two_lanes_complete_and_resume_without_duplicate(self):
        result=self.execute()
        self.assertEqual((result["inbox"]["newly_imported"],result["archive"]["newly_imported"]),(1,1))
        self.assertEqual(self.f.writes,2)
        self.assertEqual([r["mailboxIds"] for r in self.f.items.values()],[{"inbox":True},{"archive":True}])
        self.assertEqual([self.f.blobs[r["blobId"]] for r in self.f.items.values()],
                         [self.bundle.inbox.messages[0].mime,self.bundle.archive.messages[0].mime])
        result=self.execute()
        self.assertEqual((result["inbox"]["newly_imported"],result["archive"]["newly_imported"]),(0,0))
        self.assertEqual(self.f.writes,2)
        self.assertFalse(result["production_cutover"])

    def test_budget_pause_then_fresh_resume_keeps_exact_bytes_and_no_duplicates(self):
        allowed=iter((True,False))
        partial=self.execute(before_write=lambda:next(allowed))
        self.assertFalse(partial["complete"])
        self.assertEqual((partial["remaining_originals"],partial["remaining_archive_copies"]),(0,1))
        self.assertEqual(self.f.writes,1)
        done=self.execute(before_write=lambda:True)
        self.assertTrue(done["complete"])
        self.assertEqual((done["remaining_originals"],done["remaining_archive_copies"]),(0,0))
        self.assertEqual(self.f.writes,2)
        self.assertTrue(self.execute()["complete"])
        self.assertEqual(self.f.writes,2)

    def test_zero_budget_never_writes_and_readback_only_does_not_import(self):
        partial=self.execute(before_write=lambda:False)
        self.assertFalse(partial["complete"])
        self.assertEqual((partial["remaining_originals"],partial["remaining_archive_copies"]),(1,1))
        self.assertEqual((self.f.writes,self.f.uploads),(0,0))

    def test_uncertain_write_cannot_become_clean_partial(self):
        self.lose_archive=True
        with self.assertRaises(TimeoutError):self.execute(before_write=lambda:True)
        self.assertEqual(self.f.writes,2)

    def test_combined_archive_scan_failure_blocks_all_uploads(self):
        def scan(raw):
            if raw==self.bundle.archive.messages[0].mime:
                return {"status":"BLOCKED","sha256":m.sha(raw)}
            return clean(raw)
        with self.assertRaisesRegex(m.Refused,"MIGRATION_COMBINED_ARCHIVE_SCAN_NOT_PROVEN"):
            o.import_combined(m,self.archive,self.archive_importer,self.snapshot,self.bundle,
                              self.peer("inbox"),self.peer("archive"),scan,lambda:True)
        self.assertEqual((self.f.uploads,self.f.writes),(0,0))

    def test_uncertain_archive_response_is_reconciled_on_new_run(self):
        self.lose_archive=True
        with self.assertRaises(TimeoutError):self.execute()
        self.assertEqual(self.f.writes,2)
        self.lose_archive=False
        result=self.execute()
        self.assertEqual((result["inbox"]["newly_imported"],result["archive"]["newly_imported"]),(0,0))
        self.assertEqual(self.f.writes,2)

    def test_foreign_archive_or_changed_flags_refuse_without_more_writes(self):
        self.execute()
        self.f.items["e2"]["keywords"]={"$draft":True}
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.f.writes,2)
        self.f.items["e2"]["keywords"]={}
        self.f.blobs[self.f.items["e2"]["blobId"]]=b"foreign bytes"
        self.f.items["e2"]["size"]=len(b"foreign bytes")
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.f.writes,2)

    def test_archive_attachment_bit_conflict_refuses_without_replay(self):
        self.execute()
        self.f.items["e2"]["keywords"]={"$hasattachment":True}
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.f.writes,2)

    def test_archive_identity_or_other_account_refuse_before_first_write(self):
        self.role="inbox"
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.f.writes,0)
        self.role=None;self.account="other"
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.f.writes,0)

if __name__=="__main__":unittest.main()
