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
                             "mailboxIds":entry["mailboxIds"],"keywords":entry["keywords"],"receivedAt":entry["receivedAt"]}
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
if __name__=="__main__":unittest.main()
