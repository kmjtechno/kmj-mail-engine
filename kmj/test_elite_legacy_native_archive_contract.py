"""Synthetic native mail archive preservation; no SMTP, database or source access."""
import importlib.util
from pathlib import Path
import unittest
from email.parser import BytesParser
from email import policy

spec=importlib.util.spec_from_file_location("native_archive",
    Path(__file__).with_name("elite-legacy-native-archive-contract.py"))
n=importlib.util.module_from_spec(spec);spec.loader.exec_module(n)
def original(row_id=4,owner=7,folder="inbox"):
    return {
        "id":row_id,"mailbox_user_id":owner,"sender_user_id":9,
        "recipient_user_id":7,
        "thread_id":"a8cc8173-9585-48cb-97c4-b137ad8f3862",
        "folder":folder,"subject":"Internal planning","body":"Proprietary internal notes\n- milestone",
        "is_starred":False,"read_at":None,
        "sent_at":"2026-11-26T12:00:00Z","created_at":"2026-11-26T11:59:50Z",
        "delivery_state":None,"recipient_email":None,"sender_email":None,
    }
class NativeArchiveTests(unittest.TestCase):
    def test_owner_only_archive_not_smtp(self):
        rows=[original(4,7),original(5,8),original(6,7,"sent")]
        result=n.plan(rows,7)
        self.assertEqual(result.owner_copies,2)
        self.assertEqual(result.other_user_copies_preserved,1)
        self.assertEqual(result.original_total,3)
        self.assertEqual(result.summary()["archive_folder"],"Legacy Internal Archive")
        self.assertFalse(result.summary()["smtp_delivery"])
        self.assertFalse(result.summary()["live_import_performed"])
        self.assertEqual([x.original_id for x in result.messages],[4,6])
        self.assertNotIn("staff",str(result.summary()))
    def test_draft_is_inert_archive_not_delivered_or_sent(self):
        d=original(3,7,"drafts")
        d["sent_at"]=None;d["read_at"]=None
        p=n.plan([d],7)
        msg=BytesParser(policy=policy.default).parsebytes(p.messages[0].mime)
        self.assertEqual(msg["From"],n.ARCHIVE_FROM)
        self.assertEqual(msg["To"],"info@kmjtechno.com")
        self.assertEqual(msg.get("X-KMJ-Legacy-Folder"),"drafts")
        self.assertEqual(msg.get_content_type(),"text/plain")
        self.assertTrue(msg.get_content().startswith("Archived copy"))
        self.assertIn("never sent via SMTP",msg.get_content())
        self.assertFalse(p.messages[0].seen)
        self.assertNotIn("recipient_user_id",str(msg))
    def test_original_digest_and_eml_are_deterministic(self):
        r=original()
        a=n.plan([r],7);b=n.plan([r],7)
        self.assertEqual(a.digest_sha256,b.digest_sha256)
        self.assertEqual(a.messages[0].mime,b.messages[0].mime)
        self.assertEqual(a.messages[0].original_sha256,
                         n.digest(n.canonical(r)))
        self.assertEqual(a.messages[0].archived_mime_sha256,
                         n.digest(a.messages[0].mime))
        self.assertTrue(n.verify_archive_record(
            a.messages[0],a.messages[0].mime,n.MAILBOX_NAME,
            a.messages[0].original_sha256))
    def test_mime_tamper_wrong_folder_wrong_source_refused(self):
        r=n.plan([original()],7).messages[0]
        for data,folder,h in (
            (r.mime+b"tamper",n.MAILBOX_NAME,r.original_sha256),
            (r.mime,"Inbox",r.original_sha256),
            (r.mime,n.MAILBOX_NAME,"0"*64)):
            with self.assertRaises(n.Refused):
                n.verify_archive_record(r,data,folder,h)
    def test_owner_selection_and_unknown_mime_target_fail_closed(self):
        with self.assertRaises(n.Refused):n.plan([original()],0)
        with self.assertRaises(n.Refused):n.plan([original()],7,"unknown@example.org")
        with self.assertRaises(n.Refused):n.plan([original()],"7")
        with self.assertRaises(n.Refused):n.plan("rows",7)
    def test_duplicate_source_rows_or_metadata_change_rejected(self):
        r=original()
        with self.assertRaises(n.Refused):n.plan([r,r],7)
        modified=dict(r,body=r["body"]+"other")
        original_plan=n.plan([r],7)
        later=n.plan([modified],7)
        self.assertNotEqual(original_plan.digest_sha256,later.digest_sha256)
        self.assertNotEqual(original_plan.messages[0].archived_mime_sha256,
                            later.messages[0].archived_mime_sha256)
    def test_header_injection_rejected(self):
        for change in (
            {"subject":"Note\r\nBcc: outsider@example.net"},
            {"subject":"Bad\0subject"},
            {"recipient_email":"somebody@example.org\r\nBcc:"},
            {"thread_id":"not-a-uuid"},
            {"delivery_state":"invalid\r\nvalue"},
            {"folder":"outbox"}):
            with self.subTest(change=change),self.assertRaises(n.Refused):
                n.plan([dict(original(),**change)],7)
    def test_source_owner_staff_separation(self):
        rows=[original(1,8,"inbox"),original(2,9,"sent"),original(3,7,"trash")]
        r=n.plan(rows,7)
        self.assertEqual(len(r.messages),1)
        self.assertEqual(r.messages[0].original_folder,"trash")
        self.assertEqual(r.other_user_copies_preserved,2)
        self.assertNotIn(b"outsider",r.messages[0].mime)
    def test_invalid_timestamps_and_boolean_fail_closed(self):
        for change in (
            {"created_at":"2026-11-26 12:00:00"},
            {"read_at":"2026-02-30T11:59:50Z"},
            {"sent_at":"2026-11-26T11:59:50+00:00"},
            {"is_starred":1},
            {"sender_user_id":"9"},
            {"recipient_user_id":-2},
            {"body":""}):
            with self.subTest(change=change),self.assertRaises(n.Refused):
                n.plan([dict(original(),**change)],7)
    def test_oversize_and_unknown_fields_rejected(self):
        with self.assertRaises(n.Refused):n.plan([dict(original(),body="Z"*(n.MAX_ROW_BYTES+1))],7)
        with self.assertRaises(n.Refused):n.plan([dict(original(),unexpected="unknown")],7)
        with self.assertRaises(n.Refused):n.plan([original() for _ in range(n.MAX_ROWS+1)],7)
    def test_draft_external_address_never_used_for_archive_from(self):
        row=original(4,7,"drafts")
        row["sender_email"]="ceo@example.test"
        row["recipient_email"]="someone@example.test"
        out=n.plan([row],7)
        parsed=BytesParser(policy=policy.default).parsebytes(out.messages[0].mime)
        self.assertEqual(parsed["From"],n.ARCHIVE_FROM)
        self.assertEqual(parsed["To"],n.OWNER_ADDRESS)
        self.assertNotIn("ceo@example.test",out.messages[0].mime.decode("utf8"))
        self.assertNotIn("someone@example.test",out.messages[0].mime.decode("utf8"))
    def test_no_real_executor(self):
        import inspect
        s=inspect.getsource(n)
        for part in ("smtplib","subprocess","socket.socket","os.execve",
                     "EmailSubmission(","psycopg","sqlite3","open("):
            self.assertNotIn(part,s)
if __name__=="__main__":unittest.main()
