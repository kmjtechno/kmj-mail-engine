"""Offline acceptance tests for bounded real mailbox witnesses; no host writes."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
q=load("elite-private-milter-smtp-data-qa")
h=load("owner-private-milter-start-release")
inst=load("elite-private-milter-install")

class NativeImapReadback(unittest.TestCase):
    def fixture(self,ids,mail):
        p=SimpleNamespace(PORTS={"imap":3993},imap_ids=Mock(return_value=ids),
                          imap_message=Mock(return_value=mail))
        return p
    def verify(self,p,clean=None,rejected=(),deadline=0):
        with patch("imaplib.IMAP4_SSL") as ctor:
            c=ctor.return_value.__enter__.return_value
            c.login.return_value=("OK",[b""])
            c.select.return_value=("OK",[b""])
            q.imap_witness(p,None,{"qa-private":"synthetic"},clean,list(rejected),lambda:None,deadline)
            c.uid.assert_not_called()
            return c
    def test_clean_actual_uid_fetch_proves_content_not_header_index(self):
        clean,_=q.message("clean")
        mid=str(clean["Message-ID"])
        p=self.fixture([b"1"],clean)
        self.verify(p,mid,["<"+"a"*32+"@"+q.DOMAIN+">"])
        p.imap_ids.assert_called_once()
        self.assertEqual(p.imap_message.call_args.args[1],b"1")
    def test_real_inbox_empty_cannot_pass_from_smtp_250(self):
        clean,_=q.message("clean")
        p=self.fixture([],clean)
        with self.assertRaisesRegex(q.Refused,"NATIVE_SMTP_IMAP_INBOX_EMPTY_AFTER_ACCEPT"):
            self.verify(p,str(clean["Message-ID"]),deadline=-1)
        p.imap_message.assert_not_called()
    def test_unrelated_mail_cannot_pass(self):
        clean,_=q.message("clean");other,_=q.message("clean")
        p=self.fixture([b"2"],other)
        with self.assertRaisesRegex(q.Refused,"NATIVE_SMTP_IMAP_CLEAN_NOT_IN_INBOX"):
            self.verify(p,str(clean["Message-ID"]),deadline=-1)
    def test_corrupted_content_rejected(self):
        clean,_=q.message("clean")
        clean.replace_header("Subject","mismatched synthetic mail")
        p=self.fixture([b"4"],clean)
        with self.assertRaisesRegex(q.Refused,"NATIVE_SMTP_IMAP_CLEAN_CONTENT_DRIFT"):
            self.verify(p,str(clean["Message-ID"]))
    def test_duplicate_and_rejected_messages_fail_closed(self):
        clean,_=q.message("clean")
        p=self.fixture([b"4",b"5"],clean)
        with self.assertRaisesRegex(q.Refused,"NATIVE_SMTP_IMAP_DUPLICATE_WITNESS"):
            self.verify(p,str(clean["Message-ID"]))
        infected,_=q.message("eicar")
        p=self.fixture([b"7"],infected)
        with self.assertRaisesRegex(q.Refused,"NATIVE_SMTP_REJECTED_MESSAGE_VISIBLE"):
            self.verify(p,None,[str(infected["Message-ID"])])
    def test_outage_absence_does_not_require_mailbox_writes(self):
        p=self.fixture([],None)
        self.verify(p,None,["<"+"b"*32+"@"+q.DOMAIN+">"])
        p.imap_message.assert_not_called()
    def test_exact_current_source_pins(self):
        self.assertEqual(inst.blob(Path(q.__file__).read_bytes()),inst.PINS[inst.QA])
        self.assertEqual(h.NEW_QA,inst.PINS[inst.QA])
        self.assertEqual(h.NEW_INSTALL,h.__dict__["h_blob"] if False else
                         inst.blob(Path(inst.__file__).read_bytes()))
        self.assertEqual(h.OLD_HEAD,"4fb8c4b3c4426f2a6b6e9a6a26403a631f68c2a0")
        self.assertNotEqual(h.OLD_QA,h.NEW_QA)
if __name__=="__main__":unittest.main()
