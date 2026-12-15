"""Cross-protocol witness contract; simulated responses are not delivery evidence."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch,MagicMock
import copy
HERE=Path(__file__).parent
sys.path.insert(0,str(HERE))
spec=importlib.util.spec_from_file_location("cross",HERE/"qualify-cross-protocol-single-send.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class CrossTests(unittest.TestCase):
    def body(self):
        return {"accountId":"alpha","notFound":[],"list":[{"id":"id1",
            "textBody":[{"partId":"1","type":"text/plain"}],
            "bodyValues":{"1":{"value":"witness\r\n","isTruncated":False,"isEncodingProblem":False}}}]}
    def test_body_exact(self):
        with patch.object(m.jmap,"call",return_value=("Email/get",self.body())):
            m.body_matches(None,"alpha","id1","witness")
    def test_bad_body_refused(self):
        for key,val in (("value","other"),("isTruncated",True),("isEncodingProblem",True)):
            d=self.body();d["list"][0]["bodyValues"]["1"][key]=val
            with patch.object(m.jmap,"call",return_value=("Email/get",d)),self.assertRaises(m.Refused):
                m.body_matches(None,"alpha","id1","witness")
        d=self.body();d["list"][0]["textBody"][0]["type"]="text/html"
        with patch.object(m.jmap,"call",return_value=("Email/get",d)),self.assertRaises(m.Refused):
            m.body_matches(None,"alpha","id1","witness")
    def test_root_and_network_refusal_before_fixture(self):
        with patch.object(m.os,"geteuid",return_value=0),patch.object(m.imap,"config") as f:
            with self.assertRaises(m.Refused):m.run(None,None)
            f.assert_not_called()
        with patch.object(m.os,"geteuid",return_value=1000),patch.object(m,"require_isolated_network",side_effect=ValueError),patch.object(m.imap,"config") as f:
            with self.assertRaises(ValueError):m.run(None,None)
            f.assert_not_called()
    def test_single_send_and_shared_identity(self):
        from contextlib import ExitStack
        a={"smtp_port":2527,"imap_port":1993,"alpha_password":"alpha-fixture-password",
           "beta_password":"beta-fixture-password","ca_file":"fixture"}
        b={k:v for k,v in a.items() if k!="imap_port"};b["jmap_port"]=28443
        users=(m.imap.PRIMARY,m.imap.SECONDARY)
        w=[("marker-a","<a@example.test>",b"wire-a"),("marker-b","<b@example.test>",b"wire-b")]
        smtp=MagicMock();smtp.__enter__.return_value=smtp
        smtp.ehlo.return_value=(250,b"");smtp.starttls.return_value=(220,b"");smtp.sendmail.return_value={}
        with ExitStack() as stack:
            def p(obj,key,**kw):return stack.enter_context(patch.object(obj,key,**kw))
            p(m.os,"geteuid",return_value=1000);p(m,"require_isolated_network")
            p(m.imap,"config",return_value=a);p(m.jmap,"config",return_value=b)
            p(m.ssl,"create_default_context");p(m.imap,"witness",side_effect=w)
            p(m.smtplib,"SMTP",return_value=smtp);p(m.imap,"rejected")
            p(m.imaplib,"IMAP4_SSL");p(m.imap,"deny_cross_credentials")
            im=p(m.imap,"check_mailbox");p(m.jmap,"request");p(m.jmap,"account",side_effect=["aid-a","aid-b"])
            jm=p(m.jmap,"own_message",side_effect=["id-a","id-b"])
            body=p(m,"body_matches");p(m.jmap,"get_ids",return_value=[])
            p(m.jmap,"deny_cross_account")
            result=m.run(None,None)
        self.assertEqual(smtp.sendmail.call_count,2)
        for i in range(2):
            self.assertEqual(smtp.sendmail.call_args_list[i].args[1:],([users[i]],w[i][2]))
            self.assertEqual(im.call_args_list[i].args[3],w[i])
            self.assertEqual(jm.call_args_list[i].args[2:5],(w[i][0],users[i],w[i][1][1:-1]))
            self.assertEqual(body.call_args_list[i].args[-1],w[i][0])
        self.assertIs(result["production_ready"],False)
        self.assertIs(result["actual_public_delivery_verified"],False)
if __name__=="__main__":
    unittest.main()
