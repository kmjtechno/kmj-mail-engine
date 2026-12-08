"""Hermetic installer checks. No host service, database or firewall writes."""
import copy
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import Mock,patch
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m=load("elite-private-milter-install")
q=load("elite-private-milter-smtp-data-qa")
g=load("elite-private-milter-durable-start")
class InstallerTest(unittest.TestCase):
    def test_package_pins_match_actual_reviewed_source(self):
        for name,digest in m.PINS.items():
            self.assertEqual(m.blob(Path(__file__).with_name(name).read_bytes()),digest,name)
    def fixture(self,uid=1234):
        table=m.OUTAGE_TABLE;chain=m.OUTAGE_CHAIN
        base={"family":"inet","table":table}
        return {"nftables":[{"metainfo":{"json_schema_version":1}},
            {"table":{"family":"inet","name":table}},
            {"chain":dict(base,name=chain,type="filter",hook="output",prio=-151,policy="accept")},
            {"rule":dict(base,chain=chain,expr=[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":7357}},
                {"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":uid}},
                {"reject":{"type":"tcp reset"}}])}]}
    def test_outage_can_only_deny_exact_private_endpoint(self):
        uid=1234;doc=self.fixture(uid)
        self.assertTrue(m.outage_matches(json.dumps(doc),uid))
        self.assertIn(b"ip daddr 127.0.0.1 tcp dport 7357 meta skuid 1234 reject with tcp reset",m.outage_rules(uid))
        self.assertNotIn(b"flush",m.outage_rules(uid))
        for field,value in ((0,"0.0.0.0"),(1,25),(2,0)):
            bad=copy.deepcopy(doc)
            bad["nftables"][-1]["rule"]["expr"][field]["match"]["right"]=value
            self.assertFalse(m.outage_matches(json.dumps(bad),uid))
        bad=copy.deepcopy(doc);bad["nftables"][-1]["rule"]["expr"][-1]={"accept":None}
        self.assertFalse(m.outage_matches(json.dumps(bad),uid))
        with self.assertRaises(m.Refused):m.outage_rules(0)
    def test_outage_failure_restores_fence_without_stopping_scanner(self):
        uid=1234;active=[False];calls=[]
        b=Mock(NFT="/usr/sbin/nft");p=Mock(USER="kmjmailprd")
        qa=Mock();qa.outage.side_effect=RuntimeError("SMTP refused QA")
        def run(argv,**kw):
            calls.append(argv)
            if argv[1:]==["list","tables"]:
                return (("table inet "+m.OUTAGE_TABLE+"\n").encode() if active[0] else b"")
            if argv[1:]==["-c","-f","-"]:return b""
            if argv[1:]==["-f","-"]:active[0]=True;return b""
            if argv[1:]==["-j","-n","list","table","inet",m.OUTAGE_TABLE]:
                return json.dumps(self.fixture(uid)).encode()
            if argv[1:]==["delete","table","inet",m.OUTAGE_TABLE]:
                active[0]=False;return b""
            raise AssertionError(argv)
        b.run.side_effect=run
        with patch.object(m.pwd,"getpwnam",return_value=types.SimpleNamespace(pw_uid=uid)):
            with self.assertRaisesRegex(RuntimeError,"SMTP refused QA"):
                m.outage_test(b,p,qa,{},lambda:None)
        self.assertFalse(active[0]);self.assertGreaterEqual(b.verify_fence.call_count,2)
        self.assertTrue(all(x[0]==b.NFT for x in calls))
    def test_outage_collision_does_not_mutate_firewall(self):
        b=Mock(NFT="/usr/sbin/nft");b.run.return_value=("table inet "+m.OUTAGE_TABLE+"\n").encode()
        with patch.object(m.pwd,"getpwnam",return_value=types.SimpleNamespace(pw_uid=1234)):
            with self.assertRaisesRegex(m.Refused,"OUTAGE_COLLISION"):
                m.outage_test(b,Mock(USER="kmjmailprd"),Mock(),{},lambda:None)
        b.run.assert_called_once_with([b.NFT,"list","tables"])
    def test_actual_oversize_payload_not_only_size_declaration(self):
        p=Mock();client=Mock()
        from unittest.mock import MagicMock
        p.smtp_tls.return_value=MagicMock()
        p.smtp_tls.return_value.__enter__.return_value=client
        client.login.return_value=(235,b"ok")
        client.mail.return_value=client.rcpt.return_value=(250,b"ok")
        client.data.return_value=(552,b"size")
        with patch.object(q,"SIZE",1024):
            mid,code=q.oversize_body(p,None,{"mail-pilot":"fixture"},lambda:None)
            raw=client.data.call_args.args[0]
            self.assertTrue(1024<len(raw)<2048)
            self.assertIn(mid.encode(),raw)
            self.assertEqual(code,552)
            client.mail.assert_called_once_with(q.SENDER)
            client.data.return_value=(250,b"unsafe")
            with self.assertRaises(q.Refused):
                q.oversize_body(p,None,{"mail-pilot":"fixture"},lambda:None)
    def test_installation_does_not_mutate_public_authority(self):
        self.assertEqual(g.CONNECT,(55433,7357))
        self.assertNotIn(25,g.BIND)
        source=Path(m.__file__).read_text()
        for phrase in ("postconf -e","stop postfix","stop opendkim","nft flush",
                       "drop database","DROP DATABASE","rm -rf","disable postfix"):
            self.assertNotIn(phrase,source)
if __name__=="__main__":unittest.main()
