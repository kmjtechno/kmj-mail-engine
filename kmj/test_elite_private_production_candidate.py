"""Offline production candidate contracts: no host changes, credentials or sockets."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("production_candidate",Path(__file__).with_name("elite-private-production-candidate.py"))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class CandidateTests(unittest.TestCase):
    def test_separate_registry_and_exact_ports(self):
        cfg=p.config("a"*48)
        props=p.bootstrap_props(cfg)
        self.assertEqual(props["defaultDomain"],"kmjtechno.com")
        self.assertEqual(props["defaultHostname"],"mail.kmjtechno.com")
        self.assertFalse(props["requestTlsCertificate"])
        self.assertFalse(props["generateDkimKeys"])
        self.assertEqual(props["dnsServer"],{"@type":"Manual"})
        self.assertEqual(cfg["port"],55433)
        self.assertEqual(cfg["database"],"kmj_mail_engine_production")
        self.assertEqual(cfg["authUsername"],"kmj_mail_engine_production_svc")
        self.assertFalse(p.ALL_PORTS & {25,443,5432,1993,2527,28443,28444})
        self.assertEqual({addr for l in p.listener_props().values() for addr in l["bind"]},
                         {"127.0.0.1:3527","127.0.0.1:3993","127.0.0.1:38443"})
        self.assertEqual(p.ACCOUNTS,("info","mail-pilot","qa-private"))
        self.assertEqual(p.TEST_ACCOUNTS,("mail-pilot","qa-private"))
        self.assertNotIn("staging",str(p.ETC))
        with self.assertRaises(p.Refused):p.config("short")
    def test_pg_hba_no_other_users_or_network(self):
        rules=p.hba_text().splitlines()
        self.assertEqual(rules[:2],["local all postgres peer",
            "host kmj_mail_engine_production kmj_mail_engine_production_svc 127.0.0.1/32 scram-sha-256"])
        self.assertTrue(all(r.endswith("reject") for r in rules[2:]))
    def test_no_public_or_autostart_or_production_transport_changes(self):
        s=p.recovery_unit()
        self.assertIn("IPAddressDeny=any",s);self.assertIn("IPAddressAllow=127.0.0.1/32",s)
        self.assertIn("SocketBindAllow=ipv4:tcp:38444",s)
        self.assertIn("User=kmjmailprd",s)
        self.assertIn("Restart=no",s);self.assertNotIn("[Install]",s)
        self.assertNotIn("Conflicts=postfix",s)
        steady=p.steady_unit()
        self.assertIn("--steady-child",steady)
        self.assertNotIn("LoadCredential=recovery-admin",steady)
        self.assertNotIn("tcp:38444",steady)
        self.assertNotIn("[Install]",steady)
        for port in p.PORTS.values():self.assertIn("SocketBindAllow=ipv4:tcp:"+str(port),steady)
    def test_real_account_role_and_distinct_secrets(self):
        d=p.account_props("domain",{"info":"a"*48,"mail-pilot":"b"*48,"qa-private":"c"*48})
        self.assertEqual(set(d),set(p.ACCOUNTS))
        self.assertTrue(all(a["roles"]=={"@type":"User"} and a["domainId"]=="domain" for a in d.values()))
        for bad in ({"info":"a"*48,"mail-pilot":"a"*48,"qa-private":"c"*48},{"info":"a"*48},{"info":"a"*48,"mail-pilot":"bad","qa-private":"c"*48}):
            with self.assertRaises(p.Refused):p.account_props("domain",bad)
    def test_reject_duplicate_fields_and_wrong_exact_review(self):
        with self.assertRaises(p.Refused):p.strict(b'{"x":1,"x":2}')
        with self.assertRaises(p.Refused):p.verify_review(32,"a"*40,b"test")
        with self.assertRaises(p.Refused):p.verify_review(33,"branch",b"test")
    def test_registry_readback_requires_complete_exact_accounts_listeners(self):
        passwords={"info":"a"*48,"mail-pilot":"b"*48,"qa-private":"c"*48}
        listeners=p.listener_props()
        ids={name:"listener"+str(i) for i,name in enumerate(listeners)}
        native={"id":"admin","name":"admin","domainId":"domain","roles":{"@type":"Admin"},
                "@type":"User","description":"System administrator"}
        identity={"id":"singleton","defaultHostname":p.HOST,"defaultDomainId":"domain","defaultCertificateId":"cert","maxConnections":64}
        final=[native]+[{"id":"account"+str(i),"name":n,"domainId":"domain","roles":{"@type":"User"},"@type":"User"}
                        for i,n in enumerate(p.ACCOUNTS)]
        domain={"id":"domain","name":p.DOMAIN,"allowRelaying":False,"certificateManagement":{"@type":"Manual"},
                "dkimManagement":{"@type":"Manual"},"dnsManagement":{"@type":"Manual"},"catchAllAddress":None}
        calls=[{"list":[{"id":"domain","name":p.DOMAIN}]},{"updated":{"domain":None}},{"list":[domain]},
               {"list":[{"id":"singleton","allowRelaying":{"else":"!is_empty(authenticated_as)"}}]},
               {"updated":{"singleton":None}},{"list":[{"id":"singleton","allowRelaying":{"else":"false"}}]},
               {"list":[native]},{"list":[]},{"list":[]},
               {"created":{"private":{"id":"cert"}}},
               {"created":{n:{"id":"account"+str(i)} for i,n in enumerate(p.ACCOUNTS)}},
               {"updated":{"singleton":None}},{"list":[identity]},
               {"created":{n:{"id":id} for n,id in ids.items()}},
               {"list":[dict(v,id=ids[n]) for n,v in listeners.items()]},{"list":final}]
        self.assertEqual(p.provision(Mock(side_effect=calls),"singleton",passwords,"test-cert","test-key")["domain_id"],"domain")
        drift=list(calls);drift[5]={"list":[{"id":"singleton","allowRelaying":{"else":"true"}}]}
        with self.assertRaises(p.Refused):p.provision(Mock(side_effect=drift),"singleton",passwords,"test-cert","test-key")
        drift=list(calls);drift[-2]={"list":[dict(v,id=ids[n],bind={"0.0.0.0:3527":True}) for n,v in listeners.items()]}
        with self.assertRaises(p.Refused):p.provision(Mock(side_effect=drift),"singleton",passwords,"test-cert","test-key")
        drift=list(calls);drift[-1]={"list":[native,*[dict(x,roles={"@type":"Admin"}) for x in final[1:]]]}
        with self.assertRaises(p.Refused):p.provision(Mock(side_effect=drift),"singleton",passwords,"test-cert","test-key")
    def test_private_steady_policy_expiry_and_scope(self):
        now=1796460000
        doc=p.steady_policy("a"*64,"b"*64,"c"*64,now)
        p.inspect_steady_policy(doc,"a"*64,"b"*64,now)
        for x,t in ((doc,now+3600),(dict(doc,scope="PUBLIC_PRODUCTION"),now),
                    (dict(doc,profile_sha256="d"*64),now),(dict(doc,expires_at=now+3601),now)):
            with self.assertRaises(p.Refused):p.inspect_steady_policy(x,"a"*64,"b"*64,t)
    def test_staging_not_live_aborts_before_any_host_mutation(self):
        boot=Mock();boot.show.return_value={"ActiveState":"inactive","MainPID":"0"}
        with self.assertRaises(p.Refused):p.verify_live(boot)
        boot.ports_free.assert_not_called()
if __name__=="__main__":unittest.main()
