"""Native prebind source, registry readback and signed admission regressions."""
import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
ROOT=Path(__file__).parent
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/(name+".py"))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load("elite-mail-public-native-prebind")
proxy=load("elite-mail-public-proxy-registry-transaction")
tls=load("elite-mail-public-tls-registry-transaction")
milter=load("elite-private-milter-registry-transaction")
profile=load("elite-private-production-candidate")
guard=load("elite-private-milter-durable-start")
NOW=1800000000
def grant():
    return {"schema":"KMJ_NATIVE_PREBIND_GRANT_V1","scope":"OWNER_SIGNED_NATIVE_LOOPBACK_PREBIND_ONLY",
        "host":"KMJ-elite","source_sha":m.SOURCE,"issued_at":NOW,"expires_at":NOW+900,
        "hashes":dict.fromkeys(m.HASHES,"a"*64),"module_git_blobs":dict(m.PINS),
        "bind_ports":list(m.BIND),"connect_ports":list(m.CONNECT),
        "public_cutover":False,"internet_egress_authorized":False}
class Registry:
    def __init__(self):
        self.calls=[]
        specs=proxy.private_specs()|proxy.proxy_specs()
        self.rows={
            "NetworkListener":[dict({"id":"l"+str(i),"overrideProxyTrustedNetworks":None},**row)
                               for i,row in enumerate(specs.values()) if "overrideProxyTrustedNetworks" not in row]
                +[dict({"id":"p"+str(i)},**row) for i,row in enumerate(specs.values())
                    if "overrideProxyTrustedNetworks" in row],
            "Certificate":[{"id":"cert1","certificate":tls.public_fields()["certificate"]}],
            "SystemSettings":[{"id":"singleton","defaultHostname":tls.HOST,
                                "defaultCertificateId":"cert1","includeSecrets":False}],
            "MtaMilter":[dict(id="milter1",**milter.spec())],
            "MtaStageData":[{"id":"singleton","maxMessageSize":{"else":str(20*1024*1024),"match":{}}}]}
    def call(self,obj,op,args):
        self.calls.append((obj,op,copy.deepcopy(args)))
        assert op=="get" and "privateKey" not in args["properties"]
        return {"state":"s1","list":copy.deepcopy(self.rows[obj])}
    def observe(self):
        return m.registry_readback(self.call,lambda:True,proxy,tls,milter,
            expected_milter_id="milter1",expected_cert_id="cert1")
class NativePrebindTests(unittest.TestCase):
    def test_pins_and_unchanged_private_address_confinement(self):
        for name,pin in m.PINS.items():self.assertEqual(m.blob((ROOT/name).read_bytes()),pin,name)
        base=profile.steady_unit();extra=m.dropin().decode()
        self.assertIn("IPAddressDeny=any",base)
        self.assertIn("IPAddressAllow=127.0.0.1/32",base)
        self.assertNotIn("IPAddress",extra)
        self.assertIn("SocketBindDeny=any",base)
        self.assertIn("SocketBindAllow=\n",extra)
        self.assertEqual([int(s.split(":")[-1]) for s in extra.splitlines()
                          if s.startswith("SocketBindAllow=ipv4:tcp:")],list(m.BIND))
        self.assertEqual(m.CONNECT,(55433,7357))
        self.assertNotIn("SocketBindAllow=ipv4:tcp:25\n",extra)
        self.assertIn("BindsTo="+m.FENCE,extra)
        self.assertIn("Restart=no",extra)
        self.assertIn("LoadCredential=kmj-public-fullchain.pem:"+str(m.CERT),extra)
        self.assertIn("LoadCredential=kmj-public-privkey.pem:"+str(m.KEY),extra)
        self.assertNotIn("LoadCredential=recovery-admin",extra)
    def test_grant_scope_cannot_enable_public_or_egress(self):
        d=grant();self.assertEqual(m.grant(m.canonical(d),NOW,"a"*64),d)
        for edit in ({"connect_ports":[55433,7357,25]},{"bind_ports":[25,*m.BIND]},
                     {"public_cutover":True},{"internet_egress_authorized":True},
                     {"expires_at":NOW+901},{"issued_at":NOW+1},{"expires_at":NOW},
                     {"module_git_blobs":{}},{"host":"other"}):
            with self.assertRaises(m.Refused):m.grant(m.canonical(d|edit),NOW,"a"*64)
    def test_exact_registry_readback_never_reads_key_or_mutates(self):
        r=Registry();out=r.observe()
        self.assertEqual(out["certificate_id"],"cert1")
        self.assertEqual(out["milter_id"],"milter1")
        self.assertEqual(len(out["listener_rows_sha256"]),64)
        self.assertEqual(len(r.calls),10)
        self.assertTrue(all(op=="get" and "privateKey" not in args["properties"]
                            for _,op,args in r.calls))
        for mutate in (
            lambda r:r.rows["NetworkListener"].pop(),
            lambda r:r.rows["NetworkListener"][0]["bind"].update({"0.0.0.0:25":True}),
            lambda r:r.rows["SystemSettings"][0].update(includeSecrets=True),
            lambda r:r.rows["SystemSettings"][0].update(defaultCertificateId="another"),
            lambda r:r.rows["Certificate"][0].update(privateKey="synthetic-redacted"),
            lambda r:r.rows["MtaMilter"][0].update(tempFailOnError=False),
            lambda r:r.rows["MtaStageData"][0].update(maxMessageSize={"else":"0"})):
            r=Registry();mutate(r)
            with self.assertRaises(ValueError):r.observe()
        r=Registry()
        with self.assertRaises(m.Refused):
            m.registry_readback(r.call,lambda:False,proxy,tls,milter,
                expected_milter_id="milter1",expected_cert_id="cert1")
        self.assertEqual(r.calls,[])
    def test_registry_requires_two_stable_observations(self):
        r=Registry();original=r.call
        def drifting(obj,op,args):
            reply=original(obj,op,args)
            if obj=="NetworkListener" and len(r.calls)>5:reply["state"]="s2"
            return reply
        with self.assertRaisesRegex(m.Refused,"REGISTRY_DRIFT"):
            m.registry_readback(drifting,lambda:True,proxy,tls,milter,
                expected_milter_id="milter1",expected_cert_id="cert1")
    def test_registry_witness_binds_milter_cert_and_freshness(self):
        d=grant();r={"schema":"KMJ_NATIVE_PREBIND_REGISTRY_WITNESS_V1","source_sha":m.SOURCE,
            "verified_at":NOW-20,"public_cutover":False,"recovery_stopped":True,
            "recovery_instance_sha256":"c"*64,"readback":Registry().observe()}
        def check(value):
            raw=m.canonical(value);d["hashes"]["registry_witness_sha256"]=m.sha(raw)
            return m.evidence(raw,d,"registry")
        self.assertEqual(check(r),r)
        for change in ({"recovery_stopped":False},{"verified_at":NOW-301},{"public_cutover":True},
                        {"readback":dict(r["readback"],listener_rows_sha256="wrong")}):
            with self.assertRaises(m.Refused):check(r|change)
    def test_invocation_marker_exact_scope_and_hashes(self):
        d=grant();raw=m.canonical(d);own=b"source";inv="1"*32
        mark=m.marker(own,raw,d,inv,NOW)
        self.assertEqual(m.check_marker(m.canonical(mark),own,inv,NOW),mark)
        for change in ({"connect_ports":[25,55433,7357]},{"public_cutover":True},
                       {"internet_egress_authorized":True},{"expires_at":NOW+301},
                       {"invocation":"2"*32},{"key_sha256":"not-a-hash"}):
            with self.assertRaises(m.Refused):
                m.check_marker(m.canonical(mark|change),own,inv,NOW)
        with self.assertRaises(m.Refused):m.marker(own,raw,d,inv,NOW+900)
        with self.assertRaises(m.Refused):m.check_marker(m.canonical(mark),own,inv,NOW+300)
    def test_incumbent_and_candidate_listener_drift_refuses(self):
        from types import SimpleNamespace
        pf=SimpleNamespace(TOOLS={"ss":"/usr/bin/ss"},run=lambda argv:"rows",
            listeners=lambda raw:(("0.0.0.0",25,frozenset({999})),),
            verified_postfix_owner=lambda rows:(999,{999:"proof"}),process_instance=lambda pid:"a"*64)
        self.assertEqual(m.verify_incumbent(pf,grant()["hashes"])[0],999)
        for port in (*m.BIND,38444,465,587,993):
            with patch.object(pf,"listeners",return_value=(("127.0.0.1",port,frozenset({12})),)):
                with self.assertRaisesRegex(m.Refused,"PORT_OCCUPIED"):m.verify_incumbent(pf,grant()["hashes"])
        with patch.object(pf,"process_instance",return_value="b"*64):
            with self.assertRaisesRegex(m.Refused,"INCUMBENT_DRIFT"):m.verify_incumbent(pf,grant()["hashes"])
    def test_rehearsal_is_native_uid_networkless_transient_only(self):
        args=m.rehearsal_argv("a"*64,"b"*64)
        self.assertEqual(args[0],"/usr/bin/systemd-run")
        for x in ("--wait","--pipe","--collect","--unit="+m.REHEARSAL_UNIT,
                  "--property=User=kmjmailprd","--property=Group=kmjmailprd",
                  "--property=PrivateNetwork=yes","--property=IPAddressDeny=any",
                  "--property=SocketBindDeny=any","--property=RestrictAddressFamilies=AF_UNIX",
                  "--property=CapabilityBoundingSet=","--property=AmbientCapabilities="):
            self.assertIn(x,args)
        self.assertIn("--property=LoadCredential="+m.CERT_NAME+":"+str(m.CERT),args)
        self.assertIn("--property=LoadCredential="+m.KEY_NAME+":"+str(m.KEY),args)
        self.assertEqual(args[-3:],["--credential-rehearsal-child","a"*64,"b"*64])
        self.assertNotIn(str(profile.RUNTIME),args)
        with self.assertRaises(m.Refused):m.rehearsal_argv("bad","b"*64)
    def test_rehearsal_no_false_candidate_or_live_claim(self):
        material={m.SELF:b"source",m.CERT:b"cert",m.KEY:b"key"}
        kw={"expected_helper_sha256":m.sha(material[m.SELF]),
            "expected_cert_sha256":m.sha(material[m.CERT]),"expected_key_sha256":m.sha(material[m.KEY])}
        with patch.object(m,"__file__",str(m.SELF)),patch.object(m.os,"getuid",return_value=0), \
             patch.object(m.os,"geteuid",return_value=0),patch.object(m.socket,"gethostname",return_value="KMJ-elite"), \
             patch.object(m,"trusted",side_effect=lambda path,*a,**k:material[path]), \
             patch.object(m,"run",return_value=b"KMJ_CREDENTIAL_REHEARSAL=EXACT_READ_ONLY_ACCESS\n") as call:
            result=m.rehearse_credentials(lambda:True,**kw)
            self.assertTrue(result["service_uid_read_only_credentials_verified"])
            self.assertFalse(result["candidate_unit_credentials_verified"])
            self.assertFalse(result["native_restart_verified"])
            self.assertFalse(result["public_cutover"])
            self.assertFalse(result["production_ready"])
            self.assertEqual(call.call_count,1)
            with self.assertRaises(m.Refused):m.rehearse_credentials(lambda:False,**kw)
            self.assertEqual(call.call_count,1)
            call.return_value=b"PASS\n"
            with self.assertRaises(m.Refused):m.rehearse_credentials(lambda:True,**kw)

if __name__=="__main__":unittest.main()
