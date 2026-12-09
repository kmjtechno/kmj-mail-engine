"""Offline regression tests. No sockets, filesystem secrets or host mutation."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

path=Path(__file__).with_name("elite-mail-public-tls-registry-transaction.py")
spec=importlib.util.spec_from_file_location("kmj_tls_registry",path)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Registry:
    def __init__(self):
        self.state="s1"
        self.cert={"id":"cert1","certificate":{"@type":"Text","value":"old-pem"},
                   "privateKey":{"@type":"Text","secret":"TEST_ONLY"}}
        self.settings={"id":"singleton","defaultHostname":m.HOST,"defaultCertificateId":"cert1","includeSecrets":False}
        self.calls=[]
        self.extra=False
        self.uncertain=False
        self.bad_readback=False
    def __call__(self,obj,op,args):
        self.calls.append((obj,op,args))
        if op=="get":
            rows=[self.cert] if obj=="Certificate" else [self.settings]
            if obj=="Certificate" and self.extra:
                rows=rows+[dict(self.cert,id="extra")]
            if obj=="Certificate" and self.bad_readback and self.state=="s2":
                rows=[dict(self.cert,certificate={"@type":"File","filePath":"/wrong"})]
            return {"state":self.state,"list":[{k:r[k] for k in args["properties"]} for r in rows],
                    "notFound":[]}
        assert obj=="Certificate" and op=="set"
        assert set(args)=={"ifInState","update"}
        assert args["ifInState"]==self.state and set(args["update"])=={"cert1"}
        old=self.state
        self.state="s"+str(int(self.state[1:])+1)
        self.cert.update(args["update"]["cert1"])
        if self.uncertain:
            raise TimeoutError("TEST SECRET MUST NOT BE RETURNED")
        return {"oldState":old,"newState":self.state,"updated":{"cert1":None}}
    def writes(self):
        return [c for c in self.calls if c[1]=="set"]

class Transition(unittest.TestCase):
    def setUp(self):
        self.reg=Registry()
        self.intents=[]
        self.allowed=True
        self.args=dict(old_digest=m.OLD_LEAF,public_digest="a"*64,expected_id="cert1",
          private_trust_rehearsed=True,credential_visible=True,rollback_verified=True)
    def guard(self):return self.allowed
    def intent(self,row):
        self.intents.append(dict(row))
        return True
    def apply(self,**changes):
        args=dict(self.args,**changes)
        with patch.object(m,"leaf",return_value=m.OLD_LEAF):
            return m.apply(self.reg,self.guard,self.intent,**args)
    def test_inplace_single_id_default_unchanged(self):
        r=self.apply()
        self.assertEqual(len(self.reg.writes()),1)
        self.assertEqual(self.reg.writes()[0][2]["update"]["cert1"],m.public_fields())
        self.assertEqual(self.reg.settings["defaultCertificateId"],"cert1")
        self.assertEqual(len(self.intents),1)
        self.assertFalse(r["public_cutover"])
        self.assertFalse(r["public_tls_handshake_verified"])
        self.assertFalse(r["production_ready"])
        certificate_reads=[a for o,p,a in self.reg.calls if o=="Certificate" and p=="get"]
        self.assertTrue(certificate_reads)
        self.assertTrue(all(a["properties"]==["id","certificate"] for a in certificate_reads))
        settings_reads=[a for o,p,a in self.reg.calls if o=="SystemSettings" and p=="get"]
        self.assertTrue(all(a["ids"]==["singleton"] and
                            "includeSecrets" in a["properties"] for a in settings_reads))
        self.assertTrue(r["certificate_file_readback"])
        self.assertFalse(r["private_key_registry_readback_verified"])
        self.assertTrue(r["private_key_host_attestation_required"])
        self.assertFalse(r["systemd_credential_restart_and_tls_reload_verified"])
        self.assertNotIn("TEST_ONLY",str(r)+str(self.intents))
    def test_secret_export_would_block_prior_to_any_registry_write(self):
        # Stalwart's admin API can optionally disclose SecretText via a
        # singleton setting. Never use that mode in our TLS handoff.
        for enabled in (True,1,None):
            with self.subTest(enabled=enabled):
                self.reg.settings["includeSecrets"]=enabled
                with self.assertRaisesRegex(m.Refused,"SECRET_EXPORT_ENABLED"):
                    self.apply()
                self.assertEqual(self.reg.writes(),[])
        self.reg.settings["includeSecrets"]=False

    def test_rollback_and_public_readback_never_request_private_key(self):
        # A realistic management API deliberately redacts SecretText. The
        # transaction must not require privateKey GET for either direction.
        self.apply()
        with patch.object(m,"leaf",return_value=m.OLD_LEAF):
            result=m.rollback(self.reg,self.guard,self.intent,expected_id="cert1",
                              old_digest=m.OLD_LEAF,old_certificate_pem="old-pem",
                              old_private_key="TEST_ONLY",rollback_material_verified=True)
        self.assertEqual(len(self.reg.writes()),2)
        self.assertEqual(len([a for o,p,a in self.reg.calls if o=="Certificate" and
                              p=="get" and "privateKey" in a["properties"]]),0)
        self.assertFalse(result["private_tls_handshake_verified"])
        self.assertFalse(result["production_ready"])

    def test_duplicate_or_default_drift_blocks_writes(self):
        self.reg.extra=True
        with self.assertRaisesRegex(m.Refused,"SINGLE_OBJECT"):
            self.apply()
        self.reg.extra=False
        self.reg.settings["defaultCertificateId"]="other"
        with self.assertRaisesRegex(m.Refused,"DEFAULT_DRIFT"):
            self.apply()
        self.assertFalse(self.reg.writes())
    def test_host_gates_and_wrong_id_fail_closed(self):
        for gate in ("private_trust_rehearsed","credential_visible","rollback_verified"):
            with self.subTest(gate=gate):
                with self.assertRaisesRegex(m.Refused,"HOST_PREREQUISITES"):
                    self.apply(**{gate:False})
        with self.assertRaisesRegex(m.Refused,"ID_DRIFT"):
            self.apply(expected_id="other")
        self.allowed=False
        with self.assertRaisesRegex(m.Refused,"AUTHORITY_LOST"):
            self.apply()
        self.assertFalse(self.reg.writes())
    def test_durable_intent_and_race_required(self):
        with patch.object(m,"leaf",return_value=m.OLD_LEAF):
            with self.assertRaisesRegex(m.Refused,"INTENT_NOT_DURABLE"):
                m.apply(self.reg,self.guard,lambda _:False,**self.args)
            def drift(_):
                self.reg.state="s9"
                return True
            with self.assertRaisesRegex(m.Refused,"PREWRITE_DRIFT"):
                m.apply(self.reg,self.guard,drift,**self.args)
        self.assertFalse(self.reg.writes())
    def test_uncertain_write_never_replayed_and_secret_not_exposed(self):
        self.reg.uncertain=True
        with self.assertRaisesRegex(m.Refused,"TLS_REGISTRY_PEER_FAILED") as ctx:
            self.apply()
        self.assertNotIn("SECRET",str(ctx.exception))
        self.assertEqual(len(self.reg.writes()),1)
        self.assertEqual(len(self.intents),1)
    def test_wrong_file_readback_is_not_success(self):
        self.reg.bad_readback=True
        with self.assertRaisesRegex(m.Refused,"FILE_READBACK"):
            self.apply()
        self.assertEqual(len(self.reg.writes()),1)
    def test_explicit_rollback_same_id_and_no_key_in_receipt(self):
        self.apply()
        with patch.object(m,"leaf",return_value=m.OLD_LEAF):
            r=m.rollback(self.reg,self.guard,self.intent,expected_id="cert1",
                         old_digest=m.OLD_LEAF,old_certificate_pem="old-pem",
                         old_private_key="TEST_ONLY",rollback_material_verified=True)
        self.assertEqual(len(self.reg.writes()),2)
        self.assertEqual(self.reg.cert["certificate"],{"@type":"Text","value":"old-pem"})
        self.assertEqual(self.reg.settings["defaultCertificateId"],"cert1")
        self.assertFalse(r["private_tls_handshake_verified"])
        self.assertFalse(r["public_cutover"])
        self.assertNotIn("TEST_ONLY",str(r)+str(self.intents))
    def test_rollback_requires_exact_current_file_reference(self):
        with patch.object(m,"leaf",return_value=m.OLD_LEAF):
            with self.assertRaisesRegex(m.Refused,"FILE_READBACK"):
                m.rollback(self.reg,self.guard,self.intent,expected_id="cert1",
                           old_digest=m.OLD_LEAF,old_certificate_pem="old-pem",
                           old_private_key="TEST_ONLY",rollback_material_verified=True)
        self.assertFalse(self.reg.writes())

if __name__=="__main__":unittest.main()
