"""Offline tests: no host mutation or grant issuance."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock

def load(name):
    p=Path(__file__).with_name(name)
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),p)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
m=load("elite-private-milter-admission-contract.py")
front=load("elite-mail-public-frontdoor-contract.py")

class MilterAdmissionTests(unittest.TestCase):
    def fixture(self):
        key=b"owner public key fixture"
        hashes={k:"a"*64 for k in m.HASH_FIELDS}
        hashes["owner_public_key_sha256"]=m.sha(key)
        hashes["registry_contract_sha256"]=m.sha(m.canonical(m.registry_contract()))
        expected=m.expected_grant(hashes)
        grant=dict(expected,issued_at=1000,not_after=10000)
        return key,expected,grant
    def test_registry_matches_reviewed_frontdoor_and_strict_size(self):
        c=m.registry_contract()
        # Preserve the historically reviewed public-frontdoor proposal as
        # immutable evidence, but convert its human-readable duration values
        # to the native JMAP registry's required numeric milliseconds.
        legacy=front.clamav_milter_spec()
        numeric=dict(legacy,connectTimeout=5000,commandTimeout=15000,
                     dataTimeout=60000)
        self.assertEqual(c["MtaMilter"],numeric)
        for field in ("connectTimeout","commandTimeout","dataTimeout"):
            self.assertIs(type(c["MtaMilter"][field]),int)
            self.assertGreater(c["MtaMilter"][field],0)
        self.assertEqual([legacy[k] for k in
            ("connectTimeout","commandTimeout","dataTimeout")],["5s","15s","60s"])
        self.assertEqual(c["MtaStageData"],front.strict_native_scanner()["proposed_mta_stage_data_patch"])
        self.assertTrue(c["MtaMilter"]["tempFailOnError"])
        self.assertLess(int(c["MtaStageData"]["maxMessageSize"]["else"]),25*1024*1024)
    def test_new_admission_is_fixed_private_ports_only(self):
        _,e,g=self.fixture()
        self.assertEqual(m.validate_grant(m.canonical(g),e,1200,12000)["connect_ports"],[55433,7357])
        self.assertEqual(e["bind_ports"],[3527,3993,38443])
        self.assertIs(e["public_cutover"],False)
        e["connect_ports"].append(25)
        _,e2,_=self.fixture()
        self.assertEqual(e2["connect_ports"],[55433,7357])
    def test_reject_authority_changes_even_if_caller_expected_matches(self):
        _,e,g=self.fixture()
        for field,value in (("connect_ports",[55433,7357,25]),("bind_ports",[25,3527,3993,38443]),("public_cutover",True),("database","postgres")):
            with self.subTest(field=field):
                altered=dict(e,**{field:value})
                with self.assertRaises(m.Refused):
                    m.validate_grant(m.canonical(dict(altered,issued_at=1000,not_after=10000)),altered,1200,12000)
        for field in m.HASH_FIELDS:
            with self.subTest(pin=field):
                with self.assertRaises(m.Refused):
                    m.validate_grant(m.canonical(dict(g,**{field:"b"*64})),e,1200,12000)
    def test_no_extension_outlives_original_grant(self):
        _,e,g=self.fixture()
        for altered,now,old in ((g,1200,9999),(g,9000,12000),(dict(g,issued_at=1300),1200,12000),(dict(g,not_after=1000+31*86400),1200,1000+40*86400)):
            with self.assertRaisesRegex(m.Refused,"MILTER_ADMISSION_WINDOW"):
                m.validate_grant(m.canonical(altered),e,now,old)
    def test_signature_checks_exact_bytes_and_key(self):
        key,e,g=self.fixture();raw=m.canonical(g);sig=b"x"*64
        admission=Mock()
        def verify(pk,doc,s):
            self.assertEqual(pk.read(),key);self.assertEqual(doc.read(),raw);self.assertEqual(s.read(),sig)
        admission.verify_signature.side_effect=verify
        self.assertEqual(m.verify_signed_extension(admission,key,raw,sig,e,1200,12000),g)
        admission.verify_signature.assert_called_once()
        for wrong_key,wrong_sig in ((b"other",sig),(key,b"x"*63)):
            with self.assertRaises(m.Refused):
                m.verify_signed_extension(admission,wrong_key,raw,wrong_sig,e,1200,12000)
        admission.verify_signature.side_effect=ValueError("invalid Ed25519 signature")
        with self.assertRaises(ValueError):
            m.verify_signed_extension(admission,key,raw,sig,e,1200,12000)
    def test_reject_duplicate_or_unknown_grant_fields(self):
        _,e,g=self.fixture()
        with self.assertRaises(m.Refused):
            m.validate_grant(m.canonical(dict(g,allow_arbitrary_shell=True)),e,1200,12000)
        with self.assertRaises(m.Refused):
            m.strict(b'{"scope":"a","scope":"b"}')
    def test_hash_fields_are_complete_and_registry_fixed(self):
        _,e,g=self.fixture()
        pins={k:e[k] for k in m.HASH_FIELDS}
        for bad in ({k:v for k,v in pins.items() if k!="new_guard_sha256"},dict(pins,registry_contract_sha256="c"*64),dict(pins,new_launch_sha256="unsafe")):
            with self.assertRaises(m.Refused):m.expected_grant(bad)
if __name__=="__main__":unittest.main()
