import importlib.util
import pathlib
import json
import unittest
from unittest.mock import Mock
P=pathlib.Path(__file__).with_name("elite-mail-public-signed-preparation.py")
s=importlib.util.spec_from_file_location("signed_preparation",P)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.stage=Mock()
        self.stage.strict.side_effect=json.loads
    def test_exact_signed_scope_and_original_expiry(self):
        e=m.request(b"driver",{"candidate_pid":7},b"pub",{"generation":1},"a"*64,1500,1000)
        self.assertEqual(e["expires_at"],1500)
        raw=lambda v:json.dumps(v).encode()
        self.assertEqual(m.validate(self.stage,raw(e),e,1001),e)
        for change in ({"public_cutover":True},{"scope":"LIVE"},{"expires_at":1501},
                       {"prior_stage_receipt_sha256":"b"*64}):
            with self.assertRaises(m.Refused):
                m.validate(self.stage,raw(dict(e,**change)),e,1001)
        with self.assertRaises(m.Refused):m.validate(self.stage,raw(e),e,1500)
    def test_backup_witness_only_after_exact_restore(self):
        digest="b"*64
        raw=json.dumps({"archive_sha256":digest,"restored_tables":29,"public_cutover":False}).encode()
        d=m.backup_witness(self.stage,digest,raw,1000)
        self.assertEqual(d["native_backup_sha256"],digest)
        self.assertTrue(d["restore_verified"])
        self.assertFalse(d["public_cutover"])
        with self.assertRaises(m.Refused):m.backup_witness(self.stage,"c"*64,raw,1000)
        with self.assertRaises(m.Refused):
            m.backup_witness(self.stage,digest,json.dumps({"archive_sha256":digest,
                "restored_tables":28,"public_cutover":False}).encode(),1000)
    def test_policy_binds_exact_uid_rules_and_backup(self):
        persist=Mock();persist.WINDOW=604800;persist.PINS={"one":"pin"}
        persist.unit.return_value=b"unit";persist.canonical.side_effect=lambda d:json.dumps(d).encode()
        proxy=Mock();proxy.identity.return_value=984;proxy.rules.return_value=b"proxy"
        egress=Mock();egress.identity.return_value=985;egress.read_blocks.return_value=("127.0.0.0/8",)
        egress.rules.return_value=b"egress";egress.canonical.side_effect=lambda d:json.dumps(d).encode()
        d=m.policy(persist,proxy,egress,b"pub",b"helper",b"backup",1500,1000)
        self.assertEqual(d["proxy_uid"],984);self.assertEqual(d["native_uid"],985)
        self.assertEqual(d["expires_at"],1500)
        self.assertEqual(d["hashes"]["backup_restore_witness_sha256"],m.sha(b"backup"))
        self.assertFalse(d["public_cutover"])
        proxy.verify_dedicated_idle.assert_called_once_with(984)
if __name__=="__main__":unittest.main()
