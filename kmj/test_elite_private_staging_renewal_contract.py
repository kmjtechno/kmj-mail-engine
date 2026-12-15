"""Real Ed25519 signature tests; never host authority or staging activation."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location("renew",HERE/"elite-private-staging-renewal-contract.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.keyfile=self.root/"key.pem"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(self.keyfile)],check=True,capture_output=True)
        self.key=subprocess.check_output(["openssl","pkey","-in",str(self.keyfile),"-pubout"])
        self.old=m.canonical({"schema":1,"scope":"ELITE_STAGING_ONLY","host":"KMJ-elite",
            "source_sha":m.SOURCE,"cargo_lock_sha256":m.LOCK,"binary_sha256":m.BINARY,
            "binary_bytes":m.BINARY_BYTES,"ci_run_id":m.CI,"issued_at":100,"expires_at":200})
        self.patch=patch.object(m,"ORIGINAL_MANIFEST",m.sha(self.old));self.patch.start();self.addCleanup(self.patch.stop)
        self.old_sig=self.sign(self.old)
        self.pins={k:"a"*64 for k in m.PINS}
        self.pins.update(historical_manifest_sha256=m.sha(self.old),
                         historical_signature_sha256=m.sha(self.old_sig),
                         owner_public_key_sha256=m.sha(self.key),binary_sha256=m.BINARY)
        self.attempt="kmj-stage-renew-"+"b"*32
        self.raw=m.canonical(m.request(self.pins,attempt=self.attempt,issued=1000,expires=2000))
        self.sig=self.sign(self.raw)
    def sign(self,raw):
        p=self.root/"data";p.write_bytes(raw)
        return subprocess.check_output(["openssl","pkeyutl","-sign","-inkey",str(self.keyfile),"-rawin","-in",str(p)])
    def verify(self,**overrides):
        args=dict(raw=self.raw,sig=self.sig,key=self.key,historical_raw=self.old,
            historical_sig=self.old_sig,trusted_key_sha=m.sha(self.key),observed_pins=self.pins,
            expected_attempt=self.attempt,now=1100);args.update(overrides)
        return m.verify(**args)
    def test_expired_historical_never_grants_current_admission(self):
        h=m.historical_manifest(self.old,1100)
        self.assertTrue(h["historical_manifest_expired"])
        self.assertFalse(h["current_admission_verified"])
        self.assertFalse(h["signature_verified"])
    def test_real_signatures_without_live_authority(self):
        r=self.verify()
        self.assertTrue(r["historical_signature_verified"])
        self.assertTrue(r["fresh_owner_signature_verified"])
        for name in ("independent_live_review_verified","live_requalification_verified",
                     "current_activation_receipt_issued","service_start_authorized","host_mutation",
                     "public_cutover","production_ready"):
            self.assertIs(r[name],False)
    def test_expiry_and_attempt_rejected(self):
        for kw in ({"now":2000},{"now":999},{"expected_attempt":"kmj-stage-renew-"+"c"*32}):
            with self.assertRaises(m.Refused):self.verify(**kw)
    def test_changed_live_pins_rejected_even_with_valid_signature(self):
        for field in ("config_sha256","activation_receipt_sha256","staging_unit_sha256","review_evidence_sha256",
                      "replacement_ca_sha256","replacement_leaf_sha256","replacement_key_sha256",
                      "staging_backup_witness_sha256","certificate_registry_projection_sha256"):
            changed=dict(self.pins,**{field:"d"*64})
            with self.assertRaises(m.Refused):self.verify(observed_pins=changed)
    def test_historical_and_fresh_signature_tampering(self):
        with self.assertRaises((m.Refused,m.admission.Refused)):self.verify(sig=b"x"*64)
        changed=b"x"*64
        pins=dict(self.pins,historical_signature_sha256=m.sha(changed))
        raw=m.canonical(m.request(pins,attempt=self.attempt,issued=1000,expires=2000))
        with self.assertRaises((m.Refused,m.admission.Refused)):
            self.verify(raw=raw,sig=self.sign(raw),historical_sig=changed,observed_pins=pins)
    def test_scope_and_noncanonical_refused(self):
        obj=m.strict(self.raw);obj["public_cutover"]=True
        raw=m.canonical(obj)
        with self.assertRaises(m.Refused):self.verify(raw=raw,sig=self.sign(raw))
        raw=self.raw+b" "
        with self.assertRaises(m.Refused):self.verify(raw=raw,sig=self.sign(raw))
    def test_window_and_missing_pins_refused(self):
        with self.assertRaises(m.Refused):m.request(self.pins,attempt=self.attempt,issued=1000,expires=4601)
        pins=dict(self.pins);pins.pop("review_evidence_sha256")
        with self.assertRaises(m.Refused):m.request(pins,attempt=self.attempt,issued=1000,expires=2000)
if __name__=="__main__":unittest.main()
