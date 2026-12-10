"""Offline public TLS handoff safety tests: zero host, keys or network."""
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

p=Path(__file__).with_name("elite-mail-public-tls-handoff-gate.py")
spec=importlib.util.spec_from_file_location("kmj_public_tls_gate",p)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def fixture():
    return dict(schema=m.SCHEMA,host=m.HOST,phase="pre_cutover",
        legacy_port25_owner="postfix",public_certificate_id="le",
        default_certificate_id="le",
        certificates=[{"id":"le","leaf_sha256":"a"*64,"sans":[m.HOST],
            "publicly_trusted":True,"file_backed":True,
            "expires_utc":"2027-02-24T04:57:41Z"}],
        trusted_public_chain=True,private_backend_trusted_by_private_ca=True,
        public_sni_handshake=True,public_no_sni_handshake=True,
        public_key_matches_chain=True,cert_renewal_reloaded_and_verified=True,
        native_proxy_source_ip_verified=True,legacy_queue_history_reconciled=True,
        reviewed_rollback_verified=True,owner_signed_cutover_admission=True,
        native_public_external_inbound_outbound_verified=False)
def report(d):return m.report(json.dumps(d).encode(),now_utc=datetime(2026,12,10,tzinfo=timezone.utc))
class PublicTlsHandoff(unittest.TestCase):
    def test_private_ca_same_hostname_blocks_sni_despite_no_sni_pass(self):
        d=fixture()
        d["certificates"].append({"id":"private","leaf_sha256":"b"*64,
            "sans":[m.HOST,"127.0.0.1"],"publicly_trusted":False,
            "file_backed":False,"expires_utc":"2027-03-05T13:24:23Z"})
        out=report(d)
        self.assertIn("no_duplicate_public_hostname_san",out["pre_missing"])
        self.assertIn("sni_selects_public_leaf",out["pre_missing"])
        self.assertTrue(out["pre_checks"]["no_sni_selects_public_leaf"])
        self.assertEqual(out["conflicting_certificate_ids"],["private"])
        self.assertEqual(out["public_live_classification"],"BLOCKED")
    def test_self_report_never_authorizes_live(self):
        d=fixture();out=report(d)
        self.assertFalse(out["pre_missing"])
        self.assertFalse(out["authorizes_postfix_stop"])
        self.assertFalse(out["authorizes_native_listener_bind"])
        self.assertFalse(out["external_delivery_proven_by_this_module"])
        self.assertEqual(out["public_live_classification"],"BLOCKED")
    def test_after_cutover_requires_external_in_out(self):
        d=fixture();d["phase"]="post_cutover";d["legacy_port25_owner"]="kmj-native"
        self.assertIn("native_external_inbound_outbound_reported",report(d)["post_missing"])
        d["native_public_external_inbound_outbound_verified"]=True
        self.assertFalse(report(d)["post_missing"])
        self.assertFalse(report(d)["authorizes_owner_signing"])
    def test_wrong_default_and_wrong_trust_fail(self):
        d=fixture();d["certificates"].append({"id":"other","leaf_sha256":"b"*64,
            "sans":["other.example.test"],"publicly_trusted":False,
            "file_backed":True,"expires_utc":"2027-01-01T00:00:00Z"})
        d["default_certificate_id"]="other";d["trusted_public_chain"]=False
        out=report(d)
        self.assertIn("no_sni_selects_public_leaf",out["pre_missing"])
        self.assertIn("public_certificate_trusted_and_file_backed",out["pre_missing"])
    def test_public_leaf_expiry_is_a_required_precheck(self):
        d=fixture()
        expires=datetime(2027,2,24,4,57,41,tzinfo=timezone.utc)
        before=m.report(json.dumps(d).encode(),now_utc=expires-timedelta(seconds=1))
        self.assertTrue(before["pre_checks"]["public_leaf_not_expired"])
        for clock in (expires,expires+timedelta(seconds=1)):
            with self.subTest(clock=clock):
                after=m.report(json.dumps(d).encode(),now_utc=clock)
                self.assertIn("public_leaf_not_expired",after["pre_missing"])
                self.assertEqual(after["review_classification"],"BLOCKED")
                self.assertFalse(after["authorizes_native_listener_bind"])

    def test_impossible_cert_date_and_naive_clock_fail_closed(self):
        d=fixture()
        d["certificates"][0]["expires_utc"]="2027-02-31T04:57:41Z"
        with self.assertRaisesRegex(m.Refused,"CERTIFICATE_EXPIRY_VALUE"):
            report(d)
        d=fixture()
        with self.assertRaisesRegex(m.Refused,"EVIDENCE_CLOCK"):
            m.report(json.dumps(d).encode(),now_utc=datetime(2026,12,10))

    def test_json_duplicate_key_is_rejected(self):
        with self.assertRaises(m.Refused):m.report(b'{"schema":1,"schema":2}')
    def test_claim_of_external_delivery_before_cutover_denied(self):
        d=fixture();d["native_public_external_inbound_outbound_verified"]=True
        with self.assertRaisesRegex(m.Refused,"PRE_CUTOVER_EXTERNAL_DELIVERY_CLAIM"):
            report(d)
    def test_bounds_bad_sha_and_bad_cert_selection(self):
        with self.assertRaisesRegex(m.Refused,"INPUT_BOUND"):m.report(b"x"*32769)
        d=fixture();d["certificates"][0]["leaf_sha256"]="f"*63
        with self.assertRaisesRegex(m.Refused,"CERTIFICATE_SHA256"):report(d)
        d=fixture();d["default_certificate_id"]="absent"
        with self.assertRaisesRegex(m.Refused,"CERTIFICATE_SELECTION_ID"):report(d)
    def test_no_privileged_operations(self):
        src=p.read_text()
        for forbidden in ("subprocess","import socket","os.system(",
                          "os.unlink(","os.chmod(","eval(","exec("):
            self.assertNotIn(forbidden,src)

if __name__=="__main__":unittest.main()
