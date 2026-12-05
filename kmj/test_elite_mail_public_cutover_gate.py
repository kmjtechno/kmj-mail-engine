"""Offline public replacement policy tests: no sockets, credentials, DNS or services."""
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("mail_cutover",
    Path(__file__).with_name("elite-mail-public-cutover-gate.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
def report():
    return {
        "schema":c.SCHEMA,
        "host":"mail.kmjtechno.com","domain":"kmjtechno.com",
        "public_ipv4":"150.242.200.81","dns_mail_a":"150.242.200.81",
        "mx_target":"mail.kmjtechno.com","mx_priority":10,
        "current_smtp_port25":"postfix","new_candidate_state":"inactive",
        "reported_checks":{k:False for k in c.REQUIRED},
        "retirement_checks":{k:False for k in c.RETIRE},
    }
def pack(r):return json.dumps(r).encode()
class PublicCutoverTests(unittest.TestCase):
    def test_observed_elite_mx_correct_but_replacement_blocked(self):
        got=c.review_report(pack(report()))
        self.assertTrue(got["host_ip_matches_dns"])
        self.assertEqual(got["public_mail_handoff"],"BLOCKED")
        self.assertEqual(got["old_mail_retirement"],"BLOCKED")
        self.assertIn("candidate_registry_bootstrap_verified",got["missing_cutover_checks"])
        self.assertIn("clamav_integrated_in_actual_mail_ingest",got["missing_cutover_checks"])
        self.assertFalse(got["authority_to_stop_postfix"])
        self.assertFalse(got["authority_to_delete_legacy_mail_or_backups"])
    def test_unverified_self_report_does_not_grant_stop_authority(self):
        r=report()
        r["new_candidate_state"]="private_qualified"
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        got=c.review_report(pack(r))
        self.assertEqual(got["public_mail_handoff"],
                         "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION")
        self.assertEqual(got["old_mail_retirement"],
                         "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION")
        for k in ("authority_to_stop_postfix","authority_to_stop_opendkim",
                  "authority_to_modify_mx_or_spf",
                  "authority_to_delete_legacy_mail_or_backups"):
            self.assertFalse(got[k])
        self.assertTrue(got["requires_separate_owner_review_and_root_attestation"])
    def test_inactive_candidate_never_passes_even_with_fake_green_checks(self):
        r=report()
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        got=c.review_report(pack(r))
        self.assertEqual(got["public_mail_handoff"],"BLOCKED")
        self.assertIn("candidate_real_domain_private_protocols_verified",
                      got["missing_cutover_checks"])
        self.assertIn("candidate_durable_restart_verified",
                      got["missing_cutover_checks"])
    def test_current_host_and_mx_require_exact_match(self):
        for key,value in (
            ("public_ipv4","103.212.136.184"),
            ("dns_mail_a","127.0.0.1"),
            ("mx_target","other.example"),
            ("mx_priority",0),
            ("mx_priority","10"),
            ("host","other.example"),
            ("domain","other.example"),
            ("current_smtp_port25","none"),
            ("current_smtp_port25","stalwart"),
            ("new_candidate_state","live")):
            r=report();r[key]=value
            with self.subTest(key=key,value=value), self.assertRaises(c.Refused):
                c.review_report(pack(r))
    def test_required_external_delivery_security_and_history_gates_present(self):
        for name in (
            "external_smtp25_inbound_received","external_smtp_outbound_received",
            "public_submission_auth_and_no_relay",
            "unauthenticated_external_relay_rejected",
            "unknown_recipient_rejected",
            "real_outbound_dkim_signature_verified",
            "real_spf_and_dmarc_alignment_verified",
            "published_legacy_projection_reconciled",
            "unpublished_quarantine_preserved_not_exposed",
            "encrypted_original_mime_sha_preserved",
            "live_import_exact_owner_scoped_readback",
            "complete_backup_and_restore_witness",
            "clamav_integrated_in_actual_mail_ingest",
            "spam_and_spoof_checks_integrated",
            "outage_free_relay_handoff_plan_approved",
            "owner_release_approval_exact_artifact"):
            self.assertIn(name,c.REQUIRED)
        self.assertIn("old_queue_final_drain_confirmed",c.RETIRE)
    def test_wrong_scope_or_duplicate_json_refused(self):
        for invalid in (
            b'{"schema":1,"schema":2}',
            b"{}",
            b"[]",
            b'{"x":NaN}',
            b" "*65537):
            with self.assertRaises(c.Refused):c.review_report(invalid)
        r=report();r["reported_checks"]["not_authorized"]=True
        with self.assertRaises(c.Refused):c.review_report(pack(r))
        r=report();del r["retirement_checks"]["old_queue_final_drain_confirmed"]
        with self.assertRaises(c.Refused):c.review_report(pack(r))
        r=report();r["reported_checks"]["public_tls_hostname_chain"]=1
        with self.assertRaises(c.Refused):c.review_report(pack(r))
    def test_malware_test_alone_is_not_integration_proof(self):
        r=report()
        r["new_candidate_state"]="private_qualified"
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["reported_checks"]["clamav_integrated_in_actual_mail_ingest"]=False
        got=c.review_report(pack(r))
        self.assertIn("clamav_integrated_in_actual_mail_ingest",
                      got["missing_cutover_checks"])
        self.assertEqual(got["public_mail_handoff"],"BLOCKED")
    def test_retire_requires_separate_observation_and_owner_approval(self):
        r=report();r["new_candidate_state"]="private_qualified"
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        r["retirement_checks"]["production_sustained_observation_window_complete"]=False
        r["retirement_checks"]["owner_retirement_approval_exact_release"]=False
        got=c.review_report(pack(r))
        self.assertNotEqual(got["public_mail_handoff"],"BLOCKED")
        self.assertEqual(got["old_mail_retirement"],"BLOCKED")
if __name__=="__main__":unittest.main()
