"""Offline pre/post public replacement contracts, no host, DNS or mail mutations."""
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("mail_cutover",
    Path(__file__).with_name("elite-mail-public-cutover-gate.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
def report():
    return {
        "schema":c.SCHEMA,"host":"mail.kmjtechno.com","domain":"kmjtechno.com",
        "public_ipv4":"150.242.200.81","dns_mail_a":"150.242.200.81",
        "mx_target":"mail.kmjtechno.com","mx_priority":10,
        "phase":"pre_cutover","handoff_mode":"planned_incoming_outage",
        "history_mode":"import_verified",
        "incoming_outage_owner_authorized":True,
        "current_smtp_port25":"postfix","new_candidate_state":"inactive",
        "reported_checks":{k:False for k in c.REQUIRED},
        "retirement_checks":{k:False for k in c.RETIRE},
    }
def pack(r):return json.dumps(r).encode()
class PublicCutoverTests(unittest.TestCase):
    def test_observed_elite_mx_correct_but_candidate_not_ready(self):
        got=c.review_report(pack(report()))
        self.assertTrue(got["host_ip_matches_dns"])
        self.assertEqual(got["private_candidate_handoff"],"BLOCKED")
        self.assertEqual(got["public_mail_handoff"],"BLOCKED")
        self.assertEqual(got["old_mail_retirement"],"BLOCKED")
        self.assertIn("candidate_registry_bootstrap_verified",got["missing_cutover_checks"])
        self.assertIn("clamav_integrated_in_actual_mail_ingest",got["missing_post_cutover_checks"])
        self.assertFalse(got["authority_to_stop_postfix"])
        self.assertFalse(got["authority_to_delete_legacy_mail_or_backups"])
    def test_reviewed_private_candidate_can_recommend_handoff_before_external_receipts(self):
        r=report();r["new_candidate_state"]="private_qualified"
        # External SMTP proof is impossible until AFTER the actual switch.
        r["reported_checks"].update({k:True for k in c.PRE_REQUIRED})
        got=c.review_report(pack(r))
        self.assertEqual(got["private_candidate_handoff"],
                         "REPORTED_READY_FOR_GUARDED_HANDOFF_NOT_AUTHORIZED")
        self.assertEqual(got["public_mail_handoff"],"BLOCKED")
        self.assertEqual(got["old_mail_retirement"],"BLOCKED")
        self.assertFalse(got["authority_to_stop_postfix"])
    def test_unverified_fully_green_self_report_never_authorizes_mutation(self):
        r=report();r["phase"]="post_cutover"
        r["current_smtp_port25"]="kmj-frontend"
        r["new_candidate_state"]="public_qualified"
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
    def test_inactive_candidate_cannot_claim_handoff_with_fake_green_checks(self):
        r=report()
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        got=c.review_report(pack(r))
        self.assertEqual(got["private_candidate_handoff"],"BLOCKED")
        self.assertIn("candidate_durable_restart_verified",got["missing_cutover_checks"])
    def test_strict_pre_post_listener_ownership(self):
        for change in (
            {"phase":"post_cutover"},
            {"phase":"post_cutover","current_smtp_port25":"postfix","new_candidate_state":"public_qualified"},
            {"phase":"post_cutover","current_smtp_port25":"kmj-frontend","new_candidate_state":"private_qualified"},
            {"phase":"pre_cutover","current_smtp_port25":"kmj-frontend"},
            {"phase":"pre_cutover","new_candidate_state":"public_qualified"},
            {"current_smtp_port25":"none"},
            {"new_candidate_state":"live"},
            {"phase":"unknown"},
        ):
            r=report();r.update(change)
            with self.subTest(change=change),self.assertRaises(c.Refused):c.review_report(pack(r))
    def test_current_host_and_mx_require_exact_match(self):
        for key,value in (
            ("public_ipv4","103.212.136.184"),
            ("dns_mail_a","127.0.0.1"),
            ("mx_target","other.example"),
            ("mx_priority",0),
            ("mx_priority","10"),
            ("host","other.example"),
            ("domain","other.example")):
            r=report();r[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(c.Refused):
                c.review_report(pack(r))
    def test_authorized_incoming_downtime_is_not_zero_downtime_claim(self):
        r=report()
        r["handoff_mode"]="planned_incoming_outage"
        r["incoming_outage_owner_authorized"]=False
        with self.assertRaisesRegex(c.Refused,"INCOMING_DOWNTIME_NOT_AUTHORIZED"):
            c.review_report(pack(r))
        r=report()
        r["handoff_mode"]="seamless"
        with self.assertRaises(c.Refused):c.review_report(pack(r))
        r["incoming_outage_owner_authorized"]=False
        got=c.review_report(pack(r))
        self.assertEqual(got["handoff_mode"],"seamless")
        self.assertEqual(got["private_candidate_handoff"],"BLOCKED")
        # A different model may not assume owner agreed to a no-outage handoff.
        r["incoming_outage_owner_authorized"]=1
        with self.assertRaises(c.Refused):c.review_report(pack(r))
    def test_required_pre_post_migration_and_real_smtp_security_gates(self):
        for name in (
            "candidate_registry_bootstrap_verified","candidate_durable_restart_verified",
            "live_import_exact_owner_scoped_readback","historical_native_messages_preserved",
            "published_legacy_projection_reconciled",
            "unpublished_quarantine_preserved_not_exposed",
            "encrypted_original_mime_sha_preserved",
            "pre_cutover_queue_drain_evidence",
            "complete_backup_and_restore_witness",
            "private_scanner_and_spam_policy_integration_verified",
            "owner_release_approval_exact_artifact"):
            self.assertIn(name,c.PRE_REQUIRED)
        for name in (
            "external_smtp25_inbound_received","external_smtp_outbound_received",
            "public_submission_auth_and_no_relay",
            "unauthenticated_external_relay_rejected",
            "unknown_recipient_rejected",
            "real_outbound_dkim_signature_verified",
            "real_spf_and_dmarc_alignment_verified",
            "clamav_integrated_in_actual_mail_ingest",
            "spam_and_spoof_checks_integrated",
            "post_cutover_queue_reconciled",
            "post_cutover_rollback_path_still_available"):
            self.assertIn(name,c.POST_REQUIRED)
        self.assertIn("old_queue_final_drain_confirmed",c.RETIRE)
    def test_wrong_scope_duplicate_json_and_nonbool_refused(self):
        for invalid in (
            b'{"schema":1,"schema":2}',b"{}",b"[]",b'{"x":NaN}',b" "*65537):
            with self.assertRaises(c.Refused):c.review_report(invalid)
        r=report();r["reported_checks"]["not_authorized"]=True
        with self.assertRaises(c.Refused):c.review_report(pack(r))
        r=report();del r["retirement_checks"]["old_queue_final_drain_confirmed"]
        with self.assertRaises(c.Refused):c.review_report(pack(r))
        r=report();r["reported_checks"]["public_tls_hostname_chain"]=1
        with self.assertRaises(c.Refused):c.review_report(pack(r))
    def test_eicar_alone_is_not_real_mail_ingest_integration(self):
        r=report();r["phase"]="post_cutover"
        r["current_smtp_port25"]="kmj-frontend"
        r["new_candidate_state"]="public_qualified"
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["reported_checks"]["clamav_integrated_in_actual_mail_ingest"]=False
        got=c.review_report(pack(r))
        self.assertIn("clamav_integrated_in_actual_mail_ingest",
                      got["missing_post_cutover_checks"])
        self.assertEqual(got["public_mail_handoff"],"BLOCKED")
    def test_retire_requires_post_cutover_observation_separately(self):
        r=report();r["phase"]="post_cutover"
        r["current_smtp_port25"]="kmj-frontend"
        r["new_candidate_state"]="public_qualified"
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        r["retirement_checks"]["production_sustained_observation_window_complete"]=False
        r["retirement_checks"]["owner_retirement_approval_exact_release"]=False
        got=c.review_report(pack(r))
        self.assertNotEqual(got["public_mail_handoff"],"BLOCKED")
        self.assertEqual(got["old_mail_retirement"],"BLOCKED")
    def test_single_authority_application_switch_is_required_before_handoff(self):
        r=report()
        r["new_candidate_state"]="private_qualified"
        r["reported_checks"]={k:True for k in c.REQUIRED}
        for name in ("platform_native_transport_and_mailbox_mapping_privately_qualified",
                     "legacy_dispatch_workers_and_retry_records_inventoried",
                     "reviewed_atomic_platform_authority_switch_and_rollback_plan",
                     "legacy_history_and_quarantine_preservation_plan_verified"):
            current=dict(r["reported_checks"],**{name:False})
            got=c.review_report(pack(dict(r,reported_checks=current)))
            self.assertEqual(got["private_candidate_handoff"],"BLOCKED")
            self.assertIn(name,got["missing_cutover_checks"])

    def test_public_smtp_success_alone_cannot_retire_old_application_transport(self):
        r=report()
        r.update(phase="post_cutover",current_smtp_port25="kmj-frontend",
                 new_candidate_state="public_qualified")
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        for name in ("platform_native_engine_only_submission_and_delivery_verified",
                     "platform_owner_staff_native_mailbox_mapping_verified",
                     "legacy_platform_dispatch_and_smtp_brevo_fallback_fenced",
                     "old_transport_no_longer_accepts_or_sends_mail"):
            got=c.review_report(pack(dict(r,reported_checks=dict(r["reported_checks"],**{name:False}))))
            self.assertEqual(got["public_mail_handoff"],"BLOCKED")
            self.assertEqual(got["old_mail_retirement"],"BLOCKED")
            self.assertIn(name,got["missing_post_cutover_checks"])

    def test_retirement_requires_disabled_autostart_and_preserved_history(self):
        r=report()
        r.update(phase="post_cutover",current_smtp_port25="kmj-frontend",
                 new_candidate_state="public_qualified")
        r["reported_checks"]={k:True for k in c.REQUIRED}
        r["retirement_checks"]={k:True for k in c.RETIRE}
        for name in ("legacy_transport_autostart_and_old_dispatch_workers_disabled",
                     "legacy_history_readonly_and_original_backups_preserved",
                     "no_old_transport_listener_or_scheduled_retry_remaining",
                     "sole_native_authority_reverified_after_legacy_disable"):
            got=c.review_report(pack(dict(r,retirement_checks=dict(r["retirement_checks"],**{name:False}))))
            self.assertEqual(got["old_mail_retirement"],"BLOCKED")
        got=c.review_report(pack(r))
        for key in ("authority_to_disable_legacy_workers","authority_to_uninstall_legacy_packages",
                    "authority_to_change_platform_transport","authority_to_delete_legacy_mail_or_backups"):
            self.assertIs(got[key],False)

    def test_old_v2_reports_do_not_implicitly_admit_new_authority_boundary(self):
        with self.assertRaisesRegex(c.Refused,"REPORT_IDENTITY"):
            c.review_report(pack(dict(report(),schema="KMJ_MAIL_PUBLIC_REPLACEMENT_V2")))


    def backup_only(self):
        r=report()
        r.update(history_mode="backup_only_fresh_mailbox",
                 new_candidate_state="private_qualified")
        r["reported_checks"]={k:True for k in c.BACKUP_ONLY_PRE|c.POST_REQUIRED}
        return r

    def test_backup_only_requires_all_preservation_evidence_without_live_import(self):
        r=self.backup_only()
        self.assertNotIn("live_import_exact_owner_scoped_readback",r["reported_checks"])
        self.assertEqual(c.PRE_REQUIRED- c.BACKUP_ONLY_PRE,
                         {"live_import_exact_owner_scoped_readback"})
        got=c.review_report(pack(r))
        self.assertEqual(got["history_mode"],"backup_only_fresh_mailbox")
        self.assertEqual(got["private_candidate_handoff"],
                         "REPORTED_READY_FOR_GUARDED_HANDOFF_NOT_AUTHORIZED")
        self.assertFalse(got["authority_to_import_legacy_mail"])
        self.assertFalse(got["authority_to_delete_legacy_mail_or_backups"])
        for key in c.BACKUP_ONLY_PRE:
            with self.subTest(missing=key):
                checks=dict(r["reported_checks"],**{key:False})
                got=c.review_report(pack(dict(r,reported_checks=checks)))
                self.assertEqual(got["private_candidate_handoff"],"BLOCKED")
                self.assertIn(key,got["missing_cutover_checks"])

    def test_history_modes_cannot_mix_evidence_or_default(self):
        r=self.backup_only()
        for bad in (dict(r,history_mode="import_verified"),dict(r,history_mode="skip"),
                    dict(r,history_mode=True),dict(r,history_mode=[]),
                    dict(r,reported_checks=dict(r["reported_checks"],live_import_exact_owner_scoped_readback=True)),
                    {k:v for k,v in r.items() if k!="history_mode"}):
            with self.subTest(bad=bad),self.assertRaises(c.Refused):
                c.review_report(pack(bad))
        with self.assertRaisesRegex(c.Refused,"REPORT_IDENTITY"):
            c.review_report(pack(dict(report(),schema="KMJ_MAIL_PUBLIC_REPLACEMENT_V3")))

    def test_backup_only_does_not_weaken_post_cutover_or_retirement(self):
        r=self.backup_only()
        r.update(phase="post_cutover",current_smtp_port25="kmj-frontend",
                 new_candidate_state="public_qualified")
        r["retirement_checks"]={k:True for k in c.RETIRE}
        got=c.review_report(pack(r))
        self.assertEqual(got["old_mail_retirement"],
                         "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION")
        for key in c.POST_REQUIRED:
            got=c.review_report(pack(dict(r,reported_checks=dict(r["reported_checks"],**{key:False}))))
            self.assertEqual(got["old_mail_retirement"],"BLOCKED")
        for key in c.RETIRE:
            got=c.review_report(pack(dict(r,retirement_checks=dict(r["retirement_checks"],**{key:False}))))
            self.assertEqual(got["old_mail_retirement"],"BLOCKED")

if __name__=="__main__":unittest.main()
