#!/usr/bin/python3
"""Pure public mail replacement evidence gate. Never deploys, switches or deletes.

Treat every supplied observation as UNTRUSTED self-report until a separately
reviewed, SHA-pinned root verifier signs the evidence. READY_FOR_REVIEW is only
an advisory classification, NEVER deployment permission. In particular:
- Running clamscan on EICAR does not prove scanner integration with mail ingest.
- A green PR or private SMTP test does not prove real Internet send/receive.
- A zero-count Postfix queue alone does not prove recipient delivery.
- A verified database table count does not prove mailbox registry or import.
No arbitrary code, credentials, SMTP messages, DNS mutation, service stop,
auto-start or database changes are executed by this module.
"""
import ipaddress
import json
import re
import sys

DOMAIN="kmjtechno.com"
HOST="mail.kmjtechno.com"
SCHEMA="KMJ_MAIL_PUBLIC_REPLACEMENT_V4"
# Preconditions can be proven before the public listener is switched.
# Final public delivery cannot be proven until AFTER switch; requiring it
# beforehand deadlocks activation. An authorized inbound outage is supported,
# but not used as permission to discard queued mail or skip safety checks.
PRE_REQUIRED={
    "dns_host_matches_elite_ip",
    "mx_routes_to_mail_host",
    "spf_authorizes_elite_ip",
    "public_tls_hostname_chain",
    "signed_engine_identity",
    "reviewed_exact_source_and_approval",
    "candidate_isolated_db_and_account_scope",
    "candidate_registry_bootstrap_verified",
    "candidate_real_domain_private_protocols_verified",
    "candidate_durable_restart_verified",
    "historical_native_messages_preserved",
    "published_legacy_projection_reconciled",
    "unpublished_quarantine_preserved_not_exposed",
    "encrypted_original_mime_sha_preserved",
    "live_import_exact_owner_scoped_readback",
    "private_authenticated_submission_no_relay",
    "private_imap_jmap_account_isolation",
    "private_unknown_recipient_rejected",
    "private_unauthenticated_external_relay_rejected",
    "private_scanner_and_spam_policy_integration_verified",
    "pre_cutover_postfix_healthy",
    "pre_cutover_queue_drain_evidence",
    "stale_mail_and_retry_window_reconciled",
    "complete_backup_and_restore_witness",
    "exact_previous_mail_config_rollback_verified",
    "owner_release_approval_exact_artifact",
    "approved_handoff_makes_production_cert_available",
    # One application authority as well as one public SMTP listener.
    "platform_native_transport_and_mailbox_mapping_privately_qualified",
    "legacy_dispatch_workers_and_retry_records_inventoried",
    "reviewed_atomic_platform_authority_switch_and_rollback_plan",
    "legacy_history_and_quarantine_preservation_plan_verified",
}
# Only provable after the FINAL target owns public port25 and mail is
# received from outside the ELITE host, not a synthetic loopback session.
POST_REQUIRED={
    "external_smtp25_inbound_received",
    "external_smtp_outbound_received",
    "public_submission_auth_and_no_relay",
    "public_imaps_authenticated_and_isolated",
    "public_jmap_authenticated_and_isolated",
    "unknown_recipient_rejected",
    "unauthenticated_external_relay_rejected",
    "real_outbound_dkim_signature_verified",
    "real_spf_and_dmarc_alignment_verified",
    "clamav_integrated_in_actual_mail_ingest",
    "spam_and_spoof_checks_integrated",
    "oversize_and_malicious_mime_rejected_or_quarantined",
    "post_cutover_queue_reconciled",
    "post_cutover_rollback_path_still_available",
    "platform_native_engine_only_submission_and_delivery_verified",
    "platform_owner_staff_native_mailbox_mapping_verified",
    "legacy_platform_dispatch_and_smtp_brevo_fallback_fenced",
    "old_transport_no_longer_accepts_or_sends_mail",
}
# A fresh mailbox is an explicit alternative to live import, not a waived
# preservation obligation. All other pre/post and retirement gates remain.
BACKUP_ONLY_REQUIRED={
    "owner_backup_only_history_decision_exact_release",
    "all_legacy_owners_source_and_restored_backup_reconciled",
    "legacy_encrypted_offsite_backup_readback_and_restore_verified",
    "fresh_native_mailbox_baseline_verified",
    "legacy_history_excluded_from_live_import_verified",
}
BACKUP_ONLY_PRE=(PRE_REQUIRED-{"live_import_exact_owner_scoped_readback"})|BACKUP_ONLY_REQUIRED
HISTORY_MODES={"import_verified":PRE_REQUIRED,"backup_only_fresh_mailbox":BACKUP_ONLY_PRE}
REQUIRED=PRE_REQUIRED|POST_REQUIRED
RETIRE={
    "production_sustained_observation_window_complete",
    "production_real_inbound_outbound_receipts_still_valid",
    "no_missing_or_duplicated_messages_reconciliation",
    "old_queue_final_drain_confirmed",
    "rollback_artifacts_retained_offsite",
    "owner_retirement_approval_exact_release",
    "legacy_transport_autostart_and_old_dispatch_workers_disabled",
    "legacy_history_readonly_and_original_backups_preserved",
    "no_old_transport_listener_or_scheduled_retry_remaining",
    "sole_native_authority_reverified_after_legacy_disable",
}
class Refused(ValueError):
    pass
def need(ok,code):
    if not ok: raise Refused(code)
def strict(raw):
    need(type(raw) is bytes and len(raw)<=65536,"EVIDENCE_INPUT_BOUND")
    def unique(rows):
        d={}
        for k,v in rows:
            need(k not in d,"DUPLICATE_FIELD")
            d[k]=v
        return d
    try:
        return json.loads(raw,object_pairs_hook=unique,
                          parse_constant=lambda _ : (_ for _ in ()).throw(Refused("NONFINITE_NUMBER")))
    except (UnicodeError,json.JSONDecodeError):
        raise Refused("EVIDENCE_JSON") from None
def parse_report(raw):
    r=strict(raw)
    need(type(r) is dict and set(r)==
         {"schema","host","domain","public_ipv4","dns_mail_a","mx_target","mx_priority",
          "phase","handoff_mode","history_mode","incoming_outage_owner_authorized",
          "current_smtp_port25","new_candidate_state","reported_checks","retirement_checks"},
         "REPORT_FIELDS")
    need(r["schema"]==SCHEMA and r["host"]==HOST and r["domain"]==DOMAIN,
         "REPORT_IDENTITY")
    try:
        actual=ipaddress.IPv4Address(r["public_ipv4"])
        dns=ipaddress.IPv4Address(r["dns_mail_a"])
    except (ValueError,ipaddress.AddressValueError,TypeError):
        raise Refused("PUBLIC_IP_FORMAT") from None
    need(actual==dns and not actual.is_loopback and not actual.is_private
         and not actual.is_multicast and not actual.is_unspecified
         and r["mx_target"]==HOST and type(r["mx_priority"]) is int
         and r["mx_priority"]==10,"PUBLIC_MX_HOST_IDENTITY")
    need(r["phase"] in ("pre_cutover","post_cutover") and
         r["handoff_mode"] in ("planned_incoming_outage","seamless") and
         type(r["incoming_outage_owner_authorized"]) is bool,
         "FIXED_CUTOVER_PHASE")
    # The existing service cannot still own port25 AFTER the new target
    # takes over. Post-switch observation must come from actual listener
    # ownership, not a reported check string alone.
    if r["phase"]=="pre_cutover":
        need(r["current_smtp_port25"]=="postfix" and
             r["new_candidate_state"] in ("inactive","private_qualified"),
             "INCUMBENT_PRE_CUTOVER_STATE")
    else:
        need(r["current_smtp_port25"]=="kmj-frontend" and
             r["new_candidate_state"]=="public_qualified",
             "NEW_PUBLIC_LISTENER_REQUIRED")
    if r["handoff_mode"]=="planned_incoming_outage":
        need(r["incoming_outage_owner_authorized"] is True,
             "INCOMING_DOWNTIME_NOT_AUTHORIZED")
    else:
        need(r["incoming_outage_owner_authorized"] is False,
             "CONTRADICTORY_SEAMLESS_HANDOFF")
    need(type(r["history_mode"]) is str and r["history_mode"] in HISTORY_MODES,
         "HISTORY_MODE_EXACT")
    required=HISTORY_MODES[r["history_mode"]]|POST_REQUIRED
    checks=r["reported_checks"];retirement=r["retirement_checks"]
    need(type(checks) is dict and set(checks)==required and
         type(retirement) is dict and set(retirement)==RETIRE,
         "EVIDENCE_KEYS_EXACT")
    need(all(type(x) is bool for x in checks.values()) and
         all(type(x) is bool for x in retirement.values()),"EVIDENCE_BOOLEAN_ONLY")
    return r

def review_report(raw):
    p=parse_report(raw);checks=p["reported_checks"];retire=p["retirement_checks"]
    pre_missing=sorted(k for k in HISTORY_MODES[p["history_mode"]] if not checks[k])
    post_missing=sorted(k for k in POST_REQUIRED if not checks[k])
    retirement_missing=sorted(k for k in RETIRE if not retire[k])
    if p["new_candidate_state"]=="inactive":
        pre_missing=sorted(set(pre_missing)|{
            "candidate_real_domain_private_protocols_verified",
            "candidate_durable_restart_verified"})
    # An operator-signed, independently reviewed seamless handoff would need
    # evidence of continuity. Planned incoming outage does NOT require this;
    # the owner authorized temporary downtime, not mailbox data loss.
    handoff_report=("BLOCKED" if pre_missing or p["new_candidate_state"]=="inactive"
                    else "REPORTED_READY_FOR_GUARDED_HANDOFF_NOT_AUTHORIZED")
    public_report=("BLOCKED" if p["phase"]!="post_cutover" or pre_missing or post_missing
                   else "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION")
    retirement=("BLOCKED" if public_report=="BLOCKED" or retirement_missing
                else "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION")
    return {
        "schema":SCHEMA,
        "scope":"SOURCE_ONLY_UNTRUSTED_REPORT_ADVISORY",
        "phase":p["phase"],
        "handoff_mode":p["handoff_mode"],
        "history_mode":p["history_mode"],
        "host_ip_matches_dns":True,
        "private_candidate_handoff":handoff_report,
        "public_mail_handoff":public_report,
        "old_mail_retirement":retirement,
        "missing_cutover_checks":pre_missing,
        "missing_post_cutover_checks":post_missing,
        "missing_retirement_checks":retirement_missing,
        "authority_to_stop_postfix":False,
        "authority_to_stop_opendkim":False,
        "authority_to_modify_mx_or_spf":False,
        "authority_to_delete_legacy_mail_or_backups":False,
        "authority_to_import_legacy_mail":False,
        "authority_to_disable_legacy_workers":False,
        "authority_to_uninstall_legacy_packages":False,
        "authority_to_change_platform_transport":False,
        "requires_separate_owner_review_and_root_attestation":True,
    }

def main():
    need(sys.argv[1:]==["--offline-json-stdin"],"OFFLINE_ONLY")
    raw=sys.stdin.buffer.read(65537)
    doc=review_report(raw)
    print(json.dumps(doc,sort_keys=True))
if __name__=="__main__":
    try:main()
    except BaseException as e:
        why=str(e) if isinstance(e,Refused) else type(e).__name__
        if not re.fullmatch("[A-Z0-9_]{1,128}",why):why=type(e).__name__
        print("KMJ_MAIL_PUBLIC_CUTOVER=REFUSED_"+why,file=sys.stderr)
        sys.exit(2)
