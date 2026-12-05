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
SCHEMA="KMJ_MAIL_PUBLIC_REPLACEMENT_V1"
REQUIRED={
    # Integrity and public endpoint facts.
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
    # The last-mile actual migration, not just offline tests.
    "historical_native_messages_preserved",
    "published_legacy_projection_reconciled",
    "unpublished_quarantine_preserved_not_exposed",
    "encrypted_original_mime_sha_preserved",
    "live_import_exact_owner_scoped_readback",
    # Real external and negative security checks on the FINAL public endpoint.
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
    # No downtime or destructive rollback.
    "pre_cutover_postfix_healthy",
    "pre_cutover_queue_drain_evidence",
    "stale_mail_and_retry_window_reconciled",
    "complete_backup_and_restore_witness",
    "exact_previous_mail_config_rollback_verified",
    "outage_free_relay_handoff_plan_approved",
    "owner_release_approval_exact_artifact",
}
RETIRE={
    "production_sustained_observation_window_complete",
    "production_real_inbound_outbound_receipts_still_valid",
    "no_missing_or_duplicated_messages_reconciliation",
    "old_queue_final_drain_confirmed",
    "rollback_artifacts_retained_offsite",
    "owner_retirement_approval_exact_release",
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
          "current_smtp_port25","new_candidate_state","reported_checks","retirement_checks"},
         "REPORT_FIELDS")
    need(r["schema"]==SCHEMA and r["host"]==HOST and r["domain"]==DOMAIN,
         "REPORT_IDENTITY")
    try:
        actual=ipaddress.IPv4Address(r["public_ipv4"])
        dns=ipaddress.IPv4Address(r["dns_mail_a"])
    except (ValueError,ipaddress.AddressValueError):
        raise Refused("PUBLIC_IP_FORMAT") from None
    need(actual==dns and not actual.is_loopback and not actual.is_private
         and not actual.is_multicast and not actual.is_unspecified and
         r["mx_target"]==HOST and r["mx_priority"]==10
         and type(r["mx_priority"]) is int,"PUBLIC_MX_HOST_IDENTITY")
    need(r["current_smtp_port25"]=="postfix" and
         r["new_candidate_state"] in {"inactive","private_qualified","public_qualified"},
         "ROLLBACK_INCUMBENT_STATE")
    checks=r["reported_checks"]
    retirement=r["retirement_checks"]
    need(type(checks) is dict and set(checks)==REQUIRED and
         type(retirement) is dict and set(retirement)==RETIRE,
         "EVIDENCE_KEYS_EXACT")
    need(all(type(x) is bool for x in checks.values()) and
         all(type(x) is bool for x in retirement.values()),
         "EVIDENCE_BOOLEAN_ONLY")
    return r
def review_report(raw):
    p=parse_report(raw)
    checks=p["reported_checks"];retire=p["retirement_checks"]
    missing=sorted(k for k in REQUIRED if checks[k] is not True)
    after=sorted(k for k in RETIRE if retire[k] is not True)
    # It is impossible to certify public service while the actual new
    # candidate is inactive. Synthetic booleans must not override this.
    if p["new_candidate_state"]=="inactive":
        missing=sorted(set(missing)|{"candidate_real_domain_private_protocols_verified",
                                     "candidate_durable_restart_verified"})
    # Retiring old mail is a distinct, later owner action. Never use an
    # incomplete readiness report as an automatic stop or drop permission.
    advisory="BLOCKED" if missing else "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION"
    retirement="BLOCKED" if missing or after else "REPORTED_COMPLETE_REQUIRES_INDEPENDENT_ATTESTATION"
    return {
        "schema":SCHEMA,
        "scope":"SOURCE_ONLY_UNTRUSTED_REPORT_ADVISORY",
        "host_ip_matches_dns":True,
        "public_mail_handoff":advisory,
        "old_mail_retirement":retirement,
        "missing_cutover_checks":missing,
        "missing_retirement_checks":after,
        "authority_to_stop_postfix":False,
        "authority_to_stop_opendkim":False,
        "authority_to_modify_mx_or_spf":False,
        "authority_to_delete_legacy_mail_or_backups":False,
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
