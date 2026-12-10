#!/usr/bin/python3
"""Offline public TLS evidence gate: self-reports NEVER authorize deployment."""
from datetime import datetime, timezone
import json
import re
import sys

HOST="mail.kmjtechno.com"
SCHEMA="KMJ_PUBLIC_TLS_HANDOFF_EVIDENCE_V1"
HEX=re.compile("[a-f0-9]{64}")
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"DUPLICATE_KEY")
        out[k]=v
    return out
def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=32768,"INPUT_BOUND")
    try:return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(Refused("NONFINITE")))
    except (UnicodeError,json.JSONDecodeError,RecursionError):
        raise Refused("JSON_INVALID") from None
def matches(names):
    for name in names:
        if name==HOST:return True
        if name.startswith("*."):
            suffix=name[2:]
            if HOST.endswith("."+suffix) and HOST.count(".")==suffix.count(".")+1:return True
    return False
def report(raw, *, now_utc=None):
    # This is advisory self-reported evidence only, but never classify an
    # expired public leaf as complete. Use an aware UTC time for deterministic
    # offline tests and the actual UTC clock for the command-line entrypoint.
    now=datetime.now(timezone.utc) if now_utc is None else now_utc
    need(type(now) is datetime and now.tzinfo is not None,"EVIDENCE_CLOCK")
    now=now.astimezone(timezone.utc)
    d=strict(raw)
    fields={"schema","host","phase","legacy_port25_owner","public_certificate_id",
        "default_certificate_id","certificates","trusted_public_chain",
        "private_backend_trusted_by_private_ca","public_sni_handshake",
        "public_no_sni_handshake","public_key_matches_chain",
        "cert_renewal_reloaded_and_verified","native_proxy_source_ip_verified",
        "legacy_queue_history_reconciled","reviewed_rollback_verified",
        "owner_signed_cutover_admission","native_public_external_inbound_outbound_verified"}
    need(type(d) is dict and set(d)==fields,"EVIDENCE_FIELDS")
    need(d["schema"]==SCHEMA and d["host"]==HOST,"EVIDENCE_SCOPE")
    need(d["phase"] in ("pre_cutover","post_cutover"),"EVIDENCE_PHASE")
    need(d["legacy_port25_owner"] in ("postfix","kmj-native"),"EVIDENCE_PORT_OWNER")
    need((d["phase"]=="pre_cutover")==(d["legacy_port25_owner"]=="postfix"),
         "PORT_OWNER_PHASE_DRIFT")
    flags=fields-{"schema","host","phase","legacy_port25_owner",
                  "public_certificate_id","default_certificate_id","certificates"}
    need(all(type(d[k]) is bool for k in flags),"EVIDENCE_BOOLEAN")
    need(d["phase"]!="pre_cutover" or not d["native_public_external_inbound_outbound_verified"],
         "PRE_CUTOVER_EXTERNAL_DELIVERY_CLAIM")
    certs=d["certificates"]
    need(type(certs) is list and 1<=len(certs)<=16,"CERTIFICATE_SET")
    ids=set();matched=[];expiry_by_id={}
    for c in certs:
        need(type(c) is dict and set(c)==
            {"id","leaf_sha256","sans","publicly_trusted","file_backed","expires_utc"},
            "CERTIFICATE_FIELDS")
        need(type(c["id"]) is str and re.fullmatch("[A-Za-z0-9_-]{1,96}",c["id"])
             and c["id"] not in ids,"CERTIFICATE_ID")
        ids.add(c["id"])
        need(type(c["leaf_sha256"]) is str and HEX.fullmatch(c["leaf_sha256"]),
             "CERTIFICATE_SHA256")
        need(type(c["sans"]) is list and 1<=len(c["sans"])<=32 and
             all(type(x) is str and re.fullmatch("[a-z0-9*.-]{1,253}",x)
                 for x in c["sans"]),"CERTIFICATE_SAN")
        need(type(c["publicly_trusted"]) is bool and type(c["file_backed"]) is bool,
             "CERTIFICATE_TRUST_FIELDS")
        need(type(c["expires_utc"]) is str and re.fullmatch(
             "20[2-9][0-9]-(?:0[1-9]|1[012])-(?:0[1-9]|[12][0-9]|3[01])T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]Z",
             c["expires_utc"]),"CERTIFICATE_EXPIRY_FORMAT")
        try:
            expiry_by_id[c["id"]]=datetime.strptime(
                c["expires_utc"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            raise Refused("CERTIFICATE_EXPIRY_VALUE") from None
        if matches(c["sans"]):matched.append(c)
    pid,default=d["public_certificate_id"],d["default_certificate_id"]
    need(type(pid) is str and pid in ids and type(default) is str and default in ids,
         "CERTIFICATE_SELECTION_ID")
    public=next(c for c in certs if c["id"]==pid)
    overlap=sorted(c["id"] for c in matched if c["id"]!=pid)
    # Stalwart may prefer latest-expiring SAN match to default for SNI:
    # same-hostname private CA => public TLS unsafe regardless of no-SNI.
    pre={
        "public_certificate_trusted_and_file_backed":bool(
            public["publicly_trusted"] and public["file_backed"] and
            matches(public["sans"]) and d["trusted_public_chain"]),
        "public_leaf_not_expired":expiry_by_id[pid]>now,
        "private_backend_trust_independent":d["private_backend_trusted_by_private_ca"],
        "no_duplicate_public_hostname_san":not overlap,
        "no_sni_selects_public_leaf":default==pid and d["public_no_sni_handshake"],
        "sni_selects_public_leaf":not overlap and d["public_sni_handshake"],
        "public_key_matches_chain":d["public_key_matches_chain"],
        "certificate_renewal_reloaded_and_verified":d["cert_renewal_reloaded_and_verified"],
        "native_proxy_source_ip_verified":d["native_proxy_source_ip_verified"],
        "legacy_queue_history_reconciled":d["legacy_queue_history_reconciled"],
        "reviewed_rollback_verified":d["reviewed_rollback_verified"],
        "owner_signed_cutover_admission_reported":d["owner_signed_cutover_admission"]}
    post={"native_external_inbound_outbound_reported":
          d["native_public_external_inbound_outbound_verified"]}
    return {
        "scope":"OFFLINE_SELF_REPORTED_NOT_DEPLOYMENT_AUTHORITY",
        "phase":d["phase"],"host":HOST,"pre_checks":pre,
        "pre_missing":sorted(k for k,v in pre.items() if not v),
        "post_missing":sorted(k for k,v in post.items() if not v),
        "conflicting_certificate_ids":overlap,
        "review_classification":("REPORTED_PRECHECKS_COMPLETE_NEEDS_INDEPENDENT_ROOT_ATTESTATION"
            if all(pre.values()) else "BLOCKED"),
        "public_live_classification":("REPORTED_POSTCHECKS_COMPLETE_NEEDS_INDEPENDENT_ROOT_ATTESTATION"
            if d["phase"]=="post_cutover" and all(pre.values()) and all(post.values())
            else "BLOCKED"),
        "authorizes_postfix_stop":False,"authorizes_native_listener_bind":False,
        "authorizes_owner_signing":False,"host_mutation":False,
        "cert_private_key_read":False,"external_delivery_proven_by_this_module":False}
def main(args):
    need(args==["--offline-json-stdin"],"OFFLINE_ONLY")
    print(json.dumps(report(sys.stdin.buffer.read(32769)),sort_keys=True))
if __name__=="__main__":
    try:main(sys.argv[1:])
    except BaseException as e:
        why=str(e) if isinstance(e,Refused) else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,80}",why):why=type(e).__name__.upper()
        print("KMJ_PUBLIC_TLS_HANDOFF=BLOCKED_"+why,file=sys.stderr)
        sys.exit(2)
