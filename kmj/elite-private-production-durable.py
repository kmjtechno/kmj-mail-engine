"""Pure admission core for durable private candidate startup.

No host installer, systemd command, filesystem mutation of installed policy,
network, owner-private-key access, or public cutover is implemented here.
A future independently reviewed root guard must compute the observed pins
from fixed trusted paths and use verify_signed_start_policy, never accept
expected pins from an unsigned caller-supplied document.
"""
import hashlib
import json
import re
import tempfile

SCOPE="ELITE_PRIVATE_REAL_DOMAIN_DURABLE_START_ONLY"
PRIVATE_POLICY_SCOPE="REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_ONLY"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
MAX_WINDOW=90*86400
START_WINDOW=3600
HASH_PINS=frozenset((
    "profile_sha256","config_sha256","accounts_sha256",
    "bootstrap_evidence_sha256","qualification_evidence_sha256",
    "original_policy_sha256","base_unit_sha256","startup_dropin_sha256",
    "guard_sha256","restore_witness_sha256","owner_public_key_sha256",
))
FIXED={
    "schema":1,"scope":SCOPE,"host":"KMJ-elite","source_sha":SOURCE,
    "binary_sha256":BINARY,"database":"kmj_mail_engine_production",
    "pgport":55433,"loopback_ports":[3527,3993,38443],
}

class Refused(ValueError):pass

def need(ok,code):
    if not ok:raise Refused(code)

def strict(raw,maximum=8192):
    need(type(raw) is bytes and 0<len(raw)<=maximum,"DURABLE_GRANT_SIZE")
    def unique(pairs):
        result={}
        for key,value in pairs:
            need(key not in result,"DURABLE_GRANT_DUPLICATE")
            result[key]=value
        return result
    try:
        return json.loads(raw,object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(Refused("DURABLE_GRANT_NONFINITE")))
    except (UnicodeError,json.JSONDecodeError,RecursionError):
        raise Refused("DURABLE_GRANT_JSON") from None

def same(value,other):
    if type(value) is not type(other):return False
    if type(value) is list:
        return len(value)==len(other) and all(same(a,b) for a,b in zip(value,other))
    return value==other

def original_evidence_pins(profile,config,accounts,bootstrap,qualification,
                           original_policy,now):
    """Validate the actual PR33/40 private qualification evidence chain.

    original_policy must be the preserved original bytes, not the mutable
    steady-policy.json regenerated on each authorized start. Historical
    timestamps demonstrate what was qualified; they grant no current start.
    The caller must read fixed trusted files and independently verify the
    installed profile, original owner trust and restore witness.
    """
    need(type(now) is int and now>0,"DURABLE_EVIDENCE_CLOCK")
    inputs=(("profile_sha256",profile,262144),("config_sha256",config,8192),
            ("accounts_sha256",accounts,16384),("bootstrap_evidence_sha256",bootstrap,32768),
            ("qualification_evidence_sha256",qualification,32768),
            ("original_policy_sha256",original_policy,16384))
    for name,raw,limit in inputs:
        need(type(raw) is bytes and 0<len(raw)<=limit,"DURABLE_EVIDENCE_BOUND")
    pins={name:hashlib.sha256(raw).hexdigest() for name,raw,_ in inputs}
    b=strict(bootstrap,32768)
    q=strict(qualification,32768)
    p=strict(original_policy,16384)
    need(type(b) is dict and type(q) is dict and type(p) is dict,
         "DURABLE_ORIGINAL_EVIDENCE_SCHEMA")
    need(b.get("scope")=="ACTUAL_PRIVATE_REAL_DOMAIN_REGISTRY" and
         b.get("source_sha")==SOURCE and
         b.get("config_sha256")==pins["config_sha256"] and
         b.get("accounts_sha256")==pins["accounts_sha256"] and
         b.get("registry_readback_verified") is True and
         b.get("recovery_stopped") is True,
         "DURABLE_ORIGINAL_BOOTSTRAP")
    review=b.get("review")
    need(type(review) is dict and review.get("pr")==33 and
         review.get("head")=="b57bcba74a111209a31f680d27bc88d859d5370a" and
         review.get("reviewer")=="nskmedia" and
         type(review.get("review_id")) is int and review["review_id"]>0 and
         q.get("review")==review,"DURABLE_ORIGINAL_REVIEW_BINDING")
    expected={"scope":PRIVATE_POLICY_SCOPE,"source_sha":SOURCE,"binary_sha256":BINARY,
              "profile_sha256":pins["profile_sha256"],"config_sha256":pins["config_sha256"],
              "bootstrap_evidence_sha256":pins["bootstrap_evidence_sha256"]}
    need(set(p)==set(expected)|{"issued_at","expires_at"} and
         all(same(p[k],v) for k,v in expected.items()),
         "DURABLE_ORIGINAL_POLICY")
    need(q.get("scope")=="ACTUAL_PRIVATE_REAL_DOMAIN_CANDIDATE_PROTOCOLS" and
         q.get("source_sha")==SOURCE and
         q.get("bootstrap_evidence_sha256")==pins["bootstrap_evidence_sha256"] and
         q.get("policy_sha256")==pins["original_policy_sha256"] and
         all(q.get(k) is True for k in (
             "actual_smtp_imap_jmap","cross_account_isolation",
             "unauthenticated_and_authenticated_external_relay_denied",
             "real_info_mailbox_empty","private_service_active")) and
         q.get("automatic_start_enabled") is False and q.get("production_cutover") is False,
         "DURABLE_ORIGINAL_QUALIFICATION")
    bi,pi,pe,qi=b.get("issued_at"),p.get("issued_at"),p.get("expires_at"),q.get("issued_at")
    need(all(type(v) is int for v in (bi,pi,pe,qi)) and
         0<bi<=pi<=qi<pe<=pi+START_WINDOW and qi<=now,
         "DURABLE_ORIGINAL_EVIDENCE_TIME")
    return pins

def start_policy(raw,expected,now):
    """Pure shape/identity/time validation; not signature verification.

    Only the trusted signed entry point below may authorize a real startup.
    The original one-hour policy schema and TTL are retained, not bypassed.
    """
    need(type(expected) is dict and set(expected)==set(FIXED)|HASH_PINS,
         "DURABLE_OBSERVED_FIELDS")
    need(all(same(expected[k],v) for k,v in FIXED.items()),
         "DURABLE_FIXED_SCOPE")
    need(all(type(expected[k]) is str and re.fullmatch("[a-f0-9]{64}",expected[k])
             for k in HASH_PINS),"DURABLE_OBSERVED_PINS")
    doc=strict(raw)
    need(type(doc) is dict and set(doc)==set(expected)|{"issued_at","not_after"},
         "DURABLE_GRANT_FIELDS")
    need(all(same(doc[k],v) for k,v in expected.items()),"DURABLE_IDENTITY_DRIFT")
    issued,until=doc["issued_at"],doc["not_after"]
    need(type(now) is int and type(issued) is int and type(until) is int and
         0<=issued<=now and now+START_WINDOW<=until<=issued+MAX_WINDOW,
         "DURABLE_GRANT_WINDOW")
    return {"scope":PRIVATE_POLICY_SCOPE,"source_sha":SOURCE,"binary_sha256":BINARY,
            "profile_sha256":doc["profile_sha256"],"config_sha256":doc["config_sha256"],
            "bootstrap_evidence_sha256":doc["bootstrap_evidence_sha256"],
            "issued_at":now,"expires_at":now+START_WINDOW}

def verify_signed_start_policy(admission,key,raw,signature,expected,now):
    """Verify the exact bytes with the independently pinned Ed25519 verifier.

    The caller must open root-owned trusted files and supply observed pins,
    including the existing owner public key hash. Snapshot bytes into
    anonymous files to avoid validating one grant and verifying another.
    No private signing key is read or needed at startup.
    """
    key_bytes=key.read(4097)
    grant_bytes=raw.read(8193)
    sig_bytes=signature.read(65)
    need(type(key_bytes) is bytes and 0<len(key_bytes)<=4096 and
         type(sig_bytes) is bytes and len(sig_bytes)==64,"DURABLE_SIGNATURE_INPUT")
    policy=start_policy(grant_bytes,expected,now)
    need(hashlib.sha256(key_bytes).hexdigest()==expected["owner_public_key_sha256"],
         "DURABLE_OWNER_KEY_DRIFT")
    with tempfile.TemporaryFile() as pk, tempfile.TemporaryFile() as doc, tempfile.TemporaryFile() as sig:
        for stream,data in ((pk,key_bytes),(doc,grant_bytes),(sig,sig_bytes)):
            stream.write(data);stream.flush();stream.seek(0)
        admission.verify_signature(pk,doc,sig)
    return policy
