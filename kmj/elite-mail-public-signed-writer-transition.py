#!/usr/bin/python3
"""Source-only deterministic signed egress transition contract.

Does not install nftables, acquire a physical writer lease, or authorize
registry writes. A reviewed Elite root driver must independently pin the
owner key and modules, reserve the mark, prove the live predecessor, and
attest kernel readback, negative probes and the actual recovery peer.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re

def load_local(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

pre = load_local("elite-mail-public-writer-preflight")
journal = load_local("elite-mail-public-writer-journal")
SCHEMA = "KMJ_SIGNED_WRITER_EGRESS_TRANSITION_V1"
SCOPE = "OWNER_NATIVE_PUBLIC_REGISTRY_MAINTENANCE_PLAN_ONLY"
HEX = re.compile(r"[a-f0-9]{64}")
MAX_WINDOW = 1800

class Refused(ValueError):
    pass

def need(ok, reason):
    if not ok:
        raise Refused(reason)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def plans(historical, predecessor_sha, uid):
    """Produce exact candidate and inverse; never execute either."""
    need(type(historical) is bytes and historical.endswith(b"\n") and
         b"\r" not in historical and b"\x00" not in historical,
         "TRANSITION_PREDECESSOR_FORMAT")
    pre.egress_compatibility(historical, predecessor_sha, uid)
    lines = historical.splitlines(keepends=True)
    need(len(lines) == 9 and all(line.endswith(b"\n") for line in lines),
         "TRANSITION_PREDECESSOR_FORMAT")
    prefix = b"add rule inet kmj_mail_public_egress candidate_output "
    rule = prefix + pre.recovery_egress_reply_plan(uid)
    # Only one extra rule, before the native UID terminal drop.
    candidate = b"".join(lines[:-1]) + rule + lines[-1]
    need(candidate.count(rule) == 1 and
         candidate.replace(rule, b"", 1) == historical,
         "TRANSITION_NONINVERTIBLE")
    delete = b"delete table inet kmj_mail_public_egress\n"
    return {"historical": historical, "candidate": candidate,
            "apply_batch": delete + candidate, "rollback_batch": delete + historical}

def manifest_for(p, *, uid, owner_key_sha, evidence, attempt, issued, expires):
    required = {"driver_sha256", "historical_grant_sha256",
                "backup_witness_sha256", "mark_inventory_sha256",
                "live_predecessor_sha256", "maintenance_plan_sha256"}
    need(type(evidence) is dict and set(evidence) == required and
         all(type(v) is str and HEX.fullmatch(v) for v in evidence.values()),
         "TRANSITION_EVIDENCE_PINS")
    need(type(owner_key_sha) is str and HEX.fullmatch(owner_key_sha) and
         type(attempt) is str and re.fullmatch(r"kmj-mail-public-writer\.[A-Za-z0-9]{8,32}", attempt),
         "TRANSITION_IDENTITY")
    need(type(issued) is type(expires) is int and 0 < issued < expires <= issued + MAX_WINDOW,
         "TRANSITION_WINDOW")
    return {"schema": SCHEMA, "scope": SCOPE, "host": "KMJ-elite",
            "source_sha": pre.SOURCE, "attempt": attempt,
            "native_uid": uid, "conntrack_mark": pre.WRITER_CONNTRACK_MARK,
            "owner_public_key_sha256": owner_key_sha, "issued_at": issued,
            "expires_at": expires, "evidence": dict(evidence),
            "historical_sha256": digest(p["historical"]),
            "candidate_sha256": digest(p["candidate"]),
            "apply_batch_sha256": digest(p["apply_batch"]),
            "rollback_batch_sha256": digest(p["rollback_batch"]),
            "public_cutover": False}

def verify_signed_plan(raw, sig, owner_key, *, trusted_owner_key_sha,
                       historical, predecessor_sha, uid, expected_evidence,
                       expected_attempt, now):
    """Verify the exact source plan only; trust anchor must be separately pinned.

    Evidence digests bind bytes; they do not prove their truth or freshness.
    No returned value is a live execution authorization.
    """
    need(type(owner_key) is bytes and type(sig) is bytes and
         type(trusted_owner_key_sha) is str and
         HEX.fullmatch(trusted_owner_key_sha) and
         digest(owner_key) == trusted_owner_key_sha, "TRANSITION_OWNER_KEY")
    doc = journal.strict(raw)
    need(type(doc) is dict and type(doc.get("issued_at")) is int and
         type(doc.get("expires_at")) is int and type(now) is int and
         doc["issued_at"] <= now < doc["expires_at"], "TRANSITION_EXPIRED")
    p = plans(historical, predecessor_sha, uid)
    expected = manifest_for(p, uid=uid, owner_key_sha=trusted_owner_key_sha,
                            evidence=expected_evidence, attempt=expected_attempt,
                            issued=doc["issued_at"], expires=doc["expires_at"])
    # Comparing canonical bytes rejects extra fields, non-canonical JSON and
    # bool/int aliases even when Python considers them numerically equal.
    need(raw == journal.canonical(expected), "TRANSITION_MANIFEST_DRIFT")
    journal.signature(owner_key, raw, sig)
    return {"schema": SCHEMA, "manifest_sha256": digest(raw),
            "candidate_sha256": expected["candidate_sha256"],
            "rollback_batch_sha256": expected["rollback_batch_sha256"],
            "signature_verified": True, "source_plan_verified": True,
            "live_predecessor_verified": False, "mark_exclusivity_verified": False,
            "physical_writer_exclusion_verified": False,
            "registry_write_authorized": False, "host_mutation": False,
            "public_cutover": False, "production_ready": False}
