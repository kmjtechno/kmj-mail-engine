#!/usr/bin/python3
"""Review-only renewal contract for the exact already installed private staging.

An expired original artifact manifest is historical provenance, never current
authority. A fresh independently reviewed renewal and a fresh owner signature
must bind the old bytes and current immutable runtime/configuration. This
module never edits a receipt, re-signs the artifact, starts a service or claims
qualification. The reviewed live requalification driver must separately prove
the staging database, confinement, TLS and real protocol delivery before
publishing a new one-hour receipt. No production access.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("historical_admission",HERE/"elite-staging-admission.py")
admission=importlib.util.module_from_spec(spec)
spec.loader.exec_module(admission)
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
LOCK="eb4daee49c75b7de8bd159dcc2804856e0d2d9ce9a51bf5927302a72ebcdf434"
ORIGINAL_MANIFEST="500dcb4515a33a9e4a59bfad4285a72c67e2dda850f4e523e8530035b293a297"
BINARY_BYTES=92545472
CI=47483593533
WINDOW=3600
SCHEMA="KMJ_PRIVATE_STAGING_REQUALIFICATION_REQUEST_V1"
PINS={"historical_manifest_sha256","historical_signature_sha256",
      "owner_public_key_sha256","binary_sha256","config_sha256","ca_sha256",
      "activation_receipt_sha256","steady_policy_sha256","qualification_policy_sha256",
      "recovery_policy_sha256","bootstrap_evidence_sha256","qualification_origin_sha256",
      "staging_unit_sha256","qualification_unit_sha256","preflight_sha256",
      "network_sha256","review_evidence_sha256","renewal_driver_sha256",
      "historical_leaf_sha256","historical_key_sha256",
      "replacement_ca_sha256","replacement_leaf_sha256","replacement_key_sha256",
      "staging_backup_witness_sha256","certificate_registry_projection_sha256"}
HEX=re.compile(r"[a-f0-9]{64}")
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return (json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=16384,"RENEWAL_INPUT_BOUND")
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"RENEWAL_DUPLICATE_FIELD");d[k]=v
        return d
    def invalid(_):raise Refused("RENEWAL_NONFINITE")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def historical_manifest(raw,now):
    need(type(now) is int and sha(raw)==ORIGINAL_MANIFEST,"RENEWAL_ORIGINAL_MANIFEST_PIN")
    doc=strict(raw)
    need(type(doc) is dict and type(doc.get("issued_at")) is int
         and type(doc.get("expires_at")) is int and doc["issued_at"]<=now
         and doc["issued_at"]<doc["expires_at"]<=doc["issued_at"]+86400,
         "RENEWAL_HISTORICAL_WINDOW")
    # Use old timestamp ONLY to validate the historical document shape.
    # This is not a substitute for signature verification or fresh admission.
    parsed=admission.manifest(raw,SOURCE,doc["issued_at"])
    need(parsed["binary_sha256"]==BINARY and parsed["binary_bytes"]==BINARY_BYTES
         and parsed["cargo_lock_sha256"]==LOCK and parsed["ci_run_id"]==CI,
         "RENEWAL_HISTORICAL_ARTIFACT_DRIFT")
    return {"historical_manifest_sha256":sha(raw),"historical_artifact_pins_verified":True,
            "historical_manifest_expired":now>=doc["expires_at"],
            "current_admission_verified":False,"signature_verified":False}
def verify_signature_bytes(key,raw,sig):
    # Delegate algorithm/OID and signature verification to the original
    # admission implementation, using anonymous private temporary files.
    import tempfile
    need(type(key) is bytes and 0<len(key)<=4096 and type(sig) is bytes and len(sig)==64,
         "RENEWAL_SIGNATURE_INPUT")
    with tempfile.TemporaryFile() as k,tempfile.TemporaryFile() as r,tempfile.TemporaryFile() as s:
        for f,b in ((k,key),(r,raw),(s,sig)):
            f.write(b);f.flush();f.seek(0)
        admission.verify_signature(k,r,s)
def request(pins,*,attempt,issued,expires):
    need(type(pins) is dict and set(pins)==PINS and
         all(type(v) is str and HEX.fullmatch(v) for v in pins.values()),
         "RENEWAL_EVIDENCE_PINS")
    need(pins["historical_manifest_sha256"]==ORIGINAL_MANIFEST and pins["binary_sha256"]==BINARY,
         "RENEWAL_ARTIFACT_PIN")
    need(type(attempt) is str and re.fullmatch(r"kmj-stage-renew-[a-f0-9]{32}",attempt),
         "RENEWAL_ATTEMPT")
    need(type(issued) is type(expires) is int and 0<issued<expires<=issued+WINDOW,
         "RENEWAL_REQUEST_WINDOW")
    return {"schema":SCHEMA,"scope":"PRIVATE_STAGING_REQUALIFICATION_ONLY",
            "host":"KMJ-elite","source_sha":SOURCE,"binary_bytes":BINARY_BYTES,
            "ci_run_id":CI,"attempt":attempt,"issued_at":issued,"expires_at":expires,
            "pins":dict(pins),"public_cutover":False}
def verify(raw,sig,key,*,historical_raw,historical_sig,trusted_key_sha,
           observed_pins,expected_attempt,now):
    # observed_pins must be independently collected by the pinned root driver,
    # never read from the signed request itself. Signature is necessary but
    # insufficient for physical requalification.
    need(type(trusted_key_sha) is str and HEX.fullmatch(trusted_key_sha)
         and sha(key)==trusted_key_sha==observed_pins.get("owner_public_key_sha256"),
         "RENEWAL_OWNER_KEY_PIN")
    history=historical_manifest(historical_raw,now)
    need(history["historical_manifest_sha256"]==observed_pins.get("historical_manifest_sha256")
         and sha(historical_sig)==observed_pins.get("historical_signature_sha256"),
         "RENEWAL_HISTORICAL_EVIDENCE_DRIFT")
    verify_signature_bytes(key,historical_raw,historical_sig)
    doc=strict(raw)
    need(type(doc) is dict and type(doc.get("issued_at")) is int
         and type(doc.get("expires_at")) is int and type(now) is int
         and doc["issued_at"]<=now<doc["expires_at"],"RENEWAL_EXPIRED")
    expected=request(observed_pins,attempt=expected_attempt,issued=doc["issued_at"],expires=doc["expires_at"])
    need(raw==canonical(expected),"RENEWAL_REQUEST_DRIFT")
    verify_signature_bytes(key,raw,sig)
    return {"schema":SCHEMA,"request_sha256":sha(raw),"historical_signature_verified":True,
            "fresh_owner_signature_verified":True,"source_contract_verified":True,
            "independent_live_review_verified":False,"live_requalification_verified":False,
            "current_activation_receipt_issued":False,"service_start_authorized":False,
            "host_mutation":False,"public_cutover":False,"production_ready":False}
