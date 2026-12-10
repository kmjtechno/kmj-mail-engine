#!/usr/bin/python3
"""Source-only preview of reviewed in-place KMJ public TLS certificate handoff.

This module never opens a certificate, private key, socket or privileged
process and never deploys or modifies Postfix, Stalwart, DNS or systemd.
Public mail requires a distinct owner-signed release and host readback.
"""
import json
import re
import sys

HOST="mail.kmjtechno.com"
PUBLIC_FINGERPRINT="ba79b9022978bff73631bcd9586c768ec008811ddf9784a510560b230fc11e7d"
PRIVATE_FINGERPRINT="286b125a88e17159c853ccebaad36ae2d4bbfe4b9e8ad3f08be9fd91d48c2a1a"
CREDENTIALS="/run/credentials/kmj-mail-engine-production-candidate.service/"
PRIVATE_CA="/etc/kmj-mail-engine/production-candidate/tls/ca.pem"

class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def plan():
    need(len(PUBLIC_FINGERPRINT)==len(PRIVATE_FINGERPRINT)==64 and
         all(re.fullmatch("[a-f0-9]{64}",s) for s in
             (PUBLIC_FINGERPRINT,PRIVATE_FINGERPRINT)) and
         PUBLIC_FINGERPRINT!=PRIVATE_FINGERPRINT,"CERT_FINGERPRINT_SCOPE")
    cert={
        "certificate":{"@type":"File","filePath":CREDENTIALS+"kmj-public-fullchain.pem"},
        "privateKey":{"@type":"File","filePath":CREDENTIALS+"kmj-public-privkey.pem"},
    }
    return {
        "scope":"SOURCE_ONLY_PUBLIC_CERT_OWNER_SIGNED_HANDOFF_REQUIRED",
        "hostname":HOST,
        "observed_public_letsencrypt_leaf_sha256":PUBLIC_FINGERPRINT,
        "observed_private_candidate_leaf_sha256":PRIVATE_FINGERPRINT,
        "private_backend_ca":PRIVATE_CA,
        "private_backend_ca_remains_separate":True,
        "proposed_stalwart_certificate_object":cert,
        "certificate_update_mode":"EXISTING_DEFAULT_CERTIFICATE_IN_PLACE_ONLY",
        "creating_duplicate_san_certificate_forbidden":True,
        "systemd_credential_filenames_exact_reviewed_transaction":True,
        "default_certificate_selection_field":"SystemSettings.defaultCertificateId",
        "default_certificate_id_must_match_existing_cert":True,
        "sni_exact_name_must_select_public_leaf":True,
        "no_sni_must_select_public_leaf":True,
        "existing_private_leaf_cannot_override_public_sni":True,
        "certificate_and_private_key_must_match_locally":True,
        "public_le_certificate_renewal_must_refresh_files_and_reload":True,
        "verify_nonroot_service_can_read_file_backed_keys_without_world_access":True,
        "verify_stalwart_landlock_file_read_scope":True,
        "existing_postfix_and_opendkim_preserved_until_signed_switch":True,
        "signed_owner_cutover_and_tested_rollback_required":True,
        "real_external_inbound_outbound_and_dkim_spf_dmarc_required":True,
        "host_mutation":False,
        "public_cutover":False,
        "ready_for_live":False,
    }
def main(argv):
    need(argv==["--offline-preview"],"CERT_HANDOFF_PREVIEW_ONLY")
    print(json.dumps(plan(),sort_keys=True))
if __name__=="__main__":
    try:main(sys.argv[1:])
    except BaseException as e:
        reason=str(e) if isinstance(e,Refused) else type(e).__name__.upper()
        print("KMJ_PUBLIC_CERT_HANDOFF=BLOCKED_"+reason,file=sys.stderr)
        raise SystemExit(2)
