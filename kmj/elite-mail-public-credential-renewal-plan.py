#!/usr/bin/python3
"""Source-only native public TLS credential/renewal handoff. No host mutation.

Do not directly point the nonroot native daemon at root-only Let's Encrypt
private key files. Systemd's *privileged service manager* reads those files
and makes unit-scoped read-only copies through LoadCredential at service start.

Important: systemd copies credentials at service START. An in-process SIGHUP
alone CANNOT see renewed Let's Encrypt files through the copied path.
An exact-reviewed, signed service restart, source/key verification, no-SNI
and SNI post-restart handshakes and rollback are mandatory for renewal.

The existing private 127.0.0.1:38443 certificate covers mail.kmjtechno.com.
Before adding public listeners, the private certificate must no longer
compete for that SAN. This proposal does not alter it or delete a cert.
"""
import json
import re
import sys

HOST="mail.kmjtechno.com"
UNIT="kmj-mail-engine-production-candidate.service"
LIVE_DIR="/etc/letsencrypt/live/"+HOST
CREDENTIALS_DIR="/run/credentials/"+UNIT
CRED_CHAIN="kmj-public-fullchain.pem"
CRED_KEY="kmj-public-privkey.pem"
BASELINE_LE_SHA256="ba79b9022978bff73631bcd9586c768ec008811ddf9784a510560b230fc11e7d"
BASELINE_PRIVATE_SHA256="286b125a88e17159c853ccebaad36ae2d4bbfe4b9e8ad3f08be9fd91d48c2a1a"
class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def plan():
    need(re.fullmatch("[a-f0-9]{64}",BASELINE_LE_SHA256) is not None and
         re.fullmatch("[a-f0-9]{64}",BASELINE_PRIVATE_SHA256) is not None and
         BASELINE_LE_SHA256!=BASELINE_PRIVATE_SHA256,"CERTIFICATE_BASELINE")
    lines=[
        "LoadCredential="+CRED_CHAIN+":"+LIVE_DIR+"/fullchain.pem",
        "LoadCredential="+CRED_KEY+":"+LIVE_DIR+"/privkey.pem",
    ]
    cert={
      "certificate":{"@type":"File","filePath":CREDENTIALS_DIR+"/"+CRED_CHAIN},
      "privateKey":{"@type":"File","filePath":CREDENTIALS_DIR+"/"+CRED_KEY},
    }
    out={
        "scope":"OFFLINE_OWNER_SIGNED_CERTIFICATE_RENEWAL_DESIGN_ONLY",
        "service":UNIT,"domain":HOST,
        "letsencrypt_cert_source":LIVE_DIR+"/fullchain.pem",
        "letsencrypt_key_source":LIVE_DIR+"/privkey.pem",
        "read_only_systemd_unit_credential_directives":lines,
        "stalwart_certificate_object":cert,
        "current_public_le_leaf_sha256":BASELINE_LE_SHA256,
        "current_private_ca_leaf_sha256":BASELINE_PRIVATE_SHA256,
        "source_is_certbot_managed_and_private_key_never_logged":True,
        "unit_credential_path_is_service_scoped_not_public":True,
        "nonroot_daemon_does_not_access_letsencrypt_key_source_directly":True,
        "loadcredential_is_snapshot_at_service_start":True,
        "sighup_only_after_certbot_renewal_is_inadequate":True,
        "owner_signed_guarded_service_restart_required_for_renewal":True,
        "live_certificate_chain_and_key_match_must_be_reverified_before_restart":True,
        "public_stalwart_sni_san_collision_must_be_resolved_before_public_traffic":True,
        "only_public_cert_matches_mail_hostname_after_native_handoff":True,
        "private_backend_trust_must_be_requalified_after_san_migration":True,
        "default_certificate_id_and_sni_no_sni_handshakes_required":True,
        "acme_expiry_and_renewal_recovery_rollback_required":True,
        "post_renewal_real_smtp_imap_jmap_test_required":True,
        "immutable_owner_signed_release_and_independent_review_required":True,
        "postfix_unchanged":True,"dns_unchanged":True,
        "host_mutation":False,"public_cutover":False,"public_ready":False,
    }
    validate(out)
    return out
def validate(d):
    need(type(d) is dict and d["service"]==UNIT and d["domain"]==HOST,
         "CREDENTIAL_SCOPE")
    need(d["read_only_systemd_unit_credential_directives"]==[
         "LoadCredential="+CRED_CHAIN+":"+LIVE_DIR+"/fullchain.pem",
         "LoadCredential="+CRED_KEY+":"+LIVE_DIR+"/privkey.pem"],
         "CREDENTIAL_SOURCE_PIN")
    need(d["stalwart_certificate_object"]=={
        "certificate":{"@type":"File","filePath":CREDENTIALS_DIR+"/"+CRED_CHAIN},
        "privateKey":{"@type":"File","filePath":CREDENTIALS_DIR+"/"+CRED_KEY}},
         "CREDENTIAL_RUNTIME_BINDING")
    mandatory=(
      "source_is_certbot_managed_and_private_key_never_logged",
      "unit_credential_path_is_service_scoped_not_public",
      "nonroot_daemon_does_not_access_letsencrypt_key_source_directly",
      "loadcredential_is_snapshot_at_service_start",
      "sighup_only_after_certbot_renewal_is_inadequate",
      "owner_signed_guarded_service_restart_required_for_renewal",
      "live_certificate_chain_and_key_match_must_be_reverified_before_restart",
      "public_stalwart_sni_san_collision_must_be_resolved_before_public_traffic",
      "only_public_cert_matches_mail_hostname_after_native_handoff",
      "private_backend_trust_must_be_requalified_after_san_migration",
      "default_certificate_id_and_sni_no_sni_handshakes_required",
      "acme_expiry_and_renewal_recovery_rollback_required",
      "post_renewal_real_smtp_imap_jmap_test_required",
      "immutable_owner_signed_release_and_independent_review_required",
      "postfix_unchanged","dns_unchanged")
    need(all(d.get(k) is True for k in mandatory),"CREDENTIAL_RENEWAL_FAIL_CLOSED")
    need(d.get("host_mutation") is False and d.get("public_cutover") is False and
         d.get("public_ready") is False,"PUBLIC_CHANGE_FORBIDDEN")
    return True
def main(argv):
    need(argv==["--offline-preview"],"CREDENTIAL_PREVIEW_ONLY")
    print(json.dumps(plan(),sort_keys=True))
if __name__=="__main__":
    try:main(sys.argv[1:])
    except BaseException as e:
        code=str(e) if isinstance(e,Refused) else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",code):code=type(e).__name__.upper()
        print("KMJ_PUBLIC_CREDENTIAL_HANDOFF=BLOCKED_"+code,file=sys.stderr)
        raise SystemExit(2)
