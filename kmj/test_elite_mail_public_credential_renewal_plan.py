"""Fail-closed offline public TLS systemd credential and renewal policy."""
import importlib.util
from pathlib import Path
import unittest

path=Path(__file__).with_name("elite-mail-public-credential-renewal-plan.py")
spec=importlib.util.spec_from_file_location("kmj_credential_renewal",path)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class CertificateRenewal(unittest.TestCase):
    def test_public_cert_not_accessed_directly_by_nonroot_daemon(self):
        d=p.plan()
        self.assertTrue(p.validate(d))
        self.assertEqual(d["service"],"kmj-mail-engine-production-candidate.service")
        refs=d["stalwart_certificate_object"]
        for x in ("certificate","privateKey"):
            self.assertEqual(refs[x]["@type"],"File")
            self.assertTrue(refs[x]["filePath"].startswith(
                "/run/credentials/kmj-mail-engine-production-candidate.service/"))
        self.assertNotIn("/etc/letsencrypt/",str(refs))
        self.assertTrue(d["nonroot_daemon_does_not_access_letsencrypt_key_source_directly"])
        self.assertFalse(d["public_cutover"])
    def test_systemd_manager_reads_only_exact_letsencrypt_paths(self):
        d=p.plan()
        self.assertEqual(d["read_only_systemd_unit_credential_directives"],[
            "LoadCredential=kmj-public-fullchain.pem:/etc/letsencrypt/live/mail.kmjtechno.com/fullchain.pem",
            "LoadCredential=kmj-public-privkey.pem:/etc/letsencrypt/live/mail.kmjtechno.com/privkey.pem"])
        self.assertNotEqual(d["current_public_le_leaf_sha256"],d["current_private_ca_leaf_sha256"])
        self.assertTrue(d["postfix_unchanged"])
        self.assertTrue(d["dns_unchanged"])
    def test_sighup_alone_does_not_refresh_systemd_credentials(self):
        d=p.plan()
        self.assertTrue(d["loadcredential_is_snapshot_at_service_start"])
        self.assertTrue(d["sighup_only_after_certbot_renewal_is_inadequate"])
        self.assertTrue(d["owner_signed_guarded_service_restart_required_for_renewal"])
        self.assertTrue(d["post_renewal_real_smtp_imap_jmap_test_required"])
    def test_duplicate_sni_certificate_prevents_public_promotion(self):
        d=p.plan()
        self.assertTrue(d["public_stalwart_sni_san_collision_must_be_resolved_before_public_traffic"])
        self.assertTrue(d["only_public_cert_matches_mail_hostname_after_native_handoff"])
        self.assertTrue(d["private_backend_trust_must_be_requalified_after_san_migration"])
        self.assertTrue(d["default_certificate_id_and_sni_no_sni_handshakes_required"])
    def test_tampering_of_credential_bindings_or_policy_denied(self):
        d=p.plan()
        with self.assertRaisesRegex(p.Refused,"CREDENTIAL_RUNTIME_BINDING"):
            p.validate(dict(d,stalwart_certificate_object={"certificate":{"@type":"Text","value":"leaked"}}))
        with self.assertRaisesRegex(p.Refused,"CREDENTIAL_SOURCE_PIN"):
            p.validate(dict(d,read_only_systemd_unit_credential_directives=[
                "LoadCredential=secret:/tmp/insecure.key"]))
        with self.assertRaisesRegex(p.Refused,"CREDENTIAL_RENEWAL_FAIL_CLOSED"):
            p.validate(dict(d,sighup_only_after_certbot_renewal_is_inadequate=False))
        with self.assertRaisesRegex(p.Refused,"PUBLIC_CHANGE_FORBIDDEN"):
            p.validate(dict(d,public_ready=True))
    def test_preview_is_pure_source(self):
        src=path.read_text()
        for bad in ("import os","import socket","subprocess","chmod(","unlink(",
                    "systemctl stop","os.replace(","base64.b64decode("):
            self.assertNotIn(bad,src)
        self.assertFalse(p.plan()["host_mutation"])
if __name__=="__main__":unittest.main()
