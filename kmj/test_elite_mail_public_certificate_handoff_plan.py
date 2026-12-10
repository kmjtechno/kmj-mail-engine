"""Offline tests for public certificate handoff preview; no host I/O."""
import importlib.util
from pathlib import Path
import unittest

path=Path(__file__).with_name("elite-mail-public-certificate-handoff-plan.py")
spec=importlib.util.spec_from_file_location("kmj_public_cert_plan",path)
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

class PublicCertHandoff(unittest.TestCase):
    def test_existing_private_ca_remains_separate_from_letsencrypt(self):
        d=p.plan()
        self.assertNotEqual(d["observed_public_letsencrypt_leaf_sha256"],
                            d["observed_private_candidate_leaf_sha256"])
        self.assertTrue(d["private_backend_ca_remains_separate"])
        self.assertTrue(d["private_backend_ca"].endswith("/tls/ca.pem"))
        self.assertFalse(d["ready_for_live"])
        self.assertFalse(d["public_cutover"])
    def test_file_reference_not_key_contents_or_direct_cert_replacement(self):
        d=p.plan()
        obj=d["proposed_stalwart_certificate_object"]
        self.assertEqual(obj["certificate"]["@type"],"File")
        self.assertEqual(obj["privateKey"]["@type"],"File")
        self.assertEqual(set(obj),{"certificate","privateKey"})
        self.assertTrue(obj["certificate"]["filePath"].endswith("/kmj-public-fullchain.pem"))
        self.assertTrue(obj["privateKey"]["filePath"].endswith("/kmj-public-privkey.pem"))
        self.assertTrue(obj["certificate"]["filePath"].startswith("/run/credentials/"))
        self.assertTrue(obj["privateKey"]["filePath"].startswith("/run/credentials/"))
        self.assertNotIn("secret",str(d))
        self.assertTrue(d["verify_nonroot_service_can_read_file_backed_keys_without_world_access"])
        self.assertTrue(d["verify_stalwart_landlock_file_read_scope"])
    def test_no_sni_and_sni_and_renewal_are_mandatory(self):
        d=p.plan()
        for key in (
            "default_certificate_id_must_match_existing_cert",
            "creating_duplicate_san_certificate_forbidden",
            "systemd_credential_filenames_exact_reviewed_transaction",
            "sni_exact_name_must_select_public_leaf",
            "no_sni_must_select_public_leaf",
            "existing_private_leaf_cannot_override_public_sni",
            "public_le_certificate_renewal_must_refresh_files_and_reload",
            "certificate_and_private_key_must_match_locally",
            "existing_postfix_and_opendkim_preserved_until_signed_switch",
            "signed_owner_cutover_and_tested_rollback_required",
            "real_external_inbound_outbound_and_dkim_spf_dmarc_required"):
            self.assertTrue(d[key],key)
        self.assertEqual(d["default_certificate_selection_field"],
                         "SystemSettings.defaultCertificateId")
        self.assertFalse(d["host_mutation"])
    def test_preview_agrees_with_current_inplace_registry_transaction(self):
        spec=importlib.util.spec_from_file_location("kmj_tls_tx",
            path.with_name("elite-mail-public-tls-registry-transaction.py"))
        transaction=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transaction)
        doc=p.plan()
        self.assertEqual(doc["certificate_update_mode"],
                         "EXISTING_DEFAULT_CERTIFICATE_IN_PLACE_ONLY")
        self.assertEqual(doc["proposed_stalwart_certificate_object"],
                         transaction.public_fields())
        self.assertNotIn("default_certificate_id_must_match_created_public_cert",doc)
        self.assertFalse(doc["ready_for_live"])
        self.assertFalse(doc["host_mutation"])

    def test_pure_source_does_not_perform_privileged_operations(self):
        text=path.read_text()
        for forbidden in ("subprocess.run(","socket.socket(","os.system(",
                          "os.unlink(","os.chmod(","certbot certonly",
                          "systemctl stop","-insecure","verify_mode=CERT_NONE"):
            self.assertNotIn(forbidden,text)

if __name__=="__main__":unittest.main()
