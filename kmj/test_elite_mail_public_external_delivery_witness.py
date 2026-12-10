"""Deterministic, no network/credentials SMTP external witness contracts."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

path=Path(__file__).with_name("elite-mail-public-external-delivery-witness.py")
spec=importlib.util.spec_from_file_location("kmj_external_mail_qa",path)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

C="0123456789abcdef0123456789abcdef"
def eml(direction,subject="fixture secret",message_id=None,auth=True):
    ident=message_id or ("outside@external.test" if direction=="inbound" else "inside@kmjtechno.com")
    headers=[
        "From: fixture@example.test",
        "To: fixture@example.test",
        "Subject: "+subject,
        "Date: Thu, 10 Dec 2026 15:00:00 +0000",
        "Message-ID: <"+ident+">",
        "X-KMJ-External-QA: "+direction+":"+C,
    ]
    if auth:
        headers.append("Authentication-Results: mx.external.test; dkim=pass; spf=pass; dmarc=pass")
    return ("\r\n".join(headers)+"\r\n\r\nSecret fixture body must never appear in report.\r\n").encode()
class Contract(unittest.TestCase):
    def test_two_real_direction_shapes_do_not_authorize_release(self):
        r=m.evaluate(eml("inbound"),eml("outbound"),C)
        self.assertTrue(r["reported_dkim_spf_dmarc_all_pass"])
        self.assertFalse(r["native_actual_delivery_proven"])
        self.assertFalse(r["owner_authenticated_native_public_port25"])
        self.assertFalse(r["independent_external_mailbox_custody_verified"])
        self.assertFalse(r["release_authorized"])
        self.assertFalse(r["public_cutover"])
        self.assertFalse(r["host_mutation"])
        self.assertFalse(r["body_or_address_printed"])
        self.assertNotIn("fixture@example.test",str(r))
        self.assertNotIn("Secret fixture",str(r))
    def test_comments_and_conflicting_results_cannot_forge_pass(self):
        source=eml("outbound")
        misleading=source.replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim=fail (dkim=pass); spf=pass; dmarc=pass")
        self.assertFalse(m.evaluate(eml("inbound"),misleading,C)
                         ["reported_dkim_spf_dmarc_all_pass"])
        contradictory=source.replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim=pass; dkim=fail; spf=pass; dmarc=pass")
        self.assertFalse(m.evaluate(eml("inbound"),contradictory,C)
                         ["reported_dkim_spf_dmarc_all_pass"])

    def test_embedded_conflicting_method_is_not_silently_ignored(self):
        source=eml("outbound")
        forged=source.replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim=pass spf=fail; spf=pass; dmarc=pass")
        result=m.evaluate(eml("inbound"),forged,C)
        self.assertFalse(result["reported_dkim_spf_dmarc_all_pass"])
        self.assertFalse(result["native_actual_delivery_proven"])

    def test_split_receiver_headers_do_not_combine_into_pass(self):
        source=eml("outbound")
        separate=source.replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim=pass\r\nAuthentication-Results: mx.other.test; spf=pass; dmarc=pass")
        result=m.evaluate(eml("inbound"),separate,C)
        self.assertFalse(result["reported_dkim_spf_dmarc_all_pass"])
        self.assertFalse(result["native_actual_delivery_proven"])

    def test_auth_results_comments_quoted_text_and_embedded_tokens_never_forge_pass(self):
        original=eml("outbound")
        for forged in (
            b"x=pass (dkim=pass; spf=pass; dmarc=pass)",
            b'x="dkim=pass; spf=pass; dmarc=pass"',
            b"x=pass dkim=pass; spf=pass; dmarc=pass",
            b"dkim=pass; x=ok (spf=pass); dmarc=pass",
            b"dkim=pass spf=pass; dmarc=pass",
        ):
            with self.subTest(forged=forged):
                changed=original.replace(
                    b"dkim=pass; spf=pass; dmarc=pass",forged)
                result=m.evaluate(eml("inbound"),changed,C)
                self.assertFalse(result["reported_dkim_spf_dmarc_all_pass"])
                self.assertFalse(result["native_actual_delivery_proven"])

    def test_auth_results_real_methods_survive_harmless_comments(self):
        original=eml("outbound")
        annotated=original.replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim=pass (nested (spf=fail)); spf=pass; dmarc=pass")
        result=m.evaluate(eml("inbound"),annotated,C)
        self.assertTrue(result["reported_dkim_spf_dmarc_all_pass"])
        self.assertFalse(result["native_actual_delivery_proven"])

    def test_rfc8601_cfws_between_method_equals_and_result(self):
        # RFC 8601 permits CFWS around the equals sign. Quoted/comment
        # method-looking values must still never count as a real method.
        original=eml("outbound")
        compliant=original.replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim (comment) = pass; spf = pass; dmarc=pass")
        result=m.evaluate(eml("inbound"),compliant,C)
        self.assertTrue(result["reported_dkim_spf_dmarc_all_pass"])
        self.assertFalse(result["native_actual_delivery_proven"])

    def test_no_authentication_proof_is_not_pass(self):
        bad=eml("outbound").replace(
            b"dkim=pass; spf=pass; dmarc=pass",
            b"dkim=fail; spf=pass; dmarc=fail")
        r=m.evaluate(eml("inbound"),bad,C)
        self.assertFalse(r["reported_dkim_spf_dmarc_all_pass"])
    def test_wrong_nonce_or_direction_rejected(self):
        for wrong in (C[::-1],"a"*32):
            with self.subTest(wrong=wrong),self.assertRaises(m.Refused):
                m.evaluate(eml("inbound"),eml("outbound"),wrong)
        with self.assertRaises(m.Refused):
            m.evaluate(eml("outbound"),eml("inbound"),C)
    def test_missing_date_or_sender_header_refused(self):
        mail=eml("inbound")
        for name in (b"Date",b"From",b"To"):
            with self.subTest(name=name):
                raw=b"\r\n".join(
                    line for line in mail.split(b"\r\n")
                    if not line.startswith(name+b":"))
                with self.assertRaisesRegex(m.Refused,"WITNESS_REQUIRED_HEADER"):
                    m.evaluate(raw,eml("outbound"),C)

    def test_invalid_or_duplicate_date_refused(self):
        mail=eml("inbound")
        wrong=mail.replace(b"Thu, 10 Dec 2026 15:00:00 +0000",b"not-a-date")
        with self.assertRaises(m.Refused):
            m.evaluate(wrong,eml("outbound"),C)
        duplicate=mail.replace(b"Date: Thu, 10 Dec 2026 15:00:00 +0000",
            b"Date: Thu, 10 Dec 2026 15:00:00 +0000\r\nDate: Thu, 10 Dec 2026 15:00:00 +0000")
        with self.assertRaisesRegex(m.Refused,"WITNESS_REQUIRED_HEADER"):
            m.evaluate(duplicate,eml("outbound"),C)

    def test_duplicate_ids_rejected(self):
        x="same@external.test"
        with self.assertRaisesRegex(m.Refused,"WITNESS_DUPLICATE_MESSAGE_ID"):
            m.evaluate(eml("inbound",message_id=x),
                       eml("outbound",message_id=x),C)
    def test_missing_auth_results_and_oversize_denied(self):
        a=eml("inbound")
        with self.assertRaisesRegex(m.Refused,"WITNESS_AUTH_RESULTS_MISSING"):
            m.evaluate(a,eml("outbound",auth=False).replace(
                b"Authentication-Results: mx.external.test; dkim=pass; spf=pass; dmarc=pass\r\n",b""),C)
        with self.assertRaisesRegex(m.Refused,"WITNESS_INPUT_BOUND"):
            m.evaluate(a+b"x"*m.MAX_BYTES,eml("outbound"),C)
    def test_malformed_challenge_and_duplicate_marker_denied(self):
        with self.assertRaisesRegex(m.Refused,"WITNESS_CHALLENGE"):
            m.evaluate(eml("inbound"),eml("outbound"),"not-hex")
        x=eml("inbound").replace(b"\r\n\r\n",b"\r\nX-KMJ-External-QA: inbound:"+C.encode()+b"\r\n\r\n")
        with self.assertRaisesRegex(m.Refused,"WITNESS_CHALLENGE_MISMATCH"):
            m.evaluate(x,eml("outbound"),C)
    def test_local_file_single_inode_bounded_read(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            original=base/"inbound.eml"
            raw=eml("inbound")
            original.write_bytes(raw)
            self.assertEqual(m.local_regular(original),raw)
            with self.assertRaisesRegex(m.Refused,"WITNESS_PATH"):
                m.local_regular(Path("relative.eml"))
            oversized=base/"oversized.eml"
            oversized.write_bytes(b"x"*(m.MAX_BYTES+1))
            with self.assertRaisesRegex(m.Refused,"WITNESS_FILE"):
                m.local_regular(oversized)

    def test_file_symlink_and_hardlink_refused_without_reading_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            original=base/"original.eml"
            original.write_bytes(eml("inbound"))
            linked=base/"hardlinked.eml"
            os.link(original,linked)
            with self.assertRaisesRegex(m.Refused,"WITNESS_FILE"):
                m.local_regular(original)
            linked.unlink()
            alias=base/"alias.eml"
            alias.symlink_to(original)
            with self.assertRaises(OSError):
                m.local_regular(alias)
            self.assertEqual(m.local_regular(original),original.read_bytes())

    def test_no_server_ops_in_module(self):
        src=path.read_text()
        for forbidden in ("import smtplib","import socket","subprocess",
                          "os.system(","os.unlink(","os.chmod(","stream_socket_client",
                          "smtplib.SMTP(","ssl._create_unverified_context"):
            self.assertNotIn(forbidden,src)
if __name__=="__main__":unittest.main()
