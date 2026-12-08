"""Deterministic, no network/credentials SMTP external witness contracts."""
import importlib.util
import json
from pathlib import Path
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
    def test_no_server_ops_in_module(self):
        src=path.read_text()
        for forbidden in ("import smtplib","import socket","subprocess",
                          "os.system(","os.unlink(","os.chmod(","stream_socket_client",
                          "smtplib.SMTP(","ssl._create_unverified_context"):
            self.assertNotIn(forbidden,src)
if __name__=="__main__":unittest.main()
