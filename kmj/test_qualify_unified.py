import importlib.util
import imaplib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("qualify", Path(__file__).with_name("qualify-unified.py"))
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class QualificationContract(unittest.TestCase):
    def test_fixture_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fixture.json"
            ca = Path(tmp) / "ca.pem"
            ca.touch()
            valid = {"smtp_port": 2525, "imap_port": 2993,
                     "alpha_password": "alpha-test-secret-long",
                     "beta_password": "beta-test-secret-long", "ca_file": str(ca)}
            p.write_text(json.dumps(valid))
            p.chmod(0o600)
            self.assertEqual(q.config(p), valid)
            for patch in [{"smtp_port": 25}, {"imap_port": 993}, {"host": "external.example"},
                          {"beta_password": valid["alpha_password"]}, {"smtp_port": True}]:
                p.write_text(json.dumps({**valid, **patch}))
                with self.assertRaises(ValueError):
                    q.config(p)
            p.write_text(json.dumps(valid))
            p.chmod(0o644)
            with self.assertRaises(ValueError):
                q.config(p)
            p.chmod(0o600)
            alias = Path(tmp) / "alias"
            alias.symlink_to(p)
            with self.assertRaises(OSError):
                q.config(alias)

    def test_duplicate_fixture_fields_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fixture.json"
            ca = Path(tmp) / "ca.pem"
            ca.touch()
            valid = {"smtp_port": 2525, "imap_port": 2993,
                     "alpha_password": "alpha-test-secret-long",
                     "beta_password": "beta-test-secret-long", "ca_file": str(ca)}
            p.write_text(json.dumps(valid)[:-1] + ', "smtp_port": 2526}')
            p.chmod(0o600)
            with self.assertRaises(ValueError):
                q.config(p)

    def test_root_refused_before_network(self):
        with patch.object(q.os, "geteuid", return_value=0), \
                patch.object(q.ssl, "create_default_context") as tls, \
                patch.object(q.smtplib, "SMTP") as smtp:
            with self.assertRaises(ValueError):
                q.run({})
            tls.assert_not_called()
            smtp.assert_not_called()

    def test_host_namespace_refused_before_tls_smtp_imap(self):
        with patch.object(q.os, "geteuid", return_value=1000), \
                patch.object(q, "require_isolated_network", side_effect=ValueError("host namespace")) as guard, \
                patch.object(q.ssl, "create_default_context") as tls, \
                patch.object(q.smtplib, "SMTP") as smtp, \
                patch.object(q.imaplib, "IMAP4_SSL") as imap:
            with self.assertRaises(ValueError):
                q.run({"ca_file": "/nonexistent-synthetic-ca"})
            guard.assert_called_once_with()
            tls.assert_not_called()
            smtp.assert_not_called()
            imap.assert_not_called()

    def test_relay_must_be_permanently_rejected(self):
        s = Mock()
        s.mail.return_value = (250, b"ok")
        s.rset.return_value = (250, b"ok")
        for code in [250, 451]:
            s.rcpt.return_value = (code, b"test")
            with self.assertRaises(ValueError):
                q.rejected(s, q.RELAY)
        s.rcpt.return_value = (554, b"test")
        q.rejected(s, q.RELAY)

    def test_search_malformed_data_never_passes(self):
        c = Mock()
        c.uid.return_value = ("OK", [b"1 2"])
        self.assertEqual(q.locate(c, "<fixture@example.test>"), [b"1", b"2"])
        c.uid.assert_called_once_with("SEARCH", None, "HEADER", "Message-ID", '"fixture@example.test"')
        for invalid in ("fixture@example.test", "<fixture@other.test>", "<bad quote@example.test>", "<x@example.test> extra"):
            with self.assertRaisesRegex(ValueError, "IMAP_MESSAGE_ID_FORMAT"):
                q.locate(c, invalid)
        self.assertEqual(c.uid.call_count, 1)
        for result in [("NO", [b""]), ("OK", [b"bad"]), ("OK", [None])]:
            c.uid.return_value = result
            with self.assertRaises(ValueError):
                q.locate(c, "<fixture@example.test>")

    def test_cross_credentials_fail_closed(self):
        c = Mock()
        c.login.return_value = ("OK", [b"unexpected"])
        with self.assertRaises(ValueError):
            q.deny_cross_credentials(c, q.PRIMARY, "wrong-password")
        c.login.return_value = ("NO", [b"unspecified"])
        with self.assertRaises(ValueError):
            q.deny_cross_credentials(c, q.PRIMARY, "wrong-password")
        c.login.side_effect = imaplib.IMAP4.abort("connection lost")
        with self.assertRaises(imaplib.IMAP4.abort):
            q.deny_cross_credentials(c, q.PRIMARY, "wrong-password")
        c.login.side_effect = imaplib.IMAP4.error("BAD command")
        with self.assertRaises(ValueError):
            q.deny_cross_credentials(c, q.PRIMARY, "wrong-password")
        c.login.side_effect = imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Invalid credentials")
        q.deny_cross_credentials(c, q.PRIMARY, "wrong-password")

    def test_submission_auth_requires_tls_advertisement_boundary(self):
        smtp = Mock()
        ctx = Mock()
        smtp.ehlo.return_value = (250, b"ok")
        smtp.starttls.return_value = (220, b"ok")
        smtp.has_extn.side_effect = [False, True]
        q.submission_tls(smtp, ctx)
        smtp.starttls.assert_called_once_with(context=ctx)
        smtp.reset_mock()
        smtp.has_extn.side_effect = None
        smtp.has_extn.return_value = True
        with self.assertRaisesRegex(ValueError, "SUBMISSION_AUTH_BEFORE_TLS"):
            q.submission_tls(smtp, ctx)
        smtp.starttls.assert_not_called()

    def test_submission_rejects_only_explicit_invalid_credential_response(self):
        smtp = Mock()
        smtp.auth.side_effect = q.smtplib.SMTPAuthenticationError(535, b"5.7.8 invalid")
        q.submission_wrong_password(smtp, q.PRIMARY, "synthetic")
        self.assertEqual(smtp.auth.call_count, 1)
        smtp.auth.side_effect = q.smtplib.SMTPAuthenticationError(454, b"4.7.0 unavailable")
        with self.assertRaisesRegex(ValueError, "SUBMISSION_CROSS_CREDENTIAL_DENIAL"):
            q.submission_wrong_password(smtp, q.PRIMARY, "synthetic")
        smtp.auth.side_effect = None
        smtp.auth.return_value = (235, b"ok")
        with self.assertRaisesRegex(ValueError, "SUBMISSION_CROSS_CREDENTIAL_DENIAL"):
            q.submission_wrong_password(smtp, q.PRIMARY, "synthetic")

    def test_submission_sender_requires_native_permanent_denial(self):
        smtp = Mock()
        smtp.rset.return_value = (250, b"ok")
        smtp.mail.return_value = (501, b"5.5.4 unauthorized")
        q.submission_wrong_sender(smtp, q.SECONDARY)
        for response in ((250, b"ok"), (451, b"temporary"), (501, b"bad")):
            smtp.mail.return_value = response
            with self.assertRaisesRegex(ValueError, "SUBMISSION_ENVELOPE_SENDER_DENIAL"):
                q.submission_wrong_sender(smtp, q.SECONDARY)

    def test_submission_sender_identity_remains_exact(self):
        marker, msg_id, raw = q.witness(q.SECONDARY, sender=q.PRIMARY)
        client = Mock()
        client.uid.return_value = ("OK", [(b"1 BODY[]", raw)])
        q.check_message(client, b"1", marker, msg_id, q.SECONDARY, sender=q.PRIMARY)
        with self.assertRaises(ValueError):
            q.check_message(client, b"1", marker, msg_id, q.SECONDARY, sender=q.SECONDARY)

    def test_submission_guard_precedes_network(self):
        with patch.object(q.os, "geteuid", return_value=1000), \
                patch.object(q, "require_isolated_network", side_effect=ValueError("host")) as guard, \
                patch.object(q.ssl, "create_default_context") as tls, \
                patch.object(q.smtplib, "SMTP") as smtp:
            with self.assertRaises(ValueError):
                q.run_authenticated_submission({}, host_netns_fd=9)
            guard.assert_called_once_with(host_netns_fd=9)
            tls.assert_not_called()
            smtp.assert_not_called()

    def test_message_recipient_and_content(self):
        marker, message_id, raw = q.witness(q.SECONDARY)
        c = Mock()
        c.uid.return_value = ("OK", [(b"1 BODY[]", raw)])
        q.check_message(c, b"1", marker, message_id, q.SECONDARY)
        with self.assertRaises(ValueError):
            q.check_message(c, b"1", marker, message_id, q.PRIMARY)
        with self.assertRaises(ValueError):
            q.check_message(c, b"1", "wrong marker", message_id, q.SECONDARY)

    def test_timeout_diagnostics_never_accept_search_all(self):
        own, other = q.witness(q.PRIMARY), q.witness(q.SECONDARY)
        for rows, stage in [(b"", "IMAP_INBOX_EMPTY_AFTER_DELIVERY"),
                            (b"1", "IMAP_INBOX_NONEMPTY_INDEX_TIMEOUT")]:
            c = Mock()
            c.login.return_value = ("OK", [b"ok"])
            c.select.return_value = ("OK", [b"0"])
            c.noop.return_value = ("OK", [b"ok"])
            c.uid.side_effect = [("OK", [b""]), ("OK", [rows])]
            with patch.object(q.time, "monotonic", side_effect=[0, 61]):
                with self.assertRaisesRegex(ValueError, stage):
                    q.check_mailbox(c, q.PRIMARY, "test-password", own, other)
            c.uid.assert_called_with("SEARCH", None, "ALL")

    def test_mailbox_rejects_cross_account_message(self):
        own = q.witness(q.PRIMARY)
        other = q.witness(q.SECONDARY)
        c = Mock()
        c.login.return_value = ("OK", [b"ok"])
        c.select.return_value = ("OK", [b"2"])
        c.noop.return_value = ("OK", [b"ok"])
        c.uid.side_effect = [
            ("OK", [b"1"]),
            ("OK", [(b"1 BODY[]", own[2])]),
            ("OK", [b"2"]),
        ]
        with self.assertRaises(ValueError):
            q.check_mailbox(c, q.PRIMARY, "test-password", own, other)


if __name__ == "__main__":
    unittest.main()
