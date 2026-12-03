import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("mailrestore", Path(__file__).with_name("postgres-mailbox-restore.py"))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class MailboxRestoreContract(unittest.TestCase):
    def test_synthetic_attachment_and_body_verified(self):
        raw, expected = r.message(r.USERS[0])
        self.assertEqual(len(r.inspect_message(raw, expected, r.USERS[0])), 64)
        with self.assertRaisesRegex(r.native.SmokeError, "RESTORE_MESSAGE_IDENTITY"):
            r.inspect_message(raw, expected, r.USERS[1])
        with self.assertRaisesRegex(r.native.SmokeError, "RESTORE_ATTACHMENT_BYTES"):
            r.inspect_message(raw, dict(expected, attachment_sha256="0"*64), r.USERS[0])

    def test_attachment_missing_fails(self):
        raw, expected = r.message(r.USERS[0])
        msg = r.email.message_from_bytes(raw, policy=r.SMTP)
        msg.set_payload([msg.get_payload()[0]])
        with self.assertRaisesRegex(r.native.SmokeError, "RESTORE_ATTACHMENT_METADATA"):
            r.inspect_message(msg.as_bytes(), expected, r.USERS[0])

    def test_archive_requires_populated_equivalent_mail_families(self):
        spaces = ("c", "k", "p", "t", "s", "b", "g")
        sample = {"schema_version": 1, "record_counts": {x: 2 for x in spaces},
                  "record_sha256": {x: "a"*64 for x in spaces}}
        r.archive_parity(sample, copy.deepcopy(sample))
        for space in spaces:
            with self.subTest(space=space):
                changed = copy.deepcopy(sample)
                changed["record_sha256"][space] = "b"*64
                with self.assertRaisesRegex(r.native.SmokeError, "MAIL_RESTORE_SUBSPACE_" + space):
                    r.archive_parity(sample, changed)
                empty = copy.deepcopy(sample)
                empty["record_counts"][space] = 0
                with self.assertRaises(r.native.SmokeError):
                    r.archive_parity(empty, empty)
        with self.assertRaisesRegex(r.native.SmokeError, "MAIL_RESTORE_SCHEMA"):
            r.archive_parity(sample, dict(sample, schema_version=2))
