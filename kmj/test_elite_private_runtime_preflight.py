"""Offline negative controls for the review-only non-root staging preflight."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import tempfile
import os

spec=importlib.util.spec_from_file_location("preflight",
    Path(__file__).with_name("elite-private-runtime-preflight.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class RuntimePreflightTests(unittest.TestCase):
    NOW=1796457600

    def receipt(self, **changes):
        r={"schema":1,"scope":"ELITE_PRIVATE_STAGING_RUNTIME_READY",
            "source_sha":m.SOURCE,"manifest_sha256":m.MANIFEST_SHA,
            "binary_sha256":m.BINARY_SHA,"binary_bytes":m.BINARY_BYTES,
            "ci_run_id":m.CI_RUN,"admission_method":"OWNER_ED25519_VERIFIED",
            "config_sha256":"a"*64,"bind_address":"127.0.0.1","ports":dict(m.PORTS),
            "database":m.DB,"role":m.ROLE,"pg_scram_verified":True,
            "cross_db_denied":True,"registry_initialized":True,
            "tls_qualified":True,"listeners_qualified":True,
            "issued_at":self.NOW-10,"expires_at":self.NOW+10}
        r.update(changes)
        return json.dumps(r).encode()

    def config(self, **changes):
        cfg={"@type":"PostgreSql","host":"127.0.0.1","port":5432,
            "database":m.DB,"authUsername":m.ROLE,
            "authSecret":{"@type":"Value","secret":"synthetic_test_only_"+"x"*40},
            "poolMaxConnections":4,"useTls":False,"allowInvalidCerts":False}
        cfg.update(changes)
        return json.dumps(cfg).encode()

    def test_exact_signed_private_receipt(self):
        self.assertEqual(m.inspect_receipt(self.receipt(),self.NOW)["source_sha"],m.SOURCE)

    def test_unsigned_or_alternate_policy_is_not_accepted(self):
        for method in ("ROOT_SHA_ONLY","EXPLICIT_LOCAL_ROOT_OPERATOR_EXACT_SHA","UNSIGNED","CI"):
            with self.subTest(method=method), self.assertRaises(m.Refused):
                m.inspect_receipt(self.receipt(admission_method=method),self.NOW)

    def test_wrong_pins_and_ports_rejected(self):
        for change in ({"source_sha":"0"*40},{"binary_sha256":"0"*64},
                {"manifest_sha256":"0"*64},{"ci_run_id":1},{"binary_bytes":True},
                {"scope":"PRODUCTION"},{"bind_address":"0.0.0.0"},
                {"ports":{"smtp":25,"imap":993,"jmap":443}},
                {"database":"postgres"},{"role":"postgres"},{"config_sha256":"x"}):
            with self.subTest(change=change),self.assertRaises(m.Refused):
                m.inspect_receipt(self.receipt(**change),self.NOW)

    def test_qualification_flags_are_exact_booleans(self):
        for key in ("pg_scram_verified","cross_db_denied","registry_initialized",
                "tls_qualified","listeners_qualified"):
            for value in (False,1,None):
                with self.subTest(key=key,value=value), self.assertRaises(m.Refused):
                    m.inspect_receipt(self.receipt(**{key:value}),self.NOW)

    def test_expired_future_and_long_receipts_rejected(self):
        for change in ({"expires_at":self.NOW},{"issued_at":self.NOW+1},
                {"expires_at":self.NOW+3601},{"issued_at":True}):
            with self.subTest(change=change),self.assertRaises(m.Refused):
                m.inspect_receipt(self.receipt(**change),self.NOW)

    def test_unknown_or_duplicate_fields_rejected(self):
        with self.assertRaises(m.Refused):
            m.inspect_receipt(self.receipt(override=True),self.NOW)
        with self.assertRaises(m.Refused):
            m.strict_json(b'{"schema":1,"schema":1}')
        with self.assertRaises(m.Refused):
            m.strict_json(b'{"a":NaN}')

    def test_config_only_matches_approved_digest_and_dedicated_db(self):
        raw=self.config()
        m.inspect_config(raw,hashlib.sha256(raw).hexdigest())
        with self.assertRaises(m.Refused):
            m.inspect_config(raw,"0"*64)
        for change in ({"host":"0.0.0.0"},{"database":"postgres"},
                {"authUsername":"postgres"},{"port":True},{"poolMaxConnections":5},
                {"allowInvalidCerts":True},{"authSecret":{"@type":"Value","secret":"short"}}):
            raw=self.config(**change)
            with self.subTest(change=change),self.assertRaises(m.Refused):
                m.inspect_config(raw,hashlib.sha256(raw).hexdigest())

    def test_missing_receipt_rejected_without_running_service(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m,"parent_guard"):
            with self.assertRaises(FileNotFoundError):
                m.read_runtime_file(Path(d)/"missing",os.getgid(),8192,0o440)

    def test_runtime_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as d,patch.object(m,"parent_guard"):
            d=Path(d); (d/"real").write_bytes(b"test")
            (d/"link").symlink_to(d/"real")
            with self.assertRaises(OSError):
                m.read_runtime_file(d/"link",os.getgid(),8192,0o440)

    def test_non_service_identity_rejected_before_reading_files(self):
        with patch.object(m.sys,"argv",["preflight"]),patch.object(m.pwd,"getpwnam") as p,patch.object(m.os,"getuid",return_value=0):
            p.return_value.pw_uid=12345
            p.return_value.pw_gid=12345
            with self.assertRaises(m.Refused):
                m.main()

class PrivateCredentialACLTests(unittest.TestCase):
    def test_systemd_acl_positive_and_negative_cases(self):
        import struct
        from types import SimpleNamespace
        module=m
        uid=12345
        entries=[(1,4,0xffffffff),(2,4,uid),(4,0,0xffffffff),
                 (16,4,0xffffffff),(32,0,0xffffffff)]
        def acl(rows):
            return struct.pack("<I",2)+b"".join(struct.pack("<HHI",*row) for row in rows)
        meta=SimpleNamespace(st_mode=0o100440,st_uid=0,st_gid=0)
        with patch.object(module.os,"fstatvfs",return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            for rows,expected in [(entries,True),(entries+[(2,4,uid+1)],False),
                ([r if r[0]!=4 else (4,4,0xffffffff) for r in entries],False),
                ([r if r[0]!=32 else (32,4,0xffffffff) for r in entries],False)]:
                with patch.object(module.os,"getxattr",return_value=acl(rows)):
                    self.assertIs(module.private_credential_access(99,meta,uid),expected)
            with patch.object(module.os,"getxattr",side_effect=OSError):
                self.assertFalse(module.private_credential_access(99,meta,uid))
            self.assertTrue(module.private_credential_access(99,SimpleNamespace(st_mode=0o100400,st_uid=uid,st_gid=uid),uid))
        with patch.object(module.os,"fstatvfs",return_value=SimpleNamespace(f_flag=0)):
            self.assertFalse(module.private_credential_access(99,meta,uid))

if __name__=="__main__":
    unittest.main()
