"""Disposable source-level tests; no root, systemd, SQL or firewall mutation."""
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock,patch

path=Path(__file__).with_name("elite-legacy-host-import.py")
spec=importlib.util.spec_from_file_location("legacy_host_import",path)
m=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=m
spec.loader.exec_module(m)

class LegacyHostImportTests(unittest.TestCase):
    def test_budget_reserves_freeze_and_signed_window_without_extension(self):
        freeze=Mock();freeze.deadline=1000
        with patch.object(m.time,"monotonic",return_value=100),patch.object(m.time,"time",return_value=200):
            budget=m.WriteBudget(freeze,1100)
            self.assertEqual([budget() for _ in range(4)],[True,True,True,False])
        with patch.object(m.time,"monotonic",return_value=700),patch.object(m.time,"time",return_value=200):
            self.assertFalse(m.WriteBudget(freeze,1100)())
        with patch.object(m.time,"monotonic",return_value=100),patch.object(m.time,"time",return_value=800):
            self.assertFalse(m.WriteBudget(freeze,1100)())
        freeze.check.side_effect=m.Refused("IMPORT_SOURCE_FREEZE_LOST")
        with self.assertRaises(m.Refused):m.WriteBudget(freeze,1100)()

    def test_partial_receipt_requires_progress_and_exact_counts(self):
        signed={"originals":6,"archive_copies":11}
        result={"exact_originals_verified":3,"exact_archive_copies_verified":0,
                "remaining_originals":3,"remaining_archive_copies":11,"complete":False,
                "inbox":{"newly_imported":2},"archive":{"newly_imported":0}}
        self.assertFalse(m.progress_status(result,signed))
        with self.assertRaises(m.Refused):
            m.progress_status(dict(result,complete=True),signed)
        with self.assertRaises(m.Refused):
            m.progress_status(dict(result,inbox={"newly_imported":0}),signed)
        with self.assertRaises(m.Refused):
            m.progress_status(dict(result,inbox={"newly_imported":4}),signed)
        with self.assertRaises(m.Refused):
            m.progress_status(dict(result,remaining_originals=0),signed)

    def test_grant_exact_scope_artifacts_and_window(self):
        bundle=types.SimpleNamespace(snapshot_sha256="a"*64,
            inbox=types.SimpleNamespace(source_sha256="b"*64,messages=(1,2)),
            archive=types.SimpleNamespace(digest_sha256="c"*64,messages=(1,2,3)))
        proof={"candidate_pid":42,"candidate_instance_sha256":"d"*64,
            "staging_state_sha256":"e"*64,"historical_grant_sha256":"f"*64,
            "historical_registry_sha256":"0"*64,"historical_activation_sha256":"1"*64}
        expected=m.request(proof,bundle=bundle,manifest=b"manifest",
            backup_digest="2"*64,backup_name="backup-restore.ABCDEF",
            driver=b"reviewed",until=2500,now=1000)
        self.assertEqual(m.validate_grant(m.canonical(expected),expected,1001),expected)
        self.assertEqual(expected["expires_at"],2500)
        self.assertFalse(expected["public_cutover"])
        self.assertTrue(expected["temporary_source_write_freeze"])
        for changed in (dict(expected,scope="PUBLIC"),dict(expected,public_cutover=True),
                        dict(expected,snapshot_sha256="3"*64),
                        dict(expected,temporary_source_write_freeze=False),
                        dict(expected,expires_at=2501),dict(expected,issued_at=True),
                        dict(expected,originals=3),dict(expected,candidate_pid=43)):
            with self.subTest(changed=changed):
                with self.assertRaises(m.Refused):
                    m.validate_grant(m.canonical(changed),expected,1001)
        with self.assertRaises(m.Refused):m.validate_grant(m.canonical(expected),expected,2500)
        with self.assertRaises(m.Refused):m.validate_grant(m.canonical(expected),expected,999)

    def test_source_manifest_exact_scope_and_no_injected_table(self):
        names=("kmj_mail_external_inbox","kmj_mail_inbound_quarantine","kmj_mail_messages")
        raw="".join(t+" "+"a"*64+"\n" for t in names).encode()
        self.assertEqual(m.manifest_tables(raw),names)
        for bad in (raw+raw,raw.replace(b"kmj_mail_messages",b"users"),
                    raw.replace(b"kmj_mail_messages",b"kmj_mail_x;DROP"),
                    raw[:-10],b""):
            with self.assertRaises(m.Refused):m.manifest_tables(bad)
        for bad in (("users",*names),names+names,("kmj_mail_x;DROP",*names)):
            with self.assertRaises(m.Refused):m.SourceFreeze(bad)

    def test_fixed_path_scope_rejects_unrelated_or_traversal(self):
        for path,backup in ((Path("/tmp/import-attempt.ABCDEF"),"backup-restore.ABCDEF"),
            (Path("/root/kmj-mail-migration.ABCDEF/import-attempt.ABCDEF"),"../other"),
            (Path("/root/kmj-mail-migration.ABCDEF/unrelated.ABCDEF"),"backup-restore.ABCDEF")):
            with self.assertRaises(m.Refused):m.source_paths(path,backup)

    def test_candidate_only_fence_never_names_public_ports(self):
        raw=m.fence_rules(1234).decode()
        self.assertIn('socket cgroupv2 level 2 "system.slice/kmj-mail-legacy-import.scope" accept',raw)
        self.assertIn('socket cgroupv2 level 2 "system.slice/kmj-mail-engine-production-candidate.service" accept',raw)
        self.assertIn("tcp dport { 3527, 3993, 38443, 38444 } reject with tcp reset",raw)
        self.assertIn("tcp dport 55433 meta skuid 1234",raw)
        self.assertNotIn("flush",raw)
        for public in ("tcp dport 25 ","tcp dport 465 ","tcp dport 587 ","tcp dport 993 "):
            self.assertNotIn(public,raw)
        for uid in (0,-1,True,"root"):
            with self.assertRaises(m.Refused):m.fence_rules(uid)

    def test_fence_readback_rejects_extra_rules_and_wrong_verdict(self):
        def row(kind,**kw):return {kind:kw}
        base={"family":"inet","table":m.TABLE}
        rows=[row("table",family="inet",name=m.TABLE)]
        for name,hook in (("out","output"),("inbound","input")):
            rows.append(row("chain",**base,name=name,hook=hook,type="filter",prio=-152,policy="accept"))
        for chain,verdict in (("out",{"accept":None}),("out",{"reject":{"type":"tcp reset"}}),
                ("out",{"accept":None}),("out",{"reject":{"type":"tcp reset"}}),("inbound",{"drop":None})):
            rows.append(row("rule",**base,chain=chain,expr=[{"match":{}},verdict]))
        self.assertEqual(m.verify_fence_shape(m.canonical({"nftables":rows})),
                         m.sha(m.canonical({"nftables":rows})))
        with self.assertRaises(m.Refused):m.verify_fence_shape(m.canonical({"nftables":rows+[rows[-1]]}))
        rows[-1]["rule"]["expr"][-1]={"accept":None}
        with self.assertRaisesRegex(m.Refused,"FENCE_VERDICT"):
            m.verify_fence_shape(m.canonical({"nftables":rows}))

    def test_source_freeze_guard_requires_exact_held_locks(self):
        names=("kmj_mail_external_inbox","kmj_mail_inbound_quarantine","kmj_mail_messages")
        freeze=m.SourceFreeze(names)
        freeze.proc=Mock();freeze.proc.poll.return_value=None
        freeze.pid=123;freeze.deadline=999
        with patch.object(m.time,"monotonic",return_value=100),patch.object(m,"source_query",return_value="\n".join(names)):
            self.assertTrue(freeze.check())
        with patch.object(m.time,"monotonic",return_value=100),patch.object(m,"source_query",return_value=names[0]):
            with self.assertRaisesRegex(m.Refused,"LOCK_DRIFT"):freeze.check()
        with patch.object(m.time,"monotonic",return_value=1000):
            with self.assertRaisesRegex(m.Refused,"FREEZE_LOST"):freeze.check()

    def test_drifted_fence_is_never_deleted(self):
        fence=m.WriterFence(Path("/unused"),42,1234)
        with patch.object(fence,"check",side_effect=m.Refused("IMPORT_FENCE_DRIFT")),patch.object(m,"run") as run:
            with self.assertRaises(m.Refused):fence.close()
            run.assert_not_called()

if __name__=="__main__":unittest.main()
