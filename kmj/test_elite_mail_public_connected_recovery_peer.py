"""Offline regression tests for connected peer observation; no Elite mutation."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

spec=importlib.util.spec_from_file_location("peer",Path(__file__).with_name("elite-mail-public-connected-recovery-peer.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

CLIENT=43123
WRITER=1234
RECOVERY=2345
C1=(9,10)
C2=(9,11)
ROW1=f'0 0 127.0.0.1:{CLIENT} 127.0.0.1:38444 users:(("python3",pid={WRITER},fd=6)) uid:0 ino:812 sk:123 cgroup:/system.slice/writer'
ROW2=f'0 0 127.0.0.1:38444 127.0.0.1:{CLIENT} users:(("native",pid={RECOVERY},fd=9)) uid:123 ino:813 sk:124 cgroup:/system.slice/recovery'
def rows(*lines):return ("\n".join(lines)+"\n").encode()

class PeerTests(unittest.TestCase):
    def parse(self,raw):
        return m.pair_rows(raw,CLIENT,WRITER,6,812,RECOVERY)
    def test_both_directions_exact_inode(self):
        self.assertEqual(self.parse(rows(ROW1,ROW2)),(RECOVERY,9,813))
        self.assertEqual(self.parse(rows(ROW2,ROW1)),(RECOVERY,9,813))
    def test_foreign_peer_or_owner_rejected(self):
        for raw in (rows(ROW1,ROW2.replace("pid=2345","pid=2346")),
                    rows(ROW1.replace("pid=1234","pid=1235"),ROW2),
                    rows(ROW1,ROW2.replace("fd=9))","fd=9),(\"other\",pid=4567,fd=10))")),
                    rows(ROW1,ROW2,ROW2),rows(ROW1),rows(ROW2),
                    rows(ROW1,ROW2.replace("127.0.0.1:43123","127.0.0.1:43124"))):
            with self.subTest(raw=raw),self.assertRaises(m.Refused):self.parse(raw)
    def test_wrong_fd_inode_or_duplicate_inode_rejected(self):
        for raw in (rows(ROW1.replace("fd=6","fd=7"),ROW2),
                    rows(ROW1.replace("ino:812","ino:999"),ROW2),
                    rows(ROW1,ROW2.replace("ino:813","ino:812")),
                    rows(ROW1,ROW2.replace("ino:813","ino:813 ino:814")),
                    rows(ROW1,ROW2.replace("ino:813","ino:0"))):
            with self.subTest(raw=raw),self.assertRaises(m.Refused):self.parse(raw)
    def test_reject_nonloopback_and_bad_encoding(self):
        for raw in (rows(ROW1.replace("127.0.0.1","10.1.1.1"),ROW2),
                    b"\xff",b""):
            with self.subTest(raw=raw),self.assertRaises(m.Refused):self.parse(raw)
    def observe(self,*,link="socket:[813]",local=None,drift=False):
        from contextlib import ExitStack
        steady={"ActiveState":"inactive","SubState":"dead","MainPID":"0"}
        recovery={"ActiveState":"active","SubState":"running","MainPID":str(RECOVERY),
                  "ControlGroup":f"/system.slice/{m.pre.RECOVERY}"}
        with ExitStack() as stack:
            def p(obj,key,**kw):return stack.enter_context(patch.object(obj,key,**kw))
            p(m.os,"getuid",return_value=0);p(m.os,"geteuid",return_value=0)
            p(m.os,"getpid",return_value=WRITER);p(m.socket,"gethostname",return_value="KMJ-elite")
            p(m.pwd,"getpwnam",return_value=SimpleNamespace(pw_uid=123))
            p(m.pre,"systemd",side_effect=lambda u: recovery if u==m.pre.RECOVERY else steady)
            p(m.pre,"identity",side_effect=lambda pid,u,uid:(pid,20,*(C1 if u==m.pre.WRITER else C2)))
            p(m.pre,"cgroup_pin",side_effect=lambda u:C1 if u==m.pre.WRITER else C2)
            p(m.pre,"native_processes",return_value={RECOVERY})
            p(m,"local_identity",side_effect=local or [(6,812,CLIENT)]*4)
            p(m.os,"readlink",return_value=link)
            p(m.pre,"run",side_effect=[rows(ROW1,ROW2),rows(ROW1,ROW2.replace("ino:813","ino:814"))] if drift else [rows(ROW1,ROW2)]*2)
            return m.observe(object(),expected_recovery_pid=RECOVERY,
                             expected_recovery_cgroup=C2,expected_writer_cgroup=C1)
    def test_receipt_never_authorizes_registry(self):
        result=self.observe()
        self.assertTrue(result["connected_socket_pair_verified"])
        self.assertTrue(result["writer_and_recovery_fd_inode_verified"])
        self.assertRegex(result["witness_sha256"],r"^[a-f0-9]{64}$")
        for k in ("physical_writer_exclusion_verified","signed_live_authority_verified",
                  "registry_write_authorized","host_mutation","public_cutover","production_ready"):
            self.assertIs(result[k],False)
    def test_live_observation_refuses_fd_or_snapshot_drift(self):
        with self.assertRaisesRegex(m.Refused,"PEER_RECOVERY_FD_INODE_DRIFT"):
            self.observe(link="socket:[999]")
        with self.assertRaisesRegex(m.Refused,"PEER_SNAPSHOT_DRIFT"):
            self.observe(local=[(6,812,CLIENT),(6,999,CLIENT)])
        with self.assertRaises(m.Refused):
            self.observe(drift=True)

if __name__=="__main__":
    unittest.main()
