"""Offline bridge activation contract tests; no host mutation."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import Mock,patch

HERE=Path(__file__).parent
def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod
b=load("elite-mail-clamav-loopback-bridge-install")
contract=load("elite-mail-clamav-loopback-bridge-contract")

def firewall(uid=1234):
    return {"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":b.TABLE}},
        {"chain":{"family":"inet","table":b.TABLE,"name":b.CHAIN,
                  "type":"filter","hook":"output","prio":-150,"policy":"accept"}},
        {"rule":{"family":"inet","table":b.TABLE,"chain":b.CHAIN,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"127.0.0.1"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":7357}},
            {"match":{"op":"!=","left":{"meta":{"key":"skuid"}},"right":{"set":[0,uid]}}},
            {"reject":{"type":"tcp reset"}}]}}]}

class Wire:
    def __init__(self,raw):self.raw=raw;self.sent=[]
    def sendall(self,raw):self.sent.append(raw)
    def recv(self,n):
        out=self.raw[:min(n,3)];self.raw=self.raw[len(out):];return out

class BridgeInstallTests(unittest.TestCase):
    def test_fixed_scope_and_required_fence_lifecycle(self):
        plan=contract.preview();files=b.units(plan,1234)
        self.assertEqual(set(files),{b.RULES,b.UNIT_DIR/b.SOCKET,
                         b.UNIT_DIR/b.SERVICE,b.UNIT_DIR/b.FENCE})
        rules=files[b.RULES].decode()
        self.assertIn("ip daddr 127.0.0.1 tcp dport 7357 meta skuid != { 0, 1234 } reject with tcp reset",rules)
        self.assertIn("policy accept",rules)
        self.assertNotIn("flush",rules)
        sk=files[b.UNIT_DIR/b.SOCKET].decode()
        self.assertIn("BindsTo="+b.FENCE+"\nAfter="+b.FENCE,sk)
        self.assertEqual(sk.count("ListenStream="),1)
        self.assertIn("ListenStream=127.0.0.1:7357\n",sk)
        self.assertIn("BindsTo="+b.SOCKET,files[b.UNIT_DIR/b.SERVICE].decode())
        self.assertIn("Before="+b.SOCKET,files[b.UNIT_DIR/b.FENCE].decode())
        for invalid in (0,-1,True,"1234",2**32-1):
            with self.assertRaises(b.Refused):b.fence_rules(invalid)

    def test_firewall_readback_requires_exact_single_uid_rule(self):
        self.assertTrue(b.fence_matches(json.dumps(firewall()),1234))
        for change in ("extra","wrong_uid","wrong_port","wrong_action","wrong_hook","duplicate_uid"):
            doc=firewall()
            expr=doc["nftables"][-1]["rule"]["expr"]
            if change=="extra":doc["nftables"].append({"rule":{}})
            elif change=="wrong_uid":expr[2]["match"]["right"]["set"]=[0,1235]
            elif change=="wrong_port":expr[1]["match"]["right"]=25
            elif change=="wrong_action":expr[3]={"accept":None}
            elif change=="wrong_hook":doc["nftables"][2]["chain"]["hook"]="input"
            else:expr[2]["match"]["right"]["set"]=[0,1234,1234]
            with self.subTest(change=change):
                self.assertFalse(b.fence_matches(json.dumps(doc),1234))

    def test_milter_negotiation_only_never_sends_mail(self):
        wire=Wire(struct.pack("!IBIII",13,ord("O"),6,1,0x42))
        self.assertEqual(b.negotiate(wire),(6,1,0x42))
        self.assertEqual(wire.sent,[struct.pack("!IBIII",13,ord("O"),6,0xff,0x42),
                                    b"\x00\x00\x00\x01Q"])
        for raw in (b"",struct.pack("!I",100),struct.pack("!IBIII",13,ord("c"),6,1,0),
                    struct.pack("!IBIII",13,ord("O"),7,1,0),struct.pack("!IBIII",13,ord("O"),6,0x100,0)):
            with self.subTest(raw=raw),self.assertRaises(b.Refused):b.negotiate(Wire(raw))

    def test_listener_is_exact_unique_stream(self):
        head="Num RefCount Protocol Flags Type St Inode Path\n"
        row="000: 00000002 00000000 00010000 0001 01 9931 /run/clamav/clamav-milter.ctl\n"
        self.assertEqual(b.listener_inodes(head+row),"9931")
        for raw in (head,head+row+row,head+row.replace("00010000","00000000"),
                    head+row.replace("clamav-milter.ctl","clamd.ctl")):
            with self.assertRaises(b.Refused):b.listener_inodes(raw)

    def test_preflight_refusal_never_stages_or_rolls_back_unknown_state(self):
        with patch.object(b,"preflight",side_effect=b.Refused("BLOCKED")), \
             patch.object(b,"write_new") as write,patch.object(b,"rollback") as rollback:
            with self.assertRaises(b.Refused):b.activate(contract.preview())
            write.assert_not_called();rollback.assert_not_called()

    def test_activation_failure_rolls_back_only_transaction(self):
        files=b.units(contract.preview(),1234)
        def write(path,raw,created):created.append(path)
        with patch.object(b,"preflight",return_value=(1234,"baseline",files)), \
             patch.object(b,"write_new",side_effect=write), \
             patch.object(b,"run",return_value=b""), \
             patch.object(b,"protected",return_value="baseline"), \
             patch.object(b,"table_present",return_value=False), \
             patch.object(b,"ports",return_value=[]), \
             patch.object(b,"verify_fence",side_effect=b.Refused("FENCE_FAILED")), \
             patch.object(b,"rollback") as rollback:
            with self.assertRaisesRegex(b.Refused,"FENCE_FAILED"):b.activate(contract.preview())
            rollback.assert_called_once_with(list(files),True,1234,files)

    def test_success_requires_real_probe_callbacks_and_never_claims_public(self):
        files=b.units(contract.preview(),1234)
        def write(path,raw,created):created.append(path)
        with patch.object(b,"preflight",return_value=(1234,"baseline",files)), \
             patch.object(b,"write_new",side_effect=write), \
             patch.object(b,"run",return_value=b"") as run, \
             patch.object(b,"protected",return_value="baseline"), \
             patch.object(b,"table_present",return_value=False), \
             patch.object(b,"ports",side_effect=[[],[("127.0.0.1:7357","owned")]]), \
             patch.object(b,"verify_fence") as fence, \
             patch.object(b,"uid_probe") as probe, \
             patch.object(b,"unit",return_value={"ActiveState":"active"}), \
             patch.object(b,"rollback") as rollback:
            got=b.activate(contract.preview())
            self.assertTrue(got["bridge_active"])
            self.assertFalse(got["candidate_service_network_confinement_qualified"])
            self.assertFalse(got["fence_continuous_enforcement_qualified"])
            self.assertFalse(got["actual_native_smtp_data_scan_verified"])
            self.assertFalse(got["boot_enable_performed"])
            self.assertFalse(got["public_cutover"])
            self.assertEqual([x.args for x in probe.call_args_list],
                             [("kmjmailprd","allowed"),("nobody","denied")])
            self.assertEqual(fence.call_count,2)
            rollback.assert_not_called()
            calls=[x.args[0] for x in run.call_args_list]
            self.assertIn([b.SYSTEMCTL,"start",b.SOCKET],calls)
            self.assertFalse(any("enable" in x or "restart" in x for x in calls))


    def test_generated_unit_mainpid_zero_requires_unique_cgroup_holder(self):
        state={"ActiveState":"active","SubState":"running","MainPID":"0",
               "ControlGroup":b.MILTER_CGROUP}
        identity=("pinned-process", "9931")
        with patch.object(b,"unix_milter_inode",return_value="9931"), \
             patch.object(b,"cgroup_pids",return_value=(71,72)), \
             patch.object(b,"fds",side_effect=lambda p:{"9931"} if p==72 else set()), \
             patch.object(b,"milter_identity",return_value=identity):
            self.assertEqual(b.resolve_milter(state),(72,identity))
            self.assertEqual(b.resolve_milter(dict(state,MainPID="72")),(72,identity))
            for bad in (dict(state,MainPID="71"),dict(state,ControlGroup="/other"),
                        dict(state,ActiveState="inactive"),dict(state,MainPID="unknown")):
                with self.assertRaises(b.Refused):b.resolve_milter(bad)

    def test_generated_unit_refuses_zero_duplicate_or_drifting_listener(self):
        state={"ActiveState":"active","SubState":"running","MainPID":"0",
               "ControlGroup":b.MILTER_CGROUP}
        with patch.object(b,"unix_milter_inode",return_value="9931"), \
             patch.object(b,"cgroup_pids",return_value=(71,72)):
            for sockets in (set(),{"9931"}):
                with patch.object(b,"fds",return_value=sockets):
                    with self.assertRaises(b.Refused):b.resolve_milter(state)
            with patch.object(b,"fds",side_effect=lambda p:{"9931"} if p==72 else set()), \
                 patch.object(b,"milter_identity",return_value=("other","9932")):
                with self.assertRaises(b.Refused):b.resolve_milter(state)
        with patch.object(b,"unix_milter_inode",return_value="9931"), \
             patch.object(b,"cgroup_pids",side_effect=[(71,72),(71,)]), \
             patch.object(b,"fds",side_effect=lambda p:{"9931"} if p==72 else set()), \
             patch.object(b,"milter_identity",return_value=("process","9931")):
            with self.assertRaises(b.Refused):b.resolve_milter(state)

if __name__=="__main__":unittest.main()
