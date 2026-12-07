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
             patch.object(b,"verify_unit_files"), \
             patch.object(b,"verify_bridge_units"), \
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
             patch.object(b,"verify_unit_files") as verify_files, \
             patch.object(b,"verify_bridge_units") as units, \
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
            verify_files.assert_called_once_with()
            self.assertEqual([c.args for c in units.call_args_list],[(False,),(True,)])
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


    def test_forked_peer_reciprocal_kernel_connection(self):
        rows=(
            'u_str ESTAB 0 0 * 63842717 * 63774416 users:(("python3",pid=2263198,fd=3))\n'
            'u_str ESTAB 0 0 /var/run/clamav/clamav-milter.ctl 63774416 * 63842717 users:(("clamav-milter",pid=1278326,fd=7))\n'
        )
        self.assertEqual(b.reciprocal_established(rows,"63842717"),"63774416")
        self.assertIsNone(b.reciprocal_established(rows.splitlines()[0],"63842717"))
        for bad in (
            rows.replace("clamav-milter.ctl","other.ctl"),
            rows.replace("63774416 * 63842717","63774416 * 1234"),
            rows+rows.splitlines()[1]+"\n",
            rows+rows.splitlines()[0]+"\n",
            rows.replace("ESTAB","LISTEN"),
        ):
            with self.subTest(bad=bad),self.assertRaises(b.Refused):
                b.reciprocal_established(bad,"63842717")

    def test_historical_peer_requires_specific_exited_root_parent(self):
        state={"MainPID":"0","ControlGroup":b.MILTER_CGROUP}
        with patch.object(b.os.path,"lexists",return_value=False):
            self.assertTrue(b.exited_root_parent((1278325,0,0),1278326,state))
            for peer in ((1,0,0),(0,0,0),(1278326,0,0),(1278325,121,0),
                         (1278325,0,128)):
                self.assertFalse(b.exited_root_parent(peer,1278326,state))
            self.assertFalse(b.exited_root_parent((1278325,0,0),1278326,
                             dict(state,MainPID="1278326")))
            self.assertFalse(b.exited_root_parent((1278325,0,0),1278326,
                             dict(state,ControlGroup="/other")))
        with patch.object(b.os.path,"lexists",return_value=True):
            self.assertFalse(b.exited_root_parent((1278325,0,0),1278326,state))

    def test_forked_peer_requires_live_daemon_accepted_fd_and_stability(self):
        state={"MainPID":"0","ControlGroup":b.MILTER_CGROUP}
        identity=("pinned-process","44498211")
        peer=(1278325,0,0)
        from unittest.mock import MagicMock
        sock=MagicMock()
        sock.getpeername.return_value=str(b.MILTER)
        sock.fileno.return_value=3
        sock.getsockopt.return_value=struct.pack("3i",*peer)
        rows=(b"u_str ESTAB 0 0 * 63842717 * 63774416\n"
              b"u_str ESTAB 0 0 /var/run/clamav/clamav-milter.ctl 63774416 * 63842717\n")
        def owned(p):
            return {"44498211","63774416"} if p==1278326 else {"63842717"}
        with patch.object(b,"unit",return_value=state), \
             patch.object(b,"resolve_milter",return_value=(1278326,identity)), \
             patch.object(b.os.path,"lexists",return_value=False), \
             patch.object(b.os,"getpid",return_value=2263198), \
             patch.object(b.os,"fstat") as fs, \
             patch.object(b,"fds",side_effect=owned), \
             patch.object(b,"run",return_value=rows):
            fs.return_value.st_ino=63842717
            self.assertEqual(b.forked_connection_owner(sock,1278326,identity,peer),"63774416")
            with self.assertRaisesRegex(b.Refused,"BRIDGE_MILTER_CONNECTION_DRIFT"):
                b.forked_connection_owner(sock,1278326,identity,peer,"wrong")
            with patch.object(b,"fds",side_effect=lambda p:{"44498211"} if p==1278326 else {"63842717"}):
                with self.assertRaisesRegex(b.Refused,"BRIDGE_MILTER_CONNECTION_NOT_OWNED"):
                    b.forked_connection_owner(sock,1278326,identity,peer,"63774416")
            with patch.object(b,"resolve_milter",return_value=(1278326,("changed","44498211"))):
                with self.assertRaisesRegex(b.Refused,"BRIDGE_MILTER_DRIFT"):
                    b.forked_connection_owner(sock,1278326,identity,peer)


    def unit_record(self,name,active=False,socket_running=False):
        data={"Id":name,"LoadState":"loaded",
              "ActiveState":"active" if active else "inactive",
              "SubState":"dead","InvocationID":"a"*32 if active else "",
              "UnitFileState":"static","FragmentPath":str(b.UNIT_DIR/name),
              "DropInPaths":"","NeedDaemonReload":"no"}
        if name==b.SOCKET:
            data.update(Listen="127.0.0.1:7357 (Stream)",Accept="no",Triggers=b.SERVICE)
            if active:data["SubState"]="running" if socket_running else "listening"
        else:
            data.update(MainPID="1234" if active and name!=b.FENCE else "0",
                        ControlGroup="/system.slice/"+name if active else "")
            if active:data["SubState"]="exited" if name==b.FENCE else "running"
        return data

    def pack_unit(self,data):
        return "".join(k+"="+v+"\n" for k,v in data.items()).encode("ascii")

    def test_missing_generic_units_have_no_service_or_socket_properties(self):
        for name in (b.SOCKET,b.SERVICE,b.FENCE):
            data={"Id":name,"LoadState":"not-found","ActiveState":"inactive","SubState":"dead"}
            self.assertEqual(b.parse_unit(name,self.pack_unit(data)),data)
            for drift in ({"ActiveState":"active"},{"SubState":"failed"},
                          {"FragmentPath":"/unexpected"},{"InvocationID":"a"*32},
                          {"Id":"some-other.service"}):
                with self.subTest(name=name,drift=drift),self.assertRaises(b.Refused):
                    b.parse_unit(name,self.pack_unit(dict(data,**drift)))
        absent={"Id":b.MILTER_UNIT,"LoadState":"not-found",
                "ActiveState":"inactive","SubState":"dead"}
        with self.assertRaises(b.Refused):
            b.parse_unit(b.MILTER_UNIT,self.pack_unit(absent))

    def test_loaded_socket_never_requires_mainpid_or_controlgroup(self):
        data=self.unit_record(b.SOCKET,True)
        with patch.object(b,"run",return_value=self.pack_unit(data)) as run:
            self.assertEqual(b.unit(b.SOCKET),data)
            args=run.call_args.args[0]
            self.assertIn("--all",args)
            props=next(x for x in args if x.startswith("--property=")).split("=",1)[1].split(",")
            self.assertIn("Listen",props)
            self.assertNotIn("MainPID",props)
            self.assertNotIn("ControlGroup",props)
        data["LoadState"]="masked"
        with self.assertRaises(b.Refused):
            b.parse_unit(b.SOCKET,self.pack_unit(data))

    def test_loaded_service_requires_exact_properties(self):
        data=self.unit_record(b.SERVICE,True)
        self.assertEqual(b.parse_unit(b.SERVICE,self.pack_unit(data)),data)
        for key in ("MainPID","ControlGroup","InvocationID","FragmentPath"):
            with self.subTest(key=key),self.assertRaises(b.Refused):
                b.parse_unit(b.SERVICE,self.pack_unit({k:v for k,v in data.items() if k!=key}))
        with self.assertRaises(b.Refused):
            b.parse_unit(b.SERVICE,self.pack_unit(data)+b"MainPID=1234\n")
        with self.assertRaises(b.Refused):
            b.parse_unit(b.SERVICE,self.pack_unit(dict(data,MainPID="unknown")))

    def test_effective_bridge_units_prestart_and_active_readback(self):
        for active,socket_running in ((False,False),(True,False),(True,True)):
            states={name:self.unit_record(name,active,socket_running)
                    for name in (b.SOCKET,b.SERVICE,b.FENCE)}
            with patch.object(b,"unit",side_effect=lambda name:states[name]):
                b.verify_bridge_units(active)
                states[b.SOCKET]["Listen"]="0.0.0.0:7357 (Stream)"
                with self.assertRaisesRegex(b.Refused,"BRIDGE_SOCKET_EFFECTIVE_CONFIG"):
                    b.verify_bridge_units(active)
                states[b.SOCKET]["Listen"]="127.0.0.1:7357 (Stream)"
                states[b.SERVICE]["DropInPaths"]="/unexpected"
                with self.assertRaisesRegex(b.Refused,"BRIDGE_UNIT_EFFECTIVE_PROXY"):
                    b.verify_bridge_units(active)


    def generated_state(self):
        return {"LoadState":"loaded","ActiveState":"active",
                "NeedDaemonReload":"no","UnitFileState":"generated",
                "FragmentPath":str(b.GENERATED_MILTER)}

    def test_generated_milter_verification_includes_fixed_generator_paths(self):
        state=self.generated_state()
        def exists(p):
            return p in (*b.GENERATOR_DIRS,b.GENERATED_MILTER)
        with patch.object(b,"unit",return_value=state), \
             patch.object(b.os.path,"lexists",side_effect=exists), \
             patch.object(b,"trusted_dir") as directory, \
             patch.object(b,"read_root",return_value=b"generated bytes"), \
             patch.object(b.subprocess,"run",return_value=Mock(returncode=0,stdout=b"")) as run:
            b.verify_unit_files()
            args=run.call_args.args[0]
            self.assertEqual(args,b.unit_verify_command())
            self.assertEqual(run.call_args.kwargs["env"]["SYSTEMD_UNIT_PATH"],
                "/run/systemd/generator.early:/run/systemd/generator:/run/systemd/generator.late:")
            self.assertEqual([c.args for c in directory.call_args_list],
                             [(d,) for d in b.GENERATOR_DIRS])
            self.assertNotIn("SYSTEMD_UNIT_PATH",b.ENV)
            with self.assertRaisesRegex(b.Refused,"BRIDGE_VERIFY_COMMAND_SCOPE"):
                b.run([b.SYSTEMCTL,"start",b.SOCKET],generated_verify=True)

    def test_generated_milter_verification_refuses_wrong_path_shadow_and_drift(self):
        state=self.generated_state()
        with patch.object(b,"unit",return_value=dict(state,FragmentPath="/other/unit")), \
             patch.object(b,"run") as run:
            with self.assertRaisesRegex(b.Refused,"BRIDGE_VERIFY_GENERATED_FRAGMENT"):
                b.verify_unit_files()
            run.assert_not_called()
        with patch.object(b,"unit",return_value=state), \
             patch.object(b.os.path,"lexists",return_value=True), \
             patch.object(b,"trusted_dir"),patch.object(b,"run") as run:
            with self.assertRaisesRegex(b.Refused,"BRIDGE_VERIFY_GENERATED_SHADOW"):
                b.verify_unit_files()
            run.assert_not_called()
        with patch.object(b,"unit",return_value=state), \
             patch.object(b.os.path,"lexists",side_effect=lambda p:p in b.GENERATOR_DIRS), \
             patch.object(b,"trusted_dir"), \
             patch.object(b,"read_root",side_effect=[b"first",b"changed"]), \
             patch.object(b,"run",return_value=b""):
            with self.assertRaisesRegex(b.Refused,"BRIDGE_VERIFY_GENERATED_DRIFT"):
                b.verify_unit_files()

    def test_generated_verifier_nonzero_never_admits(self):
        state=self.generated_state()
        with patch.object(b,"unit",return_value=state), \
             patch.object(b.os.path,"lexists",side_effect=lambda p:p in b.GENERATOR_DIRS), \
             patch.object(b,"trusted_dir"), \
             patch.object(b,"read_root",return_value=b"fixed"), \
             patch.object(b.subprocess,"run",return_value=Mock(returncode=1,stdout=b"")):
            with self.assertRaisesRegex(b.Refused,"BRIDGE_UNIT_VERIFY_GENERATED"):
                b.verify_unit_files()

    def test_native_unit_keeps_default_verification_path(self):
        state=dict(self.generated_state(),UnitFileState="enabled",
                   FragmentPath="/usr/lib/systemd/system/clamav-milter.service")
        with patch.object(b,"unit",return_value=state), \
             patch.object(b.subprocess,"run",return_value=Mock(returncode=0,stdout=b"")) as run:
            b.verify_unit_files()
            self.assertNotIn("SYSTEMD_UNIT_PATH",run.call_args.kwargs["env"])

if __name__=="__main__":unittest.main()
