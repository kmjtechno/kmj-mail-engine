"""Offline policy/transport contracts; never start the host probe in tests."""
import errno
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("probe",Path(__file__).with_name(
    "elite-mail-clamav-confined-probe.py"))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class Wire:
    def __init__(self,raw):self.raw=raw;self.sent=[]
    def sendall(self,raw):self.sent.append(raw)
    def recv(self,n):
        out=self.raw[:min(n,3)];self.raw=self.raw[len(out):];return out

class ConfinedProbeTests(unittest.TestCase):
    def test_only_milter_port_added_and_no_scope_override(self):
        self.assertEqual(p.connect_ports("original"),(55433,))
        self.assertEqual(p.connect_ports("prospective"),(55433,7357))
        for mode in ("public","any","original;anything"):
            with self.assertRaises(p.Refused):p.connect_ports(mode)
        for port in (0,25,7357,55433,38443,3528,True,65536):
            with self.assertRaises(p.Refused):p.validate_control_port(port)

    def test_command_uses_fixed_nonroot_restrictions_and_credentials(self):
        name="kmj-mail-milter-probe-"+"a"*24+".service"
        source=Path("/root/review/elite-mail-clamav-confined-probe.py")
        args=p.service_command(name,source,"prospective",45678)
        for prop in ("User=kmjmailprd","Group=kmjmailprd","NoNewPrivileges=yes",
                     "ProtectSystem=strict","ProtectHome=yes","CapabilityBoundingSet=",
                     "IPAddressDeny=any","IPAddressAllow=127.0.0.1/32",
                     "SocketBindDeny=any","SocketBindAllow=ipv4:tcp:3527",
                     "SocketBindAllow=ipv4:tcp:3993","SocketBindAllow=ipv4:tcp:38443",
                     "LoadCredential=probe.py:"+str(source),
                     "InaccessiblePaths="+str(p.ETC)+" "+str(p.DATA)+" "+str(p.RUNTIME)):
            self.assertIn(prop,args)
        self.assertEqual(args[-4:],["/run/credentials/"+name+"/probe.py",
                                   "--child","prospective","45678"])
        for bad in ("postfix.service","../x.service","kmj-mail-milter-probe-a.service"):
            with self.assertRaises(p.Refused):p.service_command(bad,source,"original",45678)

    def test_permission_denial_not_connection_refusal(self):
        for number in (errno.EACCES,errno.EPERM):
            p.denied(Mock(side_effect=OSError(number,"denied")),"X")
        for number in (errno.ECONNREFUSED,errno.ETIMEDOUT,errno.EADDRINUSE):
            with self.assertRaisesRegex(p.Refused,"X_ERRNO"):
                p.denied(Mock(side_effect=OSError(number,"other")),"X")
        with self.assertRaisesRegex(p.Refused,"X_ALLOWED"):
            p.denied(lambda:None,"X")

    def test_negotiation_no_mail_commands(self):
        wire=Wire(struct.pack("!IBIII",13,ord("O"),6,1,0x42))
        self.assertEqual(p.negotiate(wire),6)
        self.assertEqual(wire.sent,[struct.pack("!IBIII",13,ord("O"),6,0xff,0x42),
                                    b"\x00\x00\x00\x01Q"])
        for bad in (b"",struct.pack("!I",128),
                    struct.pack("!IBIII",13,ord("c"),6,1,0)):
            with self.assertRaises(p.Refused):p.negotiate(Wire(bad))

    def test_receipt_only_exact_transport_proof(self):
        for mode,version in (("original",None),("prospective",6)):
            doc=p.expected_result(mode,4,version)
            def raw(obj):return (p.MARKER+json.dumps(obj)+"\n").encode()
            self.assertEqual(p.parse_receipt(raw(doc),mode),doc)
            for change in ({"native_smtp_data_verified":True},
                           {"unrelated_tcp_connect":"PASS"},
                           {"postgres_tcp_connect":"DENIED"},
                           {"landlock_abi":3},{"production_ready":True}):
                with self.subTest(change=change),self.assertRaises(p.Refused):
                    p.parse_receipt(raw(dict(doc,**change)),mode)
            with self.assertRaises(p.Refused):p.parse_receipt(raw(doc)*2,mode)

    def test_transient_existing_name_never_started_or_stopped(self):
        source=Path("/root/review/elite-mail-clamav-confined-probe.py")
        with patch.object(p.subprocess,"run",return_value=Mock(
                returncode=0,stdout=b"LoadState=loaded\nActiveState=active\n")) as run:
            with self.assertRaisesRegex(p.Refused,"PROBE_TRANSIENT_NAME_COLLISION"):
                p.run_child(source,"original",45678)
            self.assertEqual(run.call_count,1)

    def test_live_probe_requires_fence_and_exact_installed_files(self):
        bridge=Mock();bridge.ports.return_value=[("127.0.0.1:7357","owner")]
        bridge.units.return_value={Path("/etc/example"):b"expected"}
        bridge.read_root.return_value=b"expected";bridge.protected.return_value="baseline"
        self.assertEqual(p.bridge_snapshot(bridge,{},1234),"baseline")
        bridge.verify_fence.assert_called_once_with(1234)
        bridge.verify_bridge_units.assert_called_once_with(True)
        bridge.read_root.return_value=b"drift"
        with self.assertRaisesRegex(p.Refused,"PROBE_BRIDGE_FILE_DRIFT"):
            p.bridge_snapshot(bridge,{},1234)

if __name__=="__main__":unittest.main()
