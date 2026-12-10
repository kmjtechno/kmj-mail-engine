"""Offline tests for fixed TCP DNS resolver and native NSS qualification."""
import copy
import importlib.util
import ipaddress
from pathlib import Path
import socket
import struct
import unittest
from unittest.mock import patch
ROOT=Path(__file__).parent
spec=importlib.util.spec_from_file_location("resolver",ROOT/"elite-mail-public-resolver-qualification.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ID=12345
def response(question,flags,records=(),*,ident=ID,extra=b""):
    q=m.name_wire(question[0])+struct.pack("!HH",question[1],1)
    rr=b"".join(b"\xc0\x0c"+struct.pack("!HHIH",kind,1,60,len(value))+value
                for kind,value in records)
    return struct.pack("!6H",ident,flags,1,len(records),0,0)+q+rr+extra
def answer(question,code,ad,records=()):
    return {"rcode":code,"ad":ad,"answers":[(question[0],kind,data) for kind,data in records]}
def ipv4(s):return ipaddress.IPv4Address(s).packed
def baseline():
    return {(m.ROOT,False):answer(m.ROOT,0,True,
                  ((48,b"\x01\x01\x03\x08key"),(46,b"\x00\x30"+b"a"*30))),
            (m.BOGUS,False):answer(m.BOGUS,2,False),
            (m.BOGUS,True):answer(m.BOGUS,0,False,((1,ipv4("93.184.216.34")),)),
            (m.NSS,False):answer(m.NSS,0,False,((1,ipv4("93.184.216.34")),))}
def qualify(rows,addresses=("93.184.216.34",)):
    return m.qualify(lambda q,cd=False:rows[q,cd],
        lambda *args:[(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,"",(ip,443))
                      for ip in addresses])
class ResolverTests(unittest.TestCase):
    def test_fixed_questions_and_edns_do_cd_control(self):
        raw=m.query_wire(m.ROOT,ID)
        self.assertEqual(struct.unpack_from("!6H",raw),(ID,0x0120,1,0,0,1))
        self.assertEqual(raw[-11:],b"\0"+struct.pack("!HHIH",41,1232,0x8000,0))
        self.assertEqual(struct.unpack_from("!H",m.query_wire(m.BOGUS,ID,True),2)[0],0x0130)
        for q,cd in ((("other.invalid.",1),False),(m.ROOT,True),(m.NSS,True)):
            with self.assertRaises(m.Refused):m.query_wire(q,ID,cd)
    def test_dns_wire_requires_exact_question_transaction_and_tcp_complete_response(self):
        raw=response(m.NSS,0x8180,((1,ipv4("93.184.216.34")),))
        d=m.parse_reply(raw,m.NSS,ID)
        self.assertEqual(m.addresses(d,m.NSS),{"93.184.216.34"})
        for bad in (raw[:-1],raw+b"\0",response(m.NSS,0x8380),
                    response(m.NSS,0x8180,ident=ID+1),response(m.BOGUS,0x8180),
                    response(m.NSS,0x8190),response(m.NSS,0x8180,((1,b"\x01"),))):
            with self.assertRaises(m.Refused):m.parse_reply(bad,m.NSS,ID)
        with self.assertRaises(m.Refused):m.parse_name(b"\xc0\x00",0)
        with self.assertRaises(m.Refused):m.parse_name(b"\xc0\x02\x00",0)
    def test_dnssec_positive_bogus_control_and_nss_agreement(self):
        rows=baseline();out=qualify(rows)
        self.assertTrue(out["dnssec_positive_ad_verified"])
        self.assertTrue(out["dnssec_bogus_rejected_and_cd_control_verified"])
        self.assertTrue(out["os_ipv4_getaddrinfo_under_tcp_confinement_verified"])
        for k in ("dnsbl_compatibility_verified","native_dane_verified","native_mta_sts_verified",
                  "external_delivery_verified","public_cutover","production_ready"):
            self.assertFalse(out[k])
        for q,change in (((m.ROOT,False),{"ad":False}),
                         ((m.ROOT,False),{"answers":[]}),
                         ((m.BOGUS,False),{"rcode":3}),
                         ((m.BOGUS,False),{"rcode":0}),
                         ((m.BOGUS,True),{"rcode":2}),
                         ((m.BOGUS,True),{"ad":True}),
                         ((m.NSS,False),{"answers":[(m.NSS[0],1,ipv4("127.0.0.1"))]})):
            bad=copy.deepcopy(rows);bad[q].update(change)
            with self.subTest(q=q,change=change):
                with self.assertRaises(m.Refused):qualify(bad)
        with self.assertRaises(m.Refused):qualify(rows,("8.8.8.8",))
    def test_transient_command_no_external_network_bind_or_udp_permission(self):
        args=m.argv("a"*64)
        for value in ("--unit="+m.UNIT,"--property=User="+m.ACCOUNT,
            "--property=IPAddressDeny=any","--property=IPAddressAllow=127.0.0.53/32",
            "--property=SocketBindDeny=any","--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET","--setenv=RES_OPTIONS=use-vc"):
            self.assertIn(value,args)
        self.assertNotIn("--property=IPAddressAllow=any",args)
        self.assertEqual(args[-2:],["--qualified-child","a"*64])
        with self.assertRaises(m.Refused):m.argv("not-a-hash")
    def test_pinned_historical_network_source(self):
        import hashlib
        raw=(ROOT/m.NET.name).read_bytes()
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),m.NET_BLOB)
    def test_rehearsal_rejects_missing_lease_and_false_delivery_claim(self):
        from types import SimpleNamespace
        helper=b"exact helper";pin=m.sha(helper);result=qualify(baseline())
        with patch.object(m,"__file__",str(m.SELF)),patch.object(m.os,"getuid",return_value=0), \
             patch.object(m.os,"geteuid",return_value=0),patch.object(m.socket,"gethostname",return_value="KMJ-elite"), \
             patch.object(m,"trusted",return_value=helper), \
             patch.object(m.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=m.canonical(result))) as run:
            self.assertEqual(m.rehearse(lambda:True,expected_helper_sha256=pin),result)
            with self.assertRaises(m.Refused):m.rehearse(lambda:False,expected_helper_sha256=pin)
            self.assertEqual(run.call_count,1)
            run.return_value=SimpleNamespace(returncode=0,stdout=m.canonical(dict(result,external_delivery_verified=True)))
            with self.assertRaises(m.Refused):m.rehearse(lambda:True,expected_helper_sha256=pin)
if __name__=="__main__":unittest.main()
