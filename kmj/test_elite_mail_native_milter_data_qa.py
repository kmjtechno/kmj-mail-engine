"""Direct Milter wire transaction tests. No host socket or email submission."""
import importlib.util
from pathlib import Path
import struct
import unittest

path=Path(__file__).with_name("elite-mail-native-milter-data-qa.py")
spec=importlib.util.spec_from_file_location("native_data_qa",path)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Wire:
    def __init__(self,responses):
        self.data=b"".join(responses);self.sent=[]
    def recv(self,n):
        data=self.data[:min(n,3)];self.data=self.data[len(data):];return data
    def sendall(self,raw):self.sent.append(raw)

def frame(cmd,payload=b""):
    return struct.pack("!I",1+len(payload))+cmd+payload

def options(proto=0,actions=0xff):
    return frame(b"O",struct.pack("!III",6,actions,proto))

def good(action,proto=0):
    stages=tuple(t[0] for t in m.STAGES if not proto&t[1])
    replies=[frame(b"c") for t in m.STAGES if not proto&t[1] and not proto&t[2]]
    return Wire([options(proto),*replies,frame(action)]),stages

class MilterDataWireTests(unittest.TestCase):
    def test_direct_clean_accept_and_eicar_reject(self):
        for mode,body,action in (("clean",m.CLEAN,b"a"),("eicar",m.EICAR,b"r")):
            wire,stages=good(action)
            result=m.transaction(wire,body,mode)
            self.assertEqual(result["final_action"],action.decode())
            self.assertFalse(result["native_smtp_data_verified"])
            cmds=[f[4:5] for f in wire.sent]
            self.assertEqual(cmds,[b"O",*stages,b"E",b"Q"])
            self.assertIn(body,wire.sent[-3])
            for forbidden in (b"postfix",b"@kmjtechno.com",b"@gmail.com"):
                self.assertNotIn(forbidden,b"".join(wire.sent))

    def test_protocol_negotiation_callback_skip_flags(self):
        proto=0x42 # NOHELO and NOEOH, matching the signed native default
        wire,stages=good(b"r",proto)
        result=m.transaction(wire,m.EICAR,"eicar")
        self.assertEqual(result["final_action"],"r")
        self.assertNotIn(b"H",stages)
        self.assertNotIn(b"N",stages)

    def test_unexpected_early_accept_or_quarantine_is_never_success(self):
        for action in (b"a",b"c",b"q",b"t",b"d"):
            wire,_=good(action)
            if action==b"r":
                m.transaction(wire,m.EICAR,"eicar")
            else:
                with self.assertRaisesRegex(m.Refused,"MILTER_DATA_ACTION_EICAR"):
                    m.transaction(wire,m.EICAR,"eicar")
        wire,_=good(b"r")
        with self.assertRaisesRegex(m.Refused,"MILTER_DATA_ACTION_CLEAN"):
            m.transaction(wire,m.CLEAN,"clean")
        wire=Wire([options(),frame(b"a")])
        with self.assertRaisesRegex(m.Refused,"MILTER_EARLY_ACTION"):
            m.transaction(wire,m.EICAR,"eicar")

    def test_clean_temporal_failure_exposes_exact_terminal_without_bypass(self):
        for code,expected in ((b"t","74_EMPTY"),(b"r","72_EMPTY"),
                              (b"q","71_EMPTY"),(b"a",None)):
            wire,_=good(code)
            if expected is None:
                result=m.transaction(wire,m.CLEAN,"clean")
                self.assertEqual(result["final_action"],"a")
            else:
                with self.assertRaisesRegex(
                    m.Refused,"MILTER_DATA_ACTION_CLEAN_ACTUAL_"+expected
                ):
                    m.transaction(wire,m.CLEAN,"clean")
    def test_no_reply_flags_and_header_frames(self):
        proto=0x80|0x1000|0x80000
        wire,stages=good(b"r",proto)
        self.assertEqual(m.transaction(wire,m.EICAR,"eicar")["final_action"],"r")
        self.assertEqual([x[4:5] for x in wire.sent],[b"O",*stages,b"E",b"Q"])

    def test_framing_oversize_and_unknown_inputs_refused(self):
        wire,_=good(b"r")
        for command,payload in ((b"AB",b""),(b"M",b"x"*65536)):
            with self.assertRaises(m.Refused):m.send(wire,command,payload)
        for body,expect in ((m.CLEAN,"eicar"),(m.EICAR,"clean"),(b"arbitrary","eicar")):
            with self.assertRaises(m.Refused):m.transaction(wire,body,expect)
        with self.assertRaises(m.Refused):m.response(Wire([struct.pack("!I",100000)]))

    def test_source_scope_never_opens_smtp_or_writes_mail(self):
        source=path.read_text()
        for text in ("smtplib", "sendmail", "MAIL FROM:", "RCPT TO:", "SMTP_SSL",
                     "systemctl stop", "postconf -e", "nft flush", "delete table"):
            self.assertNotIn(text,source)
        self.assertEqual(str(m.SOCKET),"/run/kmj-mail-native-milter/milter.ctl")
        self.assertEqual(len(m.EICAR),68)

if __name__=="__main__":unittest.main()
