#!/usr/bin/python3
"""Real direct ClamAV-Milter transaction QA, not SMTP or public delivery.

This probes ONLY the dedicated native Milter Unix socket with bounded
synthetic messages. Every request uses Milter V6 framing and the actual
negotiated callback flags. Clean must accept; EICAR must reject, never
quarantine/accept. No Postfix or native Stalwart submission, no mailbox writes.
"""
import json
from pathlib import Path
import pwd
import re
import socket
import struct
import sys

SOCKET=Path("/run/kmj-mail-native-milter/milter.ctl")
USER="clamav"
EICAR=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
# Only the exact standard EICAR test string, never a general payload.
CLEAN=b"KMJ scanner isolated direct Milter qualification - harmless fixture."
STAGES=((b"C",0x1,0x1000),(b"H",0x2,0x2000),(b"M",0x4,0x4000),
        (b"R",0x8,0x8000),(b"T",0x200,0x10000),
        (b"L",0x20,0x80),(b"N",0x40,0x40000),
        (b"B",0x10,0x80000))
# "a" (accept), "r" (reject), "t" (tempfail), "c" (continue).
class Refused(RuntimeError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)

def read_exact(s,n):
    need(type(n) is int and 0<n<=65536,"MILTER_REPLY_SIZE")
    buf=b""
    while len(buf)<n:
        part=s.recv(n-len(buf))
        need(bool(part),"MILTER_EOF")
        buf+=part
    return buf

def send(s,code,payload=b""):
    need(type(code) is bytes and len(code)==1 and
         type(payload) is bytes and len(payload)<=65535,
         "MILTER_TX_FRAME")
    s.sendall(struct.pack("!I",len(payload)+1)+code+payload)

def response(s):
    size=struct.unpack("!I",read_exact(s,4))[0]
    need(1<=size<=65536,"MILTER_REPLY_BOUND")
    frame=read_exact(s,size)
    return frame[:1],frame[1:]

def negotiate(s):
    send(s,b"O",struct.pack("!III",6,0xff,0x42))
    code,data=response(s)
    need(code==b"O" and len(data)==12,"MILTER_NEGOTIATE_REPLY")
    version,actions,protocol=struct.unpack("!III",data)
    need(2<=version<=6 and actions&~0xff==0 and
         protocol&0x20000000==0,"MILTER_NEGOTIATION_FIELDS")
    return protocol

def callback(s,code,body,protocol):
    payload={
        b"C":b"qa.kmj-qualification.test\0"+b"4"+struct.pack("!H",2525)+b"127.0.0.1\0",
        b"H":b"qa.kmj-qualification.test\0",
        b"M":b"<sender@kmj-qualification.test>\0",
        b"R":b"<receiver@kmj-qualification.test>\0",
        b"T":b"",
        b"L":b"Subject\0KMJ private scanner qualification\0",
        b"N":b"",
        b"B":body,
    }
    stage=next((t for t in STAGES if t[0]==code),None)
    need(stage is not None,"MILTER_STAGE_SCOPE")
    _,skipped,no_reply=stage
    if protocol&skipped:
        return "skipped"
    send(s,code,payload[code])
    if protocol&no_reply:
        return "no-reply"
    action,data=response(s)
    need(action==b"c" and not data,"MILTER_EARLY_ACTION")
    return "continue"

def transaction(s,body,expected):
    need((body==CLEAN and expected=="clean") or
         (body==EICAR and expected=="eicar"),
         "MILTER_FIXTURE_SCOPE")
    protocol=negotiate(s)
    # Mirrors pinned Rust Milter client order: DATA before HEADER callbacks.
    for code,_,_ in STAGES:
        callback(s,code,body,protocol)
    send(s,b"E")
    action,data=response(s)
    # Any early accept or returned quarantine is unsafe for the EICAR case.
    # Fail closed. A clean fixture receiving a different terminal action
    # must expose the bounded *code* in the receipt, never message content,
    # milter payloads, user addresses or raw scanner/journal diagnostics.
    # A 't' terminal means defer; never downgrade OnFail=Defer to Accept.
    permitted=(expected=="clean" and action in (b"a",b"c") and not data) or (
        expected=="eicar" and action==b"r" and not data)
    need(permitted,
         "MILTER_DATA_ACTION_"+expected.upper()+"_ACTUAL_"+
         action.hex().upper()+("_WITH_DATA" if data else "_EMPTY"))
    send(s,b"Q")
    return {"fixture":expected,"final_action":action.decode("ascii"),
            "direct_milter_transaction":True,
            "native_smtp_data_verified":False,"public_delivery":False}

def verify_direct():
    acct=pwd.getpwnam(USER)
    # Scope to original dedicated scanner only, never public SMTP/legacy Milter.
    unit="kmj-mail-native-milter.service"
    import subprocess
    state=subprocess.run(["/usr/bin/systemctl","show","--no-pager",
                          "--property=MainPID,ActiveState,SubState","--",unit],
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         stdin=subprocess.DEVNULL,timeout=8)
    need(state.returncode==0,"MILTER_UNIT_QUERY")
    vals=dict(line.split("=",1) for line in
              state.stdout.decode("ascii").splitlines())
    need(vals.get("ActiveState")=="active" and vals.get("SubState")=="running"
         and vals.get("MainPID","").isdigit() and
         int(vals["MainPID"])>1,"MILTER_UNIT_RUNNING")
    pid=int(vals["MainPID"])
    d=SOCKET.parent.lstat();sock=SOCKET.lstat()
    import stat
    need(stat.S_ISDIR(d.st_mode) and stat.S_IMODE(d.st_mode)==0o700
         and d.st_uid==acct.pw_uid and stat.S_ISSOCK(sock.st_mode)
         and sock.st_uid==acct.pw_uid and stat.S_IMODE(sock.st_mode)==0o600,
         "MILTER_SOCKET_IDENTITY")
    result=[]
    for body,name in ((CLEAN,"clean"),(EICAR,"eicar")):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(25);s.connect(str(SOCKET))
            peer,uid,_=struct.unpack("3i",s.getsockopt(
                socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            need(peer==pid and uid==acct.pw_uid,"MILTER_LIVE_PEER")
            result.append(transaction(s,body,name))
    return {"scope":"ACTUAL_DEDICATED_MILTER_FULL_TRANSACTION_ONLY",
            "actual_results":result,"native_smtp_data_verified":False,
            "mailbox_mutation":False,"production_cutover":False}

def probe():
    need(sys.argv[1:]==["--verify-native-milter-direct-only"],
         "MILTER_OWNER_SCOPE")
    return verify_direct()

if __name__=="__main__":
    try:print(json.dumps(probe(),sort_keys=True))
    except BaseException as e:
        code=str(e) if isinstance(e,Refused) else type(e).__name__.upper()
        if not re.fullmatch(r"[A-Z0-9_]{1,128}",code):code=type(e).__name__.upper()
        print("KMJ_NATIVE_MILTER_DATA_QA=BLOCKED_"+code)
        sys.exit(2)
