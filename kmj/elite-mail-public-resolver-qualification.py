#!/usr/bin/python3
"""Bounded read-only TCP resolver qualification, under actual native UID.

The separate signed host driver must verify the dedicated candidate UID,
installed helper, local resolver ownership and firewall before invoking.
No DNS configuration, public listeners, SMTP submission, service restart,
resolver provisioning or native delivery authorization is performed here.

Fixed root DNSKEY positive and intentionally bogus DNSSEC test (ICANN),
including CD comparison to distinguish actual validation from a broken
resolver. The same seccomp/Landlock primitive used by the native binary
is applied before DNS and libc getaddrinfo. The latter is relevant to the
pinned native HTTPS PublicResolver, which calls ToSocketAddrs; its ability
to resolve under TCP-only confinement is a distinct prerequisite.
Spamhaus commercial eligibility is NOT assumed; DNSBL qualification is
separate, and cannot be inferred from successful ordinary DNS lookups.
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import types

SELF=Path("/usr/local/libexec/kmj-mail-engine/elite-mail-public-resolver-qualification.py")
NET=SELF.with_name("elite-private-network-confinement.py")
NET_BLOB="39b759aef733485796558defc59e7c1999f20adb"
ACCOUNT="kmjmailprd"
UNIT="kmj-mail-public-resolver-qualification.service"
RESOLVER=("127.0.0.53",53)
ROOT=(".",48)
BOGUS=("www.dnssec-failed.org.",1)
NSS=("example.com.",1)
QUESTIONS=(ROOT,BOGUS,NSS)
MAX_WIRE=65535
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(d):return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
def name_wire(name):
    need(name in {q[0] for q in QUESTIONS},"RESOLVER_FIXED_QUESTION")
    return b"".join(bytes((len(x),))+x.encode("ascii") for x in name.rstrip(".").split(".") if x)+b"\0"
def query_wire(question,ident,cd=False):
    need(question in QUESTIONS and type(ident) is int and 0<=ident<=65535 and type(cd) is bool,
         "RESOLVER_QUERY_SCOPE")
    need(not cd or question==BOGUS,"RESOLVER_CD_CONTROL_SCOPE")
    # RD+AD, optionally CD; OPT with DO, no arbitrary option or payload.
    flags=0x0120|(0x0010 if cd else 0)
    return (struct.pack("!6H",ident,flags,1,0,0,1)+name_wire(question[0])+
            struct.pack("!HH",question[1],1)+b"\0"+struct.pack("!HHIH",41,1232,0x8000,0))
def parse_name(raw,offset):
    need(type(offset) is int and 0<=offset<len(raw),"RESOLVER_NAME_OFFSET")
    pos=offset;end=None;labels=[];seen=set()
    for _ in range(128):
        need(pos<len(raw) and pos not in seen,"RESOLVER_NAME_LOOP")
        seen.add(pos);n=raw[pos];pos+=1
        if n==0:
            value=".".join(labels)+"."
            need(len(value)<=254,"RESOLVER_NAME_BOUND")
            return value,end if end is not None else pos
        if n&0xc0==0xc0:
            need(pos<len(raw),"RESOLVER_NAME_POINTER")
            target=((n&0x3f)<<8)|raw[pos]
            need(target<pos-1,"RESOLVER_NAME_FORWARD_POINTER")
            if end is None:end=pos+1
            pos=target;continue
        need(0<n<=63 and pos+n<=len(raw),"RESOLVER_NAME_LABEL")
        label=raw[pos:pos+n]
        need(re.fullmatch(rb"[A-Za-z0-9_-]{1,63}",label),"RESOLVER_NAME_LABEL")
        labels.append(label.decode("ascii").lower());pos+=n
    raise Refused("RESOLVER_NAME_BOUND")
def parse_reply(raw,question,ident,cd=False):
    need(type(raw) is bytes and 12<=len(raw)<=MAX_WIRE and question in QUESTIONS,
         "RESOLVER_REPLY_BOUND")
    xid,flags,qd,an,ns,ar=struct.unpack_from("!6H",raw)
    need(xid==ident and flags&0x8000 and not flags&0x7800 and not flags&0x0200
         and flags&0x0100 and flags&0x0080 and bool(flags&0x10)==cd and qd==1
         and an+ns+ar<=512,"RESOLVER_REPLY_HEADER")
    name,pos=parse_name(raw,12)
    need(pos+4<=len(raw) and name==question[0]
         and struct.unpack_from("!HH",raw,pos)==(question[1],1),"RESOLVER_QUESTION_DRIFT")
    pos+=4;answers=[];extended=0;opt_count=0
    for section,count in enumerate((an,ns,ar)):
        for _ in range(count):
            owner,pos=parse_name(raw,pos)
            need(pos+10<=len(raw),"RESOLVER_RECORD_HEADER")
            kind,cls,ttl,length=struct.unpack_from("!HHIH",raw,pos);pos+=10
            need(pos+length<=len(raw),"RESOLVER_RECORD_BOUND")
            data=raw[pos:pos+length];pos+=length
            if kind==41:
                need(section==2 and owner=="." and opt_count==0,"RESOLVER_OPT_SCOPE")
                opt_count+=1;extended=ttl>>24
            if section==0:
                need(cls==1,"RESOLVER_ANSWER_CLASS")
                if kind==1:need(length==4,"RESOLVER_A_RECORD_LENGTH")
                answers.append((owner,kind,data))
    need(pos==len(raw),"RESOLVER_TRAILING_BYTES")
    return {"rcode":(extended<<4)|(flags&15),"ad":bool(flags&0x20),"answers":answers}
def exact_read(sock,n):
    need(type(n) is int and 0<n<=MAX_WIRE,"RESOLVER_FRAME_BOUND")
    chunks=[];remain=n
    while remain:
        b=sock.recv(remain);need(bool(b),"RESOLVER_FRAME_EOF")
        chunks.append(b);remain-=len(b)
    return b"".join(chunks)
def lookup(question,cd=False):
    ident=secrets.randbits(16);wire=query_wire(question,ident,cd)
    with socket.create_connection(RESOLVER,timeout=5) as sock:
        sock.settimeout(5)
        need(sock.getsockname()[0].startswith("127.") and sock.getpeername()==RESOLVER,
             "RESOLVER_LOCAL_TCP_PEER")
        sock.sendall(struct.pack("!H",len(wire))+wire)
        size=struct.unpack("!H",exact_read(sock,2))[0]
        raw=exact_read(sock,size)
    return parse_reply(raw,question,ident,cd)
def addresses(reply,question):
    need(reply["rcode"]==0,"RESOLVER_A_RCODE")
    rows=[ipaddress.IPv4Address(data) for owner,kind,data in reply["answers"]
          if owner==question[0] and kind==1]
    need(1<=len(rows)<=16 and len(set(rows))==len(rows)
         and all(a.is_global and not a.is_multicast for a in rows),"RESOLVER_PUBLIC_A_RECORDS")
    return {str(a) for a in rows}
def qualify(lookup_fn,os_lookup):
    root=lookup_fn(ROOT)
    need(root["rcode"]==0 and root["ad"] is True and
         any(n=="." and t==48 and len(v)>4 for n,t,v in root["answers"])
         and any(n=="." and t==46 and len(v)>18 and v[:2]==b"\0\x30" for n,t,v in root["answers"]),
         "RESOLVER_DNSSEC_POSITIVE")
    bad=lookup_fn(BOGUS)
    need(bad["rcode"]==2 and bad["ad"] is False and not bad["answers"],
         "RESOLVER_DNSSEC_BOGUS_NOT_REJECTED")
    control=lookup_fn(BOGUS,True)
    need(control["ad"] is False and bool(addresses(control,BOGUS)),
         "RESOLVER_DNSSEC_BOGUS_CONTROL_UNAVAILABLE")
    expected=addresses(lookup_fn(NSS),NSS)
    rows=os_lookup(NSS[0],443,socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP)
    need(type(rows) is list and 1<=len(rows)<=64 and all(
         r[0]==socket.AF_INET and r[1]==socket.SOCK_STREAM and r[2]==socket.IPPROTO_TCP
         and r[4][1]==443 for r in rows),"RESOLVER_OS_LOOKUP_SCOPE")
    actual={r[4][0] for r in rows}
    need(actual==expected,"RESOLVER_OS_AND_TCP_DNS_DISAGREE")
    return {"scope":"ACTUAL_NATIVE_UID_TCP_RESOLVER_BEHAVIOR_ONLY",
        "local_tcp_dns_verified":True,"dnssec_positive_ad_verified":True,
        "dnssec_bogus_rejected_and_cd_control_verified":True,
        "os_ipv4_getaddrinfo_under_tcp_confinement_verified":True,
        "dnsbl_compatibility_verified":False,"native_dane_verified":False,
        "native_mta_sts_verified":False,"external_delivery_verified":False,
        "public_cutover":False,"production_ready":False}
def trusted(path,mode):
    for parent in reversed(path.parents):
        s=parent.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
                               "RESOLVER_SOURCE_PARENT")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=262144,"RESOLVER_SOURCE_FILE")
        raw=f.read(262145)
    need(len(raw)==s.st_size,"RESOLVER_SOURCE_DRIFT")
    return raw
def child(expected_helper):
    acct=pwd.getpwnam(ACCOUNT)
    need(Path(__file__)==SELF and socket.gethostname().split(".")[0]=="KMJ-elite"
         and os.getuid()==os.geteuid()==acct.pw_uid!=0 and os.getgid()==os.getegid()==acct.pw_gid
         and (Path("/proc/self/cgroup").read_text())=="0::/system.slice/"+UNIT+"\n"
         and os.environ.get("RES_OPTIONS")=="use-vc" and sha(trusted(SELF,0o444))==expected_helper,
         "RESOLVER_CHILD_IDENTITY")
    raw=trusted(NET,0o444)
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==NET_BLOB,
         "RESOLVER_NETWORK_PRIMITIVE_PIN")
    net=types.ModuleType("kmj_pinned_network");net.__file__=str(NET)
    exec(compile(raw,str(NET),"exec"),net.__dict__)
    # The transient test may not bind any listening ports under systemd.
    # Landlock requires a nonempty bind list; port 65535 is ALSO denied by
    # the systemd SocketBindDeny=any property. Only TCP/53 connect allowed.
    net.restrict_network((65535,),(53,))
    return qualify(lookup,socket.getaddrinfo)
def argv(expected_helper):
    need(type(expected_helper) is str and re.fullmatch("[a-f0-9]{64}",expected_helper),
         "RESOLVER_HELPER_PIN")
    return ["/usr/bin/systemd-run","--quiet","--wait","--pipe","--collect","--unit="+UNIT,
        "--property=Type=exec","--property=User="+ACCOUNT,"--property=Group="+ACCOUNT,
        "--property=NoNewPrivileges=yes","--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=","--property=IPAddressDeny=any",
        "--property=IPAddressAllow=127.0.0.53/32","--property=SocketBindDeny=any",
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET","--property=ProtectSystem=strict",
        "--property=ProtectHome=yes","--property=PrivateTmp=yes","--property=PrivateDevices=yes",
        "--property=ProtectKernelTunables=yes","--property=ProtectKernelModules=yes",
        "--property=ProtectControlGroups=yes","--property=RuntimeMaxSec=45s",
        "--setenv=RES_OPTIONS=use-vc","/usr/bin/python3","-I","-B",str(SELF),
        "--qualified-child",expected_helper]
def rehearse(guard,*,expected_helper_sha256):
    need(os.getuid()==os.geteuid()==0 and Path(__file__)==SELF
         and socket.gethostname().split(".")[0]=="KMJ-elite" and callable(guard)
         and guard() is True,"RESOLVER_SIGNED_DRIVER_REQUIRED")
    own=trusted(SELF,0o444)
    need(sha(own)==expected_helper_sha256,"RESOLVER_HELPER_PIN")
    p=subprocess.run(argv(expected_helper_sha256),stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,timeout=60,check=False)
    need(p.returncode==0 and 0<len(p.stdout)<=4096,"RESOLVER_SYSTEMD_QUALIFICATION")
    def unique(rows):
        d={}
        for k,v in rows:
            need(k not in d,"RESOLVER_DUPLICATE_JSON");d[k]=v
        return d
    d=json.loads(p.stdout,object_pairs_hook=unique)
    expected={"scope":"ACTUAL_NATIVE_UID_TCP_RESOLVER_BEHAVIOR_ONLY",
        "local_tcp_dns_verified":True,"dnssec_positive_ad_verified":True,
        "dnssec_bogus_rejected_and_cd_control_verified":True,
        "os_ipv4_getaddrinfo_under_tcp_confinement_verified":True,
        "dnsbl_compatibility_verified":False,"native_dane_verified":False,
        "native_mta_sts_verified":False,"external_delivery_verified":False,
        "public_cutover":False,"production_ready":False}
    need(type(d) is dict and set(d)==set(expected)
         and all(type(d[k]) is type(v) and d[k]==v for k,v in expected.items())
         and guard() is True and trusted(SELF,0o444)==own,"RESOLVER_QUALIFICATION_DRIFT")
    return d
if __name__=="__main__":
    try:
        need(len(sys.argv)==3 and sys.argv[1]=="--qualified-child","RESOLVER_SIGNED_DRIVER_REQUIRED")
        print(json.dumps(child(sys.argv[2]),sort_keys=True),flush=True)
    except Exception as e:
        code=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",code):code="RESOLVER_REFUSED"
        print("KMJ_NATIVE_RESOLVER_QUALIFICATION_BLOCKED="+code,flush=True);sys.exit(2)
