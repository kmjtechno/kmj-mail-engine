#!/usr/bin/python3
"""Dedicated successor HAProxy profile and real-process readback.

The historical frontdoor/scanner contract is immutable: its generic haproxy
account must never be deployed with the new UID fence. This successor is a
distinct reviewed source package. Only a separately signed host transaction
may provision its account, install a persistent fence and startup guard,
or start the service after exact rollback and port-25 handoff approval.
No standalone installer/start/stop CLI is provided.

The worker starts as the dedicated UID from systemd, with only the low-port
bind capability. There is no privileged HAProxy master, no generic haproxy
account, no daemon fork, no incumbent service edit, and no TLS termination.
"""
import hashlib
import json
import os
import grp
import pwd
from pathlib import Path
import re
import socket
import ssl
import struct
import stat
import subprocess
import sys

ACCOUNT="kmjmailproxy"
UNIT="kmj-mail-public-proxy.service"
FENCE_UNIT="kmj-mail-public-proxy-fence.service"
CGROUP="/system.slice/"+UNIT
BINARY=Path("/usr/sbin/haproxy")
CONFIG=Path("/etc/kmj-mail-engine/public-proxy/haproxy.cfg")
UNIT_PATH=Path("/etc/systemd/system")/UNIT
GUARD=Path("/usr/local/libexec/kmj-mail-engine/elite-public-proxy-start-guard.py")
PUBLIC_IP="150.242.200.81"
TCP=(("smtp25",25,3528),("submission465",465,3529),
     ("submission587",587,3530),("imaps993",993,3994))
PORTS=tuple(x[2] for x in TCP)
PUBLIC_PORTS=tuple(x[1] for x in TCP)
PRIVATE_PORTS=(3527,3993,38443)
ORIGINAL_FRONTDOOR_BLOB="0f7ecb2c3a05c08fa4eeeea2049d95e9b4f4a445"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def root_scope():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PROXY_SERVICE_ELITE_ROOT")
def config():
    lines=["# Dedicated KMJ public mail successor. Signed host start required.",
        "global","    maxconn 128","",
        "defaults","    mode tcp","    timeout connect 5s",
        "    timeout client 5m","    timeout server 5m",""]
    for label,public,backend in TCP:
        long_idle=label=="imaps993"
        lines.extend(["frontend kmj_"+label,
            "    bind "+PUBLIC_IP+":"+str(public),
            *(["    timeout client 31m"] if long_idle else []),
            "    default_backend kmj_"+label+"_backend","",
            "backend kmj_"+label+"_backend",
            *(["    timeout server 31m"] if long_idle else []),
            "    server native 127.0.0.1:"+str(backend)+" send-proxy-v2",""])
    return ("\n".join(lines).rstrip()+"\n").encode("ascii")
def unit():
    return ("[Unit]\nDescription=KMJ dedicated native public mail TCP proxy\n"
            "BindsTo="+FENCE_UNIT+" kmj-mail-engine-production-candidate.service\n"
            "After="+FENCE_UNIT+" kmj-mail-engine-production-candidate.service\n"
            "[Service]\nType=exec\nUser="+ACCOUNT+"\nGroup="+ACCOUNT+"\n"
            "ExecStartPre=+/usr/bin/python3 -I -B "+str(GUARD)+" --authorize-systemd-start\n"
            "ExecStartPre="+str(BINARY)+" -c -f "+str(CONFIG)+"\n"
            "ExecStart="+str(BINARY)+" -db -f "+str(CONFIG)+"\n"
            "NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\n"
            "RestrictAddressFamilies=AF_UNIX AF_INET\n"
            "ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n"
            "PrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n"
            "ProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n"
            "UMask=0077\nRestart=no\nTimeoutStartSec=240s\nTimeoutStopSec=15s\nKillMode=control-group\n").encode("ascii")
def reviewed_frontdoor_blob():
    # A report claiming the historical contract is immutable must verify
    # its actual on-disk blob, not merely repeat an expected SHA constant.
    path=Path(__file__).with_name("elite-mail-public-frontdoor-contract.py")
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=262144,
         "PROXY_SERVICE_FRONTDOOR_FILE")
    raw=path.read_bytes()
    digest=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    need(len(raw)==st.st_size and digest==ORIGINAL_FRONTDOOR_BLOB,
         "PROXY_SERVICE_FRONTDOOR_PIN")
    return digest

def plan(frontdoor,registry,fence):
    """Cross-check independently pinned dependencies; never edit old source."""
    reviewed_frontdoor_blob()
    expected={label:("imap" if public==993 else "smtp",public,backend,
                       public in (465,993)) for label,public,backend in TCP}
    need(frontdoor.TCP==expected and frontdoor.PUBLIC_IP==PUBLIC_IP and
         set(frontdoor.BACKENDS)==set(PORTS) and fence.ACCOUNT==ACCOUNT and
         tuple(fence.PORTS)==PORTS and registry.proxy_specs()==frontdoor.listeners(),
         "PROXY_SERVICE_DEPENDENCY_DRIFT")
    need(not set(PORTS)&set(PRIVATE_PORTS),"PROXY_SERVICE_PRIVATE_PORT_COLLISION")
    cfg,svc=config(),unit()
    need(b"User=kmjmailproxy\n" in svc and b"Group=kmjmailproxy\n" in svc
         and cfg.count(b" send-proxy-v2\n")==4 and b" daemon" not in cfg
         and b" ssl " not in cfg and b" user haproxy" not in cfg
         and b" group haproxy" not in cfg,"PROXY_SERVICE_EXCLUSIVE_ACCOUNT")
    return {"scope":"SOURCE_ONLY_DEDICATED_PUBLIC_PROXY_SUCCESSOR",
            "original_frontdoor_blob":ORIGINAL_FRONTDOOR_BLOB,
            "original_scanner_contract_unchanged":True,
            "dedicated_uid_account":ACCOUNT,"unit_name":UNIT,"fence_unit":FENCE_UNIT,
            "config_path":str(CONFIG),"config_sha256":sha(cfg),
            "unit_sha256":sha(svc),"guard_path":str(GUARD),
            "public_ip":PUBLIC_IP,"public_ports":list(PUBLIC_PORTS),
            "backend_ports":list(PORTS),"private_ports_unchanged":list(PRIVATE_PORTS),
            "signed_start_guard_required":True,"persistent_fence_required":True,
            "exclusive_account_and_socket_readback_required":True,
            "actual_native_restart_required":True,"external_mail_qa_required":True,
            "host_mutation":False,"public_cutover":False,"production_ready":False}
def run(args,code):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=15,env=ENV,check=False)
    need(p.returncode==0 and len(p.stdout)<=1048576,code)
    return p.stdout
def fixed_file(path,mode,bound=262144):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PROXY_SERVICE_FILE_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=bound,
             "PROXY_SERVICE_FILE_IDENTITY")
        raw=f.read(bound+1)
    need(len(raw)==s.st_size,"PROXY_SERVICE_FILE_DRIFT")
    return raw
FIELDS=("Id","LoadState","ActiveState","SubState","MainPID","ControlGroup",
        "FragmentPath","DropInPaths","NeedDaemonReload","User","Group",
        "NoNewPrivileges","Type","ExecStart","CapabilityBoundingSet",
        "AmbientCapabilities","BindsTo","After")
def state():
    raw=run(["/usr/bin/systemctl","show","--all","--no-pager",
             "--property="+",".join(FIELDS),"--",UNIT],"PROXY_SERVICE_UNIT_QUERY")
    d={}
    for line in raw.decode("utf-8","strict").splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in FIELDS and k not in d,"PROXY_SERVICE_UNIT_FIELDS")
        d[k]=v
    need(set(d)==set(FIELDS),"PROXY_SERVICE_UNIT_FIELDS")
    return d
def validate_state(d):
    expected={"Id":UNIT,"LoadState":"loaded","ActiveState":"active","SubState":"running",
        "ControlGroup":CGROUP,"FragmentPath":str(UNIT_PATH),"DropInPaths":"",
        "NeedDaemonReload":"no","User":ACCOUNT,"Group":ACCOUNT,"NoNewPrivileges":"yes",
        "Type":"exec","CapabilityBoundingSet":"cap_net_bind_service",
        "AmbientCapabilities":"cap_net_bind_service"}
    need(type(d) is dict and set(d)==set(FIELDS) and all(d[k]==v for k,v in expected.items())
         and type(d["MainPID"]) is str and re.fullmatch("[1-9][0-9]{0,9}",d["MainPID"])
         and int(d["MainPID"])>1,"PROXY_SERVICE_EFFECTIVE_UNIT")
    need(all(x in d[k].split() for k in ("BindsTo","After")
             for x in (FENCE_UNIT,"kmj-mail-engine-production-candidate.service")),
         "PROXY_SERVICE_DEPENDENCIES")
    cmd=str(BINARY)+" -db -f "+str(CONFIG)
    need(d["ExecStart"].count("{ path=")==1 and
         d["ExecStart"].startswith(("{ path="+str(BINARY)+" ; argv[]= "+cmd+" ;",
                                   "{ path="+str(BINARY)+" ; argv[]="+cmd+" ;"))
         and "ignore_errors=no" in d["ExecStart"],"PROXY_SERVICE_EXEC")
    return int(d["MainPID"])
def instance(pid):
    p=Path("/proc")/str(pid)
    raw=(p/"stat").read_bytes();fields=raw.rsplit(b")",1)[-1].split()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    need(len(raw)<=8192 and len(fields)>19 and fields[19].isdigit() and
         re.fullmatch("[a-f0-9-]{36}",boot),"PROXY_SERVICE_INSTANCE")
    return sha(boot.encode()+b":"+fields[19])
def dedicated_group(uid):
    """Check named dedicated service account/group without assuming uid==gid."""
    need(type(uid) is int and 1<=uid<2**32-1 and uid!=65534,
         "PROXY_SERVICE_UID_SCOPE")
    account=pwd.getpwnam(ACCOUNT)
    group=grp.getgrnam(ACCOUNT)
    gid=group.gr_gid
    need(type(gid) is int and 1<=gid<2**32-1 and gid!=65534
         and account.pw_uid==uid and account.pw_gid==gid
         and grp.getgrgid(gid).gr_name==ACCOUNT,
         "PROXY_SERVICE_GROUP_SCOPE")
    return gid
def check_process_credentials(values,uid,gid):
    wanted={"Uid","Gid","Groups","CapEff","CapPrm","CapBnd","CapAmb","NoNewPrivs"}
    need(type(values) is dict and set(values)==wanted
         and values["Uid"]==[str(uid)]*4
         and values["Gid"]==[str(gid)]*4
         and type(values["Groups"]) is list
         and set(values["Groups"])<={str(gid)}
         and values["NoNewPrivs"]==["1"],
         "PROXY_SERVICE_PROCESS_IDENTITY")
    return True
def process(pid,uid):
    gid=dedicated_group(uid)
    p=Path("/proc")/str(pid);pin=instance(pid)
    binary=BINARY.stat();actual=(p/"exe").stat()
    need(stat.S_ISREG(binary.st_mode) and binary.st_uid==0 and not binary.st_mode&0o022
         and (binary.st_dev,binary.st_ino)==(actual.st_dev,actual.st_ino)
         and os.readlink(p/"exe")==str(BINARY),"PROXY_SERVICE_BINARY_IDENTITY")
    need((p/"cgroup").read_text()=="0::"+CGROUP+"\n",
         "PROXY_SERVICE_PROCESS_CGROUP")
    raw=(p/"status").read_text();values={}
    wanted=("Uid","Gid","Groups","CapEff","CapPrm","CapBnd","CapAmb","NoNewPrivs")
    for line in raw.splitlines():
        k,_,v=line.partition(":")
        if k in wanted:
            need(k not in values,"PROXY_SERVICE_PROCESS_FIELDS");values[k]=v.split()
    check_process_credentials(values,uid,gid)
    # Only CAP_NET_BIND_SERVICE (10) may be effective, permitted, ambient,
    # or in the bounding set. No general root or network administration.
    for key in ("CapEff","CapPrm","CapBnd","CapAmb"):
        need(len(values[key])==1 and re.fullmatch("[0-9a-fA-F]{1,16}",values[key][0])
             and int(values[key][0],16)&~(1<<10)==0,"PROXY_SERVICE_CAPABILITY")
    need(instance(pid)==pin,"PROXY_SERVICE_PROCESS_DRIFT")
    return (pin,binary.st_dev,binary.st_ino)
def listener_rows(raw):
    rows=[]
    for line in raw.decode("ascii","strict").splitlines():
        fields=line.split(maxsplit=5)
        need(len(fields) in (5,6) and fields[0]=="LISTEN","PROXY_SERVICE_SOCKET_FORMAT")
        host,sep,port=fields[3].rpartition(":")
        need(sep and host and port.isdigit() and 0<int(port)<=65535,"PROXY_SERVICE_SOCKET_ADDRESS")
        if host.startswith("[") and host.endswith("]"):host=host[1:-1]
        ids=frozenset(int(x) for x in re.findall(r"\bpid=([0-9]+)(?=[,)\s])",fields[5] if len(fields)==6 else ""))
        rows.append((host,int(port),ids));need(len(rows)<=4096,"PROXY_SERVICE_SOCKET_BOUND")
    return tuple(rows)
def validate_listeners(rows,pid):
    # Every public listener has exactly one owner. Wildcards, duplicate
    # address/port rows, foreign owners and extra service listeners refuse.
    mine=[r for r in rows if pid in r[2] or r[1] in PUBLIC_PORTS]
    need(len(mine)==4 and set(mine)=={(PUBLIC_IP,p,frozenset({pid})) for p in PUBLIC_PORTS},
         "PROXY_SERVICE_PUBLIC_SOCKET_SCOPE")
    return True
def verify_running(fence,guard,*,expected_guard_sha256):
    """Actual readback only, callable from the signed successor host driver.
    This is post-bind evidence, NOT permission to start or stop the incumbent.
    No standalone public verification flags can substitute for this guard.
    """
    root_scope()
    need(callable(guard) and guard() is True and
         type(expected_guard_sha256) is str and re.fullmatch("[a-f0-9]{64}",expected_guard_sha256),
         "PROXY_SERVICE_SIGNED_GUARD")
    need(fixed_file(CONFIG,0o644)==config() and fixed_file(UNIT_PATH,0o644)==unit()
         and sha(fixed_file(GUARD,0o444))==expected_guard_sha256,
         "PROXY_SERVICE_INSTALLED_PIN")
    need(fence.ACCOUNT==ACCOUNT and tuple(fence.PORTS)==PORTS,"PROXY_SERVICE_FENCE_SCOPE")
    uid=fence.identity();rules=fence.observe(uid)
    before=state();pid=validate_state(before);pin=process(pid,uid)
    rows=listener_rows(run(["/usr/bin/ss","-H","-ltnp"],"PROXY_SERVICE_SOCKET_QUERY"))
    validate_listeners(rows,pid)
    need(state()==before and process(pid,uid)==pin and fence.identity()==uid
         and fence.observe(uid)==rules and
         validate_listeners(listener_rows(run(["/usr/bin/ss","-H","-ltnp"],
                                            "PROXY_SERVICE_SOCKET_RECHECK")),pid)
         and guard() is True,"PROXY_SERVICE_RUNNING_DRIFT")
    return {"scope":"ACTUAL_DEDICATED_PROXY_SOCKET_OWNERSHIP_ONLY",
            "dedicated_uid_verified":True,"exact_four_public_listener_owners_verified":True,
            "proxy_fence_exact_readback":True,"tls_passthrough_qa_verified":False,
            "actual_proxy_v2_source_ip_verified":False,"external_delivery_verified":False,
            "production_ready":False,"public_cutover_authorized":False}
SELF=Path("/usr/local/libexec/kmj-mail-engine/elite-mail-public-proxy-service.py")
HOST="mail.kmjtechno.com"
CA="/etc/ssl/certs/ca-certificates.crt"
PROXY_SIGNATURE=b"\r\n\r\n\x00\r\nQUIT\n"
EHLO=b"EHLO kmj-public-proxy-qa.invalid\r\n"
def hex_digest(value):
    need(type(value) is str and re.fullmatch("[a-f0-9]{64}",value),
         "PROXY_BACKEND_CERTIFICATE_PIN")
    return value
def proxy_header(backend):
    need(type(backend) is int and backend in PORTS,"PROXY_BACKEND_PORT")
    # RFC 5737 documentation address; only EHLO/QUIT or a greeting is
    # exchanged. Actual Internet client attribution requires a real witness.
    return struct.pack("!12sBBH4s4sHH",PROXY_SIGNATURE,0x21,0x11,12,
                       socket.inet_aton("198.51.100.17"),
                       socket.inet_aton("127.0.0.1"),44137,backend)
def smtp_reply(stream):
    first=None;lines=[]
    for _ in range(32):
        raw=stream.readline(1025)
        need(type(raw) is bytes and 5<=len(raw)<=1024,"PROXY_BACKEND_SMTP_FRAME")
        match=re.fullmatch(rb"([0-9]{3})([- ])([^\r\n]*)\r\n",raw)
        need(match is not None,"PROXY_BACKEND_SMTP_FRAME")
        code,sep,message=match.groups()
        if first is None:first=code
        need(code==first,"PROXY_BACKEND_SMTP_CODE_DRIFT")
        lines.append(message)
        if sep==b" ":return int(code),lines
    raise Refused("PROXY_BACKEND_SMTP_BOUND")
def hostname_ok(cert):
    san=cert.get("subjectAltName") if type(cert) is dict else None
    need(type(san) in (tuple,list) and 0<len(san)<=128,"PROXY_BACKEND_SAN")
    for row in san:
        if type(row) not in (tuple,list) or len(row)!=2 or row[0]!="DNS":continue
        value=row[1]
        if type(value) is not str or not re.fullmatch("[A-Za-z0-9*.-]{1,253}",value):continue
        name=value.lower()
        if name==HOST:return True
        if name.startswith("*.") and name.count("*")==1:
            suffix=name[2:]
            if HOST.endswith("."+suffix) and HOST.count(".")==suffix.count(".")+1:return True
    raise Refused("PROXY_BACKEND_HOSTNAME")
def peer(tls,expected):
    hostname_ok(tls.getpeercert())
    der=tls.getpeercert(binary_form=True)
    need(type(der) is bytes and 0<len(der)<=65536 and sha(der)==hex_digest(expected)
         and tls.version() in ("TLSv1.2","TLSv1.3"),"PROXY_BACKEND_TLS_IDENTITY")
    return {"public_ca_and_hostname_verified":True,"expected_leaf_sha256":expected,
            "tls_version":tls.version()}
def smtp_greeting(sock):
    with sock.makefile("rb",buffering=0) as stream:
        code,_=smtp_reply(stream);need(code==220,"PROXY_BACKEND_SMTP_GREETING")
def smtp_hello(sock,*,starttls=False):
    with sock.makefile("rb",buffering=0) as stream:
        sock.sendall(EHLO);code,caps=smtp_reply(stream)
        need(code==250,"PROXY_BACKEND_SMTP_EHLO")
        if starttls:
            need(any(x.split(b" ",1)[0].upper()==b"STARTTLS" for x in caps),
                 "PROXY_BACKEND_STARTTLS_MISSING")
            sock.sendall(b"STARTTLS\r\n");code,_=smtp_reply(stream)
            need(code==220,"PROXY_BACKEND_STARTTLS_REFUSED")
        else:
            sock.sendall(b"QUIT\r\n");code,_=smtp_reply(stream)
            need(code==221,"PROXY_BACKEND_SMTP_QUIT")
def probe(backend,sni,expected):
    need(type(sni) is bool and backend in PORTS,"PROXY_BACKEND_SCOPE")
    ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=CA)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    if not sni:ctx.check_hostname=False
    need(ctx.verify_mode==ssl.CERT_REQUIRED,"PROXY_BACKEND_PUBLIC_CA_REQUIRED")
    with socket.create_connection(("127.0.0.1",backend),timeout=6) as sock:
        sock.settimeout(6);sock.sendall(proxy_header(backend))
        starttls=backend in (3528,3530)
        if starttls:
            smtp_greeting(sock);smtp_hello(sock,starttls=True)
        with ctx.wrap_socket(sock,server_hostname=HOST if sni else None) as tls:
            result=peer(tls,expected)
            if backend==3994:
                with tls.makefile("rb",buffering=0) as stream:
                    raw=stream.readline(1025)
                    need(0<len(raw)<=1024 and raw.startswith(b"* OK ") and
                         raw.endswith(b"\r\n") and b"\r" not in raw[:-2] and
                         b"\n" not in raw[:-2],"PROXY_BACKEND_IMAP_GREETING")
            else:
                if not starttls:smtp_greeting(tls)
                smtp_hello(tls)
    return dict(result,backend_port=backend,sni_sent=sni,
                protocol="imap" if backend==3994 else "smtp")
def child_probe(expected):
    # This process is intentionally not root: the firewall admits only the
    # dedicated service UID. No user-controlled peer, message or credential.
    need(Path(__file__)==SELF and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PROXY_BACKEND_INSTALLED_CHILD")
    account=pwd.getpwnam(ACCOUNT)
    need(os.getuid()==os.geteuid()==account.pw_uid!=0 and
         os.getgid()==os.getegid()==account.pw_gid and
         set(os.getgroups())<={account.pw_gid},"PROXY_BACKEND_DEDICATED_CHILD")
    expected=hex_digest(expected)
    return {"scope":"DEDICATED_UID_PROXY_BACKEND_TLS_ONLY",
            "probes":[probe(port,sni,expected) for port in PORTS for sni in (False,True)],
            "mail_submitted":False,"auth_attempted":False,"public_cutover":False}
def validate_probe_result(raw,expected):
    need(type(raw) is bytes and 0<len(raw)<=16384,"PROXY_BACKEND_RESULT_BOUND")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"PROXY_BACKEND_DUPLICATE_JSON");d[k]=v
        return d
    def invalid(_):raise Refused("PROXY_BACKEND_NONFINITE_JSON")
    d=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    need(type(d) is dict and set(d)=={"scope","probes","mail_submitted",
             "auth_attempted","public_cutover"} and
         d["scope"]=="DEDICATED_UID_PROXY_BACKEND_TLS_ONLY" and
         all(d[k] is False for k in ("mail_submitted","auth_attempted","public_cutover")),
         "PROXY_BACKEND_RESULT_SCOPE")
    rows=d["probes"]
    need(type(rows) is list and len(rows)==8,"PROXY_BACKEND_RESULT_COUNT")
    seen=set()
    for r in rows:
        need(type(r) is dict and set(r)=={"backend_port","sni_sent","protocol",
             "public_ca_and_hostname_verified","expected_leaf_sha256","tls_version"}
             and type(r["backend_port"]) is int and r["backend_port"] in PORTS
             and type(r["sni_sent"]) is bool and r["public_ca_and_hostname_verified"] is True
             and r["expected_leaf_sha256"]==hex_digest(expected)
             and r["tls_version"] in ("TLSv1.2","TLSv1.3")
             and r["protocol"]==("imap" if r["backend_port"]==3994 else "smtp"),
             "PROXY_BACKEND_RESULT_ROW")
        key=r["backend_port"],r["sni_sent"]
        need(key not in seen,"PROXY_BACKEND_RESULT_DUPLICATE");seen.add(key)
    need(seen=={(p,s) for p in PORTS for s in (False,True)},"PROXY_BACKEND_RESULT_COVERAGE")
    return d
def prebind_observation(preflight):
    state=preflight.unit(preflight.CANDIDATE)
    recovery=preflight.unit(preflight.RECOVERY)
    need(state["LoadState"]=="loaded" and state["ActiveState"]=="active"
         and state["SubState"]=="running" and recovery["ActiveState"]=="inactive"
         and recovery["MainPID"]=="0","PROXY_BACKEND_CANDIDATE_STATE")
    pid=int(state["MainPID"])
    need(pid>1 and preflight.candidate_identity(pid) and
         (Path("/proc")/str(pid)/"cgroup").read_text()==
         "0::/system.slice/"+preflight.CANDIDATE+"\n","PROXY_BACKEND_CANDIDATE_IDENTITY")
    pin=preflight.process_instance(pid)
    rows=preflight.listeners(preflight.run([preflight.TOOLS["ss"],"-H","-ltnp"]))
    validate_prebind_rows(rows,pid)
    proof=preflight.verified_postfix_owner(rows)
    need(proof is not None,"PROXY_BACKEND_INCUMBENT_OWNER")
    # Private candidate owns seven exact loopback listeners; legacy
    # Postfix still owns public port25. No public proxy binds yet.
    return state,recovery,pin,proof[0],proof[1][proof[0]]
def validate_prebind_rows(rows,pid):
    wanted={(("127.0.0.1"),p,frozenset({pid})) for p in (*PRIVATE_PORTS,*PORTS)}
    observed=[r for r in rows if r[1] in (*PRIVATE_PORTS,*PORTS) or pid in r[2]]
    need(len(observed)==7 and set(observed)==wanted,"PROXY_BACKEND_LISTENER_SCOPE")
    need(any(r[1]==25 and r[0] not in ("127.0.0.1","::1") for r in rows)
         and not any(r[1] in (465,587,993) for r in rows),
         "PROXY_BACKEND_PUBLIC_PREBIND_SCOPE")
def verify_backends(fence,preflight,guard,*,expected_helper_sha256,expected_leaf_sha256):
    """Signed driver calls only after a separately approved native restart.

    The existing root-only native TLS probe would fail under the exclusive
    fence. This adapter runs the fixed read-only probe as the dedicated UID,
    refuses drift and additionally proves that actual backend sockets deny
    root/unrelated UIDs. Not actual external source-IP or delivery evidence.
    """
    root_scope()
    need(callable(guard) and guard() is True and
         sha(fixed_file(SELF,0o444))==hex_digest(expected_helper_sha256),
         "PROXY_BACKEND_SIGNED_HELPER")
    need(fence.ACCOUNT==ACCOUNT and tuple(fence.PORTS)==PORTS,
         "PROXY_BACKEND_FENCE_SCOPE")
    uid=fence.identity();fence.verify_dedicated_idle(uid)
    nft=fence.observe(uid);before=prebind_observation(preflight)
    fence.root_denied()
    need(fence.run(["/usr/sbin/runuser","-u","nobody","--","/usr/bin/python3",
         "-I","-B","-c",fence.PROBE,"denied"],"PROXY_BACKEND_UNRELATED_DENIAL",
         timeout=20)==b"DENIED\n","PROXY_BACKEND_UNRELATED_DENIAL")
    need(guard() is True,"PROXY_BACKEND_LEASE_LOST")
    result=subprocess.run(["/usr/sbin/runuser","-u",ACCOUNT,"--","/usr/bin/python3","-I","-B",
         str(SELF),"--probe-as-dedicated-account",hex_digest(expected_leaf_sha256)],
         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
         timeout=150,env=ENV,check=False)
    need(result.returncode==0,"PROXY_BACKEND_CHILD_FAILED")
    data=validate_probe_result(result.stdout,expected_leaf_sha256)
    need(prebind_observation(preflight)==before and fence.identity()==uid and
         fence.observe(uid)==nft and guard() is True and
         sha(fixed_file(SELF,0o444))==expected_helper_sha256,
         "PROXY_BACKEND_FINAL_DRIFT")
    fence.verify_dedicated_idle(uid)
    return {"scope":"ACTUAL_PRIVATE_FENCED_NATIVE_BACKEND_TLS_ONLY",
            "native_four_proxy_listeners_and_three_private_listeners_verified":True,
            "native_public_tls_sni_and_no_sni_verified":True,
            "root_and_unrelated_uid_denied":True,"incumbent_port25_preserved":True,
            "probes":data["probes"],"actual_external_client_ip_verified":False,
            "external_delivery_verified":False,"public_cutover":False,"production_ready":False}
if __name__=="__main__":
    try:
        need(len(sys.argv)==3 and sys.argv[1]=="--probe-as-dedicated-account",
             "PROXY_SERVICE_SIGNED_HOST_DRIVER_REQUIRED")
        print(json.dumps(child_probe(sys.argv[2]),sort_keys=True),flush=True)
    except Exception as e:
        reason=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",reason):reason="PROXY_SERVICE_REFUSED"
        print("KMJ_PUBLIC_PROXY_SERVICE_BLOCKED="+reason,flush=True)
        sys.exit(2)
