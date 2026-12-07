#!/usr/bin/python3
"""Host-only confinement qualification for the live private Milter bridge.

No native runtime restart, registry write, database login, mail delivery,
owner signature, boot enable or public listener change. Run exact reviewed
bytes from a root-private directory together with the pinned bridge installer
and contract. Two short-lived non-root systemd units exercise the original
and prospective network policies, not the running native binary.
"""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import types
import uuid

BASE=Path("/usr/local/libexec/kmj-mail-engine")
NETWORK=BASE/"elite-private-network-confinement.py"
NETWORK_SHA="6123f2833fb407b1bad9e7961fb5cf6d64fc33bca3d2bfdb4349113e538c3b4c"
PROFILE=BASE/"elite-private-production-candidate.py"
PROFILE_SHA="28980016c708769c0874cc05ebbd0cc6360c8a493567632ba834af2d4a07ee39"
CANDIDATE="kmj-mail-engine-production-candidate.service"
BRIDGE="elite-mail-clamav-loopback-bridge-install.py"
BRIDGE_SHA="350b34ba396325cb192ebcfd8b4fc85bd6d93c0b7115d81a549c186b7804717f"
USER="kmjmailprd"
ETC=Path("/etc/kmj-mail-engine/production-candidate")
DATA=Path("/var/lib/kmj-mail-engine/production-candidate")
RUNTIME=Path("/opt/kmj-mail-engine/production-candidate")
BIND=(3527,3993,38443)
PG=55433
MILTER=7357
SC="/usr/bin/systemctl"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C","SYSTEMD_PAGER":"cat"}
MARKER="KMJ_CONFINED_MILTER_PROBE="
UNIT_RE=re.compile(r"kmj-mail-milter-probe-[a-f0-9]{24}\.service\Z")

class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def root_path(path):
    need(path.is_absolute() and path.resolve()==path,"PROBE_PATH")
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PROBE_TRUSTED_PARENT")

def trusted(path,limit,pin=None,mode=None):
    root_path(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o7022 and 0<s.st_size<=limit
             and (mode is None or stat.S_IMODE(s.st_mode)==mode),
             "PROBE_TRUSTED_FILE")
        raw=f.read(limit+1)
        need(len(raw)==s.st_size and (pin is None or hashlib.sha256(raw).hexdigest()==pin),
             "PROBE_FILE_PIN")
        return raw

def load(path,pin,mode=None):
    raw=trusted(path,262144,pin,mode)
    module=types.ModuleType("kmj_reviewed_probe_dependency")
    module.__file__=str(path)
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module

def connect_ports(mode):
    need(mode in ("original","prospective"),"PROBE_POLICY_SCOPE")
    return (PG,) if mode=="original" else (PG,MILTER)

def validate_control_port(port):
    need(type(port) is int and 1024<=port<=65535
         and port not in (*BIND,PG,MILTER,38444,3528,3529,3530,3994),
         "PROBE_CONTROL_PORT")

def open_tcp(port):
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    s.settimeout(5)
    try:s.connect(("127.0.0.1",port))
    except BaseException:s.close();raise
    return s

def denied(action,code):
    try:
        result=action()
    except OSError as exc:
        need(exc.errno in (errno.EACCES,errno.EPERM),code+"_ERRNO")
    else:
        if isinstance(result,socket.socket):result.close()
        raise Refused(code+"_ALLOWED")

def exact(sock,n):
    raw=b""
    while len(raw)<n:
        chunk=sock.recv(n-len(raw))
        need(bool(chunk),"PROBE_MILTER_EOF")
        raw+=chunk
    return raw

def negotiate(sock):
    # Options negotiation only, identical to the reviewed bridge protocol.
    # No SMTP sender, recipient, MIME payload, or database command.
    sock.sendall(struct.pack("!IBIII",13,ord("O"),6,0xff,0x42))
    need(struct.unpack("!I",exact(sock,4))[0]==13,"PROBE_MILTER_FRAME")
    code,version,actions,protocol=struct.unpack("!BIII",exact(sock,13))
    need(code==ord("O") and 2<=version<=6 and actions&~0xff==0,
         "PROBE_MILTER_NEGOTIATION")
    sock.sendall(b"\x00\x00\x00\x01Q")
    return version

def expected_result(mode,abi,version=None):
    connect_ports(mode)
    need(type(abi) is int and abi>=4,"PROBE_LANDLOCK_ABI")
    need((mode=="original" and version is None) or
         (mode=="prospective" and type(version) is int and 2<=version<=6),
         "PROBE_MILTER_VERSION")
    return {"mode":mode,"landlock_abi":abi,"postgres_tcp_connect":"PASS",
            "milter_tcp_connect":"DENIED" if mode=="original" else "PASS",
            "milter_protocol_version":version,"unrelated_tcp_connect":"DENIED",
            "udp_socket":"DENIED","native_smtp_data_verified":False}

def child(mode,control_port):
    validate_control_port(control_port)
    ports=connect_ports(mode)
    account=pwd.getpwnam(USER)
    need(os.getuid()==os.geteuid()==account.pw_uid!=0
         and os.getgid()==os.getegid()==account.pw_gid,"PROBE_NONROOT_UID")
    cred=os.environ.get("CREDENTIALS_DIRECTORY","")
    d=Path(cred)
    need(d.parent==Path("/run/credentials") and UNIT_RE.fullmatch(d.name)
         and Path(__file__)==d/"probe.py","PROBE_SYSTEMD_CREDENTIAL_SCOPE")
    net=load(NETWORK,NETWORK_SHA,0o444)
    abi=net.restrict_network(BIND,ports)
    # Positive PG transport control only. Never authenticate or issue SQL.
    with open_tcp(PG):pass
    denied(lambda:open_tcp(control_port),"PROBE_UNRELATED_CONNECT")
    denied(lambda:socket.socket(socket.AF_INET,socket.SOCK_DGRAM),
           "PROBE_UDP")
    version=None
    if mode=="original":
        denied(lambda:open_tcp(MILTER),"PROBE_ORIGINAL_MILTER")
    else:
        with open_tcp(MILTER) as s:
            version=negotiate(s)
    return expected_result(mode,abi,version)

def service_command(name,source,mode,control_port):
    need(UNIT_RE.fullmatch(name),"PROBE_UNIT_NAME")
    validate_control_port(control_port);connect_ports(mode)
    need(source.is_absolute() and ":" not in str(source)
         and source.name==Path(__file__).name,"PROBE_SOURCE")
    props=[
        "User="+USER,"Group="+USER,"NoNewPrivileges=yes",
        "CapabilityBoundingSet=","AmbientCapabilities=","PrivateTmp=yes",
        "ProtectSystem=strict","ProtectHome=yes","PrivateDevices=yes",
        "ProtectKernelTunables=yes","ProtectKernelModules=yes",
        "ProtectControlGroups=yes","RestrictSUIDSGID=yes","LockPersonality=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET","IPAddressDeny=any",
        "IPAddressAllow=127.0.0.1/32","SocketBindDeny=any",
        *("SocketBindAllow=ipv4:tcp:"+str(p) for p in BIND),
        "InaccessiblePaths="+str(ETC)+" "+str(DATA)+" "+str(RUNTIME),
        "RuntimeMaxSec=30","TimeoutStopSec=10","KillMode=control-group",
        "LoadCredential=probe.py:"+str(source),
    ]
    args=["/usr/bin/systemd-run","--unit="+name,"--wait","--pipe","--collect",
          "--service-type=exec"]
    for prop in props:args.extend(("-p",prop))
    return args+["/usr/bin/python3","-I","-B",
                 "/run/credentials/"+name+"/probe.py","--child",mode,str(control_port)]

def parse_receipt(raw,mode):
    need(len(raw)<=16384,"PROBE_RECEIPT_BOUND")
    rows=[line[len(MARKER):] for line in raw.decode("ascii").splitlines()
          if line.startswith(MARKER)]
    need(len(rows)==1,"PROBE_RECEIPT_COUNT")
    def unique(pairs):
        out={}
        for key,value in pairs:
            need(key not in out,"PROBE_RECEIPT_DUPLICATE")
            out[key]=value
        return out
    doc=json.loads(rows[0],object_pairs_hook=unique)
    need(type(doc) is dict and type(doc.get("native_smtp_data_verified")) is bool,
         "PROBE_RECEIPT_FIELDS")
    need(doc==expected_result(mode,doc.get("landlock_abi"),
                             doc.get("milter_protocol_version")),
         "PROBE_RECEIPT_VALUE")
    return doc

def run_child(source,mode,control_port):
    name="kmj-mail-milter-probe-"+uuid.uuid4().hex[:24]+".service"
    absent=subprocess.run([SC,"show","--all","--no-pager",
                           "--property=LoadState,ActiveState","--",name],
                          env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=10)
    need(absent.returncode==0 and set(absent.stdout.splitlines())==
         {b"LoadState=not-found",b"ActiveState=inactive"},
         "PROBE_TRANSIENT_NAME_COLLISION")
    try:
        p=subprocess.run(service_command(name,source,mode,control_port),env=ENV,
                         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,timeout=50)
        if p.returncode:
            # Only allow bounded categorical child errors, not arbitrary logs.
            lines=p.stdout.decode("ascii",errors="replace").splitlines()
            for line in lines:
                if re.fullmatch(r"KMJ_CONFINED_MILTER_BLOCKED=[A-Z0-9_]{1,96}",line):
                    print(line,flush=True)
        need(p.returncode==0,"PROBE_"+mode.upper()+"_SERVICE")
        return parse_receipt(p.stdout,mode)
    finally:
        # The generated name is private to this invocation; never stop any
        # incumbent or installed bridge/candidate service.
        subprocess.run([SC,"stop",name],env=ENV,stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       timeout=15)
        state=subprocess.run([SC,"show","--no-pager","--property=ActiveState",
                              "--value",name],env=ENV,stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE,timeout=10)
        need(state.returncode==0 and state.stdout.strip()==b"inactive",
             "PROBE_TRANSIENT_CLEANUP")

def bridge_snapshot(bridge,plan,uid):
    bridge.verify_fence(uid)
    bridge.verify_bridge_units(True)
    for path,raw in bridge.units(plan,uid).items():
        need(bridge.read_root(path,65536)==raw,"PROBE_BRIDGE_FILE_DRIFT")
    rows=bridge.ports()
    need([a for a,_ in rows if a.endswith(":7357")]==["127.0.0.1:7357"],
         "PROBE_BRIDGE_BIND")
    return bridge.protected()

def current_guard_marker(baseline):
    inv=baseline[0][CANDIDATE]["InvocationID"]
    need(re.fullmatch(r"[a-f0-9]{32}",inv) and inv!="0"*32,
         "PROBE_CANDIDATE_INVOCATION")
    marker="KMJ_PRIVATE_DURABLE_START_POLICY=VERIFIED_ONE_HOUR"
    p=subprocess.run(["/usr/bin/journalctl","--no-pager","--quiet",
                      "_SYSTEMD_INVOCATION_ID="+inv,"-o","cat",
                      "--grep=^"+marker+"$"],
                     env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    return p.returncode==0 and p.stdout.splitlines()==[marker.encode("ascii")]

def host():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PROBE_ELITE_ROOT")
    source=Path(__file__)
    trusted(source,262144,mode=0o600)
    need(stat.S_IMODE(source.parent.lstat().st_mode)==0o700,"PROBE_PRIVATE_DIR")
    bridge=load(source.with_name(BRIDGE),BRIDGE_SHA,0o600)
    plan=bridge.contract()
    uid=pwd.getpwnam(USER).pw_uid
    bridge.trusted_dir(ETC)
    lock=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        bridge.uid_probe(USER,"allowed")
        bridge.uid_probe("nobody","denied")
        before=bridge_snapshot(bridge,plan,uid)
        original_profile=trusted(PROFILE,262144,PROFILE_SHA,0o444)
        original_guard_marker=current_guard_marker(before)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as control:
            control.bind(("127.0.0.1",0));control.listen(4)
            port=control.getsockname()[1];validate_control_port(port)
            # Positive control: the unapproved port really has a listener.
            with open_tcp(port):
                control.settimeout(3)
                conn,_=control.accept();conn.close()
            results=[run_child(source,mode,port) for mode in ("original","prospective")]
            control.setblocking(False)
            try:conn,_=control.accept()
            except BlockingIOError:pass
            else:conn.close();raise Refused("PROBE_UNRELATED_ENDPOINT_CONNECTED")
        need(bridge_snapshot(bridge,plan,uid)==before and
             trusted(PROFILE,262144,PROFILE_SHA,0o444)==original_profile,
             "PROBE_INCUMBENT_DRIFT")
        bridge.uid_probe("nobody","denied")
        bridge.verify_fence(uid)
        return {"scope":"ACTUAL_TRANSIENT_CONFINED_MILTER_TRANSPORT",
                "policies":results,"bridge_uid_fence_verified":True,
                "current_candidate_guard_marker_observed":original_guard_marker,
                "candidate_profile_changed":False,"candidate_restart":False,
                "native_smtp_data_verified":False,"registry_mutation":False,
                "continuous_fence_qualified":False,"public_cutover":False}
    finally:os.close(lock)

def main():
    if sys.argv[1:]==["--verify-host-only"]:
        print(json.dumps(host(),sort_keys=True),flush=True)
    elif len(sys.argv)==4 and sys.argv[1]=="--child":
        result=child(sys.argv[2],int(sys.argv[3]))
        print(MARKER+json.dumps(result,sort_keys=True),flush=True)
    else:raise Refused("PROBE_SCOPE")

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        code=str(exc) if isinstance(exc,Refused) else type(exc).__name__.upper()
        print("KMJ_CONFINED_MILTER_BLOCKED="+code,flush=True)
        sys.exit(2)
