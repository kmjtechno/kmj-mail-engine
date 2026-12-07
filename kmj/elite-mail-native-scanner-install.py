#!/usr/bin/python3
"""Reviewed, private-only native scanner installation on KMJ-elite.

Install only the two new dedicated scanner services. Existing clamd, Milter,
bridge, native mail candidate, Postfix, OpenDKIM, signatures and routing stay
unchanged. No bridge retarget, registry write, boot enable or SMTP delivery.
Only exact, externally reviewed source bytes in a root-private directory may
be used. Real clamd INSTREAM fixtures, process and AppArmor checks are required.
"""
import fcntl
import hashlib
import io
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
import time
import tempfile
import types
import zipfile

CONTRACT="elite-mail-public-frontdoor-contract.py"
CONTRACT_BLOB="55d6e138d892f7173593c3033f26063a187d0026"
BRIDGE="elite-mail-clamav-loopback-bridge-install.py"
BRIDGE_SHA="350b34ba396325cb192ebcfd8b4fc85bd6d93c0b7115d81a549c186b7804717f"
ETC=Path("/etc/kmj-mail-engine/production-candidate")
UNITS=Path("/etc/systemd/system")
DB=Path("/var/lib/clamav")
CLAMD="kmj-mail-native-clamd.service"
MILTER="kmj-mail-native-milter.service"
CLAMD_DIR=Path("/run/kmj-mail-native-clamd")
MILTER_DIR=Path("/run/kmj-mail-native-milter")
SC="/usr/bin/systemctl"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C","SYSTEMD_PAGER":"cat"}
# Standard harmless EICAR antivirus test fixture, not executable malware.
EICAR=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
CLEAN=b"KMJ native scanner harmless synthetic qualification\r\n"
MIN_AVAILABLE_KIB=6*1024*1024
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def dependency(path,bridge=None):
    # The root operator must first compare all supplied files to the exact
    # reviewed repository revision. Reject any untrusted file or path here too.
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "SCANNER_TRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and
             s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and
             0<s.st_size<=262144,"SCANNER_REVIEWED_FILE")
        raw=f.read(262145)
        need(len(raw)==s.st_size,"SCANNER_REVIEWED_FILE_READ")
    if bridge is True:
        need(hashlib.sha256(raw).hexdigest()==BRIDGE_SHA,"SCANNER_BRIDGE_PIN")
    elif bridge is False:
        need(git_blob(raw)==CONTRACT_BLOB,"SCANNER_CONTRACT_PIN")
    mod=types.ModuleType("kmj_reviewed_native_scanner_dependency")
    mod.__file__=str(path)
    if bridge is not None:exec(compile(raw,str(path),"exec"),mod.__dict__)
    return mod

def run(args,code,timeout=25):
    try:
        p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,env=ENV,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):
        raise Refused(code) from None
    need(p.returncode==0 and len(p.stdout)<=1048576,code)
    return p.stdout

def read_fields(raw,fields):
    data={}
    for line in raw.decode("ascii").splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in fields and key not in data,"SCANNER_UNIT_FIELDS")
        data[key]=value
    need(set(data)==set(fields),"SCANNER_UNIT_FIELDS")
    return data

def absent(name):
    need(name in (CLAMD,MILTER),"SCANNER_UNIT_SCOPE")
    fields=("Id","LoadState","ActiveState","SubState")
    state=read_fields(run([SC,"show","--all","--no-pager",
        "--property="+",".join(fields),"--",name],"SCANNER_ABSENT_QUERY"),fields)
    need(state==dict(zip(fields,(name,"not-found","inactive","dead"))),
         "SCANNER_TARGET_UNIT_EXISTS")

def process(name,exe):
    need((name,exe) in ((CLAMD,"/usr/sbin/clamd"),(MILTER,"/usr/sbin/clamav-milter")),
         "SCANNER_PROCESS_SCOPE")
    fields=("Id","LoadState","ActiveState","SubState","MainPID","User","Group",
            "FragmentPath","DropInPaths","NeedDaemonReload","UnitFileState")
    state=read_fields(run([SC,"show","--all","--no-pager","--property="+
                           ",".join(fields),"--",name],"SCANNER_UNIT_QUERY"),fields)
    expected={"Id":name,"LoadState":"loaded","ActiveState":"active","SubState":"running",
              "User":"clamav","Group":"clamav","FragmentPath":str(UNITS/name),
              "DropInPaths":"","NeedDaemonReload":"no","UnitFileState":"static"}
    need(all(state[k]==v for k,v in expected.items()) and state["MainPID"].isdigit()
         and int(state["MainPID"])>1,"SCANNER_UNIT_IDENTITY")
    pid=int(state["MainPID"]);p=Path("/proc")/str(pid)
    need(p.stat().st_uid==pwd.getpwnam("clamav").pw_uid and
         os.readlink(p/"exe")==exe,"SCANNER_PROCESS_IDENTITY")
    label=(p/"attr/current").read_text(encoding="ascii").strip()
    if name==CLAMD:
        need(label=="/usr/sbin/clamd (enforce)","SCANNER_APPARMOR_REQUIRED")
    return pid,label

def memory_available():
    rows=dict(line.split(":",1) for line in Path("/proc/meminfo").read_text().splitlines())
    match=re.fullmatch(r"\s*([0-9]+) kB",rows.get("MemAvailable",""))
    need(match is not None,"SCANNER_MEMORY_READBACK")
    return int(match.group(1))

def resource_unit(text,unit):
    need(text.count("[Service]\n")==1 and unit in (CLAMD,MILTER),
         "SCANNER_UNIT_TEMPLATE")
    limits=("MemoryHigh=3G\nMemoryMax=4G\nCPUQuota=400%\nTasksMax=128\n"
            if unit==CLAMD else "MemoryMax=512M\nTasksMax=128\n")
    need(not re.search(r"(?m)^(MemoryHigh|MemoryMax|CPUQuota|TasksMax)=",text),
         "SCANNER_RESOURCE_TEMPLATE_DRIFT")
    return text.replace("[Service]\n","[Service]\n"+limits).encode()

def file_plan(front):
    policy=front.validate_strict_native_scanner(front.strict_native_scanner())
    daemon=policy["dedicated_clamd"]
    need(daemon["unit_name"]==CLAMD and policy["unit_name"]==MILTER and
         daemon["signature_database"]==str(DB) and
         daemon["unix_socket"]==str(CLAMD_DIR/"clamd.ctl") and
         policy["unix_socket"]==str(MILTER_DIR/"milter.ctl") and
         daemon["config_path"]==str(ETC/"native-clamd.conf") and
         policy["config_path"]==str(ETC/"native-milter.conf"),
         "SCANNER_FIXED_CONTRACT_PATHS")
    return {
        ETC/"native-clamd.conf":(daemon["config_text"].encode(),0o600),
        ETC/"native-milter.conf":(policy["config_text"].encode(),0o600),
        UNITS/CLAMD:(resource_unit(daemon["service_text"],CLAMD),0o644),
        UNITS/MILTER:(resource_unit(policy["service_text"],MILTER),0o644),
    }

def incumbent(bridge):
    bridge.verify_bridge_units(True)
    bridge.verify_fence(pwd.getpwnam("kmjmailprd").pw_uid)
    need([a for a,_ in bridge.ports() if a.endswith(":7357")]==["127.0.0.1:7357"],
         "SCANNER_EXISTING_BRIDGE_SCOPE")
    return bridge.protected()

def preflight(bridge,front):
    baseline=incumbent(bridge)
    need(memory_available()>=MIN_AVAILABLE_KIB,"SCANNER_AVAILABLE_MEMORY")
    bridge.trusted_dir(ETC);bridge.trusted_dir(UNITS)
    acct=pwd.getpwnam("clamav")
    need(acct.pw_uid>0 and acct.pw_gid>0,"SCANNER_NONROOT")
    for path in (Path("/usr/sbin/clamd"),Path("/usr/sbin/clamav-milter"),Path("/usr/bin/zip")):
        s=path.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
             and os.access(path,os.X_OK),"SCANNER_EXECUTABLE")
    need(DB.resolve()==DB and DB.is_dir(),"SCANNER_SIGNATURE_DIRECTORY")
    version=run(["/usr/sbin/clamd","--version"],"SCANNER_BINARY_VERSION")
    need(re.fullmatch(rb"ClamAV 1\.5\.4(?:/[^\r\n]{1,160})?\r?\n",version) is not None,
         "SCANNER_REVIEWED_BINARY_VERSION")
    files=file_plan(front)
    for path in (*files,CLAMD_DIR,MILTER_DIR):
        need(not os.path.lexists(path),"SCANNER_TARGET_PATH_EXISTS")
    for name in (CLAMD,MILTER):absent(name)
    need(incumbent(bridge)==baseline,"SCANNER_INCUMBENT_DRIFT")
    return baseline,files

def open_peer(path,pid,timeout=10):
    directory=path.parent
    uid=pwd.getpwnam("clamav").pw_uid
    d=directory.lstat();s=path.lstat()
    need(stat.S_ISDIR(d.st_mode) and d.st_uid==uid and
         stat.S_IMODE(d.st_mode)==0o700 and stat.S_ISSOCK(s.st_mode)
         and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600,
         "SCANNER_PRIVATE_SOCKET")
    conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        conn.settimeout(timeout);conn.connect(str(path))
        actual,peer_uid,_=struct.unpack("3i",conn.getsockopt(
            socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        need(actual==pid and peer_uid==uid,"SCANNER_SOCKET_PEER")
        return conn
    except BaseException:
        conn.close();raise

def nul_response(conn):
    out=b""
    while len(out)<4096:
        piece=conn.recv(4096-len(out))
        need(bool(piece),"SCANNER_RESPONSE_EOF")
        out+=piece
        if b"\0" in out:
            need(out.count(b"\0")==1 and out.endswith(b"\0"),"SCANNER_RESPONSE_FRAME")
            return out[:-1]
    raise Refused("SCANNER_RESPONSE_BOUND")

def scanner_command(pid,command):
    need(command in (b"zPING\0",b"zVERSION\0"),"SCANNER_COMMAND_SCOPE")
    with open_peer(CLAMD_DIR/"clamd.ctl",pid) as conn:
        conn.sendall(command);return nul_response(conn)

def scan(pid,payload):
    need(type(payload) is bytes and 0<len(payload)<=1024*1024,"SCANNER_TEST_SIZE")
    with open_peer(CLAMD_DIR/"clamd.ctl",pid,timeout=60) as conn:
        conn.sendall(b"zINSTREAM\0")
        for off in range(0,len(payload),65536):
            chunk=payload[off:off+65536]
            conn.sendall(struct.pack("!I",len(chunk))+chunk)
        conn.sendall(b"\0\0\0\0")
        return nul_response(conn)

def nested_fixture():
    # Tiny nested harmless files, no zip bomb or large expansion.
    raw=CLEAN
    for _ in range(19):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_STORED) as z:
            z.writestr("fixture.zip" if raw.startswith(b"PK") else "fixture.txt",raw)
        raw=buf.getvalue()
    need(len(raw)<8192,"SCANNER_NESTED_TEST_BOUND")
    return raw

def encrypted_fixture():
    # A tiny encrypted ZIP of harmless synthetic text. The password is a
    # fixed public QA string, never a user credential. No customer data.
    with tempfile.TemporaryDirectory(prefix="kmj-native-scan-fixture-",dir="/run") as tmp:
        folder=Path(tmp)
        raw=folder/"clean.txt";archive=folder/"encrypted.zip"
        raw.write_bytes(CLEAN)
        run(["/usr/bin/zip","-q","-j","-P","KMJ-SYNTHETIC-TEST",
             str(archive),str(raw)],"SCANNER_ENCRYPTED_FIXTURE",timeout=10)
        with zipfile.ZipFile(archive) as z:
            files=z.infolist()
            need(len(files)==1 and files[0].flag_bits&1 and
                 z.read(files[0],pwd=b"KMJ-SYNTHETIC-TEST")==CLEAN,
                 "SCANNER_ENCRYPTED_FIXTURE_READBACK")
        result=archive.read_bytes()
        need(0<len(result)<8192,"SCANNER_ENCRYPTED_FIXTURE_BOUND")
        return result

def scanner_qa(pid):
    need(scanner_command(pid,b"zPING\0")==b"PONG","SCANNER_PING")
    version=scanner_command(pid,b"zVERSION\0")
    need(re.fullmatch(rb"ClamAV 1\.5\.4/[0-9]+/[^\r\n]{1,100}",version) is not None,
         "SCANNER_SIGNATURE_VERSION")
    need(scan(pid,CLEAN)==b"stream: OK","SCANNER_CLEAN_TEST")
    infected=scan(pid,EICAR)
    need(re.fullmatch(rb"stream: [^\r\n]{0,120}EICAR[^\r\n]{0,120} FOUND",
                     infected,re.I) is not None,"SCANNER_EICAR_TEST")
    nested=scan(pid,nested_fixture())
    need(re.fullmatch(rb"stream: Heuristics\.Limits\.Exceeded[^\r\n]{0,100} FOUND",
                     nested) is not None,"SCANNER_RECURSION_ALERT_TEST")
    encrypted=scan(pid,encrypted_fixture())
    need(re.fullmatch(rb"stream: Heuristics\.Encrypted[^\r\n]{0,100} FOUND",
                     encrypted) is not None,"SCANNER_ENCRYPTED_ARCHIVE_ALERT_TEST")
    return {"clean":"PASS","eicar":"FOUND","recursion_limit_alert":"FOUND",
            "encrypted_archive_alert":"FOUND","encrypted_document_verified":False,
            "signature_version":version.decode("ascii")}

def milter_qa(pid):
    # Protocol option negotiation only. No SMTP envelope or message.
    def exact(conn,n):
        raw=b""
        while len(raw)<n:
            x=conn.recv(n-len(raw));need(bool(x),"SCANNER_MILTER_EOF");raw+=x
        return raw
    with open_peer(MILTER_DIR/"milter.ctl",pid) as conn:
        conn.sendall(struct.pack("!IBIII",13,ord("O"),6,0xff,0x42))
        need(struct.unpack("!I",exact(conn,4))[0]==13,"SCANNER_MILTER_FRAME")
        code,version,actions,_=struct.unpack("!BIII",exact(conn,13))
        need(code==ord("O") and 2<=version<=6 and actions&~0xff==0,
             "SCANNER_MILTER_NEGOTIATION")
        conn.sendall(b"\0\0\0\x01Q")
    return version

def ready(name,exe,path,deadline):
    while time.monotonic()<deadline:
        # An existing socket is never trusted merely because it exists.
        if path.exists():
            pid,label=process(name,exe)
            try:
                if name==CLAMD:
                    need(scanner_command(pid,b"zPING\0")==b"PONG","SCANNER_PING")
                else:
                    with open_peer(path,pid):pass
                return pid,label
            except (ConnectionRefusedError,FileNotFoundError,TimeoutError):
                pass
        time.sleep(.5)
    raise Refused("SCANNER_SOCKET_READY_"+("CLAMD" if name==CLAMD else "MILTER"))

def write_new(path,raw,mode,created):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    created.append(path)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())

def rollback(bridge,files,created,attempted):
    for name in reversed(attempted):
        run([SC,"stop",name],"SCANNER_ROLLBACK_STOP",timeout=45)
        active=run([SC,"show","--property=ActiveState","--value",name],
                   "SCANNER_ROLLBACK_STATE")
        need(active.strip() in (b"inactive",b"failed"),"SCANNER_ROLLBACK_ACTIVE")
    for path in reversed(created):
        raw,mode=files[path]
        need(bridge.read_root(path,262144)==raw and
             stat.S_IMODE(path.lstat().st_mode)==mode,"SCANNER_ROLLBACK_FILE_DRIFT")
        path.unlink()
    if created:
        run([SC,"daemon-reload"],"SCANNER_ROLLBACK_RELOAD",timeout=35)
    need(not any(os.path.lexists(d) for d in (CLAMD_DIR,MILTER_DIR)),
         "SCANNER_ROLLBACK_RUNTIME_DIRECTORY")

def activate(bridge,front):
    baseline,files=preflight(bridge,front)
    created=[];attempted=[]
    try:
        for path,(raw,mode) in files.items():
            write_new(path,raw,mode,created)
            need(bridge.read_root(path,262144)==raw,"SCANNER_FILE_READBACK")
        run(["/usr/bin/systemd-analyze","verify",str(UNITS/CLAMD),str(UNITS/MILTER)],
            "SCANNER_UNIT_VERIFY",timeout=35)
        run([SC,"daemon-reload"],"SCANNER_DAEMON_RELOAD",timeout=35)
        need(incumbent(bridge)==baseline,"SCANNER_PRESTART_INCUMBENT_DRIFT")
        attempted.append(CLAMD)
        run([SC,"start",CLAMD],"SCANNER_CLAMD_START",timeout=60)
        cpid,label=ready(CLAMD,"/usr/sbin/clamd",CLAMD_DIR/"clamd.ctl",
                         time.monotonic()+120)
        qa=scanner_qa(cpid)
        print("KMJ_NATIVE_CLAMD_QUALIFICATION=PASS",flush=True)
        need(memory_available()>=MIN_AVAILABLE_KIB,"SCANNER_POSTSTART_MEMORY")
        attempted.append(MILTER)
        run([SC,"start",MILTER],"SCANNER_MILTER_START",timeout=45)
        mpid,_=ready(MILTER,"/usr/sbin/clamav-milter",MILTER_DIR/"milter.ctl",
                     time.monotonic()+30)
        v=milter_qa(mpid)
        need(process(CLAMD,"/usr/sbin/clamd")[0]==cpid and
             process(MILTER,"/usr/sbin/clamav-milter")[0]==mpid and
             incumbent(bridge)==baseline,"SCANNER_POSTSTART_DRIFT")
        for path,(raw,mode) in files.items():
            need(bridge.read_root(path,262144)==raw and
                 stat.S_IMODE(path.lstat().st_mode)==mode,"SCANNER_INSTALLED_FILE_DRIFT")
        return {"scope":"PRIVATE_DEDICATED_NATIVE_SCANNER_ONLY",
                "clamd_pid":cpid,"milter_pid":mpid,"apparmor":label,
                "clamd_qa":qa,"milter_negotiation_version":v,
                "available_memory_kib":memory_available(),
                "resource_limits_installed":True,"peak_reload_load_verified":False,
                "incumbent_unchanged":True,"bridge_retargeted":False,
                "boot_enable_performed":False,"signature_reload_qualified":False,
                "actual_native_smtp_data_scan_verified":False,
                "candidate_profile_changed":False,"public_cutover":False}
    except BaseException:
        try:rollback(bridge,files,created,attempted)
        except BaseException:
            print("KMJ_NATIVE_SCANNER=ROLLBACK_REVIEW_REQUIRED",flush=True)
            raise
        print("KMJ_NATIVE_SCANNER=ROLLED_BACK",flush=True)
        raise

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "SCANNER_ELITE_ROOT")
    own=Path(__file__)
    need(stat.S_IMODE(own.parent.lstat().st_mode)==0o700,"SCANNER_PRIVATE_REVIEW_DIR")
    dependency(own)
    bridge=dependency(own.with_name(BRIDGE),True)
    front=dependency(own.with_name(CONTRACT),False)
    bridge.contract()
    bridge.trusted_dir(ETC)
    lock=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1:]==["--preflight"]:
            preflight(bridge,front)
            result={"scope":"PRIVATE_NATIVE_SCANNER_PREFLIGHT",
                    "ready":True,"host_mutation":False,"public_cutover":False}
        elif sys.argv[1:]==["--activate-native-scanner-only","--confirm",
                             "OWNER_ACTIVATE_DEDICATED_NATIVE_SCANNER_ONLY"]:
            result=activate(bridge,front)
        else:raise Refused("SCANNER_OWNER_SCOPE")
        print(json.dumps(result,sort_keys=True),flush=True)
    finally:os.close(lock)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        code=str(exc) if isinstance(exc,Refused) else type(exc).__name__.upper()
        if not re.fullmatch(r"[A-Z0-9_]{1,128}",code):code=type(exc).__name__.upper()
        print("KMJ_NATIVE_SCANNER_BLOCKED="+code,flush=True)
        sys.exit(2)
