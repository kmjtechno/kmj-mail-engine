#!/usr/bin/python3
"""Native-only ClamAV transport recovery after actual AppArmor disconnected-path denial.

No change to clamd configuration, AppArmor, legacy mail, public SMTP or DB.
Expose the existing private Unix clamd socket to the native Milter over TCP
inside clamd's already-isolated network namespace using systemd-socket-proxyd.
ClamAV's TCP transport cannot pass file descriptors, so it uses streaming.
The TCP listener must be absent from the host namespace, with only lo in its
own namespace. A real clean and EICAR Milter transaction is mandatory.
Separate explicit private retarget mode reuses the reviewed rollback gate.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

ETC=Path("/etc/kmj-mail-engine/production-candidate")
UNITS=Path("/etc/systemd/system")
CLAMD="kmj-mail-native-clamd.service"
MILTER="kmj-mail-native-milter.service"
RELAY="kmj-mail-native-instream"
SK=RELAY+".socket"
SVC=RELAY+".service"
PORT=7331
CONFIG=ETC/"native-milter.conf"
TARGET=UNITS/MILTER
PROXY="/usr/lib/systemd/systemd-socket-proxyd"
CLAMD_SOCKET="/run/kmj-mail-native-clamd/clamd.ctl"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","SYSTEMD_PAGER":"cat"}
PINS={
    "elite-mail-native-milter-shared-temp-repair.py":"3fe93d2e1734235079b6fc4d7f6636b2d3f54a04",
    "elite-mail-native-milter-bridge-retarget.py":"f5dc16ca0fcfa7305c5c7b48de639f973e24cf66",
    "elite-mail-native-milter-data-qa.py":"fc9973da8906d5a86b1716d4ab49bcbbd77f965d",
    "elite-mail-native-scanner-install.py":"229ff7a3581f32234c8a4c55722ba48e61ac2aa8",
    "elite-mail-clamav-loopback-bridge-install.py":"e2fee936f31a57e88f25f4a68df7b6095f08d8db",
    "elite-mail-clamav-loopback-bridge-contract.py":"49a4cb86510d8c8daec9bbe1ff7156315e064e7c",
    "original-elite-mail-public-frontdoor-contract.py":"55d6e138d892f7173593c3033f26063a187d0026",
}
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def source(path,pin):
    for p in reversed(path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,"STREAM_TRUSTED_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and
             stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and
             0<s.st_size<=262144,"STREAM_TRUSTED_SOURCE")
        raw=f.read(262145)
    need(len(raw)==s.st_size and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==pin,"STREAM_SOURCE_PIN")
    m=types.ModuleType(path.stem.replace("-","_"));m.__file__=str(path)
    exec(compile(raw,str(path),"exec"),m.__dict__)
    return m
def cmd(args,code,timeout=45):
    try:
        p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,env=ENV,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):raise Refused(code) from None
    need(p.returncode==0 and len(p.stdout)<=262144,code)
    return p.stdout
def sc(*args):
    return cmd(["/usr/bin/systemctl",*args],"STREAM_SYSTEMCTL_"+args[0].upper().replace("-","_"))
def swap(raw,old,new):
    need(raw.count(old)==1 and old!=new,"STREAM_EXACT_TEMPLATE")
    return raw.replace(old,new)
def plan(old):
    need(CONFIG in old and TARGET in old,"STREAM_BASELINE_PLAN")
    files=dict(old)
    cfg,mode=old[CONFIG];need(mode==0o600,"STREAM_CFG_MODE")
    cfg=swap(cfg,("ClamdSocket unix:"+CLAMD_SOCKET+"\n").encode(),
                 ("ClamdSocket tcp:127.0.0.1:"+str(PORT)+"\n").encode())
    need(all(x in cfg.splitlines() for x in (b"OnClean Accept",b"OnInfected Reject",b"OnFail Defer")),
         "STREAM_ACTIONS")
    files[CONFIG]=(cfg,mode)
    unit,mode=old[TARGET];need(mode==0o644,"STREAM_UNIT_MODE")
    unit=swap(unit,("[Unit]\n").encode(),("[Unit]\nBindsTo="+SK+"\nAfter="+SK+"\nPartOf="+CLAMD+"\nJoinsNamespaceOf="+CLAMD+"\n").encode())
    unit=swap(unit,b"RestrictAddressFamilies=AF_UNIX\n",b"RestrictAddressFamilies=AF_UNIX AF_INET\n")
    unit=swap(unit,b"IPAddressDeny=any\n",b"IPAddressDeny=any\nIPAddressAllow=127.0.0.1/32\n")
    files[TARGET]=(unit,mode)
    sk=("[Unit]\nDescription=KMJ dedicated native scanner streaming socket\n"
        "BindsTo="+CLAMD+"\nAfter="+CLAMD+"\nPartOf="+CLAMD+"\nJoinsNamespaceOf="+CLAMD+"\n"
        "[Socket]\nListenStream=127.0.0.1:"+str(PORT)+"\nAccept=no\nPrivateNetwork=yes\n"
        "Service="+SVC+"\nBacklog=16\n")
    svc=("[Unit]\nDescription=KMJ isolated native clamd byte-stream relay\n"
         "BindsTo="+SK+" "+CLAMD+"\nAfter="+SK+" "+CLAMD+"\nPartOf="+CLAMD+"\nJoinsNamespaceOf="+CLAMD+"\n"
         "[Service]\nType=exec\nUser=clamav\nGroup=clamav\n"
         "ExecStart="+PROXY+" --connections-max=16 "+CLAMD_SOCKET+"\n"
         "NoNewPrivileges=yes\nPrivateTmp=yes\nPrivateNetwork=yes\nPrivateDevices=yes\n"
         "RestrictAddressFamilies=AF_UNIX AF_INET\nIPAddressDeny=any\nIPAddressAllow=127.0.0.1/32\n"
         "ProtectSystem=strict\nProtectHome=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n"
         "ProtectControlGroups=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n"
         "RestrictSUIDSGID=yes\nLockPersonality=yes\nInaccessiblePaths=/run/clamav\n"
         "MemoryMax=128M\nTasksMax=32\nUMask=0077\n")
    files[UNITS/SK]=(sk.encode(),0o644);files[UNITS/SVC]=(svc.encode(),0o644)
    need(set(p for p in old if old[p]!=files[p])=={CONFIG,TARGET},"STREAM_CHANGE_SCOPE")
    return files
def netid(pid):
    s=Path("/proc")/str(pid)/"ns/net";st=s.stat();return st.st_dev,st.st_ino
def listener_rows(raw):
    return [fields[3] for line in raw.decode("ascii").splitlines()
            if len(fields:=line.split())>=5 and fields[3].endswith(":"+str(PORT))]
def isolation(pid):
    need(netid(pid)!=netid("self"),"STREAM_HOST_NAMESPACE")
    prefix=["/usr/bin/nsenter","--target",str(pid),"--net","--"]
    links=cmd(prefix+["/usr/sbin/ip","-o","link","show"],"STREAM_NET_LINKS")
    rows=links.decode("ascii").splitlines()
    need(len(rows)==1 and re.match(r"^\d+: lo: ",rows[0]),"STREAM_NON_LOOPBACK_INTERFACE")
    need(not listener_rows(cmd(["/usr/bin/ss","-H","-ltn"],"STREAM_HOST_PORTS")),"STREAM_HOST_LISTENER")
    return prefix
def verify_relay(pidc,pidm=None):
    prefix=isolation(pidc)
    need(listener_rows(cmd(prefix+["/usr/bin/ss","-H","-ltn"],"STREAM_PRIVATE_PORTS"))==["127.0.0.1:"+str(PORT)],
         "STREAM_PRIVATE_LISTENER")
    probe="import socket; s=socket.create_connection(('127.0.0.1',7331),5); s.settimeout(5); s.sendall(b'zPING\\0'); r=s.makefile('rb').read(5); s.close(); assert r==b'PONG\\0'"
    cmd(prefix+["/usr/bin/python3","-I","-B","-c",probe],"STREAM_RELAY_PING",15)
    state=dict(x.split("=",1) for x in sc("show","--no-pager","--all","--property=ActiveState,SubState,MainPID,User,FragmentPath,DropInPaths,NeedDaemonReload","--",SVC).decode("ascii").splitlines())
    need(state.get("ActiveState")=="active" and state.get("SubState")=="running" and
         state.get("User")=="clamav" and state.get("FragmentPath")==str(UNITS/SVC) and
         state.get("DropInPaths")=="" and state.get("NeedDaemonReload")=="no" and
         state.get("MainPID","").isdigit() and int(state["MainPID"])>1,"STREAM_RELAY_PROCESS")
    pid=int(state["MainPID"])
    need(netid(pid)==netid(pidc) and os.readlink("/proc/"+str(pid)+"/exe")==PROXY and
         Path("/proc").joinpath(str(pid)).stat().st_uid==pwd.getpwnam("clamav").pw_uid,
         "STREAM_RELAY_IDENTITY")
    if pidm is not None:need(netid(pidm)==netid(pidc),"STREAM_MILTER_NAMESPACE")
def readback(helper,files):
    for p,(b,m) in files.items():need(helper.read_fixed(p,m,262144)==b,"STREAM_FILE_DRIFT")
def qualify(dataqa):
    q=dataqa.verify_direct()
    need(q.get("scope")=="ACTUAL_DEDICATED_MILTER_FULL_TRANSACTION_ONLY" and q.get("production_cutover") is False and q.get("native_smtp_data_verified") is False and [x["final_action"] for x in q["actual_results"]] in (["a","r"],["c","r"]),"STREAM_REAL_MILTER_ACTIONS")
    return q
def preflight(helper,retarget,bridge,scanner,front,dataqa):
    original=scanner.file_plan(front);new=plan(original)
    incumbent,_,_,(pidc,pidm)=retarget.verify_live(bridge,scanner,front)
    isolation(pidc)
    for p in (UNITS/SK,UNITS/SVC):
        need(not os.path.lexists(p),"STREAM_RELAY_ALREADY_EXISTS")
        load=sc("show","--property=LoadState","--value","--",p.name).strip()
        need(load==b"not-found","STREAM_RELAY_UNIT_EXISTS")
    st=Path(PROXY).stat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and os.access(PROXY,os.X_OK),"STREAM_PROXY_BINARY")
    try:dataqa.verify_direct()
    except dataqa.Refused as e:need(str(e).startswith("MILTER_DATA_ACTION_CLEAN_ACTUAL_"),"STREAM_UNRELATED_FAILURE")
    else:raise Refused("STREAM_REPAIR_NOT_NEEDED")
    return original,new,incumbent,pidc,pidm
def verify_new(helper,retarget,bridge,scanner,front,dataqa):
    old=scanner.file_plan(front);new=plan(old)
    readback(helper,new)
    pidc,_=scanner.process(CLAMD,"/usr/sbin/clamd")
    pidm,_=scanner.process(MILTER,"/usr/sbin/clamav-milter")
    verify_relay(pidc,pidm)
    q=qualify(dataqa)
    return new,q
def repair(helper,retarget,bridge,scanner,front,dataqa):
    old,new,incumbent,pidc,pidm=preflight(helper,retarget,bridge,scanner,front,dataqa)
    backup=Path(tempfile.mkdtemp(prefix="native-instream-rollback-",dir=ETC))
    for p in (CONFIG,TARGET):
        retarget.root_write(backup/("old-"+p.name),old[p][0],0o600)
        retarget.root_write(backup/("new-"+p.name),new[p][0],0o600)
    for p in (UNITS/SK,UNITS/SVC):retarget.root_write(backup/("new-"+p.name),new[p][0],0o600)
    retarget.fsync_dir(backup);retarget.fsync_dir(ETC)
    changed=[]
    try:
        sc("stop",MILTER)
        for p in (CONFIG,TARGET):
            changed.append(p);helper.write_atomic(p,new[p][0],old[p][0],new[p][1])
        for p in (UNITS/SK,UNITS/SVC):
            changed.append(p);retarget.root_write(p,new[p][0],new[p][1])
        retarget.fsync_dir(UNITS);retarget.fsync_dir(ETC)
        cmd(["/usr/bin/systemd-analyze","verify",str(TARGET),str(UNITS/SK),str(UNITS/SVC)],"STREAM_UNIT_VERIFY")
        sc("daemon-reload");sc("start",SK)
        verify_relay(pidc)
        sc("start",MILTER)
        scanner.ready(MILTER,"/usr/sbin/clamav-milter",scanner.MILTER_DIR/"milter.ctl",time.monotonic()+35)
        _,q=verify_new(helper,retarget,bridge,scanner,front,dataqa)
        need(scanner.process(CLAMD,"/usr/sbin/clamd")[0]==pidc and
             scanner.process(MILTER,"/usr/sbin/clamav-milter")[0]!=pidm and bridge.protected()==incumbent,
             "STREAM_PROTECTED_DRIFT")
        result={"scope":"PRIVATE_NATIVE_INSTREAM_REPAIR","direct_milter":q,"backup":str(backup),
                "clamd_unchanged":True,"apparmor_unchanged":True,"public_cutover":False}
        retarget.root_write(backup/"success.json",(json.dumps(result,sort_keys=True)+"\n").encode(),0o600)
        retarget.fsync_dir(backup)
    except BaseException:
        try:
            sc("stop",MILTER)
            for name in (SVC,SK):
                if sc("show","--property=LoadState","--value","--",name).strip()==b"loaded":sc("stop",name)
            for p in reversed(changed):
                if p in old:
                    b=helper.read_fixed(p,old[p][1],262144)
                    need(b in (old[p][0],new[p][0]),"STREAM_ROLLBACK_DRIFT")
                    if b==new[p][0]:helper.write_atomic(p,old[p][0],b,old[p][1])
                elif os.path.lexists(p):
                    need(helper.read_fixed(p,new[p][1],262144)==new[p][0],"STREAM_ROLLBACK_NEW_DRIFT")
                    p.unlink()
            sc("daemon-reload");sc("start",MILTER)
            scanner.ready(MILTER,"/usr/sbin/clamav-milter",scanner.MILTER_DIR/"milter.ctl",time.monotonic()+35)
            readback(helper,old)
            need(bridge.protected()==incumbent and scanner.process(CLAMD,"/usr/sbin/clamd")[0]==pidc,"STREAM_ROLLBACK_PROTECTED_DRIFT")
            print("KMJ_PRIVATE_INSTREAM_REPAIR=ROLLED_BACK",flush=True)
        except BaseException:
            print("KMJ_PRIVATE_INSTREAM_REPAIR=ROLLBACK_REVIEW_REQUIRED",flush=True);raise
        raise
    return result
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite","STREAM_ELITE_ROOT")
    own=Path(__file__)
    need(own.is_absolute() and stat.S_IMODE(own.parent.lstat().st_mode)==0o700 and own.parent.lstat().st_uid==0,"STREAM_PRIVATE_DIRECTORY")
    modules={n:source(own.with_name(n),p) for n,p in PINS.items()}
    helper=modules["elite-mail-native-milter-shared-temp-repair.py"]
    retarget=modules["elite-mail-native-milter-bridge-retarget.py"]
    bridge=modules["elite-mail-clamav-loopback-bridge-install.py"]
    scanner=modules["elite-mail-native-scanner-install.py"]
    front=modules["original-elite-mail-public-frontdoor-contract.py"]
    dataqa=modules["elite-mail-native-milter-data-qa.py"]
    bridge.trusted_dir(ETC)
    fd=os.open(ETC,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1:]==["--preflight"]:
            preflight(helper,retarget,bridge,scanner,front,dataqa)
            result={"scope":"PRIVATE_INSTREAM_PREFLIGHT","ready":True,"public_cutover":False}
        elif sys.argv[1:]==["--repair-private-instream-only","--confirm","OWNER_FIX_PRIVATE_INSTREAM_ONLY"]:
            result=repair(helper,retarget,bridge,scanner,front,dataqa)
        elif sys.argv[1:]==["--retarget-private-instream-only","--confirm","OWNER_RETARGET_PRIVATE_MILTER_ONLY"]:
            new,q=verify_new(helper,retarget,bridge,scanner,front,dataqa)
            # Alternate reviewed exact file plan, not a waiver of the incumbent,
            # UID fence, source readback, rollback or real scanner qualification.
            adapter=types.SimpleNamespace(**scanner.__dict__)
            adapter.file_plan=lambda _:new
            result=retarget.activate(bridge,adapter,front)
            result["pre_target_native_milter_qa"]=q
        else:raise Refused("STREAM_OWNER_SCOPE")
        print(json.dumps(result,sort_keys=True),flush=True)
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except BaseException as e:
        why=str(e)
        if not re.fullmatch(r"[A-Z0-9_]{1,128}",why):why=type(e).__name__.upper()
        print("KMJ_PRIVATE_INSTREAM_BLOCKED="+why,flush=True)
        sys.exit(2)
