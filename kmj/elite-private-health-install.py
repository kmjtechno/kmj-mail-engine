#!/usr/bin/python3
"""Owner-run exact-reviewed install of an independent health-only timer.

No candidate/staging restart, registry or database operation, SMTP/IMAP/JMAP
request, route change, or web process privilege. Existing differing files,
unit overrides, and missing exact independent approval fail closed.
"""
import hashlib
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import types
from urllib.request import Request, urlopen

REPO="kmjtechno/kmj-mail-engine"
PR=44
HELPER_HEAD="c54b48709b7e43636a9365a312a8d9c489d6a266"
HELPER_SHA="956448ceb58320794384772d1e0fb284691ca3246d2d88e7444a4551bc5ca895"
NAME="elite-private-health-install.py"
BASE=Path("/usr/local/libexec/kmj-mail-engine")
SYSTEMD=Path("/etc/systemd/system")
SERVICE="kmj-mail-engine-private-health.service"
TIMER="kmj-mail-engine-private-health.timer"
ARTIFACTS={
    "elite-private-production-health.py":(BASE/"elite-private-production-health.py",0o444),
    "elite-private-health.service.example":(SYSTEMD/SERVICE,0o644),
    "elite-private-health.timer.example":(SYSTEMD/TIMER,0o644),
}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
SC="/usr/bin/systemctl"
LIMIT=262144

class Refused(ValueError):pass

def need(ok,reason):
    if not ok:raise Refused(reason)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def parents(path):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==0
             and not s.st_mode&0o022,"HEALTH_INSTALL_PARENT")

def read(path,mode):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        s=os.fstat(stream.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=LIMIT,
             "HEALTH_INSTALL_FILE_IDENTITY")
        raw=stream.read(LIMIT+1)
        need(len(raw)==s.st_size,"HEALTH_INSTALL_FILE_READ")
        return raw

def fetch(head,name):
    need(re.fullmatch("[a-f0-9]{40}",head) and name in
         {*ARTIFACTS,NAME,"elite-private-bootstrap-resume.py"},"HEALTH_INSTALL_SOURCE_SCOPE")
    url=f"https://raw.githubusercontent.com/{REPO}/{head}/kmj/{name}"
    with urlopen(Request(url,headers={"User-Agent":"KMJ-Health-Install"}),timeout=20) as response:
        need(response.geturl()==url,"HEALTH_INSTALL_SOURCE_REDIRECT")
        raw=response.read(LIMIT+1)
    need(0<len(raw)<=LIMIT,"HEALTH_INSTALL_SOURCE_SIZE")
    return raw

UNIFIED_CHECKS=frozenset(("private-health","legacy-migration-contract",
                          "public-mail-cutover-policy"))
def verify_unified_checks(providers):
    need(type(providers) is dict and
         all(providers.get(name)=="github-actions" for name in UNIFIED_CHECKS) and
         providers.get("Trivy")=="github-advanced-security",
         "UNIFIED_RELEASE_CHECKS_REQUIRED")

def review(head,own):
    trusted=fetch(HELPER_HEAD,"elite-private-bootstrap-resume.py")
    need(sha(trusted)==HELPER_SHA,"HEALTH_INSTALL_REVIEW_HELPER_PIN")
    helper=types.ModuleType("kmj_pinned_review")
    helper.__file__="elite-private-bootstrap-resume.py"
    exec(compile(trusted,helper.__file__,"exec"),helper.__dict__)
    result=helper.verify_merged_approval(PR,head)
    need(result["pr"]==PR and result["head"]==head and result["reviewer"]=="nskmedia"
         and result["check_providers"].get("private-health")=="github-actions",
         "HEALTH_INSTALL_EXACT_REVIEW_REQUIRED")
    verify_unified_checks(result["check_providers"])
    need(fetch(head,NAME)==own,"HEALTH_INSTALL_SELF_NOT_REVIEWED")
    return result

def sources(head):
    raw={name:fetch(head,name) for name in ARTIFACTS}
    compile(raw["elite-private-production-health.py"],"health.py","exec")
    return raw

def plan(raw):
    need(set(raw)==set(ARTIFACTS),"HEALTH_INSTALL_ARTIFACT_SCOPE")
    pending=[]
    for name,(path,mode) in ARTIFACTS.items():
        parents(path)
        if os.path.lexists(path):
            need(read(path,mode)==raw[name],"HEALTH_INSTALL_EXISTING_DIFFERS")
        else:pending.append((path,raw[name],mode))
    return pending

def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def write_new(path,raw,mode):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fchown(stream.fileno(),0,0)
        os.fchmod(stream.fileno(),mode)
        os.fsync(stream.fileno())
    syncdir(path.parent)

def run(args,timeout=30):
    r=subprocess.run(args,env=ENV,stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout)
    need(r.returncode==0 and len(r.stdout)<=LIMIT,"HEALTH_INSTALL_COMMAND_FAILED")
    return r.stdout.decode("utf-8","strict")

def unit(name,installed):
    need(name in (SERVICE,TIMER),"HEALTH_INSTALL_UNIT_SCOPE")
    fields=("LoadState","FragmentPath","DropInPaths","NeedDaemonReload","ActiveState",
            "UnitFileState","User","Group")
    raw=run([SC,"show","--no-pager","--property="+",".join(fields),"--",name])
    result={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in fields and key not in result,"HEALTH_INSTALL_UNIT_FIELDS")
        result[key]=value
    need(set(("LoadState","FragmentPath","DropInPaths","ActiveState")).issubset(result),
         "HEALTH_INSTALL_UNIT_FIELDS")
    if not installed and result["LoadState"]=="not-found":
        need(not result["FragmentPath"] and not result["DropInPaths"] and
             result["ActiveState"]=="inactive","HEALTH_INSTALL_UNEXPECTED_UNIT")
        return result
    need(result["LoadState"]=="loaded" and result["FragmentPath"]==str(SYSTEMD/name)
         and not result["DropInPaths"] and result.get("NeedDaemonReload")=="no",
         "HEALTH_INSTALL_UNIT_OVERRIDE")
    if name==SERVICE:
        need(result.get("User")==result.get("Group")=="root","HEALTH_INSTALL_UNIT_USER")
    else:
        need(result.get("UnitFileState") in ("disabled","enabled"),
             "HEALTH_INSTALL_TIMER_STATE")
    return result

def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and len(sys.argv)==3 and sys.argv[1]=="--install-reviewed-health-only"
         and re.fullmatch("[a-f0-9]{40}",sys.argv[2]),"HEALTH_INSTALL_OWNER_SCOPE")
    head=sys.argv[2]
    own=Path(__file__)
    need(own.parent==Path("/run") and
         re.fullmatch("kmj-mail-health-install-[A-Za-z0-9]+[.]py",own.name),
         "HEALTH_INSTALL_PINNED_RUN_FILE")
    review(head,read(own,0o600))
    raw=sources(head)
    pending=plan(raw)
    # Only these two new health units may be affected. Refuse shadowed units
    # before writing; exact installed files can be safely reused on retry.
    for name in (SERVICE,TIMER):
        state=unit(name,False)
        if state["LoadState"]!="not-found":
            need(os.path.lexists(SYSTEMD/name),"HEALTH_INSTALL_SHADOW_UNIT")
    for path,data,mode in pending:write_new(path,data,mode)
    need(not plan(raw),"HEALTH_INSTALL_FILE_DRIFT")
    run(["/usr/bin/systemd-analyze","verify",str(SYSTEMD/SERVICE),str(SYSTEMD/TIMER)])
    run([SC,"daemon-reload"])
    unit(SERVICE,True);unit(TIMER,True)
    # Execute only the fixed observation service. A blocked/failed first
    # observation never enables the timer; existing mail is untouched.
    run([SC,"start",SERVICE],timeout=90)
    unit(SERVICE,True)
    run([SC,"enable","--now",TIMER],timeout=30)
    state=unit(TIMER,True)
    need(state["ActiveState"]=="active" and state["UnitFileState"]=="enabled",
         "HEALTH_INSTALL_TIMER_NOT_ACTIVE")
    print("KMJ_PRIVATE_HEALTH_TIMER=ACTIVE",flush=True)
    print("KMJ_MAIL_RUNTIME_RESTART=NONE PUBLIC_CUTOVER=NONE",flush=True)
    return 0

if __name__=="__main__":
    try:sys.exit(main())
    except Refused as exc:
        print("KMJ_PRIVATE_HEALTH_INSTALL=BLOCKED_"+str(exc),flush=True)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        print("KMJ_PRIVATE_HEALTH_INSTALL=BLOCKED_LOCAL_OR_REVIEW_FAILURE",flush=True)
    sys.exit(2)
