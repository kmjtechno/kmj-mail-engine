#!/usr/bin/python3
"""Read-only, redacted health snapshot for the existing private candidate.

No restart, SMTP/IMAP/JMAP requests, database queries, credentials, config
writes, DNS changes, or production authorization. Listener/PID identity
is not proof of application-level delivery, recovery or public readiness.
"""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import subprocess
import sys
import time

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BINARY="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
BINARY_BYTES=92545472
RUNTIME=Path("/opt/kmj-mail-engine/production-candidate/releases")/SOURCE/"kmj-mail-engine"
CANDIDATE="kmj-mail-engine-production-candidate.service"
RECOVERY="kmj-mail-engine-production-candidate-recovery.service"
STAGING="kmj-mail-engine-staging.service"
PG="postgresql@16-kmjmailprd.service"
POSTFIX="postfix.service"
DKIM="opendkim.service"
UNITS=(CANDIDATE,RECOVERY,STAGING,PG,POSTFIX,DKIM)
FIELDS=("LoadState","ActiveState","SubState","MainPID","UnitFileState")
PRIVATE_PORTS=frozenset((3527,3993,38443))
PUBLIC_PORTS=frozenset((25,465,587,993))
PGPORT=55433
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
MAX_OUTPUT=1024*1024
RECEIPT_DIR="kmj-mail-engine-health"
RECEIPT_NAME="private-health.json"

class Refused(ValueError):pass

def need(ok,code):
    if not ok:raise Refused(code)

def run_readonly(args):
    result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=15,check=False,env=ENV)
    need(result.returncode==0 and len(result.stdout)<=MAX_OUTPUT,"HEALTH_COMMAND_FAILED")
    return result.stdout.decode("utf-8","strict")

def parse_unit(raw):
    values={}
    for line in raw.splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in FIELDS and key not in values,"HEALTH_UNIT_FIELDS")
        values[key]=value
    need(set(values)==set(FIELDS) and
        re.fullmatch("[0-9]{1,10}",values["MainPID"]) is not None,
        "HEALTH_UNIT_FIELDS")
    return values

def unit(name):
    need(name in UNITS,"HEALTH_UNIT_SCOPE")
    return parse_unit(run_readonly(["/usr/bin/systemctl","show","--no-pager",
        "--property="+",".join(FIELDS),"--",name]))

def parse_listeners(raw):
    rows=[]
    for line in raw.splitlines():
        cols=line.split(maxsplit=5)
        need(5<=len(cols)<=6 and cols[0]=="LISTEN","HEALTH_SOCKET_FORMAT")
        addr,sep,port=cols[3].rpartition(":")
        need(sep and addr and re.fullmatch("[0-9]{1,5}",port) and
             0<int(port)<=65535,"HEALTH_SOCKET_ADDRESS")
        if addr.startswith("[") and addr.endswith("]"):addr=addr[1:-1]
        pids=frozenset(int(p) for p in re.findall(r"\bpid=([0-9]+)(?=[,)\s])",
                    cols[5] if len(cols)==6 else ""))
        rows.append((addr,int(port),pids))
        need(len(rows)<=4096,"HEALTH_SOCKET_BOUND")
    return tuple(rows)

def listeners():
    return parse_listeners(run_readonly(["/usr/bin/ss","-H","-ltnp"]))

def running_pid(state):
    need(state["LoadState"]=="loaded" and state["ActiveState"]=="active" and
        state["SubState"]=="running" and int(state["MainPID"])>1,
        "HEALTH_RUNNING_UNIT_REQUIRED")
    return int(state["MainPID"])

def check_units(states):
    pid=running_pid(states[CANDIDATE])
    pgpid=running_pid(states[PG])
    # Staging is an explicit protected dependency of this legacy receipt.
    # Surface its own blocker rather than misdiagnosing the live candidate.
    try:
        running_pid(states[STAGING])
    except Refused as exc:
        raise Refused("HEALTH_STAGING_RUNNING_REQUIRED") from exc
    running_pid(states[DKIM])
    rec=states[RECOVERY]
    need(rec["LoadState"]=="loaded" and rec["ActiveState"]=="inactive" and
         rec["SubState"]=="dead" and rec["MainPID"]=="0",
         "HEALTH_RECOVERY_NOT_STOPPED")
    old=states[POSTFIX]
    need(old["LoadState"]=="loaded" and old["ActiveState"]=="active" and
         old["SubState"] in ("running","exited"),"HEALTH_INCUMBENT_NOT_ACTIVE")
    return pid,pgpid

def check_listeners(rows,pid,pgpid):
    private=[(a,p,owners) for a,p,owners in rows if p in PRIVATE_PORTS]
    need(len(private)==len(PRIVATE_PORTS) and
        {p for a,p,owners in private}==PRIVATE_PORTS and
        all(a=="127.0.0.1" and owners=={pid} for a,p,owners in private),
        "HEALTH_PRIVATE_LISTENER_IDENTITY")
    need(not any(pid in owners and (a!="127.0.0.1" or p not in PRIVATE_PORTS)
        for a,p,owners in rows),"HEALTH_UNEXPECTED_CANDIDATE_LISTENER")
    database=[(a,p,owners) for a,p,owners in rows if p==PGPORT]
    need(len(database)==1 and database[0][0]=="127.0.0.1" and
         pgpid in database[0][2],"HEALTH_DATABASE_LISTENER_IDENTITY")
    # Only listener presence, not public ownership, routing, TLS or delivery.
    return sorted({p for a,p,owners in rows if p in PUBLIC_PORTS and
                   a not in ("127.0.0.1","::1")})

def process_start(pid):
    raw=(Path("/proc")/str(pid)/"stat").read_bytes()
    need(len(raw)<=8192,"HEALTH_PROCESS_STAT")
    fields=raw.rsplit(b")",1)[-1].split()
    need(len(fields)>19 and fields[19].isdigit(),"HEALTH_PROCESS_STAT")
    return fields[19]

def process_fingerprint(pid):
    acct=pwd.getpwnam("kmjmailprd")
    proc=Path("/proc")/str(pid)
    start=process_start(pid)
    need(proc.stat().st_uid==acct.pw_uid and
         os.readlink(proc/"exe")==str(RUNTIME),"HEALTH_EXECUTABLE_IDENTITY")
    # Open the actual executing inode, not merely the expected release path.
    fd=os.open(proc/"exe",os.O_RDONLY|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        s=os.fstat(stream.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and
             s.st_gid==acct.pw_gid and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode)==0o550 and s.st_size==BINARY_BYTES,
             "HEALTH_EXECUTABLE_METADATA")
        digest=hashlib.file_digest(stream,"sha256").hexdigest()
        need(digest==BINARY,"HEALTH_EXECUTABLE_DIGEST")
    current=(proc/"exe").stat()
    need(process_start(pid)==start and os.readlink(proc/"exe")==str(RUNTIME) and
         (current.st_dev,current.st_ino)==(s.st_dev,s.st_ino),
         "HEALTH_PROCESS_CHANGED")
    return start

def collect():
    before={name:unit(name) for name in UNITS}
    pid,pgpid=check_units(before)
    fingerprint=process_fingerprint(pid)
    pgstart=process_start(pgpid)
    public=check_listeners(listeners(),pid,pgpid)
    after={name:unit(name) for name in UNITS}
    need(before==after and process_start(pid)==fingerprint and
         process_start(pgpid)==pgstart,"HEALTH_UNIT_CHANGED")
    need(check_listeners(listeners(),pid,pgpid)==public,"HEALTH_LISTENERS_CHANGED")
    return {"schema":"KMJ_PRIVATE_MAIL_HEALTH_V1","status":"PRIVATE_PROCESS_LISTENERS_VERIFIED",
            "candidate_pid":pid,"source_sha":SOURCE,"binary_sha256":BINARY,
            "private_tcp_ports":sorted(PRIVATE_PORTS),"database_tcp_port":PGPORT,
            "public_listener_ports_observed":public,"recovery_stopped":True,
            "staging_active":True,"incumbent_postfix_opendkim_active":True,
            "unit_file_state":before[CANDIDATE]["UnitFileState"],
            "protocol_acceptance_retested":False,"database_restore_verified":False,
            "public_delivery_verified":False,"durable_restart_verified":False,
            "production_ready":False}

def receipt(report,now):
    # Fixed public-to-local-platform envelope. Never include underlying errors,
    # paths, command output, configuration, credentials or mailbox contents.
    verified=report is not None
    if verified:
        need(report.get("status")=="PRIVATE_PROCESS_LISTENERS_VERIFIED" and
             report.get("source_sha")==SOURCE and report.get("binary_sha256")==BINARY and
             report.get("private_tcp_ports")==sorted(PRIVATE_PORTS) and
             report.get("database_tcp_port")==PGPORT and
             type(report.get("candidate_pid")) is int and report["candidate_pid"]>1,
             "HEALTH_RECEIPT_SCOPE")
    return {"schema":"KMJ_PRIVATE_MAIL_HEALTH_RECEIPT_V1",
            "observed_at_epoch":now,
            "status":"verified" if verified else "blocked",
            "source_sha":SOURCE,"binary_sha256":BINARY,
            "candidate_pid":report["candidate_pid"] if verified else None,
            "private_tcp_ports":sorted(PRIVATE_PORTS) if verified else [],
            "database_tcp_port":PGPORT if verified else None,
            "production_ready":False}

def check_receipt_directory(fd):
    s=os.fstat(fd)
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==s.st_gid==0 and
         stat.S_IMODE(s.st_mode)==0o755,"HEALTH_RECEIPT_DIRECTORY")

def write_receipt_at(fd,document):
    data=(json.dumps(document,sort_keys=True,separators=(",",":"))+"\n").encode()
    need(len(data)<=4096,"HEALTH_RECEIPT_BOUND")
    try:
        prior=os.stat(RECEIPT_NAME,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:
        prior=None
    if prior is not None:
        need(stat.S_ISREG(prior.st_mode) and prior.st_uid==0 and prior.st_gid==0 and
             prior.st_nlink==1 and stat.S_IMODE(prior.st_mode)==0o644,
             "HEALTH_RECEIPT_DESTINATION")
    temporary=".receipt-"+secrets.token_hex(16)
    out=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(out,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(),0o644)
            os.fsync(stream.fileno())
        os.replace(temporary,RECEIPT_NAME,src_dir_fd=fd,dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        try:os.unlink(temporary,dir_fd=fd)
        except FileNotFoundError:pass

def publish_receipt(document):
    # The reviewed host installer must provision this fixed root-owned directory.
    # No arbitrary path, directory creation, sudo, or service changes here.
    run=os.open("/run",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        check_receipt_directory(run)
        fd=os.open(RECEIPT_DIR,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=run)
        try:
            check_receipt_directory(fd)
            write_receipt_at(fd,document)
        finally:os.close(fd)
    finally:os.close(run)

def main():
    publish=sys.argv[1:]==["--publish-receipt"]
    authorized=False
    try:
        need((len(sys.argv)==1 or publish) and os.getuid()==os.geteuid()==0 and
             socket.gethostname().split(".")[0]=="KMJ-elite","HEALTH_ELITE_ROOT_ONLY")
        authorized=True
        report=collect()
        if publish:publish_receipt(receipt(report,int(time.time())))
        print(json.dumps(report,sort_keys=True),flush=True)
        return 0
    except Refused as exc:
        print("KMJ_PRIVATE_MAIL_HEALTH=BLOCKED_"+str(exc),flush=True)
    except (OSError,KeyError,ValueError,subprocess.SubprocessError):
        print("KMJ_PRIVATE_MAIL_HEALTH=BLOCKED_LOCAL_READ_FAILURE",flush=True)
    if authorized and publish:
        try:publish_receipt(receipt(None,int(time.time())))
        except (OSError,ValueError):print("KMJ_HEALTH_RECEIPT_PUBLICATION_BLOCKED",flush=True)
    return 2

if __name__=="__main__":sys.exit(main())
