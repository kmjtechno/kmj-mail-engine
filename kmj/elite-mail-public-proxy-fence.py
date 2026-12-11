#!/usr/bin/python3
"""Actual fixed loopback PROXY UID fence building block, not a public switch.

No standalone mutation CLI. A separately signed and reviewed root-local
transaction supplies the current authority/lease guard and durable journal.
The dedicated locked system account must already be provisioned under that
authority. This module can install ONLY its own exact nftables table while
all four future proxy backend ports are unused. It verifies real temporary
loopback canary connections as the dedicated UID and actual denials as root
and nobody, then closes all canary sockets. No production mail, DNS,
registry, incumbent services, public listeners or SMTP egress is modified.
A future signed successor service must require and continuously reverify
the fence before binding these ports; this result is not restart readiness.
"""
import errno
import grp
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
import time

ACCOUNT="kmjmailproxy"
TABLE="kmj_mail_public_proxy_fence"
OUT="local_output"
IN="local_input"
PORTS=(3528,3529,3530,3994)
PRIORITY=-153
NFT="/usr/sbin/nft"
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def root_scope():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "PROXY_FENCE_ELITE_ROOT")
def valid_uid(uid):
    need(type(uid) is int and 1<=uid<65534,"PROXY_FENCE_UID")
    return uid
def locked_shadow():
    # Python 3.13 removed spwd; inspect only the one fixed account's lock
    # bit from the trusted root-local shadow file. Never emit any field.
    fd=os.open("/etc/shadow",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1
             and not st.st_mode&0o027 and 0<st.st_size<=1048576,
             "PROXY_FENCE_SHADOW_IDENTITY")
        raw=f.read(1048577)
        need(len(raw)==st.st_size,"PROXY_FENCE_SHADOW_BOUND")
    selected=[row.split(b":",2) for row in raw.splitlines()
              if row.startswith(ACCOUNT.encode()+b":")]
    return len(selected)==1 and len(selected[0])==3 and selected[0][1].startswith((b"!",b"*"))
def identity():
    root_scope()
    u=pwd.getpwnam(ACCOUNT);g=grp.getgrnam(ACCOUNT)
    need(u.pw_name==g.gr_name==ACCOUNT and valid_uid(u.pw_uid)==u.pw_uid
         and valid_uid(g.gr_gid)==u.pw_gid
         and u.pw_dir=="/nonexistent" and u.pw_shell in ("/usr/sbin/nologin","/usr/bin/false")
         and g.gr_mem in ([],[ACCOUNT])
         and all(x.gr_name==ACCOUNT for x in grp.getgrall()
                 if ACCOUNT in x.gr_mem or x.gr_gid==g.gr_gid)
         and pwd.getpwuid(u.pw_uid).pw_name==ACCOUNT
         and grp.getgrgid(g.gr_gid).gr_name==ACCOUNT
         and locked_shadow(),
         "PROXY_FENCE_DEDICATED_LOCKED_IDENTITY")
    # Refuse any other account sharing the same UID/GID.
    need(all(x.pw_name==ACCOUNT for x in pwd.getpwall()
             if x.pw_uid==u.pw_uid or x.pw_gid==u.pw_gid),"PROXY_FENCE_SHARED_IDENTITY")
    return u.pw_uid
def run(args,reason,*,data=None,timeout=12,maximum=262144):
    p=subprocess.run(args,input=data,stdin=None if data is not None else subprocess.DEVNULL,
         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=maximum,reason)
    return p.stdout
def rules(uid):
    valid_uid(uid)
    ports="{ "+", ".join(map(str,PORTS))+" }"
    return (f"create table inet {TABLE}\n"
         f"add chain inet {TABLE} {OUT} {{ type filter hook output priority {PRIORITY}; policy accept; }}\n"
         f"add chain inet {TABLE} {IN} {{ type filter hook input priority {PRIORITY}; policy accept; }}\n"
         f"add rule inet {TABLE} {OUT} ip daddr 127.0.0.1 tcp dport {ports} meta skuid != {uid} reject with tcp reset\n"
         f'add rule inet {TABLE} {IN} iifname != "lo" ip daddr 127.0.0.1 tcp dport {ports} drop\n').encode("ascii")
def strict(raw):
    def unique(items):
        d={}
        for key,value in items:
            need(key not in d,"PROXY_FENCE_DUPLICATE_JSON");d[key]=value
        return d
    def invalid(_):raise Refused("PROXY_FENCE_NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def match(left,right,op="=="):
    return {"match":{"op":op,"left":left,"right":right}}
def port_match(doc):
    try:
        m=doc["match"];values=m["right"]["set"]
        return (type(values) is list and len(values)==len(PORTS)
            and all(type(v) is int for v in values) and set(values)==set(PORTS)
            and doc==match({"payload":{"protocol":"tcp","field":"dport"}},
                           {"set":values}))
    except (KeyError,TypeError,AttributeError):return False
def fence_matches(raw,uid):
    try:
        valid_uid(uid)
        doc=strict(raw);rows=doc["nftables"]
        if type(rows) is not list or not 5<=len(rows)<=6 or any(
            type(r) is not dict or len(r)!=1 or next(iter(r)) not in
            ("metainfo","table","chain","rule") for r in rows):return False
        table=[r["table"] for r in rows if "table" in r]
        chains=[r["chain"] for r in rows if "chain" in r]
        rs=[r["rule"] for r in rows if "rule" in r]
        if len(table)!=1 or len(chains)!=2 or len(rs)!=2:return False
        if table[0].get("family")!="inet" or table[0].get("name")!=TABLE:return False
        if any(r.get("family")!="inet" or r.get("table")!=TABLE for r in chains+rs):return False
        if {(c.get("name"),c.get("type"),c.get("hook"),c.get("prio"),c.get("policy"))
              for c in chains}!={(OUT,"filter","output",PRIORITY,"accept"),
                                 (IN,"filter","input",PRIORITY,"accept")}:return False
        by_chain={r.get("chain"):r.get("expr") for r in rs}
        if set(by_chain)!={OUT,IN}:return False
        x,y=by_chain[OUT],by_chain[IN]
        if type(x) is not list or type(y) is not list or len(x)!=4 or len(y)!=4:return False
        ip=match({"payload":{"protocol":"ip","field":"daddr"}},"127.0.0.1")
        return (x[0]==ip and port_match(x[1]) and x[2]==match({"meta":{"key":"skuid"}},uid,"!=")
            and type(x[2]["match"]["right"]) is int and x[3]=={"reject":{"type":"tcp reset"}}
            and y[0]==match({"meta":{"key":"iifname"}},"lo","!=")
            and y[1]==ip and port_match(y[2]) and y[3]=={"drop":None})
    except (ValueError,TypeError,KeyError,AttributeError):return False
def table_present():
    raw=run([NFT,"list","tables"],"PROXY_FENCE_LIST")
    return ("table inet "+TABLE).encode() in raw.splitlines()
def observe(uid):
    raw=run([NFT,"-j","-nn","list","table","inet",TABLE],"PROXY_FENCE_READBACK")
    need(fence_matches(raw,uid),"PROXY_FENCE_EXACT_READBACK")
    return raw
def unused():
    # ss -H -ltn returns addresses only. Never expose its raw output.
    raw=run(["/usr/bin/ss","-H","-ltn"],"PROXY_FENCE_PORTS")
    for line in raw.decode("ascii","strict").splitlines():
        fields=line.split()
        need(len(fields)==5 and fields[0]=="LISTEN","PROXY_FENCE_PORT_FORMAT")
        port=fields[3].rsplit(":",1)[-1]
        need(port.isdigit(),"PROXY_FENCE_PORT_FORMAT")
        if int(port) in PORTS:return False
    return True
def verify_dedicated_idle(uid):
    # No existing process may use the newly provisioned locked UID during
    # the canary qualification. Later real proxy identity is a separate gate.
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():continue
        try:raw=(path/"status").read_bytes()
        except (FileNotFoundError,ProcessLookupError):continue
        need(len(raw)<=65536,"PROXY_FENCE_PROC_BOUND")
        rows=[line.split()[1:] for line in raw.splitlines() if line.startswith(b"Uid:")]
        need(len(rows)==1 and len(rows[0])==4 and all(x.isdigit() for x in rows[0]),
             "PROXY_FENCE_PROC_UID")
        need(uid not in tuple(map(int,rows[0])),"PROXY_FENCE_UID_ALREADY_IN_USE")
def check_guard(guard):
    need(callable(guard) and guard() is True,"PROXY_FENCE_SIGNED_LEASE")
PROBE='''import errno,socket,sys
mode=sys.argv[1]
ports=(3528,3529,3530,3994)
for port in ports:
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as c:
        c.settimeout(3)
        try:c.connect(("127.0.0.1",port))
        except OSError as e:
            if mode!="denied" or e.errno not in (errno.ECONNREFUSED,errno.EACCES,errno.EPERM):sys.exit(2)
            continue
        if mode!="allowed":sys.exit(3)
        data=b""
        while len(data)<20:
            chunk=c.recv(20-len(data))
            if not chunk:break
            data+=chunk
        if data!=b"KMJ-PROXY-FENCE-QA!\\n":sys.exit(4)
print("ALLOWED" if mode=="allowed" else "DENIED")
'''
MARKER=b"KMJ-PROXY-FENCE-QA!\n"
def root_denied():
    for port in PORTS:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as c:
            c.settimeout(3)
            try:c.connect(("127.0.0.1",port))
            except OSError as e:
                need(e.errno in (errno.ECONNREFUSED,errno.EACCES,errno.EPERM),
                     "PROXY_FENCE_ROOT_DENIAL_ERRNO")
            else:raise Refused("PROXY_FENCE_ROOT_BYPASS")
def canary(uid,guard):
    root_scope();check_guard(guard)
    need(identity()==uid and unused(),"PROXY_FENCE_CANARY_PRECONDITION")
    verify_dedicated_idle(uid);initial=observe(uid)
    sockets=[];child=None
    try:
        for port in PORTS:
            s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);sockets.append(s)
            s.settimeout(4);s.bind(("127.0.0.1",port));s.listen(1)
        # All canaries are genuinely listening before testing denials.
        root_denied();check_guard(guard)
        need(run(["/usr/sbin/runuser","-u","nobody","--","/usr/bin/python3","-I","-B","-c",
             PROBE,"denied"],"PROXY_FENCE_UNRELATED_DENIAL",timeout=16)==b"DENIED\n",
             "PROXY_FENCE_UNRELATED_BYPASS")
        check_guard(guard)
        child=subprocess.Popen(["/usr/sbin/runuser","-u",ACCOUNT,"--","/usr/bin/python3",
             "-I","-B","-c",PROBE,"allowed"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
             stderr=subprocess.DEVNULL,env=ENV)
        for s in sockets:
            with s.accept()[0] as conn:
                need(conn.getpeername()[0]=="127.0.0.1","PROXY_FENCE_CANARY_PEER")
                conn.settimeout(3);conn.sendall(MARKER)
        raw,_=child.communicate(timeout=10)
        need(child.returncode==0 and raw==b"ALLOWED\n","PROXY_FENCE_DEDICATED_DENIED")
        check_guard(guard);need(observe(uid)==initial,"PROXY_FENCE_CANARY_DRIFT")
    finally:
        if child is not None and child.poll() is None:child.kill();child.wait(timeout=5)
        for s in sockets:s.close()
    need(unused() and identity()==uid and observe(uid)==initial,"PROXY_FENCE_CANARY_CLEANUP")
    verify_dedicated_idle(uid);check_guard(guard)
    return {"dedicated_uid_allowed":True,"root_and_unrelated_uid_denied":True,
            "four_actual_loopback_canaries_verified":True,"canary_listeners_removed":True,
            "actual_native_proxy_listener_verified":False,"public_cutover":False}
def install(guard,journal):
    """Called only by the reviewed signed host adapter; no CLI for mutation."""
    root_scope();check_guard(guard);need(callable(journal),"PROXY_FENCE_JOURNAL")
    uid=identity();verify_dedicated_idle(uid)
    need(not table_present() and unused(),"PROXY_FENCE_PREEXISTING_STATE")
    policy=rules(uid)
    run([NFT,"-c","-f","-"],"PROXY_FENCE_SYNTAX",data=policy)
    need(journal({"schema":"KMJ_PUBLIC_PROXY_FENCE_INTENT_V1","uid":uid,
          "rules_sha256":sha(policy),"ports":list(PORTS),"public_cutover":False}) is True,
          "PROXY_FENCE_INTENT")
    check_guard(guard);need(identity()==uid and unused() and not table_present(),
                          "PROXY_FENCE_PREMUTATION_DRIFT")
    created=False;owned_raw=None
    try:
        run([NFT,"-f","-"],"PROXY_FENCE_INSTALL",data=policy);created=True
        raw=observe(uid);owned_raw=raw
        need(journal({"schema":"KMJ_PUBLIC_PROXY_FENCE_READBACK_V1","uid":uid,
              "rules_sha256":sha(policy),"nft_readback_sha256":sha(raw),
              "public_cutover":False}) is True,"PROXY_FENCE_READBACK_JOURNAL")
        result=canary(uid,guard)
        check_guard(guard);need(observe(uid)==raw,"PROXY_FENCE_FINAL_DRIFT")
        result.update(scope="ACTUAL_PRIVATE_PROXY_FENCE_CANARY_ONLY",
            uid=uid,rules_sha256=sha(policy),nft_readback_sha256=sha(raw),
            fence_active=True,durable_restart_verified=False,production_ready=False)
        need(journal(dict(result)) is True,"PROXY_FENCE_COMPLETION_JOURNAL")
        return result
    except BaseException:
        # On ambiguity retain the restrictive table; never remove unknown
        # firewall state or weaken a live native listener. Only undo the
        # exact table created here, and only when all backend ports are free.
        if created:
            try:
                need(owned_raw is not None and unused() and identity()==uid
                     and observe(uid)==owned_raw,
                     "PROXY_FENCE_ROLLBACK_REVIEW_REQUIRED")
                run([NFT,"delete","table","inet",TABLE],"PROXY_FENCE_ROLLBACK")
                need(not table_present(),"PROXY_FENCE_ROLLBACK_READBACK")
                need(journal({"schema":"KMJ_PUBLIC_PROXY_FENCE_ROLLBACK_V1",
                     "uid":uid,"public_cutover":False}) is True,"PROXY_FENCE_ROLLBACK_JOURNAL")
            except BaseException:raise Refused("PROXY_FENCE_ROLLBACK_REVIEW_REQUIRED") from None
        elif table_present():raise Refused("PROXY_FENCE_AMBIGUOUS_CREATE_REVIEW_REQUIRED") from None
        raise
if __name__=="__main__":
    try:
        root_scope()
        need(sys.argv[1:]==["--verify-existing-fence-only"],"PROXY_FENCE_READ_ONLY_CLI")
        uid=identity();observe(uid)
        print(json.dumps({"scope":"READ_ONLY_PRIVATE_PROXY_FENCE_RULES",
            "exact_rules_verified":True,"dedicated_locked_uid_verified":True,
            "live_canary_verified":False,"public_cutover":False,"production_ready":False},
            sort_keys=True))
    except Exception as e:
        code=str(e) if type(e) is Refused else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",code):code="PROXY_FENCE_REFUSED"
        print("KMJ_PUBLIC_PROXY_FENCE_BLOCKED="+code,flush=True);sys.exit(2)
