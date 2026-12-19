#!/usr/bin/python3
"""Destination-limited public mail egress fence for a future signed successor.

No standalone installer, no broad Internet egress, no public listener start.
Root adapter must hold a signed exclusive maintenance lease, stop only the
native candidate/recovery, prove the backup/rollback, then install this
exact table before starting the separately reviewed successor launcher.

Other service UIDs, incumbent Postfix and the existing Milter fence are
untouched. Native replies are permitted only on established loopback
server connections. Native initiated TCP is limited to the local database,
Milter, qualified TCP DNS resolver and direct public IPv4 SMTP/25.
All other candidate traffic (including UDP/IPv6/HTTPS) is dropped.
HTTPS MTA-STS policy retrieval requires separately qualified safe handling;
this narrow first policy is NOT complete public delivery readiness.
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess

ACCOUNT="kmjmailprd"
CANDIDATE="kmj-mail-engine-production-candidate.service"
RECOVERY="kmj-mail-engine-production-candidate-recovery.service"
TABLE="kmj_mail_public_egress"
CHAIN="candidate_output"
PRIORITY=-154
NFT="/usr/sbin/nft"
IP="/usr/sbin/ip"
RESOLVER="127.0.0.53"
PUBLIC_IP="150.242.200.81"
BIND=(3527,3528,3529,3530,3993,3994,38443)
CONNECT=(25,53,55433,7357)
LOCAL=(55433,7357)
RECOVERY_PORT=38444
OLD_NETWORK_BLOB="39b759aef733485796558defc59e7c1999f20adb"
# Special-use, loopback, carrier NAT, metadata/link-local, private,
# benchmarking, documentation, multicast and reserved networks.
SPECIAL=("0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
         "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
         "192.88.99.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24",
         "203.0.113.0/24","224.0.0.0/4","240.0.0.0/4",PUBLIC_IP+"/32")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C",
     "SYSTEMD_PAGER":"cat"}
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(d):return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()
def strict(raw):
    need(type(raw) is bytes and 0<len(raw)<=1048576,"EGRESS_FENCE_JSON_BOUND")
    def unique(items):
        d={}
        for k,v in items:
            need(k not in d,"EGRESS_FENCE_DUPLICATE_JSON");d[k]=v
        return d
    def invalid(_):raise Refused("EGRESS_FENCE_NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
def root_scope():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite",
         "EGRESS_FENCE_ELITE_ROOT")
def uid_value(uid):
    need(type(uid) is int and 1<=uid<2**32-1 and uid!=65534,"EGRESS_FENCE_UID")
    return uid
def identity():
    a=pwd.getpwnam(ACCOUNT);uid=uid_value(a.pw_uid)
    need(pwd.getpwuid(uid).pw_name==ACCOUNT and
         all(x.pw_name==ACCOUNT for x in pwd.getpwall() if x.pw_uid==uid),
         "EGRESS_FENCE_EXCLUSIVE_UID")
    return uid
def run(argv,code,*,data=None,timeout=15):
    p=subprocess.run(argv,input=data,stdin=None if data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=1048576,code)
    return p.stdout
def normalized_networks(values):
    need(type(values) in (tuple,list) and len(values)<=2048,"EGRESS_FENCE_PREFIX_BOUND")
    try:nets=[ipaddress.IPv4Network(x,strict=True) for x in values]
    except (ValueError,TypeError):raise Refused("EGRESS_FENCE_PREFIX") from None
    need(all(n.prefixlen>0 for n in nets),"EGRESS_FENCE_DEFAULT_PREFIX")
    return tuple(str(n) for n in ipaddress.collapse_addresses(nets))
def route_blocks(raw):
    rows=strict(raw)
    need(type(rows) is list and 1<=len(rows)<=1024 and all(type(r) is dict for r in rows),
         "EGRESS_FENCE_ROUTE_INVENTORY")
    explicit=[];default=False
    for row in rows:
        dst=row.get("dst")
        need(type(dst) is str and 0<len(dst)<=32,"EGRESS_FENCE_ROUTE_DESTINATION")
        if dst in ("default","0.0.0.0/0"):
            default=True;continue
        try:network=ipaddress.IPv4Network(dst,strict=True)
        except (ValueError,TypeError):raise Refused("EGRESS_FENCE_ROUTE_PREFIX") from None
        need(network.prefixlen>0,"EGRESS_FENCE_ROUTE_PREFIX")
        explicit.append(str(network))
    need(default,"EGRESS_FENCE_DEFAULT_ROUTE_MISSING")
    # Every explicit local or policy route is excluded, even if its CIDR
    # is publicly numbered. No provider management subnet is assumed safe.
    return normalized_networks([*SPECIAL,*explicit])
def read_blocks():
    return route_blocks(run([IP,"-j","-4","route","show","table","all"],
                            "EGRESS_FENCE_ROUTE_QUERY"))
def verify_blocks(blocks):
    need(type(blocks) is tuple and blocks==normalized_networks(blocks)
         and len(blocks)<=512 and
         all(any(ipaddress.IPv4Network(s).subnet_of(ipaddress.IPv4Network(b))
                 for b in blocks) for s in SPECIAL),"EGRESS_FENCE_BLOCKSET_SCOPE")
    return blocks
def rules(uid,blocks):
    uid_value(uid);verify_blocks(blocks)
    owner=f"meta skuid {uid} "
    ports="{ "+", ".join(map(str,(*BIND,RECOVERY_PORT)))+" }"
    deny="{ "+", ".join(blocks)+" }"
    return (f"create table inet {TABLE}\n"
        f"add chain inet {TABLE} {CHAIN} {{ type filter hook output priority {PRIORITY}; policy accept; }}\n"
        f"add rule inet {TABLE} {CHAIN} {owner}ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport {ports} ct direction reply ct state established accept\n"
        f"add rule inet {TABLE} {CHAIN} {owner}ip daddr 127.0.0.1 tcp dport {{ 55433, 7357 }} accept\n"
        f"add rule inet {TABLE} {CHAIN} {owner}ip daddr {RESOLVER} tcp dport 53 accept\n"
        f"add rule inet {TABLE} {CHAIN} {owner}meta nfproto ipv4 fib daddr type != unicast drop\n"
        f"add rule inet {TABLE} {CHAIN} {owner}ip daddr {deny} drop\n"
        f"add rule inet {TABLE} {CHAIN} {owner}meta nfproto ipv4 tcp dport 25 accept\n"
        f"add rule inet {TABLE} {CHAIN} {owner}drop\n").encode("ascii")
def match(left,right,op="=="):
    return {"match":{"op":op,"left":left,"right":right}}
def ip(field,value):return match({"payload":{"protocol":"ip","field":field}},value)
def tcp(field,value):return match({"payload":{"protocol":"tcp","field":field}},value)
def meta(key,value):return match({"meta":{"key":key}},value)
def ports_expr(doc,field,wanted):
    try:
        vals=doc["match"]["right"]["set"]
        return (type(vals) is list and len(vals)==len(wanted) and
                all(type(v) is int for v in vals) and set(vals)==set(wanted) and
                doc==tcp(field,{"set":vals}))
    except (KeyError,TypeError):return False
def blocks_expr(doc,blocks):
    try:
        vals=doc["match"]["right"]["set"]
        need(type(vals) is list and 1<=len(vals)<=2048 and
             doc==ip("daddr",{"set":vals}),"EGRESS_FENCE_PREFIX_EXPR")
        nets=[]
        for v in vals:
            if type(v) is str:nets.append(str(ipaddress.IPv4Network(v,strict=True)))
            elif type(v) is dict and set(v)=={"prefix"}:
                p=v["prefix"]
                need(type(p) is dict and set(p)=={"addr","len"} and type(p["len"]) is int,
                     "EGRESS_FENCE_PREFIX_EXPR")
                nets.append(str(ipaddress.IPv4Network((p["addr"],p["len"]),strict=True)))
            elif type(v) is dict and set(v)=={"range"}:
                pair=v["range"]
                need(type(pair) is list and len(pair)==2,"EGRESS_FENCE_RANGE_EXPR")
                nets.extend(str(n) for n in ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(pair[0]),ipaddress.IPv4Address(pair[1])))
            else:return False
        return normalized_networks(nets)==blocks
    except (ValueError,KeyError,TypeError,AttributeError):return False
def exact_fence(raw,uid,blocks):
    try:
        uid_value(uid);verify_blocks(blocks)
        doc=strict(raw);rows=doc["nftables"]
        need(type(rows) is list and 9<=len(rows)<=10 and all(type(x) is dict and len(x)==1
             and next(iter(x)) in ("metainfo","table","chain","rule") for x in rows),
             "EGRESS_FENCE_OBJECT_SCOPE")
        tab=[x["table"] for x in rows if "table" in x]
        chain=[x["chain"] for x in rows if "chain" in x]
        rs=[x["rule"] for x in rows if "rule" in x]
        need(len(tab)==len(chain)==1 and len(rs)==7 and
             tab[0].get("family")=="inet" and tab[0].get("name")==TABLE,
             "EGRESS_FENCE_TABLE")
        c=chain[0]
        need((c.get("family"),c.get("table"),c.get("name"),c.get("type"),
              c.get("hook"),c.get("prio"),c.get("policy"))==
             ("inet",TABLE,CHAIN,"filter","output",PRIORITY,"accept"),
             "EGRESS_FENCE_CHAIN")
        owner=meta("skuid",uid)
        expr=[]
        for r in rs:
            e=r.get("expr")
            need(r.get("family")=="inet" and r.get("table")==TABLE and r.get("chain")==CHAIN
                 and type(e) is list and len(e)>=2 and e[0]==owner
                 and type(e[0]["match"]["right"]) is int,"EGRESS_FENCE_RULE_SCOPE")
            expr.append(e[1:])
        reply,local,dns,fib,blocked,smtp,other=expr
        state=match({"ct":{"key":"state"}},"established")
        state_in=match({"ct":{"key":"state"}},2,"in")
        return (len(reply)==6 and reply[:2]==[ip("saddr","127.0.0.1"),ip("daddr","127.0.0.1")]
            and ports_expr(reply[2],"sport",(*BIND,RECOVERY_PORT)) and reply[3]==match({"ct":{"key":"direction"}},1)
            and reply[4] in (state,state_in) and reply[5]=={"accept":None}
            and len(local)==3 and local[0]==ip("daddr","127.0.0.1")
            and ports_expr(local[1],"dport",LOCAL) and local[2]=={"accept":None}
            and dns==[ip("daddr",RESOLVER),tcp("dport",53),{"accept":None}]
            and len(fib)==3 and fib[0] in (meta("nfproto","ipv4"),meta("nfproto",2))
            and fib[1] in (match({"fib":{"flags":["daddr"],"result":"type"}},"unicast","!="),
                           match({"fib":{"flags":["daddr"],"result":"type"}},1,"!="))
            and fib[2]=={"drop":None}
            and len(blocked)==2 and blocks_expr(blocked[0],blocks) and blocked[1]=={"drop":None}
            and len(smtp)==3 and smtp[0] in (meta("nfproto","ipv4"),meta("nfproto",2))
            and smtp[1:]==[tcp("dport",25),{"accept":None}]
            and other==[{"drop":None}])
    except (ValueError,KeyError,TypeError,AttributeError):return False
def table_present():
    raw=run([NFT,"list","tables"],"EGRESS_FENCE_TABLE_LIST")
    return ("table inet "+TABLE).encode() in raw.splitlines()
def observe(uid,blocks):
    raw=run([NFT,"-j","-nn","list","table","inet",TABLE],"EGRESS_FENCE_READBACK")
    need(exact_fence(raw,uid,blocks),"EGRESS_FENCE_EXACT_READBACK")
    return raw
def stopped(uid):
    for unit in (CANDIDATE,RECOVERY):
        raw=run(["/usr/bin/systemctl","show","--all","--no-pager",
            "--property=Id,LoadState,ActiveState,SubState,MainPID,NeedDaemonReload","--",unit],
            "EGRESS_FENCE_UNIT_QUERY").decode("ascii","strict")
        fields={}
        for line in raw.splitlines():
            k,sep,v=line.partition("=")
            need(sep and k not in fields,"EGRESS_FENCE_UNIT_FIELDS");fields[k]=v
        need(fields=={"Id":unit,"LoadState":"loaded","ActiveState":"inactive",
             "SubState":"dead","MainPID":"0","NeedDaemonReload":"no"},
             "EGRESS_FENCE_CANDIDATE_MUST_BE_STOPPED")
    # No unrelated or leftover process may already have the native UID.
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():continue
        try:raw=(path/"status").read_bytes()
        except (FileNotFoundError,ProcessLookupError):continue
        need(len(raw)<=65536,"EGRESS_FENCE_PROC_BOUND")
        ids=[l.split()[1:] for l in raw.splitlines() if l.startswith(b"Uid:")]
        need(len(ids)==1 and len(ids[0])==4 and all(x.isdigit() for x in ids[0]),
             "EGRESS_FENCE_PROC_UID")
        need(uid not in tuple(map(int,ids[0])),"EGRESS_FENCE_UID_ACTIVE")
    raw=run(["/usr/bin/ss","-H","-ltn"],"EGRESS_FENCE_PORT_QUERY")
    for line in raw.decode("ascii","strict").splitlines():
        fields=line.split()
        need(len(fields)==5 and fields[0]=="LISTEN","EGRESS_FENCE_PORT_FORMAT")
        port=fields[3].rsplit(":",1)[-1]
        need(port.isdigit() and int(port) not in (*BIND,RECOVERY_PORT),
             "EGRESS_FENCE_NATIVE_PORT_ACTIVE")
    return True
def guard_ok(guard):
    need(callable(guard) and guard() is True,"EGRESS_FENCE_SIGNED_LEASE")
def install(guard,journal,*,expected_blocks_sha256,backup_restore_verified):
    root_scope();guard_ok(guard)
    need(callable(journal) and backup_restore_verified is True,"EGRESS_FENCE_BACKUP")
    uid=identity();blocks=read_blocks();policy=rules(uid,blocks)
    need(sha(canonical(list(blocks)))==expected_blocks_sha256 and stopped(uid)
         and not table_present(),"EGRESS_FENCE_SIGNED_BASELINE")
    run([NFT,"-c","-f","-"],"EGRESS_FENCE_SYNTAX",data=policy)
    need(journal({"schema":"KMJ_PUBLIC_EGRESS_FENCE_INTENT_V1","uid":uid,
         "blocked_prefixes_sha256":expected_blocks_sha256,"rules_sha256":sha(policy),
         "public_cutover":False}) is True,"EGRESS_FENCE_INTENT")
    guard_ok(guard)
    need(identity()==uid and read_blocks()==blocks and stopped(uid) and not table_present(),
         "EGRESS_FENCE_PREMUTATION_DRIFT")
    created=False;owned_raw=None
    try:
        run([NFT,"-f","-"],"EGRESS_FENCE_INSTALL",data=policy);created=True
        owned_raw=observe(uid,blocks)
        need(identity()==uid and read_blocks()==blocks and stopped(uid) and
             observe(uid,blocks)==owned_raw,"EGRESS_FENCE_INSTALL_DRIFT")
        guard_ok(guard)
        result={"schema":"KMJ_PUBLIC_EGRESS_FENCE_READBACK_V1","uid":uid,
                "blocked_prefixes_sha256":expected_blocks_sha256,"rules_sha256":sha(policy),
                "nft_readback_sha256":sha(owned_raw),"exact_destination_fence_installed":True,
                "actual_native_restart_verified":False,"physical_dnssec_and_dnsbl_verified":False,
                "physical_external_delivery_verified":False,"public_cutover":False,
                "production_ready":False}
        need(journal(dict(result)) is True,"EGRESS_FENCE_COMPLETION_JOURNAL")
        return result
    except BaseException:
        if created:
            try:
                need(owned_raw is not None and identity()==uid and read_blocks()==blocks
                     and stopped(uid) and observe(uid,blocks)==owned_raw,
                     "EGRESS_FENCE_ROLLBACK_REVIEW_REQUIRED")
                run([NFT,"delete","table","inet",TABLE],"EGRESS_FENCE_ROLLBACK")
                need(not table_present(),"EGRESS_FENCE_ROLLBACK_READBACK")
                need(journal({"schema":"KMJ_PUBLIC_EGRESS_FENCE_ROLLBACK_V1",
                     "uid":uid,"public_cutover":False}) is True,"EGRESS_FENCE_ROLLBACK_JOURNAL")
            except BaseException:raise Refused("EGRESS_FENCE_ROLLBACK_REVIEW_REQUIRED") from None
        elif table_present():raise Refused("EGRESS_FENCE_AMBIGUOUS_CREATE_REVIEW_REQUIRED") from None
        raise
def verify_existing(guard,*,expected_blocks_sha256,expected_rules_sha256):
    root_scope();guard_ok(guard)
    uid=identity();blocks=read_blocks();raw=observe(uid,blocks)
    need(sha(canonical(list(blocks)))==expected_blocks_sha256
         and sha(rules(uid,blocks))==expected_rules_sha256
         and read_blocks()==blocks and identity()==uid and observe(uid,blocks)==raw,
         "EGRESS_FENCE_RUNNING_DRIFT")
    guard_ok(guard)
    return {"exact_destination_fence_verified":True,"actual_egress_qualification":False,
            "continuous_route_and_firewall_guard_required":True,
            "public_cutover":False,"production_ready":False}
def restrict_child(old):
    """Use the unchanged historical TCP-only seccomp/Landlock primitive.

    This has no executable launch and cannot authorize a successor start.
    A signed root startup guard must independently validate the current
    persistent fence and marker before the unprivileged caller reaches it.
    """
    a=pwd.getpwnam(ACCOUNT)
    need(os.getuid()==os.geteuid()==a.pw_uid!=0 and os.getgid()==os.getegid()==a.pw_gid,
         "EGRESS_FENCE_CHILD_IDENTITY")
    p=Path(old.__file__)
    need(p.name=="elite-private-network-confinement.py","EGRESS_FENCE_NETWORK_SOURCE")
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        st=os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022
             and st.st_nlink==1 and 0<st.st_size<=262144,"EGRESS_FENCE_NETWORK_SOURCE")
        raw=stream.read(262145)
    need(len(raw)==st.st_size and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
         ==OLD_NETWORK_BLOB,"EGRESS_FENCE_NETWORK_SOURCE_PIN")
    return old.restrict_network(BIND,CONNECT)
