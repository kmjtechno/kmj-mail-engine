#!/usr/bin/python3
"""Fixed, read-only public mail frontdoor inventory for ELITE.

No DNS record change, SMTP submission, queue mutation, persistent file write,
private TLS key export, service stop/start or public cutover. Explicit signed
quiescent evidence mode revalidates root-only historical authority and read-only
PG isolation using the pinned prepare helper (temporary root-only pgpass). The private candidate cannot
be promoted by an inventory result. Explicit signed public admission,
TLS handoff, native egress, history/queue reconciliation and Platform
authority switch remain separate mandatory gates.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import smtplib
import socket
import ssl
import stat
import subprocess
import sys
import time

HOST="mail.kmjtechno.com"
DOMAIN="kmjtechno.com"
IP="150.242.200.81"
CANDIDATE="kmj-mail-engine-production-candidate.service"
RECOVERY="kmj-mail-engine-production-candidate-recovery.service"
RECEIPT=Path("/etc/kmj-mail-engine/production-candidate/native-milter-admission/activation.json")
REQUAL=RECEIPT.with_name("private-requalification.json")
GRANT=RECEIPT.with_name("grant.json")
REGISTRY=RECEIPT.with_name("registry-receipt.json")
QUIESCENT=RECEIPT.with_name("private-requalification-quiescent.json")
OWNER_PUBLIC_KEY=Path("/etc/kmj-mail-engine/staging/owner-ed25519.pub")
HELPER="elite-private-milter-requalification.py"
INSTALLER="elite-private-milter-install.py"
HELPER_BLOB="53f9772571e8f269c2ae5731227a09fd299e9081"
INSTALLER_BLOB="3d3ab5029d5e07fe11bb94cdca542595bf72acb1"
QUIESCENT_SCOPE="CURRENT_PRIVATE_SMTP_QUIESCENT_STAGING_ONLY"
QUIESCENT_GRANT_SCOPE="OWNER_PRIVATE_SMTP_QA_WITH_QUIESCENT_STAGING_V1"
HEX=re.compile("[a-f0-9]{64}")

SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
RUNTIME=Path("/opt/kmj-mail-engine/production-candidate/releases")/SOURCE/"kmj-mail-engine"
BINARY="dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33"
PUBLIC=(25,465,587,993)
PRIVATE=(3527,3993,38443)
PROXY=(3528,3529,3530,3994)
UNITS=(CANDIDATE,RECOVERY,"postfix.service","postfix@-.service","opendkim.service","nginx.service",
       "haproxy.service","kmj-mail-native-clamd.service","kmj-mail-native-milter.service",
       "kmj-mail-clamav-bridge.socket","kmj-mail-clamav-bridge-fence.service")
TOOLS={"haproxy":"/usr/sbin/haproxy","nginx":"/usr/sbin/nginx",
       "nft":"/usr/sbin/nft","dig":"/usr/bin/dig","postqueue":"/usr/sbin/postqueue",
       "openssl":"/usr/bin/openssl","ip":"/usr/sbin/ip","ss":"/usr/bin/ss"}
FIELDS=("LoadState","ActiveState","SubState","MainPID")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C","SYSTEMD_PAGER":"cat"}
MAX=1048576
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def run(argv,timeout=12):
    result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=timeout,env=ENV,check=False)
    need(result.returncode==0 and len(result.stdout)<=MAX,"PREFLIGHT_COMMAND_FAILED")
    return result.stdout.decode("utf-8","strict")
def installed(path):
    try:
        st=os.stat(path)
        return stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and os.access(path,os.X_OK)
    except OSError:return False
def parse_unit(raw,name):
    fields=FIELDS if name.endswith(".service") else FIELDS[:-1]
    result={}
    for line in raw.splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in result,"PREFLIGHT_UNIT_FIELDS")
        result[k]=v
    need(set(FIELDS[:-1])<=set(result),"PREFLIGHT_UNIT_IDENTITY")
    if name.endswith(".service") and result["LoadState"]=="loaded":
        need("MainPID" in result and re.fullmatch("[0-9]{1,10}",result["MainPID"]),
             "PREFLIGHT_UNIT_PID")
    elif "MainPID" in result:
        need(re.fullmatch("[0-9]{1,10}",result["MainPID"]),"PREFLIGHT_UNIT_PID")
    else:result["MainPID"]="0"
    return result
def unit(name):
    need(name in UNITS,"PREFLIGHT_UNIT_SCOPE")
    fields=FIELDS if name.endswith(".service") else FIELDS[:-1]
    proc=subprocess.run(["/usr/bin/systemctl","show","--all","--no-pager",
             "--property="+",".join(fields),"--",name],stdin=subprocess.DEVNULL,
             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12,env=ENV,check=False)
    need(len(proc.stdout)<=8192,"PREFLIGHT_UNIT_BOUND")
    result=parse_unit(proc.stdout.decode("utf-8","strict"),name)
    need(proc.returncode==0 or result["LoadState"]=="not-found","PREFLIGHT_UNIT_QUERY")
    return result
def valid_requalification_receipt(doc, current_pid, historical, old_digest, grant_digest, registry_digest, now):
    if type(doc) is not dict or doc.get("scope")!="CURRENT_PRIVATE_SMTP_REQUALIFICATION_ONLY":
        return False
    if type(doc.get("verified_at")) is not int or not now-300 <= doc["verified_at"] <= now+5:
        return False
    if type(doc.get("candidate_pid")) is not int or doc["candidate_pid"]!=current_pid or current_pid<=1:
        return False
    historical_pid=historical.get("candidate_pid") if type(historical) is dict else None
    if type(historical_pid) is not int or not valid_private_receipt(historical,historical_pid):
        return False
    if any(doc.get(k)!=v for k,v in (
        ("historical_activation_sha256",old_digest),
        ("registry_receipt_sha256",registry_digest),
        ("grant_sha256",grant_digest))):
        return False
    if doc.get("public_cutover") is not False or doc.get("production_ready") is not False:
        return False
    if doc.get("fresh_registry_readback_verified") is not False:
        return False
    candidate=dict(doc,scope="ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP",
                   durable_signed_restart_verified=True,
                   registry_readback_verified=True,
                   fresh_backup_restore_verified=True)
    return valid_private_receipt(candidate,current_pid)

def incumbent_pid(states):
    candidates={int(states[name]["MainPID"]) for name in ("postfix.service","postfix@-.service")
        if states[name]["LoadState"]=="loaded" and states[name]["ActiveState"]=="active"
        and int(states[name]["MainPID"])>1}
    return next(iter(candidates)) if len(candidates)==1 else 0
POSTFIX_INSTANCE="postfix@-.service"
POSTFIX_CGROUP="/system.slice/system-postfix.slice/"+POSTFIX_INSTANCE
POSTFIX_DAEMON=Path("/usr/lib/postfix/sbin")
def postfix_instance_unit():
    fields=("Id","LoadState","ActiveState","SubState","MainPID","ControlGroup","NeedDaemonReload")
    raw=run(["/usr/bin/systemctl","show","--all","--no-pager",
             "--property="+",".join(fields),"--",POSTFIX_INSTANCE])
    result={}
    for line in raw.splitlines():
        k,sep,v=line.partition("=")
        need(sep and k in fields and k not in result,"PREFLIGHT_POSTFIX_INSTANCE_FIELDS")
        result[k]=v
    need(set(result)==set(fields),"PREFLIGHT_POSTFIX_INSTANCE_FIELDS")
    return result

def postfix_socket_process(pid):
    proc=Path("/proc")/str(pid)
    instance=process_instance(pid)
    exe=Path(os.readlink(proc/"exe"))
    s=(proc/"exe").stat()
    need(exe.parent==POSTFIX_DAEMON and exe.name in ("master","smtpd","postscreen")
         and stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
         "PREFLIGHT_POSTFIX_EXECUTABLE")
    group=(proc/"cgroup").read_text()
    need(group=="0::"+POSTFIX_CGROUP+"\n","PREFLIGHT_POSTFIX_CGROUP")
    fields={}
    for line in (proc/"status").read_text().splitlines():
        k,sep,v=line.partition(":")
        if k in ("PPid","Uid"):
            values=v.split()
            need(sep and k not in fields and all(x.isascii() and x.isdigit() for x in values),
                 "PREFLIGHT_POSTFIX_PROCESS_FIELDS")
            fields[k]=tuple(map(int,values))
    need(set(fields)=={"PPid","Uid"} and len(fields["PPid"])==1 and len(fields["Uid"])==4
         and process_instance(pid)==instance,"PREFLIGHT_POSTFIX_PROCESS_DRIFT")
    return (exe.name,fields["PPid"][0],fields["Uid"],instance,s.st_dev,s.st_ino)

def resolve_postfix_owner(rows,state,identity):
    """Require one actual root master holding each port-25 listener.
    Inherited smtpd/postscreen holders are allowed only if direct children
    of the same master in the exact loaded Postfix instance cgroup.
    Never accept PID 0, unknown socket ownership or process-name guesses.
    """
    need(type(state) is dict and all(state.get(k)==v for k,v in (
         ("Id",POSTFIX_INSTANCE),("LoadState","loaded"),("ActiveState","active"),
         ("SubState","running"),("ControlGroup",POSTFIX_CGROUP),("NeedDaemonReload","no")))
         and re.fullmatch("[0-9]{1,10}",state.get("MainPID","")),
         "PREFLIGHT_POSTFIX_INSTANCE")
    sockets=[owners for _addr,port,owners in rows if port==25]
    need(bool(sockets) and all(owners for owners in sockets),"PREFLIGHT_POSTFIX_PORT_OWNER")
    owners=set().union(*sockets)
    need(0<len(owners)<=128 and all(type(pid) is int and pid>1 for pid in owners),
         "PREFLIGHT_POSTFIX_OWNER_BOUND")
    proof={pid:identity(pid) for pid in owners}
    masters=[pid for pid,item in proof.items() if item[0]=="master" and item[2]==(0,0,0,0)]
    need(len(masters)==1,"PREFLIGHT_POSTFIX_MASTER_UNIQUE")
    master=masters[0]
    need(int(state["MainPID"]) in (0,master) and all(master in x for x in sockets),
         "PREFLIGHT_POSTFIX_MASTER_LISTENER")
    for pid,item in proof.items():
        if pid==master:continue
        need(item[0] in ("smtpd","postscreen") and item[1]==master,
             "PREFLIGHT_POSTFIX_FOREIGN_HOLDER")
    need(all(identity(pid)==value for pid,value in proof.items()),"PREFLIGHT_POSTFIX_OWNER_DRIFT")
    return master,proof

def verified_postfix_owner(rows):
    try:
        state=postfix_instance_unit()
        master,proof=resolve_postfix_owner(rows,state,postfix_socket_process)
        need(postfix_instance_unit()==state,"PREFLIGHT_POSTFIX_INSTANCE_DRIFT")
        return master,proof
    except (OSError,ValueError,Refused,subprocess.SubprocessError,TypeError):
        return None

def listeners(raw):
    rows=[]
    for line in raw.splitlines():
        parts=line.split(maxsplit=5)
        need(len(parts) in (5,6) and parts[0]=="LISTEN","PREFLIGHT_LISTENER_FORMAT")
        address,sep,port=parts[3].rpartition(":")
        need(sep and address and port.isdigit() and 0<int(port)<=65535,
             "PREFLIGHT_LISTENER_ADDRESS")
        if address.startswith("[") and address.endswith("]"):address=address[1:-1]
        owners=frozenset(int(x) for x in re.findall(r"\bpid=([0-9]+)(?=[,)\s])",parts[5] if len(parts)==6 else ""))
        rows.append((address,int(port),owners))
        need(len(rows)<=4096,"PREFLIGHT_LISTENER_BOUND")
    return tuple(rows)
def listener_report(rows,pid,postfix_pid):
    private=[(a,p,o) for a,p,o in rows if p in PRIVATE]
    candidate_ok=pid>1 and len(private)==len(PRIVATE) and {p for _,p,_ in private}==set(PRIVATE) and all(
        a=="127.0.0.1" and o=={pid} for a,_,o in private)
    candidate_extra=any(pid>1 and pid in o and (a!="127.0.0.1" or p not in PRIVATE) for a,p,o in rows)
    occupied=sorted({p for _,p,_ in rows if p in PROXY})
    public=[(a,p,o) for a,p,o in rows if p in PUBLIC]
    ports25=[(a,o) for a,p,o in public if p==25]
    # Postfix may be a wrapper unit with MainPID=0. Do not claim ownership
    # unless the observed service PID actually owns all port-25 sockets.
    incumbent_owned=bool(ports25) and postfix_pid>1 and all(o=={postfix_pid} for _,o in ports25)
    return {"private_candidate_listeners_exact":candidate_ok and not candidate_extra,
        "public_port25_observed":any(a not in ("127.0.0.1","::1") for a,_ in ports25),
        "public_port25_postfix_pid_verified":incumbent_owned,
        "occupied_proxy_backend_ports":occupied,
        "occupied_public_ports":sorted({p for _,p,_ in public}),
        "non_smtp_public_ports_free":not any(p!=25 for _,p,_ in public)}
def local_ip(raw):
    data=json.loads(raw)
    need(type(data) is list and len(data)<=256,"PREFLIGHT_IP_INVENTORY")
    return any(a.get("family")=="inet" and a.get("local")==IP
               for link in data if type(link) is dict for a in link.get("addr_info",[])
               if type(a) is dict)
def txt_lines(raw):
    # dig +short TXT can split a single RR into quoted segments.
    # Parse literal DNS text only; never shell-expand or print its contents.
    result=[]
    for line in raw.splitlines():
        tokens=re.findall(r'"([^"\\]*)"',line)
        if tokens and re.fullmatch(r'\s*(?:"[^"\\]*"\s*)+',line):result.append("".join(tokens))
    return result
def dmarc_version_first(record):
    """RFC 9989: v must be first and the DMARC1 value is case-sensitive."""
    if type(record) is not str:return False
    first=record.split(";",1)[0]
    name,sep,value=first.partition("=")
    return bool(sep and name.strip().lower()=="v" and value.strip()=="DMARC1")
def dmarc_reject_policy_advertised(records):
    """Advisory DNS policy, not proof that recipients enforce DMARC."""
    if len(records)!=1 or not dmarc_version_first(records[0]):return False
    tags={}
    for part in records[0].split(";"):
        part=part.strip()
        if not part:continue
        name,sep,value=part.partition("=")
        key=name.strip().lower();value=value.strip().lower()
        if (not sep or not re.fullmatch("[a-z][a-z0-9]*",key)
            or key in tags or not value or len(value)>1024):return False
        tags[key]=value
    # RFC 9989 testing mode does not request ordinary rejection. RFC 7489
    # receivers can still honor historical sampling: no partial pct counts as
    # a full enforcement policy, even though pct is now historical.
    return (tags.get("v")=="dmarc1" and tags.get("p")=="reject"
            and tags.get("t","n")=="n"
            and tags.get("pct","100")=="100")

def aaaa_empty_dns_confirmed(raw):
    """Only NOERROR plus an explicit zero-answer DNS header proves absent AAAA.

    dig +short can produce no output on SERVFAIL, REFUSED or a timeout too,
    so empty text by itself must never be treated as a verified negative.
    """
    if type(raw) is not str or not 0<len(raw)<=4096:return False
    status=re.findall(r"status:\s*([A-Z]+)\s*,",raw)
    counts=re.findall(r"\bQUERY:\s*([0-9]+),\s*ANSWER:\s*([0-9]+)\s*,",raw)
    # Bind the zero-answer response to THIS exact DNS question, not merely
    # to a syntactically valid header which could describe a different host.
    question=re.findall(r"(?im)^;\s*"+re.escape(HOST)+
                        r"\.\s+IN\s+AAAA\s*$",raw)
    section=re.findall(r"(?m)^;; QUESTION SECTION:\s*$",raw)
    return (status==["NOERROR"] and counts==[("1","0")]
            and len(section)==1 and len(question)==1)

def dns_report(a,mx,ptr,spf,dmarc,aaaa=None):
    # dig +short A may include a CNAME followed by the alias target's A.
    # An MX host must not be treated as a direct, exact A if an alias or an
    # unparseable row is present. Require a nonempty, fully IPv4-only answer.
    addrs=set();exact_a_rows=True;seen_a=False
    for row in a.splitlines():
        row=row.strip()
        if not row:exact_a_rows=False;continue
        try:addrs.add(str(ipaddress.IPv4Address(row)));seen_a=True
        except ValueError:exact_a_rows=False
    targets=[]
    for row in mx.splitlines():
        match=re.fullmatch(r"\s*([0-9]{1,5})\s+([A-Za-z0-9.-]+)\s*",row)
        if match:targets.append((int(match.group(1)),match.group(2).rstrip(".").lower()))
    targets.sort()
    spf_records=[x for x in txt_lines(spf) if x.lower().startswith("v=spf1 ")]
    spf_terms=spf_records[0].lower().split()[1:] if len(spf_records)==1 else []
    # RFC 7208: a matching '-'/'~'/'?' ip4 mechanism does NOT authorize the
    # Elite sender; neither does a blanket /0 or a broad unverified CIDR.
    # Only an explicit, positive /32 reached before a matching earlier
    # ip4/all mechanism counts as our *advertised* host authorization.
    # Other DNS-backed mechanisms can still precede it: this is not proof
    # of a real SPF pass or of DKIM/DMARC recipient alignment.
    explicit=False;elite=ipaddress.IPv4Address(IP)
    for term in spf_terms:
        mechanism=term[1:] if term[:1] in "+~-?" else term
        qualifier=term[:1] if term[:1] in "+~-?" else "+"
        if mechanism=="all":break
        if not mechanism.startswith("ip4:"):continue
        try:network=ipaddress.IPv4Network(mechanism[4:],strict=False)
        except ValueError:continue
        if elite in network:
            explicit=(qualifier=="+" and network.prefixlen==32)
            break
    # A prior 'all', regardless of qualifier, prevents terminal -all from
    # being the effective fallback. This flag remains policy advice only.
    no_earlier_all=all(term.lstrip("+~-?")!="all" for term in spf_terms[:-1])
    dmarc_records=[x for x in txt_lines(dmarc) if dmarc_version_first(x)]
    # DNS response must explicitly include a successful AAAA lookup. A missing
    # observation is not evidence that IPv6 delivery can't reach another MTA.
    return {"mail_a_exact":seen_a and exact_a_rows and addrs=={IP},
            "mail_aaaa_absent":aaaa_empty_dns_confirmed(aaaa),
            "mx_only_native_hostname":bool(targets) and all(name==HOST for _,name in targets),
            "ptr_matches_mail_hostname":{x.rstrip(".").lower() for x in ptr.splitlines()}=={HOST},
            "spf_explicit_elite_ip":explicit,
            "spf_hardfail_policy_advertised":explicit and no_earlier_all
                and len(spf_terms)>=2 and spf_terms[-1]=="-all",
            "dmarc_record_present":len(dmarc_records)==1,
            "dmarc_reject_policy_advertised":dmarc_reject_policy_advertised(dmarc_records),
            "external_delivery_verified":False}
def queue_counts(raw):
    count=0;recipients=0
    for line in raw.splitlines():
        d=json.loads(line)
        need(type(d) is dict and type(d.get("queue_id")) is str and
             type(d.get("recipients")) is list,"PREFLIGHT_QUEUE_FORMAT")
        count+=1;recipients+=len(d["recipients"])
        need(count<=10000 and recipients<=100000,"PREFLIGHT_QUEUE_BOUND")
    return {"messages":count,"recipients":recipients,"empty":count==recipients==0,
            "retry_window_reconciled":False}
def trusted_bytes(path,modes,maximum):
    need(path.is_absolute(),"PREFLIGHT_ABSOLUTE_PATH")
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PREFLIGHT_RECEIPT_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode) in modes and 0<s.st_size<=maximum,
             "PREFLIGHT_RECEIPT_FILE")
        raw=f.read(maximum+1)
        need(len(raw)==s.st_size,"PREFLIGHT_RECEIPT_SIZE")
    return raw

def strict(raw):
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"PREFLIGHT_DUPLICATE_JSON")
            result[k]=v
        return result
    def invalid(_):raise Refused("PREFLIGHT_NONFINITE_JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def trusted_receipt(path):
    raw=trusted_bytes(path,(0o400,),16384)
    return strict(raw),sha(raw)

def process_instance(pid):
    raw=(Path("/proc")/str(pid)/"stat").read_bytes()
    fields=raw.rsplit(b")",1)[-1].split()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    need(len(raw)<=8192 and len(fields)>19 and fields[19].isdigit()
         and re.fullmatch("[a-f0-9-]{36}",boot),"PREFLIGHT_PROCESS_INSTANCE")
    return sha(boot.encode()+b":"+fields[19])

def valid_quiescent_receipt(doc, signed, signed_raw, signature, expected,
                            historical, old_digest, grant_digest, registry_digest, pid, now):
    if type(doc) is not dict or type(signed) is not dict or type(expected) is not dict:
        return False
    grant_fields={"schema","scope","host","candidate_pid","candidate_instance_sha256",
        "staging_state_sha256","staging_unit_sha256","helper_sha256",
        "historical_grant_sha256","historical_registry_sha256","historical_activation_sha256",
        "issued_at","expires_at"}
    extra={"staging_state_sha256","candidate_instance_sha256","quiescent_grant_sha256",
           "quiescent_signature_sha256","quiescent_authorization_expires_at"}
    receipt_fields={"scope","candidate_pid","verified_at","historical_activation_sha256",
        "registry_receipt_sha256","grant_sha256","smtp","scanner_outage","public_cutover",
        "fresh_registry_readback_verified","production_ready"}|extra
    if set(signed)!=grant_fields or set(expected)!=grant_fields or set(doc)!=receipt_fields:
        return False
    if (type(signed["schema"]) is not int or signed["schema"]!=1
        or signed["scope"]!=QUIESCENT_GRANT_SCOPE or signed["host"]!="KMJ-elite"
        or type(signed["candidate_pid"]) is not int or signed["candidate_pid"]!=pid
        or doc["scope"]!=QUIESCENT_SCOPE):
        return False
    if any(type(signed[k]) is not str or not HEX.fullmatch(signed[k]) for k in
           grant_fields-{"schema","scope","host","candidate_pid","issued_at","expires_at"}):
        return False
    if any(type(signed[k]) is not type(expected[k]) or signed[k]!=expected[k]
           for k in grant_fields-{"issued_at","expires_at"}):
        return False
    issued,expires,observed=signed["issued_at"],signed["expires_at"],doc["verified_at"]
    if not (all(type(v) is int for v in (issued,expires,observed,now,expected["issued_at"],expected["expires_at"]))
            and 0<issued<=observed<=now+5 and now-300<=observed
            and observed<expires and now<expires<=min(issued+900,expected["expires_at"])
            and type(doc["quiescent_authorization_expires_at"]) is int
            and doc["quiescent_authorization_expires_at"]==expires):
        return False
    if any(doc[k]!=v for k,v in (
            ("staging_state_sha256",signed["staging_state_sha256"]),
            ("candidate_instance_sha256",signed["candidate_instance_sha256"]),
            ("quiescent_grant_sha256",sha(signed_raw)),
            ("quiescent_signature_sha256",sha(signature)))):
        return False
    if any(signed[k]!=v for k,v in (
            ("historical_grant_sha256",grant_digest),
            ("historical_registry_sha256",registry_digest),
            ("historical_activation_sha256",old_digest))):
        return False
    # Reuse only the existing historical + current SMTP evidence validation.
    # This does not assert a fresh registry readback or fresh backup/restore.
    legacy={k:v for k,v in doc.items() if k not in extra}
    legacy["scope"]="CURRENT_PRIVATE_SMTP_REQUALIFICATION_ONLY"
    return valid_requalification_receipt(legacy,pid,historical,old_digest,
                                         grant_digest,registry_digest,now)

def verify_owner_signature(key,raw,signature):
    # Use anonymous memory descriptors, not persistent credential files or shell.
    need(0<len(key)<=4096 and len(signature)==64,"PREFLIGHT_SIGNATURE_FORMAT")
    fds=[]
    try:
        for data in (key,raw,signature):
            fd=os.memfd_create("kmj-public-proof",os.MFD_CLOEXEC)
            fds.append(fd)
            with os.fdopen(os.dup(fd),"wb") as stream:
                stream.write(data)
            os.lseek(fd,0,os.SEEK_SET)
        paths=["/proc/self/fd/"+str(fd) for fd in fds]
        def openssl(args):
            r=subprocess.run([TOOLS["openssl"],*args],stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,
                timeout=10,pass_fds=tuple(fds),check=False)
            need(r.returncode==0 and len(r.stdout)<=4096,"PREFLIGHT_OWNER_SIGNATURE")
            return r.stdout
        der=openssl(["pkey","-pubin","-in",paths[0],"-outform","DER"])
        need(len(der)==44 and der.startswith(bytes.fromhex("302a300506032b6570032100")),
             "PREFLIGHT_OWNER_ED25519")
        for fd in fds:os.lseek(fd,0,os.SEEK_SET)
        openssl(["pkeyutl","-verify","-pubin","-inkey",paths[0],"-rawin",
                 "-in",paths[1],"-sigfile",paths[2]])
    finally:
        for fd in fds:os.close(fd)

def quiescent_evidence(directory,pid):
    # Explicit opt-in; only the exact reviewed root-local helper may run.
    # Its prepare operation rechecks original signed authority, read-only PG
    # isolation (temporary root-only pgpass), process and staging protection.
    need(directory.parent==Path("/root") and re.fullmatch(
        r"kmj-mail-requal-v3\.[A-Za-z0-9]{6,32}",directory.name),"PREFLIGHT_EVIDENCE_DIRECTORY")
    ds=directory.lstat()
    need(stat.S_ISDIR(ds.st_mode) and ds.st_uid==ds.st_gid==0 and
         stat.S_IMODE(ds.st_mode)==0o700,"PREFLIGHT_EVIDENCE_DIRECTORY")
    specs={directory/HELPER:((0o600,),262144),
           directory/INSTALLER:((0o600,),262144),
           directory/"quiescent-staging-grant.json":((0o400,),8192),
           directory/"quiescent-staging-grant.sig":((0o400,),64),
           RECEIPT:((0o400,),16384),GRANT:((0o400,),8192),
           REGISTRY:((0o400,),8192),QUIESCENT:((0o400,),16384),
           OWNER_PUBLIC_KEY:((0o400,0o444,0o600,0o644),4096)}
    files={p:trusted_bytes(p,*spec) for p,spec in specs.items()}
    need(blob(files[directory/HELPER])==HELPER_BLOB and
         blob(files[directory/INSTALLER])==INSTALLER_BLOB,"PREFLIGHT_REQUAL_HELPER_PIN")
    old=strict(files[RECEIPT]);grant=strict(files[GRANT]);doc=strict(files[QUIESCENT])
    raw=files[directory/"quiescent-staging-grant.json"]
    signature=files[directory/"quiescent-staging-grant.sig"]
    signed=strict(raw)
    need(type(grant) is dict and grant.get("owner_public_key_sha256")==sha(files[OWNER_PUBLIC_KEY]),
         "PREFLIGHT_OWNER_KEY_PIN")
    verify_owner_signature(files[OWNER_PUBLIC_KEY],raw,signature)
    result=run(["/usr/bin/python3","-I","-B",str(directory/HELPER),
                "--prepare-quiescent-staging-authorization","--confirm",
                "OWNER_PREPARE_PRIVATE_QUIESCENT_QA"],timeout=120)
    lines=result.splitlines()
    need(len(lines)==2 and lines[0]=="KMJ_MAIL_PRODUCTION_CANDIDATE_PG_ISOLATION=PASS",
         "PREFLIGHT_REQUAL_AUTHORITY")
    expected=strict(lines[1])
    need(type(expected) is dict and expected.get("helper_sha256")==sha(files[directory/HELPER])
         and expected.get("candidate_instance_sha256")==process_instance(pid),
         "PREFLIGHT_REQUAL_PROCESS_PIN")
    need(valid_quiescent_receipt(doc,signed,raw,signature,expected,old,
        sha(files[RECEIPT]),sha(files[GRANT]),sha(files[REGISTRY]),pid,int(time.time())),
        "PREFLIGHT_QUIESCENT_RECEIPT_INVALID_OR_EXPIRED")
    need(all(trusted_bytes(p,*specs[p])==raw for p,raw in files.items()),
         "PREFLIGHT_REQUAL_EVIDENCE_DRIFT")
    return sha(files[QUIESCENT]),doc["candidate_instance_sha256"],doc["verified_at"],signed["expires_at"]

def valid_private_receipt(doc,pid):
    if not (type(doc) is dict and doc.get("scope")=="ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP" and
        type(doc.get("candidate_pid")) is int and doc["candidate_pid"]==pid and pid>1 and
        all(doc.get(k) is True for k in ("durable_signed_restart_verified",
            "registry_readback_verified","fresh_backup_restore_verified")) and
        doc.get("public_cutover") is False):return False
    smtp=doc.get("smtp");outage=doc.get("scanner_outage")
    if type(smtp) is not dict or type(outage) is not dict:return False
    if not all(smtp.get(k) is True for k in ("clean_mailbox_witness","rejected_mail_absent",
        "jmap_clean_witness","jmap_rejected_mail_absent","actual_oversize_body_verified",
        "oversize_declared_size_denied","unauthenticated_relay_denied","authenticated_relay_denied",
        "unknown_recipient_denied","outage_verified")):return False
    for k,low,high in (("clean_data_code",250,250),("eicar_data_code",500,599),
                      ("oversize_data_code",500,599)):
        v=smtp.get(k)
        if type(v) is not int or not low<=v<=high:return False
    code=outage.get("outage_data_code")
    return (type(code) is int and 400<=code<=499 and
        outage.get("deferred_message_not_delivered") is True and
        outage.get("post_outage_clean_data_code")==250 and
        outage.get("post_outage_mailbox_verified") is True and
        smtp.get("public_cutover") is False and outage.get("public_cutover") is False)
def candidate_identity(pid):
    if pid<=1:return False
    try:
        proc=Path("/proc")/str(pid);acct=pwd.getpwnam("kmjmailprd")
        if proc.stat().st_uid!=acct.pw_uid or os.readlink(proc/"exe")!=str(RUNTIME):return False
        with (proc/"exe").open("rb") as f:
            s=os.fstat(f.fileno())
            return (s.st_uid==0 and s.st_gid==acct.pw_gid and s.st_nlink==1 and
                    stat.S_IMODE(s.st_mode)==0o550 and s.st_size==92545472 and
                    hashlib.file_digest(f,"sha256").hexdigest()==BINARY)
    except (OSError,KeyError):return False
def incumbent_tls():
    # EHLO/STARTTLS/QUIT only, against the existing local interface. No MAIL,
    # RCPT, DATA, authentication, or certificate/private-key file read.
    ctx=ssl.create_default_context()
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    with smtplib.SMTP(IP,25,timeout=12,local_hostname="kmj-preflight.invalid") as s:
        need(s.ehlo()[0]==250 and s.has_extn("starttls"),"PREFLIGHT_INCUMBENT_TLS_UNAVAILABLE")
        s._host=HOST
        need(s.starttls(context=ctx)[0]==220,"PREFLIGHT_INCUMBENT_TLS")
        cert=s.sock.getpeercert()
        return {"local_incumbent_smtp_tls_hostname_chain_verified":bool(cert),
                "native_certificate_handoff_verified":False}
def collect(quiescent_directory=None):
    tools={k:installed(v) for k,v in TOOLS.items()}
    states={n:unit(n) for n in UNITS}
    pid=int(states[CANDIDATE]["MainPID"])
    socket_rows=listeners(run([TOOLS["ss"],"-H","-ltnp"]))
    postfix_proof=verified_postfix_owner(socket_rows)
    observed=listener_report(socket_rows,pid,incumbent_pid(states))
    # The legacy unit PID heuristic is not authoritative. Require the
    # actual process/cgroup proof even when MainPID appears to match.
    observed["public_port25_postfix_pid_verified"]=postfix_proof is not None
    report={"scope":"READ_ONLY_PUBLIC_FRONTDOOR_HOST_INVENTORY",
        "candidate_binary_verified":candidate_identity(pid),"tools_present":tools,
        "units":{n:{"active":s["ActiveState"],"loaded":s["LoadState"]} for n,s in states.items()},
        "listeners":observed,"private_smtp_receipt_verified":False,
        "public_ip_local":False,"dns":None,"queue":None,"incumbent_tls":None,
        "public_cutover":False,"production_ready":False,"host_mutation":False}
    if tools["ip"]:report["public_ip_local"]=local_ip(run([TOOLS["ip"],"-j","-4","addr","show"]))
    if tools["dig"]:
        try:
            def dig(name,kind):return run([TOOLS["dig"],"+time=3","+tries=1","+short",name,kind])
            ptr=run([TOOLS["dig"],"+time=3","+tries=1","+short","-x",IP])
            report["dns"]=dns_report(dig(HOST,"A"),dig(DOMAIN,"MX"),ptr,dig(DOMAIN,"TXT"),dig("_dmarc."+DOMAIN,"TXT"),run([TOOLS["dig"],"+time=3","+tries=1","+noall","+comments","+question",HOST,"AAAA"]))
        except (OSError,ValueError,Refused,subprocess.SubprocessError):report["dns_query_failed"]=True
    if tools["postqueue"]:
        report["queue"]=queue_counts(run([TOOLS["postqueue"],"-j"]))
    try:
        doc,digest=trusted_receipt(RECEIPT)
        if valid_private_receipt(doc,pid) and report["candidate_binary_verified"] and observed["private_candidate_listeners_exact"]:
            # A historical receipt plus matching numeric PID is not proof
            # of a current process instance: Linux can recycle PIDs.
            # Only the separately time-bound requalification or signed
            # quiescent evidence below may set the fresh verified flag.
            report["historical_private_receipt_pid_match_only"]=True
            report["historical_private_receipt_sha256"]=digest
    except FileNotFoundError:pass
    except (OSError,ValueError,Refused):report["private_smtp_receipt_invalid"]=True
    if not report["private_smtp_receipt_verified"]:
        try:
            historical,old_digest=trusted_receipt(RECEIPT)
            current,current_digest=trusted_receipt(REQUAL)
            _,grant_digest=trusted_receipt(GRANT)
            _,registry_digest=trusted_receipt(REGISTRY)
            if (valid_requalification_receipt(current,pid,historical,old_digest,
                    grant_digest,registry_digest,int(time.time()))
                    and report["candidate_binary_verified"]
                    and observed["private_candidate_listeners_exact"]):
                report["private_smtp_receipt_verified"]=True
                report["private_smtp_receipt_sha256"]=current_digest
                report["private_smtp_receipt_kind"]="CURRENT_PID_REQUALIFICATION"
        except FileNotFoundError:pass
        except (OSError,ValueError,Refused,TypeError):
            report["private_smtp_receipt_invalid"]=True
    if report["public_ip_local"] and observed["public_port25_observed"]:
        try:report["incumbent_tls"]=incumbent_tls()
        except (OSError,ValueError,smtplib.SMTPException,Refused):
            report["incumbent_tls"]={"local_incumbent_smtp_tls_hostname_chain_verified":False,
                                      "native_certificate_handoff_verified":False}
    if quiescent_directory is not None:
        # Do not silently fall back to an old receipt when explicitly asked
        # to verify the new evidence. Other public release gates stay closed.
        need(report["candidate_binary_verified"] and observed["private_candidate_listeners_exact"],
             "PREFLIGHT_QUIESCENT_CANDIDATE")
        digest,instance,verified,expires=quiescent_evidence(quiescent_directory,pid)
        report["private_smtp_receipt_verified"]=True
        report["private_smtp_receipt_sha256"]=digest
        report["private_smtp_receipt_kind"]="CURRENT_PID_SIGNED_QUIESCENT_STAGING"
        report["fresh_registry_readback_verified"]=False
        report["quiescent_staging_authorized"]=True
        need(process_instance(pid)==instance and int(time.time())-300<=verified
             and int(time.time())<expires,"PREFLIGHT_QUIESCENT_FINAL_DRIFT")
    need({n:unit(n) for n in UNITS}==states,"PREFLIGHT_UNIT_DRIFT")
    final_rows=listeners(run([TOOLS["ss"],"-H","-ltnp"]))
    final_proof=verified_postfix_owner(final_rows)
    final_report=listener_report(final_rows,pid,incumbent_pid(states))
    final_report["public_port25_postfix_pid_verified"]=final_proof is not None
    # SMTP TLS observation may itself spawn/retire smtpd children. Each
    # snapshot must independently prove their identity; the master instance
    # must remain fixed across the entire inventory.
    def master_pin(proof):
        return (proof[0],proof[1][proof[0]]) if proof is not None else None
    need(final_report==observed and master_pin(final_proof)==master_pin(postfix_proof),
         "PREFLIGHT_LISTENER_DRIFT")
    report["mandatory_remaining"]=[
        "signed_public_bind_and_native_dns_smtp_egress_policy",
        "dedicated_proxy_listener_registry_and_uid_fence",
        "public_tls_certificate_handoff_no_sni_and_renewal",
        "public_jmap_url_and_nginx_routes",
        "owner_staff_native_only_platform_transport_and_rollback",
        "legacy_history_and_queue_retry_reconciliation",
        "real_external_inbound_outbound_dkim_spf_dmarc",
        "atomic_cutover_and_later_retirement_observation"]
    return report
if __name__=="__main__":
    try:
        parser=argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--preflight",action="store_true")
        parser.add_argument("--quiescent-evidence-dir",type=Path)
        args=parser.parse_args()
        need(args.preflight and os.getuid()==os.geteuid()==0 and
             socket.gethostname().split(".")[0]=="KMJ-elite","PREFLIGHT_ELITE_ROOT")
        print(json.dumps(collect(args.quiescent_evidence_dir),sort_keys=True),flush=True)
    except Exception as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("KMJ_PUBLIC_FRONTDOOR_PREFLIGHT_BLOCKED="+reason,flush=True)
        sys.exit(2)
