#!/usr/bin/python3
"""Fixed, read-only public mail frontdoor inventory for ELITE.

No DNS record change, SMTP submission, queue mutation, file write, private
key read, service stop/start or public cutover. The private candidate cannot
be promoted by an inventory result. Explicit signed public admission,
TLS handoff, native egress, history/queue reconciliation and Platform
authority switch remain separate mandatory gates.
"""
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
REQUAL_RECEIPT=RECEIPT.with_name("current-private-qualification.json")
REGISTRY_RECEIPT=RECEIPT.with_name("registry-receipt.json")
GRANT_RECEIPT=RECEIPT.with_name("grant.json")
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
def incumbent_pid(states):
    candidates={int(states[name]["MainPID"]) for name in ("postfix.service","postfix@-.service")
        if states[name]["LoadState"]=="loaded" and states[name]["ActiveState"]=="active"
        and int(states[name]["MainPID"])>1}
    return next(iter(candidates)) if len(candidates)==1 else 0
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
def dns_report(a,mx,ptr,spf,dmarc):
    addrs=set()
    for row in a.splitlines():
        try:addrs.add(str(ipaddress.IPv4Address(row.strip())))
        except ValueError:pass
    targets=[]
    for row in mx.splitlines():
        match=re.fullmatch(r"\s*([0-9]{1,5})\s+([A-Za-z0-9.-]+)\s*",row)
        if match:targets.append((int(match.group(1)),match.group(2).rstrip(".").lower()))
    targets.sort()
    spf_records=[x for x in txt_lines(spf) if x.lower().startswith("v=spf1 ")]
    explicit=False
    if len(spf_records)==1:
        for item in spf_records[0].lower().split()[1:]:
            if item.startswith("+"):item=item[1:]
            if item.startswith("ip4:"):
                try:explicit=explicit or ipaddress.IPv4Address(IP) in ipaddress.IPv4Network(item[4:],strict=False)
                except ValueError:pass
    return {"mail_a_exact":addrs=={IP},"mx_only_native_hostname":bool(targets) and
              all(name==HOST for _,name in targets),
            "ptr_matches_mail_hostname":{x.rstrip(".").lower() for x in ptr.splitlines()}=={HOST},
            "spf_explicit_elite_ip":explicit,
            "dmarc_record_present":len([x for x in txt_lines(dmarc) if x.lower().startswith("v=dmarc1;")])==1,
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
def trusted_receipt(path):
    for parent in reversed(path.parents):
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "PREFLIGHT_RECEIPT_PARENT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and s.st_nlink==1 and
             stat.S_IMODE(s.st_mode)==0o400 and 0<s.st_size<=16384,"PREFLIGHT_RECEIPT_FILE")
        raw=f.read(16385)
        need(len(raw)==s.st_size,"PREFLIGHT_RECEIPT_SIZE")
    return json.loads(raw),hashlib.sha256(raw).hexdigest()
def valid_private_receipt(doc,pid):
    if not (type(doc) is dict and doc.get("scope")=="ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP" and
        type(doc.get("candidate_pid")) is int and doc["candidate_pid"]==pid and pid>1 and
        all(doc.get(k) is True for k in ("durable_signed_restart_verified",
            "registry_readback_verified","fresh_backup_restore_verified")) and
        doc.get("public_cutover") is False):return False
    return valid_smtp_qa(doc.get("smtp"), doc.get("scanner_outage"))


def valid_smtp_qa(smtp, outage):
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
def valid_recent_private_qualification(doc, pid, now, historical, history_hash,
                                       registry_hash, grant_hash):
    # Recent private QA is never fresh registry readback, a new owner grant,
    # proof of public TLS, or a public promotion.
    if not (type(doc) is dict and set(doc)=={
        "scope", "candidate_pid", "verified_at", "historical_activation_sha256",
        "registry_receipt_sha256", "grant_sha256", "smtp", "scanner_outage",
        "public_cutover", "fresh_registry_readback_verified", "production_ready"}
        and doc["scope"]=="CURRENT_PRIVATE_SMTP_REQUALIFICATION_ONLY"
        and type(pid) is int and pid>1 and
        type(doc["candidate_pid"]) is int and doc["candidate_pid"]==pid and
        type(doc["verified_at"]) is int and now-900<=doc["verified_at"]<=now
        and doc["historical_activation_sha256"]==history_hash
        and doc["registry_receipt_sha256"]==registry_hash
        and doc["grant_sha256"]==grant_hash
        and doc["public_cutover"] is False
        and doc["fresh_registry_readback_verified"] is False
        and doc["production_ready"] is False):return False
    if type(historical) is not dict:return False
    previous_pid=historical.get("candidate_pid")
    if type(previous_pid) is not int or not valid_private_receipt(historical, previous_pid):
        return False
    return valid_smtp_qa(doc["smtp"],doc["scanner_outage"])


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
def collect():
    tools={k:installed(v) for k,v in TOOLS.items()}
    states={n:unit(n) for n in UNITS}
    pid=int(states[CANDIDATE]["MainPID"])
    observed=listener_report(listeners(run([TOOLS["ss"],"-H","-ltnp"])),pid,
                             incumbent_pid(states))
    report={"scope":"READ_ONLY_PUBLIC_FRONTDOOR_HOST_INVENTORY",
        "candidate_binary_verified":candidate_identity(pid),"tools_present":tools,
        "units":{n:{"active":s["ActiveState"],"loaded":s["LoadState"]} for n,s in states.items()},
        "listeners":observed,"private_smtp_receipt_verified":False,
        "public_ip_local":False,"dns":None,"queue":None,"incumbent_tls":None,
        "public_cutover":False,"production_ready":False,"host_mutation":False,
        "current_private_requalification_verified":False}
    if tools["ip"]:report["public_ip_local"]=local_ip(run([TOOLS["ip"],"-j","-4","addr","show"]))
    if tools["dig"]:
        try:
            def dig(name,kind):return run([TOOLS["dig"],"+time=3","+tries=1","+short",name,kind])
            ptr=run([TOOLS["dig"],"+time=3","+tries=1","+short","-x",IP])
            report["dns"]=dns_report(dig(HOST,"A"),dig(DOMAIN,"MX"),ptr,dig(DOMAIN,"TXT"),dig("_dmarc."+DOMAIN,"TXT"))
        except (OSError,ValueError,Refused,subprocess.SubprocessError):report["dns_query_failed"]=True
    if tools["postqueue"]:
        report["queue"]=queue_counts(run([TOOLS["postqueue"],"-j"]))
    historical_doc=None
    historical_hash=None
    try:
        historical_doc,historical_hash=trusted_receipt(RECEIPT)
        if valid_private_receipt(historical_doc,pid) and report["candidate_binary_verified"] and observed["private_candidate_listeners_exact"]:
            report["private_smtp_receipt_verified"]=True
            report["private_smtp_receipt_sha256"]=historical_hash
    except FileNotFoundError:pass
    except (OSError,ValueError,Refused):report["private_smtp_receipt_invalid"]=True
    try:
        fresh,fresh_hash=trusted_receipt(REQUAL_RECEIPT)
        _,registry_hash=trusted_receipt(REGISTRY_RECEIPT)
        _,grant_hash=trusted_receipt(GRANT_RECEIPT)
        if (report["candidate_binary_verified"] and observed["private_candidate_listeners_exact"]
            and valid_recent_private_qualification(fresh,pid,int(time.time()),historical_doc,
                                                   historical_hash,registry_hash,grant_hash)):
            report["private_smtp_receipt_verified"]=True
            report["current_private_requalification_verified"]=True
            report["private_smtp_receipt_sha256"]=fresh_hash
    except FileNotFoundError:pass
    except (OSError,ValueError,Refused):report["private_requalification_receipt_invalid"]=True
    if report["public_ip_local"] and observed["public_port25_observed"]:
        try:report["incumbent_tls"]=incumbent_tls()
        except (OSError,ValueError,smtplib.SMTPException,Refused):
            report["incumbent_tls"]={"local_incumbent_smtp_tls_hostname_chain_verified":False,
                                      "native_certificate_handoff_verified":False}
    need({n:unit(n) for n in UNITS}==states,"PREFLIGHT_UNIT_DRIFT")
    need(listener_report(listeners(run([TOOLS["ss"],"-H","-ltnp"])),pid,
         incumbent_pid(states))==observed,"PREFLIGHT_LISTENER_DRIFT")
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
        need(sys.argv[1:]==["--preflight"] and os.getuid()==os.geteuid()==0 and
             socket.gethostname().split(".")[0]=="KMJ-elite","PREFLIGHT_ELITE_ROOT")
        print(json.dumps(collect(),sort_keys=True),flush=True)
    except Exception as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__.upper()
        print("KMJ_PUBLIC_FRONTDOOR_PREFLIGHT_BLOCKED="+reason,flush=True)
        sys.exit(2)
