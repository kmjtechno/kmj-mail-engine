#!/usr/bin/python3
"""Staging recovery API-only nft fence plan and strict readback.

The production database/SMTP/IMAP/JMAP, shared staging PG port, and incumbent
firewall tables are deliberately outside this table's scope. This module never
runs nft or installs a fence. A reviewed signed root driver must pin the real
writer cgroup, require quiescent staging recovery, apply the exact batch,
perform actual positive/negative TCP probes, and verify the table throughout
the operation. PostgreSQL privileged administrators remain a trust boundary.
"""
import hashlib
import re

TABLE="kmj_mail_staging_writer"
SCOPE="kmj-mail-staging-writer.scope"
PORT=28444
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def plan():
    base=f"add rule inet {TABLE} "
    return (f"create table inet {TABLE}\n"
            f"add chain inet {TABLE} output {{ type filter hook output priority -155; policy accept; }}\n"
            f"add chain inet {TABLE} input {{ type filter hook input priority -155; policy accept; }}\n"
            +base+f'output oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {PORT} meta skuid 0 socket cgroupv2 level 2 "system.slice/{SCOPE}" accept\n'
            +base+f"output fib daddr type local tcp dport {PORT} drop\n"
            +base+f'input iifname != "lo" tcp dport {PORT} drop\n').encode("ascii")
def digest():
    return hashlib.sha256(plan()).hexdigest()
def inverse():
    # Safe ONLY after the exact owned table was verified and recovery stopped.
    return f"delete table inet {TABLE}\n".encode("ascii")
def expected():
    lines=plan().decode("ascii").splitlines()
    need(len(lines)==6,"STAGING_FENCE_PLAN")
    out=[f"table inet {TABLE} {{"]
    for chain in ("output","input"):
        p=f"add chain inet {TABLE} {chain} "
        headers=[l[len(p):] for l in lines if l.startswith(p)]
        need(len(headers)==1,"STAGING_FENCE_HEADER")
        out.extend((f"chain {chain} {{",headers[0][2:-2]))
        p=f"add rule inet {TABLE} {chain} "
        out.extend(l[len(p):].replace("fib daddr type local tcp","fib daddr type 2 tcp")
                   for l in lines if l.startswith(p))
        out.append("}")
    out.append("}")
    return ("\n".join(out)+"\n").encode("ascii")
def normalize(raw):
    need(type(raw) is bytes and 0<len(raw)<=32768,"STAGING_FENCE_READBACK_BOUND")
    try:return tuple(" ".join(l.split()) for l in raw.decode("ascii").splitlines() if l.strip())
    except UnicodeError:raise Refused("STAGING_FENCE_READBACK_ENCODING") from None
def verify(raw,expected_plan_sha):
    need(type(expected_plan_sha) is str and re.fullmatch("[a-f0-9]{64}",expected_plan_sha)
         and expected_plan_sha==digest(),"STAGING_FENCE_PLAN_PIN")
    need(normalize(raw)==normalize(expected()),"STAGING_FENCE_READBACK_DRIFT")
    return {"scope":"PRIVATE_STAGING_RECOVERY_API_PORT_ONLY",
            "plan_sha256":digest(),"exact_table_readback_verified":True,
            "actual_packet_path_verified":False,"physical_writer_exclusion_verified":False,
            "shared_postgresql_fenced":False,"production_ready":False,"public_cutover":False}
