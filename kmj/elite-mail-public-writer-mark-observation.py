#!/usr/bin/python3
"""Read-only Elite pre-transition mark observation, never a writer lease.

The fixed mark must be absent before installing a maintenance fence. This
collector refuses nft mark references anywhere in the observed ruleset,
legacy iptables tables, and existing marked flows. It deliberately cannot
rule out future writers, other network namespaces, tc/eBPF, privileged
processes, or races. A separate signed driver must enforce those boundaries
and bind fresh observations to its owner grant. No socket/packet mutation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess

MARK = "0x4b4d4a01"
MASK = "0xffffffff"
MAX = 4 * 1024 * 1024
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C"}
HEX = re.compile(r"[a-f0-9]{64}")

class Refused(RuntimeError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def strict(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX, "MARK_RULESET_BOUND")
    def unique(pairs):
        d = {}
        for k, v in pairs:
            need(k not in d, "MARK_DUPLICATE_JSON_KEY")
            d[k] = v
        return d
    def bad(_):
        raise Refused("MARK_NONFINITE_JSON")
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=bad)
    except (ValueError, UnicodeError, RecursionError):
        raise Refused("MARK_RULESET_JSON") from None

def inspect_ruleset(raw):
    """Conservatively reject any mark-related nft object, not just literal writes."""
    doc = strict(raw)
    need(type(doc) is dict and set(doc)=={"nftables"} and
         type(doc["nftables"]) is list and 1 <= len(doc["nftables"]) <= 65536,
         "MARK_RULESET_SCHEMA")
    nodes = 0
    def walk(value, depth=0):
        nonlocal nodes
        nodes += 1
        need(nodes <= 262144 and depth <= 64, "MARK_RULESET_COMPLEXITY")
        if type(value) is dict:
            for k,v in value.items():
                need(type(k) is str, "MARK_RULESET_SCHEMA")
                # Any mark expression, named mark types or mark-like metadata
                # requires review; do not attempt to infer masks/bitwise writes.
                need("mark" not in k.casefold(), "MARK_RULESET_REFERENCE")
                walk(v,depth+1)
        elif type(value) is list:
            for v in value:
                walk(v,depth+1)
        elif type(value) is str:
            need("mark" not in value.casefold(), "MARK_RULESET_REFERENCE")
        else:
            need(value is None or type(value) in (int,bool), "MARK_RULESET_SCHEMA")
    for obj in doc["nftables"]:
        need(type(obj) is dict and len(obj)==1, "MARK_RULESET_SCHEMA")
        kind,value=next(iter(obj.items()))
        need(kind in {"metainfo","table","chain","rule","set","map","element",
                      "flowtable","counter","quota","limit","ct helper","ct timeout",
                      "ct expectation","synproxy"}, "MARK_RULESET_UNKNOWN_OBJECT")
        need(type(value) is dict, "MARK_RULESET_SCHEMA")
        walk(obj)
    canonical=json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    return digest(canonical)

def inspect_flow_result(stdout,stderr,returncode):
    """Accept only a successful empty, filtered conntrack dump with count 0.

    No flow addresses are returned. Tool version/format changes fail closed.
    """
    need(type(stdout) is bytes and type(stderr) is bytes and
         len(stdout)<=MAX and len(stderr)<=4096, "MARK_CONNTRACK_BOUND")
    need(returncode==0, "MARK_CONNTRACK_COMMAND")
    need(not stdout.strip(), "MARK_EXISTING_FLOW_OR_UNEXPECTED_OUTPUT")
    need(re.fullmatch(rb"conntrack v[0-9]+(?:\.[0-9]+){1,3}(?: \([A-Za-z0-9 ._+-]+\))?: 0 flow entries have been shown\.\n?",stderr) is not None,
         "MARK_CONNTRACK_COUNT_UNVERIFIED")
    return True

def run_fixed(argv):
    # Fixed arguments only. Temporary files keep untrusted command output
    # out of the returned receipt; no shell, caller argv, or command injection.
    import tempfile
    with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        try:
            result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                                  env=ENV,timeout=12,check=False)
        except (OSError,subprocess.TimeoutExpired):
            raise Refused("MARK_COMMAND_UNAVAILABLE") from None
        need(out.tell()<=MAX and err.tell()<=4096,"MARK_COMMAND_BOUND")
        out.seek(0);err.seek(0)
        return out.read(MAX+1),err.read(4097),result.returncode

def legacy_empty():
    # Presence of legacy tables requires independent review even if no
    # mark rule is obvious. Missing proc entry does not prove kernel absence.
    for name in ("/proc/net/ip_tables_names","/proc/net/ip6_tables_names",
                 "/proc/net/arp_tables_names"):
        try:
            with open(name,"rb") as f:
                raw=f.read(4097)
        except FileNotFoundError:
            continue
        need(len(raw)<=4096 and not raw.strip(),"MARK_LEGACY_TABLE_PRESENT")

def capture():
    need(os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","MARK_ELITE_ROOT_REQUIRED")
    # Observe the host's network namespace only. A differing namespace is
    # refused, not silently treated as physical host evidence.
    own=os.stat("/proc/self/ns/net")
    init=os.stat("/proc/1/ns/net")
    need((own.st_dev,own.st_ino)==(init.st_dev,init.st_ino),"MARK_NETNS_MISMATCH")
    def rules():
        raw,err,rc=run_fixed(["/usr/sbin/nft","-j","-n","list","ruleset"])
        need(rc==0 and not err.strip(),"MARK_NFT_COMMAND")
        return inspect_ruleset(raw)
    first=rules()
    legacy_empty()
    for family in ("ipv4","ipv6"):
        out,err,rc=run_fixed(["/usr/sbin/conntrack","-L","-f",family,
                              "--mark",MARK+"/"+MASK])
        inspect_flow_result(out,err,rc)
    legacy_empty()
    second=rules()
    after=os.stat("/proc/self/ns/net")
    need(first==second and (own.st_dev,own.st_ino)==(after.st_dev,after.st_ino),
         "MARK_OBSERVATION_DRIFT")
    return {"schema":"KMJ_WRITER_MARK_OBSERVATION_V1","mark":MARK,
            "ruleset_sha256":second,"nft_mark_reference_absent":True,
            "filtered_ipv4_and_ipv6_flows_absent":True,
            "legacy_table_names_observed_empty_or_absent":True,
            "same_netns_as_pid1":True,"double_ruleset_readback_matched":True,
            "exclusive_mark_reservation_verified":False,
            "physical_writer_exclusion_verified":False,
            "signed_live_authority_verified":False,"registry_write_authorized":False,
            "host_mutation":False,"production_ready":False,"public_cutover":False}

if __name__=="__main__":
    import sys
    try:
        need(len(sys.argv)==1,"MARK_FIXED_ARGUMENTS_ONLY")
        print(json.dumps(capture(),sort_keys=True))
    except (Refused,OSError,ValueError,RecursionError) as exc:
        print(json.dumps({"schema":"KMJ_WRITER_MARK_OBSERVATION_V1",
                          "blocker":str(exc) if isinstance(exc,Refused) else "MARK_OBSERVATION_REFUSED",
                          "exclusive_mark_reservation_verified":False,"host_mutation":False}))
        raise SystemExit(2)
