#!/usr/bin/python3
"""Strict source-only dedicated public HAProxy identity contract.

The original immutable frontdoor design is pinned into private scanner and
bridge release scripts. It cannot be changed silently. This separate bridge
reproduces ONLY that reviewed design with the locked, fenced mail-proxy account
required by the new nftables loopback fence.

NO installer, service mutation, DNS, port bind, credential read or cutover.
The separately owner-signed runtime must re-verify actual effective UID, all
sockets, zero incumbent changes, certificate and rollback before enabling it.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

FRONTDOOR="elite-mail-public-frontdoor-contract.py"
FRONTDOOR_GIT_BLOB="0f7ecb2c3a05c08fa4eeeea2049d95e9b4f4a445"
FENCE="elite-mail-public-proxy-fence.py"
FENCE_GIT_BLOB="497cbcdd0016884074f8f614811c04cb77e9b36f"
ACCOUNT="kmjmailproxy"
HOST_IP="150.242.200.81"
PAIRS=(("smtp25",25,3528),("submission465",465,3529),
       ("submission587",587,3530),("imaps993",993,3994))

class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def reviewed_bytes(name,pin,override=None):
    raw=Path(__file__).with_name(name).read_bytes() if override is None else override
    need(type(raw) is bytes and 0<len(raw)<=262144 and blob(raw)==pin,
         "PROXY_IDENTITY_REVIEWED_BLOB_DRIFT")
    return raw

def dedicated_config():
    # Separate dedicated HAProxy instance; the incumbent must not be edited.
    lines=[
        "# REVIEW-ONLY. Not installed, not an activation authorization.",
        "# Requires verified PROXY-only Stalwart backend and source-UID firewall.",
        "global",
        "    log /dev/log local0",
        "    maxconn 512",
        "    user "+ACCOUNT,
        "    group "+ACCOUNT,
        "    daemon",
        "",
        "defaults",
        "    mode tcp",
        "    log global",
        "    option tcplog",
        "    timeout connect 5s",
        "    timeout client 5m",
        "    timeout server 5m",
        "",
    ]
    for name,public,backend in PAIRS:
        long_idle=name=="imaps993"
        lines.extend([
            "frontend kmj_"+name,
            "    mode tcp",
            *(["    timeout client 31m"] if long_idle else []),
            "    bind "+HOST_IP+":"+str(public),
            "    default_backend kmj_"+name+"_backend",
            "",
            "backend kmj_"+name+"_backend",
            "    mode tcp",
            *(["    timeout server 31m"] if long_idle else []),
            "    server stalwart 127.0.0.1:"+str(backend)+" send-proxy-v2",
            "",
        ])
    return "\n".join(lines).rstrip()+"\n"

def plan(frontdoor_raw=None,fence_raw=None):
    front=reviewed_bytes(FRONTDOOR,FRONTDOOR_GIT_BLOB,frontdoor_raw)
    fence=reviewed_bytes(FENCE,FENCE_GIT_BLOB,fence_raw)
    # The pins, not a substring match alone, provide the source authority.
    need(b'    "    user haproxy",' in front and
         b'    "    group haproxy",' in front and
         b'ACCOUNT="kmjmailproxy"' in fence and
         b'PORTS=(3528,3529,3530,3994)' in fence,
         "PROXY_IDENTITY_SOURCE_CONFLICT")
    need(PAIRS==(("smtp25",25,3528),("submission465",465,3529),
                 ("submission587",587,3530),("imaps993",993,3994)),
         "PROXY_IDENTITY_BIND_DRIFT")
    config=dedicated_config()
    need(config.count("\n    user "+ACCOUNT+"\n")==1 and
         config.count("\n    group "+ACCOUNT+"\n")==1 and
         "\n    user haproxy\n" not in config and
         "\n    group haproxy\n" not in config and
         len(PAIRS)==len(set(p[1] for p in PAIRS))==len(set(p[2] for p in PAIRS))==4,
         "PROXY_IDENTITY_ACCOUNT_DRIFT")
    for name,public,backend in PAIRS:
        need(config.count("    bind "+HOST_IP+":"+str(public)+"\n")==1
             and config.count("    server stalwart 127.0.0.1:"+
                              str(backend)+" send-proxy-v2\n")==1,
             "PROXY_IDENTITY_BIND_DRIFT")
    return {"scope":"OFFLINE_REVIEWED_DEDICATED_PROXY_CONFIG_ONLY",
            "target_account":ACCOUNT,"existing_shared_haproxy_unchanged":True,
            "frontdoor_source_git_blob":FRONTDOOR_GIT_BLOB,
            "fence_source_git_blob":FENCE_GIT_BLOB,
            "config_sha256":hashlib.sha256(config.encode("ascii")).hexdigest(),
            "config_text":config,
            "signed_owner_release_required":True,
            "actual_proxy_socket_uid_verified":False,
            "actual_public_listener_verified":False,
            "host_mutation":False,"production_ready":False,
            "public_cutover":False}
def main():
    need(sys.argv[1:]==["--offline-preview"],"PROXY_IDENTITY_OFFLINE_ONLY")
    doc=plan()
    # Do not confuse a preview with signed public deployment.
    print(json.dumps(doc,sort_keys=True))
if __name__=="__main__":
    try:main()
    except Exception as exc:
        reason=str(exc) if type(exc) is Refused else type(exc).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",reason):reason="PROXY_IDENTITY_REFUSED"
        print("KMJ_PUBLIC_PROXY_IDENTITY_BLOCKED="+reason,flush=True)
        sys.exit(2)
