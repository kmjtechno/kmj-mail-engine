#!/usr/bin/python3
"""External native-mail delivery witness validator (read-only, no sending).

Collect *two real* post-cutover EML exports:
  inbound: outside independent sender -> native mail recipient mailbox
  outbound: native authenticated submission -> independent external inbox

This script checks bounded RFC822 structure, distinct challenge IDs and an
external inbox's authentication results. It is not an independent attestation
of mailbox custody, public listener identity, sender authentication, nor
actual native delivery. No keys, passwords, addresses or message bodies printed.
"""
import argparse
from email import policy
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import re
import sys

MAX_BYTES=131072
CHALLENGE=re.compile(r"[a-f0-9]{32}")
DIRECTION=("inbound","outbound")
TOKEN_HEADER="X-KMJ-External-QA"
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def parse_eml(raw, direction, challenge):
    need(direction in DIRECTION and type(raw) is bytes and 0<len(raw)<=MAX_BYTES,
         "WITNESS_INPUT_BOUND")
    need(type(challenge) is str and CHALLENGE.fullmatch(challenge) is not None,
         "WITNESS_CHALLENGE")
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    need(not msg.defects,"WITNESS_MIME_DEFECT")
    need(len(msg.keys())<=100,"WITNESS_HEADER_BOUND")
    marker=msg.get_all(TOKEN_HEADER,[])
    need(len(marker)==1 and str(marker[0])==direction+":"+challenge,
         "WITNESS_CHALLENGE_MISMATCH")
    message_id=msg.get_all("Message-ID",[])
    need(len(message_id)==1 and re.fullmatch(r"<[A-Za-z0-9._+-]{1,128}@[A-Za-z0-9.-]{1,128}>",
                                            str(message_id[0])) is not None,
         "WITNESS_MESSAGE_ID")
    # Header-only evidence, never claim inbox custody from user-supplied MIME.
    authenticated={"dkim":False,"spf":False,"dmarc":False}
    if direction=="outbound":
        results=msg.get_all("Authentication-Results",[])
        need(0<len(results)<=20,"WITNESS_AUTH_RESULTS_MISSING")
        for value in results:
            val=str(value).lower()
            need(len(val)<=2048,"WITNESS_AUTH_RESULTS_BOUND")
            # Result must be checked for domain alignment by independent
            # mailbox-owner readback; matching strings are not an attestation.
            for proto in authenticated:
                if re.search(r"(?:^|[; \t])"+proto+r"=pass(?:[; \t]|$)",val):
                    authenticated[proto]=True
    return {"direction":direction,"message_id_sha256":
        hashlib.sha256(str(message_id[0]).encode("ascii")).hexdigest(),
        "mime_sha256":hashlib.sha256(raw).hexdigest(),
        "challenge_present":True,
        "reported_authentication_pass":authenticated}

def evaluate(inbound,outbound,challenge):
    a=parse_eml(inbound,"inbound",challenge)
    b=parse_eml(outbound,"outbound",challenge)
    need(a["message_id_sha256"]!=b["message_id_sha256"],
         "WITNESS_DUPLICATE_MESSAGE_ID")
    flags=b["reported_authentication_pass"]
    return {"schema":"KMJ_PUBLIC_EXTERNAL_DELIVERY_WITNESS_V1",
        "scope":"READ_ONLY_UNTRUSTED_MIME_CANDIDATE_FOR_INDEPENDENT_REVIEW",
        "inbound":a,"outbound":b,
        "reported_dkim_spf_dmarc_all_pass":all(flags.values()),
        "owner_authenticated_native_public_port25":False,
        "independent_external_mailbox_custody_verified":False,
        "native_actual_delivery_proven":False,
        "release_authorized":False,"public_cutover":False,"host_mutation":False,
        "body_or_address_printed":False}

def local_regular(path):
    need(path.is_absolute() and not path.is_symlink(),"WITNESS_PATH")
    st=path.stat()
    need(path.is_file() and st.st_nlink==1 and 0<st.st_size<=MAX_BYTES,
         "WITNESS_FILE")
    return path.read_bytes()

def main(argv):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inbound-eml",type=Path,required=True)
    p.add_argument("--outbound-eml",type=Path,required=True)
    p.add_argument("--challenge",required=True)
    args=p.parse_args(argv)
    need(args.inbound_eml!=args.outbound_eml,"WITNESS_FILE_COLLISION")
    print(json.dumps(evaluate(local_regular(args.inbound_eml),
                              local_regular(args.outbound_eml),
                              args.challenge),sort_keys=True))
if __name__=="__main__":
    try:main(sys.argv[1:])
    except BaseException as e:
        reason=str(e) if isinstance(e,Refused) else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,96}",reason):reason=type(e).__name__.upper()
        print("KMJ_PUBLIC_EXTERNAL_QA=BLOCKED_"+reason,file=sys.stderr)
        sys.exit(2)
