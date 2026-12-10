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
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_BYTES=131072
CHALLENGE=re.compile(r"[a-f0-9]{32}")
DIRECTION=("inbound","outbound")
TOKEN_HEADER="X-KMJ-External-QA"
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def clean_auth_results(value):
    """Strip RFC comments and quoted strings before reading method results.

    Comments may nest and contain semicolons, quotes or method-like text;
    counting those as DKIM/SPF/DMARC methods would produce false PASS evidence.
    Malformed comments/quotes fail closed for this advisory MIME header.
    """
    output=[]
    depth=0
    quoted=False
    escaped=False
    for char in value:
        if escaped:
            escaped=False
            continue
        if depth:
            if char=="\\":
                escaped=True
            elif char=="(":
                depth+=1
                if depth>8:return None
            elif char==")":
                depth-=1
            continue
        if quoted:
            if char=="\\":
                escaped=True
            elif char=='"':
                quoted=False
            continue
        if char=="(":
            depth=1
            output.append(" ")
        elif char=='"':
            quoted=True
            output.append(" ")
        elif char==")":
            return None
        else:
            output.append(char)
    if escaped or depth or quoted:
        return None
    return "".join(output)

def parse_eml(raw, direction, challenge):
    need(direction in DIRECTION and type(raw) is bytes and 0<len(raw)<=MAX_BYTES,
         "WITNESS_INPUT_BOUND")
    need(type(challenge) is str and CHALLENGE.fullmatch(challenge) is not None,
         "WITNESS_CHALLENGE")
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    need(not msg.defects,"WITNESS_MIME_DEFECT")
    need(len(msg.keys())<=100,"WITNESS_HEADER_BOUND")
    # This is a source MIME candidate, not a proof of real inbox custody.
    # Reject synthetic-looking fragments missing RFC 5322 origin and date.
    for field in ("From","To","Date"):
        headers=msg.get_all(field,[])
        need(len(headers)==1 and not getattr(headers[0],"defects",()),
             "WITNESS_REQUIRED_HEADER")
    try:
        date=parsedate_to_datetime(str(msg["Date"]))
    except (TypeError,ValueError,IndexError,OverflowError):
        raise Refused("WITNESS_DATE") from None
    need(date is not None and date.tzinfo is not None,
         "WITNESS_DATE")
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
        # Require one internally consistent Authentication-Results field.
        # Never assemble a synthetic all-pass claim from different receivers,
        # RFC comments, quoted substrings, or contradictory method results.
        # Even a well-formed pass remains untrusted without mailbox readback.
        for value in results:
            val=str(value).lower()
            need(len(val)<=2048,"WITNESS_AUTH_RESULTS_BOUND")
            clean=clean_auth_results(val)
            if clean is None:
                continue
            parts=clean.split(";")
            if not 2<=len(parts)<=32 or re.fullmatch(
                    r"[a-z0-9][a-z0-9.-]{0,252}",parts[0].strip()) is None:
                continue
            seen={name:set() for name in authenticated}
            ambiguous=False
            for part in parts[1:]:
                # RFC method=result belongs at the start of its own
                # semicolon-delimited clause. An incidental method token in
                # a property value must never upgrade a reported PASS.
                all_methods=list(re.finditer(
                    r"(?<![a-z0-9._-])(dkim|spf|dmarc)\s*=\s*([a-z]+)(?![a-z0-9._-])",
                    part))
                if not all_methods:
                    continue
                first=re.match(
                    r"\s*(dkim|spf|dmarc)\s*=\s*([a-z]+)(?![a-z0-9._-])",
                    part)
                if first is None or len(all_methods)!=1 or (
                        all_methods[0].start()!=first.start(1)):
                    ambiguous=True
                    break
                seen[first.group(1)].add(first.group(2))
            if not ambiguous and all(
                    seen[name]=={"pass"} for name in authenticated):
                authenticated={name:True for name in authenticated}
                break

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
    # Open the verified inode exactly once. A path.is_symlink/stat/read_bytes
    # sequence is vulnerable to a path swap between metadata and data reads.
    need(isinstance(path,Path) and path.is_absolute(),"WITNESS_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb",buffering=0) as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and
             0<before.st_size<=MAX_BYTES,"WITNESS_FILE")
        raw=stream.read(MAX_BYTES+1)
        after=os.fstat(stream.fileno())
        need(len(raw)==before.st_size and
             stat.S_ISREG(after.st_mode) and after.st_nlink==1 and
             (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
             "WITNESS_FILE_CHANGED")
        need(stream.read(1)==b"","WITNESS_FILE_CHANGED")
    return raw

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
