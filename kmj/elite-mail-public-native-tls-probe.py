#!/usr/bin/python3
"""Root-only READ-ONLY native public SMTP proxy-backend TLS probe.

For use only AFTER an independently reviewed, signed staging operation has
created the dedicated PROXY-v2 listener at 127.0.0.1:3528. The probe never
binds, installs, sends mail, authenticates or changes service state.
Its PASS confirms observed SNI and no-SNI public TLS on this backend only;
it is NOT authority to switch public port 25 or claim external delivery.
"""
import argparse
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import struct
import sys

HOST="mail.kmjtechno.com"
BACKEND=("127.0.0.1",3528)
SIGNATURE=b"\r\n\r\n\x00\r\nQUIT\n"
EHLO=b"EHLO kmj-public-preflight.invalid\r\n"
class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def header():
    return struct.pack("!12sBBH4s4sHH",
        SIGNATURE,0x21,0x11,12,
        ipaddress.IPv4Address("198.51.100.17").packed,
        ipaddress.IPv4Address("127.0.0.1").packed,
        44137,BACKEND[1])
def reply(stream):
    messages=[];first=None
    for _ in range(20):
        line=stream.readline(1025)
        need(type(line) is bytes and 5<=len(line)<=1024 and
             line.endswith(b"\r\n"),"TLS_PROBE_SMTP_FRAMING")
        need(line[:3].isdigit() and line[3:4] in (b"-",b" "),
             "TLS_PROBE_SMTP_CODE")
        code=int(line[:3])
        if first is None:first=code
        need(first==code,"TLS_PROBE_SMTP_MULTILINE")
        messages.append(line[4:-2])
        if line[3:4]==b" ":return code,messages
    raise Refused("TLS_PROBE_SMTP_OVERLONG")
def hostname_ok(cert):
    san=cert.get("subjectAltName",())
    need(type(san) in (tuple,list) and 0<len(san)<=64,
         "TLS_PROBE_PEER_SAN_MISSING")
    host=HOST.lower()
    for row in san:
        if type(row) not in (tuple,list) or len(row)!=2 or row[0]!="DNS":
            continue
        if type(row[1]) is not str:continue
        name=row[1].lower()
        if name==host:return True
        if name.startswith("*."):
            suffix=name[2:]
            if host.endswith("."+suffix) and host.count(".")==suffix.count(".")+1:
                return True
    raise Refused("TLS_PROBE_PEER_HOSTNAME")
def peer(tls,expected):
    cert=tls.getpeercert()
    der=tls.getpeercert(binary_form=True)
    need(type(cert) is dict and type(der) is bytes and len(der)>0,
         "TLS_PROBE_PEER_EMPTY")
    hostname_ok(cert)
    digest=hashlib.sha256(der).hexdigest()
    need(digest==expected,"TLS_PROBE_PUBLIC_LEAF_MISMATCH")
    need(tls.version() in ("TLSv1.2","TLSv1.3"),"TLS_PROBE_UNSUPPORTED_TLS")
    return {"public_trust_and_hostname_verified":True,
        "matches_expected_leaf":True,"protocol":tls.version(),
        "leaf_sha256":digest}
def probe(sni,expected):
    ctx=ssl.create_default_context()
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    # With no SNI, Python cannot check hostname automatically. TLS CA
    # verification remains CERT_REQUIRED; peer() performs hostname matching.
    if not sni:ctx.check_hostname=False
    need(ctx.verify_mode==ssl.CERT_REQUIRED,"TLS_PROBE_CA_REQUIRED")
    with socket.create_connection(BACKEND,timeout=10) as sock:
        sock.settimeout(10)
        sock.sendall(header())
        stream=sock.makefile("rb",buffering=0)
        try:
            code,_=reply(stream)
            need(code==220,"TLS_PROBE_SMTP_BANNER")
            sock.sendall(EHLO)
            code,caps=reply(stream)
            need(code==250 and any(x.split(b" ",1)[0].upper()==b"STARTTLS" for x in caps),
                 "TLS_PROBE_STARTTLS_ABSENT")
            sock.sendall(b"STARTTLS\r\n")
            code,_=reply(stream)
            need(code==220,"TLS_PROBE_STARTTLS_DENIED")
        finally:stream.close()
        with ctx.wrap_socket(sock,server_hostname=HOST if sni else None) as tls:
            result=peer(tls,expected)
    result["sni_sent"]=sni
    return result
def main(argv):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--read-only",action="store_true")
    p.add_argument("--expected-sha256",required=True)
    a=p.parse_args(argv)
    need(a.read_only and os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","TLS_PROBE_ELITE_ROOT")
    need(re.fullmatch("[a-f0-9]{64}",a.expected_sha256) is not None,
         "TLS_PROBE_EXPECTED_LEAF")
    without=probe(False,a.expected_sha256)
    with_sni=probe(True,a.expected_sha256)
    need(without["leaf_sha256"]==with_sni["leaf_sha256"],
         "TLS_PROBE_SNI_DEFAULT_MISMATCH")
    print("NATIVE_BACKEND_PUBLIC_NO_SNI_TLS=PASS")
    print("NATIVE_BACKEND_PUBLIC_SNI_TLS=PASS")
    print("NATIVE_BACKEND_PUBLIC_TLS_LEAF_SHA256="+a.expected_sha256)
    print("NATIVE_BACKEND_PROBE=READ_ONLY_NO_EMAIL_NO_CUTOVER")
if __name__=="__main__":
    try:main(sys.argv[1:])
    except BaseException as e:
        reason=str(e) if isinstance(e,Refused) else type(e).__name__.upper()
        if not re.fullmatch("[A-Z0-9_]{1,100}",reason):
            reason=type(e).__name__.upper()
        print("NATIVE_BACKEND_PUBLIC_TLS=BLOCKED_"+reason,flush=True)
        raise SystemExit(2)
