#!/usr/bin/python3
"""Read-only no-SNI TLS compatibility check for the Elite mail frontdoor.

Checks the existing public Postfix STARTTLS certificate and the private
candidate HTTPS certificate against the same public hostname, without
sending SNI on either connection. No credential, mail payload, key read,
listener mutation, DNS mutation, service restart or public cutover.
Matching current leaf certificates does NOT verify renewal or authorize
a cutover.
"""
import hashlib
import io
import json
import re
import socket
import ssl
import sys
import traceback

HOST="mail.kmjtechno.com"
INCUMBENT=("150.242.200.81",25)
PRIVATE=("127.0.0.1",38443)
EHLO=b"EHLO kmj-readonly-preflight.invalid\r\n"
MAX_LINES=32
MAX_LINE_BYTES=1024
class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)

def smtp_reply(stream):
    code=None
    payload=[]
    for _ in range(MAX_LINES):
        line=stream.readline(MAX_LINE_BYTES+1)
        need(0<len(line)<=MAX_LINE_BYTES and line.endswith(b"\r\n"),
             "TLS_PREFLIGHT_SMTP_LINE")
        match=re.fullmatch(rb"([0-9]{3})([- ])([^\r\n]*)\r\n",line)
        need(match is not None,"TLS_PREFLIGHT_SMTP_FRAME")
        c,sep,body=match.groups()
        if code is None:code=int(c)
        need(int(c)==code,"TLS_PREFLIGHT_SMTP_CODE_DRIFT")
        payload.append(body)
        if sep==b" ":return code,payload
    raise Refused("TLS_PREFLIGHT_SMTP_LINE_COUNT")

def context():
    ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    # Preserve CA/validity validation; manually verify the hostname after
    # connecting without an SNI extension.
    ctx.check_hostname=False
    need(ctx.verify_mode==ssl.CERT_REQUIRED,"TLS_PREFLIGHT_TRUST_POLICY")
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    return ctx

def certificate_hostname_matches(cert):
    # ssl.match_hostname was removed in current Python. With no SNI we
    # intentionally perform conservative DNS SAN validation ourselves:
    # exact public host or a single leftmost one-label wildcard only.
    san=cert.get("subjectAltName")
    need(type(san) in (tuple,list) and 0<len(san)<=128,"TLS_PREFLIGHT_SAN_MISSING")
    host=HOST.lower()
    for pair in san:
        if type(pair) not in (tuple,list) or len(pair)!=2 or pair[0]!="DNS":
            continue
        raw=pair[1]
        if type(raw) is not str or not re.fullmatch(r"[A-Za-z0-9*.-]{1,253}",raw):
            continue
        name=raw.lower()
        if name==host:return True
        if name.startswith("*.") and name.count("*")==1:
            suffix=name[2:]
            if host.endswith("."+suffix) and host.count(".")==suffix.count(".")+1:
                return True
    raise Refused("TLS_PREFLIGHT_HOSTNAME")

def checked_peer(tls):
    cert=tls.getpeercert()
    der=tls.getpeercert(binary_form=True)
    need(type(cert) is dict and bool(cert) and type(der) is bytes and len(der)>0,
         "TLS_PREFLIGHT_CERT_MISSING")
    certificate_hostname_matches(cert)
    need(tls.version() in ("TLSv1.2","TLSv1.3"),"TLS_PREFLIGHT_VERSION")
    return {"trust_hostname_verified":True,"leaf_sha256":hashlib.sha256(der).hexdigest(),
            "protocol":tls.version(),"sni_sent":False}

def incumbent_starttls(ctx):
    with socket.create_connection(INCUMBENT,timeout=12) as sock:
        sock.settimeout(12)
        stream=sock.makefile("rb",buffering=0)
        try:
            code,_=smtp_reply(stream)
            need(code==220,"TLS_PREFLIGHT_SMTP_BANNER")
            sock.sendall(EHLO)
            code,capabilities=smtp_reply(stream)
            need(code==250 and any(line.split(b" ",1)[0].upper()==b"STARTTLS"
                                   for line in capabilities),"TLS_PREFLIGHT_STARTTLS_CAPABILITY")
            sock.sendall(b"STARTTLS\r\n")
            code,_=smtp_reply(stream)
            need(code==220,"TLS_PREFLIGHT_STARTTLS_ACCEPT")
        finally:
            stream.close()
        # Explicitly suppress SNI. CA and certificate date remain enforced
        # by the TLS context, hostname is enforced by checked_peer.
        with ctx.wrap_socket(sock,server_hostname=None) as tls:
            return checked_peer(tls)

def private_https(ctx):
    with socket.create_connection(PRIVATE,timeout=12) as sock:
        sock.settimeout(12)
        with ctx.wrap_socket(sock,server_hostname=None) as tls:
            return checked_peer(tls)

def report(incumbent,native):
    compatible=(type(incumbent) is dict and type(native) is dict and
        incumbent.get("trust_hostname_verified") is True and
        native.get("trust_hostname_verified") is True and
        incumbent.get("sni_sent") is False and native.get("sni_sent") is False and
        type(incumbent.get("leaf_sha256")) is str and
        incumbent["leaf_sha256"]==native.get("leaf_sha256"))
    return {"scope":"READ_ONLY_ELITE_NO_SNI_TLS_PREFLIGHT",
        "incumbent_smtp":incumbent,"private_native_https":native,
        "current_leaf_handoff_compatible":bool(compatible),
        "no_sni_qualified_for_current_leaf":bool(compatible),
        "certificate_renewal_handoff_verified":False,
        "public_bind_or_routing_verified":False,
        "public_cutover":False,"production_ready":False,"host_mutation":False}

def safe_peer(probe,ctx):
    try:return probe(ctx)
    except (OSError,ssl.SSLError,ssl.CertificateError,Refused,ValueError,
            socket.timeout):
        return {"trust_hostname_verified":False,"sni_sent":False}
    except TypeError as error:
        # Diagnose unexpected Python/OpenSSL socket API errors without
        # printing exception text, peer certificates, addresses or secrets.
        # Never promote an API failure into an approved TLS handoff.
        frames=traceback.extract_tb(error.__traceback__)
        source_lines=[f.lineno for f in frames if f.filename==__file__ and f.name!="safe_peer"]
        return {"trust_hostname_verified":False,"sni_sent":False,
                "failure":"TLS_PREFLIGHT_TYPE_ERROR",
                "source_line":source_lines[-1] if source_lines else 0}

def main(argv):
    need(argv==["--preflight"],"TLS_PREFLIGHT_READ_ONLY_COMMAND")
    try:ctx=context()
    except TypeError:
        raise Refused("TLS_PREFLIGHT_CONTEXT_TYPE_ERROR") from None
    print(json.dumps(report(safe_peer(incumbent_starttls,ctx),
                            safe_peer(private_https,ctx)),sort_keys=True,flush=True))
if __name__=="__main__":
    try:main(sys.argv[1:])
    except Exception as e:
        reason=str(e)
        if not re.fullmatch("[A-Z0-9_]{1,100}",reason):reason=type(e).__name__.upper()
        print("KMJ_NO_SNI_TLS_PREFLIGHT_BLOCKED="+reason,flush=True)
        raise SystemExit(2)
