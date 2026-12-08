#!/usr/bin/python3
"""Fixed synthetic SMTP DATA QA for the dedicated, private candidate.

Never targets public SMTP, external recipients or the real info mailbox.
Owner installation orchestrator must first verify the exact signed admission,
scanner/bridge, registry state and candidate PID. Outage mode must be invoked
only by the guarded private-scanner outage transaction, not as a substitute
for successful normal scan testing.
"""
from email.message import EmailMessage
from email import policy
import secrets
import smtplib
import ssl
import time
import re

class Refused(RuntimeError):pass
def need(ok,code):
    if not ok:raise Refused(code)
DOMAIN="kmjtechno.com"
SENDER="mail-pilot@"+DOMAIN
RECIPIENT="qa-private@"+DOMAIN
EXTERNAL="blocked@example.test"
EICAR=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SIZE=20*1024*1024

def message(kind):
    need(kind in ("clean","eicar","outage"),"NATIVE_SMTP_FIXTURE_SCOPE")
    nonce=secrets.token_hex(16)
    msg=EmailMessage(policy=policy.SMTP)
    msg["From"]=SENDER;msg["To"]=RECIPIENT
    msg["Subject"]="KMJ private scanner "+kind+" "+nonce
    msg["Message-ID"]="<"+nonce+"@"+DOMAIN+">"
    msg.set_content(EICAR.decode("ascii") if kind=="eicar" else
                    "KMJ synthetic private scanner "+kind+" "+nonce,
                    cte="7bit")
    raw=msg.as_bytes()
    need(len(raw)<4096 and (EICAR in raw)==(kind=="eicar"),"NATIVE_SMTP_FIXTURE_BYTES")
    return msg,raw
def expect_data(s,raw,kind):
    # Require the terminal reply to actual DATA, not a rejected RCPT or an
    # SMTPDataError before the server accepted the DATA body.
    need(s.mail(SENDER)[0]==250,"NATIVE_SMTP_MAIL")
    need(s.rcpt(RECIPIENT)[0]==250,"NATIVE_SMTP_RCPT")
    code,_=s.data(raw)
    expected={"clean":250,"eicar":range(500,600),"outage":range(400,500)}[kind]
    need(code==expected if type(expected) is int else code in expected,
         "NATIVE_SMTP_"+kind.upper()+"_ACTION_"+str(code))
    return code
def smtp(p,ctx,accounts,alive,kind):
    msg,raw=message(kind)
    alive()
    with p.smtp_tls(ctx) as s:
        s.sock.settimeout(75)
        need(s.login(SENDER,accounts["mail-pilot"])[0]==235,"NATIVE_SMTP_AUTH")
        code=expect_data(s,raw,kind)
    alive()
    return str(msg["Message-ID"]),code
def relay_and_size(p,ctx,accounts,alive):
    alive()
    with p.smtp_tls(ctx) as s:
        code,_=s.mail(SENDER)
        if code==250:code,_=s.rcpt(EXTERNAL)
        need(500<=code<=599,"NATIVE_SMTP_UNAUTH_RELAY")
        need(s.rset()[0]==250,"NATIVE_SMTP_RSET")
        need(s.login(SENDER,accounts["mail-pilot"])[0]==235,"NATIVE_SMTP_AUTH")
        need(s.mail(SENDER)[0]==250,"NATIVE_SMTP_AUTH_MAIL")
        need(500<=s.rcpt(EXTERNAL)[0]<=599,"NATIVE_SMTP_AUTH_RELAY")
        need(s.rset()[0]==250,"NATIVE_SMTP_RSET")
        need(s.mail(SENDER)[0]==250,"NATIVE_SMTP_AUTH_MAIL")
        need(500<=s.rcpt("kmj-unknown-"+secrets.token_hex(16)+"@"+DOMAIN)[0]<=599,
             "NATIVE_SMTP_UNKNOWN_RECIPIENT")
        need(s.rset()[0]==250,"NATIVE_SMTP_RSET")
        need(s.has_extn("size"),"NATIVE_SMTP_SIZE_NOT_ADVERTISED")
        advertised=s.esmtp_features.get("size","").strip()
        need(re.fullmatch("[0-9]{1,12}",advertised) and int(advertised)<=SIZE,
             "NATIVE_SMTP_SIZE_ADVERTISEMENT")
        code,_=s.mail(SENDER,["SIZE="+str(SIZE+1)])
        need(500<=code<=599,"NATIVE_SMTP_OVERSIZE_DECLARATION_NOT_REJECTED")
    alive()
    return {"unauthenticated_relay_denied":True,"authenticated_relay_denied":True,
            "unknown_recipient_denied":True,"oversize_declared_size_denied":True,
            "actual_oversize_body_verified":False}
def oversize_body(p,ctx,accounts,alive):
    # Bounded actual DATA without a SIZE declaration: the SMTP raw message
    # limit must hold even when the sender omits the declared size option.
    mid="<"+secrets.token_hex(16)+"@"+DOMAIN+">"
    prefix=("From: "+SENDER+"\r\nTo: "+RECIPIENT+"\r\nMessage-ID: "+mid+
        "\r\nSubject: KMJ private oversize QA\r\nContent-Type: text/plain\r\n\r\n").encode("ascii")
    line=b"x"*78+b"\r\n"
    raw=prefix+line*((SIZE-len(prefix))//len(line)+2)
    need(SIZE<len(raw)<SIZE+1024,"NATIVE_SMTP_OVERSIZE_FIXTURE")
    alive()
    with p.smtp_tls(ctx) as s:
        s.sock.settimeout(90)
        need(s.login(SENDER,accounts["mail-pilot"])[0]==235,"NATIVE_SMTP_AUTH")
        need(s.mail(SENDER)[0]==250 and s.rcpt(RECIPIENT)[0]==250,
             "NATIVE_SMTP_OVERSIZE_ENVELOPE")
        code,_=s.data(raw)
        need(500<=code<=599,"NATIVE_SMTP_OVERSIZE_ACTUAL_DATA_NOT_REJECTED")
    alive()
    return mid,code

def imap_witness(p,ctx,accounts,clean_id,rejected_ids,alive,deadline_seconds=60):
    import imaplib
    deadline=time.monotonic()+deadline_seconds
    while True:
        alive()
        with imaplib.IMAP4_SSL("127.0.0.1",p.PORTS["imap"],ssl_context=ctx,timeout=12) as c:
            need(c.login(RECIPIENT,accounts["qa-private"])[0]=="OK","NATIVE_SMTP_IMAP_LOGIN")
            need(c.select("INBOX",readonly=True)[0]=="OK","NATIVE_SMTP_IMAP_INBOX")
            counts={}
            for witness in (clean_id,*rejected_ids):
                if witness is None:continue
                typ,data=c.uid("SEARCH",None,"HEADER","Message-ID",'"'+witness+'"')
                need(typ=="OK" and type(data) is list and len(data)==1 and type(data[0]) is bytes,
                     "NATIVE_SMTP_IMAP_SEARCH")
                counts[witness]=len(data[0].split())
        need(all(counts[x]==0 for x in rejected_ids if x is not None),
             "NATIVE_SMTP_REJECTED_MESSAGE_VISIBLE")
        if clean_id is None or counts[clean_id]==1:return
        need(counts[clean_id]==0 and time.monotonic()<deadline,"NATIVE_SMTP_CLEAN_MAILBOX_WITNESS")
        time.sleep(1)
def jmap_witness(p,ctx,accounts,clean_id,rejected_ids,alive,deadline_seconds=60):
    session=p.jmap_http(ctx,RECIPIENT,accounts["qa-private"],"/jmap/session")
    aid=session.get("primaryAccounts",{}).get(p.MAIL)
    own=session.get("accounts",{})
    need(type(aid) is str and p.ID_RE.fullmatch(aid) and type(own) is dict
         and set(own)=={aid} and own[aid].get("isPersonal") is True,
         "NATIVE_SMTP_JMAP_ACCOUNT")
    clean=clean_id.strip("<>") if clean_id is not None else None
    rejected={x.strip("<>") for x in rejected_ids if x is not None}
    deadline=time.monotonic()+deadline_seconds
    while True:
        alive()
        rows=p.jmap_messages(ctx,RECIPIENT,accounts["qa-private"],aid)
        need(all(x.get("messageId") is None or
                 (type(x["messageId"]) is list and all(type(i) is str for i in x["messageId"]))
                 for x in rows),"NATIVE_SMTP_JMAP_MESSAGE_ID")
        need(not any(rejected.intersection(x.get("messageId") or []) for x in rows),
             "NATIVE_SMTP_REJECTED_JMAP_VISIBLE")
        if clean is None:return
        found=[x for x in rows if clean in (x.get("messageId") or [])]
        need(len(found)<=1,"NATIVE_SMTP_JMAP_DUPLICATE")
        if found:return
        need(time.monotonic()<deadline,"NATIVE_SMTP_JMAP_CLEAN_WITNESS")
        time.sleep(1)

def normal(p,accounts,alive):
    ctx=ssl.create_default_context(cafile=str(p.CA))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    r=relay_and_size(p,ctx,accounts,alive)
    clean,ok=smtp(p,ctx,accounts,alive,"clean")
    infected,reject=smtp(p,ctx,accounts,alive,"eicar")
    oversized,oversize_code=oversize_body(p,ctx,accounts,alive)
    imap_witness(p,ctx,accounts,clean,[infected,oversized],alive)
    jmap_witness(p,ctx,accounts,clean,[infected,oversized],alive)
    r["actual_oversize_body_verified"]=True
    return dict(r,oversize_data_code=oversize_code,jmap_clean_witness=True,jmap_rejected_mail_absent=True,scope="ACTUAL_PRIVATE_SMTP_DATA_ONLY",
        clean_data_code=ok,eicar_data_code=reject,clean_mailbox_witness=True,
        rejected_mail_absent=True,outage_verified=False,public_cutover=False)
def outage(p,accounts,alive):
    ctx=ssl.create_default_context(cafile=str(p.CA))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    witness,code=smtp(p,ctx,accounts,alive,"outage")
    imap_witness(p,ctx,accounts,None,[witness],alive)
    jmap_witness(p,ctx,accounts,None,[witness],alive)
    return {"scope":"ACTUAL_PRIVATE_SMTP_SCANNER_OUTAGE_ONLY",
            "outage_data_code":code,"deferred_message_not_delivered":True,
            "public_cutover":False}
