"""Fixed private candidate migration I/O, not a host activation tool.

The reviewed owner-only migration driver must supply an immutable source plan,
an actually held exclusive writer lease, observed target process/listener
identity, the trusted private CA and exact server certificate SHA-256, the
single mailbox's password, and the actual ClamAV peer identity. No standalone
entry point, credential-file access, public DNS, SMTP, registry methods,
arbitrary mailbox creation, deletion, shell execution or service changes.

Transport scope is a second boundary; existing migration orchestration still
must scan every pending source, check target state, and reconcile every byte.
Any uncertain upload/import poisons this transport: a newly reviewed lease
and fresh target inventory are required to resume.
"""
import base64
import hashlib
import http.client
import json
import os
import pwd
import subprocess
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import time

JMAP_HOST="127.0.0.1"
JMAP_PORT=38443
OWNER="info@kmjtechno.com"
ARCHIVE="Legacy Internal Archive"
CLAMD_SOCKET=Path("/run/clamav/clamd.ctl")
CORE="urn:ietf:params:jmap:core"
MAIL="urn:ietf:params:jmap:mail"
MAX_MIME=266240
MAX_JSON=2*1024*1024
MAX_REPLY=4096
MAX_IDS=1000
TIMEOUT=15
TAG="kmj-legacy-io"
META=["id","blobId","size","receivedAt","mailboxIds","keywords"]

class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)

def identifier(value):
    need(type(value) is str and re.fullmatch("[A-Za-z0-9_-]{1,255}",value),
         "MIGRATION_IO_ID")
    return value

def sha(raw):return hashlib.sha256(raw).hexdigest()

def strict_json(raw):
    def unique(pairs):
        out={}
        for key,value in pairs:
            need(key not in out,"MIGRATION_IO_DUPLICATE_JSON")
            out[key]=value
        return out
    try:
        obj=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:
            (_ for _ in ()).throw(Refused("MIGRATION_IO_NONFINITE")))
    except (UnicodeError,json.JSONDecodeError,RecursionError):
        raise Refused("MIGRATION_IO_JSON") from None
    need(type(obj) is dict,"MIGRATION_IO_JSON_OBJECT")
    return obj

def remaining(deadline):
    seconds=deadline-time.monotonic()
    need(seconds>0,"MIGRATION_IO_DEADLINE")
    return seconds

class LoopbackPublicTLS(http.client.HTTPSConnection):
    """Public DNS certificate identity, fixed private IP socket; no DNS lookup
    of the mail hostname, proxy, redirect, or verification downgrade."""
    def __init__(self,context,timeout):
        need(context.verify_mode==ssl.CERT_REQUIRED and context.check_hostname is True
             and context.minimum_version>=ssl.TLSVersion.TLSv1_2,
             "MIGRATION_IO_PUBLIC_TLS_CONTEXT")
        super().__init__("mail.kmjtechno.com",JMAP_PORT,context=context,timeout=timeout)

    def connect(self):
        need(self._tunnel_host is None,"MIGRATION_IO_PROXY_FORBIDDEN")
        raw=socket.create_connection((JMAP_HOST,JMAP_PORT),timeout=self.timeout)
        try:
            need(raw.getpeername()==(JMAP_HOST,JMAP_PORT),"MIGRATION_IO_LOOPBACK_PEER")
            self.sock=self._context.wrap_socket(raw,server_hostname="mail.kmjtechno.com")
        except BaseException:
            raw.close()
            raise

class PrivateTransport:
    def __init__(self,contract,password,ca_pem,server_sha256,assert_lease,assert_target,mode,*,public_tls=False):
        need(type(password) is str and re.fullmatch("[!-~]{1,128}",password) and ":" not in password
             and type(public_tls) is bool
             and ((public_tls and ca_pem is None) or
                  (not public_tls and type(ca_pem) is str and 0<len(ca_pem)<=16384))
             and type(server_sha256) is str and re.fullmatch("[a-f0-9]{64}",server_sha256)
             and callable(assert_lease) and callable(assert_target)
             and mode in ("inbox","archive"),"MIGRATION_IO_CONTEXT")
        try:
            self._tls=ssl.create_default_context() if public_tls else ssl.create_default_context(cadata=ca_pem)
            self._tls.minimum_version=ssl.TLSVersion.TLSv1_2
        except (ValueError,OSError):
            raise Refused("MIGRATION_IO_CA") from None
        self._public_tls=public_tls
        self._auth="Basic "+base64.b64encode((OWNER+":"+password).encode("ascii")).decode("ascii")
        self._pin=server_sha256
        self._lease=assert_lease
        self._target=assert_target
        self._contract=contract
        self._mode=mode
        self._aid=None
        self._mailbox=None
        self._ids=set()
        self._blobs={}
        self._pending=None
        self._poisoned=False

    def _guard(self):
        need(self._lease() is True and self._target() is True,"MIGRATION_IO_LEASE_OR_TARGET")

    def _ready(self):
        need(not self._poisoned and self._aid is not None,"MIGRATION_IO_SESSION_REQUIRED")
        self._guard()

    def _request(self,method,path,body,kind,limit,*,upload=False):
        # Only internal callers construct these paths from verified fixed-scope
        # identifiers. No redirect handler, proxy, supplied endpoint or retry.
        self._guard()
        deadline=time.monotonic()+TIMEOUT
        conn=(LoopbackPublicTLS(self._tls,remaining(deadline)) if self._public_tls else
              http.client.HTTPSConnection(JMAP_HOST,JMAP_PORT,context=self._tls,
                                         timeout=remaining(deadline)))
        try:
            conn.connect()
            peer=conn.sock
            need(peer is not None and peer.getpeername()==(JMAP_HOST,JMAP_PORT)
                 and sha(peer.getpeercert(binary_form=True))==self._pin,
                 "MIGRATION_IO_TLS_PEER")
            # Do not transmit even the credential until peer and lease pass.
            self._guard()
            peer.settimeout(remaining(deadline))
            headers={"Authorization":self._auth,"Accept":kind,"Accept-Encoding":"identity",
                     "Content-Type":"message/rfc822" if upload else "application/json",
                     "Connection":"close"}
            conn.request(method,path,body=body,headers=headers)
            peer.settimeout(remaining(deadline))
            response=conn.getresponse()
            need(response.status in ((200,201) if upload else (200,)) and
                 response.getheader("Content-Encoding","identity").lower()=="identity" and
                 response.getheader("Content-Type","").split(";",1)[0].strip().lower()==kind,
                 "MIGRATION_IO_HTTP")
            lengths=[v for k,v in response.getheaders() if k.lower()=="content-length"]
            need(len(lengths)<=1 and (not lengths or
                 (re.fullmatch("[0-9]{1,10}",lengths[0]) and int(lengths[0])<=limit)),
                 "MIGRATION_IO_HTTP_LENGTH")
            raw=bytearray()
            # read1 closes the response/socket when the final Content-Length
            # byte arrives (especially HTTP/1.0 Connection: close). Do not
            # call settimeout again on the already closed descriptor.
            while not response.isclosed():
                peer.settimeout(remaining(deadline))
                part=response.read1(min(65536,limit+1-len(raw)))
                if not part:break
                raw.extend(part)
                need(len(raw)<=limit,"MIGRATION_IO_RESPONSE_BOUND")
            need(0<len(raw)<=limit and (not lengths or len(raw)==int(lengths[0])),
                 "MIGRATION_IO_RESPONSE_LENGTH")
            self._guard()
            return bytes(raw)
        except Refused:raise
        except (OSError,http.client.HTTPException,ValueError,TypeError):
            raise Refused("MIGRATION_IO_PRIVATE_REQUEST_FAILED") from None
        finally:conn.close()

    def session(self):
        need(not self._poisoned,"MIGRATION_IO_RECONCILE_REQUIRED")
        self._aid=None
        doc=strict_json(self._request("GET","/jmap/session",None,"application/json",MAX_JSON))
        aid=identifier(self._contract.scoped_session(doc,OWNER))
        self._aid=aid
        self._mailbox=None;self._ids=set();self._blobs={};self._pending=None
        return doc

    def _mailbox_read(self,result):
        if self._mode=="inbox":
            mid=self._contract.inbox(result,self._aid)
        else:
            rows=result.get("list")
            need(result.get("accountId")==self._aid and result.get("notFound")==[]
                 and type(rows) is list and 0<len(rows)<=MAX_IDS
                 and all(type(row) is dict for row in rows),"MIGRATION_IO_ARCHIVE_FOLDER")
            ids=[identifier(row.get("id")) for row in rows]
            need(len(set(ids))==len(ids),"MIGRATION_IO_ARCHIVE_DUPLICATE")
            found=[r for r in rows if r.get("name")==ARCHIVE]
            need(len(found)==1 and "role" in found[0] and found[0]["role"] is None
                 and "parentId" in found[0] and found[0]["parentId"] is None
                 and type(found[0].get("myRights")) is dict
                 and found[0]["myRights"].get("mayReadItems") is True
                 and found[0]["myRights"].get("mayAddItems") is True,
                 "MIGRATION_IO_ARCHIVE_FOLDER")
            mid=identifier(found[0]["id"])
        need(self._mailbox is None or self._mailbox==mid,"MIGRATION_IO_MAILBOX_CHANGED")
        self._mailbox=mid

    def ensure_legacy_archive(self):
        """Create only the fixed inert owner archive, under the caller's real lease.

        General Mailbox/set remains forbidden. Existing archive is admitted
        without mutation. Creation is allowed only for an empty account, with
        a conditional state write and exact post-write readback. No rename,
        reparent, role, delete, flags, or arbitrary folder name is accepted.
        An ambiguous result poisons this transport; no automatic retry.
        """
        self._ready()
        need(self._mode=="archive" and self._pending is None,"MIGRATION_IO_ARCHIVE_CREATE_SCOPE")
        props=["id","name","role","parentId","myRights"]

        def fixed(method,args):
            raw=json.dumps({"using":[CORE,MAIL],"methodCalls":[[method,args,TAG]]},
                           separators=(",",":"),allow_nan=False).encode()
            doc=strict_json(self._request("POST","/jmap/",raw,"application/json",MAX_JSON))
            rows=doc.get("methodResponses")
            need(type(rows) is list and len(rows)==1 and type(rows[0]) is list
                 and len(rows[0])==3 and rows[0][0]==method and rows[0][2]==TAG
                 and type(rows[0][1]) is dict
                 and rows[0][1].get("accountId")==self._aid,
                 "MIGRATION_IO_ARCHIVE_CREATE_RESPONSE")
            return rows[0][1]

        def observe():
            doc=fixed("Mailbox/get",{"accountId":self._aid,"properties":props})
            rows=doc.get("list")
            need(doc.get("notFound")==[] and type(rows) is list
                 and 0<len(rows)<=MAX_IDS and all(type(row) is dict for row in rows),
                 "MIGRATION_IO_ARCHIVE_CREATE_INVENTORY")
            by_id={identifier(row.get("id")):row for row in rows}
            need(len(by_id)==len(rows) and len([r for r in rows if r.get("role")=="inbox"])==1,
                 "MIGRATION_IO_ARCHIVE_CREATE_INVENTORY")
            matches=[r for r in rows if r.get("name")==ARCHIVE]
            need(len(matches)<=1,"MIGRATION_IO_ARCHIVE_DUPLICATE")
            if matches:
                row=matches[0];rights=row.get("myRights")
                need("role" in row and row["role"] is None and "parentId" in row
                     and row["parentId"] is None and type(rights) is dict
                     and rights.get("mayReadItems") is True and rights.get("mayAddItems") is True,
                     "MIGRATION_IO_ARCHIVE_FOLDER")
            return identifier(doc.get("state")),by_id,matches[0]["id"] if matches else None

        state,rows,existing=observe()
        if existing is not None:
            need(observe()==(state,rows,existing),"MIGRATION_IO_ARCHIVE_CREATE_DRIFT")
            self._mailbox=existing
            return {"mailbox_id":existing,"created":False}
        empty=fixed("Email/query",{"accountId":self._aid,"limit":129,"calculateTotal":True})
        need(empty.get("ids")==[] and type(empty.get("total")) is int
             and empty["total"]==0 and type(empty.get("position")) is int
             and empty["position"]==0,"MIGRATION_IO_ARCHIVE_CREATE_NONEMPTY")
        need(observe()==(state,rows,None),"MIGRATION_IO_ARCHIVE_CREATE_DRIFT")
        self._poisoned=True
        doc=fixed("Mailbox/set",{"accountId":self._aid,"ifInState":state,
                  "create":{"legacy":{"name":ARCHIVE,"parentId":None,"role":None}}})
        created=doc.get("created")
        need(doc.get("oldState")==state and type(created) is dict and set(created)=={"legacy"}
             and type(created["legacy"]) is dict and not any(doc.get(k) for k in
             ("notCreated","notUpdated","notDestroyed","updated","destroyed")),
             "MIGRATION_IO_ARCHIVE_CREATE_REJECTED")
        mid=identifier(created["legacy"].get("id"));new=identifier(doc.get("newState"))
        need(new!=state and mid not in rows,"MIGRATION_IO_ARCHIVE_CREATE_STATE")
        actual,after,archive=observe()
        need(actual==new and archive==mid and set(after)==set(rows)|{mid}
             and all(after[k]==v for k,v in rows.items()),
             "MIGRATION_IO_ARCHIVE_CREATE_READBACK")
        need(observe()==(actual,after,archive),"MIGRATION_IO_ARCHIVE_CREATE_DRIFT")
        self._mailbox=mid;self._poisoned=False
        return {"mailbox_id":mid,"created":True}

    def call(self,method,args):
        self._ready()
        need(type(args) is dict and args.get("accountId")==self._aid and
             method in ("Mailbox/get","Email/query","Email/get","Email/import"),
             "MIGRATION_IO_METHOD_SCOPE")
        mutating=method=="Email/import"
        if method=="Mailbox/get":
            props=["id","role","myRights"] if self._mode=="inbox" else [
                "id","name","role","parentId","myRights"]
            need(args=={"accountId":self._aid,"properties":props},"MIGRATION_IO_MAILBOX_GET_SCOPE")
        elif method=="Email/query":
            need(self._mailbox is not None,"MIGRATION_IO_FOLDER_REQUIRED")
            expected={"accountId":self._aid,"limit":129 if self._mode=="inbox" else 1001,
                      "calculateTotal":True}
            if self._mode=="archive":expected["filter"]={"inMailbox":self._mailbox}
            need(args==expected and type(args["limit"]) is int and
                 args["calculateTotal"] is True,"MIGRATION_IO_QUERY_SCOPE")
        elif method=="Email/get":
            ids=args.get("ids")
            need(set(args)=={"accountId","ids","properties"} and self._mailbox is not None
                 and type(ids) is list and len(ids)<=MAX_IDS
                 and all(identifier(i) in self._ids for i in ids) and len(set(ids))==len(ids)
                 and (args["properties"]==META or (not ids and args["properties"]==["id"])),
                 "MIGRATION_IO_GET_SCOPE")
        else:
            need(set(args)=={"accountId","ifInState","emails"} and self._mailbox is not None
                 and type(args["emails"]) is dict and set(args["emails"])=={"legacy"}
                 and self._pending is not None and self._pending[3] is True,
                 "MIGRATION_IO_IMPORT_SCOPE")
            entry=args["emails"]["legacy"]
            need(type(entry) is dict and set(entry)=={"blobId","mailboxIds","keywords","receivedAt"}
                 and entry["blobId"]==self._pending[0] and
                 type(entry["mailboxIds"]) is dict and set(entry["mailboxIds"])=={self._mailbox}
                 and entry["mailboxIds"][self._mailbox] is True
                 and type(entry["keywords"]) is dict and
                 (entry["keywords"]=={} or (set(entry["keywords"])=={"$seen"}
                   and entry["keywords"]["$seen"] is True)),"MIGRATION_IO_IMPORT_SCOPE")
            identifier(args["ifInState"]);self._contract.stamp(entry["receivedAt"])
            # Once the HTTP write is attempted, no failure path may replay it.
            self._poisoned=True
        payload=json.dumps({"using":[CORE,MAIL],"methodCalls":[[method,args,TAG]]},
                           separators=(",",":"),allow_nan=False).encode()
        need(len(payload)<=MAX_JSON,"MIGRATION_IO_REQUEST_BOUND")
        doc=strict_json(self._request("POST","/jmap/",payload,"application/json",MAX_JSON))
        rows=doc.get("methodResponses")
        need(type(rows) is list and len(rows)==1 and type(rows[0]) is list
             and len(rows[0])==3 and rows[0][0]==method and rows[0][2]==TAG
             and type(rows[0][1]) is dict,"MIGRATION_IO_METHOD_RESPONSE")
        result=rows[0][1]
        need(result.get("accountId")==self._aid,"MIGRATION_IO_RESPONSE_ACCOUNT")
        if method=="Mailbox/get":self._mailbox_read(result)
        elif method=="Email/query":
            ids=result.get("ids");total=result.get("total")
            need(result.get("position")==0 and type(ids) is list and type(total) is int
                 and len(ids)==total<= (128 if self._mode=="inbox" else MAX_IDS)
                 and all(identifier(i) for i in ids) and len(set(ids))==len(ids),
                 "MIGRATION_IO_QUERY_RESULT")
            self._ids=set(ids);self._blobs={}
        elif method=="Email/get":
            items=result.get("list")
            need(type(items) is list and result.get("notFound")==[] and
                 len(items)==len(args["ids"]) and all(type(item) is dict for item in items)
                 and {identifier(item.get("id")) for item in items}==set(args["ids"]),
                 "MIGRATION_IO_GET_RESULT")
            if args["properties"]==META:
                for item in items:
                    blob=identifier(item.get("blobId"));size=item.get("size")
                    need(type(size) is int and 0<size<=MAX_MIME and
                         (blob not in self._blobs or self._blobs[blob]==size),
                         "MIGRATION_IO_BLOB_METADATA")
                    self._blobs[blob]=size
        elif mutating:
            self._contract.import_response(result,self._aid,args["ifInState"])
            self._pending=None
            self._poisoned=False
        return method,result

    def upload(self,raw):
        self._ready()
        need(self._mailbox is not None and self._pending is None and
             type(raw) is bytes and 0<len(raw)<=MAX_MIME,"MIGRATION_IO_UPLOAD_SCOPE")
        self._poisoned=True
        doc=strict_json(self._request("POST","/jmap/upload/"+self._aid+"/",raw,
                     "application/json",MAX_JSON,upload=True))
        need(doc.get("accountId")==self._aid and doc.get("type")=="message/rfc822"
             and type(doc.get("size")) is int and doc["size"]==len(raw),
             "MIGRATION_IO_UPLOAD_RESULT")
        self._pending=(identifier(doc.get("blobId")),len(raw),sha(raw),False)
        self._poisoned=False
        return doc

    def download(self,blob,size):
        self._ready()
        identifier(blob)
        pending=self._pending
        is_upload=pending is not None and blob==pending[0]
        need(type(size) is int and 0<size<=MAX_MIME and
             (size==pending[1] if is_upload else self._blobs.get(blob)==size),
             "MIGRATION_IO_DOWNLOAD_SCOPE")
        raw=self._request("GET","/jmap/download/"+self._aid+"/"+blob+
                          "/message.eml?accept=message%2Frfc822",None,"message/rfc822",size)
        need(len(raw)==size,"MIGRATION_IO_DOWNLOAD_SIZE")
        if is_upload:
            need(sha(raw)==pending[2],"MIGRATION_IO_UPLOADED_BYTES")
            self._pending=(pending[0],pending[1],pending[2],True)
        return raw

CLAMD_UNIT="clamav-daemon.service"
CLAMD_SOCKET_UNIT="clamav-daemon.socket"
SYSTEMCTL="/usr/bin/systemctl"
PROC_LIMIT=8*1024*1024

def _read_clamd_proc(path,limit=PROC_LIMIT):
    with Path(path).open("rb") as stream:
        raw=stream.read(limit+1)
    need(len(raw)<=limit,"MIGRATION_SCAN_PROC_BOUND")
    return raw.decode("ascii","strict")

def _clamd_unit(name,fields):
    need(name in (CLAMD_UNIT,CLAMD_SOCKET_UNIT),"MIGRATION_SCAN_UNIT_SCOPE")
    result=subprocess.run([SYSTEMCTL,"show","--no-pager",
        "--property="+",".join(fields),"--",name],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"},
        timeout=3,check=False)
    need(result.returncode==0 and len(result.stdout)<=8192,"MIGRATION_SCAN_UNIT")
    data={}
    for line in result.stdout.decode("ascii","strict").splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in fields and key not in data,"MIGRATION_SCAN_UNIT_FIELDS")
        data[key]=value
    need(set(data)==set(fields),"MIGRATION_SCAN_UNIT_FIELDS")
    return data

def _clamd_start(pid):
    line=_read_clamd_proc(Path("/proc")/str(pid)/"stat",8192)
    fields=line.rsplit(")",1)[-1].split()
    need(len(fields)>19 and fields[19].isdigit(),"MIGRATION_SCAN_PROCESS_STAT")
    return fields[19]

def _clamd_process(pid,exe_names):
    p=Path("/proc")/str(pid)
    start=_clamd_start(pid)
    exe=os.readlink(p/"exe")
    s=(p/"exe").stat()
    need(exe in exe_names and stat.S_ISREG(s.st_mode) and s.st_uid==0
         and not s.st_mode&0o022,"MIGRATION_SCAN_PROCESS_EXE")
    status=_read_clamd_proc(p/"status",65536)
    ids={}
    for line in status.splitlines():
        key,sep,value=line.partition(":")
        if key in ("Uid","Gid"):
            parts=value.split()
            need(sep and key not in ids and len(parts)==4
                 and all(v.isascii() and v.isdigit() for v in parts),
                 "MIGRATION_SCAN_PROCESS_CREDENTIALS")
            ids[key]=tuple(map(int,parts))
    need(set(ids)=={"Uid","Gid"} and _clamd_start(pid)==start,
         "MIGRATION_SCAN_PROCESS_CHANGED")
    return (start,exe,s.st_dev,s.st_ino,ids["Uid"],ids["Gid"])

def _clamd_listener(raw):
    found=[]
    for line in raw.splitlines()[1:]:
        parts=line.split(maxsplit=7)
        if len(parts)==8 and parts[7] in (str(CLAMD_SOCKET),"/var/run/clamav/clamd.ctl"):
            if parts[4]=="0001" and parts[5]=="01" and int(parts[3],16)&0x10000:
                need(parts[6].isascii() and parts[6].isdigit(),"MIGRATION_SCAN_LISTENER")
                found.append(parts[6])
    need(len(found)==1,"MIGRATION_SCAN_LISTENER")
    return found[0]

def _clamd_fds(pid):
    found=set()
    for n,fd in enumerate((Path("/proc")/str(pid)/"fd").iterdir()):
        need(n<8192,"MIGRATION_SCAN_FD_BOUND")
        try:
            link=os.readlink(fd)
        except FileNotFoundError:
            continue
        match=re.fullmatch(r"socket:\[([0-9]+)\]",link)
        if match:found.add(match[1])
    return found

def _clamd_path():
    for parent in CLAMD_SOCKET.parents:
        s=parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and not s.st_mode&0o002,
             "MIGRATION_SCAN_SOCKET_PARENT")
    s=CLAMD_SOCKET.lstat()
    account=pwd.getpwnam("clamav")
    need(stat.S_ISSOCK(s.st_mode) and s.st_uid==account.pw_uid
         and s.st_gid==account.pw_gid,"MIGRATION_SCAN_SOCKET_OWNER")
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode)

def _observe_clamd():
    """Root-only observation of the fixed systemd-activated Elite scanner.

    No arbitrary unit/path, credential, service operation, or command input.
    PID 1 alone is never enough: exactly one named listener must be held
    by both the manager and the live clamd process.
    """
    need(os.getuid()==os.geteuid()==0 and
         socket.gethostname().split(".")[0]=="KMJ-elite","MIGRATION_SCAN_HOST")
    service_fields=("ActiveState","SubState","MainPID","TriggeredBy")
    socket_fields=("ActiveState","SubState","Accept","Listen","Triggers")
    svc=_clamd_unit(CLAMD_UNIT,service_fields)
    sock=_clamd_unit(CLAMD_SOCKET_UNIT,socket_fields)
    need(svc["ActiveState"]=="active" and svc["SubState"]=="running"
         and re.fullmatch(r"[1-9][0-9]{0,9}",svc["MainPID"])
         and svc["TriggeredBy"]==CLAMD_SOCKET_UNIT
         and sock=={"ActiveState":"active","SubState":"running","Accept":"no",
                    "Listen":str(CLAMD_SOCKET)+" (Stream)","Triggers":CLAMD_UNIT},
         "MIGRATION_SCAN_SOCKET_UNIT")
    pid=int(svc["MainPID"])
    need(pid>1,"MIGRATION_SCAN_PROCESS")
    path=_clamd_path()
    manager=_clamd_process(1,("/usr/lib/systemd/systemd","/lib/systemd/systemd"))
    daemon=_clamd_process(pid,("/usr/sbin/clamd","/usr/bin/clamd"))
    account=pwd.getpwnam("clamav")
    need(manager[4]==(0,0,0,0) and manager[5]==(0,0,0,0)
         and daemon[4][1]==account.pw_uid and daemon[5][1]==account.pw_gid,
         "MIGRATION_SCAN_PROCESS_CREDENTIALS")
    inode=_clamd_listener(_read_clamd_proc("/proc/net/unix"))
    need(inode in _clamd_fds(1) and inode in _clamd_fds(pid),
         "MIGRATION_SCAN_SHARED_LISTENER")
    need(_clamd_path()==path and
         _clamd_listener(_read_clamd_proc("/proc/net/unix"))==inode and
         _clamd_process(1,("/usr/lib/systemd/systemd","/lib/systemd/systemd"))==manager and
         _clamd_process(pid,("/usr/sbin/clamd","/usr/bin/clamd"))==daemon and
         _clamd_unit(CLAMD_UNIT,service_fields)==svc and
         _clamd_unit(CLAMD_SOCKET_UNIT,socket_fields)==sock,
         "MIGRATION_SCAN_IDENTITY_CHANGED")
    return (pid,account.pw_uid,account.pw_gid,path,inode,manager,daemon)

class ClamdPeerGuard:
    """Pin the observed service/listener for one reviewed migration run.

    Refuse drift rather than silently re-admit a restarted scanner. Called
    before sending bytes and again before returning a clean scan receipt.
    This is peer identity, not a writer lease or public cutover authorization.
    """
    def __init__(self):
        try:
            self._identity=_observe_clamd()
        except (OSError,KeyError,ValueError,subprocess.SubprocessError):
            raise Refused("MIGRATION_SCAN_IDENTITY_UNAVAILABLE") from None

    def __call__(self,pid,uid,gid):
        try:
            current=_observe_clamd()
            return (current==self._identity and
                    (pid,uid,gid) in ((1,0,0),current[:3]))
        except (OSError,KeyError,ValueError,subprocess.SubprocessError):
            return False


class PrivateScanner:
    """Real ClamAV INSTREAM adapter, no shell, no result or MIME logging.

    Default peer guard verifies the fixed Elite systemd-activated clamd unit.
    Alternate callbacks are for independently admitted drivers/test fixtures;
    a constant-true callback is not production peer evidence.
    """
    def __init__(self,assert_lease,assert_peer=None):
        need(callable(assert_lease) and (assert_peer is None or callable(assert_peer)),
             "MIGRATION_SCAN_CONTEXT")
        self._lease=assert_lease
        self._peer=ClamdPeerGuard() if assert_peer is None else assert_peer

    def scan(self,raw):
        need(type(raw) is bytes and 0<len(raw)<=MAX_MIME and self._lease() is True,
             "MIGRATION_SCAN_SCOPE")
        deadline=time.monotonic()+TIMEOUT
        try:
            for parent in CLAMD_SOCKET.parents:
                need(stat.S_ISDIR(parent.lstat().st_mode),"MIGRATION_SCAN_SOCKET_PARENT")
            before=CLAMD_SOCKET.lstat()
            need(stat.S_ISSOCK(before.st_mode),"MIGRATION_SCAN_SOCKET")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(remaining(deadline));conn.connect(str(CLAMD_SOCKET))
                after=CLAMD_SOCKET.lstat()
                need((before.st_dev,before.st_ino,before.st_uid,before.st_gid,before.st_mode)==
                     (after.st_dev,after.st_ino,after.st_uid,after.st_gid,after.st_mode),
                     "MIGRATION_SCAN_SOCKET_CHANGED")
                peer=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                need(peer[0]>0 and self._peer(*peer) is True and self._lease() is True,
                     "MIGRATION_SCAN_PEER")
                def send(data):
                    conn.settimeout(remaining(deadline));conn.sendall(data)
                send(b"zINSTREAM\0")
                for start in range(0,len(raw),65536):
                    block=raw[start:start+65536]
                    send(struct.pack("!I",len(block))+block)
                send(struct.pack("!I",0))
                answer=bytearray()
                while b"\0" not in answer:
                    conn.settimeout(remaining(deadline))
                    part=conn.recv(MAX_REPLY+1-len(answer))
                    need(part,"MIGRATION_SCAN_TRUNCATED")
                    answer.extend(part)
                    need(len(answer)<=MAX_REPLY,"MIGRATION_SCAN_REPLY_BOUND")
                need(bytes(answer)==b"stream: OK\0" and self._peer(*peer) is True
                     and self._lease() is True,"MIGRATION_SCAN_NOT_CLEAN")
        except Refused:raise
        except (OSError,ValueError,struct.error):
            raise Refused("MIGRATION_SCAN_UNAVAILABLE") from None
        return {"status":"CLEAN","sha256":sha(raw)}
