"""Exercise fixed-scope I/O against disposable local TLS and Unix peers."""
import base64
import hashlib
import http.server
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

HERE=Path(__file__).parent
CORE="urn:ietf:params:jmap:core"
MAIL="urn:ietf:params:jmap:mail"
RAW=b"From: sender@example.test\r\nTo: info@kmjtechno.com\r\nSubject: Synthetic migration\r\n\r\nFixture only.\r\n"

def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod
    spec.loader.exec_module(mod)
    return mod

def session():
    origin="https://127.0.0.1:38443"
    return {"username":"info@kmjtechno.com","apiUrl":origin+"/jmap/",
        "uploadUrl":origin+"/jmap/upload/{accountId}/",
        "downloadUrl":origin+"/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
        "capabilities":{CORE:{},MAIL:{}},"primaryAccounts":{MAIL:"acct"},
        "accounts":{"acct":{"isPersonal":True,"isReadOnly":False,
                             "accountCapabilities":{MAIL:{}}}}}

class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def send_raw(self,raw,kind="application/json",code=200):
        self.send_response(code)
        self.send_header("Content-Type",kind)
        self.send_header("Content-Length",str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def doc(self,value):
        self.send_raw(json.dumps(value).encode())
    def do_GET(self):
        self.server.seen.append((self.command,self.path))
        if self.headers.get("Authorization")!="Basic "+base64.b64encode(b"info@kmjtechno.com:fixture-only").decode():
            self.send_raw(b"{}",code=401);return
        if self.path=="/jmap/session":
            self.doc(self.server.session)
        elif self.path=="/jmap/download/acct/blob/message.eml?accept=message%2Frfc822":
            self.send_raw(self.server.raw,"message/rfc822")
        else:self.send_raw(b"{}",code=404)
    def do_POST(self):
        self.server.seen.append((self.command,self.path))
        raw=self.rfile.read(int(self.headers["Content-Length"]))
        if self.path=="/jmap/upload/acct/":
            self.server.raw=raw
            self.doc({"accountId":"acct","type":"message/rfc822","size":len(raw),"blobId":"blob"})
        elif self.path=="/jmap/":
            doc=json.loads(raw)
            method,args,tag=doc["methodCalls"][0]
            if method=="Mailbox/get":
                result={"accountId":"acct","notFound":[],"state":self.server.mailbox_state,
                        "list":self.server.mailboxes}
            elif method=="Mailbox/set":
                self.server.folder_writes.append(args)
                self.server.mailboxes.append({"id":"archive","name":"Legacy Internal Archive",
                    "role":None,"parentId":None,"myRights":{"mayAddItems":True,"mayReadItems":True}})
                self.server.mailbox_state="m2"
                result={"accountId":"acct","oldState":"m1","newState":
                    "bad" if self.server.bad_folder_receipt else "m2",
                    "created":{"legacy":{"id":"archive"}}}
            elif method=="Email/query":
                result={"accountId":"acct","ids":self.server.email_ids,"position":0,
                        "total":len(self.server.email_ids)}
            elif method=="Email/import":
                self.server.imports.append(args)
                result={"accountId":"acct","oldState":"s1","newState":"s2","created":{"legacy":{"id":"email"}}}
            else:result={"accountId":"acct","ids":[],"position":0,"total":0}
            self.doc({"methodResponses":[[method,result,tag]],"sessionState":"ss"})
        else:self.send_raw(b"{}",code=404)

class MigrationIOTests(unittest.TestCase):
    def impl(self):
        self.assertTrue((HERE/"elite-legacy-migration-io.py").is_file(),
                        "private migration I/O implementation missing")
        return load("elite-legacy-migration-io")
    def fixture(self,m,san="IP:127.0.0.1"):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root=Path(td.name);cert=root/"cert.pem";key=root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=Disposable fixture","-addext","subjectAltName="+san,
            "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
        pem=cert.read_text()
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Fixture)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        server.session=session();server.seen=[];server.raw=RAW;server.imports=[]
        server.mailbox_state="m1";server.folder_writes=[];server.email_ids=[]
        server.bad_folder_receipt=False
        server.mailboxes=[{"id":"inbox","name":"Inbox","role":"inbox","parentId":None,
                           "myRights":{"mayAddItems":True,"mayReadItems":True}}]
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        def stop():
            server.shutdown();server.server_close();thread.join(3)
        self.addCleanup(stop)
        port=patch.object(m,"JMAP_PORT",server.server_port);port.start();self.addCleanup(port.stop)
        return server,pem,hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    def transport(self,m,pem,pin,lease=lambda:True):
        contract=load("elite-legacy-mail-migration-contract")
        return m.PrivateTransport(contract,"fixture-only",pem,pin,lease,lambda:True,"inbox")

    def test_scoped_tls_upload_exact_readback_and_single_import(self):
        m=self.impl();server,pem,pin=self.fixture(m);t=self.transport(m,pem,pin)
        self.assertEqual(t.session()["username"],"info@kmjtechno.com")
        t.call("Mailbox/get",{"accountId":"acct","properties":["id","role","myRights"]})
        result=t.upload(RAW)
        self.assertEqual(result["size"],len(RAW))
        args={"accountId":"acct","ifInState":"s1","emails":{"legacy":{
            "blobId":"blob","mailboxIds":{"inbox":True},"keywords":{},
            "receivedAt":"2026-12-06T00:00:00Z"}}}
        with self.assertRaises(m.Refused):t.call("Email/import",args)
        self.assertEqual(server.imports,[])
        self.assertEqual(t.download("blob",len(RAW)),RAW)
        self.assertEqual(t.call("Email/import",args)[1]["newState"],"s2")
        self.assertEqual(server.imports,[args])
        with self.assertRaises(m.Refused):t.call("Email/import",args)
        self.assertEqual(len(server.imports),1)

    def test_foreign_session_pin_and_lease_are_fail_closed(self):
        m=self.impl();server,pem,pin=self.fixture(m)
        t=self.transport(m,pem,"0"*64)
        with self.assertRaises(m.Refused):t.session()
        self.assertEqual(server.seen,[])
        t=self.transport(m,pem,pin,lambda:False)
        with self.assertRaises(m.Refused):t.session()
        self.assertEqual(server.seen,[])
        server.session=dict(session(),username="other@kmjtechno.com")
        t=self.transport(m,pem,pin)
        with self.assertRaises(ValueError):t.session()
        with self.assertRaises(m.Refused):t.upload(RAW)

    def test_public_dns_certificate_on_fixed_loopback_no_dns_lookup(self):
        m=self.impl();server,pem,pin=self.fixture(m,"DNS:mail.kmjtechno.com")
        contract=load("elite-legacy-mail-migration-contract")
        # Disposable fixture CA models a trust-store root. Production mode
        # itself accepts no private CA argument.
        ctx=ssl.create_default_context(cadata=pem)
        with patch.object(m.ssl,"create_default_context",return_value=ctx) as factory:
            t=m.PrivateTransport(contract,"fixture-only",None,pin,
                                 lambda:True,lambda:True,"inbox",public_tls=True)
            factory.assert_called_once_with()
        self.assertEqual(t.session()["username"],m.OWNER)
        self.assertEqual(server.seen,[("GET","/jmap/session")])

    def test_public_tls_wrong_name_or_pin_never_sends_credentials(self):
        m=self.impl();server,pem,pin=self.fixture(m,"DNS:wrong.example.test")
        contract=load("elite-legacy-mail-migration-contract")
        ctx=ssl.create_default_context(cadata=pem)
        with patch.object(m.ssl,"create_default_context",return_value=ctx):
            t=m.PrivateTransport(contract,"fixture-only",None,pin,
                                 lambda:True,lambda:True,"inbox",public_tls=True)
        with self.assertRaises(m.Refused):t.session()
        self.assertEqual(server.seen,[])
        with self.assertRaises(m.Refused):
            m.PrivateTransport(contract,"fixture-only",pem,pin,
                               lambda:True,lambda:True,"inbox",public_tls=True)
        with self.assertRaises(m.Refused):
            m.PrivateTransport(contract,"fixture-only",None,pin,
                               lambda:True,lambda:True,"inbox")
        ctx.check_hostname=False
        with self.assertRaises(m.Refused):
            m.LoopbackPublicTLS(ctx,2)

    def test_public_tls_correct_name_wrong_pin_blocks_auth(self):
        m=self.impl();server,pem,_=self.fixture(m,"DNS:mail.kmjtechno.com")
        contract=load("elite-legacy-mail-migration-contract")
        ctx=ssl.create_default_context(cadata=pem)
        with patch.object(m.ssl,"create_default_context",return_value=ctx):
            t=m.PrivateTransport(contract,"fixture-only",None,"0"*64,
                                 lambda:True,lambda:True,"inbox",public_tls=True)
        with self.assertRaises(m.Refused):t.session()
        self.assertEqual(server.seen,[])

    def test_mutations_and_other_account_are_never_sent(self):
        m=self.impl();server,pem,pin=self.fixture(m);t=self.transport(m,pem,pin)
        t.session()
        for method,args in (
            ("Email/set",{"accountId":"acct","destroy":["x"]}),
            ("EmailSubmission/set",{"accountId":"acct"}),
            ("Mailbox/set",{"accountId":"acct"}),
            ("Email/query",{"accountId":"other","limit":1,"calculateTotal":True}),
            ("Email/get",{"accountId":"acct","ids":["x"],"properties":["bodyValues"]})):
            with self.subTest(method=method,args=args):
                with self.assertRaises(m.Refused):t.call(method,args)
        self.assertEqual(server.seen,[("GET","/jmap/session")])

    def test_fixed_archive_creation_is_conditional_and_idempotent(self):
        m=self.impl();server,pem,pin=self.fixture(m)
        contract=load("elite-legacy-mail-migration-contract")
        t=m.PrivateTransport(contract,"fixture-only",pem,pin,lambda:True,lambda:True,"archive")
        t.session()
        self.assertEqual(t.ensure_legacy_archive(),{"mailbox_id":"archive","created":True})
        self.assertEqual(server.folder_writes,[{"accountId":"acct","ifInState":"m1",
            "create":{"legacy":{"name":"Legacy Internal Archive","parentId":None,"role":None}}}])
        self.assertEqual(t.ensure_legacy_archive(),{"mailbox_id":"archive","created":False})
        self.assertEqual(len(server.folder_writes),1)
        with self.assertRaises(m.Refused):t.call("Mailbox/set",{"accountId":"acct","destroy":["archive"]})

    def test_archive_creation_refuses_nonempty_target_and_wrong_mode(self):
        m=self.impl();server,pem,pin=self.fixture(m)
        t=self.transport(m,pem,pin);t.session()
        with self.assertRaises(m.Refused):t.ensure_legacy_archive()
        contract=load("elite-legacy-mail-migration-contract")
        t=m.PrivateTransport(contract,"fixture-only",pem,pin,lambda:True,lambda:True,"archive")
        t.session();server.email_ids=["existing"]
        with self.assertRaisesRegex(m.Refused,"ARCHIVE_CREATE_NONEMPTY"):t.ensure_legacy_archive()
        self.assertEqual(server.folder_writes,[])

    def test_archive_ambiguous_write_cannot_retry(self):
        m=self.impl();server,pem,pin=self.fixture(m)
        contract=load("elite-legacy-mail-migration-contract")
        t=m.PrivateTransport(contract,"fixture-only",pem,pin,lambda:True,lambda:True,"archive")
        t.session();server.bad_folder_receipt=True
        with self.assertRaisesRegex(m.Refused,"ARCHIVE_CREATE_READBACK"):t.ensure_legacy_archive()
        with self.assertRaises(m.Refused):t.ensure_legacy_archive()
        with self.assertRaises(m.Refused):t.session()
        self.assertEqual(len(server.folder_writes),1)

    def scan_fixture(self,m,answer,lease=lambda:True,peer=lambda pid,uid,gid:True):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        path=Path(td.name)/"clamd.ctl"
        srv=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);srv.bind(str(path));srv.listen(1);srv.settimeout(2)
        captured=[];errors=[]
        def serve():
            try:
                c,_=srv.accept()
                with c:
                    c.settimeout(2)
                    def exact(n):
                        data=b""
                        while len(data)<n:
                            chunk=c.recv(n-len(data))
                            if not chunk:raise EOFError()
                            data+=chunk
                        return data
                    if exact(10)!=b"zINSTREAM\0":raise ValueError("wrong protocol")
                    raw=b""
                    while True:
                        n=struct.unpack("!I",exact(4))[0]
                        if not n:break
                        raw+=exact(n)
                    captured.append(raw)
                    c.sendall(answer)
            except (OSError,EOFError,ValueError) as exc:errors.append(type(exc).__name__)
            finally:srv.close()
        th=threading.Thread(target=serve,daemon=True);th.start()
        self.addCleanup(th.join,3)
        with patch.object(m,"CLAMD_SOCKET",path):
            scanner=m.PrivateScanner(lease,peer)
            try:result=scanner.scan(RAW)
            finally:th.join(3)
        self.assertEqual(captured,[RAW]);self.assertEqual(errors,[])
        return result

    def test_clamd_real_instream_clean_receipt_binds_exact_bytes(self):
        m=self.impl()
        self.assertEqual(self.scan_fixture(m,b"stream: OK\0"),
                         {"status":"CLEAN","sha256":hashlib.sha256(RAW).hexdigest()})

    def test_clamd_infected_error_and_truncated_reply_never_clean(self):
        m=self.impl()
        for answer in (b"stream: Fixture FOUND\0",b"stream: size limit ERROR\0",b"stream: OK"):
            with self.subTest(answer=answer):
                with self.assertRaises(m.Refused):self.scan_fixture(m,answer)


    def test_socket_activated_scanner_requires_pinned_observation(self):
        m=self.impl()
        identity=(1280075,110,116,(1,2,110,116,0o140666),"9921",
                  ("manager-start",),("daemon-start",))
        with patch.object(m,"_observe_clamd",return_value=identity):
            guard=m.ClamdPeerGuard()
            self.assertTrue(guard(1,0,0))
            self.assertTrue(guard(1280075,110,116))
            self.assertFalse(guard(1,110,116))
            self.assertFalse(guard(1280075,0,0))
            self.assertFalse(guard(7,110,116))
        for changed in (
            (1280076,*identity[1:]),
            (*identity[:4],"9922",*identity[5:]),
            (*identity[:-1],("new-daemon-start",)),
        ):
            with patch.object(m,"_observe_clamd",return_value=changed):
                self.assertFalse(guard(1,0,0))
        with patch.object(m,"_observe_clamd",side_effect=m.Refused("MISSING_SHARED_FD")):
            self.assertFalse(guard(1,0,0))
            with self.assertRaises(m.Refused):
                m.ClamdPeerGuard()

    def test_named_listener_requires_unique_listening_stream(self):
        m=self.impl()
        header="Num RefCount Protocol Flags Type St Inode Path\n"
        row="000: 00000002 00000000 00010000 0001 01 9921 /run/clamav/clamd.ctl\n"
        self.assertEqual(m._clamd_listener(header+row),"9921")
        for bad in (
            header,header+row+row,
            header+row.replace("00010000","00000000"),
            header+row.replace("0001 01","0002 01"),
            header+row.replace("clamd.ctl","unrelated.ctl"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(m.Refused):m._clamd_listener(bad)

    def test_scanner_default_uses_guard(self):
        m=self.impl()
        with patch.object(m,"ClamdPeerGuard") as factory:
            scan=m.PrivateScanner(lambda:True)
            factory.assert_called_once_with()
            self.assertIs(scan._peer,factory.return_value)

if __name__=="__main__":unittest.main()
