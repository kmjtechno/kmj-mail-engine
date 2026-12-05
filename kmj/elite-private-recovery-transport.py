#!/usr/bin/python3
"""Fixed private recovery JMAP transport for the reviewed root supervisor.

No public endpoint, redirects, proxy, shell, caller-selected port or standalone
CLI. A connected-peer guard must prove the actual recovery process owns the
accepted TCP socket before any credential is transmitted. The guard is an
independent host responsibility and cannot be replaced by a desired-state
flag. The existing source contract constrains the orchestration requests.
"""
import base64
import http.client
import re

HOST="127.0.0.1"
PORT=28444
MAX=262144
PATH="/jmap/"

class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)

class GuardedConnection(http.client.HTTPConnection):
    def __init__(self,peer_guard):
        super().__init__(HOST,PORT,timeout=20)
        self.peer_guard=peer_guard
    def connect(self):
        super().connect()
        try:
            local=self.sock.getsockname()
            remote=self.sock.getpeername()
            need(local[0]==HOST and remote==(HOST,PORT),"RECOVERY_PEER_ADDRESS")
            # Root guard must inspect established socket identity, not merely
            # the listening port. No HTTP auth has been sent yet.
            need(self.peer_guard(local,remote) is True,"RECOVERY_PEER_NOT_PROVEN")
        except BaseException:
            self.close()
            raise

class RecoveryTransport:
    def __init__(self,password,peer_guard):
        need(type(password) is str and
             re.fullmatch("[A-Za-z0-9_-]{32,128}",password) is not None,
             "RECOVERY_CREDENTIAL_INVALID")
        need(callable(peer_guard),"CONNECTED_PEER_GUARD_REQUIRED")
        self._password=password
        self._peer_guard=peer_guard
    def __call__(self,body):
        need(type(body) is bytes and 0<len(body)<=MAX,"RECOVERY_REQUEST_SIZE")
        token=base64.b64encode(("admin:"+self._password).encode("ascii")).decode("ascii")
        conn=GuardedConnection(self._peer_guard)
        try:
            conn.request("POST",PATH,body=body,headers={
                "Authorization":"Basic "+token,
                "Content-Type":"application/json","Accept":"application/json",
                "Accept-Encoding":"identity","Connection":"close"})
            response=conn.getresponse()
            need(response.status==200,"RECOVERY_HTTP_STATUS")
            need(response.getheader("Content-Type","").split(";")[0].strip()=="application/json",
                 "RECOVERY_CONTENT_TYPE")
            need(response.getheader("Content-Encoding","identity")=="identity",
                 "RECOVERY_CONTENT_ENCODING")
            data=response.read(MAX+1)
            need(0<len(data)<=MAX,"RECOVERY_RESPONSE_SIZE")
            return data
        except (OSError,http.client.HTTPException):
            raise Refused("RECOVERY_TRANSPORT_FAILED") from None
        finally:
            conn.close()

# No standalone execution. Do not expose the recovery password or API response.
