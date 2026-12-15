#!/usr/bin/env python3
"""Integrated, real synthetic PostgreSQL mail delivery qualification; never production."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from isolated_network import require_isolated_network


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load("native", "native-restore-smoke.py")
provision = load("provision", "postgres-fixture-provision.py")
tls = load("tls_fixture", "fixture-tls.py")
imap = load("imap_qualifier", "qualify-unified.py")
jmap = load("jmap_qualifier", "qualify-jmap.py")
cross = load("cross_protocol_qualifier", "qualify-cross-protocol-single-send.py")
need = native.need
MAX = 262144


def reserve_ports(count):
    sockets = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sockets.append(sock)
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in sockets]
        need(len(set(ports)) == count and min(ports) >= 1024, "FIXTURE_PORTS")
        return ports
    finally:
        for sock in sockets:
            sock.close()


@contextmanager
def server(binary, cfg, root, env, stage, ready_port):
    with (root / (stage + ".log")).open("xb") as log:
        proc = subprocess.Popen([str(binary), "--config", str(cfg)], cwd=root,
                                env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                start_new_session=True)
        try:
            deadline = time.monotonic() + 90
            while True:
                need(proc.poll() is None, stage + "_PROCESS_EXIT")
                try:
                    with socket.create_connection(("127.0.0.1", ready_port), timeout=2):
                        break
                except OSError:
                    need(time.monotonic() < deadline, stage + "_LISTENER_TIMEOUT")
                    time.sleep(0.5)
            yield
        finally:
            native.stop(proc)


class RecoveryClient:
    """Only private recovery HTTP inside the trusted isolated namespace."""
    def __init__(self, port, password, fd):
        self.port, self.password, self.fd = port, password, fd

    def call(self, obj, op, args):
        require_isolated_network(host_netns_fd=self.fd)
        body = provision.request(obj, op, args)
        token = base64.b64encode(("admin:" + self.password).encode("ascii")).decode("ascii")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request("POST", "/jmap/", body=json.dumps(body).encode("utf-8"),
                         headers={"Authorization": "Basic " + token,
                                  "Content-Type": "application/json",
                                  "Accept": "application/json", "Accept-Encoding": "identity"})
            resp = conn.getresponse()
            need(resp.status == 200, "RECOVERY_HTTP_STATUS")
            need(resp.getheader("Content-Type", "").split(";")[0].strip() == "application/json",
                 "RECOVERY_CONTENT_TYPE")
            need(resp.getheader("Content-Encoding", "identity").lower() == "identity",
                 "RECOVERY_CONTENT_ENCODING")
            raw = resp.read(MAX + 1)
            need(len(raw) <= MAX, "RECOVERY_RESPONSE_SIZE")
            return provision.response(jmap.parse_json(raw), f"x:{obj}/{op}")
        finally:
            conn.close()


def one_item(result, stage):
    rows = result.get("list")
    need(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict), stage)
    return rows[0]


def run(binary, fd, *, restore=None):
    native.preflight(fd)
    require_isolated_network(host_netns_fd=fd)
    binary = binary.resolve(strict=True)
    need(binary.is_file() and os.access(binary, os.X_OK), "BINARY_REQUIRED")
    with binary.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    with tempfile.TemporaryDirectory(prefix="kmj-postgres-mail-", dir="/tmp") as tmp:
        root = Path(tmp)
        with native.postgres_fixture(root) as (pg_port, passwords):
            recovery_port, smtp_port, imap_port, jmap_port = reserve_ports(4)
            need(pg_port not in (recovery_port, smtp_port, imap_port, jmap_port), "PG_PORT_COLLISION")
            cfg = root / "mail.json"
            log_dir = root / "logs"
            log_dir.mkdir(mode=0o700)
            tls_dir = root / "tls"
            tls_dir.mkdir(mode=0o700)
            tls.generate(tls_dir)
            recovery_password = secrets.token_urlsafe(32)
            alpha, beta = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp,
                   "STALWART_HOSTNAME": provision.HOST,
                   "STALWART_RECOVERY_MODE": "1",
                   "STALWART_RECOVERY_MODE_BIND": "127.0.0.1",
                   "STALWART_RECOVERY_MODE_PORT": str(recovery_port),
                   "STALWART_RECOVERY_ADMIN": "admin:" + recovery_password,
                   "STALWART_PUBLIC_URL": f"https://127.0.0.1:{jmap_port}"}
            client = RecoveryClient(recovery_port, recovery_password, fd)
            with server(binary, cfg, root, env, "BOOTSTRAP", recovery_port):
                bootstrap_id = provision.opaque(one_item(client.call("Bootstrap", "get", {}),
                                                         "BOOTSTRAP_SINGLETON").get("id"))
                applied = client.call("Bootstrap", "set", {"update": {bootstrap_id:
                    provision.bootstrap(pg_port, passwords["source"], log_dir)}})
                need(bootstrap_id in (applied.get("updated") or {}), "BOOTSTRAP_NOT_APPLIED")
                need(cfg.is_file() and not cfg.is_symlink(), "BOOTSTRAP_CONFIG_MISSING")
            print("KMJ_POSTGRES_BOOTSTRAP=PASS", flush=True)
            with server(binary, cfg, root, env, "PROVISION", recovery_port):
                domain = one_item(client.call("Domain", "get", {"properties": ["id", "name"]}),
                                  "FIXTURE_DOMAIN_COUNT")
                need(domain.get("name") == provision.DOMAIN, "FIXTURE_DOMAIN_MISMATCH")
                domain_id = provision.opaque(domain.get("id"))
                # Recovery mode does not insert default public listeners.
                existing = client.call("NetworkListener", "get", {"properties": ["id", "name"]})
                need(existing.get("list") == [], "UNEXPECTED_EXISTING_LISTENERS")
                cert = provision.certificate((tls_dir / "server.pem").read_text(),
                                             (tls_dir / "server.key").read_text())
                cert_id = provision.created_ids(client.call("Certificate", "set",
                    {"create": {"fixture": cert}}), ("fixture",))["fixture"]
                account_ids = provision.created_ids(client.call("Account", "set",
                    {"create": provision.accounts(domain_id, alpha, beta)}), ("alpha", "beta"))
                # Bootstrap/get returns the native singleton Id. Generic registry
                # get without ids queries the index, which can omit singleton rows.
                settings_id = bootstrap_id
                observed_settings = one_item(client.call("SystemSettings", "get",
                    {"ids": [settings_id], "properties": ["id", "defaultHostname", "defaultDomainId"]}),
                    "SYSTEM_SINGLETON")
                need(observed_settings.get("id") == settings_id
                     and observed_settings.get("defaultHostname") == provision.HOST
                     and observed_settings.get("defaultDomainId") == domain_id,
                     "SYSTEM_BOOTSTRAP_READBACK")
                update = client.call("SystemSettings", "set", {"update": {
                    settings_id: provision.identity(domain_id, cert_id)}})
                need(settings_id in (update.get("updated") or {}), "SYSTEM_NOT_APPLIED")
                updated_settings = one_item(client.call("SystemSettings", "get",
                    {"ids": [settings_id], "properties": ["id", "defaultCertificateId"]}),
                    "SYSTEM_UPDATED_READBACK")
                need(updated_settings.get("defaultCertificateId") == cert_id,
                     "SYSTEM_CERTIFICATE_READBACK")
                print("KMJ_POSTGRES_SYSTEM_SETTINGS=PASS", flush=True)
                # Native default requires SMTP auth on every non-25 port.
                # Emulate inbound MTA behavior on ONLY this isolated high port;
                # preserve default authenticated relay policy and other listeners.
                auth = provision.inbound_auth(smtp_port)
                changed_auth = client.call("MtaStageAuth", "set",
                    {"update": {settings_id: auth}})
                need(settings_id in (changed_auth.get("updated") or {}), "INBOUND_AUTH_POLICY")
                auth_readback = one_item(client.call("MtaStageAuth", "get",
                    {"ids": [settings_id], "properties": ["id", "require"]}), "INBOUND_AUTH_READBACK")
                need(auth_readback.get("require", {}).get("else") == auth["require"]["else"],
                     "INBOUND_AUTH_POLICY_MISMATCH")
                print("KMJ_FIXTURE_INBOUND_AUTH_POLICY=PASS", flush=True)
                # Search::default excludes Headers, but IMAP Message-ID uses
                # the parsed header index. Configure before any mail is sent.
                search = provision.search_settings()
                changed_search = client.call("Search", "set", {"update": {settings_id: search}})
                need(settings_id in (changed_search.get("updated") or {}), "FIXTURE_SEARCH_POLICY")
                observed_search = one_item(client.call("Search", "get",
                    {"ids": [settings_id], "properties": ["id", "indexEmail", "indexEmailFields"]}),
                    "FIXTURE_SEARCH_READBACK")
                need(observed_search.get("id") == settings_id
                     and all(observed_search.get(k) == v for k, v in search.items()),
                     "FIXTURE_SEARCH_POLICY_MISMATCH")
                print("KMJ_FIXTURE_HEADER_INDEX=PASS", flush=True)
                listeners = provision.listeners(smtp_port, imap_port, jmap_port)
                ids = provision.created_ids(client.call("NetworkListener", "set",
                    {"create": listeners}), tuple(listeners))
                verify = client.call("NetworkListener", "get", {"properties":
                    ["id", "name", "protocol", "bind", "useTls", "implicitTls"]})
                rows = verify.get("list")
                need(isinstance(rows, list) and len(rows) == 3, "LISTENER_COUNT")
                by_id = {r["id"]: r for r in rows}
                for name, expected in listeners.items():
                    observed = by_id.get(ids[name])
                    need(isinstance(observed, dict) and all(observed.get(k) == expected[k]
                         for k in ("name", "protocol", "bind", "useTls", "implicitTls")),
                         "LISTENER_READBACK_MISMATCH")
            print("KMJ_POSTGRES_PROVISION=PASS", flush=True)
            normal = {k: v for k, v in env.items() if not k.startswith("STALWART_RECOVERY_")}
            with server(binary, cfg, root, normal, "MAIL_RUNTIME", smtp_port):
                require_isolated_network(host_netns_fd=fd)
                common = {"smtp_port": smtp_port, "alpha_password": alpha,
                          "beta_password": beta, "ca_file": str(tls_dir / "ca.pem")}
                try:
                    imap_result = imap.run(dict(common, imap_port=imap_port), host_netns_fd=fd)
                except Exception as exc:
                    # Fixed exception category, never raw server text/credentials.
                    kind = type(exc).__name__
                    allowed = ("ValueError", "SMTPResponseException", "SMTPSenderRefused",
                               "SMTPRecipientsRefused", "SMTPDataError", "SMTPServerDisconnected",
                               "SSLCertVerificationError", "SSLError", "error", "abort",
                               "TimeoutError", "ConnectionRefusedError")
                    stages = ("SMTP_EHLO", "SMTP_STARTTLS", "SMTP_TLS_EHLO",
                              "SMTP_UNKNOWN_RECIPIENT_DENIAL", "SMTP_RELAY_DENIAL",
                              "SMTP_DELIVERY_REFUSAL", "IMAP_CROSS_CREDENTIAL_DENIAL",
                              "IMAP_MAILBOX_READBACK", "IMAP_NOOP", "IMAP_MESSAGE_INDEX_TIMEOUT",
                              "IMAP_DUPLICATE_MESSAGE", "IMAP_MESSAGE_CONTENT_MISMATCH",
                              "IMAP_CROSS_ACCOUNT_MESSAGE", "IMAP_MESSAGE_ID_FORMAT",
                              "IMAP_INBOX_EMPTY_AFTER_DELIVERY", "IMAP_INBOX_NONEMPTY_INDEX_TIMEOUT")
                    stage = str(exc) if kind == "ValueError" and str(exc) in stages else kind
                    raise native.SmokeError("IMAP_SMTP_" + (stage if stage in allowed + stages else "UNKNOWN")) from None
                need(imap_result.get("smtp_to_imap") == "PASS" and
                     imap_result.get("unauthorized_relay") == "PASS", "IMAP_QUALIFICATION")
                print("KMJ_SMTP_IMAP=PASS", flush=True)
                jmap_result = jmap.run(dict(common, jmap_port=jmap_port), host_netns_fd=fd)
                need(jmap_result.get("smtp_to_jmap") == "PASS" and
                     jmap_result.get("cross_account_get_denial") == "PASS", "JMAP_QUALIFICATION")
                print("KMJ_SMTP_JMAP=PASS", flush=True)
                cross_result = {"scope": "NOT_RUN_IN_RECOVERY_REHEARSAL"}
                if restore is None:
                    # Keep restore fixture counts unchanged. Only the fresh
                    # runtime trial gets these additional synthetic witnesses.
                    fixtures = []
                    for kind, port in (("imap", imap_port), ("jmap", jmap_port)):
                        fixture = root / ("cross-" + kind + ".json")
                        payload = dict(common, **{kind + "_port": port})
                        handle = os.open(fixture, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                        with os.fdopen(handle, "w", encoding="ascii") as stream:
                            json.dump(payload, stream)
                        fixtures.append(fixture)
                    try:
                        cross_result = cross.run(*fixtures, host_netns_fd=fd)
                    except Exception:
                        raise native.SmokeError("CROSS_PROTOCOL_SINGLE_SEND_FAILED") from None
                    need(cross_result.get("single_smtp_send_per_account") == "PASS"
                         and cross_result.get("same_message_imap_jmap") == "PASS"
                         and cross_result.get("same_body_imap_jmap") == "PASS"
                         and cross_result.get("cross_account_isolation") == "PASS"
                         and cross_result.get("production_ready") is False,
                         "CROSS_PROTOCOL_SINGLE_SEND_QUALIFICATION")
                    print("KMJ_SMTP_IMAP_JMAP_SAME_WITNESS=PASS", flush=True)
                submission_result = {"scope": "NOT_RUN_IN_RECOVERY_REHEARSAL"}
                if restore is None:
                    try:
                        submission_result = imap.run_authenticated_submission(
                            dict(common, imap_port=imap_port), host_netns_fd=fd)
                    except Exception as exc:
                        stages = ("SUBMISSION_AUTH_BEFORE_TLS", "SUBMISSION_STARTTLS",
                                  "SUBMISSION_AUTH_UNAVAILABLE", "SUBMISSION_CROSS_CREDENTIAL_DENIAL",
                                  "SUBMISSION_ENVELOPE_SENDER_DENIAL", "SUBMISSION_RESET",
                                  "SUBMISSION_LOGIN", "SUBMISSION_DELIVERY",
                                  "IMAP_MESSAGE_INDEX_TIMEOUT", "IMAP_DUPLICATE_MESSAGE",
                                  "IMAP_MESSAGE_CONTENT_MISMATCH", "IMAP_CROSS_ACCOUNT_MESSAGE",
                                  "IMAP_INBOX_EMPTY_AFTER_DELIVERY", "IMAP_INBOX_NONEMPTY_INDEX_TIMEOUT")
                        reason = str(exc) if type(exc) is ValueError and str(exc) in stages else "PROTOCOL_ERROR"
                        raise native.SmokeError("SMTP_AUTH_" + reason) from None
                    need(submission_result.get("authenticated_local_delivery") == "PASS"
                         and submission_result.get("cross_account_envelope_sender_denied") == "PASS"
                         and submission_result.get("cross_account_smtp_credentials_denied") == "PASS",
                         "SMTP_AUTH_QUALIFICATION")
                    print("KMJ_SMTP_AUTHENTICATED_LOCAL_DELIVERY=PASS", flush=True)
                if restore is not None:
                    expected = restore.capture(dict(common, account_ids=account_ids), imap_port, fd)
            recovery_result = {}
            if restore is not None:
                recovery_result = restore.rehearse(
                    binary, cfg, root, env, normal, pg_port, passwords["target"],
                    dict(common, account_ids=account_ids), imap_port, jmap_port, fd, expected,
                    source_password=passwords["source"])
            return {"scope": "DISPOSABLE_POSTGRESQL_TWO_ACCOUNT_MAIL_ONLY",
                    "binary_sha256": digest, "postgres_bootstrap": "PASS",
                    "provisioning": "PASS", "imap": imap_result, "jmap": jmap_result,
                    "submission": submission_result, "cross_protocol_single_send": cross_result,
                    "mailbox_restore_verified": False, **recovery_result, "production_ready": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host-netns-fd", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(run(args.binary, args.host_netns_fd), sort_keys=True))
        return 0
    except native.SmokeError as e:
        print("KMJ_POSTGRES_MAIL_RUNTIME=FAIL:" + str(e), file=sys.stderr)
    except Exception:
        print("KMJ_POSTGRES_MAIL_RUNTIME=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
