#!/usr/bin/env python3
"""Restore delivered synthetic mail, attachment bytes and flags to a new PostgreSQL DB."""
import argparse
import email
from email.message import EmailMessage
from email.policy import SMTP
import hashlib
import imaplib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import ssl
import sys
import time

from isolated_network import require_isolated_network

spec = importlib.util.spec_from_file_location("mail_fixture", Path(__file__).with_name("postgres-mail-smoke.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
native, imap, jmap = fixture.native, fixture.imap, fixture.jmap
need = native.need
USERS = (imap.PRIMARY, imap.SECONDARY)
FLAGS = {b"\\Seen", b"\\Flagged"}


def message(recipient):
    nonce = secrets.token_hex(16)
    marker = "KMJ restore " + nonce
    msg_id = "<" + nonce + "@example.test>"
    attachment = secrets.token_bytes(4096)
    msg = EmailMessage(policy=SMTP)
    msg["From"], msg["To"], msg["Subject"], msg["Message-ID"] = imap.SENDER, recipient, marker, msg_id
    msg.set_content(marker)
    msg.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="witness.bin")
    return msg.as_bytes(), {"subject": marker, "message_id": msg_id,
                            "attachment_sha256": hashlib.sha256(attachment).hexdigest()}


def inspect_message(raw, expected, recipient):
    need(isinstance(raw, bytes) and 0 < len(raw) <= 65536, "RESTORE_MESSAGE_SIZE")
    msg = email.message_from_bytes(raw, policy=SMTP)
    need(msg["Message-ID"] == expected["message_id"] and msg["Subject"] == expected["subject"]
         and msg["To"] == recipient and msg["From"] == imap.SENDER, "RESTORE_MESSAGE_IDENTITY")
    body = msg.get_body(preferencelist=("plain",))
    need(body is not None and body.get_content().strip() == expected["subject"], "RESTORE_BODY")
    attachments = list(msg.iter_attachments())
    need(len(attachments) == 1 and attachments[0].get_filename() == "witness.bin"
         and attachments[0].get_content_type() == "application/octet-stream", "RESTORE_ATTACHMENT_METADATA")
    payload = attachments[0].get_payload(decode=True)
    need(isinstance(payload, bytes) and len(payload) == 4096
         and hashlib.sha256(payload).hexdigest() == expected["attachment_sha256"], "RESTORE_ATTACHMENT_BYTES")
    return hashlib.sha256(raw).hexdigest()


def client_for(common, imap_port, user, ctx):
    password = common["alpha_password"] if user == USERS[0] else common["beta_password"]
    return imaplib.IMAP4_SSL("127.0.0.1", imap_port, ssl_context=ctx, timeout=10), password


def inspect_mailboxes(common, imap_port, expected, *, mark=False):
    ctx = ssl.create_default_context(cafile=common["ca_file"])
    receipts = {}
    for user, other in (USERS, USERS[::-1]):
        client, password = client_for(common, imap_port, user, ctx)
        with client:
            need(client.login(user, password)[0] == "OK", "RESTORE_LOGIN")
            need(client.select("INBOX", readonly=not mark)[0] == "OK", "RESTORE_INBOX")
            deadline = time.monotonic() + (30 if mark else 150)
            while True:
                uids = imap.locate(client, expected[user]["message_id"])
                if uids or time.monotonic() >= deadline:
                    break
                time.sleep(1)
            if not uids:
                status, data = client.uid("SEARCH", None, "ALL")
                if status == "OK" and isinstance(data, list) and len(data) == 1 and isinstance(data[0], bytes):
                    raise native.SmokeError("RESTORE_INBOX_NONEMPTY_INDEX_TIMEOUT" if data[0].strip()
                                            else "RESTORE_INBOX_EMPTY")
                raise native.SmokeError("RESTORE_MESSAGE_INDEX_TIMEOUT")
            need(len(uids) == 1, "RESTORE_DUPLICATE_MESSAGE")
            need(imap.locate(client, expected[other]["message_id"]) == [],
                 "RESTORE_CROSS_ACCOUNT_MESSAGE")
            uid = uids[0]
            if mark:
                need(client.uid("STORE", uid, "+FLAGS.SILENT", "(\\Seen \\Flagged)")[0] == "OK",
                     "SOURCE_FLAG_STORE")
            status, data = client.uid("FETCH", uid, "(FLAGS BODY.PEEK[])")
            need(status == "OK" and isinstance(data, list), "RESTORE_FETCH")
            rows = [p for p in data if isinstance(p, tuple) and len(p) == 2
                    and isinstance(p[0], bytes) and isinstance(p[1], bytes)]
            need(len(rows) == 1, "RESTORE_FETCH_SHAPE")
            flags = imaplib.ParseFlags(rows[0][0])
            # Some servers send FLAGS after the literal in the closing response.
            if not flags:
                flags = imaplib.ParseFlags(b" ".join(p for p in data if isinstance(p, bytes)))
            need(FLAGS.issubset(set(flags)), "RESTORE_FLAGS")
            raw_sha = inspect_message(rows[0][1], expected[user], user)
            receipts[user] = {"raw_sha256": raw_sha, "flags": sorted(f.decode("ascii") for f in flags if f != b"\\Recent")}
    return receipts


def capture(common, imap_port, fd):
    require_isolated_network(host_netns_fd=fd)
    expected = {}
    ctx = ssl.create_default_context(cafile=common["ca_file"])
    with smtplib.SMTP("127.0.0.1", common["smtp_port"], timeout=10) as smtp:
        need(smtp.ehlo()[0] == 250 and smtp.starttls(context=ctx)[0] == 220
             and smtp.ehlo()[0] == 250, "RESTORE_SMTP_TLS")
        for user in USERS:
            raw, expected[user] = message(user)
            need(not smtp.sendmail(imap.SENDER, [user], raw), "RESTORE_SOURCE_DELIVERY")
    before = inspect_mailboxes(common, imap_port, expected, mark=True)
    print("KMJ_MAILBOX_SOURCE_ATTACHMENT_FLAGS=PASS", flush=True)
    return expected, before


def archive_parity(before, after):
    need(before["schema_version"] == after["schema_version"], "MAIL_RESTORE_SCHEMA")
    # These families contain stored mail properties, blobs/links, and registry.
    for space in ("c", "k", "p", "t", "s", "b", "g"):
        count = before["record_counts"][space]
        need(count > 0 and count == after["record_counts"][space]
             and before["record_sha256"][space] == after["record_sha256"][space],
             "MAIL_RESTORE_SUBSPACE_" + space)


def verify_jmap(common, jmap_port, expected):
    ctx = ssl.create_default_context(cafile=common["ca_file"])
    clients, accounts, messages = {}, {}, {}
    for user in USERS:
        password = common["alpha_password"] if user == USERS[0] else common["beta_password"]
        def client(method, path, payload=None, user=user, password=password):
            return jmap.request(ctx, jmap_port, user, password, method, path, payload)
        clients[user] = client
        accounts[user] = jmap.account(client("GET", "/jmap/session"))
    need(accounts[USERS[0]] != accounts[USERS[1]], "RESTORED_JMAP_ACCOUNT_ISOLATION")
    for user, other in (USERS, USERS[::-1]):
        item = expected[user]
        messages[user] = jmap.own_message(clients[user], accounts[user], item["subject"],
                                         user, item["message_id"][1:-1])
        need(jmap.get_ids(clients[user], accounts[user], expected[other]["subject"]) == [],
             "RESTORED_JMAP_OTHER_ABSENCE")
    for user, other in (USERS, USERS[::-1]):
        jmap.deny_cross_account(clients[user], accounts[other], messages[other])


def rehearse(binary, cfg, root, env, normal, pg_port, target_password,
             common, imap_port, jmap_port, fd, captured, *, source_password=None):
    require_isolated_network(host_netns_fd=fd)
    expected, before_messages = captured
    archive, reexport = root / "mail-export", root / "mail-reexport"
    archive.mkdir(mode=0o700)
    reexport.mkdir(mode=0o700)
    native.cli(binary, cfg, root, env, "--export", archive, "MAIL_EXPORT")
    before = native.witness.inspect_export(archive)
    target = native.config(root, "target", pg_port, target_password)
    native.cli(binary, target, root, env, "--import", archive, "MAIL_IMPORT")
    native.cli(binary, target, root, env, "--export", reexport, "MAIL_REEXPORT")
    after = native.witness.inspect_export(reexport)
    archive_parity(before, after)
    print("KMJ_MAILBOX_NATIVE_ARCHIVE_PARITY=PASS", flush=True)
    # Native archive intentionally excludes search subspaces. Queue the
    # supported rebuild in recovery mode, then start normal task workers.
    # This occurs after archive parity, so the maintenance task cannot alter
    # the immutable comparison of source vs. imported archive.
    require_isolated_network(host_netns_fd=fd)
    with fixture.server(binary, target, root, env, "RESTORE_REINDEX_SCHEDULE",
                        int(env["STALWART_RECOVERY_MODE_PORT"])):
        recovery = fixture.RecoveryClient(int(env["STALWART_RECOVERY_MODE_PORT"]),
            env["STALWART_RECOVERY_ADMIN"].split(":", 1)[1], fd)
        tasks = fixture.provision.restore_reindex(common["account_ids"])
        result = recovery.call("Task", "set", {"create": tasks})
        task_ids = fixture.provision.created_ids(result, ("alpha", "beta"))
        observed = recovery.call("Task", "get",
            {"ids": list(task_ids.values()), "properties": ["id", "accountId", "maintenanceType", "status"]})
        rows = observed.get("list")
        need(isinstance(rows, list) and len(rows) == 2, "RESTORE_REINDEX_TASK_READBACK")
        by_id = {row.get("id"): row for row in rows}
        for name, tid in task_ids.items():
            row = by_id.get(tid, {})
            need(row.get("accountId") == tasks[name]["accountId"]
                 and row.get("maintenanceType") == "reindex"
                 and row.get("status", {}).get("@type") == "Pending",
                 "RESTORE_REINDEX_TASK_MISMATCH")
    print("KMJ_RESTORE_REINDEX_SCHEDULED=PASS", flush=True)
    with fixture.server(binary, target, root, normal, "RESTORED_MAIL_RUNTIME", common["smtp_port"]):
        actual = inspect_mailboxes(common, imap_port, expected)
        need(actual == before_messages, "RESTORED_MAILBOX_BYTES_AND_FLAGS")
        verify_jmap(common, jmap_port, expected)
    print("KMJ_RESTORE_SEARCH_REINDEX_VERIFIED=PASS", flush=True)
    print("KMJ_MAILBOX_ATTACHMENT_FLAGS_RESTORE=PASS", flush=True)
    return {"mailbox_restore_verified": True, "mailbox_restore_scope": "TWO_SYNTHETIC_INBOX_MESSAGES",
            "native_mail_archive_parity": "PASS", "restored_search_reindex": "PASS",
            "restored_raw_message_bytes": "PASS",
            "restored_attachment_bytes": "PASS", "restored_imap_flags": "PASS",
            "restored_jmap_account_isolation": "PASS", "postgres_native_dump_restore_verified": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--host-netns-fd", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(json.dumps(fixture.run(args.binary, args.host_netns_fd, restore=sys.modules[__name__]), sort_keys=True))
        return 0
    except native.SmokeError as exc:
        print("KMJ_MAILBOX_RESTORE=FAIL:" + str(exc), file=sys.stderr)
    except Exception:
        print("KMJ_MAILBOX_RESTORE=FAIL:UNCLASSIFIED", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
