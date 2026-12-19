#!/usr/bin/python3
"""Signed stateless native public prebind handoff (seven loopback ports, no cutover).

Successor to elite-mail-public-native-prebind.py for Stalwart 1.2.0's stateless
registry API (registry_cas_supported=False, GetResponse omits "state"). Preserves
every historical private unit, grant, profile, binary and scanner source untouched.
No public port (25/465/587/993) bind, DNS change, internet egress, or Postfix stop.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sys

BASE = Path("/usr/local/libexec/kmj-mail-engine")
SELF = BASE / "elite-mail-public-stateless-prebind-handoff.py"
DIR = Path("/etc/kmj-mail-engine/public-proxy")
UNIT = "kmj-mail-engine-production-candidate.service"
DROPIN = Path("/etc/systemd/system") / (UNIT + ".d") / "98-kmj-public-prebind.conf"
FENCE = "kmj-mail-public-proxy-fence.service"
CERT = DIR / "kmj-public-fullchain.pem"
KEY = DIR / "kmj-public-privkey.pem"
SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BIND = (3527, 3528, 3529, 3530, 3993, 3994, 38443)
CONNECT = (55433, 7357)
PUBLIC = (25, 465, 587, 993)
SCHEMA_WITNESS_V2 = "KMJ_NATIVE_PREBIND_REGISTRY_WITNESS_V2"
SCHEMA_GRANT_V2 = "KMJ_NATIVE_STATELESS_PREBIND_GRANT_V2"
SCOPE_V2 = "OWNER_SIGNED_NATIVE_STATELESS_LOOPBACK_PREBIND_ONLY"
WINDOW = 900
HEX = re.compile(r"[a-f0-9]{64}")
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,255}")


class Refused(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def strict(raw, bound=65536):
    need(type(raw) is bytes and 0 < len(raw) <= bound, "STATELESS_PREBIND_JSON_BOUND")
    def unique(pairs):
        out = {}
        for k, v in pairs:
            need(k not in out, "STATELESS_PREBIND_DUPLICATE_KEY")
            out[k] = v
        return out
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def stateless_dropin():
    need(not (set(BIND) & set(PUBLIC)), "STATELESS_PREBIND_PUBLIC_PORT_FORBIDDEN")
    return (
        "[Unit]\n"
        f"BindsTo={FENCE}\n"
        f"After={FENCE}\n"
        "[Service]\n"
        "ExecStartPre=\n"
        f"ExecStartPre=+/usr/bin/python3 -I -B {SELF} --authorize-systemd-start\n"
        "ExecStart=\n"
        f"ExecStart=/usr/bin/python3 -I -B {SELF} --prebind-child\n"
        "Restart=no\n"
        "SocketBindAllow=\n"
        + "".join(f"SocketBindAllow=ipv4:tcp:{port}\n" for port in BIND)
        + f"LoadCredential={CERT.name}:{CERT}\n"
        + f"LoadCredential={KEY.name}:{KEY}\n"
    ).encode("ascii")


def stateless_registry_readback(
    call, guard, listener, transport, tls, milter, *,
    expected_milter_id, expected_cert_id, expected_public_leaf
):
    """Read-only stateless final recovery registry collector for signed host driver.

    No get of privateKey/secret; no set/create/destroy. Verifies 7 exact loopback
    listeners, singleton public certificate leaf, exact milter filter, and message
    size limit across two identical back-to-back observations.
    """
    need(callable(call) and callable(guard) and guard() is True, "STATELESS_PREBIND_REGISTRY_LEASE")
    need(type(expected_public_leaf) is str and HEX.fullmatch(expected_public_leaf), "STATELESS_PREBIND_LEAF_PIN")
    need(type(expected_cert_id) is str and ID_RE.fullmatch(expected_cert_id), "STATELESS_PREBIND_CERT_ID")
    need(type(expected_milter_id) is str and ID_RE.fullmatch(expected_milter_id), "STATELESS_PREBIND_MILTER_ID")

    def read(obj, op, args):
        need(
            op == "get"
            and obj in ("NetworkListener", "Certificate", "SystemSettings", "MtaMilter", "MtaStageData")
            and guard() is True,
            "STATELESS_PREBIND_REGISTRY_READ_ONLY",
        )
        props = args.get("properties")
        need(
            type(props) is list and "privateKey" not in props and "secret" not in props,
            "STATELESS_PREBIND_NO_SECRET_EXPORT",
        )
        reply = call(obj, op, args)
        need(guard() is True and type(reply) is dict and "state" not in reply, "STATELESS_PREBIND_STATELESS_REPLY")
        return reply

    def once():
        rows = listener.observe(read, guard)
        expected_names = set(listener.private_specs()) | set(listener.proxy_specs())
        need(
            len(rows) == 7 and {r["name"] for r in rows.values()} == expected_names,
            "STATELESS_PREBIND_REGISTRY_LISTENERS",
        )
        cert_val = transport.observe(read, guard, tls, expected_cert_id)
        cert_ok = (
            cert_val == tls.public_fields()["certificate"]
            or (
                type(cert_val) is dict
                and set(cert_val) == {"@type", "value"}
                and cert_val["@type"] == "Text"
                and tls.leaf(cert_val["value"]) == expected_public_leaf
            )
        )
        need(cert_ok, "STATELESS_PREBIND_REGISTRY_CERT")
        filters = milter.all_filters(read)
        need(
            len(filters) == 1 and milter.exact_filter(filters[0]) == expected_milter_id,
            "STATELESS_PREBIND_REGISTRY_MILTER",
        )
        stage = milter.effective_stage(read)
        need(
            milter.target_size_matches(stage["maxMessageSize"]),
            "STATELESS_PREBIND_REGISTRY_MESSAGE_LIMIT",
        )
        return {
            "listener_rows_sha256": sha(canonical(rows)),
            "certificate_id": expected_cert_id,
            "certificate_leaf_sha256": expected_public_leaf,
            "milter_id": expected_milter_id,
            "milter_row_sha256": sha(canonical(filters[0])),
            "stage_sha256": sha(canonical(stage)),
        }

    observed = once()
    need(once() == observed and guard() is True, "STATELESS_PREBIND_REGISTRY_DRIFT")
    return observed


def verify_v2_registry_witness(raw, grant_doc):
    h = grant_doc["hashes"]
    need(sha(raw) == h["registry_witness_sha256"], "STATELESS_PREBIND_WITNESS_PIN")
    d = strict(raw)
    required = {
        "schema", "source_sha", "verified_at", "public_cutover",
        "registry_cas_supported", "recovery_stopped", "recovery_instance_sha256", "readback",
    }
    need(
        type(d) is dict
        and set(d) == required
        and d["schema"] == SCHEMA_WITNESS_V2
        and d["source_sha"] == SOURCE
        and d["public_cutover"] is False
        and d["registry_cas_supported"] is False
        and d["recovery_stopped"] is True
        and type(d["verified_at"]) is int
        and grant_doc["issued_at"] - 300 <= d["verified_at"] <= grant_doc["issued_at"]
        and type(d["recovery_instance_sha256"]) is str
        and HEX.fullmatch(d["recovery_instance_sha256"]),
        "STATELESS_PREBIND_WITNESS_SCOPE",
    )
    r = d["readback"]
    need(
        type(r) is dict
        and set(r) == {
            "listener_rows_sha256", "certificate_id", "certificate_leaf_sha256",
            "milter_id", "milter_row_sha256", "stage_sha256",
        }
        and all(type(v) is str and ID_RE.fullmatch(v) for v in r.values())
        and all(
            HEX.fullmatch(r[k])
            for k in ("listener_rows_sha256", "certificate_leaf_sha256", "milter_row_sha256", "stage_sha256")
        )
        and r["certificate_leaf_sha256"] == h["leaf_sha256"],
        "STATELESS_PREBIND_WITNESS_FIELDS",
    )
    return d


def main():
    need(
        os.getuid() == os.geteuid() == 0 and socket.gethostname().split(".")[0] == "KMJ-elite",
        "STATELESS_PREBIND_ELITE_ROOT",
    )
    need(False, "STATELESS_PREBIND_SIGNED_EXECUTOR_REQUIRED")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        reason = str(e) if isinstance(e, Refused) else type(e).__name__.upper()
        if not re.fullmatch(r"[A-Z0-9_]{1,128}", reason):
            reason = type(e).__name__.upper()
        print("KMJ_STATELESS_PREBIND_BLOCKED=" + reason, flush=True)
        sys.exit(2)
