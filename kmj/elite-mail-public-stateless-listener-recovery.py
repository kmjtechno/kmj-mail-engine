#!/usr/bin/python3
"""Native stateless listener recovery transaction, not a host executor.

The pinned native registry omits state/oldState/newState. Never fabricate
tokens or use the historical CAS transport. A future signed Elite driver
must supply an independently qualified exclusive writer lease and narrow
stateless transport; no production invocation is provided by this module.
Durable intent precedes every write; uncertain results require operator
reconciliation, never replay or inferred ownership.
"""
import copy
import hashlib
import json
import re

SOURCE = "052c22c7e25eb66057a0c99593dc7804e4aadf2a"
PROPS = ("id", "name", "protocol", "bind", "useTls", "implicitTls",
         "socketReusePort", "maxConnections", "overrideProxyTrustedNetworks")
HEX = re.compile(r"[a-f0-9]{64}")
ID = re.compile(r"[A-Za-z0-9_-]{1,255}")
class Refused(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def digest(value):
    return hashlib.sha256((json.dumps(value, sort_keys=True, separators=(",", ":"),
                                      allow_nan=False) + "\n").encode()).hexdigest()

def same(a, b):
    return type(a) is type(b) and (
        set(a) == set(b) and all(same(a[k], v) for k, v in b.items())
        if type(b) is dict else a == b)

def private_specs():
    return {"kmj-prod-" + name: {"name": "kmj-prod-" + name, "protocol": name,
        "bind": {"127.0.0.1:" + str(port): True}, "useTls": True,
        "implicitTls": name != "smtp", "socketReusePort": False,
        "maxConnections": 32}
        for name, port in (("smtp", 3527), ("imap", 3993), ("http", 38443))}

def proxy_specs():
    result = {}
    for label, protocol, port, implicit in (
            ("smtp25", "smtp", 3528, False), ("submission465", "smtp", 3529, True),
            ("submission587", "smtp", 3530, False), ("imaps993", "imap", 3994, True)):
        name = "kmj-public-proxy-" + label
        result[name] = {"name": name, "protocol": protocol,
            "bind": {"127.0.0.1:" + str(port): True}, "useTls": True,
            "implicitTls": implicit, "socketReusePort": False, "maxConnections": 32,
            "overrideProxyTrustedNetworks": {"127.0.0.1": True}}
    return result

def guard_ok(guard):
    # Host driver must independently establish actual exclusive writer
    # ownership, exact signed runtime, incumbent and UID fence. A true
    # callback in a unit test is not physical lease evidence.
    need(callable(guard) and guard() is True, "STATELESS_LISTENER_LEASE")

def journal_ok(journal, guard, row):
    guard_ok(guard)
    need(callable(journal) and journal(copy.deepcopy(row)) is True,
         "STATELESS_LISTENER_JOURNAL")
    guard_ok(guard)

def ident(value):
    need(type(value) is str and ID.fullmatch(value), "STATELESS_LISTENER_ID")
    return value

def exchange(call, guard, op, args):
    guard_ok(guard)
    need(callable(call), "STATELESS_LISTENER_TRANSPORT")
    try:
        reply = call("NetworkListener", op, copy.deepcopy(args))
    except Exception:
        raise Refused("STATELESS_LISTENER_WRITE_UNCERTAIN" if op == "set"
                      else "STATELESS_LISTENER_READ_REFUSED") from None
    guard_ok(guard)
    need(type(reply) is dict and not {"state", "oldState", "newState"} & set(reply)
         and not any(reply.get(k) for k in ("notCreated", "notUpdated", "notDestroyed", "notFound")),
         "STATELESS_LISTENER_RESPONSE_REFUSED")
    return reply

def observe(call, guard):
    reply = exchange(call, guard, "get", {"properties": list(PROPS)})
    need(set(reply) <= {"accountId", "list", "notFound"} and reply.get("notFound") == []
         and type(reply.get("list")) is list and 3 <= len(reply["list"]) <= 7,
         "STATELESS_LISTENER_LIST")
    baseline, proxy = private_specs(), proxy_specs()
    rows, names = {}, set()
    for row in reply["list"]:
        need(type(row) is dict and set(row) == set(PROPS),
             "STATELESS_LISTENER_FIELDS")
        rid, name = ident(row["id"]), ident(row["name"])
        need(rid not in rows and name not in names and name in baseline | proxy,
             "STATELESS_LISTENER_SCOPE")
        wanted = (baseline | proxy)[name]
        need(all(same(row[k], v) for k, v in wanted.items()),
             "STATELESS_LISTENER_DRIFT")
        if name in baseline:
            need(row["overrideProxyTrustedNetworks"] is None
                 or same(row["overrideProxyTrustedNetworks"], {}),
                 "STATELESS_LISTENER_PRIVATE_PROXY")
        rows[rid] = copy.deepcopy(row)
        names.add(name)
    need(set(baseline) <= names, "STATELESS_LISTENER_PRIVATE_MISSING")
    return rows

def stable(call, guard):
    rows = observe(call, guard)
    need(same(rows, observe(call, guard)), "STATELESS_LISTENER_UNSTABLE")
    return rows

def apply(call, guard, journal, *, expected_baseline_sha256):
    need(type(expected_baseline_sha256) is str and HEX.fullmatch(expected_baseline_sha256),
         "STATELESS_LISTENER_BASELINE_PIN")
    before = stable(call, guard)
    need(len(before) == 3 and digest(before) == expected_baseline_sha256,
         "STATELESS_LISTENER_BASELINE_DRIFT")
    current, owned = copy.deepcopy(before), {}
    for name, spec in proxy_specs().items():
        journal_ok(journal, guard, {"schema": "KMJ_STATELESS_LISTENER_CREATE_INTENT_V1",
            "source_sha": SOURCE, "name": name, "before_sha256": digest(current),
            "requested": copy.deepcopy(spec), "public_cutover": False})
        need(same(stable(call, guard), current), "STATELESS_LISTENER_PREWRITE_DRIFT")
        # Exactly one create per request. No ifInState, no invented digest
        # token, and no blind retry on missing or ambiguous response.
        reply = exchange(call, guard, "set", {"create": {name: spec}})
        created = reply.get("created")
        need(set(reply) <= {"accountId", "created", "notCreated"}
             and type(created) is dict and set(created) == {name}
             and type(created[name]) is dict and set(created[name]) == {"id"},
             "STATELESS_LISTENER_CREATE_UNCERTAIN")
        rid = ident(created[name]["id"])
        need(rid not in current, "STATELESS_LISTENER_OWNERSHIP")
        journal_ok(journal, guard, {"schema": "KMJ_STATELESS_LISTENER_OWNED_V1",
            "source_sha": SOURCE, "name": name, "id": rid,
            "before_sha256": digest(current), "public_cutover": False})
        current[rid] = {"id": rid, **copy.deepcopy(spec)}
        owned[name] = rid
        need(same(stable(call, guard), current), "STATELESS_LISTENER_POSTWRITE_DRIFT")
    receipt = {"schema": "KMJ_STATELESS_LISTENER_COMPLETE_V1", "source_sha": SOURCE,
        "before": before, "after": current, "owned": owned,
        "registry_cas_supported": False, "public_cutover": False, "production_ready": False}
    journal_ok(journal, guard, receipt)
    return receipt

def rollback(call, guard, journal, record, *, expected_record_sha256):
    need(type(expected_record_sha256) is str and HEX.fullmatch(expected_record_sha256)
         and type(record) is dict and set(record) == {"schema", "source_sha", "before",
             "after", "owned", "registry_cas_supported", "public_cutover", "production_ready"}
         and record["schema"] == "KMJ_STATELESS_LISTENER_COMPLETE_V1"
         and record["source_sha"] == SOURCE and digest(record) == expected_record_sha256
         and all(record[k] is False for k in ("registry_cas_supported", "public_cutover", "production_ready")),
         "STATELESS_LISTENER_ROLLBACK_RECORD")
    before, after, owned = record["before"], record["after"], record["owned"]
    need(type(before) is dict and len(before) == 3 and type(after) is dict
         and type(owned) is dict and set(owned) == set(proxy_specs())
         and len({ident(v) for v in owned.values()}) == 4
         and not set(before) & set(owned.values()), "STATELESS_LISTENER_ROLLBACK_OWNERSHIP")
    expected = copy.deepcopy(before)
    for name, rid in owned.items():
        expected[rid] = {"id": rid, **proxy_specs()[name]}
    need(same(expected, after) and same(stable(call, guard), after),
         "STATELESS_LISTENER_ROLLBACK_DRIFT")
    current = copy.deepcopy(after)
    for name in reversed(tuple(proxy_specs())):
        rid = owned[name]
        journal_ok(journal, guard, {"schema": "KMJ_STATELESS_LISTENER_DESTROY_INTENT_V1",
            "source_sha": SOURCE, "name": name, "id": rid,
            "before_sha256": digest(current), "public_cutover": False})
        need(same(stable(call, guard), current), "STATELESS_LISTENER_ROLLBACK_PREWRITE")
        reply = exchange(call, guard, "set", {"destroy": [rid]})
        need(set(reply) <= {"accountId", "destroyed", "notDestroyed"}
             and same(reply.get("destroyed"), [rid]), "STATELESS_LISTENER_DESTROY_UNCERTAIN")
        del current[rid]
        need(same(stable(call, guard), current), "STATELESS_LISTENER_ROLLBACK_READBACK")
    need(same(current, before), "STATELESS_LISTENER_ROLLBACK_BASELINE")
    result = {"schema": "KMJ_STATELESS_LISTENER_ROLLBACK_COMPLETE_V1",
        "record_sha256": expected_record_sha256, "registry_readback_restored": True,
        "native_restart_verified": False, "public_cutover": False, "production_ready": False}
    journal_ok(journal, guard, result)
    return result
