"""Offline physical-writer preflight checks; no actual database/firewall access."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("preflight",Path(__file__).with_name("elite-mail-public-writer-preflight.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def fixture():
    return dict(database="postgres",role="postgres",socket=True,read_only="on",
                port=str(m.DB_PORT),data_directory=m.PGDATA,hba_file=str(m.HBA),
                listen_addresses="127.0.0.1",loaded_at=1000,hba_errors=0,
                role_ok=True,prepared=0,sessions=[
                    dict(pid=401,role=m.ROLE,address="127.0.0.1",port=41001,type="client backend"),
                    dict(pid=402,role=m.ROLE,address="127.0.0.1",port=41002,type="client backend")])

def encode(d):
    return json.dumps(d).encode()

def sockets():
    return [("127.0.0.1:41001","127.0.0.1:55433",frozenset((201,))),
            ("127.0.0.1:55433","127.0.0.1:41001",frozenset((401,))),
            ("127.0.0.1:41002","127.0.0.1:55433",frozenset((201,))),
            ("127.0.0.1:55433","127.0.0.1:41002",frozenset((402,)))]

class PreflightTests(unittest.TestCase):
    def test_fixed_readonly_sql_no_mail_data(self):
        self.assertTrue(m.SQL.startswith("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"))
        self.assertTrue(m.SQL.endswith("ROLLBACK;\n"))
        self.assertIn("pg_prepared_xacts",m.SQL)
        self.assertIn("pg_stat_activity",m.SQL)
        self.assertIn("pg_hba_file_rules",m.SQL)
        for word in ("INSERT ","UPDATE ","DELETE ","ALTER ","TRUNCATE ","rolpassword","query,","application_name"):
            self.assertNotIn(word,m.SQL)

    def test_database_identity_and_unique_ports(self):
        self.assertEqual(m.database(encode(fixture()),999),{401:41001,402:41002})
        for changes in (dict(port="5432"),dict(data_directory="/wrong"),dict(read_only="off"),
                        dict(socket=False),dict(database=m.DATABASE),dict(role=m.ROLE),
                        dict(listen_addresses="*"),dict(hba_file="/wrong"),dict(loaded_at=998),
                        dict(hba_errors=1),dict(role_ok=False),dict(prepared=1),dict(prepared=False),
                        dict(sessions=[])):
            with self.subTest(changes=changes),self.assertRaises(m.Refused):
                m.database(encode(dict(fixture(),**changes)),999)

    def test_foreign_database_sessions_refused(self):
        for changes in (dict(role="postgres"),dict(address=None),dict(address="::1"),
                        dict(type="autovacuum worker"),dict(port=55433),dict(pid=True),
                        dict(pid=402),dict(port=41002)):
            d=fixture();d["sessions"][0].update(changes)
            with self.subTest(changes=changes),self.assertRaises(m.Refused):
                m.database(encode(d),999)
        d=fixture();d["sessions"]*=3
        with self.assertRaises(m.Refused):
            m.database(encode(d),999)

    def test_socket_parser_requires_exact_pid_evidence(self):
        raw=b'0 0 127.0.0.1:41001 127.0.0.1:55433 users:(("kmj",pid=201,fd=7))\n'
        self.assertEqual(m.socket_rows(raw),sockets()[:1])
        for bad in (b"0 0 127.0.0.1:41001 127.0.0.1:55433",
                    b"unexpected",b"0 0 127.0.0.1:41001 users:((pid=201))",
                    raw.replace(b"pid=201",b"pid=0")):
            with self.assertRaises(m.Refused):
                m.socket_rows(bad)

    def test_two_way_database_peer_correlation(self):
        rows=sockets()
        self.assertEqual(m.correlate(rows,{401:41001,402:41002},201,202),0)
        writer=[("127.0.0.1:42001","127.0.0.1:38444",frozenset((202,))),
                ("127.0.0.1:38444","127.0.0.1:42001",frozenset((201,)))]
        self.assertEqual(m.correlate(rows+writer,{401:41001,402:41002},201,202),1)
        for bad in (rows[:-1],rows+rows[:1],rows+[writer[0]],
                    rows+[("127.0.0.1:42001","127.0.0.1:38444",frozenset((999,)))],
                    rows+[("127.0.0.1:42001","127.0.0.1:55433",frozenset((999,)))],
                    [("127.0.0.1:41001","127.0.0.1:55433",frozenset((201,999)))]+rows[1:],
                    [("[::1]:41001","127.0.0.1:55433",frozenset((201,)))]+rows[1:],
                    rows+writer+[("127.0.0.1:42002","127.0.0.1:38444",frozenset((202,))),
                                  ("127.0.0.1:38444","127.0.0.1:42002",frozenset((201,)))]):
            with self.subTest(rows=len(bad)),self.assertRaises(m.Refused):
                m.correlate(bad,{401:41001,402:41002},201,202)

    def test_fence_plan_fixed_targets_only_no_install(self):
        with patch.object(m,"run") as run:
            plan=m.fence_plan(1234).decode()
            run.assert_not_called()
        self.assertEqual(plan.count("socket cgroupv2 level 2"),3)
        self.assertIn(f'tcp dport 55433 meta skuid 1234 socket cgroupv2 level 2 "system.slice/{m.RECOVERY}" accept',plan)
        writer=f'tcp dport 38444 meta skuid 0 socket cgroupv2 level 2 "system.slice/{m.WRITER}" '
        self.assertIn(writer+f"ct direction original ct state new ct mark 0x00000000 ct mark set {m.WRITER_CONNTRACK_MARK} accept",plan)
        self.assertIn(writer+f"ct direction original ct mark {m.WRITER_CONNTRACK_MARK} accept",plan)
        self.assertEqual(plan.count("ct mark set"),1)
        self.assertIn("fib daddr type local tcp dport { 38444, 55433 } drop",plan)
        self.assertIn('iifname != "lo" tcp dport { 38444, 55433 } drop',plan)
        self.assertNotIn("flush",plan)
        self.assertNotIn("delete",plan)
        for uid in (True,0,-1,65534,2**32-1,"1234"):
            with self.assertRaises(m.Refused):
                m.fence_plan(uid)

    def test_root_host_scope_refused_before_commands(self):
        with patch.object(m.os,"getuid",return_value=0),patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m.socket,"gethostname",return_value="not-elite"),patch.object(m,"run") as run:
            with self.assertRaisesRegex(m.Refused,"ELITE_ROOT"):
                m.capture()
            run.assert_not_called()

    def test_command_timeout_or_nonzero_fail_closed(self):
        with patch.object(m.subprocess,"run",side_effect=subprocess.TimeoutExpired("fixed",12)):
            with self.assertRaises(m.Refused):
                m.run(["fixed"])
        with patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess(["fixed"],1,b"secret")):
            with self.assertRaisesRegex(m.Refused,"^WRITER_PREFLIGHT_COMMAND$"):
                m.run(["fixed"])

    def test_duplicate_json_rejected(self):
        with self.assertRaises(m.Refused):
            m.strict(b'{"role":"postgres","role":"other"}')


class MaintenanceFenceTests(unittest.TestCase):
    def test_readback_exact_rules_and_no_extra_permission(self):
        good=m.expected_fence_readback(1234)
        self.assertTrue(m.verify_fence_readback(good,1234))
        self.assertIn(b"fib daddr type 2 tcp",good)
        with self.assertRaises(m.Refused):
            m.verify_fence_readback(good.replace(b"fib daddr type 2 tcp",b"fib daddr type 1 tcp"),1234)
        self.assertTrue(m.verify_fence_readback(good.replace(b"\n",b"\n\t"),1234))
        for bad in (good.replace(b"priority -155",b"priority -150"),
                    good.replace(b"ct mark 0x00000000",b"ct mark 0x00000001"),
                    good.replace(m.WRITER_CONNTRACK_MARK.encode(),b"0x4b4d4a02"),
                    good.replace(b"meta skuid 1234",b"meta skuid 0"),
                    good.replace(b'socket cgroupv2 level 2 "system.slice/'+m.RECOVERY.encode()+b'"',b''),
                    good.replace(b"55433 } drop",b"55433 } accept"),
                    good.replace(b"chain output {",b"chain output {\naccept"),
                    good.replace(b'ip saddr 127.0.0.1 ',b'')):
            with self.subTest(raw=bad[:40]),self.assertRaises(m.Refused):
                m.verify_fence_readback(bad,1234)
        with self.assertRaises(m.Refused):
            m.verify_fence_readback(good,1235)

    def test_readback_refuses_reordered_and_foreign_objects(self):
        raw=m.expected_fence_readback(1234)
        lines=raw.splitlines()
        lines[3],lines[4]=lines[4],lines[3]
        for changed in (b"\n".join(lines),raw+b"\ntable inet other {}\n",
                        raw.replace(b"chain input",b"chain forward")):
            with self.assertRaises(m.Refused):
                m.verify_fence_readback(changed,1234)

    def observe(self, stack, *, readbacks=None, recovery_pins=None):
        from types import SimpleNamespace
        uid=1234
        raw=m.expected_fence_readback(uid)
        stack.enter_context(patch.object(m.os,"getuid",return_value=0))
        stack.enter_context(patch.object(m.os,"geteuid",return_value=0))
        stack.enter_context(patch.object(m.socket,"gethostname",return_value="KMJ-elite"))
        stack.enter_context(patch.object(m.pwd,"getpwnam",return_value=SimpleNamespace(pw_uid=uid)))
        values=recovery_pins or [(1,21)]*3
        def cgroup(unit):
            return values.pop(0) if unit==m.RECOVERY else (1,22)
        stack.enter_context(patch.object(m,"cgroup_pin",side_effect=cgroup))
        stack.enter_context(patch.object(m,"identity",return_value=(123,456,1,22)))
        run=stack.enter_context(patch.object(m,"run",side_effect=readbacks or [raw,raw]))
        args=dict(expected_plan_sha256=m.sha(m.fence_plan(uid)),
                  expected_recovery_cgroup=(1,21),expected_writer_cgroup=(1,22))
        return args,run

    def test_fixed_readonly_observation_never_grants_authority(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            args,run=self.observe(stack)
            r=m.observe_maintenance_fence(**args)
            self.assertTrue(r["exact_maintenance_table_observed"])
            self.assertTrue(r["cgroup_pins_matched"])
            for key in ("negative_probes_verified","physical_writer_exclusion_verified",
                        "signed_live_authority_verified","registry_write_authorized",
                        "host_mutation","public_cutover","production_ready"):
                self.assertIs(r[key],False)
            self.assertEqual(run.call_count,2)
            for call in run.call_args_list:
                self.assertEqual(call.args[0],["/usr/sbin/nft","-n","-y","list","table","inet",
                                              m.MAINTENANCE_TABLE])

    def test_cgroup_inode_and_table_drift_refused(self):
        from contextlib import ExitStack
        with ExitStack() as stack:
            args,run=self.observe(stack,recovery_pins=[(1,21),(1,99)])
            with self.assertRaisesRegex(m.Refused,"FENCE_PIN_DRIFT"):
                m.observe_maintenance_fence(**args)
        with ExitStack() as stack:
            raw=m.expected_fence_readback(1234)
            args,run=self.observe(stack,readbacks=[raw,raw+b"\n"])
            with self.assertRaisesRegex(m.Refused,"FENCE_READBACK_DRIFT"):
                m.observe_maintenance_fence(**args)
        with ExitStack() as stack:
            args,run=self.observe(stack)
            args["expected_plan_sha256"]="b"*64
            with self.assertRaisesRegex(m.Refused,"FENCE_PIN_DRIFT"):
                m.observe_maintenance_fence(**args)
            run.assert_not_called()

    def historical_policy(self):
        # Actual original source generator, not a weaker hand-built stand-in.
        spec=importlib.util.spec_from_file_location("egress",Path(__file__).with_name(
             "elite-mail-public-egress-fence.py"))
        old=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(old)
        return old.rules(1234,old.normalized_networks(old.SPECIAL))

    def test_historical_egress_conflict_not_approved(self):
        old=self.historical_policy()
        r=m.egress_compatibility(old,m.sha(old),1234)
        self.assertEqual(r["state"],"RECOVERY_REPLY_BLOCKED_BY_HISTORICAL_EGRESS_POLICY")
        self.assertTrue(r["new_owner_signed_policy_required"])
        self.assertTrue(r["exclusive_conntrack_mark_reservation_required"])
        self.assertFalse(r["live_policy_verified"])
        self.assertFalse(r["registry_write_authorized"])
        plan=m.recovery_egress_reply_plan(1234)
        self.assertIn(b"tcp sport 38444 meta skuid 1234",plan)
        self.assertIn(b'ip saddr 127.0.0.1 ip daddr 127.0.0.1',plan)
        self.assertIn(("ct mark "+m.WRITER_CONNTRACK_MARK+" ct direction reply ct state established accept").encode(),plan)
        self.assertNotIn(b"ct mark set",plan)
        self.assertEqual(r["candidate_reply_rule_sha256"],m.sha(plan))

    def test_egress_pin_or_unreviewed_rule_refused(self):
        old=self.historical_policy()
        with self.assertRaises(m.Refused):
            m.egress_compatibility(old,"d"*64,1234)
        for bad in (old.replace(b"tcp dport 25 accept",b"tcp dport 26 accept"),
                    old.replace(b"ct direction reply",b"ct direction original"),
                    old.replace(b"3993, 3994, 38443",b"3993, 3994, 38444")):
            with self.assertRaises(m.Refused):
                m.egress_compatibility(bad,m.sha(bad),1234)
