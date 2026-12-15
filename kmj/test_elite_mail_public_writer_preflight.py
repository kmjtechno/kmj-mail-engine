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
        self.assertEqual(plan.count("socket cgroupv2 level 2"),2)
        self.assertIn(f'tcp dport 55433 meta skuid 1234 socket cgroupv2 level 2 "system.slice/{m.RECOVERY}" accept',plan)
        self.assertIn(f'tcp dport 38444 meta skuid 0 socket cgroupv2 level 2 "system.slice/{m.WRITER}" accept',plan)
        self.assertIn("fib daddr type local tcp dport { 55433, 38444 } drop",plan)
        self.assertIn('iifname != "lo" tcp dport { 55433, 38444 } drop',plan)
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
