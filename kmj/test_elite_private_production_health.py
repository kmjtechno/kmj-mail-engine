"""Synthetic health readback regression tests. No real host is inspected."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("private_health",Path(__file__).with_name(
    "elite-private-production-health.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def service(pid,active="active",sub="running",file_state="static"):
    return {"LoadState":"loaded","ActiveState":active,"SubState":sub,
            "MainPID":str(pid),"UnitFileState":file_state}

def states():
    return {m.CANDIDATE:service(123),m.PG:service(456),m.STAGING:service(789),
            m.DKIM:service(222),m.POSTFIX:service(0,sub="exited"),
            m.RECOVERY:service(0,"inactive","dead")}

def sockets():
    return tuple(("127.0.0.1",p,frozenset({123})) for p in sorted(m.PRIVATE_PORTS))+(
        ("127.0.0.1",m.PGPORT,frozenset({456})),
        ("0.0.0.0",25,frozenset({321})),
        ("::",443,frozenset({999})))

class HealthTests(unittest.TestCase):
    def test_units_and_exact_candidate_listeners(self):
        self.assertEqual(m.check_units(states()),(123,456))
        self.assertEqual(m.check_listeners(sockets(),123,456),[25])

    def test_real_ss_shape_and_ipv6(self):
        raw='LISTEN 0 1024 127.0.0.1:3527 0.0.0.0:* users:(("mail",pid=123,fd=12))\n'
        raw+='LISTEN 0 128 [::]:993 [::]:* users:(("proxy",pid=44,fd=8))\n'
        self.assertEqual(m.parse_listeners(raw),
            (("127.0.0.1",3527,frozenset({123})),("::",993,frozenset({44}))))
        for bad in ("garbage","LISTEN 0 128 *:bad *:*","LISTEN 0 128 *:65536 *:*"):
            with self.assertRaises(m.Refused):m.parse_listeners(bad)

    def test_unit_shape_rejects_missing_duplicate_or_unknown_fields(self):
        d=states()[m.CANDIDATE]
        raw="\n".join(f"{k}={v}" for k,v in d.items())
        self.assertEqual(m.parse_unit(raw),d)
        for bad in (raw+"\nMainPID=2",raw.replace("MainPID=123","MainPID=abc"),
                    raw+"\nEnvironment=redacted",raw.replace("SubState=running\n","")):
            with self.assertRaises(m.Refused):m.parse_unit(bad)

    def test_recovery_and_incumbent_boundaries(self):
        for name,replacement in ((m.RECOVERY,service(555)),(m.STAGING,service(0,"inactive","dead")),
               (m.PG,service(0,"inactive","dead")),(m.DKIM,service(0,"inactive","dead")),
               (m.POSTFIX,service(0,"inactive","dead"))):
            d=states();d[name]=replacement
            with self.assertRaises(m.Refused):m.check_units(d)

    def test_listener_scope_rejects_wrong_pid_wildcard_duplicate_and_missing(self):
        original=sockets()
        cases=[
            (("0.0.0.0",original[0][1],frozenset({123})),)+original[1:],
            (("127.0.0.1",original[0][1],frozenset({999})),)+original[1:],
            (("127.0.0.1",original[0][1],frozenset()),)+original[1:],
            original+((original[0][0],original[0][1],frozenset({123})),),
            original[1:],
            original+(("127.0.0.1",12345,frozenset({123})),),
            original+(("0.0.0.0",m.PGPORT,frozenset({456})),),
            tuple(row for row in original if row[1]!=m.PGPORT),
        ]
        for rows in cases:
            with self.subTest(rows=rows):
                with self.assertRaises(m.Refused):m.check_listeners(rows,123,456)

    def test_snapshot_does_not_claim_protocol_or_restart_proof(self):
        with patch.object(m,"unit",side_effect=lambda n:states()[n]), \
             patch.object(m,"process_fingerprint",return_value=b"100"), \
             patch.object(m,"process_start",side_effect=lambda pid:b"100" if pid==123 else b"200"), \
             patch.object(m,"listeners",return_value=sockets()):
            report=m.collect()
        self.assertEqual(report["candidate_pid"],123)
        self.assertEqual(report["status"],"PRIVATE_PROCESS_LISTENERS_VERIFIED")
        for field in ("protocol_acceptance_retested","database_restore_verified",
                      "public_delivery_verified","durable_restart_verified","production_ready"):
            self.assertIs(report[field],False)

    def test_snapshot_detects_pid_reuse(self):
        with patch.object(m,"unit",side_effect=lambda n:states()[n]), \
             patch.object(m,"process_fingerprint",return_value=b"100"), \
             patch.object(m,"process_start",side_effect=[b"200",b"101"]), \
             patch.object(m,"listeners",return_value=sockets()):
            with self.assertRaisesRegex(m.Refused,"HEALTH_UNIT_CHANGED"):m.collect()

    def test_no_unknown_service_query(self):
        with patch.object(m,"run_readonly") as cmd:
            with self.assertRaisesRegex(m.Refused,"HEALTH_UNIT_SCOPE"):m.unit("unrelated.service")
            cmd.assert_not_called()

if __name__=="__main__":unittest.main()
