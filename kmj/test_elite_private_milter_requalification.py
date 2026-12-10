import importlib.util
import hashlib
import json
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "requal", Path(__file__).with_name("elite-private-milter-requalification.py"))
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class RequalificationTests(unittest.TestCase):
    def test_refuses_nonroot(self):
        with patch.object(m.os, "getuid", return_value=1000):
            with self.assertRaisesRegex(RuntimeError, "REQUAL_ELITE_ROOT"):
                m.main()

    def test_refuses_unconfirmed_operation(self):
        with patch.object(m.os, "getuid", return_value=0), \
             patch.object(m.os, "geteuid", return_value=0), \
             patch.object(m.socket, "gethostname", return_value="KMJ-elite"), \
             patch.object(m.sys, "argv", ["requal", "--apply"]):
            with self.assertRaisesRegex(RuntimeError, "REQUAL_OWNER_SCOPE"):
                m.main()

    def test_long_running_signed_start_marker_is_historical_not_a_lease(self):
        from unittest.mock import Mock
        g=Mock()
        g.WINDOW=3600
        grant="a"*64
        inv="b"*32
        doc={"schema":"KMJ_PRIVATE_MILTER_INVOCATION_V1",
             "guard_sha256":"c"*64,"grant_sha256":grant,
             "issued_at":1000,"expires_at":4600,"invocation":inv,
             "bind_ports":[3527,3993,38443],
             "connect_ports":[55433,7357],"public_cutover":False}
        g.marker.side_effect=lambda own, sha, iv, issued, expires:dict(
            doc,grant_sha256=sha,invocation=iv,issued_at=issued,expires_at=expires)
        p=Mock()
        p.strict.return_value=doc
        # Healthy same-PID process can be requalified after the one-hour
        # start authorization expires, without changing its marker.
        m.verify_start_marker(g,p,b"historical","signed",grant,inv,5000)
        for changes,now in (
            ({"issued_at":6000},6001),
            ({"issued_at":1000,"expires_at":4700},6000),
            ({"grant_sha256":"d"*64},5000),
            ({"public_cutover":True},5000),
        ):
            altered=dict(doc,**changes)
            p.strict.return_value=altered
            with self.subTest(changes=changes):
                with self.assertRaises(RuntimeError):
                    m.verify_start_marker(g,p,b"historical","signed",grant,inv,now)
        p.strict.return_value=doc

    def test_quiescent_grant_binds_all_pins_and_window(self):
        i = Mock()
        i.sha.side_effect = lambda x: hashlib.sha256(x).hexdigest()
        req = m.quiescent_request(i, b"helper", 42, "b"*64, "a"*64, b"old grant",
                                  b"registry", b"history", 1000, 1800)
        self.assertEqual(req["expires_at"], 1800)
        self.assertEqual(m.check_quiescent_grant(json.dumps(req), req, 1100, 1800), req)
        for delta in (
            {"scope": "PUBLIC"}, {"candidate_pid": 43},
            {"candidate_instance_sha256": "c"*64}, {"staging_state_sha256": "c"*64},
            {"helper_sha256": "0"*64}, {"historical_grant_sha256": "0"*64},
            {"expires_at": 1901}, {"issued_at": 1101}, {"issued_at": True},
        ):
            with self.subTest(delta=delta), self.assertRaises(RuntimeError):
                m.check_quiescent_grant(json.dumps(dict(req, **delta)), req, 1100, 1800)
        with self.assertRaisesRegex(RuntimeError, "GRANT_WINDOW"):
            m.check_quiescent_grant(json.dumps(req), req, 1800, 1800)
        with self.assertRaisesRegex(RuntimeError, "DUPLICATE"):
            m.check_quiescent_grant('{"scope":1,"scope":2}', req, 1100, 1800)

    def test_quiescent_stage_requires_exact_unit_no_process_no_listener(self):
        b = Mock()
        b.read_root.return_value = b"unit"
        b.ports.return_value = [("127.0.0.1:3527", "candidate")]
        stage = {"Id":m.STAGING_UNIT, "LoadState":"loaded", "ActiveState":"failed",
                 "SubState":"failed", "MainPID":"0", "NeedDaemonReload":"no",
                 "FragmentPath":"/etc/systemd/system/"+m.STAGING_UNIT,
                 "DropInPaths":"", "UnitFileState":"static", "ControlGroup":""}
        with patch.object(m, "STAGING_UNIT_SHA", hashlib.sha256(b"unit").hexdigest()), \
             patch.object(m.Path, "open", return_value=io.StringIO("populated 0\nfrozen 0\n")):
            digest = m.quiescent_stage(b, stage)
            self.assertEqual(len(digest), 64)
        for change in ({"MainPID":"42"}, {"NeedDaemonReload":"yes"},
                       {"DropInPaths":"/tmp/extra"}, {"ActiveState":"active"},
                       {"FragmentPath":"/tmp/unit"}, {"ControlGroup":"/wrong"}):
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "NOT_QUIESCENT"):
                m.quiescent_stage(b, dict(stage, **change))
        with patch.object(m, "STAGING_UNIT_SHA", hashlib.sha256(b"unit").hexdigest()), \
             patch.object(m.Path, "open", return_value=io.StringIO("populated 1\n")):
            with self.assertRaisesRegex(RuntimeError, "CGROUP_POPULATED"):
                m.quiescent_stage(b, stage)
        with patch.object(m, "STAGING_UNIT_SHA", hashlib.sha256(b"unit").hexdigest()), \
             patch.object(m.Path, "open", return_value=io.StringIO("populated 0\n")):
            b.ports.return_value = [("0.0.0.0:2527", "unexpected")]
            with self.assertRaisesRegex(RuntimeError, "LISTENER_PRESENT"):
                m.quiescent_stage(b, stage)
        with self.assertRaisesRegex(RuntimeError, "UNIT_PIN"):
            m.quiescent_stage(b, stage)

    def test_quiescent_scope_does_not_relax_other_protected_units(self):
        b, p = Mock(), Mock()
        p.STEADY_UNIT = "kmj-mail-engine-production-candidate.service"
        b.MILTER_UNIT = "clamav-milter.service"
        b.PROTECTED = ("postfix.service", "opendkim.service", "clamav-daemon.service",
                       b.MILTER_UNIT, m.STAGING_UNIT, p.STEADY_UNIT)
        state = {name: {"LoadState":"loaded", "ActiveState":"active",
                        "NeedDaemonReload":"no", "SubState":"running", "MainPID":"12"}
                 for name in b.PROTECTED}
        state["postfix.service"].update(SubState="exited", MainPID="0")
        state[b.MILTER_UNIT]["MainPID"]="0"
        b.unit.side_effect = lambda name: state[name]
        b.resolve_milter.return_value=(13, ("identity",))
        b.run.return_value=b"incumbent config"
        with patch.object(m, "quiescent_stage", return_value="a"*64):
            snapshot, digest = m.quiescent_incumbent(b, p)
            self.assertIn(m.STAGING_UNIT, snapshot[0])
            self.assertNotIn(p.STEADY_UNIT, snapshot[0])
            self.assertEqual(snapshot[2:], (13, ("identity",)))
            self.assertEqual(digest, "a"*64)
            for name in ("postfix.service", "opendkim.service", "clamav-daemon.service",
                         b.MILTER_UNIT, p.STEADY_UNIT):
                state[name]["ActiveState"]="inactive"
                with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "INCUMBENT_NOT_ACTIVE"):
                    m.quiescent_incumbent(b, p)
                state[name]["ActiveState"]="active"

    def test_signature_verification_uses_exact_bytes(self):
        a = Mock()
        def verify(k, d, s):
            self.assertEqual((k.read(), d.read(), s.read()), (b"owner key", b"exact grant", b"s"*64))
            raise ValueError("bad signature")
        a.verify_signature.side_effect=verify
        with self.assertRaisesRegex(ValueError, "bad signature"):
            m.verify_quiescent_signature(a, b"owner key", b"exact grant", b"s"*64)
        with self.assertRaisesRegex(RuntimeError, "SIGNATURE_FORMAT"):
            m.verify_quiescent_signature(a, b"owner key", b"exact grant", b"short")

    def test_lock_failure_prevents_qualification(self):
        i = Mock()
        with patch.object(m.os, "open", return_value=123), \
             patch.object(m.os, "close") as close, \
             patch.object(m.fcntl, "flock", side_effect=BlockingIOError):
            with self.assertRaises(BlockingIOError):
                m.requalify(i)
        i.package.assert_not_called()
        close.assert_called_once_with(123)

    def test_directory_failure_prevents_mutation(self):
        i = Mock()
        i.directory.side_effect = RuntimeError("UNTRUSTED")
        with patch.object(m.os, "open") as op:
            with self.assertRaisesRegex(RuntimeError, "UNTRUSTED"):
                m.requalify(i)
        op.assert_not_called()
        i.package.assert_not_called()


if __name__ == "__main__":
    unittest.main()
