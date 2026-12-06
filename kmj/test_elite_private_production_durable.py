"""Offline tests: exact private restart authorization, not host activation."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

def load(name):
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

admission=load("elite-staging-admission")

def canonical(d):
    return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()

class DurableStartGrantTests(unittest.TestCase):
    def setUp(self):
        self.now=2000000
        self.expected={"schema":1,"scope":"ELITE_PRIVATE_REAL_DOMAIN_DURABLE_START_ONLY",
            "host":"KMJ-elite","source_sha":"052c22c7e25eb66057a0c99593dc7804e4aadf2a",
            "binary_sha256":"dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33",
            "profile_sha256":"1"*64,"config_sha256":"2"*64,"accounts_sha256":"3"*64,
            "bootstrap_evidence_sha256":"4"*64,"qualification_evidence_sha256":"5"*64,
            "original_policy_sha256":"6"*64,"base_unit_sha256":"7"*64,
            "startup_dropin_sha256":"8"*64,"guard_sha256":"9"*64,
            "restore_witness_sha256":"a"*64,"owner_public_key_sha256":"b"*64,
            "database":"kmj_mail_engine_production","pgport":55433,
            "loopback_ports":[3527,3993,38443]}
        self.grant=dict(self.expected,issued_at=self.now-86400,not_after=self.now+2592000)
        self.module=Path(__file__).with_name("elite-private-production-durable.py")

    def impl(self):
        self.assertTrue(self.module.is_file(),"durable startup grant implementation missing")
        return load("elite-private-production-durable")

    def test_valid_grant_issues_only_original_one_hour_private_policy(self):
        m=self.impl()
        result=m.start_policy(canonical(self.grant),self.expected,self.now)
        self.assertEqual(result,{"scope":"REVIEWED_PRIVATE_REAL_DOMAIN_CANDIDATE_ONLY",
            "source_sha":"052c22c7e25eb66057a0c99593dc7804e4aadf2a",
            "binary_sha256":"dba2b19755befab74ac06ff40c9930f1bde2b30bc3a2e4f0958c45cab8c82b33",
            "profile_sha256":"1"*64,"config_sha256":"2"*64,
            "bootstrap_evidence_sha256":"4"*64,
            "issued_at":2000000,"expires_at":2003600})

    def test_changed_identity_scope_and_expiry_refused(self):
        m=self.impl()
        for fields in (
            {"scope":"PUBLIC_PRODUCTION"},{"host":"wrong"},
            {"schema":True},{"pgport":55434},{"loopback_ports":[25,993,443]},
            {"source_sha":"0"*40},{"config_sha256":"0"*64},
            {"accounts_sha256":"0"*64},{"bootstrap_evidence_sha256":"0"*64},
            {"qualification_evidence_sha256":"0"*64},{"original_policy_sha256":"0"*64},
            {"owner_public_key_sha256":"0"*64},{"guard_sha256":"0"*64},
            {"startup_dropin_sha256":"0"*64},{"restore_witness_sha256":"0"*64},
            {"issued_at":self.now+1},{"not_after":self.now},
            {"not_after":self.now+3599},{"not_after":self.grant["issued_at"]+90*86400+1},
            {"issued_at":True},{"extra":True}):
            with self.subTest(fields=fields):
                with self.assertRaises(m.Refused):
                    m.start_policy(canonical(dict(self.grant,**fields)),self.expected,self.now)
        with self.assertRaises(m.Refused):
            m.start_policy(b'{"schema":1,"schema":1}',self.expected,self.now)

    def test_signature_checks_real_owner_ed25519_and_tamper(self):
        m=self.impl()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);key=root/"key";pub=root/"pub";raw=root/"grant";sig=root/"sig"
            def openssl(*args):
                subprocess.run(["openssl",*args],check=True,capture_output=True)
            openssl("genpkey","-algorithm","ED25519","-out",str(key))
            openssl("pkey","-in",str(key),"-pubout","-out",str(pub))
            import hashlib
            expected=dict(self.expected,owner_public_key_sha256=hashlib.sha256(pub.read_bytes()).hexdigest())
            grant=dict(self.grant,owner_public_key_sha256=expected["owner_public_key_sha256"])
            raw.write_bytes(canonical(grant))
            openssl("pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(raw),"-out",str(sig))
            def validate():
                with pub.open("rb") as k,raw.open("rb") as d,sig.open("rb") as s:
                    return m.verify_signed_start_policy(admission,k,d,s,expected,self.now)
            self.assertEqual(validate()["expires_at"],2003600)
            raw.write_bytes(canonical(dict(grant,not_after=self.now+2600000)))
            with self.assertRaises(admission.Refused):validate()

    def evidence(self,m):
        import hashlib
        digest=lambda raw:hashlib.sha256(raw).hexdigest()
        profile=b"reviewed profile"
        config=b"reviewed candidate config"
        accounts=b"reviewed account file"
        review={"pr":33,"head":"b57bcba74a111209a31f680d27bc88d859d5370a",
                "reviewer":"nskmedia","review_id":123}
        b={"scope":"ACTUAL_PRIVATE_REAL_DOMAIN_REGISTRY","source_sha":m.SOURCE,
           "config_sha256":digest(config),"accounts_sha256":digest(accounts),
           "review":review,"registry_readback_verified":True,"recovery_stopped":True,
           "issued_at":self.now-10000}
        bootstrap=canonical(b)
        p={"scope":m.PRIVATE_POLICY_SCOPE,"source_sha":m.SOURCE,"binary_sha256":m.BINARY,
           "profile_sha256":digest(profile),"config_sha256":digest(config),
           "bootstrap_evidence_sha256":digest(bootstrap),
           "issued_at":self.now-9990,"expires_at":self.now-6390}
        original=canonical(p)
        q={"scope":"ACTUAL_PRIVATE_REAL_DOMAIN_CANDIDATE_PROTOCOLS","source_sha":m.SOURCE,
           "bootstrap_evidence_sha256":digest(bootstrap),"policy_sha256":digest(original),
           "review":review,"actual_smtp_imap_jmap":True,"cross_account_isolation":True,
           "unauthenticated_and_authenticated_external_relay_denied":True,
           "real_info_mailbox_empty":True,"private_service_active":True,
           "automatic_start_enabled":False,"production_cutover":False,
           "issued_at":self.now-9980}
        return [profile,config,accounts,bootstrap,canonical(q),original]

    def test_historical_evidence_binds_immutable_original_not_mutable_renewal(self):
        m=self.impl()
        evidence=self.evidence(m)
        pins=m.original_evidence_pins(*evidence,self.now)
        expected=dict(self.expected,**pins)
        grant=dict(self.grant,**pins)
        first=m.start_policy(canonical(grant),expected,self.now)
        second=m.start_policy(canonical(grant),expected,self.now+7200)
        self.assertEqual(second["issued_at"],self.now+7200)
        self.assertNotEqual(first,second)
        self.assertEqual(m.original_evidence_pins(*evidence,self.now+7200),pins)
        with self.assertRaises(m.Refused):
            m.original_evidence_pins(*evidence[:-1],canonical(first),self.now+7200)

    def test_original_evidence_rejects_identity_and_qualification_drift(self):
        m=self.impl()
        evidence=self.evidence(m)
        for index in (0,1,2,3,5):
            tampered=list(evidence)
            tampered[index]+=b" "
            with self.subTest(index=index):
                with self.assertRaises(m.Refused):
                    m.original_evidence_pins(*tampered,self.now)
        qualification=json.loads(evidence[4])
        for change in ({"actual_smtp_imap_jmap":False},{"cross_account_isolation":1},
                       {"production_cutover":True},{"automatic_start_enabled":True},
                       {"policy_sha256":"0"*64},{"issued_at":self.now+1},
                       {"review":{"pr":40}},{"source_sha":"0"*40}):
            with self.subTest(change=change):
                with self.assertRaises(m.Refused):
                    m.original_evidence_pins(*evidence[:4],canonical(dict(qualification,**change)),
                                             evidence[5],self.now)
        with self.assertRaises(m.Refused):
            m.original_evidence_pins(*evidence,self.now-20000)

    def test_preflight_is_fixed_readonly_and_rejects_non_elite_root(self):
        from unittest.mock import patch
        m=self.impl()
        with patch.object(m.os,"getuid",return_value=1001), \
             patch.object(m,"inspect_profile") as profile:
            with self.assertRaisesRegex(m.Refused,"DURABLE_PREFLIGHT_ELITE_ROOT"):
                m.inspect_original_host()
            profile.assert_not_called()
        with patch.object(m.sys,"argv",["durable.py","--start"]), \
             patch.object(m,"inspect_original_host") as inspect, \
             patch("builtins.print"):
            self.assertEqual(m.main(),2)
            inspect.assert_not_called()

    def test_current_grant_required_for_each_start_and_restore_bound(self):
        import hashlib
        m=self.impl()
        evidence=self.evidence(m)
        witness={"schema":1,"scope":m.RESTORE_SCOPE,"host":"KMJ-elite",
                 "source_sha":m.SOURCE,"database":m.FIXED["database"],
                 "postgres_major":16,"archive_sha256":"e"*64,
                 "qualification_evidence_sha256":hashlib.sha256(evidence[4]).hexdigest(),
                 "source_public_tables":29,"restored_public_tables":29,
                 "archive_checksum_verified":True,"isolated_restore_verified":True,
                 "verified_at_epoch":self.now-100}
        restore=canonical(witness)
        base=b"original unit";dropin=b"reviewed exact dropin";guard=b"reviewed exact guard"
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);key=root/"key";pub=root/"pub";doc=root/"grant";sig=root/"sig"
            def openssl(*args):
                subprocess.run(["openssl",*args],check=True,capture_output=True)
            openssl("genpkey","-algorithm","ED25519","-out",str(key))
            openssl("pkey","-in",str(key),"-pubout","-out",str(pub))
            key_bytes=pub.read_bytes()
            observed=m.observed_start_pins(evidence,key_bytes,base,dropin,guard,restore,self.now)
            grant=canonical(dict(observed,issued_at=self.now-200,not_after=self.now+9000))
            doc.write_bytes(grant)
            openssl("pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(doc),"-out",str(sig))
            signature=sig.read_bytes()
            def start(g=grant,s=signature,r=restore,b=base,d=dropin,h=guard,k=key_bytes,
                      now=self.now):
                return m.authorize_start_transaction(admission,evidence,k,b,d,h,r,g,s,now)
            first=start()
            self.assertEqual(first["expires_at"],self.now+3600)
            self.assertEqual(start(now=self.now+1)["issued_at"],self.now+1)
            # The previous policy is still valid here, but revocation blocks.
            for kwargs in ({"g":b""},{"s":b""},{"g":None},{"s":None},
                           {"b":b"changed unit"},{"d":b"changed dropin"},
                           {"h":b"changed guard"},{"k":b"changed key"},
                           {"r":b""},{"now":self.now+5401},
                           {"r":canonical(dict(witness,archive_sha256="f"*64))}):
                with self.subTest(kwargs=list(kwargs)):
                    with self.assertRaises(m.Refused):start(**kwargs)
            changed=canonical(dict(witness,restored_public_tables=28))
            with self.assertRaises(m.Refused):start(r=changed)
            with self.assertRaises(admission.Refused):
                start(s=bytes([signature[0]^1])+signature[1:])

    def test_restore_receipt_rejects_synthetic_or_drifted_record(self):
        import hashlib
        m=self.impl()
        evidence=self.evidence(m)
        q=hashlib.sha256(evidence[4]).hexdigest()
        witness={"schema":1,"scope":m.RESTORE_SCOPE,"host":"KMJ-elite",
                 "source_sha":m.SOURCE,"database":m.FIXED["database"],
                 "postgres_major":16,"archive_sha256":"e"*64,
                 "qualification_evidence_sha256":q,"source_public_tables":29,
                 "restored_public_tables":29,"archive_checksum_verified":True,
                 "isolated_restore_verified":True,"verified_at_epoch":self.now-100}
        for fields in ({"scope":"OFFLINE_SOURCE_TESTS_ONLY"},{"postgres_major":18},
                       {"archive_checksum_verified":1},{"isolated_restore_verified":False},
                       {"restored_public_tables":28},{"source_public_tables":True},
                       {"database":"postgres"},{"qualification_evidence_sha256":"0"*64},
                       {"verified_at_epoch":self.now+1},{"extra":"not admitted"}):
            with self.subTest(fields=fields):
                with self.assertRaises(m.Refused):
                    m.restore_witness_pin(canonical(dict(witness,**fields)),q,self.now)
        with self.assertRaises(m.Refused):
            m.observed_start_pins(evidence,b"key",b"unit",b"dropin",b"guard",
                                  canonical(dict(witness,verified_at_epoch=self.now-20000)),self.now)

    def test_exact_loaded_start_pre_identity_and_pg_dependency(self):
        m=self.impl()
        state={"LoadState":"loaded","FragmentPath":"/etc/systemd/system/"+m.CANDIDATE_UNIT,
            "DropInPaths":str(m.DROPIN),"NeedDaemonReload":"no","User":"kmjmailprd",
            "Group":"kmjmailprd","UnitFileState":"static","ActiveState":"activating",
            "SubState":"start-pre","MainPID":"0","ControlPID":"123",
            "Requires":m.PG_UNIT+" sysinit.target","After":m.PG_UNIT+" basic.target",
            "Restart":"on-failure",
            "ExecStartPre":f"{{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B {m.GUARD} --authorize-systemd-start ; ignore_errors=no ; pid=123 }}",
            "ExecStart":f"{{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -B {m.PROFILE} --steady-child ; ignore_errors=no ; pid=0 }}"}
        m.validate_systemd_start(state,123)
        for change in ({"ControlPID":"124"},{"ActiveState":"active"},{"MainPID":"100"},
                       {"NeedDaemonReload":"yes"},{"DropInPaths":str(m.DROPIN)+" /tmp/other.conf"},
                       {"Requires":"sysinit.target"},{"After":"basic.target"},
                       {"User":"root"},{"ExecStartPre":state["ExecStartPre"].replace("ignore_errors=no","ignore_errors=yes")},
                       {"ExecStartPre":state["ExecStartPre"]+" "+state["ExecStartPre"]},
                       {"ExecStart":state["ExecStart"].replace("--steady-child","--recovery-child")}):
            with self.subTest(change=change):
                with self.assertRaises(m.Refused):m.validate_systemd_start(dict(state,**change),123)

    def test_guard_dropin_keeps_original_main_exec_and_fixed_pre_start(self):
        m=self.impl()
        actual=(Path(__file__).parent/"elite-private-durable-start.conf.example").read_text()
        self.assertEqual(actual,m.DURABLE_DROPIN)
        self.assertEqual(sum(l.startswith("ExecStartPre=") for l in actual.splitlines()),1)
        self.assertNotIn("ExecStart=",actual)
        self.assertNotIn("User=",actual)
        self.assertNotIn("CapabilityBoundingSet=",actual)
        self.assertIn("Requires="+m.PG_UNIT+"\n",actual)
        self.assertIn("StartLimitBurst=3\n",actual)

    def test_guard_not_runnable_from_mutable_checkout_or_nonroot(self):
        from unittest.mock import patch
        m=self.impl()
        with patch.object(m.os,"getuid",return_value=0), \
             patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m.socket,"gethostname",return_value="KMJ-elite"), \
             patch.object(m,"inspect_profile") as inspect:
            with self.assertRaisesRegex(m.Refused,"DURABLE_GUARD_ELITE_SYSTEMD_ONLY"):
                m.authorize_systemd_start()
            inspect.assert_not_called()

    def test_exact_backup_checksum_scope(self):
        m=self.impl()
        raw=("a"*64+"  mail-engine.dump\n"+"b"*64+"  config.tar.gz\n").encode()
        self.assertEqual(m.checksum_manifest(raw),{"mail-engine.dump":"a"*64,"config.tar.gz":"b"*64})
        absolute=raw.replace(b"  mail-engine.dump",("  "+str(m.BACKUP)+"/mail-engine.dump").encode())
        self.assertEqual(m.checksum_manifest(absolute),m.checksum_manifest(raw))
        for bad in (raw+b"a"*64+b"  ../unexpected\n",
                    raw.replace(b"mail-engine.dump",b"/etc/shadow"),
                    raw.replace(b"config.tar.gz",b"mail-engine.dump"),
                    raw.split(b"\n")[0],raw.replace(b"a"*64,b"Z"*64)):
            with self.subTest(bad=bad):
                with self.assertRaises(m.Refused):m.checksum_manifest(bad)

    def test_restore_preparation_refuses_mutable_checkout(self):
        from unittest.mock import patch
        m=self.impl()
        with patch.object(m.os,"getuid",return_value=0), \
             patch.object(m.os,"geteuid",return_value=0), \
             patch.object(m.socket,"gethostname",return_value="KMJ-elite"), \
             patch.object(m,"inspect_profile") as inspect:
            with self.assertRaisesRegex(m.Refused,"DURABLE_PREPARE_PINNED_RUN_FILE"):
                m.prepare_restore_witness()
            inspect.assert_not_called()

if __name__=="__main__":unittest.main()
