"""Offline public-frontdoor inventory tests. No real mail/host calls."""
import importlib.util
import json
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
m=load("elite-mail-public-frontdoor-host-preflight")
EMPTY_AAAA_OK=";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 12345\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 1\n;; QUESTION SECTION:\n;mail.kmjtechno.com. IN AAAA\n"

class PublicPreflightTests(unittest.TestCase):
    def test_unit_identity_handles_socket_and_missing_haproxy(self):
        base="LoadState=loaded\nActiveState=active\nSubState=listening\n"
        self.assertEqual(m.parse_unit(base,"kmj-mail-clamav-bridge.socket")["MainPID"],"0")
        missing="LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
        self.assertEqual(m.parse_unit(missing,"haproxy.service")["MainPID"],"0")
        with self.assertRaises(m.Refused):
            m.parse_unit(base,"postfix.service")
        with self.assertRaises(m.Refused):
            m.parse_unit(base+"LoadState=loaded\n","kmj-mail-clamav-bridge.socket")
    def test_incumbent_pid_never_guesses(self):
        state=lambda pid:{"LoadState":"loaded","ActiveState":"active","MainPID":str(pid)}
        self.assertEqual(m.incumbent_pid({"postfix.service":state(0),"postfix@-.service":state(42)}),42)
        self.assertEqual(m.incumbent_pid({"postfix.service":state(41),"postfix@-.service":state(42)}),0)
    def test_listener_inventory_detects_extra_or_occupied_backends(self):
        lines=['LISTEN 0 128 127.0.0.1:%d 0.0.0.0:* users:(("mail",pid=123,fd=4))'%p for p in m.PRIVATE]
        lines+=['LISTEN 0 100 0.0.0.0:25 0.0.0.0:* users:(("master",pid=42,fd=8))']
        rows=m.listeners("\n".join(lines))
        r=m.listener_report(rows,123,42)
        self.assertTrue(r["private_candidate_listeners_exact"])
        self.assertTrue(r["public_port25_postfix_pid_verified"])
        self.assertEqual(r["occupied_proxy_backend_ports"],[])
        r=m.listener_report(rows+(("127.0.0.1",3528,frozenset({123})),),123,42)
        self.assertFalse(r["private_candidate_listeners_exact"])
        self.assertEqual(r["occupied_proxy_backend_ports"],[3528])
        self.assertFalse(m.listener_report(rows,123,0)["public_port25_postfix_pid_verified"])
    def test_dns_requires_exact_a_and_actual_positive_ip4(self):
        r=m.dns_report(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n",
            '"v=spf1 ip4:' + m.IP + ' " "-all"\n','"v=DMARC1; p=reject"\n')
        self.assertTrue(all(r[k] for k in ("mail_a_exact","mx_only_native_hostname",
            "ptr_matches_mail_hostname","spf_explicit_elite_ip","dmarc_record_present")))
        self.assertFalse(r["external_delivery_verified"])
        r=m.dns_report(m.IP+"\n192.0.2.1\n","10 "+m.HOST+".\n20 other.example.\n",
             "other.example.\n",'"v=spf1 -ip4:'+m.IP+' -all"\n',"")
        self.assertFalse(any(r.values()))
    def test_public_mx_a_must_be_direct_not_cname_or_garbled_dns_rows(self):
        mx="10 "+m.HOST+".\n";ptr=m.HOST+".\n"
        spf='"v=spf1 ip4:'+m.IP+' -all"\n'
        dmarc='"v=DMARC1; p=reject"\n'
        for invalid in (
            "alias.example.\n"+m.IP+"\n",
            "alias.example.\n",
            m.IP+"\nother.example.\n",
            m.IP+"\nSERVFAIL\n",
            m.IP+"\n\n"+m.IP+"\n",
            "2001:db8::1\n"+m.IP+"\n",
        ):
            with self.subTest(raw=invalid):
                out=m.dns_report(invalid,mx,ptr,spf,dmarc,EMPTY_AAAA_OK)
                self.assertFalse(out["mail_a_exact"])
                self.assertFalse(out["external_delivery_verified"])
        clean=m.dns_report(m.IP+"\n",mx,ptr,spf,dmarc,EMPTY_AAAA_OK)
        self.assertTrue(clean["mail_a_exact"])
        self.assertFalse(clean["external_delivery_verified"])

    def test_public_dns_current_softfail_monitor_is_not_advertised_as_enforcement(self):
        # Current advertised public policy is not proof of strict DNS auth.
        out=m.dns_report(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n",
            '"v=spf1 ip4:'+m.IP+' include:_spf.mx.cloudflare.net ~all"\n',
            '"v=DMARC1; p=none; rua=mailto:rua@dmarc.example.test"\n',EMPTY_AAAA_OK)
        self.assertTrue(out["mail_a_exact"])
        self.assertTrue(out["mail_aaaa_absent"])
        self.assertTrue(out["spf_explicit_elite_ip"])
        self.assertTrue(out["dmarc_record_present"])
        self.assertFalse(out["spf_hardfail_policy_advertised"])
        self.assertFalse(out["dmarc_reject_policy_advertised"])
        self.assertFalse(out["external_delivery_verified"])

    def test_strict_dns_policy_never_substitutes_for_external_mailbox_proof(self):
        out=m.dns_report(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n",
            '"v=spf1 ip4:'+m.IP+' -all"\n',
            '"v=DMARC1; p=reject; rua=mailto:rua@dmarc.example.test"\n',EMPTY_AAAA_OK)
        self.assertTrue(out["spf_hardfail_policy_advertised"])
        self.assertTrue(out["dmarc_reject_policy_advertised"])
        self.assertFalse(out["external_delivery_verified"])
        self.assertTrue(out["mail_aaaa_absent"])
        self.assertFalse(m.dns_report(m.IP+"\n","10 "+m.HOST+".\n",
            m.HOST+".\n",'"v=spf1 ip4:'+m.IP+' -all"\n',
            '"v=DMARC1; p=reject"\n',None)["mail_aaaa_absent"])

    def test_rogue_aaaa_and_duplicate_dmarc_policy_are_not_pass(self):
        base=(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n",
              '"v=spf1 ip4:'+m.IP+' -all"\n')
        out=m.dns_report(*base,'"v=DMARC1; p=reject"\n',"2001:db8::1\n")
        self.assertFalse(out["mail_aaaa_absent"])
        self.assertTrue(out["dmarc_reject_policy_advertised"])
        forged=m.dns_report(*base,'"v=DMARC1; p=none; p=reject"\n',"")
        self.assertTrue(forged["dmarc_record_present"])
        self.assertFalse(forged["dmarc_reject_policy_advertised"])
        duplicate=m.dns_report(*base,'"v=DMARC1; p=reject"\n"v=DMARC1; p=reject"\n',"")
        self.assertFalse(duplicate["dmarc_record_present"])
        self.assertFalse(duplicate["dmarc_reject_policy_advertised"])

    def test_dmarc_rfc9989_testing_mode_and_historical_pct_are_not_reject(self):
        base=(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n",
              '"v=spf1 ip4:'+m.IP+' -all"\n')
        for policy in (
            '"v=DMARC1; p=reject; t=y"\n',
            '"v=DMARC1; p=reject; pct=0"\n',
            '"v=DMARC1; p=reject; pct=50"\n',
            '"v=DMARC1; p=reject; t=bogus"\n',
            '"v=DMARC1; p=reject; t=n; t=y"\n',
        ):
            with self.subTest(policy=policy):
                out=m.dns_report(*base,policy,"")
                self.assertTrue(out["dmarc_record_present"])
                self.assertFalse(out["dmarc_reject_policy_advertised"])
        for policy in (
            '"v=DMARC1; p=reject; t=n"\n',
            '"v=DMARC1; p=reject; pct=100"\n',
        ):
            with self.subTest(policy=policy):
                out=m.dns_report(*base,policy,"")
                self.assertTrue(out["dmarc_reject_policy_advertised"])
                self.assertFalse(out["external_delivery_verified"])

    def test_dmarc_rfc9989_version_is_case_sensitive_and_must_be_first(self):
        base=(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n",
              '"v=spf1 ip4:'+m.IP+' -all"\n')
        invalid=(
            '"v=dmarc1; p=reject"\n',
            '"v=Dmarc1; p=reject"\n',
            '"p=reject; v=DMARC1"\n',
            '"v=DMARC2; p=reject"\n',
            '"v=DMARC1; v=DMARC1; p=reject"\n',
        )
        for record in invalid:
            with self.subTest(record=record):
                out=m.dns_report(*base,record,EMPTY_AAAA_OK)
                self.assertFalse(out["dmarc_reject_policy_advertised"])
                self.assertFalse(out["external_delivery_verified"])
        for record in ('"v=DMARC1; p=reject"\n',
                       '"v = DMARC1; p=reject"\n'):
            with self.subTest(record=record):
                out=m.dns_report(*base,record,EMPTY_AAAA_OK)
                self.assertTrue(out["dmarc_record_present"])
                self.assertTrue(out["dmarc_reject_policy_advertised"])
                self.assertFalse(out["external_delivery_verified"])
        self.assertFalse(m.dmarc_reject_policy_advertised(["p=reject; v=DMARC1"]))
        self.assertFalse(m.dmarc_reject_policy_advertised(["v=dmarc1; p=reject"]))

    def test_spf_early_all_cannot_be_disguised_by_terminal_minus_all(self):
        base=(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n")
        for spf,explicit in (
            ('"v=spf1 ip4:'+m.IP+' +all -all"\n',True),
            ('"v=spf1 all ip4:'+m.IP+' -all"\n',False),
            ('"v=spf1 ip4:'+m.IP+' ~all -all"\n',True),
        ):
            with self.subTest(spf=spf):
                out=m.dns_report(*base,spf,'"v=DMARC1; p=reject"\n',"")
                self.assertEqual(out["spf_explicit_elite_ip"],explicit)
                self.assertFalse(out["spf_hardfail_policy_advertised"])
        good=m.dns_report(*base,'"v=spf1 ip4:'+m.IP+' -all"\n',
                          '"v=DMARC1; p=reject"\n',"")
        self.assertTrue(good["spf_hardfail_policy_advertised"])
        self.assertFalse(good["external_delivery_verified"])

    def test_spf_negative_or_broad_ip4_is_not_elite_authorization(self):
        base=(m.IP+"\n","10 "+m.HOST+".\n",m.HOST+".\n")
        unsafe=(
            '-ip4:'+m.IP+' -all',
            '~ip4:'+m.IP+' -all',
            '?ip4:'+m.IP+' -all',
            'ip4:0.0.0.0/0 -all',
            'ip4:'+m.IP+'/24 -all',
            'ip4:'+m.IP+'/31 -all',
            '-ip4:'+m.IP+' ip4:'+m.IP+' -all',
            '~ip4:'+m.IP+'/24 ip4:'+m.IP+' -all',
            'all ip4:'+m.IP+' -all',
        )
        for terms in unsafe:
            with self.subTest(terms=terms):
                out=m.dns_report(*base,'"v=spf1 '+terms+'"\n',
                                 '"v=DMARC1; p=reject"\n',EMPTY_AAAA_OK)
                self.assertFalse(out["spf_explicit_elite_ip"])
                self.assertFalse(out["spf_hardfail_policy_advertised"])
                self.assertFalse(out["external_delivery_verified"])
        for terms in ('ip4:'+m.IP+' -all','+ip4:'+m.IP+'/32 -all'):
            out=m.dns_report(*base,'"v=spf1 '+terms+'"\n',
                             '"v=DMARC1; p=reject"\n',EMPTY_AAAA_OK)
            self.assertTrue(out["spf_explicit_elite_ip"])
            self.assertTrue(out["spf_hardfail_policy_advertised"])
            self.assertFalse(out["external_delivery_verified"])

    def test_silent_aaaa_is_not_proven_when_dns_rcode_is_unknown(self):
        good=EMPTY_AAAA_OK
        self.assertTrue(m.aaaa_empty_dns_confirmed(good))
        for invalid in (
            "", None,
            good.replace("status: NOERROR","status: SERVFAIL"),
            good.replace("status: NOERROR","status: REFUSED"),
            good.replace("ANSWER: 0","ANSWER: 1"),
            good+good,
            "2001:db8::1\n",
        ):
            with self.subTest(invalid=invalid):
                self.assertFalse(m.aaaa_empty_dns_confirmed(invalid))
        self.assertFalse(m.dns_report(m.IP+"\n","10 "+m.HOST+".\n",
            m.HOST+".\n",'"v=spf1 ip4:'+m.IP+' -all"\n',
            '"v=DMARC1; p=reject"\n',"")["mail_aaaa_absent"])

    def test_public_aaaa_nodata_must_be_bound_to_exact_hostname_and_type(self):
        self.assertTrue(m.aaaa_empty_dns_confirmed(EMPTY_AAAA_OK))
        for tampered in (
            EMPTY_AAAA_OK.replace("mail.kmjtechno.com.","other.example."),
            EMPTY_AAAA_OK.replace(" IN AAAA"," IN A"),
            EMPTY_AAAA_OK.replace(";; QUESTION SECTION:\n",""),
            EMPTY_AAAA_OK.replace(";mail.kmjtechno.com. IN AAAA\n",""),
            EMPTY_AAAA_OK+";mail.kmjtechno.com. IN AAAA\n",
        ):
            with self.subTest(tampered=tampered):
                self.assertFalse(m.aaaa_empty_dns_confirmed(tampered))

    def test_queue_reports_counts_not_mail_addresses(self):
        raw=json.dumps({"queue_id":"TEST123","sender":"sender@example.test",
                        "recipients":[{"address":"recipient@example.test"}]})
        r=m.queue_counts(raw)
        self.assertEqual(r,{"messages":1,"recipients":1,"empty":False,"retry_window_reconciled":False})
        self.assertTrue(m.queue_counts("")["empty"])
        self.assertFalse(m.queue_counts("")["retry_window_reconciled"])
    def test_private_receipt_not_equivalent_to_public_readiness(self):
        smtp={k:True for k in ("clean_mailbox_witness","rejected_mail_absent","jmap_clean_witness",
            "jmap_rejected_mail_absent","actual_oversize_body_verified","oversize_declared_size_denied",
            "unauthenticated_relay_denied","authenticated_relay_denied","unknown_recipient_denied",
            "outage_verified")}
        smtp.update(clean_data_code=250,eicar_data_code=550,oversize_data_code=552,public_cutover=False)
        doc={"scope":"ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP","candidate_pid":123,
             "durable_signed_restart_verified":True,"registry_readback_verified":True,
             "fresh_backup_restore_verified":True,"smtp":smtp,"public_cutover":False,
             "scanner_outage":{"outage_data_code":451,"deferred_message_not_delivered":True,
                "post_outage_clean_data_code":250,"post_outage_mailbox_verified":True,
                "public_cutover":False}}
        self.assertTrue(m.valid_private_receipt(doc,123))
        self.assertFalse(m.valid_private_receipt(doc,124))
        self.assertFalse(m.valid_private_receipt(dict(doc,public_cutover=True),123))
        self.assertFalse(m.valid_private_receipt(dict(doc,smtp=dict(smtp,eicar_data_code=250)),123))
        self.assertFalse(m.valid_private_receipt(dict(doc,smtp=dict(smtp,actual_oversize_body_verified=False)),123))
        self.assertFalse(m.valid_private_receipt(dict(doc,scanner_outage=dict(doc["scanner_outage"],
            outage_data_code=250)),123))
    def test_current_pid_requalification_is_scoped_and_fresh(self):
        smtp={k:True for k in ("clean_mailbox_witness","rejected_mail_absent",
            "jmap_clean_witness","jmap_rejected_mail_absent",
            "actual_oversize_body_verified","oversize_declared_size_denied",
            "unauthenticated_relay_denied","authenticated_relay_denied",
            "unknown_recipient_denied","outage_verified")}
        smtp.update(clean_data_code=250,eicar_data_code=550,
                    oversize_data_code=552,public_cutover=False)
        outage={"outage_data_code":451,"deferred_message_not_delivered":True,
                "post_outage_clean_data_code":250,
                "post_outage_mailbox_verified":True,"public_cutover":False}
        old={"scope":"ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP",
             "candidate_pid":456,"durable_signed_restart_verified":True,
             "registry_readback_verified":True,"fresh_backup_restore_verified":True,
             "smtp":smtp,"scanner_outage":outage,"public_cutover":False}
        new={"scope":"CURRENT_PRIVATE_SMTP_REQUALIFICATION_ONLY",
             "candidate_pid":789,"verified_at":1000,
             "historical_activation_sha256":"a"*64,
             "grant_sha256":"b"*64,"registry_receipt_sha256":"c"*64,
             "smtp":smtp,"scanner_outage":outage,
             "public_cutover":False,"production_ready":False,
             "fresh_registry_readback_verified":False}
        def valid(d,pid=789,now=1000,old_doc=old):
            return m.valid_requalification_receipt(d,pid,old_doc,
                "a"*64,"b"*64,"c"*64,now)
        self.assertTrue(valid(new))
        self.assertFalse(valid(new,pid=790))
        self.assertFalse(valid(new,now=1301))
        self.assertFalse(valid(dict(new,verified_at=True)))
        self.assertFalse(valid(dict(new,public_cutover=True)))
        self.assertFalse(valid(dict(new,grant_sha256="wrong")))
        self.assertFalse(valid(dict(new,fresh_registry_readback_verified=True)))
        self.assertFalse(valid(dict(new,smtp=dict(smtp,eicar_data_code=250))))
        self.assertFalse(valid(new,old_doc=dict(old,public_cutover=True)))
    def test_quiescent_receipt_requires_fresh_exact_signed_scope(self):
        smtp={k:True for k in ("clean_mailbox_witness","rejected_mail_absent",
            "jmap_clean_witness","jmap_rejected_mail_absent",
            "actual_oversize_body_verified","oversize_declared_size_denied",
            "unauthenticated_relay_denied","authenticated_relay_denied","unknown_recipient_denied",
            "outage_verified")}
        smtp.update(clean_data_code=250,eicar_data_code=503,oversize_data_code=552,public_cutover=False)
        outage={"outage_data_code":451,"deferred_message_not_delivered":True,
                "post_outage_clean_data_code":250,"post_outage_mailbox_verified":True,"public_cutover":False}
        old={"scope":"ACTUAL_PRIVATE_NATIVE_MILTER_START_AND_SMTP","candidate_pid":456,
             "durable_signed_restart_verified":True,"registry_readback_verified":True,
             "fresh_backup_restore_verified":True,"smtp":smtp,"scanner_outage":outage,"public_cutover":False}
        signed={"schema":1,"scope":m.QUIESCENT_GRANT_SCOPE,"host":"KMJ-elite","candidate_pid":789,
                "candidate_instance_sha256":"d"*64,"staging_state_sha256":"e"*64,
                "staging_unit_sha256":"f"*64,"helper_sha256":"0"*64,
                "historical_activation_sha256":"a"*64,"historical_grant_sha256":"b"*64,
                "historical_registry_sha256":"c"*64,"issued_at":900,"expires_at":1800}
        signature=b"s"*64
        raw=json.dumps(signed).encode()
        current={"scope":m.QUIESCENT_SCOPE,"candidate_pid":789,"verified_at":1000,
                 "historical_activation_sha256":"a"*64,"grant_sha256":"b"*64,
                 "registry_receipt_sha256":"c"*64,"smtp":smtp,"scanner_outage":outage,
                 "public_cutover":False,"production_ready":False,"fresh_registry_readback_verified":False,
                 "staging_state_sha256":"e"*64,"candidate_instance_sha256":"d"*64,
                 "quiescent_grant_sha256":m.sha(raw),"quiescent_signature_sha256":m.sha(signature),
                 "quiescent_authorization_expires_at":1800}
        def valid(doc=current,grant=signed,expected=signed,now=1000,pid=789,historical=old):
            return m.valid_quiescent_receipt(doc,grant,raw,signature,expected,
                historical,"a"*64,"b"*64,"c"*64,pid,now)
        self.assertTrue(valid())
        self.assertFalse(valid(now=1301))
        self.assertFalse(valid(now=1800))
        self.assertFalse(valid(pid=790))
        self.assertFalse(valid(expected=dict(signed,candidate_instance_sha256="1"*64)))
        self.assertFalse(valid(expected=dict(signed,staging_state_sha256="1"*64)))
        self.assertFalse(valid(expected=dict(signed,helper_sha256="1"*64)))
        self.assertFalse(valid(expected=dict(signed,expires_at=1700)))
        self.assertFalse(valid(grant=dict(signed,issued_at=1001)))
        self.assertFalse(valid(grant=dict(signed,schema=True)))
        self.assertFalse(valid(doc=dict(current,quiescent_signature_sha256="1"*64)))
        self.assertFalse(valid(doc=dict(current,quiescent_grant_sha256="1"*64)))
        self.assertFalse(valid(doc=dict(current,public_cutover=True)))
        self.assertFalse(valid(doc=dict(current,fresh_registry_readback_verified=True)))
        self.assertFalse(valid(doc=dict(current,production_ready=True)))
        self.assertFalse(valid(historical=dict(old,fresh_backup_restore_verified=False)))
        self.assertFalse(m.valid_requalification_receipt(current,789,old,"a"*64,"b"*64,"c"*64,1000))

    def test_historical_pid_receipt_cannot_claim_fresh_smtp_without_requalification(self):
        pid=123
        state={name:{"LoadState":"loaded","ActiveState":"active",
                     "SubState":"running","MainPID":str(pid if name==m.CANDIDATE else 0)}
               for name in m.UNITS}
        observed={"private_candidate_listeners_exact":True,
                  "public_port25_observed":False}
        def receipt(path):
            if path==m.RECEIPT:return ({"historical_only":True},"a"*64)
            raise FileNotFoundError("synthetic no fresh receipt")
        with patch.object(m,"installed",return_value=False), \
             patch.object(m,"unit",side_effect=lambda name:state[name]), \
             patch.object(m,"run",return_value=""), \
             patch.object(m,"listeners",return_value=()), \
             patch.object(m,"listener_report",return_value=observed), \
             patch.object(m,"candidate_identity",return_value=True), \
             patch.object(m,"trusted_receipt",side_effect=receipt), \
             patch.object(m,"valid_private_receipt",return_value=True):
            report=m.collect()
        self.assertTrue(report["historical_private_receipt_pid_match_only"])
        self.assertEqual(report["historical_private_receipt_sha256"],"a"*64)
        self.assertFalse(report["private_smtp_receipt_verified"])
        self.assertFalse(report["public_cutover"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["host_mutation"])

    def test_public_preflight_strict_json_and_bad_signature(self):
        with self.assertRaisesRegex(m.Refused,"DUPLICATE_JSON"):
            m.strict(b'{"scope":1,"scope":2}')
        with self.assertRaisesRegex(m.Refused,"NONFINITE_JSON"):
            m.strict(b'{"scope":NaN}')
        with self.assertRaisesRegex(m.Refused,"SIGNATURE_FORMAT"):
            m.verify_owner_signature(b"key",b"grant",b"short")

    def test_real_ed25519_signature_and_tamper_rejection(self):
        # Disposable synthetic key only, no host credentials.
        with tempfile.TemporaryDirectory() as tmp:
            key=Path(tmp)/"key.pem"; msg=Path(tmp)/"grant.json"
            msg.write_bytes(b'{"scope":"test-only"}')
            def openssl(*args):
                return subprocess.run(["/usr/bin/openssl",*map(str,args)],check=True,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout
            openssl("genpkey","-algorithm","ED25519","-out",key)
            public=openssl("pkey","-in",key,"-pubout")
            signature=openssl("pkeyutl","-sign","-inkey",key,"-rawin","-in",msg)
            m.verify_owner_signature(public,msg.read_bytes(),signature)
            with self.assertRaisesRegex(m.Refused,"OWNER_SIGNATURE"):
                m.verify_owner_signature(public,b"changed",signature)

    def test_postfix_master_proof_allows_only_exact_inherited_holders(self):
        state={"Id":m.POSTFIX_INSTANCE,"LoadState":"loaded","ActiveState":"active",
               "SubState":"running","MainPID":"0","ControlGroup":m.POSTFIX_CGROUP,
               "NeedDaemonReload":"no"}
        proof={42:("master",1,(0,0,0,0),"boot-master",1,2),
               43:("smtpd",42,(100,100,100,100),"boot-child",1,3)}
        rows=(("0.0.0.0",25,frozenset({42,43})),("::",25,frozenset({42})))
        self.assertEqual(m.resolve_postfix_owner(rows,state,proof.__getitem__),(42,proof))
        self.assertEqual(m.resolve_postfix_owner(rows,dict(state,MainPID="42"),proof.__getitem__)[0],42)
        for changed in (dict(state,MainPID="43"),dict(state,ControlGroup="/foreign"),
                        dict(state,NeedDaemonReload="yes"),dict(state,ActiveState="inactive")):
            with self.assertRaises(m.Refused):
                m.resolve_postfix_owner(rows,changed,proof.__getitem__)
        for bad in ((("0.0.0.0",25,frozenset({43})),),
                    (("0.0.0.0",25,frozenset()),),
                    (rows[0],("::",25,frozenset({43})))):
            with self.assertRaises(m.Refused):
                m.resolve_postfix_owner(bad,state,proof.__getitem__)
        wrong=dict(proof);wrong[43]=("smtpd",99,(100,100,100,100),"boot-child",1,3)
        with self.assertRaisesRegex(m.Refused,"FOREIGN_HOLDER"):
            m.resolve_postfix_owner(rows,state,wrong.__getitem__)
        calls={}
        def drift(pid):
            calls[pid]=calls.get(pid,0)+1
            return proof[pid] if calls[pid]==1 else (*proof[pid][:-1],999)
        with self.assertRaisesRegex(m.Refused,"OWNER_DRIFT"):
            m.resolve_postfix_owner(rows,state,drift)

if __name__=="__main__":unittest.main()
