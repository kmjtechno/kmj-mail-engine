#!/usr/bin/python3
"""Source-only preview of the reviewed ELITE mail front door.

No socket, shell, filesystem write, DNS, database or service action. This emits
an exact HAProxy TCP design and Stalwart registry listener specs, NOT an
activation script. The public SMTP path must preserve source IP via PROXY v2
on dedicated trusted-only loopback listeners; using the private direct 3527
listener would lose real client address and invalidate SPF/rate-limit checks.

HAProxy TLS is PASSTHROUGH: Stalwart must present a verified public
mail.kmjtechno.com certificate with the correct default for no-SNI SMTP.
The original private CA is NOT a certificate for Internet mail.
A separately reviewed root profile must atomically handle port25 ownership,
PROXY peer access control, Stalwart Landlock bind policy, Nginx JMAP URL,
actual mail scanning, DKIM outbound, rollback and post-switch QA.
"""
import json
import re
import sys

PUBLIC_IP="150.242.200.81"
MAIL_HOST="mail.kmjtechno.com"
API_BACKEND="127.0.0.1:38443"
# Each HAProxy backend has its own Stalwart listener. The existing direct
# private SMTP3527/IMAP3993 are deliberately NOT used for PROXY protocol.
TCP={
    "smtp25":("smtp",25,3528,False),
    "submission465":("smtp",465,3529,True),
    "submission587":("smtp",587,3530,False),
    "imaps993":("imap",993,3994,True),
}
BACKENDS={spec[2] for spec in TCP.values()}
MILTER_PORT=7357
NATIVE_MILTER_UNIT="kmj-mail-native-milter.service"
NATIVE_MILTER_SOCKET="/run/kmj-mail-native-milter/milter.ctl"
NATIVE_MILTER_CONFIG="/etc/kmj-mail-engine/production-candidate/native-milter.conf"
LEGACY_CLAMD_SOCKET="/run/clamav/clamd.ctl"
NATIVE_CLAMD_UNIT="kmj-mail-native-clamd.service"
NATIVE_CLAMD_SOCKET="/run/kmj-mail-native-clamd/clamd.ctl"
NATIVE_CLAMD_CONFIG="/etc/kmj-mail-engine/production-candidate/native-clamd.conf"
SIGNATURE_DB="/var/lib/clamav"
MILTER_MAX_BYTES=25*1024*1024
NATIVE_MAX_MESSAGE_BYTES=20*1024*1024
class Refused(ValueError):pass
def need(ok,reason):
    if not ok:raise Refused(reason)
def listeners():
    out={}
    for label,(protocol,_public,private,implicit) in TCP.items():
        out["kmj-public-proxy-"+label]={
            "name":"kmj-public-proxy-"+label,
            "protocol":protocol,
            "bind":{"127.0.0.1:"+str(private):True},
            "useTls":True,
            "implicitTls":implicit,
            "socketReusePort":False,
            "maxConnections":32,
            # Stalwart accepts PROXY v1/v2 only from the trusted network on
            # this dedicated listener. Direct private listeners stay intact.
            "overrideProxyTrustedNetworks":{"127.0.0.1":True},
        }
    return out
def haproxy_config():
    lines=[
        "# REVIEW-ONLY. Not installed, not an activation authorization.",
        "# Requires verified PROXY-only Stalwart backend and source-UID firewall.",
        "global",
        "    log /dev/log local0",
        "    maxconn 512",
        "    user haproxy",
        "    group haproxy",
        "    daemon",
        "",
        "defaults",
        "    mode tcp",
        "    log global",
        "    option tcplog",
        "    timeout connect 5s",
        "    timeout client 5m",
        "    timeout server 5m",
        "",
    ]
    for label,(_proto,public,private,_implicit) in TCP.items():
        # IMAP IDLE is long-lived: a one-minute generic TCP timeout would
        # silently disconnect mail clients. Keep client/server equal.
        long_idle=label=="imaps993"
        lines.extend([
            "frontend kmj_"+label,
            "    mode tcp",
            *(["    timeout client 31m"] if long_idle else []),
            "    bind "+PUBLIC_IP+":"+str(public),
            "    default_backend kmj_"+label+"_backend",
            "",
            "backend kmj_"+label+"_backend",
            "    mode tcp",
            *(["    timeout server 31m"] if long_idle else []),
            # No local or public password, no TLS termination.
            # send-proxy-v2 MUST be accepted only by the dedicated listener.
            "    server stalwart 127.0.0.1:"+str(private)+" send-proxy-v2",
            "",
        ])
    return "\n".join(lines).rstrip()+"\n"
def clamav_milter_spec():
    """Stalwart MtaMilter for every candidate SMTP message at DATA.

    This is only a proposed typed JMAP registry object. Field names are
    pinned to the exact signed KMJ source 052c22c7e25eb66057a0c99593dc7804e4aadf2a
    at crates/registry/src/schema/structs.rs (MtaMilter). No milter process or
    socket is installed/started. In addition to installing ClamAV-milter on
    loopback, the reviewed Stalwart non-root Landlock connect-policy MUST
    permit 127.0.0.1:7357 alongside PG16 port 55433; permitting port access
    without inspecting remote UID/firewall boundary is insufficient.
    """
    return {
        "host":"127.0.0.1",
        "port":MILTER_PORT,
        "stages":{"data":True},
        "enable":{"else":"true"},
        "tempFailOnError":True,
        "protocolVersion":"v6",
        "useTls":False,
        "allowInvalidCerts":False,
        "connectTimeout":"5s",
        "commandTimeout":"15s",
        "dataTimeout":"60s",
        "maxResponseSize":65536,
    }
def strict_native_clamd():
    """Isolate stricter daemon policy; reuse the existing signature DB read-only.

    The actual incumbent reports AlertExceedsMax and encrypted-content alerts
    disabled. A shared daemon cannot provide the desired strict native
    policy without changing incumbent behavior. This is a source-only plan:
    actual signature path, engine/config support, capacity, AppArmor,
    archive behavior and socket/process ownership must still be qualified.
    """
    cfg="\n".join((
        "# REVIEW ONLY - dedicated native scanner, not incumbent clamd.conf",
        "Foreground yes",
        "LocalSocket "+NATIVE_CLAMD_SOCKET,
        "LocalSocketMode 600",
        "FixStaleSocket no",
        "DatabaseDirectory "+SIGNATURE_DB,
        "SelfCheck 600",
        "ScanMail yes",
        "ScanArchive yes",
        "AlertExceedsMax yes",
        "AlertEncryptedArchive yes",
        "AlertEncryptedDoc yes",
        "StreamMaxLength 25M",
        "MaxFileSize 25M",
        "MaxScanSize 100M",
        "MaxRecursion 16",
        "MaxFiles 10000",
        "MaxScanTime 120000",
        "ReadTimeout 180",
        "MaxThreads 4",
        "MaxQueue 16",
        "",
    ))
    unit="\n".join((
        "# REVIEW ONLY - no install or activation authority",
        "[Unit]",
        "Description=KMJ Native Mail isolated strict ClamAV scanner",
        "[Service]",
        "Type=exec",
        "User=clamav",
        "Group=clamav",
        "RuntimeDirectory=kmj-mail-native-clamd",
        "RuntimeDirectoryMode=0700",
        "LoadCredential=native-clamd.conf:"+NATIVE_CLAMD_CONFIG,
        "ExecStart=/usr/sbin/clamd --config-file=%d/native-clamd.conf",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "IPAddressDeny=any",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "ReadOnlyPaths="+SIGNATURE_DB,
        "InaccessiblePaths=/run/clamav",
        "UMask=0077",
        "Restart=on-failure",
        "RestartSec=5s",
        "",
    ))
    return {
        "scope":"SOURCE_ONLY_DEDICATED_NATIVE_CLAMD",
        "unit_name":NATIVE_CLAMD_UNIT,
        "config_path":NATIVE_CLAMD_CONFIG,
        "unix_socket":NATIVE_CLAMD_SOCKET,
        "config_text":cfg,
        "service_text":unit,
        "signature_database":SIGNATURE_DB,
        "signature_database_read_only":True,
        "legacy_clamd_socket":LEGACY_CLAMD_SOCKET,
        "legacy_clamd_unchanged":True,
        "no_legacy_scanner_fallback":True,
        "resource_qualification_required":True,
        "proposed_max_threads":4,
        "proposed_max_queue":16,
        "host_mutation":False,
        "public_cutover":False,
    }

def strict_native_scanner():
    """Separate native-only scanner policy, never rewrite the legacy milter.

    Existing ClamAV OnInfected=Quarantine is not sufficient: pinned native
    Milter Modification::Quarantine only inserts an X-Quarantine header.
    An explicit Reject action is required instead. ClamAV skips messages
    larger than its Milter MaxFileSize, so the native SMTP DATA/BDAT limit
    must be strictly smaller, including headroom for protocol overhead.
    The dedicated strict clamd is required; never silently fall back to the
    weaker incumbent scanner. Its effective behavior requires actual QA.
    """
    cfg="\n".join((
        "# REVIEW ONLY - native mail, separate from the incumbent milter",
        "MilterSocket unix:"+NATIVE_MILTER_SOCKET,
        "MilterSocketMode 600",
        "Foreground yes",
        "FixStaleSocket no",
        "ClamdSocket unix:"+NATIVE_CLAMD_SOCKET,
        # FILDES uses an unlinked temporary regular file. Keep the buffer in
        # the dedicated, host-visible 0700 runtime directory so the enforcing
        # clamd AppArmor profile can recognize its received descriptor. Never
        # use the distinct systemd PrivateTmp mount for cross-service FILDES.
        "TemporaryDirectory /run/kmj-mail-native-milter",
        "ReadTimeout 45",
        "MaxFileSize 25M",
        "OnClean Accept",
        "OnInfected Reject",
        "OnFail Defer",
        "AddHeader No",
        "LogInfected Off",
        "LogClean Off",
        "",
    ))
    service="\n".join((
        "# REVIEW ONLY - NOT an install or activation authorization",
        "[Unit]",
        "Description=KMJ Native Mail dedicated reject-on-infection Milter",
        "Requires="+NATIVE_CLAMD_UNIT,
        "After="+NATIVE_CLAMD_UNIT,
        "[Service]",
        "Type=exec",
        "User=clamav",
        "Group=clamav",
        "RuntimeDirectory=kmj-mail-native-milter",
        "RuntimeDirectoryMode=0700",
        "LoadCredential=native-milter.conf:"+NATIVE_MILTER_CONFIG,
        "ExecStart=/usr/sbin/clamav-milter --config-file=%d/native-milter.conf",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "IPAddressDeny=any",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "InaccessiblePaths=/run/clamav",
        "UMask=0077",
        "Restart=on-failure",
        "RestartSec=5s",
        "",
    ))
    return {
        "scope":"SOURCE_ONLY_NATIVE_REJECT_POLICY",
        "config_path":NATIVE_MILTER_CONFIG,
        "unit_name":NATIVE_MILTER_UNIT,
        "unix_socket":NATIVE_MILTER_SOCKET,
        "native_clamd_socket":NATIVE_CLAMD_SOCKET,
        "dedicated_clamd":strict_native_clamd(),
        "config_text":cfg,
        "service_text":service,
        "milter_max_bytes":MILTER_MAX_BYTES,
        "smtp_raw_message_max_bytes":NATIVE_MAX_MESSAGE_BYTES,
        # Native registry MtaStageData has an Expression-valued maxMessageSize.
        # No conditional exemptions for authenticated or local senders.
        "proposed_mta_stage_data_patch":{"maxMessageSize":{
            "else":str(NATIVE_MAX_MESSAGE_BYTES)}},
        "bridge_target_switch_required":True,
        "existing_bridge_negotiation_proves_scanning":False,
        "incumbent_config_unchanged":True,
        "required_clamd_observations":{
            "StreamMaxLength_min_bytes":MILTER_MAX_BYTES,
            "AlertExceedsMax":True,
            "AlertEncryptedArchive":True,
            "AlertEncryptedDoc":True,
            "effective_archive_and_encrypted_content_policy_verified":True,
        },
        "required_qualification":[
            "actual_dedicated_foreground_milter_owner_socket_and_config",
            "actual_clamd_limits_and_fresh_signatures",
            "dedicated_clamd_identity_and_no_legacy_fallback",
            "actual_encrypted_archive_doc_and_scan_limit_rejection",
            "native_clamd_peak_memory_reload_and_cpu_budget_verified",
            "native_clamd_ready_and_signature_reload_verified",
            "no_local_authenticated_or_address_scan_exemptions",
            "native_smtp_max_size_and_data_bdat_boundary_readback",
            "real_clean_accept_and_eicar_5xx_with_no_mailbox_delivery",
            "real_scanner_error_4xx_without_touching_incumbent",
            "oversize_smtp_rejected_before_scan_limit",
            "unscannable_archive_policy_verified",
            "reviewed_bridge_retarget_and_exact_rollback",
            "boot_and_continuous_fence_qualification",
        ],
        "host_mutation":False,
        "public_cutover":False,
    }

def validate_strict_native_scanner(policy):
    need(policy==strict_native_scanner(),"NATIVE_SCANNER_POLICY_DRIFT")
    lines=policy["config_text"].splitlines()
    opts={}
    for line in lines:
        if not line or line.startswith("#"):continue
        key,sep,value=line.partition(" ")
        need(sep and value and key not in opts,"NATIVE_SCANNER_CONFIG_FIELDS")
        opts[key]=value
    need(opts["OnInfected"]=="Reject" and opts["OnFail"]=="Defer"
         and opts["OnClean"]=="Accept" and opts["MaxFileSize"]=="25M"
         and opts["MilterSocket"]=="unix:"+NATIVE_MILTER_SOCKET
         and opts["ClamdSocket"]=="unix:"+NATIVE_CLAMD_SOCKET
         and opts["TemporaryDirectory"]=="/run/kmj-mail-native-milter"
         and not set(opts)&{"LocalNet","AllowList","SkipAuthenticated","VirusAction"},
         "NATIVE_SCANNER_FAIL_CLOSED")
    daemon=policy["dedicated_clamd"]
    scanner={}
    for line in daemon["config_text"].splitlines():
        if not line or line.startswith("#"):continue
        key,sep,value=line.partition(" ")
        need(sep and value and key not in scanner,"NATIVE_CLAMD_CONFIG_FIELDS")
        scanner[key]=value
    need(scanner["LocalSocket"]==NATIVE_CLAMD_SOCKET and
         scanner["LocalSocket"]!=LEGACY_CLAMD_SOCKET and
         scanner["DatabaseDirectory"]==SIGNATURE_DB and
         scanner["StreamMaxLength"]==scanner["MaxFileSize"]=="25M" and
         all(scanner[name]=="yes" for name in ("ScanMail","ScanArchive",
             "AlertExceedsMax","AlertEncryptedArchive","AlertEncryptedDoc")) and
         not set(scanner)&{"TCPSocket","TCPAddr","ExcludePath"} and
         daemon["signature_database_read_only"] is True and
         daemon["no_legacy_scanner_fallback"] is True and
         daemon["resource_qualification_required"] is True,
         "NATIVE_CLAMD_FAIL_CLOSED")
    need(0<policy["smtp_raw_message_max_bytes"]<policy["milter_max_bytes"]
         and policy["proposed_mta_stage_data_patch"]==
             {"maxMessageSize":{"else":str(policy["smtp_raw_message_max_bytes"])}},
         "NATIVE_SCANNER_SIZE_BOUND")
    return policy

def nginx_jmap_location():
    return "\n".join([
        "# REVIEW-ONLY location. To be integrated with an existing HTTPS vhost",
        "# that has a public certificate for "+MAIL_HOST+".",
        "# Nginx backend CA is the candidate PRIVATE CA (public cert, never private key).",
        "# never a private key, to an owner-approved readable nginx path.",
        "location ^~ /jmap/ {",
        "    client_max_body_size 32m;",
        "    proxy_http_version 1.1;",
        "    proxy_pass https://"+API_BACKEND+";",
        "    proxy_ssl_verify on;",
        "    proxy_ssl_verify_depth 2;",
        "    proxy_ssl_trusted_certificate /etc/nginx/kmj-mail-candidate-backend-ca.pem;",
        "    proxy_ssl_server_name on;",
        "    proxy_ssl_name "+MAIL_HOST+";",
        "    proxy_set_header Host "+MAIL_HOST+";",
        "    proxy_set_header X-Forwarded-Proto https;",
        "    proxy_set_header X-Forwarded-For $remote_addr;",
        "    proxy_redirect off;",
        "}",
        "",
    ])
def public_certificate_handoff_plan():
    # Host-local, owner-signed future handoff only. The private candidate
    # keeps its pinned internal CA on 38443 until separately authorized.
    # Public mail listeners must get a publicly trusted certificate whose
    # full chain and matched key are mounted into Stalwart's allowed scope.
    # No certificate bytes or key material are part of this source plan.
    cert_dir="/etc/kmj-mail-engine/production-candidate/public-tls"
    cert={
        "certificate":{"@type":"File","filePath":cert_dir+"/fullchain.pem"},
        "privateKey":{"@type":"File","filePath":cert_dir+"/privkey.pem"},
    }
    return {
        "scope":"OWNER_SIGNED_PUBLIC_CERT_HANDOFF_PROPOSAL_NOT_ACTIVE",
        "hostname":MAIL_HOST,
        "certificate_object":cert,
        "default_selection_field":"SystemSettings.defaultCertificateId",
        "default_selection_requires_created_certificate_id":True,
        "source_is_existing_elite_letsencrypt_after_verified_owner_handoff":True,
        "private_backend_tls_ca_unchanged":True,
        "private_backend_ca_copy_public_only_for_nginx":True,
        "require_effective_service_file_access_and_landlock_readback":True,
        "require_pinned_cert_and_key_match":True,
        "require_public_no_sni_and_sni_name_handshake":True,
        "require_unambiguous_default_and_no_stale_private_cert_selection":True,
        "require_cert_renewal_hook_and_reload_readback":True,
        "require_independent_review_and_exact_owner_signature":True,
        "public_cutover":False,
        "host_mutation":False,
    }

def proof_requirements():
    return [
        "dedicated_registry_listeners_exact_readback",
        "reviewed_nonroot_landlock_extra_bind_ports",
        "trusted_proxy_only_uid_firewall_confirmed",
        "real_client_ip_spf_antiabuse_preservation",
        "public_mail_hostname_certificate_pinned_and_renewal_verified",
        "public_no_sni_default_certificate_verified",
        "public_jmap_urls_not_loopback",
        "nginx_https_routes_auth_upload_download_checked",
        "existing_postfix_queue_and_root_config_backup",
        "public_port25_owner_handoff_reversible",
        "real_external_sender_spam_malware_and_no_relay",
        "clamav_milter_installed_running_loopback_7357",
        "nonroot_stalwart_landlock_connect_7357_verified",
        "mta_milter_registry_exact_readback",
        "dedicated_native_milter_reject_not_header_only_quarantine",
        "native_smtp_size_bounded_below_scanner_and_stream_limits",
        "scanner_limit_and_exclusion_policy_verified",
        "native_clamd_isolated_reuses_readonly_signatures_no_legacy_fallback",
        "native_clamd_resource_budget_and_signature_reload_verified",
        "native_clamd_encrypted_archive_doc_and_limit_alerts_verified",
        "reviewed_bridge_retarget_and_exact_rollback",
        "smtp_milter_unavailable_tempfail_not_accept",
        "smtp_milter_eicar_reject_and_clean_accept_actual_ingest",
        "built_in_spam_filter_enabled_and_authenticated_source_ip",
        "independent_review_exact_source_and_owner_activation",
    ]
def plan():
    l=listeners();cfg=haproxy_config();ng=nginx_jmap_location();av=clamav_milter_spec()
    scanner=validate_strict_native_scanner(strict_native_scanner())
    need(len(l)==4 and len({a for s in l.values() for a in s["bind"]})==4
         and all(a.startswith("127.0.0.1:") for s in l.values() for a in s["bind"])
         and all(s["overrideProxyTrustedNetworks"]=={"127.0.0.1":True} for s in l.values()),
         "DEDICATED_BACKEND_ONLY")
    need(all("bind "+PUBLIC_IP+":"+str(spec[1]) in cfg and
             "server stalwart 127.0.0.1:"+str(spec[2])+" send-proxy-v2" in cfg
             for spec in TCP.values()),"EXACT_HAPROXY_PEERS")
    need("proxy_ssl_verify on;" in ng and
         "proxy_ssl_name "+MAIL_HOST+";" in ng,"JMAP_TLS_VERIFY")
    need(av["host"]=="127.0.0.1" and av["port"]==7357 and
         av["stages"]=={"data":True} and av["tempFailOnError"] is True and
         av["enable"]=={"else":"true"} and
         av["connectTimeout"]=="5s" and av["commandTimeout"]=="15s" and
         av["dataTimeout"]=="60s",
         "CLAMAV_FAIL_CLOSED_MILTER_ONLY")
    return {
        "scope":"SOURCE_ONLY_NOT_DEPLOYED",
        "domain":MAIL_HOST,
        "host_ipv4":PUBLIC_IP,
        "existing_private_listeners_untouched":[3527,3993,38443],
        "proxy_only_bind_ports":sorted(BACKENDS),
        "stalwart_listener_props":l,
        "proposed_clamav_mta_milter":av,
        "proposed_native_scanner_policy":scanner,
        "haproxy_example":cfg,
        "nginx_jmap_location_example":ng,
        "public_certificate_handoff_proposal":public_certificate_handoff_plan(),
        "required_public_url":"https://"+MAIL_HOST,
        "proof_requirements":proof_requirements(),
        "status":"NO_DEPLOYMENT_PERMISSION",
        "will_stop_postfix":False,
        "will_mutate_system":False,
        "will_modify_dns":False,
    }
def main():
    need(sys.argv[1:]==["--offline-preview"],"OFFLINE_PREVIEW_ONLY")
    print(json.dumps(plan(),sort_keys=True))
if __name__=="__main__":
    try:main()
    except BaseException as e:
        reason=str(e) if isinstance(e,Refused) else type(e).__name__
        if not re.fullmatch("[A-Z0-9_]{1,128}",reason):reason=type(e).__name__
        print("KMJ_PUBLIC_FRONTDOOR=BLOCKED_"+reason,file=sys.stderr)
        sys.exit(2)
