#!/usr/bin/python3
"""Offline-only CLAMAV Milter Unix -> TCP loopback adapter contract.

Official systemd-socket-proxyd supports a TCP socket activated front end
and UNIX-domain destination. Existing ClamAV milter runs on
/run/clamav/clamav-milter.ctl, with ClamdSocket unix:.../clamd.ctl, and Postfix
continues to use OpenDKIM on 127.0.0.1:8891. Therefore DO NOT rewrite the
existing milter, ClamAV or Postfix configurations.

This module ONLY renders template text and root-admission requirements. It
never installs, starts, restarts or stops a systemd unit or modifies mail
delivery or credentials. The independently approved installer must verify
existing socket identity, real file ownership and modes, exact root unit
presence/absence and schema pins, bounded TCP connect, actual DATA-stage
EICAR 5xx, scanner outage 4xx and original mail service health.

The socket is intentionally bound to 127.0.0.1 ONLY, isolated from public
Internet and from the signed staging process.
"""
import json
import re
import sys

NAME="kmj-mail-clamav-bridge"
ORIGINAL_UNIX="/run/clamav/clamav-milter.ctl"
BACKEND_CLAMD="/run/clamav/clamd.ctl"
LISTEN="127.0.0.1:7357"
PROXYD="/usr/lib/systemd/systemd-socket-proxyd"
SOCKET_PATH="/etc/systemd/system/"+NAME+".socket"
SERVICE_PATH="/etc/systemd/system/"+NAME+".service"
class Refused(ValueError):pass
def need(ok,code):
    if not ok:raise Refused(code)
def socket_unit():
    return "\n".join([
        "# SOURCE ONLY - never copy without exact reviewed ELITE admission",
        "[Unit]",
        "Description=KMJ Mail ClamAV Milter local-only TCP bridge",
        "Requires=clamav-milter.service",
        "After=clamav-milter.service",
        "ConditionPathExists="+ORIGINAL_UNIX,
        "[Socket]",
        "ListenStream="+LISTEN,
        "Accept=no",
        "NoDelay=yes",
        "Service="+NAME+".service",
        "FreeBind=no",
        "[Install]",
        "WantedBy=sockets.target",
        "",
    ])
def service_unit():
    return "\n".join([
        "# SOURCE ONLY - never copy without exact reviewed ELITE admission",
        "[Unit]",
        "Description=KMJ Mail Milter UNIX-socket forwarding worker",
        "Requires="+NAME+".socket",
        "After="+NAME+".socket",
        "Requires=clamav-milter.service",
        "After=clamav-milter.service",
        "[Service]",
        "Type=notify",
        "User=clamav",
        "Group=clamav",
        "ExecStart="+PROXYD+" --connections-max=64 "+ORIGINAL_UNIX,
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateNetwork=yes",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "UMask=0077",
        "",
    ])
def admission_checks():
    return [
        "owner_verified_elite_host_and_public_mail_route",
        "independent_exact_sha_approved_pr_ci",
        "existing_postfix_opendkim_staging_active",
        "original_postfix_smtp_milters_unchanged",
        "clamav_daemon_milter_active_and_owned_unix_socket",
        "original_clamav_milter_unix_identity_readback",
        "milter_user_clamav_can_connect_to_unix_socket",
        "real_scanner_is_up_and_current_signatures",
        "systemd_socket_proxyd_binary_is_expected_root_owned_executable",
        "loopback_tcp7357_free_ipv4_and_ipv6_not_public",
        "new_units_absent_or_exactly_identical_never_overwrite",
        "root_only_atomic_unit_install_and_reload_with_rollback",
        "systemd_analyze_verify_both_units",
        "unit_socket_127_0_0_1_only",
        "unix_milter_config_not_modified",
        "clamav_daemon_and_milter_not_restarted",
        "postfix_opendkim_and_staging_not_restarted",
        "tcp_to_existing_unix_milter_handshake_verified",
        "milter_unavailable_rejects_or_4xx_and_never_silent_accept",
        "private_stalwart_real_data_eicar_test_then_clean_accept",
        "new_public_mail_handoff_requires_separate_review_and_proof",
        "owner_rollback_retains_postfix_open_dkim_clamav_backup",
    ]
def preview():
    sk=socket_unit();sv=service_unit()
    need("ListenStream="+LISTEN in sk and
         "ListenStream=0.0.0.0" not in sk and "ListenStream=[::]" not in sk and
         ORIGINAL_UNIX in sv and
         PROXYD in sv and "User=clamav" in sv and "PrivateNetwork=yes" in sv and
         "ExecStart=/usr/bin/bash" not in sv and "ExecStart=/bin/sh" not in sv,
         "ISOLATED_BRIDGE_CONTRACT")
    return {
        "scope":"SOURCE_ONLY_NO_HOST_MUTATION",
        "socket_unit_path":SOCKET_PATH,
        "service_unit_path":SERVICE_PATH,
        "socket_unit":sk,
        "service_unit":sv,
        "existing_clamav_unix_path":ORIGINAL_UNIX,
        "existing_clamd_unix_path":BACKEND_CLAMD,
        "proposed_stalwart_milter_host":"127.0.0.1",
        "proposed_stalwart_milter_port":7357,
        "owner_review_preconditions":admission_checks(),
        "modifies_postfix":False,
        "modifies_opendkim":False,
        "modifies_clamav_milter_config":False,
        "activates_a_service":False,
        "opens_public_port":False,
        "status":"REVIEW_AND_HOST_ADMISSION_REQUIRED",
    }
def main():
    need(sys.argv[1:]==["--offline-preview"],"OFFLINE_PREVIEW_ONLY")
    print(json.dumps(preview(),sort_keys=True))
if __name__=="__main__":
    try:main()
    except BaseException as exc:
        code=str(exc) if isinstance(exc,Refused) else type(exc).__name__
        if not re.fullmatch("[A-Z0-9_]{1,128}",code):code=type(exc).__name__
        print("KMJ_CLAMAV_LOOPBACK_BRIDGE=BLOCKED_"+code,file=sys.stderr)
        sys.exit(2)
