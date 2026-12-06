# Private durable-start guard (source contract only)

The original candidate stays installed, running and non-root. This source
does not install a drop-in, sign a grant, enable a boot target or restart mail.

The independently reviewed owner installation must preserve the ORIGINAL
qualified steady-policy bytes before any replacement, at
/etc/kmj-mail-engine/production-candidate/durable-start/original-steady-policy.json
(root:root 0400, directory 0700). The signed grant.json, grant.sig and real
restore-witness.json belong in the same fixed directory, mode 0400. The
separately verified PGDMP archive must be retained as root:root 0400 under
/var/lib/kmj-mail-engine/production-candidate/durable-evidence/restore-archive.pgdump
(directory 0700). The witness must come from actual isolated restore evidence,
not from this source or synthetic tests. The archive is limited to 1 GiB for
this particular private candidate guard; larger archives require a reviewed
new policy, not an override.

The future installer must bind the exact guard and drop-in to a current
independently approved merged head and the existing historical owner Ed25519
key. The owner signs a grant over the observed pins. Do not enable/install
until actual restore proof and the signed grant have been read back.

The fixed systemd pre-start command runs as root only for the guard. The
original non-root child and its existing filesystem/network/capability
restrictions remain intact. Each start verifies current signed authorization,
loaded unit/drop-in/control PID, original policy, actual archive, exact binary,
private ports and isolated PG role/HBA, then atomically emits only the original
one-hour private steady policy. Revoked, absent, stale or mismatched grant
fails the pre-start command, even while the previous policy is unexpired.

There is no installer or auto-enable authorization in this change. Actual
systemd property formatting, privileged pre-start sandbox behavior, startup
timing, and restart/reboot must be verified on ELITE before acceptance. Public
routing, incumbent transport retirement, and production mailboxes remain
separate gated milestones.

## Preparing actual restore evidence

Owner host receipt identified the original root-only backup at
/root/kmj-mail-precutover.8jTk9JPQ. After independently reviewing and pinning
this exact script, the root operator may run --prepare-original-restore-witness
from a new /run/kmj-mail-durable-prepare-<random>.py (0600). It checks the exact
SHA256SUMS file, copies only the admitted archive to a unique scratch directory,
restores via PostgreSQL 16 with listen_addresses empty and a private Unix
socket, verifies the scratch cluster identity and 29 tables, and stops/removes
only that scratch cluster. It verifies the original live PID and evidence before
and after. Only then does it preserve the fixed root-only original policy,
archive and restore witness. It does not sign, install the startup guard,
restart any existing service or cut over. Actual owner run and readback required.

## Exact-reviewed grant and guard installer

The new elite-private-durable-install.py must be independently reviewed and
merged as unified PR #44, all checks green. Download the exact pinned installer into a
new root:root 0600 /run/kmj-mail-durable-install-<random>.py. Run
--prepare-grant FULL_REVIEWED_HEAD only after actual restore preparation passes.
It verifies the independently reviewed source and root-owned evidence, stages
one 30-day unsigned grant, and never extends a preexisting grant. The owner
must sign those exact bytes with the historical local Ed25519 private key;
keep the resulting grant.sig root:root 0400 in the fixed durable-start directory.
Never send the private key or signature-generation credentials to the browser.
Then --install-signed FULL_REVIEWED_HEAD verifies the signed grant and stages
the exact guard/drop-in, verifies the unit, reloads systemd and confirms the
same running PID. No restart or enable is performed. The new Install section
allows a later separately qualified boot enable. Restart and reboot proof,
actual systemd sandbox behavior, and public cutover remain explicit gates.

### Read-only installed-state recovery

If the first installer output is lost after daemon-reload, use the same
reviewed installer with --inspect-installed FULL_REVIEWED_HEAD. It independently
checks the fixed root-owned guard/drop-in, current signed grant, archive hash,
loaded effective pre-start and non-root main commands, PostgreSQL dependency,
actual candidate PID and loopback listeners. It does not require the old
static/no-drop-in unit state and performs no writes. A passing readback is
not a restart or reboot proof. Never rerun --install-signed to guess the
state of a partially completed install.
