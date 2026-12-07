# KMJ Mail Engine — one authoritative mail system

Owner decision, 06122026 IST: replace the legacy KMJ mail transport with the
new native Mail Engine. Do not maintain two live authorities or silently
fall back to the old KMJ SMTP/Brevo delivery route. Preserve old mail data,
quarantine and rollback artifacts; retirement is not authorization to erase
history or backups. Scope: KMJ Mail transport only; unrelated host services
must not be removed.

## Gated sequence

1. Qualify the exact signed private engine and durable restart. Prove backup
   restore and owner/staff native account mapping. Native health and UI source
   tests do not prove mail submission or Internet delivery.
2. Choose an explicitly authorized history mode. The default import path
   requires exact source and target reconciliation. For fresh native mailboxes,
   backup-only preservation requires exact release-bound owner authorization,
   complete legacy data for every owner, published projections, original MIME
   and unpublished quarantine reconciled against independently restored
   encrypted offsite backups. Verify the clean native mailbox baseline and
   exclude legacy messages from live import. Do not erase historical data.
   Both paths retain source history read-only and reconcile all legacy queues,
   scheduler/worker jobs and retry records. New or outstanding deliveries are
   never discarded as historical mail.
3. Prepare a reviewed atomic Main Platform transport switch and rollback plan.
   Verify the native-only owner/staff workflows privately; prevent dual dispatch.
4. With separate exact-release owner authorization, quiesce legacy dispatch,
   reconcile outstanding deliveries, and switch the public mail listener and
   Platform authority together. Keep rollback available; do not accept a
   separate fallback transport while native authority is active.
5. Prove actual external send/receive, DKIM/SPF/DMARC, authenticated submission,
   mailbox isolation, integrated antimalware/spam policy and queue reconciliation.
6. After the observation window and exact retirement approval, disable old
   Postfix/OpenDKIM transport, old dispatch workers/retries and automatic starts.
   Reverify that KMJ Mail Engine alone owns the mail routes. Retain old
   configuration/data and independently verified offsite backups read-only.
   Package uninstall is a distinct later action, with dependency and recovery
   checks; no automatic purge of legacy messages, archives or backups.

The V4 offline gate explicitly binds the history mode and its exact evidence
keys, without changing application authority, public port, delivery or
retirement requirements. V2 and V3 reports are refused rather than silently
treated as V4. In backup-only mode the published projection reconciliation
is against the restored complete source backup, not a claim of live import.
The clean target baseline is a retained pre-handoff witness, not a demand
that the new mailbox remain empty after accepting real mail. All results remain advisory: the reviewed
host verifier and actual independent owner approval must prove the observations.
No host or Platform configuration changes are executed by this source.
