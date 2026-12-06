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
2. Preserve legacy mail using exact source and target reconciliation, including
   published originals, internal archives and quarantined unpublished records.
   Inventory all legacy queues, scheduler/worker jobs and retry records.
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

The V3 offline gate now requires application-level authority/fallback fencing
in addition to existing public port ownership checks. V2 reports are refused
rather than silently treated as V3. All results remain advisory: the reviewed
host verifier and actual independent owner approval must prove the observations.
No host or Platform configuration changes are executed by this source.
