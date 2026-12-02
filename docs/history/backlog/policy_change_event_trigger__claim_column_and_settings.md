# Event trigger safeguards 1 and 4: dedicated claim column (jobs.trigger_window_exemption) and the audited kill-switch settings table, claim SQL

status: done · target: docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md (FROZEN)

## Authority (2026-12-01)

The design (`POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md`, §6.2 included) is `DRAFT -- DO NOT FREEZE` and is
not cited as authority. The implementation authority is the FROZEN record
`PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md`, §1.1 `Q6`, whose approval reads: "A single bundled
`EVENT_TRIGGERED` operational amendment authorizing event-triggered `CLASS_0` read-only policy collection outside
`00/06/12/18` windows **only** with all six safeguards enforced together".

- (a) Claim-statement branch for event-triggered jobs (`CASE WHEN trigger_window_exemption IS NOT NULL ...` in
  `JooqJobLeaseDao.CLAIM_SQL` and `ClaimStatementText.SQL`) - `Q6` safeguard 1: "**Dedicated Claim Column
  (`jobs.trigger_window_exemption`):** Nullable `jobs.trigger_window_exemption` (`EVENT_TRIGGERED_POLICY`,
  `EVENT_TRIGGERED_CONFIG`) + `jobs.trigger_event_id UUID` + partial index in `JooqJobLeaseDao.CLAIM_SQL` and
  `ClaimStatementText.SQL` (never overloading admin `jobs.window_bypass_role` from `V168`)."
- (b) Kill-switch rows read inside the claim (`event_trigger_settings` GLOBAL, VENDOR, EVENT_SOURCE; a missing row is
  no claim) - `Q6` safeguard 4: "**Audited `security_admin` Runtime Kill-Switch:** DB-backed `event_trigger_settings`
  switch (global + per-vendor + per-`event_source`) halting new submissions and unclaimed `trigger_window_exemption`
  claims immediately without pod restart."
- (c) Backup-blackout exclusion at claim (statement parameters 10 and 11, `EventTriggerWindowGuard`
  `BACKUP_BLACKOUT_START`/`END` of the claim day in `Europe/Istanbul`) - `Q6` safeguard 3: "**`01:45–03:00` Backup
  Blackout & `00/06/12/18` Non-Starvation:** Hard blackout from `01:45–03:00 Europe/Istanbul` (and while any
  `cp_mds_export` or backup job is non-terminal on that target, recording `DEFERRED_BACKUP_WINDOW`) ...". The
  per-target non-terminal-backup part and the non-starvation latch are not in the claim; they stay open under
  `policy_change_event_trigger__scheduling_safeguards`.

Conditions and gaps for the PO, not resolved here:

- Sequencing: the FROZEN record §2 says "No SQL migration, `gate_registry` row, Kubernetes manifest, or `nftables`
  edit is committed by this decision record; those follow in dedicated implementation steps once the 1-day fact check
  settles `Q1`/`Q9`." V291 is a SQL migration and `policy_change_event_trigger__fact_check` is still planned.
- `jobs.trigger_vendor` and `jobs.trigger_event_source_id` are not named in safeguard 1; they exist only so the claim
  can select the per-vendor and per-`event_source` rows safeguard 4 names.
- "All six safeguards enforced together": safeguards 2, 3 (submit path), 5 and 6 (live pilot) are not complete. No
  code path sets `trigger_window_exemption`, so no job uses the branch yet; a producer of exempt jobs must not ship
  before the other safeguards.

Resolution (2026-12-02): the sequencing gap and the two supporting columns are settled by
`docs/design/PO_DECISION_RECORD_2026_11_30_EVENT_TRIGGER_CP_PILOT_FACT_CHECK_WAIVER.md` (RATIFIED, PO APPROVED
2026-11-30 23:45), which also names the actor `system:event-trigger` and keeps the live switch OFF until the PO turns
it on. "All six safeguards enforced together" still holds a producer of exempt jobs back.

## Deploy order and rollback (Fable review 2026-12-02, edit 3)

- Migrate first, then roll the pods. The `trigger_window_exemption` reference sits inside the shared claim statement,
  so a new image against a schema without V291 fails every claim, for every job type, not only exempt ones. The
  previous image runs unaffected against the migrated schema (V291 is additive).
- Rollback is forward only: roll the image back; leave the schema. A schema revert, if ever wanted, is a new forward
  migration that drops the partial index, the two CHECK constraints, the four columns and `event_trigger_settings`,
  applied only after the old image is live.

## Tests (2026-12-01)

- Fail closed with an empty `event_trigger_settings` table, and ordinary jobs (`trigger_window_exemption` NULL)
  claimed in the same order with the same window-end stamp whether the rows are absent, all on or all off:
  `EventTriggerClaimColumnPostgresTest.withNoSettingsRowsAtAllAnExemptJobIsNeverClaimed` and
  `anOrdinaryJobIsClaimedExactlyAsBeforeWhateverTheSettingsRows`.
- `ClaimIsAtomicNoReadThenWriteTest` select count 12 (was 9; +3 kill-switch reads) and `JobWindowAdmissionTest`
  03:00 binding frequency 4 (was 3; the blackout end binds the same instant) stay exact, with the reason in a comment.
- The preview e2e (`tools/e2e/hosta_preview_e2e.py`) fills parameters 10 and 11 from `EventTriggerWindowGuard`.
