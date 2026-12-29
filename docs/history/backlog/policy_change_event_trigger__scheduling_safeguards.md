# After the fact check: Q6 safeguards 1-3 - done when the migration and claim SQL tests are on main

status: planned · target: PO record 2026-11-26

2026-12-01: safeguards 1 (dedicated claim column jobs.trigger_window_exemption/trigger_event_id, partial index, claim SQL in JooqJobLeaseDao.CLAIM_SQL and ClaimStatementText.SQL with the 01:45-03:00 blackout) and 4 (audited event_trigger_settings kill-switch table, seeded GLOBAL off; EventTriggerSettingsService/JooqEventTriggerSettingsRepository, no HTTP route) are delivered by policy_change_event_trigger__claim_column_and_settings (V291). No code path sets the exemption yet. Still open here: safeguard 2 (gate_registry.max_frequency amendments and rate caps, separate PO-authorised step) and safeguard 3 (blackout/non-starvation scheduling in the submit path).

2026-12-09: safeguard 3 (backup blackout, pre-window guard, source busy, sticky pending_scheduled_run latch) is built as policy_change_event_trigger__safeguard3_blackout; this item stays open for safeguard 2 (gate_registry.max_frequency / rate cap, separate PO step).

2026-12-24 backlog truth: waits for PO decision. Only safeguard 2 (gate_registry max_frequency / rate cap) is left; it is a separate PO step.

2026-12-29 backlog truth audit: PARTLY. Missing: Safeguard 2 (frequency cap on the gate row) only; a PO-authorised step. On main: V291; EventTriggerClaimColumnPostgresTest, EventTriggerPolicyRunnerPostgresTest. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
