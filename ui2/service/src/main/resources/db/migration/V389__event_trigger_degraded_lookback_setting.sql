-- V389 -- event trigger status: the DEGRADED lookback of an event source becomes an operator setting.
--
-- PO rule 2026-12-02 01:00 "configurable, not constant" (operational values an operator may need to change, windows included, are
-- audited security_admin settings with a safe default). Authority: docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md
-- (FROZEN) Q4 fixes the liveness STATES, not the numbers; docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md
-- (RATIFIED) section 2.1. POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md section 7.1 (DRAFT, guidance only) names "last 7 days"; it was
-- a compiled constant (DirectSyslogEventTriggerStatusSource.DEGRADED_WINDOW).
--
-- event_trigger_silence_setting (V380, V386) gains one NOT NULL column with the shipped number as its default, so the singleton row
-- (and an image that does not know the column) keeps working and nothing visible changes until a security administrator edits it:
-- same row, same audit trigger (trg_audit_event_trigger_silence_setting, V380), same security_admin write action
-- (event_trigger_silence_set).
--   degraded_lookback_days  default 7, 1..14  how far back the stored hourly receiver counters are read for the DEGRADED flag
-- The ceiling 14 is the smallest value the counter retention setting accepts (event_intake_counter_setting, 14..90 days): the lookback
-- can never reach past the counters that are kept. The status read clamps to the effective retention anyway and says so.
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V389__event_trigger_degraded_lookback_setting.sql; \i V389__event_trigger_degraded_lookback_setting.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V389_event_trigger_degraded_lookback_setting', true);
SELECT set_config('app.action_id', 'event_trigger_degraded_lookback_setting_by_migration', true);

ALTER TABLE event_trigger_silence_setting
    ADD COLUMN IF NOT EXISTS degraded_lookback_days INTEGER NOT NULL DEFAULT 7
        CONSTRAINT event_trigger_silence_setting_degraded_lookback_check CHECK (degraded_lookback_days BETWEEN 1 AND 14);

COMMENT ON COLUMN event_trigger_silence_setting.degraded_lookback_days IS
    'DEGRADED lookback in days: dropped or unmatched frames in the stored hourly receiver counters of the last N days make a source DEGRADED. Default 7 (design 7.1), 1 to 14 (the smallest counter retention); PO rule 2026-12-02: configurable, not constant.';
