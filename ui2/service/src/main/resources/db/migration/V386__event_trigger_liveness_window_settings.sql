-- V386 -- event trigger status: the relay heartbeat window and the reconnect grace of the source liveness become operator settings.
--
-- PO rule 2026-12-02 01:00 "configurable, not constant" (operational values an operator may need to change, windows included, are
-- audited security_admin settings with a safe default). Authority: docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md
-- (FROZEN) Q4 fixes the liveness STATES, not the numbers; docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md
-- (RATIFIED) section 2.1. POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md section 7.1 (DRAFT, guidance only) names "<= 15 min" and
-- "> 5 min" as examples; they were compiled constants in three places.
--
-- event_trigger_silence_setting (V380) gains two NOT NULL columns with the shipped numbers as their defaults, so the singleton row
-- (and an image that does not know the columns) keeps working and nothing visible changes until a security administrator edits them:
-- same row, same audit trigger (trg_audit_event_trigger_silence_setting, V380), same security_admin write action
-- (event_trigger_silence_set). Columns, not a new table: the audit trigger, the redaction policy of reason and updated_by, the table
-- grants and the ownership row already exist for this singleton; a second table would repeat all four for two numbers.
--   heartbeat_window_minutes  default 15, 2..120  a relay heartbeat older than this is missed (HEARTBEAT_STALE)
--   reconnect_grace_minutes   default 5,  1..60   a persistent TLS source without an open session for longer than this is DISCONNECTED
-- Engineering ranges, not policy limits (the screen warns about the rest). The 7-day DEGRADED lookback is not part of this setting.
-- Every statement is repeatable (IF NOT EXISTS), so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V386__event_trigger_liveness_window_settings.sql; \i V386__event_trigger_liveness_window_settings.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V386_event_trigger_liveness_window_settings', true);
SELECT set_config('app.action_id', 'event_trigger_liveness_window_settings_by_migration', true);

ALTER TABLE event_trigger_silence_setting
    ADD COLUMN IF NOT EXISTS heartbeat_window_minutes INTEGER NOT NULL DEFAULT 15
        CONSTRAINT event_trigger_silence_setting_heartbeat_window_check CHECK (heartbeat_window_minutes BETWEEN 2 AND 120);

ALTER TABLE event_trigger_silence_setting
    ADD COLUMN IF NOT EXISTS reconnect_grace_minutes INTEGER NOT NULL DEFAULT 5
        CONSTRAINT event_trigger_silence_setting_reconnect_grace_check CHECK (reconnect_grace_minutes BETWEEN 1 AND 60);

COMMENT ON COLUMN event_trigger_silence_setting.heartbeat_window_minutes IS
    'Relay heartbeat window in minutes: a heartbeat older than this makes a source HEARTBEAT_STALE. Default 15 (design 7.1), 2 to 120; PO rule 2026-12-02: configurable, not constant.';
COMMENT ON COLUMN event_trigger_silence_setting.reconnect_grace_minutes IS
    'Reconnect grace in minutes: a persistent TLS source without an open session for longer than this is DISCONNECTED. Default 5 (design 7.1), 1 to 60; PO rule 2026-12-02: configurable, not constant.';
