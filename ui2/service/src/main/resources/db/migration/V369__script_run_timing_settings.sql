-- V369: Script Execution run timing settings (SCRIPT_EXECUTION_CONTRACT.md section 3.4 "catch-up window 1 h" and section 2
-- "timeout_s at most 3600, the shipped default for a new script is 300"; PO 2026-12-02 01:00 configurable-not-constant
-- rule: runtime settings with a screen and a CLI, security_admin, audited, validated, safe default). Two columns on the
-- one row V338 created:
--   catch_up_window_seconds  the scheduler starts a missed slot only while the miss is younger than this; older misses are
--                            dropped, never replayed. 3600 (the contract value) is the default AND the ceiling: an operator
--                            can only tighten it; a longer replay after an outage is a Product Owner decision. The floor of
--                            60 is the scheduler tick.
--   default_timeout_seconds  the timeout a new script starts with when its create names none. 300 is the default, 30 to 3600.
-- Additive (NOT NULL with a default, so an old image that never names the columns keeps working) and repeatable (IF NOT
-- EXISTS), so the dry run can run the file twice in one rolled-back transaction. The V338 audit trigger records every write
-- with the actor and action id; the grants V338 gave ui2_app, ui2_service and ui2_scheduler are table-level and cover the
-- new columns.
SELECT set_config('app.actor_fingerprint', 'migration:V369_script_run_timing_settings', true);
SELECT set_config('app.action_id', 'script_execution_settings_by_migration', true);

ALTER TABLE script_execution_settings
    ADD COLUMN IF NOT EXISTS catch_up_window_seconds INTEGER NOT NULL DEFAULT 3600
        CONSTRAINT ck_script_execution_settings_catch_up_window CHECK (catch_up_window_seconds BETWEEN 60 AND 3600);
ALTER TABLE script_execution_settings
    ADD COLUMN IF NOT EXISTS default_timeout_seconds INTEGER NOT NULL DEFAULT 300
        CONSTRAINT ck_script_execution_settings_default_timeout CHECK (default_timeout_seconds BETWEEN 30 AND 3600);

COMMENT ON COLUMN script_execution_settings.catch_up_window_seconds IS
    'Scheduler catch-up window in seconds: a missed scheduled slot younger than this is still started, an older one is dropped and never replayed. Default 3600 (the contract value, also the ceiling), 60 to 3600; read by the scheduler once a minute.';
COMMENT ON COLUMN script_execution_settings.default_timeout_seconds IS
    'Timeout in seconds a new script starts with when its create names none. Default 300, 30 to 3600 (an explicit timeout_s on a script stays 1 to 3600).';
