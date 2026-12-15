-- V392 -- The system-log collection free-space guard is a setting (PO rule 2026-12-02 01:00: an operational value an operator may need
-- to change -- a threshold, a window, a limit, a retention -- is a runtime setting with a screen and a CLI command, security_admin,
-- audited, validated, with a safe default; DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 5.1 free-space guard, section 5.3 the typed
-- collection settings are one audited row).
--
-- Until now no system-log chunk was written when less than 15 % of the artefact volume was free: a compiled constant of the
-- collectors (reason: the 2026-10-10 disk incident). On 2026-12-13 most Check Point and Palo Alto collections ended STORAGE_REFUSED /
-- ARTEFACT_VOLUME_LOW_SPACE and an operator could neither tune the guard nor see how much space a refused run saw. The guard becomes
-- one column of the single system_log_settings row (V160), changed by the existing audited PUT /api/v2/config/system-logs (action
-- system_log_settings_write, security_admin) and the CLI command syslog-settings-set. The default equals the constant, so a database
-- that is never touched behaves exactly as before. The 5..50 bound is an engineering range, not a policy limit; the service checks the
-- same one. A change applies to later runs only.
--
-- Expand-safe (the migration fence: an older image keeps working while this rolls out): one additive column with a default and a
-- CHECK; an older image's INSERT/UPDATE of the row names its own columns and leaves this one at its stored value. The V160
-- trg_audit_system_log_settings trigger (fn_audit_capture) records every column, so a change is audited with old and new values; the
-- column is a plain integer and joins AuditPresentationAllowlist. Every statement is repeatable (ADD COLUMN IF NOT EXISTS), so the dry
-- run can run the file twice inside one transaction. Dry-run on the live database before deploy is an engineer step:
--   BEGIN;
--   \i V392__system_log_volume_guard_setting.sql
--   \i V392__system_log_volume_guard_setting.sql
--   SELECT min_free_percent FROM system_log_settings;
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V392_system_log_volume_guard_setting', true);
SELECT set_config('app.action_id', 'system_log_volume_guard_setting_by_migration', true);

ALTER TABLE system_log_settings
    ADD COLUMN IF NOT EXISTS min_free_percent INTEGER NOT NULL DEFAULT 15
        CHECK (min_free_percent BETWEEN 5 AND 50);

COMMENT ON COLUMN system_log_settings.min_free_percent IS 'System-log collection free-space guard (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 5.1; PO rule 2026-12-02): no chunk is written when less than this percent of the artefact volume is free (5 to 50, default 15; applies to later runs).';
