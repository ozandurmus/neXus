-- V314 -- Device health thresholds are settings (PO rule 2026-12-02 01:00: an operational value an operator may need to change --
-- a threshold, a window, a limit, a retention -- is a runtime setting with a screen and a CLI command, security_admin, audited,
-- validated, with a safe default; docs/design/SYSTEM_HEALTH_SCREEN_2026_10_20.md state rule).
--
-- Operations > Device health judged a device by three constants of SystemHealthService: CPU p95 above 85 % counts as a day over the
-- threshold, 3 such days in a row make the device Critical, 3 process restarts in one hour make it Attention. They become three
-- columns of the single system_log_settings row (V160), changed by the existing audited PUT /api/v2/config/system-logs
-- (action system_log_settings_write, security_admin) and the CLI command syslog-settings-set. The defaults equal the constants, so a
-- database that is never touched behaves exactly as before. The bounds are the validated range; the service checks the same ones.
--
-- Expand-safe (the migration fence: an older image keeps working while this rolls out): three additive columns with a default and a
-- CHECK; an older image's INSERT/UPDATE of the row names its own columns and leaves these at their stored values. The V160
-- trg_audit_system_log_settings trigger (fn_audit_capture) records every column, so a change is audited with old and new values;
-- the three columns are plain integers and join AuditPresentationAllowlist. Every statement is repeatable (ADD COLUMN IF NOT EXISTS),
-- so the dry run can run the file twice inside one transaction. Dry-run on the live database before deploy is an engineer step:
--   BEGIN;
--   \i V314__system_log_health_thresholds.sql
--   SELECT health_cpu_p95_threshold_percent, health_cpu_days_critical, health_restarts_per_hour_attention FROM system_log_settings;
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V314_system_log_health_thresholds', true);
SELECT set_config('app.action_id', 'system_log_health_thresholds_by_migration', true);

ALTER TABLE system_log_settings
    ADD COLUMN IF NOT EXISTS health_cpu_p95_threshold_percent INTEGER NOT NULL DEFAULT 85
        CHECK (health_cpu_p95_threshold_percent BETWEEN 1 AND 100);
ALTER TABLE system_log_settings
    ADD COLUMN IF NOT EXISTS health_cpu_days_critical INTEGER NOT NULL DEFAULT 3
        CHECK (health_cpu_days_critical BETWEEN 1 AND 7);
ALTER TABLE system_log_settings
    ADD COLUMN IF NOT EXISTS health_restarts_per_hour_attention INTEGER NOT NULL DEFAULT 3
        CHECK (health_restarts_per_hour_attention BETWEEN 1 AND 60);

COMMENT ON COLUMN system_log_settings.health_cpu_p95_threshold_percent IS 'Device health: a stored day whose CPU p95 is above this percent counts as a day over the threshold (1 to 100, default 85).';
COMMENT ON COLUMN system_log_settings.health_cpu_days_critical IS 'Device health: this many consecutive stored days over the CPU threshold make a device Critical; fewer days over is Attention (1 to 7, the health window is 7 days; default 3).';
COMMENT ON COLUMN system_log_settings.health_restarts_per_hour_attention IS 'Device health: this many process restarts (cpwd) within one device-local hour make a Check Point device Attention (1 to 60, default 3).';
