-- V291 -- event-triggered policy collection: the dedicated claim column and the audited kill-switch settings (PO 2026-11-26).
-- Authority: docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md (FROZEN, PO APPROVED) section Q6,
-- safeguard 1 (dedicated claim column, never overloading V168's window_bypass_role) and safeguard 4 (audited
-- security_admin runtime kill-switch: DB-backed event_trigger_settings, global + per-vendor + per-event_source).
-- Column shapes follow design POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md (DRAFT, engineering guidance) section 6.2
-- item 1 only where the FROZEN record is silent: the CHECK on the two allowed values, the actor and capability
-- constraint, the partial index. Nothing here writes a row of jobs: no code sets the exemption yet, so the claim
-- statement's new branch stays inert in production until the submit lane exists.
--   1. jobs gains trigger_window_exemption (EVENT_TRIGGERED_POLICY | EVENT_TRIGGERED_CONFIG), trigger_event_id (UUID),
--      and -- because the claim statement decides the kill-switch in SQL and a jobs row carries neither a vendor nor an
--      event source -- trigger_vendor and trigger_event_source_id (opaque keys of the event_trigger_settings rows that apply
--      to the job). The FROZEN record names the first two; the last two are this lane's addition and are NULL on every
--      existing row. A non-null exemption requires the actor 'system:event-trigger', the Phase 1 capability (cp_policy_collect,
--      Check Point policy collection, CLASS_0 read; the config exemption has no Phase 1 capability, so it cannot be set),
--      the event id, vendor and source, and window_bypass_role NULL.
--   2. A partial index serves the worker's "is any event-triggered job queued" read outside the windows.
--   3. event_trigger_settings: one row per switch (GLOBAL, VENDOR, EVENT_SOURCE), seeded with GLOBAL = off and the Check Point
--      vendor = off, so the default is fail-closed. A claim that finds no row for a level does not claim. The application
--      roles write only through the audited path (tr_audit_event_trigger_settings; the reason and the actor are tier-2
--      redacted); nobody holds DELETE. The key is opaque text, never a secret or an address (a dotted-quad key is refused).
-- No gate row, command, session or frequency changes here (gate_registry.max_frequency is safeguard 2, a separate step).
-- Every statement is repeatable, so the dry run can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V291__event_trigger_claim_column_and_settings.sql; \i V291__event_trigger_claim_column_and_settings.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V291_event_trigger_claim_column_and_settings', true);
SELECT set_config('app.action_id', 'event_trigger_claim_column_and_settings_by_migration', true);

-- One statement, so the ACCESS EXCLUSIVE lock on jobs is taken once (Fable review 2026-12-02, edit 2).
ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS trigger_window_exemption TEXT NULL,
    ADD COLUMN IF NOT EXISTS trigger_event_id UUID NULL,
    ADD COLUMN IF NOT EXISTS trigger_vendor TEXT NULL,
    ADD COLUMN IF NOT EXISTS trigger_event_source_id TEXT NULL;

-- The checks are added NOT VALID (MigrationAdditiveFenceTest): every existing row has the columns NULL, and a NOT VALID
-- check is enforced on every insert and update from the moment it exists. The DO block makes the statement repeatable.
DO $checks$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.jobs'::regclass
            AND conname = 'jobs_trigger_window_exemption_check') THEN
        ALTER TABLE jobs ADD CONSTRAINT jobs_trigger_window_exemption_check
            CHECK (trigger_window_exemption IS NULL
                OR trigger_window_exemption IN ('EVENT_TRIGGERED_POLICY', 'EVENT_TRIGGERED_CONFIG')) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.jobs'::regclass
            AND conname = 'jobs_trigger_window_exemption_scope_check') THEN
        -- IS NOT DISTINCT FROM: a NULL column must fail this check, not pass it (a CHECK passes on NULL).
        ALTER TABLE jobs ADD CONSTRAINT jobs_trigger_window_exemption_scope_check
            CHECK (trigger_window_exemption IS NULL
                OR (trigger_window_exemption = 'EVENT_TRIGGERED_POLICY'
                    AND submitted_by_actor_fingerprint IS NOT DISTINCT FROM 'system:event-trigger'
                    AND capability_id IS NOT DISTINCT FROM 'cp_policy_collect'
                    AND job_type IS NOT DISTINCT FROM 'cp_policy_collect'
                    AND window_bypass_role IS NULL
                    AND trigger_event_id IS NOT NULL
                    AND trigger_vendor IS NOT DISTINCT FROM 'CHECK_POINT'
                    AND trigger_event_source_id IS NOT NULL)) NOT VALID;
    END IF;
END
$checks$;

CREATE INDEX IF NOT EXISTS jobs_event_trigger_requested ON jobs (capability_id)
    WHERE state = 'REQUESTED' AND trigger_window_exemption IS NOT NULL;

COMMENT ON COLUMN jobs.trigger_window_exemption IS
    'PO 2026-11-26 Q6: EVENT_TRIGGERED_POLICY | EVENT_TRIGGERED_CONFIG marks a job the claim statement may select outside 00/06/12/18 while the kill-switch rows are on and outside the 01:45-03:00 blackout; NULL = window-bound. Never window_bypass_role.';
COMMENT ON COLUMN jobs.trigger_event_id IS 'PO 2026-11-26 Q6: the event that triggered this job (opaque id); NULL for every other job.';
COMMENT ON COLUMN jobs.trigger_vendor IS 'V291: opaque VENDOR key of the event_trigger_settings row the claim statement reads for this job.';
COMMENT ON COLUMN jobs.trigger_event_source_id IS 'V291: opaque EVENT_SOURCE key of the event_trigger_settings row the claim statement reads for this job.';

CREATE TABLE IF NOT EXISTS event_trigger_settings (
    level TEXT NOT NULL CHECK (level IN ('GLOBAL', 'VENDOR', 'EVENT_SOURCE')),
    setting_key TEXT NOT NULL CHECK (setting_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
        AND setting_key !~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'),
    enabled BOOLEAN NOT NULL DEFAULT false,
    reason TEXT NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 8 AND 500),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (level, setting_key),
    CONSTRAINT event_trigger_settings_global_key_check CHECK (level <> 'GLOBAL' OR setting_key = 'GLOBAL')
);
COMMENT ON TABLE event_trigger_settings IS
    'Runtime kill-switch of event-triggered policy collection (PO 2026-11-26 Q6 safeguard 4): GLOBAL, per VENDOR and per EVENT_SOURCE. A missing row or a missing level means off. Changed only through the audited security_admin path.';
COMMENT ON COLUMN event_trigger_settings.setting_key IS 'Opaque identifier (GLOBAL for the global row; the vendor key; the event source id). Never a secret or an address.';
COMMENT ON COLUMN event_trigger_settings.reason IS 'The reason given for the last change (8 to 500 characters); tier-2 redacted in the audit log.';

-- Classified before the first row is written, so the seed's audit row already carries the digest, not the text.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('event_trigger_settings', 'reason', 2, 'operator free text (event trigger switch reason)'),
    ('event_trigger_settings', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_event_trigger_settings ON event_trigger_settings;
CREATE TRIGGER tr_audit_event_trigger_settings
    AFTER INSERT OR UPDATE OR DELETE ON event_trigger_settings
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('setting_key');

GRANT SELECT, INSERT, UPDATE ON event_trigger_settings TO ui2_app;

-- Module roles: every role that runs the claim statement must read the table (PostgreSQL checks the privilege of every
-- relation in a statement's plan, whichever CASE branch runs), so all of them get SELECT; ui2_service also changes rows.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE'),
        ('ui2_policy', 'SELECT'),
        ('ui2_packet_analysis', 'SELECT'),
        ('ui2_backup', 'SELECT'),
        ('ui2_inventory', 'SELECT'),
        ('ui2_diagnostics', 'SELECT'),
        ('ui2_failover', 'SELECT'),
        ('ui2_configuration', 'SELECT'),
        ('ui2_scheduler', 'SELECT'),
        ('ui2_script_runner', 'SELECT'),
        ('ui2_worker_general', 'SELECT')
    ) AS g(role_name, privs)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.event_trigger_settings TO %I', v_rec.privs, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- Seeded after the trigger exists, so the audit log records where the initial state came from. Both rows are OFF: the
-- default is fail-closed until a security_admin turns a level on (and the event-source rows come with enrollment).
INSERT INTO event_trigger_settings (level, setting_key, enabled, reason, updated_by) VALUES
    ('GLOBAL', 'GLOBAL', false, 'Seeded OFF: fail-closed default (PO 2026-11-26 Q6 safeguard 4)', 'migration:V291'),
    ('VENDOR', 'CHECK_POINT', false, 'Seeded OFF: fail-closed default (PO 2026-11-26 Q6 safeguard 4)', 'migration:V291')
ON CONFLICT (level, setting_key) DO NOTHING;
