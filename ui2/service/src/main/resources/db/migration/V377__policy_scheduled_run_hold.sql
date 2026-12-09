-- V377 -- a scheduled policy collection that finds its source busy is held durably, not dropped (PO decision record 2026-11-26 Q6
-- safeguard 3, "00/06/12/18 scheduled-run non-starvation", docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md (FROZEN);
-- design section 6.4 point 2, docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md; backlog
-- policy_collection_gaps__scheduled_run_held_when_busy).
--
-- Before this, PolicyCollectionRepository.enqueue returned nothing and did nothing when a policy job of the same source was still REQUESTED, CLAIMED,
-- EXECUTING or RECONCILING, and the scheduled refresh discarded that answer: a manual or earlier run still busy at the window cost the whole
-- window's collection (for Check Point the 00:00 FULL run, the daily hit-count refresh). Now the busy branch of the scheduled request records one row
-- here, and the worker's drain step (every 30 seconds) enqueues the ordinary typed job once the source has no active job, then deletes the row.
--
--   policy_scheduled_run_hold  at most one row per source (source_id is the primary key, the device id token policy_collection_request already uses).
--     mode       CHANGED_ONLY or FULL. FULL is sticky: a later CHANGED_ONLY request never lowers it (the PendingScheduledRunLatch rule).
--     held_at    when the row was first written for this window; kept when later requests merge into it. A hold older than one job window is
--                dropped by the drain, because the next window's own scheduled run supersedes it.
--     merged_at  the last time a request merged into the row.
-- No raw text and no address: a device id token, one of two fixed words and two instants. A hold is never a device command: the job it becomes is the
-- same cp_policy_collect or pan_policy_collect job the scheduled refresh already queues, gate-checked at claim time as today.
--
-- Audit: the table carries trg_audit_policy_scheduled_run_hold (like V354), so a hold written, merged or released names its actor and action.
-- Module roles (the V354 pattern; rule R1 of V363): the rows are written by the worker code that queues the scheduled policy job (the general worker
-- composition today, the policy module's own role once discovery moves) and read by the service; the service never writes them.
-- Additive and repeatable (IF NOT EXISTS, drop-then-create trigger, GRANT is idempotent), so a dry run can run the file twice inside one rolled-back
-- transaction:
--   BEGIN;
--   \i V377__policy_scheduled_run_hold.sql
--   \i V377__policy_scheduled_run_hold.sql
--   SELECT count(*) FROM policy_scheduled_run_hold;   -- 0
--   ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V377_policy_scheduled_run_hold', true);
SELECT set_config('app.action_id', 'policy_scheduled_run_hold_by_migration', true);

CREATE TABLE IF NOT EXISTS policy_scheduled_run_hold (
    source_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
    mode TEXT NOT NULL CONSTRAINT ck_policy_scheduled_run_hold_mode CHECK (mode IN ('CHANGED_ONLY', 'FULL')),
    held_at TIMESTAMPTZ NOT NULL,
    merged_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_policy_scheduled_run_hold_merged_after_held CHECK (merged_at >= held_at)
);
COMMENT ON TABLE policy_scheduled_run_hold IS
    'A scheduled (00/06/12/18) automatic policy collection that found its source busy: one row per source, started by the worker drain once the source has no active policy job, deleted when started, dropped or older than one job window.';
COMMENT ON COLUMN policy_scheduled_run_hold.source_id IS 'Device id token of the management server, as in policy_collection_request.source_id.';
COMMENT ON COLUMN policy_scheduled_run_hold.mode IS 'CHANGED_ONLY or FULL; FULL is sticky and never lowered by a later request.';
COMMENT ON COLUMN policy_scheduled_run_hold.held_at IS 'When the hold was first written for its window; kept when later requests merge.';
COMMENT ON COLUMN policy_scheduled_run_hold.merged_at IS 'When the last request merged into the hold.';

GRANT SELECT, INSERT, UPDATE, DELETE ON policy_scheduled_run_hold TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_policy_scheduled_run_hold ON policy_scheduled_run_hold;
CREATE TRIGGER trg_audit_policy_scheduled_run_hold
    AFTER INSERT OR UPDATE OR DELETE ON policy_scheduled_run_hold
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('source_id');

DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT', 'policy_scheduled_run_hold'),
        ('ui2_policy', 'SELECT, INSERT, UPDATE, DELETE', 'policy_scheduled_run_hold'),
        ('ui2_worker_general', 'SELECT, INSERT, UPDATE, DELETE', 'policy_scheduled_run_hold')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
