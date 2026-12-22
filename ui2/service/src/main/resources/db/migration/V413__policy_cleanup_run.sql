-- V413 -- Policy Insights cleanup workflows step 7: the cleanup run ledger, the stage gate settings and the Flow 7 settings.
-- Authority: docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md (FROZEN) sections 3, 4, 12.1 and 16 step 7;
-- docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md (Q3, Q4, Q5, Q18, Q19, Q27). W0 only: these
-- tables record what an operator approved and what a later collection showed. Nothing here is a command, a credential or a device
-- reference, and no row is ever executed by this product.
-- Two tables:
--   1. policy_cleanup_run        the header: flow, scope, parameters, the snapshot pin and the stored lifecycle state.
--   2. policy_cleanup_run_step   the append-only chain: scope, selection, action (linked V344 proposal), report (run id and
--                                SHA-256, chained to the previous report step), observation pins and close.
-- The run holds identifiers, closed words, counts, dates, digests and hit-counter numbers only. Rule names and addresses stay in
-- the stored snapshot and the V344 proposal items; an override reason is the proposal item's decision_reason, never a run column.
-- Stored states: OPEN, STAGE_APPROVED, CLOSED_COMPLETE, CLOSED_PARTIAL, CANCELLED. The phases WAITING_OBSERVATION,
-- WAITING_PERIOD and GATE_READY are derived at read time from the stored observations and the latest complete collection.
-- policy_id and report_run_id are deliberately not foreign keys: snapshots are replaced and report runs age out; the chain
-- must outlive them. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V413_policy_cleanup_run', true);
SELECT set_config('app.action_id', 'policy_cleanup_run_by_migration', true);

-- Settings (Q5, Q27): additive columns on the one-row V360 table; the V360 audit trigger captures every change.
ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS cleanup_wait_days INTEGER NOT NULL DEFAULT 7
    CONSTRAINT ck_policy_schedule_settings_cleanup_wait_days CHECK (cleanup_wait_days BETWEEN 1 AND 90);
ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS disabled_cleanup_enabled BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS disabled_cleanup_days INTEGER NOT NULL DEFAULT 90
    CONSTRAINT ck_policy_schedule_settings_disabled_cleanup_days CHECK (disabled_cleanup_days BETWEEN 1 AND 3650);

CREATE TABLE IF NOT EXISTS policy_cleanup_run (
    run_id UUID PRIMARY KEY,
    correlation_id UUID NOT NULL,
    product_module TEXT NOT NULL DEFAULT 'policy' CHECK (product_module = 'policy'),
    flow TEXT NOT NULL CHECK (flow IN ('UNUSED', 'LONG_DISABLED')),
    policy_id TEXT NOT NULL CHECK (char_length(policy_id) BETWEEN 1 AND 200),
    source_id TEXT NOT NULL CHECK (char_length(source_id) BETWEEN 1 AND 200),
    container_id TEXT NOT NULL CHECK (char_length(container_id) BETWEEN 1 AND 200),
    vendor TEXT NOT NULL CHECK (vendor IN ('CP', 'PAN')),
    threshold_days INTEGER NOT NULL CHECK (threshold_days BETWEEN 1 AND 3650),
    wait_days INTEGER NOT NULL CHECK (wait_days BETWEEN 1 AND 90),
    snapshot_collected_at TIMESTAMPTZ NOT NULL,
    snapshot_complete BOOLEAN NOT NULL,
    snapshot_sha256 BYTEA NOT NULL CHECK (octet_length(snapshot_sha256) = 32),
    counters_collected_at TIMESTAMPTZ,
    state TEXT NOT NULL CHECK (state IN ('OPEN', 'STAGE_APPROVED', 'CLOSED_COMPLETE', 'CLOSED_PARTIAL', 'CANCELLED')),
    close_reason TEXT CHECK (close_reason IS NULL OR char_length(close_reason) BETWEEN 10 AND 2000),
    created_by TEXT NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_by TEXT CHECK (closed_by IS NULL OR char_length(closed_by) BETWEEN 1 AND 200),
    closed_at TIMESTAMPTZ,
    CONSTRAINT policy_cleanup_run_unused_floor CHECK (flow <> 'UNUSED' OR threshold_days >= 90),
    CONSTRAINT policy_cleanup_run_closed_has_actor CHECK ((state IN ('CLOSED_COMPLETE', 'CLOSED_PARTIAL', 'CANCELLED'))
        = (closed_by IS NOT NULL AND closed_at IS NOT NULL)),
    CONSTRAINT policy_cleanup_run_cancel_has_reason CHECK (state <> 'CANCELLED' OR close_reason IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS policy_cleanup_run_policy ON policy_cleanup_run(policy_id, created_at DESC);
CREATE INDEX IF NOT EXISTS policy_cleanup_run_open ON policy_cleanup_run(state) WHERE state = 'STAGE_APPROVED';
COMMENT ON TABLE policy_cleanup_run IS
    'Header of one Policy Insights cleanup run (W0): flow, package scope, parameters, the snapshot pin and the stored state. Records approvals and observed outcomes only; nothing is executed against any device.';

CREATE TABLE IF NOT EXISTS policy_cleanup_run_step (
    step_id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES policy_cleanup_run(run_id),
    seq INTEGER NOT NULL CHECK (seq >= 1),
    kind TEXT NOT NULL CHECK (kind IN ('SCOPE', 'SELECTION', 'ACTION', 'REPORT', 'FINAL_REPORT', 'OBSERVATION', 'CLOSE')),
    stage SMALLINT CHECK (stage IS NULL OR stage BETWEEN 0 AND 9),
    proposal_id UUID REFERENCES policy_change_proposal(proposal_id),
    report_run_id UUID,
    report_sha256 BYTEA CHECK (report_sha256 IS NULL OR octet_length(report_sha256) = 32),
    report_generated_at TIMESTAMPTZ,
    report_expires_at TIMESTAMPTZ,
    previous_step_id UUID REFERENCES policy_cleanup_run_step(step_id),
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail_json) = 'object'
        AND octet_length(detail_json::text) <= 2000000
        AND detail_json::text !~ '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'),
    actor TEXT NOT NULL CHECK (char_length(actor) BETWEEN 1 AND 200),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    product_module TEXT NOT NULL DEFAULT 'policy' CHECK (product_module = 'policy'),
    CONSTRAINT policy_cleanup_run_step_seq UNIQUE (run_id, seq),
    CONSTRAINT policy_cleanup_run_step_action_has_proposal CHECK (kind <> 'ACTION' OR (proposal_id IS NOT NULL AND stage >= 1)),
    CONSTRAINT policy_cleanup_run_step_report_has_digest CHECK (kind NOT IN ('REPORT', 'FINAL_REPORT')
        OR (report_run_id IS NOT NULL AND report_sha256 IS NOT NULL AND report_generated_at IS NOT NULL))
);
-- One approval and one recorded report per stage; one final report per run (a later print is a reprint, never a new link).
CREATE UNIQUE INDEX IF NOT EXISTS policy_cleanup_run_step_one_action ON policy_cleanup_run_step(run_id, stage) WHERE kind = 'ACTION';
CREATE UNIQUE INDEX IF NOT EXISTS policy_cleanup_run_step_one_report ON policy_cleanup_run_step(run_id, stage) WHERE kind = 'REPORT';
CREATE UNIQUE INDEX IF NOT EXISTS policy_cleanup_run_step_one_final ON policy_cleanup_run_step(run_id) WHERE kind = 'FINAL_REPORT';
CREATE INDEX IF NOT EXISTS policy_cleanup_run_step_proposal ON policy_cleanup_run_step(proposal_id) WHERE proposal_id IS NOT NULL;
COMMENT ON TABLE policy_cleanup_run_step IS
    'Append-only chain of one cleanup run: scope, selection, approval (V344 proposal), stage report (id and SHA-256, linked to the previous report), observation pins and close. detail_json holds ids, closed words, counts, dates, digests and hit numbers only.';

CREATE OR REPLACE FUNCTION fn_policy_cleanup_run_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'POLICY_CLEANUP_RUN_IMMUTABLE';
    END IF;
    IF OLD.state IN ('CLOSED_COMPLETE', 'CLOSED_PARTIAL', 'CANCELLED')
       AND (to_jsonb(NEW) - 'updated_at') IS DISTINCT FROM (to_jsonb(OLD) - 'updated_at') THEN
        RAISE EXCEPTION 'POLICY_CLEANUP_RUN_CLOSED';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['state', 'close_reason', 'updated_at', 'closed_by', 'closed_at'])
       IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state', 'close_reason', 'updated_at', 'closed_by', 'closed_at']) THEN
        RAISE EXCEPTION 'POLICY_CLEANUP_RUN_IMMUTABLE';
    END IF;
    IF OLD.state = 'STAGE_APPROVED' AND NEW.state = 'OPEN' THEN
        RAISE EXCEPTION 'POLICY_CLEANUP_RUN_ILLEGAL_TRANSITION';
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_policy_cleanup_run_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_cleanup_run_guard ON policy_cleanup_run;
CREATE TRIGGER policy_cleanup_run_guard BEFORE UPDATE OR DELETE ON policy_cleanup_run
    FOR EACH ROW EXECUTE FUNCTION fn_policy_cleanup_run_guard();

CREATE OR REPLACE FUNCTION fn_policy_cleanup_run_step_guard() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'POLICY_CLEANUP_RUN_STEP_APPEND_ONLY';
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_policy_cleanup_run_step_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_cleanup_run_step_guard ON policy_cleanup_run_step;
CREATE TRIGGER policy_cleanup_run_step_guard BEFORE UPDATE OR DELETE ON policy_cleanup_run_step
    FOR EACH ROW EXECUTE FUNCTION fn_policy_cleanup_run_step_guard();
DROP TRIGGER IF EXISTS policy_cleanup_run_no_truncate ON policy_cleanup_run;
CREATE TRIGGER policy_cleanup_run_no_truncate BEFORE TRUNCATE ON policy_cleanup_run
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_cleanup_run_step_guard();
DROP TRIGGER IF EXISTS policy_cleanup_run_step_no_truncate ON policy_cleanup_run_step;
CREATE TRIGGER policy_cleanup_run_step_no_truncate BEFORE TRUNCATE ON policy_cleanup_run_step
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_cleanup_run_step_guard();

-- Audit classification: the actors and the operator's close reason of the header are tier 2; the rest is audited in full.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('policy_cleanup_run', 'created_by', 2, 'actor fingerprint of the run creator'),
    ('policy_cleanup_run', 'closed_by', 2, 'actor fingerprint of the closing operator'),
    ('policy_cleanup_run', 'close_reason', 2, 'operator free text')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON policy_cleanup_run TO ui2_app;
GRANT SELECT, INSERT ON policy_cleanup_run_step TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_policy_cleanup_run ON policy_cleanup_run;
CREATE TRIGGER trg_audit_policy_cleanup_run
    AFTER INSERT OR UPDATE OR DELETE ON policy_cleanup_run
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('run_id');

DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'policy_cleanup_run'),
        ('ui2_service', 'SELECT, INSERT', 'policy_cleanup_run_step')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
