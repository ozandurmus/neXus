-- V461 -- Live view of a running job (rule change jobs design 2026-12-26, live steps): the lines a job writes while it runs.
--   1. job_live_event: append-only, one row per line; sequence 1, 2, 3 ... per job; closed list of kinds; typed fields only.
--      The writer redacts every text field before the insert. No raw reply, password, key or session id is stored.
--   2. ui2_job_live_event_prune(): the only way a row leaves (rows older than 30 days), called by the worker's retention
--      pass. No role holds UPDATE or DELETE on the table; a trigger refuses UPDATE.
-- Additive: a new table and a new function; no existing object changes. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V461_job_live_event', true);
SELECT set_config('app.action_id', 'job_live_event_migration', true);

CREATE TABLE IF NOT EXISTS job_live_event (
    job_id      TEXT        NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    seq         BIGINT      NOT NULL CHECK (seq > 0),
    at          TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    kind        TEXT        NOT NULL CHECK (kind IN ('sent', 'answer', 'note', 'progress', 'warning', 'error')),
    operation   TEXT        CHECK (char_length(operation) <= 600),
    target      TEXT        CHECK (char_length(target) <= 600),
    outcome     TEXT        CHECK (char_length(outcome) <= 80),
    bytes       BIGINT      CHECK (bytes >= 0),
    duration_ms BIGINT      CHECK (duration_ms >= 0),
    detail      TEXT        CHECK (char_length(detail) <= 600),
    PRIMARY KEY (job_id, seq)
);
CREATE INDEX IF NOT EXISTS job_live_event_at ON job_live_event(at);
COMMENT ON TABLE job_live_event IS
    'Live view of a running job: append-only redacted lines (command template, opaque target, outcome, sizes, times); kept 30 days.';

CREATE OR REPLACE FUNCTION ui2_job_live_event_immutable() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION 'job_live_event is append-only';
END
$$;
DROP TRIGGER IF EXISTS job_live_event_immutable ON job_live_event;
CREATE TRIGGER job_live_event_immutable BEFORE UPDATE ON job_live_event
    FOR EACH STATEMENT EXECUTE FUNCTION ui2_job_live_event_immutable();

CREATE OR REPLACE FUNCTION ui2_job_live_event_prune() RETURNS BIGINT
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    WITH removed AS (DELETE FROM job_live_event WHERE at < now() - interval '30 days' RETURNING 1)
    SELECT count(*) FROM removed
$$;

REVOKE ALL ON FUNCTION ui2_job_live_event_immutable() FROM PUBLIC;
REVOKE ALL ON FUNCTION ui2_job_live_event_prune() FROM PUBLIC;

GRANT SELECT, INSERT ON job_live_event TO ui2_app;
GRANT EXECUTE ON FUNCTION ui2_job_live_event_prune() TO ui2_app;

-- Module-role grants (the V360 pattern): the policy worker (and the general worker) write, the service reads, the two
-- roles that run the retention pass may call the prune function.
DO $grants$
DECLARE
    v_role TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT ON TABLE public.job_live_event TO ui2_service;
    END IF;
    FOREACH v_role IN ARRAY ARRAY['ui2_policy', 'ui2_worker_general']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('GRANT SELECT, INSERT ON TABLE public.job_live_event TO %I', v_role);
        END IF;
    END LOOP;
    FOREACH v_role IN ARRAY ARRAY['ui2_backup', 'ui2_worker_general']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_job_live_event_prune() TO %I', v_role);
        END IF;
    END LOOP;
END
$grants$;
