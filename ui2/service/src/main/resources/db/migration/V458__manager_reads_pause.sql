-- V458 -- Managers: one switch that stops every read of a manager, and starts it again (PO 2026-12-26, chat).
-- A manager's reads are PAUSED while its row exists here and running otherwise. Nothing else is switched: resuming deletes
-- the row and every other setting is exactly as before.
--   1. manager_read_pause: since, by whom, reason (5-500 characters).
--   2. ui2_manager_reads_paused(device, discovery run): the one definition of "this job's target or source is a paused
--      manager". A discovery run (discovery and policy collection) names its manager by address, never by device id.
--   3. A BEFORE INSERT guard on jobs (and on script_run, whose targets are not on the jobs row): the job row is never
--      created, so every job type, present and future, is covered. SQLSTATE NXMRP, message MANAGER_READS_PAUSED.
--   4. ui2_job_manager_reads_paused(job): the worker's last check before contact, and the pause's cancel selection.
-- Additive: no existing column, row, grant or switch changes; the guards refuse only while the new table holds a row, which
-- an older image never writes. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V458_manager_reads_pause', true);
SELECT set_config('app.action_id', 'manager_reads_pause_migration', true);

CREATE TABLE IF NOT EXISTS manager_read_pause (
    device_id                   TEXT        PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
    paused_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    paused_by_actor_fingerprint TEXT        NOT NULL CHECK (btrim(paused_by_actor_fingerprint) <> ''),
    reason                      TEXT        NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 5 AND 500)
);

-- tr_audit_* (registered in AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER).
DROP TRIGGER IF EXISTS tr_audit_manager_read_pause ON manager_read_pause;
CREATE TRIGGER tr_audit_manager_read_pause AFTER INSERT OR UPDATE OR DELETE ON manager_read_pause
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('device_id');

-- The host of a stored management address: scheme, path and port removed; a bare IPv6 address stays whole.
CREATE OR REPLACE FUNCTION ui2_address_host(p_address TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT lower(CASE
        WHEN s.a LIKE '[%' THEN split_part(substr(s.a, 2), ']', 1)
        WHEN length(s.a) - length(replace(s.a, ':', '')) > 1 THEN s.a
        ELSE split_part(s.a, ':', 1) END)
    FROM (SELECT split_part(regexp_replace(btrim(p_address), '^[A-Za-z]+://', ''), '/', 1) AS a) s
$$;

CREATE OR REPLACE FUNCTION ui2_manager_reads_paused(p_target_device_id TEXT, p_discovery_run_id TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT EXISTS (SELECT 1 FROM manager_read_pause p WHERE p.device_id = p_target_device_id)
        OR EXISTS (SELECT 1 FROM discovery_run r
                     JOIN devices d ON d.vendor_hint = r.vendor AND d.role = 'management_server'
                     JOIN manager_read_pause p ON p.device_id = d.device_id
                     JOIN endpoints e ON e.device_id = d.device_id
                    WHERE r.run_id = p_discovery_run_id
                      AND ui2_address_host(e.address_ref) = ui2_address_host(r.management_address))
$$;

CREATE OR REPLACE FUNCTION ui2_job_manager_reads_paused(p_job_id TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT EXISTS (SELECT 1 FROM jobs j WHERE j.job_id = p_job_id
                     AND (ui2_manager_reads_paused(j.target_device_id,
                              CASE WHEN j.target_kind = 'discovery_run' THEN j.target_ref END)
                          OR EXISTS (SELECT 1 FROM script_run s
                                       JOIN manager_read_pause p ON p.device_id = ANY (s.egress_device_targets)
                                      WHERE s.job_id = j.job_id)))
$$;

CREATE OR REPLACE FUNCTION ui2_jobs_manager_reads_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF ui2_manager_reads_paused(NEW.target_device_id,
            CASE WHEN NEW.target_kind = 'discovery_run' THEN NEW.target_ref END) THEN
        RAISE EXCEPTION 'MANAGER_READS_PAUSED' USING ERRCODE = 'NXMRP';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION ui2_script_run_manager_reads_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM manager_read_pause p WHERE p.device_id = ANY (NEW.egress_device_targets)) THEN
        RAISE EXCEPTION 'MANAGER_READS_PAUSED' USING ERRCODE = 'NXMRP';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION ui2_manager_reads_paused(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ui2_job_manager_reads_paused(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ui2_jobs_manager_reads_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION ui2_script_run_manager_reads_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS jobs_manager_reads_guard ON jobs;
CREATE TRIGGER jobs_manager_reads_guard BEFORE INSERT ON jobs
    FOR EACH ROW EXECUTE FUNCTION ui2_jobs_manager_reads_guard();
DROP TRIGGER IF EXISTS script_run_manager_reads_guard ON script_run;
CREATE TRIGGER script_run_manager_reads_guard BEFORE INSERT ON script_run
    FOR EACH ROW EXECUTE FUNCTION ui2_script_run_manager_reads_guard();

GRANT SELECT, INSERT, DELETE ON manager_read_pause TO ui2_app;
GRANT EXECUTE ON FUNCTION ui2_manager_reads_paused(TEXT, TEXT) TO ui2_app;
GRANT EXECUTE ON FUNCTION ui2_job_manager_reads_paused(TEXT) TO ui2_app;

-- Module-role grants (the V360 pattern). Only the service reads and writes the table; every other role asks the two
-- SECURITY DEFINER functions (the claim check and the scheduler skip), so no worker role gets a table grant.
DO $grants$
DECLARE
    v_role TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, DELETE ON TABLE public.manager_read_pause TO ui2_service;
    END IF;
    FOREACH v_role IN ARRAY ARRAY['ui2_service', 'ui2_policy', 'ui2_packet_analysis', 'ui2_backup', 'ui2_inventory',
            'ui2_diagnostics', 'ui2_failover', 'ui2_configuration', 'ui2_compliance', 'ui2_scheduler', 'ui2_worker_general']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_manager_reads_paused(TEXT, TEXT) TO %I', v_role);
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_job_manager_reads_paused(TEXT) TO %I', v_role);
        END IF;
    END LOOP;
END
$grants$;
