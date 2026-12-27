-- barrier-release: V467 replaces ui2_apply_script_runner_role_grants only to add one SELECT row (GRANT only, never REVOKE; V258's body is otherwise kept as it is); no application SQL changes, so an older image keeps working on this schema.
-- V467 -- The script program's database role can claim a job again (nightly red 2026-12-27).
--   The claim statement reads jobs, module_runtime_control, runtime_task_lease and event_trigger_settings. PostgreSQL checks the privilege of
--   every relation in the plan, whichever CASE branch runs. V291 and V363 granted event_trigger_settings to ui2_script_runner only when the role
--   existed at their own run time, and V258's grant function did not list it: a role created or refreshed later
--   (tools/delivery/script_runner_db_login.py) could not claim. The other claiming roles already hold the read. Repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V467_script_runner_claim_read', true);
SELECT set_config('app.action_id', 'script_runner_claim_read_migration', true);

CREATE OR REPLACE FUNCTION ui2_apply_script_runner_role_grants(p_role TEXT DEFAULT 'ui2_script_runner')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_rec RECORD;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        BEGIN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', p_role);
        EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
            NULL;
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        RAISE NOTICE 'database role % does not exist; its grants are skipped until it exists', p_role;
        RETURN 1;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', p_role);
    BEGIN
        EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), p_role);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'CONNECT on database % was not granted to % (not the database owner)', current_database(), p_role;
    END;
    FOR v_rec IN SELECT * FROM (VALUES
        ('jobs', 'SELECT, UPDATE'),
        ('job_step_attempt', 'SELECT, INSERT, UPDATE'),
        ('module_runtime_control', 'SELECT'),
        ('runtime_task_lease', 'SELECT, UPDATE, DELETE'),
        ('endpoint_admission', 'SELECT, UPDATE, DELETE'),
        ('runtime_instance_heartbeat', 'SELECT, INSERT, UPDATE'),
        ('event_trigger_settings', 'SELECT'),
        ('failover_dispatch_intent', 'SELECT'),
        ('failover_run', 'SELECT, UPDATE'),
        ('failover_resume', 'SELECT, UPDATE'),
        ('pan_config_sync', 'SELECT, UPDATE')
    ) AS g(tbl_name, privs)
    LOOP
        IF to_regclass('public.' || v_rec.tbl_name) IS NOT NULL THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, p_role);
        END IF;
    END LOOP;
    -- Called by the module heartbeat (ModuleRuntimeRepository.heartbeat) and, inside it, by the quarantine release.
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_release_orphan_quarantines()'),
        ('ui2_quarantine_owner_gone(text)'),
        ('ui2_release_settled_failover_leases(text)'),
        ('ui2_failover_lease_settled(text)'),
        ('ui2_release_settled_config_sync_leases()'),
        ('ui2_config_sync_lease_settled(text)')
    ) AS f(signature)
    LOOP
        IF to_regprocedure('public.' || v_rec.signature) IS NOT NULL THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.signature, p_role);
        END IF;
    END LOOP;
    EXECUTE format('GRANT UPDATE (admission_grants, admission_wait_ms, drain_ack_at, drain_ack_generation, '
        || 'drain_generation, drain_requested, owner_heartbeat_at, owner_instance, pool_active, pool_idle, pool_pending, '
        || 'pool_timeouts, pool_wait_nanos) ON TABLE public.module_runtime_control TO %I', p_role);
    RETURN 0;
END
$fn$;
REVOKE ALL ON FUNCTION ui2_apply_script_runner_role_grants(TEXT) FROM PUBLIC;

SELECT ui2_apply_script_runner_role_grants();
