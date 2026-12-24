-- V435 -- what admitted a backup job, checked again when a worker claims it (backlog backup_claim_time_authorization_recheck,
-- BACKUP_LINE_IMPLEMENTATION_AUDIT_2026_09_15 BK-12 / BW-4). Additive, no device command.
--   backup_job_authorization   one insert-only row per admitted backup or credential canary job, written in the same
--                              transaction as the job: the reason, PERSON or SCHEDULE, and for a person the authority and
--                              role binding that held role:backup_admin (opaque ids only). A job admitted before this
--                              migration has no row and keeps being judged by enrollment and the backup target list.
--   ui2_backup_requester_standing(actor, authority, binding_id)
--                              SECURITY DEFINER, answers one closed word -- HELD, ROLE_NOT_HELD, IDENTITY_DISABLED,
--                              IDENTITY_UNKNOWN or NOT_RECORDED -- because the worker's database role must never read
--                              role_bindings, local_credentials or root_identity (the V260 pattern for failover).
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V435_backup_job_authorization', true);
SELECT set_config('app.action_id', 'backup_job_authorization_by_migration', true);

CREATE TABLE IF NOT EXISTS backup_job_authorization (
    job_id TEXT PRIMARY KEY,
    origin TEXT NOT NULL CHECK (origin IN ('PERSON', 'SCHEDULE')),
    reason TEXT NOT NULL,
    authority TEXT CHECK (authority IN ('ui2_local', 'ui2_ldap', 'ui2_root')),
    binding_id TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (origin = 'PERSON' OR (authority IS NULL AND binding_id IS NULL)),
    CHECK (authority IS DISTINCT FROM 'ui2_root' OR binding_id IS NULL),
    CHECK (authority IS NULL OR authority = 'ui2_root' OR binding_id IS NOT NULL)
);
COMMENT ON TABLE backup_job_authorization IS
    'What admitted a backup job (BK-12 / BW-4). Insert-only; the worker checks it again before any device session.';

CREATE OR REPLACE FUNCTION ui2_backup_job_authorization_guard() RETURNS trigger LANGUAGE plpgsql
    SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
 RAISE EXCEPTION 'BACKUP_JOB_AUTHORIZATION_IMMUTABLE';
END;
$$;
REVOKE ALL ON FUNCTION ui2_backup_job_authorization_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS backup_job_authorization_guard ON backup_job_authorization;
CREATE TRIGGER backup_job_authorization_guard BEFORE UPDATE OR DELETE ON backup_job_authorization
    FOR EACH ROW EXECUTE FUNCTION ui2_backup_job_authorization_guard();

-- Audit (UI2_0_B1_02A section 4). The reason is operator free text.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('backup_job_authorization', 'reason', 2, 'operator free text')
ON CONFLICT (table_name, column_name) DO NOTHING;
DROP TRIGGER IF EXISTS tr_audit_backup_job_authorization ON backup_job_authorization;
CREATE TRIGGER tr_audit_backup_job_authorization AFTER INSERT OR UPDATE OR DELETE ON backup_job_authorization
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('job_id');

-- A local identity is matched through its actor fingerprint exactly as LocalPrincipalFingerprint computes it: the first
-- 12 hex digits of SHA-256 over 'local:' || id (':probe' appended for the identity's diagnostic-probe actor).
CREATE OR REPLACE FUNCTION ui2_backup_requester_standing(p_actor TEXT, p_authority TEXT, p_binding_id TEXT)
RETURNS TEXT LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_local TEXT;
    v_enabled BOOLEAN;
BEGIN
    IF p_actor IS NULL OR btrim(p_actor) = '' THEN
        RETURN 'IDENTITY_UNKNOWN';
    END IF;
    SELECT c.local_identity_id, c.enabled INTO v_local, v_enabled
      FROM local_credentials c
     WHERE left(encode(sha256(convert_to('local:' || c.local_identity_id, 'UTF8')), 'hex'), 12) = p_actor
        OR left(encode(sha256(convert_to('local:' || c.local_identity_id || ':probe', 'UTF8')), 'hex'), 12) = p_actor
     ORDER BY c.local_identity_id
     LIMIT 1;
    IF v_local IS NOT NULL AND NOT v_enabled THEN
        RETURN 'IDENTITY_DISABLED';
    END IF;
    IF p_authority IS NULL THEN
        RETURN 'NOT_RECORDED';
    END IF;
    IF p_authority = 'ui2_root' THEN
        IF v_local IS NOT NULL AND EXISTS (SELECT 1 FROM root_identity r WHERE r.local_identity_id = v_local) THEN
            RETURN 'HELD';
        END IF;
        RETURN 'ROLE_NOT_HELD';
    END IF;
    IF p_authority = 'ui2_local' AND v_local IS NULL THEN
        RETURN 'IDENTITY_UNKNOWN';
    END IF;
    IF p_authority NOT IN ('ui2_local', 'ui2_ldap') OR p_binding_id IS NULL OR NOT EXISTS (
            SELECT 1 FROM role_bindings b
             WHERE b.binding_id = p_binding_id AND b.revoked_at IS NULL AND b.role_token = 'role:backup_admin') THEN
        RETURN 'ROLE_NOT_HELD';
    END IF;
    RETURN 'HELD';
END;
$$;

REVOKE ALL ON FUNCTION ui2_backup_requester_standing(TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ui2_backup_requester_standing(TEXT, TEXT, TEXT) TO ui2_app;
GRANT SELECT, INSERT ON backup_job_authorization TO ui2_app;

-- Module-role grants (the V360 pattern): the routes and the nightly schedule write; the backup and general workers read.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT'),
        ('ui2_scheduler', 'SELECT, INSERT'),
        ('ui2_backup', 'SELECT'),
        ('ui2_worker_general', 'SELECT')
    ) AS g(role_name, privs)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.backup_job_authorization TO %I', v_rec.privs, v_rec.role_name);
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_backup_requester_standing(TEXT, TEXT, TEXT) TO %I',
                v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
