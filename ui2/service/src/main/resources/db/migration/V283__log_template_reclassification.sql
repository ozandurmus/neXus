-- V283 -- log detection engine, phase P2: reclassification of a template in a DRAFT catalog version.
-- Authority: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md (FROZEN 2026-11-24) section 7.3 ("Reclassify
-- (security_admin): a template's S or class in the catalog. This takes effect only through a new catalog version"),
-- section 6.5 (a version is DRAFT, then FROZEN, never edited after the freeze), section 8.3 (reclassification events
-- with actor and reason) and section 9; PO_DECISION_RECORD_2026_11_24_LOG_DETECTION_ENGINE.md. Additive only: one new
-- table, no change to any existing object. The change itself is made by the service on the DRAFT row of log_template
-- (the V273 guard still refuses every edit of a FROZEN version); this table is the record of who changed what and why.
--   log_template_reclassification   append-only: one row per reclassification (template, from and to class and S, reason, actor).
-- Audit: the table is operator-written, so it carries the purpose-built trigger tr_audit_log_template_reclassification
-- (fn_audit_capture, like V216's named triggers; listed in AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER); the
-- reason and the actor are tier-2 redacted (audit_redaction_policy). The rows are insert-only: a trigger refuses UPDATE
-- and DELETE, and the application roles hold SELECT and INSERT only.
-- No table holds a log line. The reason is operator free text, bounded to 8..500 characters.
-- Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create). Dry run on a migrated schema:
--   BEGIN; \i V283__log_template_reclassification.sql; \i V283__log_template_reclassification.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V283_log_template_reclassification', true);
SELECT set_config('app.action_id', 'log_template_reclassification_by_migration', true);

CREATE TABLE IF NOT EXISTS log_template_reclassification (
    reclassification_id TEXT PRIMARY KEY CHECK (reclassification_id ~ '^[0-9a-f-]{36}$'),
    catalog_version TEXT NOT NULL,
    template_id TEXT NOT NULL CHECK (template_id ~ '^t[0-9a-f]{31}$'),
    from_class TEXT NOT NULL CHECK (from_class IN ('MARKER', 'VENDOR_SEVERITY', 'UNCLASSED')),
    to_class TEXT NOT NULL CHECK (to_class IN ('MARKER', 'VENDOR_SEVERITY', 'UNCLASSED')),
    from_s NUMERIC(4, 2) NOT NULL CHECK (from_s >= 0.05 AND from_s <= 1),
    to_s NUMERIC(4, 2) NOT NULL CHECK (to_s >= 0.05 AND to_s <= 1),
    reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 8 AND 500),
    actor TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT log_template_reclassification_template_fk FOREIGN KEY (catalog_version, template_id)
        REFERENCES log_template(catalog_version, template_id)
);
CREATE INDEX IF NOT EXISTS log_template_reclassification_version ON log_template_reclassification(catalog_version, template_id, created_at DESC);
COMMENT ON TABLE log_template_reclassification IS
    'Append-only record of the reclassification of a template (class and S) in a DRAFT catalog version, with the operator''s reason and fingerprint (design section 7.3). It takes effect only through the freeze of that version.';
COMMENT ON COLUMN log_template_reclassification.reason IS 'Operator free text, 8 to 500 characters; tier-2 redacted in the audit log.';

-- Insert-only: no row is ever changed or removed (the grants below give the application roles no UPDATE or DELETE either).
CREATE OR REPLACE FUNCTION fn_log_template_reclassification_append_only() RETURNS trigger AS $fn$
BEGIN
    RAISE EXCEPTION 'log_template_reclassification is append-only';
END
$fn$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_log_template_reclassification_append_only() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_log_template_reclassification_append_only ON log_template_reclassification;
CREATE TRIGGER trg_log_template_reclassification_append_only
    BEFORE UPDATE OR DELETE ON log_template_reclassification
    FOR EACH ROW EXECUTE FUNCTION fn_log_template_reclassification_append_only();

-- Audit (UI2_0_B1_02A section 4).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('log_template_reclassification', 'reason', 2, 'operator free text'),
    ('log_template_reclassification', 'actor', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_log_template_reclassification ON log_template_reclassification;
CREATE TRIGGER tr_audit_log_template_reclassification
    AFTER INSERT ON log_template_reclassification
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('reclassification_id');

GRANT SELECT, INSERT ON log_template_reclassification TO ui2_app;

-- Module-role grants (the V242 / V261 / V272 / V273 pattern): the catalog routes run in ui2-service only.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT', 'log_template_reclassification')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
