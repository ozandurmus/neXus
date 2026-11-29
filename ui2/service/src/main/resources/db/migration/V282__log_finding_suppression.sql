-- V282 -- system-log detection engine: suppression of a finding rule on chosen devices (design section 7.3).
-- Authority: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md (FROZEN) section 7.3 "Acknowledgement and suppression",
-- section 3.4 rule 7, section 8.3 (suppression events are audited records), section 9 (CLI log-suppress).
-- One table. A suppression is a rule key (a layer-A marker id or a layer-B template id) on 1 to 20 device ids, with a
-- required reason, an expiry of 1 to 90 days from creation, the creator and, once revoked, who revoked it and why.
-- The findings are never touched: they are still created and counted. Whether a finding reads as SUPPRESSED is derived from
-- this table at read time (active = not revoked and not expired), so an expired or revoked suppression stops holding a
-- finding at the next read, with no job to wait for. Hence log_finding gets no column here.
-- The row is written once and may be changed once, by the revoke columns only; it is never deleted (guard trigger and
-- grants). Audited like every operator-written table (V272 pattern): trg_audit_log_finding_suppression, the free-text
-- columns are tier-2 redacted. Every statement is repeatable so the dry run can run the file twice in one transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V282_log_finding_suppression', true);
SELECT set_config('app.action_id', 'log_finding_suppression_by_migration', true);

CREATE TABLE IF NOT EXISTS log_finding_suppression (
    suppression_id TEXT PRIMARY KEY CHECK (suppression_id ~ '^[0-9a-f-]{36}$'),
    rule_kind TEXT NOT NULL CHECK (rule_kind IN ('MARKER', 'TEMPLATE')),
    rule_key TEXT NOT NULL,
    device_ids TEXT[] NOT NULL CHECK (cardinality(device_ids) BETWEEN 1 AND 20),
    reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT,
    revoke_reason TEXT CHECK (revoke_reason IS NULL OR char_length(revoke_reason) BETWEEN 1 AND 500),
    CONSTRAINT log_finding_suppression_rule_key CHECK (
        (rule_kind = 'MARKER' AND rule_key ~ '^[a-z][a-z0-9_.]{1,47}$')
        OR (rule_kind = 'TEMPLATE' AND rule_key ~ '^[tp][0-9a-f]{31}$')),
    CONSTRAINT log_finding_suppression_expiry CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'),
    CONSTRAINT log_finding_suppression_revoke_together CHECK (
        (revoked_at IS NULL AND revoked_by IS NULL AND revoke_reason IS NULL)
        OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revoke_reason IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS log_finding_suppression_active ON log_finding_suppression(rule_kind, rule_key, expires_at)
    WHERE revoked_at IS NULL;
COMMENT ON TABLE log_finding_suppression IS
    'A security_admin''s suppression of one finding rule (marker id or template id) on a list of devices, with a reason and an expiry of at most 90 days. Findings stay created and counted; their reading as SUPPRESSED is derived from the active rows. Insert-only apart from the one revoke.';
COMMENT ON COLUMN log_finding_suppression.reason IS 'Operator free text, 1 to 500 characters; tier-2 redacted in the audit log.';

-- Insert-only apart from the revoke: no DELETE, and an UPDATE may only set the three revoke columns once.
CREATE OR REPLACE FUNCTION fn_log_finding_suppression_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'LOG_FINDING_SUPPRESSION_IMMUTABLE';
    END IF;
    IF OLD.revoked_at IS NOT NULL
       OR NEW.revoked_at IS NULL
       OR NEW.suppression_id IS DISTINCT FROM OLD.suppression_id
       OR NEW.rule_kind IS DISTINCT FROM OLD.rule_kind
       OR NEW.rule_key IS DISTINCT FROM OLD.rule_key
       OR NEW.device_ids IS DISTINCT FROM OLD.device_ids
       OR NEW.reason IS DISTINCT FROM OLD.reason
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'LOG_FINDING_SUPPRESSION_IMMUTABLE';
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_log_finding_suppression_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS log_finding_suppression_guard ON log_finding_suppression;
CREATE TRIGGER log_finding_suppression_guard BEFORE UPDATE OR DELETE ON log_finding_suppression
    FOR EACH ROW EXECUTE FUNCTION fn_log_finding_suppression_guard();

-- Audit classification (UI2_0_B1_02A section 4): operator free text and the actors are tier 2; the rest is listed in
-- AuditRedactionPolicyTest.AUDITED_IN_FULL.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('log_finding_suppression', 'reason', 2, 'operator free text'),
    ('log_finding_suppression', 'revoke_reason', 2, 'operator free text'),
    ('log_finding_suppression', 'created_by', 2, 'actor fingerprint of the operator'),
    ('log_finding_suppression', 'revoked_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON log_finding_suppression TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_log_finding_suppression ON log_finding_suppression;
CREATE TRIGGER trg_audit_log_finding_suppression
    AFTER INSERT OR UPDATE OR DELETE ON log_finding_suppression
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('suppression_id');

-- Module-role grants (the V242 / V261 / V272 pattern): the read routes and the two writes run in ui2-service; no DELETE.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE public.log_finding_suppression TO ui2_service;
    END IF;
END
$grants$;
