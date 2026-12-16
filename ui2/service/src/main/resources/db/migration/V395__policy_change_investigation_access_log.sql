-- V395 -- Policy Change Investigation, slice 1a: the separate, append-only access table (PO decision PCI-2, 2026-12-16;
-- docs/design/POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 9, FROZEN -- PO APPROVED 2026-12-16).
--
-- One row per admitted investigation run, CSV export and actor-candidate read, written by the service BEFORE the first
-- response byte; when the insert fails the call is refused (503 ACCESS_AUDIT_UNAVAILABLE) and nothing is served.
-- Sanitized metadata only: the actor fingerprint (as everywhere), closed words, the range as instants, the zone id,
-- opaque policy ids, counts and a keyed HMAC of the selected administrator set. No administrator name, rule name,
-- policy name, address or free text is stored; the CHECKs below refuse the shapes that could carry one.
-- Pattern: zone_matrix_access_log (V216, V228): BEFORE UPDATE OR DELETE refuses, AFTER INSERT copies the sanitized
-- columns into audit_log under the action id of the kind. The audit trigger is a named tr_audit_* trigger, registered in
-- AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER; AuditPresentationAllowlist classifies trg_audit_* tables only.
-- A refusal (403) is recorded by GateChain in authz_decisions under the action id and never reaches this table.
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, drop-then-create triggers, idempotent GRANTs), so the dry run can run
-- the file twice inside one rolled-back transaction:
--   BEGIN; \i V395__policy_change_investigation_access_log.sql; \i V395__policy_change_investigation_access_log.sql; ROLLBACK;

CREATE TABLE IF NOT EXISTS policy_change_investigation_access_log (
    access_id             BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor                 TEXT        NOT NULL CHECK (length(actor) BETWEEN 1 AND 512),
    occurred_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind                  TEXT        NOT NULL CHECK (kind IN ('RUN', 'EXPORT_CSV', 'ACTOR_CANDIDATES')),
    projection_mode       TEXT        NOT NULL CHECK (projection_mode IN ('MASKED', 'RAW')),
    range_start           TIMESTAMPTZ,
    range_end             TIMESTAMPTZ,
    zone_id               TEXT        CHECK (zone_id IS NULL OR zone_id ~ '^[A-Za-z][A-Za-z0-9_+/-]{0,63}$'),
    policy_ids            TEXT[]      CHECK (policy_ids IS NULL OR cardinality(policy_ids) <= 50),
    policy_count          INTEGER     CHECK (policy_count IS NULL OR policy_count >= 0),
    actor_selection_count INTEGER     CHECK (actor_selection_count IS NULL OR actor_selection_count >= 0),
    actor_selection_hmac  TEXT        CHECK (actor_selection_hmac IS NULL OR actor_selection_hmac ~ '^[0-9a-f]{64}$'),
    revision_id           BIGINT,
    filters               JSONB       NOT NULL DEFAULT '{}'::jsonb
                          CONSTRAINT pcial_filters CHECK (jsonb_typeof(filters) = 'object'
                                 AND filters - ARRAY['vendor', 'changeType', 'grade', 'field', 'timeStatus', 'includeInitial'] = '{}'::jsonb),
    row_count             INTEGER     CHECK (row_count IS NULL OR row_count >= 0),
    CONSTRAINT pcial_range CHECK ((kind = 'ACTOR_CANDIDATES') = (range_start IS NULL AND range_end IS NULL)
                                  AND (range_start IS NULL OR range_start < range_end)),
    CONSTRAINT pcial_revision CHECK ((kind = 'ACTOR_CANDIDATES') = (revision_id IS NOT NULL)),
    -- a candidate read is never masked: aiview is refused before it (contract 4.1)
    CONSTRAINT pcial_candidates_raw CHECK (kind <> 'ACTOR_CANDIDATES' OR projection_mode = 'RAW'),
    -- the CSV export is security_admin only and carries the raw projection (contract 8)
    CONSTRAINT pcial_export_raw CHECK (kind <> 'EXPORT_CSV' OR projection_mode = 'RAW')
);
COMMENT ON TABLE policy_change_investigation_access_log IS
    'Policy Change Investigation access record (PCI-2): one append-only row per run, CSV export and actor-candidate read; sanitized metadata only, no name, address or free text.';
COMMENT ON COLUMN policy_change_investigation_access_log.actor_selection_hmac IS
    'HMAC-SHA256 under the service privacy key of the sorted exact selected administrator values; never a name, never an unkeyed digest.';
COMMENT ON COLUMN policy_change_investigation_access_log.policy_ids IS 'Opaque policy ids as passed unmasked by PolicyPrivacy.OPAQUE; never a label.';

-- Trigger functions follow the module-role hardening (V261): SECURITY DEFINER, search_path pinned, no EXECUTE for PUBLIC.
CREATE OR REPLACE FUNCTION fn_policy_change_investigation_access_append_only() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;
REVOKE ALL ON FUNCTION fn_policy_change_investigation_access_append_only() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_policy_change_investigation_access_log_append_only ON policy_change_investigation_access_log;
CREATE TRIGGER tr_policy_change_investigation_access_log_append_only
    BEFORE UPDATE OR DELETE ON policy_change_investigation_access_log
    FOR EACH ROW EXECUTE FUNCTION fn_policy_change_investigation_access_append_only();

CREATE OR REPLACE FUNCTION fn_audit_capture_policy_change_investigation_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, after_state)
    VALUES ('policy_change_investigation_access_log', NEW.access_id::TEXT, 'INSERT', NEW.actor,
            CASE NEW.kind WHEN 'RUN' THEN 'policy_change_investigation_read'
                          WHEN 'EXPORT_CSV' THEN 'policy_change_investigation_export'
                          ELSE 'policy_change_investigation_actor_candidates' END,
            jsonb_build_object('kind', NEW.kind, 'projection_mode', NEW.projection_mode,
                               'range_start', NEW.range_start, 'range_end', NEW.range_end, 'zone_id', NEW.zone_id,
                               'policy_ids', to_jsonb(NEW.policy_ids), 'policy_count', NEW.policy_count,
                               'actor_selection_count', NEW.actor_selection_count,
                               'actor_selection_hmac', NEW.actor_selection_hmac, 'revision_id', NEW.revision_id,
                               'filters', NEW.filters, 'row_count', NEW.row_count));
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_capture_policy_change_investigation_access() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_audit_policy_change_investigation_access_log ON policy_change_investigation_access_log;
CREATE TRIGGER tr_audit_policy_change_investigation_access_log
    AFTER INSERT ON policy_change_investigation_access_log
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture_policy_change_investigation_access();

GRANT SELECT, INSERT ON policy_change_investigation_access_log TO ui2_app;

-- Only service code writes and reads this table (table-ownership.tsv: unit policy, role service), as for zone_matrix_access_log.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT ON TABLE public.policy_change_investigation_access_log TO ui2_service;
    END IF;
END
$grants$;
