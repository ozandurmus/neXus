-- V420 -- labels for firewalls and policies, step 1: store, suggest, approve, filter.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_23_FIREWALL_AND_POLICY_LABELS.md (RATIFIED 2026-12-23).
-- A label is an operator's classification of a firewall or a policy. It is never evidence, never an identity or authorization
-- input, and it never places an address in a Zone Matrix zone. No row here is a command, a credential or a device write.
-- Three tables:
--   estate_label_group       the groups (seeded: Purpose, Environment), added, renamed, reordered and retired on screen.
--   estate_label             the labels of a group, each with its own name parts for suggestions.
--   estate_label_assignment  one row per label and target (a device or a policy): SUGGESTED, APPROVED or REJECTED.
-- Nothing an operator decided is deleted: a removed group or label is retired (retired_at) and its assignments are ended
-- (ended_at), so it can be brought back. The only deletable row is an undecided suggestion that the names no longer produce.
-- Seeds are inserted once, here; a retired seed is never re-created.
-- Audit: purpose-built triggers tr_audit_estate_label* (fn_audit_capture, the V283 pattern); free text and actors are tier-2
-- redacted. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V420_firewall_and_policy_labels', true);
SELECT set_config('app.action_id', 'estate_labels_by_migration', true);

CREATE TABLE IF NOT EXISTS estate_label_group (
    group_id TEXT PRIMARY KEY CHECK (char_length(group_id) = 36),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
    position INTEGER NOT NULL,
    seed_key TEXT UNIQUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    retired_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS estate_label_group_name ON estate_label_group (lower(name)) WHERE retired_at IS NULL;
COMMENT ON TABLE estate_label_group IS
    'Label groups for firewalls and policies. Retired, never deleted. An operator classification, never evidence or an authorization input.';

CREATE TABLE IF NOT EXISTS estate_label (
    label_id TEXT PRIMARY KEY CHECK (char_length(label_id) = 36),
    group_id TEXT NOT NULL REFERENCES estate_label_group(group_id),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 40),
    position INTEGER NOT NULL,
    seed_key TEXT UNIQUE,
    name_parts TEXT NOT NULL DEFAULT '' CHECK (char_length(name_parts) <= 700),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    retired_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS estate_label_name ON estate_label (group_id, lower(name)) WHERE retired_at IS NULL;
COMMENT ON TABLE estate_label IS
    'Labels of a group. name_parts: space-separated lower-case name parts that make Overwatch suggest the label.';

CREATE TABLE IF NOT EXISTS estate_label_assignment (
    assignment_id TEXT PRIMARY KEY CHECK (char_length(assignment_id) = 36),
    label_id TEXT NOT NULL REFERENCES estate_label(label_id),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('DEVICE', 'POLICY')),
    target_id TEXT NOT NULL CHECK (char_length(target_id) BETWEEN 1 AND 200),
    state TEXT NOT NULL CHECK (state IN ('SUGGESTED', 'APPROVED', 'REJECTED')),
    source TEXT NOT NULL CHECK (source IN ('NAME_SUGGESTION', 'OPERATOR')),
    reason_kind TEXT CHECK (reason_kind IS NULL OR reason_kind IN ('DEVICE_NAME', 'CLUSTER_NAME', 'POLICY_NAME', 'INSTALLED_FIREWALL')),
    matched_part TEXT CHECK (matched_part IS NULL OR char_length(matched_part) <= 30),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    ended_at TIMESTAMPTZ,
    CONSTRAINT estate_label_assignment_target UNIQUE (label_id, target_kind, target_id)
);
CREATE INDEX IF NOT EXISTS estate_label_assignment_by_target ON estate_label_assignment (target_kind, target_id);
COMMENT ON TABLE estate_label_assignment IS
    'One row per label and target. A REJECTED row keeps the suggestion from coming back. ended_at: the label was retired.';

-- A decided row is never deleted; only an undecided, live suggestion may be.
CREATE OR REPLACE FUNCTION fn_estate_label_assignment_delete_guard() RETURNS trigger AS $fn$
BEGIN
    IF OLD.state <> 'SUGGESTED' OR OLD.ended_at IS NOT NULL THEN
        RAISE EXCEPTION 'ESTATE_LABEL_ASSIGNMENT_KEPT';
    END IF;
    RETURN OLD;
END
$fn$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_estate_label_assignment_delete_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS estate_label_assignment_delete_guard ON estate_label_assignment;
CREATE TRIGGER estate_label_assignment_delete_guard BEFORE DELETE ON estate_label_assignment
    FOR EACH ROW EXECUTE FUNCTION fn_estate_label_assignment_delete_guard();

-- Audit (UI2_0_B1_02A section 4).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('estate_label_group', 'name', 2, 'operator free text'),
    ('estate_label_group', 'updated_by', 2, 'actor fingerprint of the operator'),
    ('estate_label', 'name', 2, 'operator free text'),
    ('estate_label', 'name_parts', 2, 'operator free text, parts of device and policy names'),
    ('estate_label', 'updated_by', 2, 'actor fingerprint of the operator'),
    ('estate_label_assignment', 'matched_part', 2, 'part of a device, cluster or policy name'),
    ('estate_label_assignment', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_estate_label_group ON estate_label_group;
CREATE TRIGGER tr_audit_estate_label_group AFTER INSERT OR UPDATE OR DELETE ON estate_label_group
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('group_id');
DROP TRIGGER IF EXISTS tr_audit_estate_label ON estate_label;
CREATE TRIGGER tr_audit_estate_label AFTER INSERT OR UPDATE OR DELETE ON estate_label
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('label_id');
DROP TRIGGER IF EXISTS tr_audit_estate_label_assignment ON estate_label_assignment;
CREATE TRIGGER tr_audit_estate_label_assignment AFTER INSERT OR UPDATE OR DELETE ON estate_label_assignment
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('assignment_id');

GRANT SELECT, INSERT, UPDATE ON estate_label_group TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON estate_label TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON estate_label_assignment TO ui2_app;

-- Module-role grants (the V360 pattern): the label routes run in ui2-service only.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'estate_label_group'),
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'estate_label'),
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'estate_label_assignment')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The starting list (PO 2026-12-23), seeded after the triggers so the audit log records where it came from.
INSERT INTO estate_label_group (group_id, name, position, seed_key, updated_by)
SELECT gen_random_uuid()::text, v.name, v.position, v.seed_key, 'estate-labels-migration'
FROM (VALUES ('PURPOSE', 'Purpose', 1), ('ENVIRONMENT', 'Environment', 2)) AS v(seed_key, name, position)
ON CONFLICT (seed_key) DO NOTHING;

INSERT INTO estate_label (label_id, group_id, name, position, seed_key, name_parts, updated_by)
SELECT gen_random_uuid()::text, g.group_id, v.name, v.position, v.seed_key, v.name_parts, 'estate-labels-migration'
FROM (VALUES
    ('PURPOSE', 'INTERNET', 'Internet', 1, 'internet inet'),
    ('PURPOSE', 'DMZ', 'DMZ', 2, 'dmz'),
    ('PURPOSE', 'APP', 'App', 3, 'app apps application'),
    ('PURPOSE', 'DB', 'DB', 4, 'db database'),
    ('PURPOSE', 'MF', 'MF', 5, 'mf mainframe'),
    ('PURPOSE', 'INTRANET', 'Intranet', 6, 'intranet intra'),
    ('PURPOSE', 'PARTNER', 'Partner', 7, 'partner extranet'),
    ('PURPOSE', 'MANAGEMENT', 'Management', 8, 'management mgmt mgt mng'),
    ('ENVIRONMENT', 'PRODUCTION', 'Production', 1, 'production prod prd'),
    ('ENVIRONMENT', 'TEST_ODM', 'Test/ODM', 2, 'test tst uat odm'),
    ('ENVIRONMENT', 'DISASTER_SITE', 'Disaster site', 3, 'dr disaster')
) AS v(group_key, seed_key, name, position, name_parts)
JOIN estate_label_group g ON g.seed_key = v.group_key
ON CONFLICT (seed_key) DO NOTHING;
