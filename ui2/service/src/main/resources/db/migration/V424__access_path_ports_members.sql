-- V424 -- access path report: one protocol and port, pasted access lines, the current rule and its group members.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md (RATIFIED 2026-12-23).
--   access_path_query.accesses          the accesses of a line query ([["source","destination","service"], ...]); null for a
--                                       list query. A line query's sources, destinations and service columns hold its first
--                                       access only, so the V422 limits and an older image keep working.
--   access_path_query.unreadable_lines  the numbers of the pasted lines that could not be read, so none is dropped silently.
--   access_path_pair.service            the service asked for this pair (null on rows before V424: the run's service).
--   access_path_rule.tufin_rule_id, detail_unreadable, members
--                                       the rule id at the source, why its detail is not trusted, and the members of its
--                                       source, destination and service.
-- Additive only: new columns, no new table and no new grant (the columns follow their tables). Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V424_access_path_ports_members', true);
SELECT set_config('app.action_id', 'access_path_ports_by_migration', true);

ALTER TABLE access_path_query ADD COLUMN IF NOT EXISTS accesses JSONB CHECK (
    CASE
        WHEN accesses IS NULL THEN true
        WHEN jsonb_typeof(accesses) = 'array' THEN jsonb_array_length(accesses) BETWEEN 1 AND 200
        ELSE false
    END);
ALTER TABLE access_path_query ADD COLUMN IF NOT EXISTS unreadable_lines INTEGER[] NOT NULL DEFAULT '{}';
ALTER TABLE access_path_pair ADD COLUMN IF NOT EXISTS service TEXT;
ALTER TABLE access_path_rule ADD COLUMN IF NOT EXISTS tufin_rule_id TEXT;
ALTER TABLE access_path_rule ADD COLUMN IF NOT EXISTS detail_unreadable TEXT
    CHECK (detail_unreadable IS NULL OR detail_unreadable IN ('RULE_NOT_READ', 'OBJECT_NOT_READ'));
ALTER TABLE access_path_rule ADD COLUMN IF NOT EXISTS members JSONB;

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('access_path_query', 'accesses', 2, 'network addresses')
ON CONFLICT (table_name, column_name) DO NOTHING;
