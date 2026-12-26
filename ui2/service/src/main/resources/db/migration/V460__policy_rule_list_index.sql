-- V460 -- the rule list index of "Rule changes", part S0 (docs/design/RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3 and 9).
-- A pasted list of rule UIDs or names must find its policy within seconds; reading every stored snapshot document for that
-- takes more than a minute on the live database. This file keeps one narrow row per stored Check Point and Palo Alto rule
-- (UID, name, number, enabled, action, section) and one header row per policy, filled by a trigger where a snapshot is stored
-- and once below for the present ones. It contacts no manager or device, adds no command and no write path.
--
-- The rows are derived from policy_snapshot alone: they hold nothing the snapshot does not hold, are never written by a
-- person or a module role (only by the SECURITY DEFINER functions below) and disappear with their snapshot.
--
-- Expand-safe: two new tables, two new functions and one new trigger; no existing object changes. Every statement is
-- repeatable.

CREATE TABLE IF NOT EXISTS policy_rule_index_policy (
    policy_id      TEXT PRIMARY KEY REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE,
    vendor         TEXT NOT NULL CHECK (vendor IN ('CP', 'PAN')),
    source_id      TEXT NOT NULL,
    source_name    TEXT NOT NULL,
    container_id   TEXT NOT NULL,
    container_name TEXT NOT NULL,
    policy_name    TEXT NOT NULL,
    -- false: the stored snapshot is missing rules (PolicySnapshot.ruleComplete), so "not found" is not proof of absence
    complete       BOOLEAN NOT NULL,
    rule_count     INTEGER NOT NULL CHECK (rule_count >= 0),
    collected_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_rule_index (
    policy_id      TEXT NOT NULL REFERENCES policy_rule_index_policy(policy_id) ON DELETE CASCADE,
    ordinal        INTEGER NOT NULL,
    uid            TEXT NOT NULL,
    name           TEXT NOT NULL,
    number         INTEGER NOT NULL,
    enabled        BOOLEAN,
    action         TEXT NOT NULL,
    section_name   TEXT NOT NULL,
    section_source TEXT NOT NULL,
    PRIMARY KEY (policy_id, ordinal)
);

COMMENT ON TABLE policy_rule_index IS
    'One row per stored Check Point or Palo Alto rule of the current snapshots, derived by trigger; the search source of the rule list resolver. Values as stored, compared exactly.';

-- Replaces the index rows of one policy. Every JSON shape is checked first: a snapshot save must never fail on the index.
CREATE OR REPLACE FUNCTION fn_policy_rule_index_refresh(p_policy_id TEXT, p_metadata JSONB, p_snapshot JSONB, p_collected_at TIMESTAMPTZ)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    DELETE FROM policy_rule_index_policy WHERE policy_id = p_policy_id;
    IF coalesce(p_metadata->>'vendor', '') NOT IN ('CP', 'PAN') THEN
        RETURN;
    END IF;
    INSERT INTO policy_rule_index_policy(policy_id, vendor, source_id, source_name, container_id, container_name, policy_name,
                                         complete, rule_count, collected_at)
    VALUES (p_policy_id, p_metadata->>'vendor', coalesce(p_metadata->>'sourceId', ''), coalesce(p_metadata->>'sourceName', ''),
            coalesce(p_metadata->>'containerId', ''), coalesce(p_metadata->>'containerName', ''), coalesce(p_metadata->>'name', ''),
            -- the SQL twin of PolicySnapshotRepository.gap: advisory failures and the UNKNOWN NAT part leave every rule present
            NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_snapshot->'failures') = 'array'
                    THEN p_snapshot->'failures' ELSE '[]'::jsonb END) f
                WHERE NOT (coalesce(f->>'reason', '') IN ('POLICY_HITS_UNAVAILABLE', 'POLICY_DB_INVENTORY_WRITE_FAILED')
                    OR (coalesce(f->>'reason', '') = 'VENDOR_NAME_NOT_UNIQUE' AND coalesce(f->>'layerName', '') = 'NAT'))),
            0, p_collected_at);
    -- Only the single values are sorted: a sort over the raw elements would carry the whole section document with each of its
    -- rules (rules x section size in temporary files; the service start-up timed out on it). OFFSET 0 keeps the subquery.
    INSERT INTO policy_rule_index(policy_id, ordinal, uid, name, number, enabled, action, section_name, section_source)
    SELECT p_policy_id, (row_number() OVER (ORDER BY x.section_n, x.rule_n))::int,
           x.uid, x.name, x.number, x.enabled, x.action, x.section_name, x.section_source
    FROM (SELECT s.n AS section_n, r.n AS rule_n,
                 coalesce(r.value->>'uuid', '') AS uid, coalesce(r.value->>'name', '') AS name,
                 CASE WHEN jsonb_typeof(r.value->'number') = 'number' THEN (r.value->>'number')::int ELSE 0 END AS number,
                 CASE WHEN jsonb_typeof(r.value->'enabled') = 'boolean' THEN (r.value->>'enabled')::boolean END AS enabled,
                 coalesce(r.value->>'action', '') AS action,
                 coalesce(s.value->>'name', '') AS section_name, coalesce(s.value->>'source', '') AS section_source
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_snapshot->'sections') = 'array'
                   THEN p_snapshot->'sections' ELSE '[]'::jsonb END) WITH ORDINALITY AS s(value, n)
          CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(s.value->'rules') = 'array'
                   THEN s.value->'rules' ELSE '[]'::jsonb END) WITH ORDINALITY AS r(value, n)
          OFFSET 0) x;
    UPDATE policy_rule_index_policy SET rule_count = (SELECT count(*) FROM policy_rule_index WHERE policy_id = p_policy_id)
    WHERE policy_id = p_policy_id;
END
$$;

CREATE OR REPLACE FUNCTION fn_capture_policy_rule_index() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    PERFORM fn_policy_rule_index_refresh(NEW.policy_id, NEW.metadata, NEW.snapshot, NEW.collected_at);
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION fn_policy_rule_index_refresh(TEXT, JSONB, JSONB, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION fn_capture_policy_rule_index() FROM PUBLIC;

DROP TRIGGER IF EXISTS policy_rule_index_capture ON policy_snapshot;
CREATE TRIGGER policy_rule_index_capture AFTER INSERT OR UPDATE ON policy_snapshot
    FOR EACH ROW EXECUTE FUNCTION fn_capture_policy_rule_index();

-- Once for the present snapshots, one document at a time.
DO $backfill$
DECLARE
    v_policy TEXT;
BEGIN
    FOR v_policy IN SELECT policy_id FROM policy_snapshot ORDER BY policy_id LOOP
        PERFORM fn_policy_rule_index_refresh(policy_id, metadata, snapshot, collected_at)
        FROM policy_snapshot WHERE policy_id = v_policy;
    END LOOP;
END
$backfill$;

-- Read by the service only (the change module's route); written by the functions above.
GRANT SELECT ON policy_rule_index_policy, policy_rule_index TO ui2_app;
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT ON TABLE public.policy_rule_index_policy TO ui2_service;
        GRANT SELECT ON TABLE public.policy_rule_index TO ui2_service;
    END IF;
END
$grants$;
