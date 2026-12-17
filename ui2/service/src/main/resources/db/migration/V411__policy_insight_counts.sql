-- V411 -- Policy Insights step S4: insight counts per package per complete collection
-- (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_2026_12_16.md, FROZEN -- PO APPROVED 2026-12-17, sections 3, 4, 5, 7, 8, 9).
--
-- Two write-once tables: one header per package, collection, threshold set and definition version (policy_insight_count_collection)
-- and the count rows of a header (policy_insight_count). Counts and closed words only: the only text columns that are not closed
-- words are the opaque refs policy_id, source_id and container_id; no rule, object, section, zone, user or package name, no comment,
-- address, serial or hostname, no json, jsonb or bytea column.
--
-- The writer is PolicyInsightCountWriter in the service (database role ui2_service), one package per tick; nothing here runs on a
-- snapshot publication. A header and its rows are written in one transaction; INSERT ... ON CONFLICT DO NOTHING on the unique key of
-- the header makes a second writer a no-op. Rows are never updated (an UPDATE is refused by trigger) and never deleted by a runtime
-- role (no DELETE grant): they go with their package through ON DELETE CASCADE from policy_snapshot, as policy_rule_history keeps
-- its rows for the package's life (retention as rule history, contract section 7, decision D6).
--
-- Audit: a statement-level, count-only trigger on the header table (one audit_log row per policy and statement: the policy id, the
-- number of headers and their count state), the tr_audit_* shape of V406, so no column of these tables reaches the audit log. The
-- count rows are written in the same audited transaction and are listed in AuditCoverageCompletenessTest.NOT_MUTATION_BEARING.
--
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, drop-then-create triggers, idempotent GRANTs); no existing table, gate
-- row, route or capability changes. Dry run (the file twice inside one rolled-back transaction):
--   BEGIN;
--   \i V411__policy_insight_counts.sql
--   \i V411__policy_insight_counts.sql
--   SELECT count(*) FROM policy_insight_count_collection;   -- 0
--   ROLLBACK;
-- Rollback: additive; dropping the two tables later deletes trend history and is a separate, PO-approved migration.
SELECT set_config('app.actor_fingerprint', 'migration:V411_policy_insight_counts', true);
SELECT set_config('app.action_id', 'policy_insight_counts_migration', true);

CREATE TABLE IF NOT EXISTS policy_insight_count_collection (
    count_collection_id    BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Opaque package ref, compared byte-exact and never parsed. Cascade = rule-history parity (contract section 7, Q8).
    policy_id              TEXT        NOT NULL REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE,
    -- The collection ref and the only evidence time: policy_snapshot.collected_at of the counted version.
    snapshot_collected_at  TIMESTAMPTZ NOT NULL,
    -- Opaque refs copied from the snapshot metadata at write time; null when the metadata names none (never invented).
    source_id              TEXT        CHECK (source_id IS NULL OR length(source_id) BETWEEN 1 AND 512),
    container_id           TEXT        CHECK (container_id IS NULL OR length(container_id) BETWEEN 1 AND 512),
    vendor                 TEXT        NOT NULL CHECK (vendor IN ('CP', 'PAN')),
    count_state            TEXT        NOT NULL CHECK (count_state IN ('COUNTED', 'NOT_COUNTED')),
    not_counted_reason     TEXT        CHECK (not_counted_reason IS NULL OR not_counted_reason IN ('COLLECTION_INCOMPLETE', 'ENGINE_FAILED')),
    unused_days            INTEGER     NOT NULL CHECK (unused_days BETWEEN 1 AND 3650),
    expiring_horizon_days  INTEGER     NOT NULL CHECK (expiring_horizon_days BETWEEN 1 AND 90),
    ledger_day             DATE,
    definition_version     SMALLINT    NOT NULL CHECK (definition_version >= 1),
    rules_access           INTEGER     CHECK (rules_access >= 0),
    rules_inline_layer     INTEGER     CHECK (rules_inline_layer >= 0),
    rules_nat              INTEGER     CHECK (rules_nat >= 0),
    rules_other            INTEGER     CHECK (rules_other >= 0),
    rules_inherited_access INTEGER     CHECK (rules_inherited_access >= 0),
    rules_inherited_nat    INTEGER     CHECK (rules_inherited_nat >= 0),
    security_rules_enabled INTEGER     CHECK (security_rules_enabled >= 0),
    disabled_rules         INTEGER     CHECK (disabled_rules >= 0),
    outside_security_rules INTEGER     CHECK (outside_security_rules >= 0),
    hits_collected         INTEGER     CHECK (hits_collected >= 0),
    hits_missing           INTEGER     CHECK (hits_missing >= 0),
    -- Database clock: audit and operations only; never shown as the age of evidence.
    recorded_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT policy_insight_count_collection_state_reason CHECK ((count_state = 'NOT_COUNTED') = (not_counted_reason IS NOT NULL)),
    -- A COUNTED header carries every rule count, denominator and the ledger day; a NOT_COUNTED header carries none of them (no zero
    -- is ever written for something that was not counted).
    CONSTRAINT policy_insight_count_collection_counted_facts CHECK (
        CASE WHEN count_state = 'COUNTED'
             THEN num_nonnulls(ledger_day, rules_access, rules_inline_layer, rules_nat, rules_other, rules_inherited_access, rules_inherited_nat,
                               security_rules_enabled, disabled_rules, outside_security_rules, hits_collected, hits_missing) = 12
             ELSE num_nulls(ledger_day, rules_access, rules_inline_layer, rules_nat, rules_other, rules_inherited_access, rules_inherited_nat,
                            security_rules_enabled, disabled_rules, outside_security_rules, hits_collected, hits_missing) = 12 END),
    CONSTRAINT policy_insight_count_collection_rulebases CHECK (
        rules_inline_layer <= rules_access AND rules_inherited_access <= rules_access AND rules_inherited_nat <= rules_nat),
    -- The idempotency key of contract section 5: one header per collection, threshold set and definition version.
    CONSTRAINT policy_insight_count_collection_key
        UNIQUE (policy_id, snapshot_collected_at, unused_days, expiring_horizon_days, definition_version)
);
CREATE INDEX IF NOT EXISTS policy_insight_count_collection_policy_time
    ON policy_insight_count_collection(policy_id, snapshot_collected_at DESC, count_collection_id DESC);

CREATE TABLE IF NOT EXISTS policy_insight_count (
    count_collection_id BIGINT  NOT NULL REFERENCES policy_insight_count_collection(count_collection_id) ON DELETE CASCADE,
    row_kind            TEXT    NOT NULL CHECK (row_kind IN ('TYPE_TOTAL', 'FINDING', 'NOT_EVALUABLE', 'ADVISORY')),
    insight_type        TEXT    NOT NULL CHECK (insight_type IN ('I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'I7', 'I8', 'I9', 'I10', 'I11', 'I12',
                                                                 'I13', 'I14', 'NONE')),
    evidence_grade      TEXT    NOT NULL CHECK (evidence_grade IN ('PROVEN', 'SUPPORTED', 'INDICATED', 'NOT_ESTABLISHED', 'NOT_EVALUABLE', 'NONE')),
    sub_kind            TEXT    NOT NULL CHECK (sub_kind IN ('NONE', 'EXPIRED', 'EXPIRING', 'SCHEDULE_UNKNOWN', 'REDUNDANT', 'CONFLICT', 'PARTIAL',
                                                             'OLD_LAST_HIT', 'ZERO_HITS')),
    -- The closed reason codes of PolicyInsightCountRepository.REASONS (contract U3, resolved by the build): every engine
    -- not-evaluable sentence and advisory failure maps to one code in Java; an unmapped one is UNLISTED, still counted.
    reason              TEXT    NOT NULL CHECK (reason IN ('NONE', 'UNLISTED',
                                                           'I6_PERMISSIVENESS_UNKNOWN', 'LEDGER_UNREADABLE', 'LEDGER_EMPTY', 'RULE_KEY_MISSING',
                                                           'UNDER_OBSERVATION', 'TOO_DIVERSE', 'TOO_DIVERSE_TO_REPLACE', 'CELL_NOT_RESOLVED',
                                                           'VALUE_SET_UNREADABLE', 'LEDGER_OBJECT_NOT_EVALUATED_PAN', 'HITS_NOT_COLLECTED',
                                                           'HITS_TARGET_MISSING', 'OBJECT_INVENTORY_NOT_COLLECTED', 'OBJECTS_NOT_COMPARABLE',
                                                           'PAN_SCOPE_FAILED', 'PAN_SCOPE_OLDER_RUN', 'PAN_NO_SNAPSHOT', 'PAN_SNAPSHOT_INCOMPLETE',
                                                           'PAN_AMBIGUOUS', 'PAN_PRECEDENCE', 'PAN_DYNAMIC_OBJECT', 'PAN_DYNAMIC_GROUP',
                                                           'UNSUPPORTED_RULEBASE', 'SNAPSHOT_INCOMPLETE', 'ORDER_UNPROVEN', 'NOT_RESOLVED', 'OPAQUE',
                                                           'ANALYSIS_BUDGET', 'SHADOW_NOT_READABLE',
                                                           'POLICY_HITS_UNAVAILABLE', 'POLICY_DB_INVENTORY_WRITE_FAILED', 'NAT_PART_UNKNOWN')),
    -- What item_count counts on a NOT_EVALUABLE row: rules left out, objects left out, or the whole package (no number).
    scope               TEXT    NOT NULL CHECK (scope IN ('NONE', 'RULES', 'OBJECTS', 'PACKAGE')),
    item_count          INTEGER CHECK (item_count >= 0),
    CONSTRAINT policy_insight_count_advisory_type CHECK ((row_kind = 'ADVISORY') = (insight_type = 'NONE')),
    CONSTRAINT policy_insight_count_shape CHECK (CASE row_kind
        WHEN 'TYPE_TOTAL' THEN evidence_grade = 'NONE' AND sub_kind = 'NONE' AND reason = 'NONE' AND scope = 'NONE'
        WHEN 'FINDING' THEN evidence_grade <> 'NONE' AND reason = 'NONE' AND scope = 'NONE' AND item_count IS NOT NULL AND item_count > 0
        WHEN 'NOT_EVALUABLE' THEN evidence_grade = 'NOT_EVALUABLE' AND sub_kind = 'NONE' AND reason <> 'NONE' AND scope <> 'NONE'
                                  AND (item_count IS NOT NULL OR scope = 'PACKAGE')
        ELSE evidence_grade = 'NONE' AND sub_kind = 'NONE' AND reason <> 'NONE' AND scope = 'NONE' AND item_count IS NOT NULL END),
    PRIMARY KEY (count_collection_id, row_kind, insight_type, evidence_grade, sub_kind, reason, scope)
);

COMMENT ON TABLE policy_insight_count_collection IS
    'Policy Insights S4: one write-once header per package, complete collection, threshold set and definition version (COUNTED or NOT_COUNTED with a closed reason); rule counts by rulebase and card denominators; counts and closed words only.';
COMMENT ON TABLE policy_insight_count IS
    'Policy Insights S4: the write-once count rows of one header: TYPE_TOTAL, FINDING (type, grade, sub-kind), NOT_EVALUABLE and ADVISORY rows with closed reason codes; counts and closed words only.';
COMMENT ON COLUMN policy_insight_count_collection.snapshot_collected_at IS 'policy_snapshot.collected_at of the counted version: the collection ref and the only evidence time.';
COMMENT ON COLUMN policy_insight_count_collection.recorded_at IS 'Database clock at write; audit and operations only, never the age of evidence.';
COMMENT ON COLUMN policy_insight_count_collection.ledger_day IS 'UTC date of the collection: the usage-ledger day I13 and I14 were evaluated against; null when NOT_COUNTED.';

-- 1. Write-once: an UPDATE of either table is refused outright (statement level, one check per statement).
CREATE OR REPLACE FUNCTION fn_policy_insight_count_immutable() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION 'policy_insight_count_immutable';
END
$$;
REVOKE ALL ON FUNCTION fn_policy_insight_count_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_insight_count_collection_immutable ON policy_insight_count_collection;
CREATE TRIGGER policy_insight_count_collection_immutable BEFORE UPDATE ON policy_insight_count_collection
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_insight_count_immutable();
DROP TRIGGER IF EXISTS policy_insight_count_immutable ON policy_insight_count;
CREATE TRIGGER policy_insight_count_immutable BEFORE UPDATE ON policy_insight_count
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_insight_count_immutable();

-- 2. Audit: one audit_log row per policy and statement, counts and closed words only -- never a count of one package. The audit
-- context is required exactly as fn_audit_capture requires it. Deletes happen only by the cascade from policy_snapshot, whose own
-- deletion is the audited record.
CREATE OR REPLACE FUNCTION fn_audit_policy_insight_count() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor  TEXT := current_setting('app.actor_fingerprint', true);
    v_action TEXT := current_setting('app.action_id', true);
    r        RECORD;
BEGIN
    IF v_actor IS NULL OR v_actor = '' OR v_action IS NULL OR v_action = '' THEN
        RAISE EXCEPTION 'audit_context_missing on %: actor or action not set in this transaction', TG_TABLE_NAME;
    END IF;
    FOR r IN SELECT policy_id, count(*) AS n, string_agg(DISTINCT count_state, ',' ORDER BY count_state) AS states
             FROM insight_count_new GROUP BY policy_id LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
        VALUES (TG_TABLE_NAME, r.policy_id, 'INSERT', v_actor, v_action, NULL,
                jsonb_build_object('policy_id', r.policy_id, 'rows', r.n, 'count_state', r.states), current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_audit_policy_insight_count() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_audit_policy_insight_count_collection ON policy_insight_count_collection;
CREATE TRIGGER tr_audit_policy_insight_count_collection AFTER INSERT ON policy_insight_count_collection
    REFERENCING NEW TABLE AS insight_count_new FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_insight_count();

-- 3. Grants: the service writes and reads (write-once: no UPDATE; no janitor: no DELETE -- the cascade runs as the table owner).
-- ui2_app keeps the same while it is the live login role. table-ownership.tsv: unit policy, OWNED, role service. ui2_policy,
-- ui2_compliance and every other module role get nothing.
GRANT SELECT, INSERT ON policy_insight_count_collection TO ui2_app;
GRANT SELECT, INSERT ON policy_insight_count TO ui2_app;
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT ON TABLE public.policy_insight_count_collection TO ui2_service;
        GRANT SELECT, INSERT ON TABLE public.policy_insight_count TO ui2_service;
    END IF;
END
$grants$;
