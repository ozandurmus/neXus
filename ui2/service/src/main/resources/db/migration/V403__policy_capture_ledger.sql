-- barrier-release: V403 replaces fn_capture_policy_rule_history (contract 10.1 requires CREATE OR REPLACE; V261 SECURITY DEFINER setup and V132 work_mem bounds kept) only to add the ledger row, the baseline time and the gap-only skip; new table, nullable column and helper functions are additive, and no application SQL of an older image changes, so an older image keeps working on this schema.
-- V403 -- Policy Change Investigation, slice 2 part 1: the capture ledger, gap-only history capture and the exact time of the
-- comparison baseline (docs/design/POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 10.1 and 6.3, FROZEN -- PO APPROVED
-- 2026-12-16; PCI-Q4 answered yes by the PO on 2026-12-16).
--
-- 1. policy_capture_ledger: one row per invocation of fn_capture_policy_rule_history(), so the investigation can state whether a
--    range was captured completely (an unbroken chain of DIFFED rows) instead of "completeness NOT_PROVEN". Sanitized facts only:
--    opaque policy id, instants, a closed outcome word, closed reason codes, counts, and the 'uuid:' rule keys that were ambiguous
--    (more than one occurrence). 'name:' keys carry rule names; they are counted and never stored.
-- 2. policy_rule_history_baseline.collected_at: the collection time of the stored comparison baseline. Backfilled from
--    policy_snapshot only where the two documents are equal (then the baseline was written by the trigger of that very snapshot
--    write: until this migration the trigger wrote a baseline only for a snapshot without failures, and the snapshot row only moves
--    forward); otherwise left NULL = UNKNOWN. No guess, no closest snapshot.
-- 3. fn_capture_policy_rule_history(): V150's capture (initial-capture marker, renumber-only suppression, bounded memory) with
--    V261's SECURITY DEFINER setup, plus: the ledger row; the baseline's collected_at on every baseline write; and PCI-Q4: history
--    is skipped only on a real gap (the rule list itself is incomplete), no longer on an advisory failure. An explicitly UNKNOWN
--    Check Point NAT part (VENDOR_NAME_NOT_UNIQUE) no longer blocks access-rule history: the NAT rules are left out of the
--    comparison on both sides while either document has that part UNKNOWN (so no NAT rule is recorded as removed or added only
--    because it was not readable), and the ledger row records NAT_PART_NOT_COMPARED.
--
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, a backfill that touches only NULLs, idempotent GRANTs), so the dry run
-- can run the file twice inside one rolled-back transaction:
--   BEGIN; \i V403__policy_capture_ledger.sql; \i V403__policy_capture_ledger.sql; ROLLBACK;

CREATE TABLE IF NOT EXISTS policy_capture_ledger (
    capture_id            BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_id             TEXT        NOT NULL,                -- no FK: ledger outlives a snapshot row (V344 precedent)
    collected_at          TIMESTAMPTZ NOT NULL,                -- NEW.collected_at
    previous_baseline_at  TIMESTAMPTZ,                         -- collected_at of the baseline diffed against; NULL on first capture
    outcome               TEXT        NOT NULL CHECK (outcome IN ('DIFFED', 'FIRST_CAPTURE', 'SKIPPED_FAILURES')),
    failure_reasons       TEXT[]      CHECK (failure_reasons IS NULL OR cardinality(failure_reasons) <= 32),  -- closed reason codes only
    rows_written          INTEGER     NOT NULL CHECK (rows_written >= 0),
    ambiguous_keys_before INTEGER     NOT NULL DEFAULT 0 CHECK (ambiguous_keys_before >= 0),  -- keys with occurrences > 1
    ambiguous_keys_after  INTEGER     NOT NULL DEFAULT 0 CHECK (ambiguous_keys_after >= 0),
    ambiguous_uuid_keys   TEXT[]      CHECK (ambiguous_uuid_keys IS NULL OR cardinality(ambiguous_uuid_keys) <= 50)  -- 'uuid:' keys only; 'name:' keys counted, never stored
);
CREATE INDEX IF NOT EXISTS policy_capture_ledger_policy_time ON policy_capture_ledger (policy_id, collected_at DESC);
COMMENT ON TABLE policy_capture_ledger IS
    'One row per policy history capture (fn_capture_policy_rule_history invocation): outcome, previous baseline time, closed reason codes and counts (contract 2026-12-16 section 10.1).';
COMMENT ON COLUMN policy_capture_ledger.previous_baseline_at IS
    'collected_at of the comparison baseline this capture was diffed against (the exact lower bound L of section 6.3); NULL on a first capture, on a skip and when the baseline time is UNKNOWN (written before V403 and not backfilled).';
COMMENT ON COLUMN policy_capture_ledger.failure_reasons IS
    'Sorted distinct failure reason codes of the snapshot (closed words [A-Z][A-Z0-9_]*; anything else is UNCLASSIFIED), plus NAT_PART_NOT_COMPARED when the NAT rules were left out of the comparison.';
COMMENT ON COLUMN policy_capture_ledger.ambiguous_uuid_keys IS
    'Sorted uuid: rule keys present more than once in either compared document (first 50); name: keys hold rule names and are only counted.';

ALTER TABLE policy_rule_history_baseline ADD COLUMN IF NOT EXISTS collected_at TIMESTAMPTZ;
COMMENT ON COLUMN policy_rule_history_baseline.collected_at IS
    'collected_at of the snapshot this baseline document was written from (V403 on); NULL = UNKNOWN (an older baseline whose document differs from the stored snapshot).';
UPDATE policy_rule_history_baseline b SET collected_at = s.collected_at
FROM policy_snapshot s
WHERE s.policy_id = b.policy_id AND b.collected_at IS NULL AND b.snapshot = s.snapshot;

-- The closed failure classes of a stored snapshot document. This is the ONE place the trigger reads them; it mirrors the Java and
-- must be kept in step with it:
--   ui2/platform-core/.../ui2/policy/PolicySnapshot.java   ADVISORY_REASONS = POLICY_HITS_UNAVAILABLE, POLICY_DB_INVENTORY_WRITE_FAILED
--                                                           unknownPart(f)   = reason in UNKNOWN_PART_REASONS (VENDOR_NAME_NOT_UNIQUE)
--                                                                              and layerName 'NAT'
--                                                           ruleComplete()   = every failure is ADVISORY or the UNKNOWN NAT part
--   ui2/persistence-policy/.../PolicySnapshotRepository.java gap(document) = the SQL twin of ruleComplete()
-- Any other failure, a failure without a reason included, is a GAP: some rules of the policy are missing.
CREATE OR REPLACE FUNCTION fn_policy_capture_failure_class(failure JSONB) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN coalesce(failure->>'reason', '') IN ('POLICY_HITS_UNAVAILABLE', 'POLICY_DB_INVENTORY_WRITE_FAILED') THEN 'ADVISORY'
        WHEN failure->>'reason' = 'VENDOR_NAME_NOT_UNIQUE' AND failure->>'layerName' = 'NAT' THEN 'UNKNOWN_NAT_PART'
        ELSE 'GAP' END
$$;

-- A reason code as the ledger stores it: a closed word as the collectors write it, or UNCLASSIFIED (never free text). The word
-- shape is PolicyChangeInvestigationPrivacy's CODE_WORD.
CREATE OR REPLACE FUNCTION fn_policy_capture_reason_code(failure JSONB) RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN failure->>'reason' ~ '^[A-Z][A-Z0-9_]{0,79}$' THEN failure->>'reason' ELSE 'UNCLASSIFIED' END
$$;

-- V150's capture, unchanged in what it records for a compared rule, with V261's SECURITY DEFINER setup and V132's work_mem bounds.
-- The relative order is the rule's rank, in publication order, among the rules present exactly once in both publications with the
-- same container, section and parent rule. A key present more than once on either side is never guessed into a unique identity: it
-- is counted for the ledger and skipped, and it stays out of the rank partitions (same_group is false for it).
CREATE OR REPLACE FUNCTION fn_capture_policy_rule_history() RETURNS TRIGGER LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
SET work_mem = '4MB'
SET hash_mem_multiplier = 1
AS $$
DECLARE previous JSONB; previous_at TIMESTAMPTZ; first_capture BOOLEAN; before_objects JSONB; after_objects JSONB; item RECORD;
        before_fields JSONB; after_fields JSONB; diff JSONB;
        gapped BOOLEAN; nat_unknown BOOLEAN; reasons TEXT[]; written INTEGER := 0;
        ambiguous_before INTEGER := 0; ambiguous_after INTEGER := 0; uuid_keys TEXT[] := ARRAY[]::TEXT[];
BEGIN
    SELECT coalesce(bool_or(c = 'GAP'), false), coalesce(bool_or(c = 'UNKNOWN_NAT_PART'), false) INTO gapped, nat_unknown
    FROM (SELECT fn_policy_capture_failure_class(f) AS c
          FROM jsonb_array_elements(coalesce(NEW.snapshot->'failures', '[]'::jsonb)) f) classes;
    SELECT array_agg(code ORDER BY code) INTO reasons
    FROM (SELECT DISTINCT fn_policy_capture_reason_code(f) AS code
          FROM jsonb_array_elements(coalesce(NEW.snapshot->'failures', '[]'::jsonb)) f ORDER BY 1 LIMIT 31) codes;
    -- PCI-Q4: only a real gap skips; the skip is ledgered with its reason codes and leaves the baseline as it was.
    IF gapped THEN
        INSERT INTO policy_capture_ledger(policy_id, collected_at, previous_baseline_at, outcome, failure_reasons, rows_written)
        VALUES (NEW.policy_id, NEW.collected_at, NULL, 'SKIPPED_FAILURES', reasons, 0);
        RETURN NEW;
    END IF;
    SELECT snapshot, collected_at INTO previous, previous_at FROM policy_rule_history_baseline WHERE policy_id = NEW.policy_id FOR UPDATE;
    first_capture := NOT FOUND;
    -- The NAT rules are compared only when both documents have the NAT part.
    nat_unknown := nat_unknown OR EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(previous->'failures', '[]'::jsonb)) f
                                          WHERE fn_policy_capture_failure_class(f) = 'UNKNOWN_NAT_PART');
    IF nat_unknown THEN
        SELECT array_agg(code ORDER BY code) INTO reasons
        FROM (SELECT unnest(coalesce(reasons, ARRAY[]::TEXT[])) AS code UNION SELECT 'NAT_PART_NOT_COMPARED') codes;
    END IF;
    before_objects := previous->'objects';
    after_objects := NEW.snapshot->'objects';
    -- Snapshot row is already locked by the publisher's INSERT/UPDATE, including first publication.
    FOR item IN
        WITH before_rules AS (SELECT rule_key, min(rule::text)::jsonb AS rule, count(*) AS occurrences, min(ordinal) AS ordinal
                              FROM fn_policy_history_rules(previous) WITH ORDINALITY AS r(rule_key, rule, ordinal)
                              WHERE NOT nat_unknown OR r.rule->>'container' IS DISTINCT FROM 'CP NAT rulebase' GROUP BY rule_key),
             after_rules AS (SELECT rule_key, min(rule::text)::jsonb AS rule, count(*) AS occurrences, min(ordinal) AS ordinal
                             FROM fn_policy_history_rules(NEW.snapshot) WITH ORDINALITY AS r(rule_key, rule, ordinal)
                             WHERE NOT nat_unknown OR r.rule->>'container' IS DISTINCT FROM 'CP NAT rulebase' GROUP BY rule_key),
             pairs AS (SELECT coalesce(b.rule_key, a.rule_key) AS key, b.rule AS before_rule, a.rule AS after_rule,
                              b.ordinal AS before_ordinal, a.ordinal AS after_ordinal,
                              coalesce(b.occurrences, 0) AS before_occurrences, coalesce(a.occurrences, 0) AS after_occurrences,
                              -- Repeated inline occurrences/ambiguous names are not guessed into a unique identity.
                              (coalesce(b.occurrences, 1) = 1 AND coalesce(a.occurrences, 1) = 1) AS unique_key,
                              (coalesce(b.occurrences, 1) = 1 AND coalesce(a.occurrences, 1) = 1
                               AND b.rule IS NOT NULL AND a.rule IS NOT NULL
                               AND b.rule->'container' IS NOT DISTINCT FROM a.rule->'container'
                               AND b.rule->'section' IS NOT DISTINCT FROM a.rule->'section'
                               AND b.rule->'parentRuleId' IS NOT DISTINCT FROM a.rule->'parentRuleId') AS same_group
                       FROM before_rules b FULL JOIN after_rules a USING (rule_key))
        SELECT key, before_rule, after_rule, unique_key, before_occurrences, after_occurrences,
               same_group AND
               row_number() OVER (PARTITION BY same_group, before_rule->'container', before_rule->'section',
                                  before_rule->'parentRuleId' ORDER BY before_ordinal)
               = row_number() OVER (PARTITION BY same_group, after_rule->'container', after_rule->'section',
                                    after_rule->'parentRuleId' ORDER BY after_ordinal) AS order_kept
        FROM pairs
    LOOP
        IF NOT item.unique_key THEN
            IF item.before_occurrences > 1 THEN ambiguous_before := ambiguous_before + 1; END IF;
            IF item.after_occurrences > 1 THEN ambiguous_after := ambiguous_after + 1; END IF;
            IF item.key LIKE 'uuid:%' THEN uuid_keys := uuid_keys || item.key; END IF;
            CONTINUE;
        END IF;
        before_fields := CASE WHEN item.before_rule IS NOT NULL THEN fn_policy_history_fields(item.before_rule, before_objects) END;
        after_fields := CASE WHEN item.after_rule IS NOT NULL THEN fn_policy_history_fields(item.after_rule, after_objects) END;
        IF before_fields IS NOT DISTINCT FROM after_fields THEN CONTINUE; END IF;
        -- Renumbered only because rules elsewhere were inserted or removed: not a change of this rule.
        IF item.order_kept AND (before_fields - 'number') IS NOT DISTINCT FROM (after_fields - 'number') THEN CONTINUE; END IF;
        SELECT coalesce(jsonb_agg(jsonb_build_object('field', field, 'before', before_fields->field,
                      'after', after_fields->field) ORDER BY field), '[]'::jsonb) INTO diff
        FROM (SELECT jsonb_object_keys(coalesce(before_fields, '{}'::jsonb) || coalesce(after_fields, '{}'::jsonb)) AS field) fields
        WHERE before_fields->field IS DISTINCT FROM after_fields->field;
        INSERT INTO policy_rule_history(policy_id, rule_key, rule_id, identity_fallback, change_type,
                    collected_at, changed_on, changed_by, changes, initial_capture)
        VALUES (NEW.policy_id, item.key, coalesce(item.after_rule->>'id', item.before_rule->>'id'),
                item.key LIKE 'name:%', CASE WHEN item.before_rule IS NULL THEN 'added'
                    WHEN item.after_rule IS NULL THEN 'removed' ELSE 'modified' END,
                NEW.collected_at,
                item.after_rule->'extras'->'last-modified'->>0,
                item.after_rule->'extras'->'last-modifier'->>0, diff, first_capture);
        written := written + 1;
    END LOOP;
    INSERT INTO policy_rule_history_baseline(policy_id, snapshot, collected_at) VALUES (NEW.policy_id, NEW.snapshot, NEW.collected_at)
    ON CONFLICT (policy_id) DO UPDATE SET snapshot = excluded.snapshot, collected_at = excluded.collected_at;
    INSERT INTO policy_capture_ledger(policy_id, collected_at, previous_baseline_at, outcome, failure_reasons, rows_written,
                ambiguous_keys_before, ambiguous_keys_after, ambiguous_uuid_keys)
    VALUES (NEW.policy_id, NEW.collected_at, CASE WHEN first_capture THEN NULL ELSE previous_at END,
            CASE WHEN first_capture THEN 'FIRST_CAPTURE' ELSE 'DIFFED' END, reasons, written, ambiguous_before, ambiguous_after,
            CASE WHEN cardinality(uuid_keys) = 0 THEN NULL
                 ELSE (SELECT array_agg(k ORDER BY k) FROM (SELECT DISTINCT k FROM unnest(uuid_keys) k ORDER BY k LIMIT 50) firsts) END);
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION fn_capture_policy_rule_history() FROM PUBLIC;

GRANT SELECT ON policy_capture_ledger TO ui2_app;

-- Written only by the trigger function above (SECURITY DEFINER, owned by the schema owner); read only by the investigation read model
-- in the service (table-ownership.tsv: unit policy, role service), as V395 does for its table.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT ON TABLE public.policy_capture_ledger TO ui2_service;
    END IF;
END
$grants$;
