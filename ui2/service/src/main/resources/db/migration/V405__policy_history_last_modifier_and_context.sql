-- barrier-release: V405 replaces fn_capture_policy_rule_history (contract 10.2 and 10.4 require CREATE OR REPLACE; V403's ledger writes, V261 SECURITY DEFINER setup and V132 work_mem bounds kept) only to fill new nullable columns; the columns and the helper function are additive, and no application SQL of an older image changes, so an older image keeps working on this schema.
-- V405 -- Policy Change Investigation, slice 2 part 2: the last modifier before a removal or change and the rule context of every
-- history row (docs/design/POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md sections 10.2 and 10.4, FROZEN -- PO APPROVED
-- 2026-12-16).
--
-- 1. policy_rule_history.before_changed_on / before_changed_by (10.2): the rule's last-modified and last-modifier stamps as the
--    BEFORE side carried them, on removed and modified rows, exactly as the vendor gave them (no normalisation). NULL on added rows
--    and on every row written before V405. On a removed row they name who last touched the rule before it disappeared, never who
--    removed it; they are never the removal time. On a modified row they make the stale-stamp test (6.2 b) exact.
-- 2. policy_rule_history.layer_ref / container / section_name / parent_rule_id / layer_name (10.4): the rule's context on EVERY row
--    written from V405 on, taken from the after side (the before side of a removed rule). They are written outside
--    fn_policy_history_fields: the diffed rule document is unchanged, so the first capture after the migration of an unchanged
--    policy writes zero rows. layer_ref is the stored document's own section reference (sections[].id), NULL when the document
--    carries none; layer_name is extras.layer-name (Check Point). Existing rows stay NULL = "not recorded".
-- 3. fn_policy_history_rule_layers(): (rule_key, layer_ref) of a snapshot document, the rule key built exactly as
--    fn_policy_history_rules builds it (V132), so the trigger can join the section reference without touching the diffed document.
-- 4. fn_capture_policy_rule_history(): V403's capture, unchanged in what it decides and in its ledger and baseline writes, plus the
--    columns above.
--
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, idempotent GRANTs), so the dry run can run the file twice inside one
-- rolled-back transaction:
--   BEGIN; \i V405__policy_history_last_modifier_and_context.sql; \i V405__policy_history_last_modifier_and_context.sql; ROLLBACK;

ALTER TABLE policy_rule_history
    ADD COLUMN IF NOT EXISTS before_changed_on TEXT,
    ADD COLUMN IF NOT EXISTS before_changed_by TEXT,
    ADD COLUMN IF NOT EXISTS layer_ref         TEXT,
    ADD COLUMN IF NOT EXISTS container         TEXT,
    ADD COLUMN IF NOT EXISTS section_name      TEXT,
    ADD COLUMN IF NOT EXISTS parent_rule_id    TEXT,
    ADD COLUMN IF NOT EXISTS layer_name        TEXT;
COMMENT ON COLUMN policy_rule_history.before_changed_on IS
    'last-modified stamp of the rule before this change (removed and modified rows), as the vendor gave it; NULL = not recorded. Never the removal time (contract 2026-12-16 section 10.2).';
COMMENT ON COLUMN policy_rule_history.before_changed_by IS
    'last-modifier of the rule before this change (removed and modified rows), as the vendor gave it: the last modifier before removal, never who removed it; NULL = not recorded (contract section 10.2).';
COMMENT ON COLUMN policy_rule_history.layer_ref IS
    'the stored document''s section reference of the rule at capture (sections[].id); NULL = not recorded (rows before V405, or a document without one). Opaque (contract section 10.4).';
COMMENT ON COLUMN policy_rule_history.container IS 'the rule''s container (section source) at capture; NULL = not recorded (contract section 10.4).';
COMMENT ON COLUMN policy_rule_history.section_name IS 'the rule''s section name at capture; NULL = not recorded (contract section 10.4).';
COMMENT ON COLUMN policy_rule_history.parent_rule_id IS 'the parent (inline-layer) rule id of the rule''s section at capture; NULL = none or not recorded (contract section 10.4).';
COMMENT ON COLUMN policy_rule_history.layer_name IS 'the rule''s layer name (extras.layer-name, Check Point) at capture; NULL = not recorded (contract section 10.4).';

-- The section reference of every rule of a snapshot document. The rule key is built exactly as V132 fn_policy_history_rules builds it
-- and must be kept in step with it. Not part of the diffed rule document.
CREATE OR REPLACE FUNCTION fn_policy_history_rule_layers(payload JSONB) RETURNS TABLE(rule_key TEXT, layer_ref TEXT)
LANGUAGE plpgsql IMMUTABLE
SET work_mem = '4MB'
AS $$
DECLARE section JSONB; section_source TEXT; section_name TEXT; section_ref TEXT; item JSONB;
BEGIN
    FOR section IN SELECT value FROM jsonb_array_elements(payload->'sections') LOOP
        section_source := section->>'source';
        section_name := section->>'name';
        section_ref := section->>'id';
        FOR item IN SELECT value FROM jsonb_array_elements(section->'rules') LOOP
            rule_key := CASE WHEN coalesce(item->>'uuid', '') <> '' THEN 'uuid:' || (item->>'uuid')
                             ELSE 'name:' || jsonb_build_array(section_source, section_name, item->>'name')::text END;
            layer_ref := section_ref;
            RETURN NEXT;
        END LOOP;
    END LOOP;
END $$;

-- V403's capture with V405's columns (the lines marked V405 and the INSERT).
CREATE OR REPLACE FUNCTION fn_capture_policy_rule_history() RETURNS TRIGGER LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
SET work_mem = '4MB'
SET hash_mem_multiplier = 1
AS $$
DECLARE previous JSONB; previous_at TIMESTAMPTZ; first_capture BOOLEAN; before_objects JSONB; after_objects JSONB; item RECORD;
        before_fields JSONB; after_fields JSONB; diff JSONB; context JSONB;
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
             -- V405: the section reference of each rule, read outside the diffed rule document (10.4).
             before_layers AS (SELECT rule_key, min(layer_ref) AS layer_ref FROM fn_policy_history_rule_layers(previous) GROUP BY rule_key),
             after_layers AS (SELECT rule_key, min(layer_ref) AS layer_ref FROM fn_policy_history_rule_layers(NEW.snapshot) GROUP BY rule_key),
             pairs AS (SELECT coalesce(b.rule_key, a.rule_key) AS key, b.rule AS before_rule, a.rule AS after_rule,
                              coalesce(al.layer_ref, bl.layer_ref) AS layer_ref,
                              b.ordinal AS before_ordinal, a.ordinal AS after_ordinal,
                              coalesce(b.occurrences, 0) AS before_occurrences, coalesce(a.occurrences, 0) AS after_occurrences,
                              -- Repeated inline occurrences/ambiguous names are not guessed into a unique identity.
                              (coalesce(b.occurrences, 1) = 1 AND coalesce(a.occurrences, 1) = 1) AS unique_key,
                              (coalesce(b.occurrences, 1) = 1 AND coalesce(a.occurrences, 1) = 1
                               AND b.rule IS NOT NULL AND a.rule IS NOT NULL
                               AND b.rule->'container' IS NOT DISTINCT FROM a.rule->'container'
                               AND b.rule->'section' IS NOT DISTINCT FROM a.rule->'section'
                               AND b.rule->'parentRuleId' IS NOT DISTINCT FROM a.rule->'parentRuleId') AS same_group
                       FROM before_rules b FULL JOIN after_rules a USING (rule_key)
                            LEFT JOIN before_layers bl USING (rule_key) LEFT JOIN after_layers al USING (rule_key))
        SELECT key, before_rule, after_rule, layer_ref, unique_key, before_occurrences, after_occurrences,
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
        -- V405 (10.4): the rule's context on every row, from the after side (the before side of a removed rule), outside
        -- fn_policy_history_fields so it never makes a modified row. (10.2): the stamp the rule carried before this change
        -- on a removed or modified row, exactly as the vendor gave it.
        context := coalesce(item.after_rule, item.before_rule);
        INSERT INTO policy_rule_history(policy_id, rule_key, rule_id, identity_fallback, change_type,
                    collected_at, changed_on, changed_by, changes, initial_capture,
                    before_changed_on, before_changed_by, layer_ref, container, section_name, parent_rule_id, layer_name)
        VALUES (NEW.policy_id, item.key, coalesce(item.after_rule->>'id', item.before_rule->>'id'),
                item.key LIKE 'name:%', CASE WHEN item.before_rule IS NULL THEN 'added'
                    WHEN item.after_rule IS NULL THEN 'removed' ELSE 'modified' END,
                NEW.collected_at,
                item.after_rule->'extras'->'last-modified'->>0,
                item.after_rule->'extras'->'last-modifier'->>0, diff, first_capture,
                item.before_rule->'extras'->'last-modified'->>0,
                item.before_rule->'extras'->'last-modifier'->>0,
                item.layer_ref, context->>'container', context->>'section', context->>'parentRuleId',
                context->'extras'->'layer-name'->>0);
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
