-- barrier-release: V409 replaces fn_capture_policy_rule_history (contract 10.3 requires CREATE OR REPLACE; V403's ledger writes, V405's last-modifier and context columns, V261 SECURITY DEFINER setup and V132 work_mem bounds kept) only to call the new object writer after each history row; the table, the setting column and the helper functions are additive, and no application SQL of an older image changes, so an older image keeps working on this schema.
-- V409 -- Policy Change Investigation, slice 2 part 3: the definitions of the objects a changed cell referenced, as they were at
-- the change (docs/design/POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 10.3, FROZEN -- PO APPROVED 2026-12-16;
-- PCI-Q5 accepted by the PO: cap 200 per revision, retention as policy_rule_history).
--
-- 1. policy_rule_history_object (10.3): one row per (revision, side, object id) for the objects referenced by the cells that CHANGED
--    in that revision, on both sides (a removed rule has the before side only, an added rule the after side only). Parsed fields
--    only: object_type is a closed type word or NULL; definition holds only the closed keys values, members, protocol, ports,
--    negated (CHECK). Never a name, a comment or any raw vendor text (Raw-evidence law): the writer keeps a value only when it has
--    the shape of an address, range, protocol or port entry, and a group's members as opaque ids.
-- 2. resolution: RESOLVED (the snapshot document carried the object with status RESOLVED), UNRESOLVED (the document does not carry
--    its definition: the object is absent, unresolved, unknown, unsupported or dynamic; definition {}), NOT_EXPANDED (a member of a
--    group that is itself a group: one level of members only; definition {}), CAP_REACHED (the revision already holds the cap;
--    the marker carries the object id only, definition {}; markers are bounded at 2000 per revision).
-- 3. history_object_cap on the V360 one-row table policy_schedule_settings (PO rule 2026-12-02 01:00: an operator value is a setting):
--    default 200 (PCI-Q5), 1 to 2000, same audit trigger as every other column. The trigger reads it once per capture and falls
--    back to 200 when it is unreadable, never failing the capture. A change applies to later captures only; rows are never rewritten.
-- 4. fn_policy_history_object_definition(), fn_policy_history_write_objects(): the writer, outside fn_policy_history_fields, so the
--    diffed rule document is unchanged: the first capture after the migration of an unchanged policy writes zero history rows and
--    zero object rows. No object row is written for the rows of a policy's first capture (initial_capture): nothing changed there.
-- 5. fn_capture_policy_rule_history(): V405's capture, unchanged in what it decides and in its ledger, baseline and context writes,
--    plus the cap read and one call of the writer after each history row.
--
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, idempotent GRANTs), so the dry run can run the file twice inside one
-- rolled-back transaction:
--   BEGIN; \i V409__policy_history_object_definitions.sql; \i V409__policy_history_object_definitions.sql; ROLLBACK;
SELECT set_config('app.actor_fingerprint', 'migration:V407_policy_history_object_definitions', true);
SELECT set_config('app.action_id', 'policy_schedule_settings_by_migration', true);

ALTER TABLE policy_schedule_settings ADD COLUMN IF NOT EXISTS history_object_cap INTEGER NOT NULL DEFAULT 200
    CONSTRAINT ck_policy_schedule_settings_history_object_cap CHECK (history_object_cap BETWEEN 1 AND 2000);
COMMENT ON COLUMN policy_schedule_settings.history_object_cap IS
    'Most object rows stored per policy history revision (default 200, 1 to 2000); the rest are CAP_REACHED markers. Read by the history trigger at capture time; a change applies to later captures only.';

CREATE TABLE IF NOT EXISTS policy_rule_history_object (
    revision_id  BIGINT  NOT NULL REFERENCES policy_rule_history(revision_id) ON DELETE CASCADE,
    side         TEXT    NOT NULL CHECK (side IN ('before', 'after')),
    object_id    TEXT    NOT NULL,                         -- opaque, as stored in the cell ref
    object_type  TEXT,                                     -- closed vendor type word or NULL
    definition   JSONB   NOT NULL CHECK (jsonb_typeof(definition) = 'object'
                         AND definition - ARRAY['values', 'members', 'protocol', 'ports', 'negated'] = '{}'::jsonb),
    resolution   TEXT    NOT NULL CHECK (resolution IN ('RESOLVED', 'UNRESOLVED', 'NOT_EXPANDED', 'CAP_REACHED')),
    PRIMARY KEY (revision_id, side, object_id)
);
COMMENT ON TABLE policy_rule_history_object IS
    'Definitions, at the change, of the objects referenced by the cells that changed in one policy history revision (contract 2026-12-16 section 10.3). Parsed fields only; deleted with the history row.';
COMMENT ON COLUMN policy_rule_history_object.definition IS
    'Closed keys only: values (address, range, URL or type entries), members (opaque ids, one level), protocol (words), ports (port entries), negated. {} when resolution is not RESOLVED.';
COMMENT ON COLUMN policy_rule_history_object.resolution IS
    'RESOLVED = the snapshot document carried the definition; UNRESOLVED = it did not; NOT_EXPANDED = a group member that is itself a group; CAP_REACHED = marker, the revision was already at the cap.';

-- The closed definition of one snapshot object document: only entries with the shape of an address, range, URL, type, protocol or
-- port value are kept, in the document's own order; a group's members as opaque ids. Everything else (names, colours, tags,
-- filters, free text) is dropped. {} when the argument is not an object.
CREATE OR REPLACE FUNCTION fn_policy_history_object_definition(obj JSONB) RETURNS JSONB
LANGUAGE plpgsql IMMUTABLE
SET work_mem = '4MB'
AS $$
DECLARE result JSONB := '{}'::jsonb; vals JSONB := '[]'::jsonb; port_entries JSONB := '[]'::jsonb; protocols TEXT[] := ARRAY[]::TEXT[];
        member_ids JSONB; entry TEXT; word TEXT;
BEGIN
    IF jsonb_typeof(obj) IS DISTINCT FROM 'object' THEN RETURN result; END IF;
    IF jsonb_typeof(obj->'values') = 'array' THEN
        FOR entry IN SELECT value FROM jsonb_array_elements_text(obj->'values') LOOP
            CONTINUE WHEN length(entry) > 255 OR entry ~ '[[:cntrl:]]';
            IF entry ~ '^(ipv4-address|ipv4-address-first|ipv4-address-last|ipv6-address|ipv6-address-first|ipv6-address-last|subnet4|subnet6|subnet-mask|mask-length4|mask-length6|ip-netmask|ip-range|ip-address-first|ip-address-last|gateway-ipv4|fqdn|url|type): [!-~]+$' THEN
                vals := vals || to_jsonb(entry);
            ELSIF entry ~ '^(port|source-port|icmp-type|icmp-code|protocol/(tcp|udp)/(port|source-port)): [0-9,<>*:/ -]+$' THEN
                port_entries := port_entries || to_jsonb(entry);
                word := substring(entry from '^protocol/(tcp|udp)/');
                IF word IS NOT NULL AND NOT (word = ANY(protocols)) THEN protocols := protocols || word; END IF;
            ELSIF entry ~ '^protocol: (tcp|udp|icmp|icmp6|sctp|other|dce-rpc|rpc|ip|[0-9]{1,3})$' THEN
                word := substring(entry from 11);
                IF NOT (word = ANY(protocols)) THEN protocols := protocols || word; END IF;
            END IF;
        END LOOP;
    END IF;
    IF jsonb_array_length(vals) > 0 THEN result := result || jsonb_build_object('values', vals); END IF;
    IF cardinality(protocols) > 0 THEN
        result := result || jsonb_build_object('protocol', to_jsonb(ARRAY(SELECT p FROM unnest(protocols) AS p ORDER BY p)));
    END IF;
    IF jsonb_array_length(port_entries) > 0 THEN result := result || jsonb_build_object('ports', port_entries); END IF;
    IF jsonb_typeof(obj->'members') = 'array' THEN
        SELECT coalesce(jsonb_agg(t.member_id ORDER BY t.ord), '[]'::jsonb) INTO member_ids
        FROM jsonb_array_elements_text(obj->'members') WITH ORDINALITY AS t(member_id, ord)
        WHERE length(t.member_id) BETWEEN 1 AND 200 AND t.member_id !~ '[[:cntrl:]]';
        IF jsonb_array_length(member_ids) > 0 THEN result := result || jsonb_build_object('members', member_ids); END IF;
    END IF;
    RETURN result;
END $$;

-- One object row (or one CAP_REACHED marker) of a revision. p_obj is the one object document (small), never the whole objects map.
CREATE OR REPLACE FUNCTION fn_policy_history_store_object(p_revision BIGINT, p_side TEXT, p_id TEXT, p_level INTEGER, p_obj JSONB,
        p_marker BOOLEAN) RETURNS VOID
LANGUAGE plpgsql
SET work_mem = '4MB'
AS $$
DECLARE def JSONB := '{}'::jsonb; res TEXT;
BEGIN
    IF p_marker THEN
        INSERT INTO policy_rule_history_object(revision_id, side, object_id, object_type, definition, resolution)
        VALUES (p_revision, p_side, p_id, NULL, '{}'::jsonb, 'CAP_REACHED') ON CONFLICT DO NOTHING;
        RETURN;
    END IF;
    IF jsonb_typeof(p_obj) IS DISTINCT FROM 'object' THEN
        res := 'UNRESOLVED';
    ELSIF p_level = 1 AND jsonb_typeof(p_obj->'members') = 'array' AND jsonb_array_length(p_obj->'members') > 0 THEN
        res := 'NOT_EXPANDED';
    ELSIF p_obj->>'status' = 'RESOLVED' AND coalesce(p_obj->>'type', '') <> 'unresolved' THEN
        res := 'RESOLVED'; def := fn_policy_history_object_definition(p_obj);
    ELSE
        res := 'UNRESOLVED';
    END IF;
    INSERT INTO policy_rule_history_object(revision_id, side, object_id, object_type, definition, resolution)
    VALUES (p_revision, p_side, p_id,
            CASE WHEN p_obj->>'type' ~ '^[a-z][a-z0-9-]{0,39}$' AND p_obj->>'type' <> 'unresolved' THEN p_obj->>'type' END,
            def, res) ON CONFLICT DO NOTHING;
END $$;
REVOKE ALL ON FUNCTION fn_policy_history_store_object(BIGINT, TEXT, TEXT, INTEGER, JSONB, BOOLEAN) FROM PUBLIC;

-- The object rows of one just-written history revision. The changed cells are the cells (source, destination, service, application
-- and the reference-bearing extras) whose value differs between the two sides of the rule document, which is exactly what makes
-- the cell part of the revision's diff; the ids come from the side(s) that carry the cell. Level 0 = the ids the cell references;
-- level 1 = the members of a RESOLVED group among them (a member that is itself a group is NOT_EXPANDED). Level 0 is stored first,
-- then level 1, up to p_cap rows; the rest are CAP_REACHED markers (at most 2000). The objects maps are the snapshot documents'
-- own, read by the trigger already; there is no lookup anywhere else. The query reads only the small rule field documents; an
-- object is looked up in its map one id at a time, so a snapshot with a very large objects map is never copied per call.
CREATE OR REPLACE FUNCTION fn_policy_history_write_objects(p_revision BIGINT, p_before JSONB, p_after JSONB,
        p_before_objects JSONB, p_after_objects JSONB, p_cap INTEGER) RETURNS VOID
LANGUAGE plpgsql
SET work_mem = '4MB'
AS $$
DECLARE item RECORD; obj JSONB; stored INTEGER := 0; total INTEGER := 0; room INTEGER := p_cap + 2000; k INTEGER; member_id TEXT;
        seen_before TEXT[] := ARRAY[]::TEXT[]; seen_after TEXT[] := ARRAY[]::TEXT[];
        pending_side TEXT[] := ARRAY[]::TEXT[]; pending_id TEXT[] := ARRAY[]::TEXT[];
BEGIN
    -- Level 0 in its fixed order: the before side first, then the after side, each in cell order and reference order.
    FOR item IN
        WITH cells(cell_rank, cell_path) AS (VALUES (1, ARRAY['source']), (2, ARRAY['destination']), (3, ARRAY['service']),
                (4, ARRAY['application']), (5, ARRAY['extras', 'time']), (6, ARRAY['extras', 'schedule']),
                (7, ARRAY['extras', 'install-on']), (8, ARRAY['extras', 'vpn']), (9, ARRAY['extras', 'content']),
                (10, ARRAY['extras', 'inline-layer'])),
             sides(side, side_rank, mine, other) AS (VALUES ('before', 1, p_before, p_after), ('after', 2, p_after, p_before)),
             refs AS (
                SELECT DISTINCT ON (s.side, r.ref->>'id') s.side, s.side_rank, r.ref->>'id' AS object_id, c.cell_rank, r.n
                FROM sides s CROSS JOIN cells c
                     CROSS JOIN LATERAL (SELECT s.mine #> c.cell_path AS mv, s.other #> c.cell_path AS ov) v
                     CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(v.mv) = 'array' THEN v.mv
                                                                  WHEN jsonb_typeof(v.mv->'refs') = 'array' THEN v.mv->'refs' END) WITH ORDINALITY AS r(ref, n)
                WHERE v.mv IS DISTINCT FROM v.ov AND jsonb_typeof(r.ref) = 'object' AND r.ref->>'id' IS NOT NULL
                ORDER BY s.side, r.ref->>'id', c.cell_rank, r.n)
        SELECT side, object_id FROM refs ORDER BY side_rank, cell_rank, n
        LIMIT room
    LOOP
        obj := CASE item.side WHEN 'before' THEN p_before_objects->item.object_id ELSE p_after_objects->item.object_id END;
        IF item.side = 'before' THEN seen_before := seen_before || item.object_id; ELSE seen_after := seen_after || item.object_id; END IF;
        PERFORM fn_policy_history_store_object(p_revision, item.side, item.object_id, 0, obj, stored >= p_cap);
        IF stored < p_cap THEN stored := stored + 1; END IF;
        total := total + 1;
        -- the members of a RESOLVED group are the level 1 candidates
        IF obj->>'status' = 'RESOLVED' AND jsonb_typeof(obj->'members') = 'array' THEN
            FOR member_id IN SELECT value FROM jsonb_array_elements_text(obj->'members') LOOP
                EXIT WHEN cardinality(pending_id) >= room;
                pending_side := pending_side || item.side;
                pending_id := pending_id || member_id;
            END LOOP;
        END IF;
    END LOOP;
    -- Level 1: one level of members, never an id that is a level 0 object of the same side.
    FOR k IN 1 .. cardinality(pending_id) LOOP
        EXIT WHEN total >= room;
        IF pending_side[k] = 'before' THEN
            CONTINUE WHEN pending_id[k] = ANY(seen_before);
            seen_before := seen_before || pending_id[k];
            obj := p_before_objects->pending_id[k];
        ELSE
            CONTINUE WHEN pending_id[k] = ANY(seen_after);
            seen_after := seen_after || pending_id[k];
            obj := p_after_objects->pending_id[k];
        END IF;
        PERFORM fn_policy_history_store_object(p_revision, pending_side[k], pending_id[k], 1, obj, stored >= p_cap);
        IF stored < p_cap THEN stored := stored + 1; END IF;
        total := total + 1;
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION fn_policy_history_write_objects(BIGINT, JSONB, JSONB, JSONB, JSONB, INTEGER) FROM PUBLIC;

-- V405's capture with V409's lines (marked V409).
CREATE OR REPLACE FUNCTION fn_capture_policy_rule_history() RETURNS TRIGGER LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
SET work_mem = '4MB'
SET hash_mem_multiplier = 1
AS $$
DECLARE previous JSONB; previous_at TIMESTAMPTZ; first_capture BOOLEAN; before_objects JSONB; after_objects JSONB; item RECORD;
        before_fields JSONB; after_fields JSONB; diff JSONB; context JSONB;
        object_cap INTEGER; new_revision BIGINT;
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
    -- V409 (10.3): the per-revision object cap is the operator setting history_object_cap; an unreadable setting never fails
    -- the capture (200 is the shipped default). The rows of a first capture are never given object rows.
    IF NOT first_capture THEN
        BEGIN
            SELECT history_object_cap INTO object_cap FROM policy_schedule_settings WHERE settings_id = 'default';
        EXCEPTION WHEN OTHERS THEN object_cap := NULL;
        END;
        object_cap := coalesce(object_cap, 200);
    END IF;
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
                context->'extras'->'layer-name'->>0)
        RETURNING revision_id INTO new_revision;
        -- V409 (10.3): the definitions, at this change, of the objects the changed cells referenced; written outside
        -- fn_policy_history_fields so the diffed rule document and the zero-row first capture of an unchanged policy stay as they were.
        IF NOT first_capture THEN
            PERFORM fn_policy_history_write_objects(new_revision, before_fields, after_fields, before_objects, after_objects, object_cap);
        END IF;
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

GRANT SELECT ON policy_rule_history_object TO ui2_app;

-- Written only by the trigger function above (SECURITY DEFINER, owned by the schema owner); read only by the investigation read model
-- in the service (table-ownership.tsv: unit policy, role service), as V403 does for the ledger.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT ON TABLE public.policy_rule_history_object TO ui2_service;
    END IF;
END
$grants$;
