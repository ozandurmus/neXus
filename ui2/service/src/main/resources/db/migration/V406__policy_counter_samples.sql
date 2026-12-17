-- V406 -- Policy Insights step S7: Check Point counter samples (docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md,
-- FROZEN -- PO APPROVED 2026-12-16, decision D3 of PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md; sections 2, 3, 5, 6, 9).
--
-- Two append-only tables: one row per attempted sampling of a policy snapshot (policy_counter_collection) and one row per rule
-- key, target and collection (policy_counter_sample). No sample column holds rule text: the rule key and the target reference are
-- SHA-256 digests (BYTEA, 32 bytes), the marker and the reason are closed tokens, the rest are numbers and times.
--
-- The writer is a trigger beside policy_rule_history_capture (V120). It is dormant unless the publishing transaction says
-- 'app.policy_counter_samples' = 'on' (the application sets it only when ui2.policy-insights.counter-samples.enabled is true;
-- the default is off, contract question 4). The sampling step runs in its own subtransaction: any fault in it is swallowed with a
-- value-free warning and the snapshot publication carries on (CS-17). Only Check Point rules ('mds' counters) are sampled in this
-- lane; Palo Alto joins in a later lane with no schema change (question 2).
--
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, drop-then-create triggers, idempotent GRANTs); no existing table,
-- gate row, route or capability changes. Deviation from contract section 2, recorded in the build record: collection.evidence_at
-- (the newest counter evidence time of a SAMPLED collection) so the clock rule 6(a) and the daily cap are one index probe on the
-- tiny collection table instead of a scan of millions of sample rows.
SELECT set_config('app.actor_fingerprint', 'migration:V406_policy_counter_samples', true);
SELECT set_config('app.action_id', 'policy_counter_samples_migration', true);

CREATE TABLE IF NOT EXISTS policy_counter_collection (
    collection_id         BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- No foreign key to policy_snapshot (question 9): snapshot rows are replaced and may be deleted; orphans leave by retention.
    policy_id             TEXT        NOT NULL CHECK (length(policy_id) BETWEEN 1 AND 512),
    snapshot_collected_at TIMESTAMPTZ NOT NULL,
    evidence_at           TIMESTAMPTZ,
    recorded_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    outcome               TEXT        NOT NULL CHECK (outcome IN ('SAMPLED', 'NOT_SAMPLED')),
    reason                TEXT        CHECK (reason IS NULL OR reason ~ '^(SNAPSHOT_INCOMPLETE|HITS_NOT_COLLECTED|CLOCK_NOT_MONOTONIC|DAILY_CAP)$'),
    targets_expected      SMALLINT    CHECK (targets_expected IS NULL OR targets_expected >= 0),
    sample_count          INTEGER     NOT NULL CHECK (sample_count >= 0),
    CONSTRAINT policy_counter_collection_outcome_reason CHECK ((outcome = 'SAMPLED') = (reason IS NULL)),
    CONSTRAINT policy_counter_collection_not_sampled_empty
        CHECK (outcome = 'SAMPLED' OR (sample_count = 0 AND targets_expected IS NULL AND evidence_at IS NULL)),
    -- The idempotency key of contract section 6: a second writer of the same collection does nothing.
    CONSTRAINT policy_counter_collection_snapshot_key UNIQUE (policy_id, snapshot_collected_at)
);
CREATE INDEX IF NOT EXISTS policy_counter_collection_recorded ON policy_counter_collection(recorded_at);

CREATE TABLE IF NOT EXISTS policy_counter_sample (
    policy_id     TEXT        NOT NULL CHECK (length(policy_id) BETWEEN 1 AND 512),
    rule_key      BYTEA       NOT NULL CHECK (length(rule_key) = 32),
    target_ref    BYTEA       NOT NULL CHECK (length(target_ref) = 32),
    evidence_at   TIMESTAMPTZ NOT NULL,
    hits          BIGINT      NOT NULL CHECK (hits >= 0),
    last_hit      TIMESTAMPTZ,
    first_hit     TIMESTAMPTZ,
    marker        TEXT        NOT NULL CHECK (marker IN ('FIRST_SAMPLE', 'CONTINUES', 'HITS_DECREASED', 'LAST_HIT_BACKWARDS',
                                                         'FIRST_HIT_FORWARD', 'REAPPEARED', 'LAST_HIT_IN_FUTURE')),
    -- ON DELETE default (restrict): the pruner removes the samples of a collection before its collection row, in one transaction.
    collection_id BIGINT      NOT NULL REFERENCES policy_counter_collection(collection_id),
    -- Both the idempotency key of contract section 6 and the "samples of one rule key over time" index (one range scan, no sort).
    PRIMARY KEY (policy_id, rule_key, target_ref, evidence_at)
);
CREATE INDEX IF NOT EXISTS policy_counter_sample_collection ON policy_counter_sample(collection_id);

COMMENT ON TABLE policy_counter_collection IS
    'Policy Insights S7: one append-only row per attempted counter sampling of a policy snapshot (SAMPLED or NOT_SAMPLED with a closed reason); counts and times only.';
COMMENT ON TABLE policy_counter_sample IS
    'Policy Insights S7: one append-only row per rule key digest, target digest and collection; hit count and times only, no rule text.';

-- 1. Parsing helpers. A counter that is null, not digits or above bigint writes no row; a time that is not an exact UTC instant
-- reads as absent. Strict shapes first, then pg_input_is_valid (PostgreSQL 16), so no cast can raise.
CREATE OR REPLACE FUNCTION fn_policy_counter_ts(t TEXT) RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
    SELECT CASE WHEN t ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$'
                     AND pg_input_is_valid(t, 'timestamptz') THEN t::timestamptz END
$$;

CREATE OR REPLACE FUNCTION fn_policy_counter_candidates(p_snapshot JSONB)
RETURNS TABLE(rule_key BYTEA, hits BIGINT, evidence_at TIMESTAMPTZ, last_hit TIMESTAMPTZ, first_hit TIMESTAMPTZ)
LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
    -- The rule key is the key of fn_policy_history_rules (V120), digested byte for byte (UTF-8, no normalisation); a key that occurs more
    -- than once in the snapshot is not an identity (as the history capture does not guess one) and gets no row. Check Point counters
    -- only: hitCounts.source = 'mds'.
    WITH rules AS (
        SELECT h.rule_key AS rkey, h.rule->'hitCounts' AS hc, count(*) OVER (PARTITION BY h.rule_key) AS occurrences
        FROM fn_policy_history_rules(p_snapshot) h
    ), parsed AS (
        SELECT rkey, hc, CASE WHEN jsonb_typeof(hc->'hits') = 'number' THEN hc->>'hits' END AS hits_text
        FROM rules
        WHERE occurrences = 1 AND jsonb_typeof(hc) = 'object' AND hc->>'source' = 'mds'
    )
    SELECT sha256(convert_to(rkey, 'UTF8')),
           CASE WHEN hits_text ~ '^[0-9]{1,18}$' THEN hits_text::bigint
                WHEN hits_text ~ '^[0-9]{19}$' AND hits_text COLLATE "C" <= '9223372036854775807' THEN hits_text::bigint END,
           fn_policy_counter_ts(hc->>'collectedAt'), fn_policy_counter_ts(hc->>'lastHit'), fn_policy_counter_ts(hc->>'firstHit')
    FROM parsed
$$;

-- 2. The sampling step. Returns the collection id written, or NULL when nothing was recorded (not a Check Point snapshot, or the
-- same collection was already recorded).
CREATE OR REPLACE FUNCTION fn_policy_counter_record(p_policy_id TEXT, p_metadata JSONB, p_snapshot JSONB, p_collected_at TIMESTAMPTZ)
RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_targets      INTEGER;
    v_other_fail   BOOLEAN;
    v_hits_fail    BOOLEAN;
    v_candidates   INTEGER;
    v_evidence     TIMESTAMPTZ;
    v_newest       TIMESTAMPTZ;
    v_day_start    TIMESTAMPTZ;
    v_day_count    INTEGER;
    v_last_sampled BIGINT;
    v_reason       TEXT;
    v_id           BIGINT;
    v_target_ref   BYTEA := sha256(convert_to('mds', 'UTF8'));
BEGIN
    IF p_metadata->>'vendor' IS DISTINCT FROM 'CP' THEN RETURN NULL; END IF;
    v_targets := CASE WHEN jsonb_typeof(p_metadata->'targets') = 'array'
                      THEN LEAST(jsonb_array_length(p_metadata->'targets'), 32767) END;

    -- Contract section 6: a failure other than the hit read's own makes the snapshot incomplete; the hit read's own failure means the
    -- counters were not collected. A zero is never written for either.
    SELECT coalesce(bool_or(f->>'reason' IS DISTINCT FROM 'POLICY_HITS_UNAVAILABLE'), false),
           coalesce(bool_or(f->>'reason' = 'POLICY_HITS_UNAVAILABLE'), false)
    INTO v_other_fail, v_hits_fail
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_snapshot->'failures') = 'array' THEN p_snapshot->'failures' ELSE '[]'::jsonb END) f;
    IF v_other_fail THEN
        v_reason := 'SNAPSHOT_INCOMPLETE';
    ELSIF v_hits_fail THEN
        v_reason := 'HITS_NOT_COLLECTED';
    ELSE
        SELECT count(*), max(c.evidence_at) INTO v_candidates, v_evidence
        FROM fn_policy_counter_candidates(p_snapshot) c WHERE c.hits IS NOT NULL AND c.evidence_at IS NOT NULL;
        IF v_candidates = 0 THEN
            v_reason := 'HITS_NOT_COLLECTED';
        ELSE
            SELECT max(evidence_at), max(collection_id) INTO v_newest, v_last_sampled
            FROM policy_counter_collection WHERE policy_id = p_policy_id AND outcome = 'SAMPLED';
            IF v_newest IS NOT NULL AND v_evidence <= v_newest THEN
                v_reason := 'CLOCK_NOT_MONOTONIC';
            ELSE
                v_day_start := date_trunc('day', v_evidence AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
                SELECT count(*) INTO v_day_count FROM policy_counter_collection
                WHERE policy_id = p_policy_id AND outcome = 'SAMPLED'
                  AND evidence_at >= v_day_start AND evidence_at < v_day_start + interval '24 hours';
                IF v_day_count >= 24 THEN v_reason := 'DAILY_CAP'; END IF;
            END IF;
        END IF;
    END IF;

    IF v_reason IS NOT NULL THEN
        INSERT INTO policy_counter_collection(policy_id, snapshot_collected_at, outcome, reason, sample_count)
        VALUES (p_policy_id, p_collected_at, 'NOT_SAMPLED', v_reason, 0)
        ON CONFLICT ON CONSTRAINT policy_counter_collection_snapshot_key DO NOTHING
        RETURNING collection_id INTO v_id;
        RETURN v_id;
    END IF;

    -- One statement: the collection row and its samples together (the foreign key is checked at the end of the statement). A sample is
    -- appended only when it is strictly later than the newest sample of its key and target, so append order is evidence order.
    WITH staged AS MATERIALIZED (
        SELECT c.rule_key, c.hits, c.evidence_at, c.last_hit, c.first_hit,
               CASE WHEN c.last_hit > c.evidence_at + interval '5 minutes' THEN 'LAST_HIT_IN_FUTURE'
                    WHEN prev.evidence_at IS NULL THEN 'FIRST_SAMPLE'
                    WHEN prev.collection_id < coalesce(v_last_sampled, prev.collection_id) THEN 'REAPPEARED'
                    WHEN c.hits < prev.hits THEN 'HITS_DECREASED'
                    WHEN prev.last_hit IS NOT NULL AND (c.last_hit IS NULL OR c.last_hit < prev.last_hit) THEN 'LAST_HIT_BACKWARDS'
                    WHEN prev.first_hit IS NOT NULL AND (c.first_hit IS NULL OR c.first_hit > prev.first_hit) THEN 'FIRST_HIT_FORWARD'
                    ELSE 'CONTINUES' END AS marker
        FROM fn_policy_counter_candidates(p_snapshot) c
        LEFT JOIN LATERAL (
            SELECT s.evidence_at, s.hits, s.last_hit, s.first_hit, s.collection_id
            FROM policy_counter_sample s
            WHERE s.policy_id = p_policy_id AND s.rule_key = c.rule_key AND s.target_ref = v_target_ref
            ORDER BY s.evidence_at DESC LIMIT 1) prev ON true
        WHERE c.hits IS NOT NULL AND c.evidence_at IS NOT NULL
          AND (prev.evidence_at IS NULL OR c.evidence_at > prev.evidence_at)
    ), head AS (
        INSERT INTO policy_counter_collection(policy_id, snapshot_collected_at, evidence_at, outcome, reason, targets_expected, sample_count)
        SELECT p_policy_id, p_collected_at, v_evidence, 'SAMPLED', NULL, v_targets, (SELECT count(*) FROM staged)
        ON CONFLICT ON CONSTRAINT policy_counter_collection_snapshot_key DO NOTHING
        RETURNING collection_id
    ), written AS (
        INSERT INTO policy_counter_sample(policy_id, rule_key, target_ref, evidence_at, hits, last_hit, first_hit, marker, collection_id)
        SELECT p_policy_id, s.rule_key, v_target_ref, s.evidence_at, s.hits, s.last_hit, s.first_hit, s.marker, h.collection_id
        FROM staged s, head h WHERE true
        ON CONFLICT (policy_id, rule_key, target_ref, evidence_at) DO NOTHING
        RETURNING 1
    )
    SELECT (SELECT collection_id FROM head) INTO v_id;
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION fn_policy_counter_record(TEXT, JSONB, JSONB, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION fn_policy_counter_candidates(JSONB) FROM PUBLIC;
REVOKE ALL ON FUNCTION fn_policy_counter_ts(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_policy_counter_record(TEXT, JSONB, JSONB, TIMESTAMPTZ) TO ui2_app;
GRANT EXECUTE ON FUNCTION fn_policy_counter_candidates(JSONB) TO ui2_app;
GRANT EXECUTE ON FUNCTION fn_policy_counter_ts(TEXT) TO ui2_app;

-- 3. The collector hook: beside policy_rule_history_capture, same transaction as the snapshot publication. A fault in the sampling
-- step (including a missing audit context) rolls back its own writes only and is reported by SQLSTATE, never by a value.
CREATE OR REPLACE FUNCTION fn_policy_counter_capture() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF coalesce(current_setting('app.policy_counter_samples', true), '') <> 'on' THEN RETURN NEW; END IF;
    BEGIN
        PERFORM fn_policy_counter_record(NEW.policy_id, NEW.metadata, NEW.snapshot, NEW.collected_at);
    EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'policy counter sampling failed (SQLSTATE %); the snapshot publication is unaffected', SQLSTATE;
    END;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION fn_policy_counter_capture() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_counter_sample_capture ON policy_snapshot;
CREATE TRIGGER policy_counter_sample_capture AFTER INSERT OR UPDATE ON policy_snapshot
    FOR EACH ROW EXECUTE FUNCTION fn_policy_counter_capture();

-- 4. Append-only enforcement. UPDATE is refused outright; DELETE only inside the retention pruner's audit context (the check shape of
-- fn_audit_cutover_segment, V217). Statement-level: one check per statement, not per row.
CREATE OR REPLACE FUNCTION fn_policy_counter_immutable() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION 'policy_counter_sample_immutable';
END
$$;
REVOKE ALL ON FUNCTION fn_policy_counter_immutable() FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_policy_counter_delete_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF current_setting('app.action_id', true) IS DISTINCT FROM 'policy_counter_sample_prune'
       OR current_setting('app.actor_fingerprint', true) IS DISTINCT FROM 'system:policy-counter-sample-retention' THEN
        RAISE EXCEPTION 'policy_counter_sample_delete_refused';
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_policy_counter_delete_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS policy_counter_sample_immutable ON policy_counter_sample;
CREATE TRIGGER policy_counter_sample_immutable BEFORE UPDATE ON policy_counter_sample
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_counter_immutable();
DROP TRIGGER IF EXISTS policy_counter_collection_immutable ON policy_counter_collection;
CREATE TRIGGER policy_counter_collection_immutable BEFORE UPDATE ON policy_counter_collection
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_counter_immutable();
DROP TRIGGER IF EXISTS policy_counter_sample_delete_guard ON policy_counter_sample;
CREATE TRIGGER policy_counter_sample_delete_guard BEFORE DELETE ON policy_counter_sample
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_counter_delete_guard();
DROP TRIGGER IF EXISTS policy_counter_collection_delete_guard ON policy_counter_collection;
CREATE TRIGGER policy_counter_collection_delete_guard BEFORE DELETE ON policy_counter_collection
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_counter_delete_guard();

-- 5. Audit: one audit_log row per policy and statement, counts only -- never a rule key, a counter or a time series. A per-row audit of
-- millions of rows is not acceptable. The audit context is required exactly as fn_audit_capture requires it. The triggers are named
-- tr_audit_* (registered in AuditCoverageCompletenessTest.AUDITED_BY_NAMED_TRIGGER), as V395 does; trg_audit_* tables are classified
-- column by column in the audit presentation allowlist, which a count-only statement trigger has no use for.
CREATE OR REPLACE FUNCTION fn_audit_policy_counter() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor  TEXT := current_setting('app.actor_fingerprint', true);
    v_action TEXT := current_setting('app.action_id', true);
    r        RECORD;
BEGIN
    IF v_actor IS NULL OR v_actor = '' OR v_action IS NULL OR v_action = '' THEN
        RAISE EXCEPTION 'audit_context_missing on %: actor or action not set in this transaction', TG_TABLE_NAME;
    END IF;
    IF TG_OP = 'INSERT' THEN
        FOR r IN SELECT policy_id, count(*) AS n FROM counter_new GROUP BY policy_id LOOP
            INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
            VALUES (TG_TABLE_NAME, r.policy_id, 'INSERT', v_actor, v_action, NULL,
                    jsonb_build_object('policy_id', r.policy_id, 'rows', r.n), current_setting('app.correlation_run_id', true));
        END LOOP;
    ELSE
        FOR r IN SELECT policy_id, count(*) AS n FROM counter_old GROUP BY policy_id LOOP
            INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
            VALUES (TG_TABLE_NAME, r.policy_id, 'DELETE', v_actor, v_action,
                    jsonb_build_object('policy_id', r.policy_id, 'rows', r.n), NULL, current_setting('app.correlation_run_id', true));
        END LOOP;
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_audit_policy_counter() FROM PUBLIC;

DROP TRIGGER IF EXISTS tr_audit_policy_counter_sample ON policy_counter_sample;
CREATE TRIGGER tr_audit_policy_counter_sample AFTER INSERT ON policy_counter_sample
    REFERENCING NEW TABLE AS counter_new FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_counter();
DROP TRIGGER IF EXISTS tr_audit_policy_counter_sample_delete ON policy_counter_sample;
CREATE TRIGGER tr_audit_policy_counter_sample_delete AFTER DELETE ON policy_counter_sample
    REFERENCING OLD TABLE AS counter_old FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_counter();
DROP TRIGGER IF EXISTS tr_audit_policy_counter_collection ON policy_counter_collection;
CREATE TRIGGER tr_audit_policy_counter_collection AFTER INSERT ON policy_counter_collection
    REFERENCING NEW TABLE AS counter_new FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_counter();
DROP TRIGGER IF EXISTS tr_audit_policy_counter_collection_delete ON policy_counter_collection;
CREATE TRIGGER tr_audit_policy_counter_collection_delete AFTER DELETE ON policy_counter_collection
    REFERENCING OLD TABLE AS counter_old FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_counter();

-- 6. Redaction classification (V5 contract, tier 2: operational identity). The statement triggers above never copy these columns; the
-- entries classify them anyway, so a later row-level capture could not leak a digest of a rule name or a target.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('policy_counter_sample', 'rule_key', 2, 'SHA-256 digest of the rule key, which for a rule without a uuid holds rule text'),
    ('policy_counter_sample', 'target_ref', 2, 'SHA-256 digest of the counter target reference')
ON CONFLICT (table_name, column_name) DO NOTHING;

-- 7. Grants: the application role may read, append and (for the pruner, behind the delete guard) delete; no UPDATE. The service role
-- reads and prunes (table-ownership.tsv: unit policy, role service); the policy worker writes only through the trigger above.
GRANT SELECT, INSERT, DELETE ON policy_counter_collection TO ui2_app;
GRANT SELECT, INSERT, DELETE ON policy_counter_sample TO ui2_app;
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, DELETE ON TABLE public.policy_counter_collection TO ui2_service;
        GRANT SELECT, DELETE ON TABLE public.policy_counter_sample TO ui2_service;
    END IF;
END
$grants$;
