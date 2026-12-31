-- Monthly risky rules (docs/design/MONTHLY_RISKY_RULES_2027_01_01.md): the SQL of the migration whose number is not assigned yet.
-- Additive and repeatable (IF NOT EXISTS, CREATE OR REPLACE, drop-then-create triggers, idempotent GRANTs); no existing object changes.
SELECT set_config('app.actor_fingerprint', 'migration:policy_risky_month', true);
SELECT set_config('app.action_id', 'policy_risky_month_migration', true);

CREATE TABLE IF NOT EXISTS policy_risky_month (
    policy_id          TEXT        NOT NULL REFERENCES policy_snapshot(policy_id) ON DELETE CASCADE,
    -- First day of the calendar month of collected_at in the display zone (GMT+3).
    month              DATE        NOT NULL CHECK (EXTRACT(DAY FROM month) = 1),
    collected_at       TIMESTAMPTZ NOT NULL,
    basis              TEXT        NOT NULL CHECK (basis IN ('READ', 'REBUILT')),
    definition_version SMALLINT    NOT NULL CHECK (definition_version >= 1),
    assessed           INTEGER     NOT NULL CHECK (assessed >= 0),
    not_assessed       INTEGER     NOT NULL CHECK (not_assessed >= 0),
    risky              INTEGER     NOT NULL CHECK (risky >= 0),
    not_evaluable      INTEGER     NOT NULL CHECK (not_evaluable >= 0),
    any_source         INTEGER     NOT NULL CHECK (any_source >= 0),
    any_destination    INTEGER     NOT NULL CHECK (any_destination >= 0),
    any_service        INTEGER     NOT NULL CHECK (any_service >= 0),
    any_all            INTEGER     NOT NULL CHECK (any_all >= 0),
    broad_access       INTEGER     NOT NULL CHECK (broad_access >= 0),
    high_risk_service  INTEGER     NOT NULL CHECK (high_risk_service >= 0),
    recorded_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, month)
);
CREATE INDEX IF NOT EXISTS policy_risky_month_by_month ON policy_risky_month(month, policy_id);

CREATE TABLE IF NOT EXISTS policy_risky_month_rule (
    policy_id         TEXT    NOT NULL,
    month             DATE    NOT NULL,
    -- rule_key, plus U+0001 and the rule id when the key is not unique in the policy: what two months are joined by.
    match_key         TEXT    NOT NULL,
    -- The key of policy_rule_history: 'uuid:' and the vendor uuid, else 'name:' and [container, section, rule name].
    rule_key          TEXT    NOT NULL,
    rule_id           TEXT    NOT NULL,
    rule_uid          TEXT,
    rule_number       INTEGER NOT NULL,
    rule_name         TEXT,
    section_name      TEXT,
    marks             TEXT[]  NOT NULL CHECK (marks <@ ARRAY['ANY_SOURCE', 'ANY_DESTINATION', 'ANY_SERVICE', 'ANY_ALL', 'BROAD_ACCESS', 'HIGH_RISK_SERVICE']),
    unknown_marks     TEXT[]  NOT NULL CHECK (unknown_marks <@ ARRAY['ANY_SOURCE', 'ANY_DESTINATION', 'ANY_SERVICE', 'ANY_ALL', 'BROAD_ACCESS', 'HIGH_RISK_SERVICE']),
    source_names      TEXT[]  NOT NULL,
    source_kinds      TEXT[]  NOT NULL,
    destination_names TEXT[]  NOT NULL,
    destination_kinds TEXT[]  NOT NULL,
    service_names     TEXT[]  NOT NULL,
    service_kinds     TEXT[]  NOT NULL,
    source_more       INTEGER NOT NULL CHECK (source_more >= 0),
    destination_more  INTEGER NOT NULL CHECK (destination_more >= 0),
    service_more      INTEGER NOT NULL CHECK (service_more >= 0),
    negated_cells     TEXT[]  NOT NULL CHECK (negated_cells <@ ARRAY['source', 'destination', 'service']),
    PRIMARY KEY (policy_id, month, match_key),
    FOREIGN KEY (policy_id, month) REFERENCES policy_risky_month(policy_id, month) ON DELETE CASCADE
);

COMMENT ON TABLE policy_risky_month IS 'Monthly risky rules: per policy and calendar month (GMT+3) the last complete collection read in it, with counts per mark.';
COMMENT ON TABLE policy_risky_month_rule IS 'Monthly risky rules: the rules of that month with a risk mark or a not evaluable one, with their names as they were then.';

-- Audit: one audit_log row per policy and statement on the header table, counts only; the rule rows are written and removed in the
-- same audited transaction. A delete by the cascade from policy_snapshot is recorded by the delete of the snapshot itself.
CREATE OR REPLACE FUNCTION fn_audit_policy_risky_month() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor  TEXT := current_setting('app.actor_fingerprint', true);
    v_action TEXT := current_setting('app.action_id', true);
    r        RECORD;
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN NULL;
    END IF;
    IF v_actor IS NULL OR v_actor = '' OR v_action IS NULL OR v_action = '' THEN
        RAISE EXCEPTION 'audit_context_missing on %: actor or action not set in this transaction', TG_TABLE_NAME;
    END IF;
    FOR r IN SELECT policy_id, count(*) AS n FROM risky_month_changed GROUP BY policy_id LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
        VALUES (TG_TABLE_NAME, r.policy_id, TG_OP, v_actor, v_action, NULL,
                jsonb_build_object('policy_id', r.policy_id, 'rows', r.n), current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_audit_policy_risky_month() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_audit_policy_risky_month_insert ON policy_risky_month;
CREATE TRIGGER tr_audit_policy_risky_month_insert AFTER INSERT ON policy_risky_month
    REFERENCING NEW TABLE AS risky_month_changed FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_risky_month();
DROP TRIGGER IF EXISTS tr_audit_policy_risky_month_update ON policy_risky_month;
CREATE TRIGGER tr_audit_policy_risky_month_update AFTER UPDATE ON policy_risky_month
    REFERENCING NEW TABLE AS risky_month_changed FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_risky_month();
DROP TRIGGER IF EXISTS tr_audit_policy_risky_month_delete ON policy_risky_month;
CREATE TRIGGER tr_audit_policy_risky_month_delete AFTER DELETE ON policy_risky_month
    REFERENCING OLD TABLE AS risky_month_changed FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_policy_risky_month();

-- Redaction classification (V5 contract, tier 2: operational identity), as other rule names are classified. The triggers above never
-- copy these columns.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('policy_risky_month_rule', 'match_key', 2, 'the rule key, which for a rule without a uuid holds rule text'),
    ('policy_risky_month_rule', 'rule_key', 2, 'the rule key, which for a rule without a uuid holds rule text'),
    ('policy_risky_month_rule', 'rule_uid', 2, 'vendor rule identity'),
    ('policy_risky_month_rule', 'rule_name', 2, 'rule name'),
    ('policy_risky_month_rule', 'section_name', 2, 'section name'),
    ('policy_risky_month_rule', 'source_names', 2, 'object names'),
    ('policy_risky_month_rule', 'destination_names', 2, 'object names'),
    ('policy_risky_month_rule', 'service_names', 2, 'object names')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT, UPDATE, DELETE ON policy_risky_month TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON policy_risky_month_rule TO ui2_app;
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.policy_risky_month TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.policy_risky_month_rule TO ui2_service;
    END IF;
END
$grants$;
