# Monthly risky rules

Status: DRAFT (2027-01-01). Server side of the Reports tab "Monthly risky rules".

## Purpose

Per calendar month and policy: which rules are risky, how that compares with the month before, which rules came in, which went out and
why. The person's condition: the report is built only if it is cheap for the server.

## Definition

A rule is risky when it is an enabled accept rule of a security rulebase with at least one of five marks: ANY_SOURCE, ANY_DESTINATION,
ANY_SERVICE, ANY_ALL, BROAD_ACCESS. The marks are those of the "Risky rules" lists of one policy (`PolicyRiskyRules`); there is no second
definition. A rule with several marks counts once. HIGH_RISK_SERVICE is stored with a rule and is not counted, answered, exported or a
reason to list a rule. The ranking points of the lists are not computed. The definition version is 1; two months of different versions
are not compared.

A month is a calendar month in GMT+3. Its row holds the last complete collection read in it. A policy not read in a month has no row,
which is "not read", never zero. Policies that exist only as a local view (Cisco ASA and FortiGate read from a configuration backup, not
stored in `policy_snapshot`) are not covered.

## Storage

The migration number is not assigned. This block is the whole migration file: additive and repeatable. Until then the integration tests
run the same text from `ui2/integration-tests/src/test/resources/risky-month/policy_risky_month.sql` (a test compares the two).

```sql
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
```

The migration also needs, in the same change: `ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv` (both
tables: unit policy, OWNED, role service), `AuditCoverageCompletenessTest` (`policy_risky_month_rule` is written in the audited
transaction of its header), the redaction tier lists of the schema tests, and the removal of `RiskyMonthSchema`, its resource and the
design-note comparison test.

**Without the migration the branch must not be released**: the writer would log a skipped tick every 30 seconds and the routes would
answer an error.

## Writer

`PolicyRiskyMonthWriter`: every 30 seconds, under `PolicyBackgroundLock`, at most one policy, only when `policy_snapshot.collected_at`
is newer than the row of that collection's month. The row and its rules are written in one audited transaction; an older collection never
overwrites a newer one. An incomplete or pending collection writes nothing. A policy that fails three times is passed over until its
collection changes. Rows older than 24 months are deleted by the writer; rows go with the policy.

The insight count writer's report is not shared: it covers Check Point and Palo Alto only, is due under its own thresholds and runs the
whole insight analysis, while this pass needs only each rule's permissiveness verdict and Any tests.

## Reads

All three under `policy_read`, `no-store`, masked for the replay viewer (`PolicyRiskyMonthPrivacy`). They read the two tables, the
policy names, and for the rules of one policy `policy_rule_history` and `policy_capture_ledger` by their policy and time indexes.

| Route | Answer |
|---|---|
| `GET /api/v2/policy/risky-months?month=` | every stored policy with the month and the month before, totals over comparable policies; with no month stored: `month` null, `months` [] |
| `GET /api/v2/policy/risky-months/rules?month=&policyId=` | the rules ADDED, REMOVED and STAYED of one policy |
| `GET /api/v2/policy/risky-months.xlsx?month=&policyId=...` | sheet "Policies", sheet "Rules" (no id: every policy, ADDED and REMOVED only; 1 to 200 ids: those policies, every rule; at most 100,000 rule rows, stated in the file) |

CLI: `policy-risky-months`, `policy-risky-months-rules`, `policy-risky-months-xlsx`.

`evaluableChanged` counts rules that could be judged in only one of the two months (NOW_EVALUABLE and NOT_EVALUABLE); they are not part
of added or removed. OBJECT_CHANGED is answered only when the history shows that the rule itself did not change: both collections were
compared by the history capture and no capture between them restarted the history or left the rule's key out as ambiguous; otherwise
UNKNOWN. When two months are not comparable (NO_PREVIOUS, DEFINITION_CHANGED) the month's risky rules are listed as STAYED with no
reason; when the policy was not read this month no rule is listed.

The request line of an export grows by 46 bytes per policy id. The service's header limit is the server default, 8 KB for the whole
request head: 120 ids are about 5.6 KB and fit; 200 ids are about 9.3 KB and do **not** fit when sent as repeated parameters. No server
setting is changed here. The screen sends no id for "all policies".

## Cost

Measured 2027-01-01 by `PolicyRiskyMonthScalePostgresTest` on HOST-A (PostgreSQL 16, synthetic data):

| What | Time | Allocated | Heap before / peak |
|---|---|---|---|
| one write, policy of 20,000 rules, first | 1.56 s | 2,981 MB | 24 / 153 MB |
| one write, same, again | 0.77 s | 2,716 MB | 78 / 129 MB |
| overview, 120 policies x 24 months stored | 0.26 s | 1 MB | 78 / 79 MB |
| rules of one policy | 0.04 s | 2 MB | 79 / 81 MB |
| export of all 120 policies (156 KB file) | 5.3 s | 499 MB | 79 / 136 MB |

"Allocated" is memory passed through during the call, mostly freed again at once; the peak is what has to fit.

Storage: the 20,000-rule policy stored 2,870 rule rows (2,153 counted as risky) in 1.8 MB, 630 bytes a row. 120 policies x 24 months with
401,760 rule rows took 217 MB.

Expected growth for 120 policies and 130,000 rules: about 10 MB a month and 250 MB at the 24-month limit, when about one rule in seven is
listed as in the synthetic data. The share of the real estate is not measured. If every rule were listed it would be about 80 MB a month
(2 GB at the limit). A newer collection of a policy replaces the rows of its month, so the database also carries the dead rows until
autovacuum removes them.

## Open

- HIGH_RISK_SERVICE: the team decides whether it counts.
- Rebuilding November and December 2026 as REBUILT rows: a later task.
