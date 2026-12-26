-- barrier-release: V457 only widens one CHECK of tufin_rule_query_run by the word ALL_RULES; no row, grant or column changes, so an older image keeps working.
-- V457 -- Tufin rule queries: the kind ALL_RULES lists every rule of a policy (denying and disabled ones included).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md (amendment 2026-12-26).
-- The closed list of kinds (V427) grows by one word; no row changes. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V457_tufin_query_every_rule', true);
SELECT set_config('app.action_id', 'tufin_query_every_rule_by_migration', true);

ALTER TABLE tufin_rule_query_run DROP CONSTRAINT IF EXISTS tufin_rule_query_run_kind_check;
ALTER TABLE tufin_rule_query_run ADD CONSTRAINT tufin_rule_query_run_kind_check
    CHECK (kind IN ('OPEN_FROM_INTERNET', 'OPEN_TO_INTERNET', 'ANY_ANY', 'BY_ADDRESS', 'ALL_RULES', 'DEVICES'));
