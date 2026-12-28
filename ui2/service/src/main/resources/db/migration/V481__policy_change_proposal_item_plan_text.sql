-- barrier-release: only widens the decision text CHECK of the proposal ledger for NARROW_RULE items; no column or application SQL of an older image changes, so an older image keeps working on this schema.
-- V481 -- the plan text of a narrowing from a log may be longer than a typed reason (PO 2026-12-27; number reserved for this change).
-- Why: the plan of a narrowing from a log (docs/design/RULE_TIGHTENING_FROM_LOG_DRAFT_2026_12_24.md section 7) is kept in
-- policy_change_proposal_item.decision_reason, one line per rule. The service accepts up to 500,000 characters for it, while the
-- V344 CHECK still ends at 2,000. Every other decision text stays at 2,000; policy_change_proposal_item_keep_reason (10 to 2,000
-- for KEEP_WITH_REASON) is not touched. No other table holds a copy of this text. Every statement is repeatable.
SET LOCAL lock_timeout = '30s';
SELECT set_config('app.actor_fingerprint', 'migration:V481_policy_change_proposal_item_plan_text', true);
SELECT set_config('app.action_id', 'policy_change_proposal_item_plan_text_migration', true);

-- The V344 CHECK is declared inline (PostgreSQL names it policy_change_proposal_item_decision_reason_check). It is found by what it
-- covers, decision_reason alone, so the two-column keep_reason CHECK and the CHECK added below are never matched.
DO $plan_text$
DECLARE
    v_name TEXT;
BEGIN
    FOR v_name IN
        SELECT c.conname
          FROM pg_constraint c
          JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attname = 'decision_reason'
         WHERE c.conrelid = 'public.policy_change_proposal_item'::regclass
           AND c.contype = 'c'
           AND c.conkey = ARRAY[a.attnum]
    LOOP
        EXECUTE format('ALTER TABLE public.policy_change_proposal_item DROP CONSTRAINT %I', v_name);
    END LOOP;
END
$plan_text$;

ALTER TABLE policy_change_proposal_item DROP CONSTRAINT IF EXISTS policy_change_proposal_item_decision_reason_length;
ALTER TABLE policy_change_proposal_item ADD CONSTRAINT policy_change_proposal_item_decision_reason_length
    CHECK (decision_reason IS NULL OR char_length(decision_reason) BETWEEN 1 AND 2000
        OR (option_kind = 'NARROW_RULE' AND char_length(decision_reason) BETWEEN 1 AND 500000));

COMMENT ON COLUMN policy_change_proposal_item.decision_reason IS
    'Operator free text of a KEEP_WITH_REASON (required, 10 to 2000 characters) or other decision (at most 2000); for NARROW_RULE the plan of the narrower rules (at most 500000). Withheld from the aiview persona.';
