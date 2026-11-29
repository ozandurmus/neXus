-- V281 -- Advisory matching: the security_admin decision on a proposed Check Point fix rule
-- (docs/design/ADVISORY_MATCHING_CONTRACT.md, amendment A-2026-11-13, section A.9; PO decision record
-- PO_DECISION_RECORD_2026_11_10_ADVISORY_INTAKE_PROXY_SOURCES_AND_FIX_RULES.md section 4: "neXus proposes, a security_admin
-- confirms"). Schema only; no device command and no outbound connection.
--
-- advisory_fix_rule_decision: one row per decision, insert-only. A decision names one proposal by advisory id, product key,
-- train, the proposed Jumbo take and the SHA-256 of the vendor line(s) the proposal was read from (the lines of
-- checkpoint_jumbo_statement, V214), and says CONFIRMED or REJECTED. The effective decision of a proposal is the latest
-- one (highest decision_seq) whose take AND line hash equal the proposal as it is stored now; when the stored line or the
-- take changes, no decision matches and the proposal is pending again. The old rows stay as history. No foreign key to
-- advisory: an advisory row is replaced on every load and the history must outlive it.
--
-- Audit (like V260): trg_audit_advisory_fix_rule_decision records every insert; a guard trigger refuses UPDATE and DELETE and
-- no role holds those privileges. The operator note is bounded free text (tier 2, redacted); the actor is the actor
-- fingerprint (tier 2). Every statement is repeatable (IF NOT EXISTS, ON CONFLICT DO NOTHING, drop-then-create), so the dry
-- run can execute the file twice inside one rolled-back transaction.

CREATE TABLE IF NOT EXISTS advisory_fix_rule_decision (
    decision_id  TEXT        PRIMARY KEY CHECK (length(decision_id) BETWEEN 8 AND 64),
    decision_seq BIGINT      GENERATED ALWAYS AS IDENTITY,
    advisory_id  TEXT        NOT NULL CHECK (length(advisory_id) BETWEEN 3 AND 240 AND advisory_id LIKE 'checkpoint:%'),
    product_key  TEXT        NOT NULL CHECK (product_key IN ('checkpoint:gaia-gateway', 'checkpoint:gaia-management')),
    train        TEXT        NOT NULL CHECK (train ~ '^R[0-9]{2}(\.[0-9]{1,2})?$'),
    take         INTEGER     NOT NULL CHECK (take BETWEEN 1 AND 100000),
    line_sha256  TEXT        NOT NULL CHECK (line_sha256 ~ '^[0-9a-f]{64}$'),
    decision     TEXT        NOT NULL CHECK (decision IN ('CONFIRMED', 'REJECTED')),
    actor        TEXT        NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
    note         TEXT        CHECK (note IS NULL OR char_length(note) <= 500),
    decided_at   TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE UNIQUE INDEX IF NOT EXISTS advisory_fix_rule_decision_seq ON advisory_fix_rule_decision (decision_seq);
CREATE INDEX IF NOT EXISTS advisory_fix_rule_decision_proposal
    ON advisory_fix_rule_decision (advisory_id, product_key, train, decision_seq DESC);
COMMENT ON TABLE advisory_fix_rule_decision IS
    'Insert-only decisions of a security_admin on proposed Check Point fix rules (contract A.9). Latest decision whose take and line hash equal the stored proposal wins; otherwise the proposal is pending.';

CREATE OR REPLACE FUNCTION ui2_advisory_fix_rule_decision_guard() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'FIX_RULE_DECISION_IMMUTABLE';
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION ui2_advisory_fix_rule_decision_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS advisory_fix_rule_decision_guard ON advisory_fix_rule_decision;
CREATE TRIGGER advisory_fix_rule_decision_guard BEFORE UPDATE OR DELETE ON advisory_fix_rule_decision
    FOR EACH ROW EXECUTE FUNCTION ui2_advisory_fix_rule_decision_guard();
DROP TRIGGER IF EXISTS trg_audit_advisory_fix_rule_decision ON advisory_fix_rule_decision;
CREATE TRIGGER trg_audit_advisory_fix_rule_decision AFTER INSERT OR UPDATE OR DELETE ON advisory_fix_rule_decision
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('decision_id');

-- Audit classification (UI2_0_B1_02A section 4): operator free text and the actor are redacted; the other columns are
-- listed in AuditRedactionPolicyTest.AUDITED_IN_FULL (ids, closed words, the take, a hash, timestamps).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('advisory_fix_rule_decision', 'note', 2, 'operator free text'),
    ('advisory_fix_rule_decision', 'actor', 2, 'actor fingerprint of the deciding security_admin')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT ON advisory_fix_rule_decision TO ui2_app;

-- Module-role grant (the V260 / V272 pattern): the decision route and the read interface run in ui2-service.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT ON TABLE public.advisory_fix_rule_decision TO ui2_service;
    END IF;
END
$grants$;
