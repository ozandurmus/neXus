-- V344 -- Policy Insights Part R, lane R-4: durable proposal records and the approval ledger.
-- Authority: docs/design/POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4 and section 4.1 row R-4 (Part R APPROVED, PO
-- decision record 2026-12-07 POLICY_INSIGHTS_PART_R). Part R is zero device contact: these tables record what an operator proposes
-- and what a security administrator approved, version-pinned to rule and object hashes (RuleVersion, hash_version 1). Nothing here
-- is a command, a credential or a device reference; no row is ever executed by this product.
-- Three tables:
--   1. policy_change_proposal        the header: pins (policy, snapshot, equivalence), lifecycle state and the actors/times.
--   2. policy_change_proposal_item   one rule decision per row, with the rule_hash/objects_hash pin of that rule.
--   3. policy_change_proposal_event  the append-only ledger of every lifecycle event.
-- Lifecycle: DRAFT -> SUBMITTED -> APPROVED / REJECTED / WITHDRAWN, plus DRAFT -> APPROVED (one-click Propose & Approve) and
-- DRAFT -> WITHDRAWN. Guard triggers: nothing is deleted or truncated; APPROVED, REJECTED and WITHDRAWN headers are write-once
-- (an APPROVED header may only move observation_state, which the passive post-collection projection owns); a SUBMITTED header and its
-- items are frozen except for the decision columns; items change only while the header is DRAFT (an APPROVED item may only move its
-- passive observation columns); events are insert-only.
-- Audit: the header carries trg_audit_policy_change_proposal (fn_audit_capture), whose row snapshot holds correlation_id and
-- product_module ('policy'); the service also puts the proposal's correlation_id into app.correlation_run_id, so every audit_log row
-- of a transition carries it in correlation_run_id. The items and events are written in the same audited transaction as their header
-- and are listed in AuditCoverageCompletenessTest.NOT_MUTATION_BEARING with that reason.
-- policy_id is deliberately not a foreign key: policy_snapshot rows are replaced by later collections and may be removed, and a ledger
-- of approvals must outlive them.
-- Every statement is repeatable so the dry run can run the file twice inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V344_policy_change_proposal', true);
SELECT set_config('app.action_id', 'policy_change_proposal_by_migration', true);

CREATE TABLE IF NOT EXISTS policy_change_proposal (
    proposal_id UUID PRIMARY KEY,
    correlation_id UUID NOT NULL,
    product_module TEXT NOT NULL DEFAULT 'policy' CHECK (product_module = 'policy'),
    policy_id TEXT NOT NULL CHECK (char_length(policy_id) BETWEEN 1 AND 200),
    source_id TEXT NOT NULL CHECK (char_length(source_id) BETWEEN 1 AND 200),
    container_id TEXT NOT NULL CHECK (char_length(container_id) BETWEEN 1 AND 200),
    vendor TEXT NOT NULL CHECK (vendor IN ('CP', 'PAN')),
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 120 AND title !~ '[[:cntrl:]]'),
    change_ticket_ref TEXT CHECK (change_ticket_ref IS NULL OR change_ticket_ref ~ '^[A-Za-z0-9._:/#-]{1,64}$'),
    summary_note TEXT CHECK (summary_note IS NULL OR char_length(summary_note) <= 2000),
    snapshot_collected_at TIMESTAMPTZ NOT NULL,
    snapshot_complete BOOLEAN NOT NULL,
    snapshot_sha256 BYTEA NOT NULL CHECK (octet_length(snapshot_sha256) = 32),
    vendor_revision_ref TEXT CHECK (vendor_revision_ref IS NULL OR char_length(vendor_revision_ref) BETWEEN 1 AND 200),
    across_sections BOOLEAN NOT NULL DEFAULT false,
    package_equivalence TEXT NOT NULL CHECK (package_equivalence IN ('EQUIVALENT', 'CHANGES', 'NOT_PROVEN', 'MIXED_NON_EQUIVALENT')),
    state TEXT NOT NULL CHECK (state IN ('DRAFT', 'SUBMITTED', 'APPROVED', 'REJECTED', 'WITHDRAWN')),
    observation_state TEXT NOT NULL DEFAULT 'NOT_APPLICABLE'
        CHECK (observation_state IN ('NOT_APPLICABLE', 'WAITING_COLLECTION', 'OBSERVED_PARTIAL', 'OBSERVED_COMPLETE', 'STALE_SNAPSHOT')),
    proposal_digest BYTEA CHECK (proposal_digest IS NULL OR octet_length(proposal_digest) = 32),
    created_by TEXT NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    submitted_by TEXT CHECK (submitted_by IS NULL OR char_length(submitted_by) BETWEEN 1 AND 200),
    submitted_at TIMESTAMPTZ,
    approved_by TEXT CHECK (approved_by IS NULL OR char_length(approved_by) BETWEEN 1 AND 200),
    approved_at TIMESTAMPTZ,
    rejected_by TEXT CHECK (rejected_by IS NULL OR char_length(rejected_by) BETWEEN 1 AND 200),
    rejected_at TIMESTAMPTZ,
    rejection_reason TEXT CHECK (rejection_reason IS NULL OR char_length(rejection_reason) BETWEEN 10 AND 2000),
    withdrawn_by TEXT CHECK (withdrawn_by IS NULL OR char_length(withdrawn_by) BETWEEN 1 AND 200),
    withdrawn_at TIMESTAMPTZ,
    supersedes_proposal_id UUID REFERENCES policy_change_proposal(proposal_id),
    CONSTRAINT policy_change_proposal_submitted_has_pin CHECK (state <> 'SUBMITTED'
        OR (submitted_by IS NOT NULL AND submitted_at IS NOT NULL AND proposal_digest IS NOT NULL)),
    CONSTRAINT policy_change_proposal_approved_has_pin CHECK (state <> 'APPROVED'
        OR (approved_by IS NOT NULL AND approved_at IS NOT NULL AND proposal_digest IS NOT NULL)),
    CONSTRAINT policy_change_proposal_rejected_has_reason CHECK (state <> 'REJECTED'
        OR (rejected_by IS NOT NULL AND rejected_at IS NOT NULL AND rejection_reason IS NOT NULL)),
    CONSTRAINT policy_change_proposal_withdrawn_has_actor CHECK (state <> 'WITHDRAWN'
        OR (withdrawn_by IS NOT NULL AND withdrawn_at IS NOT NULL)),
    CONSTRAINT policy_change_proposal_observation_only_when_approved CHECK ((state = 'APPROVED') = (observation_state <> 'NOT_APPLICABLE'))
);
CREATE INDEX IF NOT EXISTS policy_change_proposal_policy ON policy_change_proposal(policy_id, created_at DESC);
CREATE INDEX IF NOT EXISTS policy_change_proposal_correlation ON policy_change_proposal(correlation_id);
COMMENT ON TABLE policy_change_proposal IS
    'Header of one durable Policy Insights change proposal (Part R, R-4): snapshot and equivalence pins, lifecycle state, actors and times. Records an owner/administrator decision only; nothing is executed against any device.';
COMMENT ON COLUMN policy_change_proposal.snapshot_sha256 IS
    'SHA-256 of the evidence reference of the snapshot the proposal was built on (policy id, collection time, rule count): an identity of the read, not a hash of the rule content (the content pins are the item hashes).';
COMMENT ON COLUMN policy_change_proposal.proposal_digest IS
    'SHA-256 over the canonical JSON of the header pins and the ordered items; set on SUBMITTED and APPROVED and checked again on approval.';
COMMENT ON COLUMN policy_change_proposal.observation_state IS
    'Passive post-collection observation (R-7): NOT_APPLICABLE until APPROVED, then WAITING_COLLECTION; never the result of a device contact.';

CREATE TABLE IF NOT EXISTS policy_change_proposal_item (
    item_id UUID PRIMARY KEY,
    proposal_id UUID NOT NULL REFERENCES policy_change_proposal(proposal_id),
    step_order INTEGER NOT NULL CHECK (step_order >= 1),
    rule_key TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 1000),
    rule_id TEXT NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 200),
    inline_parent_path TEXT NOT NULL DEFAULT '' CHECK (char_length(inline_parent_path) <= 1000),
    identity_fallback BOOLEAN NOT NULL,
    stored_rule_number INTEGER NOT NULL,
    stored_rule_name TEXT NOT NULL CHECK (char_length(stored_rule_name) <= 500),
    section_id TEXT NOT NULL CHECK (char_length(section_id) <= 200),
    hash_version SMALLINT NOT NULL DEFAULT 1 CHECK (hash_version >= 1),
    rule_hash BYTEA NOT NULL CHECK (octet_length(rule_hash) = 32),
    objects_hash BYTEA CHECK (objects_hash IS NULL OR octet_length(objects_hash) = 32),
    objects_hash_unknown BOOLEAN NOT NULL DEFAULT false,
    finding_queue TEXT NOT NULL CHECK (finding_queue IN ('expired', 'disabled', 'shadowed', 'unused', 'broad', 'reorder')),
    insight_type TEXT NOT NULL CHECK (insight_type IN ('I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'I7', 'I8', 'I9', 'I10', 'I13')),
    evidence_grade TEXT NOT NULL CHECK (evidence_grade IN ('PROVEN', 'SUPPORTED', 'INDICATED', 'NOT_ESTABLISHED', 'NOT_EVALUABLE')),
    evidence_codes_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_codes_json) = 'array'
        AND jsonb_array_length(evidence_codes_json) <= 20
        AND evidence_codes_json::text !~ '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'),
    option_kind TEXT NOT NULL CHECK (option_kind IN ('DELETE_RULE', 'DISABLE_RULE', 'REORDER_RULE', 'MERGE_RULES', 'KEEP_WITH_REASON')),
    target_rule_key TEXT CHECK (target_rule_key IS NULL OR char_length(target_rule_key) BETWEEN 1 AND 1000),
    target_rule_hash BYTEA CHECK (target_rule_hash IS NULL OR octet_length(target_rule_hash) = 32),
    differing_cell TEXT CHECK (differing_cell IS NULL OR differing_cell IN ('source', 'destination', 'service', 'application')),
    change_effect TEXT NOT NULL CHECK (change_effect IN
        ('NO_BEHAVIOUR_CHANGE', 'VERDICT_SAFE_INSPECTION_CHANGES', 'BEHAVIOUR_MAY_CHANGE', 'RETENTION_NOTE')),
    policy_warnings_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(policy_warnings_json) = 'array'
        AND jsonb_array_length(policy_warnings_json) <= 20),
    decision_reason TEXT CHECK (decision_reason IS NULL OR char_length(decision_reason) BETWEEN 1 AND 2000),
    item_observation TEXT NOT NULL DEFAULT 'PENDING' CHECK (item_observation IN
        ('PENDING', 'DISABLE_OBSERVED', 'REMOVAL_OBSERVED', 'REORDER_OBSERVED', 'MERGE_OBSERVED', 'DRIFTED', 'KEPT_VALID', 'KEPT_INVALIDATED')),
    observed_at TIMESTAMPTZ,
    CONSTRAINT policy_change_proposal_item_step UNIQUE (proposal_id, step_order),
    CONSTRAINT policy_change_proposal_item_one_decision_per_rule UNIQUE (proposal_id, rule_key),
    CONSTRAINT policy_change_proposal_item_objects_unknown CHECK ((objects_hash IS NULL) = objects_hash_unknown),
    CONSTRAINT policy_change_proposal_item_target CHECK (
        (option_kind IN ('REORDER_RULE', 'MERGE_RULES') AND target_rule_key IS NOT NULL AND target_rule_hash IS NOT NULL)
        OR (option_kind NOT IN ('REORDER_RULE', 'MERGE_RULES') AND target_rule_key IS NULL AND target_rule_hash IS NULL)),
    CONSTRAINT policy_change_proposal_item_keep_reason CHECK (option_kind <> 'KEEP_WITH_REASON'
        OR (decision_reason IS NOT NULL AND char_length(decision_reason) BETWEEN 10 AND 2000))
);
CREATE INDEX IF NOT EXISTS policy_change_proposal_item_proposal ON policy_change_proposal_item(proposal_id, step_order);
COMMENT ON TABLE policy_change_proposal_item IS
    'One rule decision of a proposal in execution order, pinned to the rule_hash and objects_hash (RuleVersion, hash_version) the operator saw. evidence_codes_json holds closed evidence tokens only, never an address.';
COMMENT ON COLUMN policy_change_proposal_item.decision_reason IS 'Operator free text of a KEEP_WITH_REASON (required, 10 to 2000 characters) or other decision; withheld from the aiview persona.';

CREATE TABLE IF NOT EXISTS policy_change_proposal_event (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    proposal_id UUID NOT NULL REFERENCES policy_change_proposal(proposal_id),
    event_type TEXT NOT NULL CHECK (event_type IN
        ('CREATED', 'UPDATED', 'SUBMITTED', 'APPROVED', 'REJECTED', 'WITHDRAWN', 'REPORT_GENERATED', 'OBSERVATION_RECORDED')),
    from_state TEXT CHECK (from_state IS NULL OR from_state IN ('DRAFT', 'SUBMITTED', 'APPROVED', 'REJECTED', 'WITHDRAWN')),
    to_state TEXT CHECK (to_state IS NULL OR to_state IN ('DRAFT', 'SUBMITTED', 'APPROVED', 'REJECTED', 'WITHDRAWN')),
    actor TEXT NOT NULL CHECK (char_length(actor) BETWEEN 1 AND 200),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    proposal_digest BYTEA CHECK (proposal_digest IS NULL OR octet_length(proposal_digest) = 32),
    snapshot_collected_at TIMESTAMPTZ,
    item_count INTEGER NOT NULL CHECK (item_count >= 0),
    correlation_id UUID NOT NULL,
    product_module TEXT NOT NULL DEFAULT 'policy' CHECK (product_module = 'policy')
);
CREATE INDEX IF NOT EXISTS policy_change_proposal_event_proposal ON policy_change_proposal_event(proposal_id, event_id);
CREATE INDEX IF NOT EXISTS policy_change_proposal_event_correlation ON policy_change_proposal_event(correlation_id);
COMMENT ON TABLE policy_change_proposal_event IS
    'Append-only ledger of the lifecycle events of a proposal: closed event words, the actor, the digest and the snapshot time. No free text, no names.';

-- Header guard: no delete, identity pins fixed, legal transitions only, terminal and approved states write-once.
CREATE OR REPLACE FUNCTION fn_policy_change_proposal_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'POLICY_PROPOSAL_IMMUTABLE';
    END IF;
    IF NEW.proposal_id IS DISTINCT FROM OLD.proposal_id
       OR NEW.correlation_id IS DISTINCT FROM OLD.correlation_id
       OR NEW.product_module IS DISTINCT FROM OLD.product_module
       OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
       OR NEW.source_id IS DISTINCT FROM OLD.source_id
       OR NEW.container_id IS DISTINCT FROM OLD.container_id
       OR NEW.vendor IS DISTINCT FROM OLD.vendor
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.supersedes_proposal_id IS DISTINCT FROM OLD.supersedes_proposal_id THEN
        RAISE EXCEPTION 'POLICY_PROPOSAL_IMMUTABLE';
    END IF;
    IF OLD.state IN ('REJECTED', 'WITHDRAWN') THEN
        RAISE EXCEPTION 'POLICY_PROPOSAL_IMMUTABLE';
    END IF;
    IF OLD.state = 'APPROVED' THEN
        -- Only the passive observation projection may move, and nothing it does touches a pin, an option or a principal.
        IF NEW.state IS DISTINCT FROM OLD.state
           OR (to_jsonb(NEW) - 'observation_state') IS DISTINCT FROM (to_jsonb(OLD) - 'observation_state') THEN
            RAISE EXCEPTION 'POLICY_PROPOSAL_APPROVED_IMMUTABLE';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
           (OLD.state = 'DRAFT' AND NEW.state IN ('SUBMITTED', 'APPROVED', 'WITHDRAWN'))
        OR (OLD.state = 'SUBMITTED' AND NEW.state IN ('APPROVED', 'REJECTED', 'WITHDRAWN'))) THEN
        RAISE EXCEPTION 'POLICY_PROPOSAL_ILLEGAL_TRANSITION';
    END IF;
    IF OLD.state = 'SUBMITTED' THEN
        -- A submitted proposal is frozen: only the decision columns may be set, and the approval keeps the submitted digest.
        IF NEW.state = 'SUBMITTED' THEN
            RAISE EXCEPTION 'POLICY_PROPOSAL_SUBMITTED_FROZEN';
        END IF;
        IF (to_jsonb(NEW) - ARRAY['state', 'observation_state', 'approved_by', 'approved_at', 'rejected_by', 'rejected_at',
                'rejection_reason', 'withdrawn_by', 'withdrawn_at'])
           IS DISTINCT FROM
           (to_jsonb(OLD) - ARRAY['state', 'observation_state', 'approved_by', 'approved_at', 'rejected_by', 'rejected_at',
                'rejection_reason', 'withdrawn_by', 'withdrawn_at']) THEN
            RAISE EXCEPTION 'POLICY_PROPOSAL_SUBMITTED_FROZEN';
        END IF;
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_policy_change_proposal_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_change_proposal_guard ON policy_change_proposal;
CREATE TRIGGER policy_change_proposal_guard BEFORE UPDATE OR DELETE ON policy_change_proposal
    FOR EACH ROW EXECUTE FUNCTION fn_policy_change_proposal_guard();

-- Item guard: items are written and replaced only while the header is DRAFT; an APPROVED item moves only its observation columns.
CREATE OR REPLACE FUNCTION fn_policy_change_proposal_item_guard() RETURNS trigger AS $$
DECLARE
    v_state TEXT;
BEGIN
    SELECT state INTO v_state FROM policy_change_proposal WHERE proposal_id = COALESCE(NEW.proposal_id, OLD.proposal_id);
    IF TG_OP = 'INSERT' THEN
        IF v_state IS DISTINCT FROM 'DRAFT' THEN
            RAISE EXCEPTION 'POLICY_PROPOSAL_ITEMS_FROZEN';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF v_state IS DISTINCT FROM 'DRAFT' THEN
            RAISE EXCEPTION 'POLICY_PROPOSAL_ITEMS_FROZEN';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.item_id IS DISTINCT FROM OLD.item_id OR NEW.proposal_id IS DISTINCT FROM OLD.proposal_id THEN
        RAISE EXCEPTION 'POLICY_PROPOSAL_ITEMS_FROZEN';
    END IF;
    IF v_state = 'DRAFT' THEN
        RETURN NEW;
    END IF;
    IF v_state = 'APPROVED'
       AND (to_jsonb(NEW) - ARRAY['item_observation', 'observed_at']) IS NOT DISTINCT FROM
           (to_jsonb(OLD) - ARRAY['item_observation', 'observed_at']) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'POLICY_PROPOSAL_ITEMS_FROZEN';
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_policy_change_proposal_item_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_change_proposal_item_guard ON policy_change_proposal_item;
CREATE TRIGGER policy_change_proposal_item_guard BEFORE INSERT OR UPDATE OR DELETE ON policy_change_proposal_item
    FOR EACH ROW EXECUTE FUNCTION fn_policy_change_proposal_item_guard();

-- Event guard: the ledger is append-only.
CREATE OR REPLACE FUNCTION fn_policy_change_proposal_event_guard() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'POLICY_PROPOSAL_EVENT_APPEND_ONLY';
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_policy_change_proposal_event_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS policy_change_proposal_event_guard ON policy_change_proposal_event;
CREATE TRIGGER policy_change_proposal_event_guard BEFORE UPDATE OR DELETE ON policy_change_proposal_event
    FOR EACH ROW EXECUTE FUNCTION fn_policy_change_proposal_event_guard();

-- No table of the ledger is ever truncated.
DROP TRIGGER IF EXISTS policy_change_proposal_no_truncate ON policy_change_proposal;
CREATE TRIGGER policy_change_proposal_no_truncate BEFORE TRUNCATE ON policy_change_proposal
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_change_proposal_event_guard();
DROP TRIGGER IF EXISTS policy_change_proposal_item_no_truncate ON policy_change_proposal_item;
CREATE TRIGGER policy_change_proposal_item_no_truncate BEFORE TRUNCATE ON policy_change_proposal_item
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_change_proposal_event_guard();
DROP TRIGGER IF EXISTS policy_change_proposal_event_no_truncate ON policy_change_proposal_event;
CREATE TRIGGER policy_change_proposal_event_no_truncate BEFORE TRUNCATE ON policy_change_proposal_event
    FOR EACH STATEMENT EXECUTE FUNCTION fn_policy_change_proposal_event_guard();

-- Audit classification (UI2_0_B1_02A section 4): the actors, the operator free text and the typed ticket reference of the header are
-- tier 2; the rest is listed in AuditRedactionPolicyTest.AUDITED_IN_FULL.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('policy_change_proposal', 'created_by', 2, 'actor fingerprint of the proposer'),
    ('policy_change_proposal', 'submitted_by', 2, 'actor fingerprint of the submitter'),
    ('policy_change_proposal', 'approved_by', 2, 'actor fingerprint of the approver'),
    ('policy_change_proposal', 'rejected_by', 2, 'actor fingerprint of the rejecting approver'),
    ('policy_change_proposal', 'withdrawn_by', 2, 'actor fingerprint of the withdrawing operator'),
    ('policy_change_proposal', 'title', 2, 'operator free text'),
    ('policy_change_proposal', 'summary_note', 2, 'operator free text'),
    ('policy_change_proposal', 'change_ticket_ref', 2, 'operator-typed change ticket reference'),
    ('policy_change_proposal', 'rejection_reason', 2, 'operator free text')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON policy_change_proposal TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON policy_change_proposal_item TO ui2_app;
GRANT SELECT, INSERT ON policy_change_proposal_event TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_policy_change_proposal ON policy_change_proposal;
CREATE TRIGGER trg_audit_policy_change_proposal
    AFTER INSERT OR UPDATE OR DELETE ON policy_change_proposal
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('proposal_id');

-- Module-role grants (the V242 / V261 / V272 / V282 / V331 pattern): the proposals are written and read in ui2-service only.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'policy_change_proposal'),
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'policy_change_proposal_item'),
        ('ui2_service', 'SELECT, INSERT', 'policy_change_proposal_event')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
