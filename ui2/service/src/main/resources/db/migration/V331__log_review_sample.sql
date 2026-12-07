-- V331 -- log detection engine: the stratified review sample and its labels (design section 6.2 items 5 and 6).
-- Authority: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md (FROZEN) section 6.2 item 5 ("a stratified random sample of
-- 100 hold-out findings: 40 from the top score decile, 40 uniformly at random, 20 from the bottom half ... each finding is
-- labelled independently ... ACTIONABLE, INFORMATIVE, NOISE or CANNOT_TELL") and item 6 (the PROVISIONAL targets), section 7
-- (aiview projection only), section 8.3 (what is stored).
-- Three tables, and no table holds a log line or any free text: a label is one of four words, the sample row holds the period,
-- the seed and counts, and an item points at a finding by id. The findings themselves are read through the existing masked
-- read path, never copied here.
--   1. log_review_sample       one drawn sample: period, seed, who drew it, how many items, the shortfall when a stratum
--                              could not be filled (a closed-vocabulary sentence written by the service, never operator text).
--   2. log_review_sample_item  the findings of a sample with their stratum and rank; written once, in the transaction of the draw.
--   3. log_review_label        one label per (sample, finding, labeller); the labeller is the authenticated actor fingerprint.
-- The sample row and its items are insert-only (guard trigger: no UPDATE, no DELETE). A label may be changed only by its own
-- labeller, only in its label word and time (guard trigger: the audit context names the labeller), and is never deleted.
-- finding_id is deliberately not a foreign key: the retention pass may remove an old finding, and the sample then reads that
-- finding as no longer stored instead of failing the delete of a finding.
-- Audit (V282 pattern): the sample row and the labels carry trg_audit_<table>; the item rows are written in the same audited
-- transaction as their sample row and are listed in AuditCoverageCompletenessTest.NOT_MUTATION_BEARING with that reason.
-- Every statement is repeatable so the dry run can run the file twice inside one rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V331_log_review_sample', true);
SELECT set_config('app.action_id', 'log_review_sample_by_migration', true);

CREATE TABLE IF NOT EXISTS log_review_sample (
    sample_id TEXT PRIMARY KEY CHECK (sample_id ~ '^[0-9a-f-]{36}$'),
    period_from DATE NOT NULL,
    period_to DATE NOT NULL,
    seed BIGINT NOT NULL,
    ordering_rule TEXT NOT NULL CHECK (ordering_rule = 'LAYER_B_SCORE_OR_LAYER_A_SEVERITY_WEIGHT_X100'),
    pool_size INTEGER NOT NULL CHECK (pool_size >= 1),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    item_count INTEGER NOT NULL CHECK (item_count BETWEEN 1 AND 100),
    shortfall_note TEXT CHECK (shortfall_note IS NULL OR char_length(shortfall_note) BETWEEN 1 AND 500),
    CONSTRAINT log_review_sample_period CHECK (period_to >= period_from AND period_to - period_from <= 180),
    CONSTRAINT log_review_sample_items_fit_pool CHECK (item_count <= pool_size)
);
CREATE INDEX IF NOT EXISTS log_review_sample_created ON log_review_sample(created_at DESC);
COMMENT ON TABLE log_review_sample IS
    'One drawn review sample of log findings (design 6.2 item 5): the closed period, the seed, the pool it was drawn from and the shortfall of a stratum that could not be filled. Insert-only; no log text.';
COMMENT ON COLUMN log_review_sample.ordering_rule IS
    'What orders the findings for the top-decile and bottom-half strata: the layer B score, or for a layer A finding (no score) its severity weight x 100. An engineering choice, recorded with the sample.';
COMMENT ON COLUMN log_review_sample.pool_size IS 'Findings of the period that were not SUPPRESSED at the moment of the draw; the draw never reads a clock.';
COMMENT ON COLUMN log_review_sample.shortfall_note IS 'A sentence from a closed vocabulary naming the strata that held fewer findings than asked; null when all three were filled.';

CREATE TABLE IF NOT EXISTS log_review_sample_item (
    sample_id TEXT NOT NULL REFERENCES log_review_sample(sample_id),
    finding_id TEXT NOT NULL CHECK (finding_id ~ '^[0-9a-f]{32}$'),
    stratum TEXT NOT NULL CHECK (stratum IN ('TOP_DECILE', 'RANDOM', 'BOTTOM_HALF')),
    rank_in_stratum INTEGER NOT NULL CHECK (rank_in_stratum >= 1),
    key_value NUMERIC(8, 2) NOT NULL CHECK (key_value >= 0),
    PRIMARY KEY (sample_id, finding_id),
    CONSTRAINT log_review_sample_item_rank UNIQUE (sample_id, stratum, rank_in_stratum)
);
COMMENT ON TABLE log_review_sample_item IS 'The findings of one review sample with their stratum, rank in it and ordering key value. Written once with the sample row.';

CREATE TABLE IF NOT EXISTS log_review_label (
    label_id TEXT PRIMARY KEY CHECK (label_id ~ '^[0-9a-f-]{36}$'),
    sample_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    labeller TEXT NOT NULL CHECK (char_length(labeller) BETWEEN 1 AND 200),
    label TEXT NOT NULL CHECK (label IN ('ACTIONABLE', 'INFORMATIVE', 'NOISE', 'CANNOT_TELL')),
    labelled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT log_review_label_item FOREIGN KEY (sample_id, finding_id) REFERENCES log_review_sample_item(sample_id, finding_id),
    CONSTRAINT log_review_label_one_per_labeller UNIQUE (sample_id, finding_id, labeller)
);
CREATE INDEX IF NOT EXISTS log_review_label_sample ON log_review_label(sample_id, labeller);
COMMENT ON TABLE log_review_label IS
    'One label (ACTIONABLE, INFORMATIVE, NOISE or CANNOT_TELL) of one labeller on one sample item. The labeller is the authenticated actor fingerprint, never a typed name. There is no note column: a label is a word, so no raw text can be stored here.';

-- Insert-only sample and items: nothing is updated or deleted, a wrong sample is drawn again.
CREATE OR REPLACE FUNCTION fn_log_review_sample_guard() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'LOG_REVIEW_SAMPLE_IMMUTABLE';
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_log_review_sample_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS log_review_sample_guard ON log_review_sample;
CREATE TRIGGER log_review_sample_guard BEFORE UPDATE OR DELETE ON log_review_sample
    FOR EACH ROW EXECUTE FUNCTION fn_log_review_sample_guard();
DROP TRIGGER IF EXISTS log_review_sample_item_guard ON log_review_sample_item;
CREATE TRIGGER log_review_sample_item_guard BEFORE UPDATE OR DELETE ON log_review_sample_item
    FOR EACH ROW EXECUTE FUNCTION fn_log_review_sample_guard();

-- A label changes only in its word and time, never is deleted, and only its own labeller may change it: the audit context of the
-- transaction (the same setting fn_audit_capture reads) must name the labeller of the row.
CREATE OR REPLACE FUNCTION fn_log_review_label_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'LOG_REVIEW_LABEL_IMMUTABLE';
    END IF;
    IF NEW.label_id IS DISTINCT FROM OLD.label_id
       OR NEW.sample_id IS DISTINCT FROM OLD.sample_id
       OR NEW.finding_id IS DISTINCT FROM OLD.finding_id
       OR NEW.labeller IS DISTINCT FROM OLD.labeller THEN
        RAISE EXCEPTION 'LOG_REVIEW_LABEL_IMMUTABLE';
    END IF;
    IF current_setting('app.actor_fingerprint', true) IS DISTINCT FROM OLD.labeller THEN
        RAISE EXCEPTION 'LOG_REVIEW_LABEL_NOT_YOURS';
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_log_review_label_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS log_review_label_guard ON log_review_label;
CREATE TRIGGER log_review_label_guard BEFORE UPDATE OR DELETE ON log_review_label
    FOR EACH ROW EXECUTE FUNCTION fn_log_review_label_guard();

-- Audit classification (UI2_0_B1_02A section 4): the actors are tier 2; the rest is listed in AuditRedactionPolicyTest.AUDITED_IN_FULL.
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('log_review_sample', 'created_by', 2, 'actor fingerprint of the administrator who drew the sample'),
    ('log_review_label', 'labeller', 2, 'actor fingerprint of the labeller')
ON CONFLICT (table_name, column_name) DO NOTHING;

GRANT SELECT, INSERT ON log_review_sample TO ui2_app;
GRANT SELECT, INSERT ON log_review_sample_item TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON log_review_label TO ui2_app;

DROP TRIGGER IF EXISTS trg_audit_log_review_sample ON log_review_sample;
CREATE TRIGGER trg_audit_log_review_sample
    AFTER INSERT OR UPDATE OR DELETE ON log_review_sample
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('sample_id');
DROP TRIGGER IF EXISTS trg_audit_log_review_label ON log_review_label;
CREATE TRIGGER trg_audit_log_review_label
    AFTER INSERT OR UPDATE OR DELETE ON log_review_label
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('label_id');

-- Module-role grants (the V242 / V261 / V272 / V282 pattern): the draw, the labelling and the reads run in ui2-service; no DELETE.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT', 'log_review_sample'),
        ('ui2_service', 'SELECT, INSERT', 'log_review_sample_item'),
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'log_review_label')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
