-- barrier-release: V466 widens the rule change job state CHECK by values only new code writes, adds nullable columns and new tables and replaces ui2_apply_change_role_grants with the same grants plus those of the new tables; an older image keeps working on this schema.
-- V466 -- Rule changes: approval, ledger, rule copies and run states (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md
-- sections 3 to 6, FROZEN 2026-12-26). No gate row, no device command, every switch stays as it is (OFF).
--   rule_change_approval   one approval: digest, typed count, 24 hours, used once by the start of the run.
--   rule_change_decision   what a security_admin decided at a stop; taken once.
--   rule_change_batch/rule the state of every batch and approved rule.
--   rule_change_request    the ledger: one row before each changing request, completed once.
--   rule_change_copy       one encrypted copy set per batch, kept one year; rule_change_copy_read: who read a copy.
-- Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V466_rule_change_run', true);
SELECT set_config('app.action_id', 'rule_change_run_migration', true);

ALTER TABLE rule_change_job DROP CONSTRAINT IF EXISTS rule_change_job_state_check;
ALTER TABLE rule_change_job ADD CONSTRAINT rule_change_job_state_check CHECK (state IN
    ('DRAFT', 'CHECKED', 'APPROVED', 'RUNNING', 'WAITING_FOR_PERSON', 'DONE', 'STOPPED', 'UNCLEAR', 'CANCELLED'));
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS manager_device_id TEXT;
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS source_job_id TEXT REFERENCES rule_change_job(job_id);
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS state_reason TEXT CHECK (char_length(state_reason) <= 80);
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS settled_reason TEXT CHECK (char_length(settled_reason) <= 500);
ALTER TABLE rule_change_job ADD COLUMN IF NOT EXISTS settled_by TEXT;
-- One running, waiting, approved or unsettled unclear job per manager (contract section 4).
CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_change_job_one_per_manager ON rule_change_job (manager_device_id)
    WHERE state IN ('APPROVED', 'RUNNING', 'WAITING_FOR_PERSON', 'UNCLEAR');

CREATE TABLE IF NOT EXISTS rule_change_approval (
    approval_id              TEXT        PRIMARY KEY CHECK (char_length(approval_id) = 36),
    job_id                   TEXT        NOT NULL REFERENCES rule_change_job(job_id),
    job_revision             INTEGER     NOT NULL,
    digest                   TEXT        NOT NULL CHECK (char_length(digest) = 64),
    record_digest            TEXT        NOT NULL CHECK (char_length(record_digest) = 64),
    typed_count              INTEGER     NOT NULL CHECK (typed_count >= 1),
    credential_reference_id  TEXT        NOT NULL,
    reason                   TEXT        CHECK (reason IS NULL OR char_length(reason) BETWEEN 5 AND 500),
    business_hours_confirmed BOOLEAN     NOT NULL,
    approved_by              TEXT        NOT NULL CHECK (btrim(approved_by) <> ''),
    approved_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at               TIMESTAMPTZ NOT NULL,
    engine_job_id            TEXT        NOT NULL UNIQUE,
    used_at                  TIMESTAMPTZ,
    revoked_at               TIMESTAMPTZ,
    CHECK (expires_at <= approved_at + INTERVAL '24 hours'),
    CHECK (used_at IS NULL OR revoked_at IS NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_change_approval_open ON rule_change_approval (job_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS rule_change_decision (
    decision_id   TEXT        PRIMARY KEY CHECK (char_length(decision_id) = 36),
    job_id        TEXT        NOT NULL REFERENCES rule_change_job(job_id),
    engine_job_id TEXT        NOT NULL UNIQUE,
    decision      TEXT        NOT NULL CHECK (decision IN ('CONTINUE', 'COMMIT_AGAIN', 'TAKE_BACK', 'COMPARE')),
    reason        TEXT        CHECK (reason IS NULL OR char_length(reason) <= 500),
    decided_by    TEXT        NOT NULL CHECK (btrim(decided_by) <> ''),
    decided_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    taken_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS rule_change_batch (
    job_id      TEXT        NOT NULL REFERENCES rule_change_job(job_id),
    batch_no    INTEGER     NOT NULL CHECK (batch_no >= 1),
    target_name TEXT        NOT NULL,
    state       TEXT        NOT NULL DEFAULT 'PLANNED' CHECK (state IN ('PLANNED', 'WRITING', 'PROVING_CANDIDATE',
                                'COMMITTING', 'PROVING_RUNNING', 'DONE', 'STOPPED', 'UNCLEAR')),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, batch_no)
);
CREATE TABLE IF NOT EXISTS rule_change_rule (
    job_id        TEXT        NOT NULL,
    batch_no      INTEGER     NOT NULL,
    seq           INTEGER     NOT NULL,
    line_no       INTEGER     NOT NULL,
    rule_uid      TEXT        NOT NULL,
    state         TEXT        NOT NULL DEFAULT 'PLANNED' CHECK (state IN
                      ('PLANNED', 'SKIPPED', 'INTENT', 'WRITTEN', 'REFUSED', 'UNCLEAR', 'PROVEN', 'TAKEN_BACK')),
    note          TEXT        CHECK (char_length(note) <= 80),
    proven_digest TEXT        CHECK (proven_digest IS NULL OR char_length(proven_digest) = 64),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, batch_no, rule_uid),
    FOREIGN KEY (job_id, batch_no) REFERENCES rule_change_batch(job_id, batch_no)
);

-- The ledger (contract section 6). The row itself means "may have changed something" until it has an outcome.
CREATE TABLE IF NOT EXISTS rule_change_request (
    row_id         BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id         TEXT        NOT NULL REFERENCES rule_change_job(job_id),
    batch_no       INTEGER     NOT NULL,
    rule_uid       TEXT        NOT NULL DEFAULT '',
    step           TEXT        NOT NULL CHECK (step IN ('LOCK_ADD', 'RULE_DISABLE', 'RULE_ENABLE',
                       'RULE_REMOVE_DESCRIPTION', 'RULE_DELETE', 'RULE_CREATE', 'RULE_MOVE', 'COMMIT', 'LOCK_REMOVE')),
    take_back      BOOLEAN     NOT NULL,
    round_no       INTEGER     NOT NULL CHECK (round_no >= 0),
    attempt        INTEGER     NOT NULL DEFAULT 1 CHECK (attempt = 1),
    request_sha256 TEXT        NOT NULL CHECK (char_length(request_sha256) = 64),
    outcome        TEXT        CHECK (outcome IN ('ACCEPTED', 'REFUSED', 'UNCLEAR', 'NOT_SENT')),
    detail         TEXT        CHECK (char_length(detail) <= 200),
    intent_at      TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at   TIMESTAMPTZ
);
-- A changing request is never recorded twice: only a proven "not sent" row lets the same request be recorded again.
CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_change_request_once
    ON rule_change_request (job_id, batch_no, rule_uid, step, take_back, round_no)
    WHERE outcome IS DISTINCT FROM 'NOT_SENT';

CREATE TABLE IF NOT EXISTS rule_change_copy (
    job_id      TEXT        NOT NULL REFERENCES rule_change_job(job_id),
    batch_no    INTEGER     NOT NULL,
    ciphertext  BYTEA       NOT NULL,
    wrapped_key BYTEA       NOT NULL,
    key_id      TEXT        NOT NULL,
    stored_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id, batch_no)
);
CREATE TABLE IF NOT EXISTS rule_change_copy_read (
    read_id   TEXT        PRIMARY KEY CHECK (char_length(read_id) = 36),
    job_id    TEXT        NOT NULL,
    batch_no  INTEGER     NOT NULL,
    rule_uid  TEXT        NOT NULL,
    read_by   TEXT        NOT NULL CHECK (btrim(read_by) <> ''),
    read_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Contract section 4: the permitted transitions; staying in a state is always permitted.
CREATE OR REPLACE FUNCTION ui2_rule_change_transition_allowed(p_kind TEXT, p_from TEXT, p_to TEXT) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public AS $$
    SELECT p_from = p_to OR CASE p_kind
      WHEN 'job' THEN (p_from, p_to) IN (VALUES
        ('DRAFT', 'CHECKED'),
        ('DRAFT', 'CANCELLED'),
        ('CHECKED', 'DRAFT'),
        ('CHECKED', 'APPROVED'),
        ('CHECKED', 'CANCELLED'),
        ('APPROVED', 'CHECKED'),
        ('APPROVED', 'DRAFT'),
        ('APPROVED', 'RUNNING'),
        ('APPROVED', 'CANCELLED'),
        ('RUNNING', 'WAITING_FOR_PERSON'),
        ('RUNNING', 'DONE'),
        ('RUNNING', 'STOPPED'),
        ('RUNNING', 'UNCLEAR'),
        ('RUNNING', 'CANCELLED'),
        ('WAITING_FOR_PERSON', 'RUNNING'),
        ('WAITING_FOR_PERSON', 'STOPPED'),
        ('WAITING_FOR_PERSON', 'UNCLEAR'),
        ('WAITING_FOR_PERSON', 'CANCELLED'),
        ('UNCLEAR', 'STOPPED'))
      WHEN 'batch' THEN (p_from, p_to) IN (VALUES
        ('PLANNED', 'WRITING'),
        ('PLANNED', 'DONE'),
        ('PLANNED', 'STOPPED'),
        ('PLANNED', 'UNCLEAR'),
        ('WRITING', 'PLANNED'),
        ('WRITING', 'PROVING_CANDIDATE'),
        ('WRITING', 'DONE'),
        ('WRITING', 'STOPPED'),
        ('WRITING', 'UNCLEAR'),
        ('PROVING_CANDIDATE', 'PLANNED'),
        ('PROVING_CANDIDATE', 'WRITING'),
        ('PROVING_CANDIDATE', 'COMMITTING'),
        ('PROVING_CANDIDATE', 'DONE'),
        ('PROVING_CANDIDATE', 'STOPPED'),
        ('PROVING_CANDIDATE', 'UNCLEAR'),
        ('COMMITTING', 'PLANNED'),
        ('COMMITTING', 'PROVING_CANDIDATE'),
        ('COMMITTING', 'PROVING_RUNNING'),
        ('COMMITTING', 'DONE'),
        ('COMMITTING', 'STOPPED'),
        ('COMMITTING', 'UNCLEAR'),
        ('PROVING_RUNNING', 'PLANNED'),
        ('PROVING_RUNNING', 'PROVING_CANDIDATE'),
        ('PROVING_RUNNING', 'COMMITTING'),
        ('PROVING_RUNNING', 'DONE'),
        ('PROVING_RUNNING', 'STOPPED'),
        ('PROVING_RUNNING', 'UNCLEAR'),
        ('STOPPED', 'PLANNED'),
        ('STOPPED', 'WRITING'),
        ('STOPPED', 'PROVING_CANDIDATE'),
        ('STOPPED', 'COMMITTING'),
        ('STOPPED', 'DONE'),
        ('STOPPED', 'UNCLEAR'),
        ('UNCLEAR', 'PLANNED'),
        ('UNCLEAR', 'WRITING'),
        ('UNCLEAR', 'PROVING_CANDIDATE'),
        ('UNCLEAR', 'COMMITTING'),
        ('UNCLEAR', 'DONE'),
        ('UNCLEAR', 'STOPPED'))
      WHEN 'rule' THEN (p_from, p_to) IN (VALUES
        ('PLANNED', 'SKIPPED'),
        ('PLANNED', 'INTENT'),
        ('PLANNED', 'REFUSED'),
        ('PLANNED', 'UNCLEAR'),
        ('SKIPPED', 'PLANNED'),
        ('SKIPPED', 'INTENT'),
        ('SKIPPED', 'UNCLEAR'),
        ('INTENT', 'PLANNED'),
        ('INTENT', 'WRITTEN'),
        ('INTENT', 'REFUSED'),
        ('INTENT', 'UNCLEAR'),
        ('INTENT', 'PROVEN'),
        ('INTENT', 'TAKEN_BACK'),
        ('WRITTEN', 'PLANNED'),
        ('WRITTEN', 'REFUSED'),
        ('WRITTEN', 'UNCLEAR'),
        ('WRITTEN', 'PROVEN'),
        ('WRITTEN', 'TAKEN_BACK'),
        ('REFUSED', 'PLANNED'),
        ('REFUSED', 'SKIPPED'),
        ('REFUSED', 'INTENT'),
        ('REFUSED', 'UNCLEAR'),
        ('UNCLEAR', 'PLANNED'),
        ('UNCLEAR', 'WRITTEN'),
        ('UNCLEAR', 'REFUSED'),
        ('UNCLEAR', 'PROVEN'),
        ('UNCLEAR', 'TAKEN_BACK'),
        ('PROVEN', 'UNCLEAR'),
        ('PROVEN', 'TAKEN_BACK'))
      ELSE FALSE END
$$;

CREATE OR REPLACE FUNCTION ui2_rule_change_job_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state NOT IN ('DRAFT', 'CHECKED') THEN
            RAISE EXCEPTION 'RULE_CHANGE_TRANSITION: a job starts as DRAFT or CHECKED';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT ui2_rule_change_transition_allowed('job', OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'RULE_CHANGE_TRANSITION: job % to %', OLD.state, NEW.state;
    END IF;
    -- What was approved never changes under a job that is approved, running or ended.
    IF OLD.state NOT IN ('DRAFT', 'CHECKED', 'APPROVED') OR NEW.state IN ('RUNNING') THEN
        IF (NEW.action, NEW.digest, NEW.revision, NEW.first_batch, NEW.rules_per_commit, NEW.description_text,
            NEW.after_batch, NEW.commit_wait_minutes, NEW.stop_after_failures, NEW.start_at, NEW.source_job_id,
            NEW.manager_device_id) IS DISTINCT FROM (OLD.action, OLD.digest, OLD.revision, OLD.first_batch,
            OLD.rules_per_commit, OLD.description_text, OLD.after_batch, OLD.commit_wait_minutes,
            OLD.stop_after_failures, OLD.start_at, OLD.source_job_id, OLD.manager_device_id)
           AND NOT (NEW.state = 'CANCELLED' AND NEW.digest = OLD.digest) THEN
            RAISE EXCEPTION 'RULE_CHANGE_FIXED: an approved job does not change';
        END IF;
    END IF;
    IF OLD.state = 'CHECKED' AND NEW.state = 'APPROVED' AND NOT EXISTS (SELECT 1 FROM rule_change_approval
            WHERE job_id = NEW.job_id AND used_at IS NULL AND revoked_at IS NULL AND job_revision = NEW.revision
              AND record_digest = NEW.digest AND typed_count = NEW.selected_rules) THEN
        RAISE EXCEPTION 'RULE_CHANGE_NOT_APPROVED: no approval of this record';
    END IF;
    -- Any change ends an approval that was not used.
    IF OLD.state = 'APPROVED' AND NEW.state = 'APPROVED' AND (NEW.digest, NEW.revision) IS DISTINCT FROM (OLD.digest, OLD.revision) THEN
        RAISE EXCEPTION 'RULE_CHANGE_FIXED: an approved job does not change';
    END IF;
    IF OLD.state = 'APPROVED' AND NEW.state IN ('CHECKED', 'DRAFT', 'CANCELLED') THEN
        UPDATE rule_change_approval SET revoked_at = now()
         WHERE job_id = NEW.job_id AND used_at IS NULL AND revoked_at IS NULL;
    END IF;
    -- A run starts only by using up the one open, unexpired approval of exactly this record.
    IF OLD.state = 'APPROVED' AND NEW.state = 'RUNNING' THEN
        UPDATE rule_change_approval SET used_at = now()
         WHERE job_id = NEW.job_id AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()
           AND job_revision = NEW.revision AND record_digest = NEW.digest;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'RULE_CHANGE_NOT_APPROVED: no open approval of this record';
        END IF;
    END IF;
    IF NEW.state = 'CANCELLED' AND OLD.state IN ('RUNNING', 'WAITING_FOR_PERSON')
       AND EXISTS (SELECT 1 FROM rule_change_request WHERE job_id = NEW.job_id AND outcome IS NULL) THEN
        RAISE EXCEPTION 'RULE_CHANGE_TRANSITION: a sent request has no answer; the job ends UNCLEAR';
    END IF;
    IF OLD.state = 'UNCLEAR' AND NEW.state <> 'UNCLEAR'
       AND (NEW.settled_by IS NULL OR char_length(coalesce(btrim(NEW.settled_reason), '')) < 5) THEN
        RAISE EXCEPTION 'RULE_CHANGE_TRANSITION: an unclear job leaves only when settled with a reason';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_job_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_job_guard ON rule_change_job;
CREATE TRIGGER rule_change_job_guard BEFORE INSERT OR UPDATE ON rule_change_job
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_job_guard();

CREATE OR REPLACE FUNCTION ui2_rule_change_state_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NOT ui2_rule_change_transition_allowed(TG_ARGV[0], OLD.state, NEW.state) THEN
        RAISE EXCEPTION 'RULE_CHANGE_TRANSITION: % % to %', TG_ARGV[0], OLD.state, NEW.state;
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_state_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_batch_guard ON rule_change_batch;
CREATE TRIGGER rule_change_batch_guard BEFORE UPDATE ON rule_change_batch
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_state_guard('batch');
DROP TRIGGER IF EXISTS rule_change_rule_guard ON rule_change_rule;
CREATE TRIGGER rule_change_rule_guard BEFORE UPDATE ON rule_change_rule
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_state_guard('rule');

-- The list of a job changes only while it is a draft or checked (the approved list is what runs).
CREATE OR REPLACE FUNCTION ui2_rule_change_list_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_job TEXT := CASE WHEN TG_OP = 'DELETE' THEN OLD.job_id ELSE NEW.job_id END;
BEGIN
    IF EXISTS (SELECT 1 FROM rule_change_job WHERE job_id = v_job AND state NOT IN ('DRAFT', 'CHECKED')) THEN
        RAISE EXCEPTION 'RULE_CHANGE_FIXED: the list of this job does not change';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_list_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_item_guard ON rule_change_item;
CREATE TRIGGER rule_change_item_guard BEFORE INSERT OR UPDATE OR DELETE ON rule_change_item
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_list_guard();
DROP TRIGGER IF EXISTS rule_change_part_guard ON rule_change_part;
CREATE TRIGGER rule_change_part_guard BEFORE INSERT OR UPDATE OR DELETE ON rule_change_part
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_list_guard();

DROP TRIGGER IF EXISTS rule_change_batch_fixed ON rule_change_batch;
CREATE TRIGGER rule_change_batch_fixed BEFORE DELETE ON rule_change_batch
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_list_guard();
DROP TRIGGER IF EXISTS rule_change_rule_fixed ON rule_change_rule;
CREATE TRIGGER rule_change_rule_fixed BEFORE DELETE ON rule_change_rule
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_list_guard();

-- An approval is used or revoked once and never otherwise changed.
CREATE OR REPLACE FUNCTION ui2_rule_change_approval_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF OLD.used_at IS NOT NULL OR OLD.revoked_at IS NOT NULL
       OR (to_jsonb(NEW) - 'used_at' - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'used_at' - 'revoked_at') THEN
        RAISE EXCEPTION 'RULE_CHANGE_APPROVAL: an approval is single use';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_approval_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_approval_guard ON rule_change_approval;
CREATE TRIGGER rule_change_approval_guard BEFORE UPDATE ON rule_change_approval
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_approval_guard();

-- The ledger: a row is written only for a running job, completed once, and never removed.
CREATE OR REPLACE FUNCTION ui2_rule_change_request_guard() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.outcome IS NOT NULL OR NOT EXISTS (SELECT 1 FROM rule_change_job j JOIN rule_change_approval a
                ON a.job_id = j.job_id AND a.used_at IS NOT NULL
                WHERE j.job_id = NEW.job_id AND j.state = 'RUNNING') THEN
            RAISE EXCEPTION 'RULE_CHANGE_LEDGER: a request is recorded for an approved running job, without an outcome';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.outcome IS NULL AND NEW.outcome IS NOT NULL
       AND (to_jsonb(NEW) - 'outcome' - 'detail' - 'completed_at')
           = (to_jsonb(OLD) - 'outcome' - 'detail' - 'completed_at') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'RULE_CHANGE_LEDGER: a row is completed once and never changed or removed';
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_request_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_request_guard ON rule_change_request;
CREATE TRIGGER rule_change_request_guard BEFORE INSERT OR UPDATE OR DELETE ON rule_change_request
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_request_guard();

CREATE OR REPLACE FUNCTION ui2_rule_change_copy_immutable() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    RAISE EXCEPTION 'RULE_CHANGE_COPY: a rule copy does not change';
END
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_copy_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS rule_change_copy_immutable ON rule_change_copy;
CREATE TRIGGER rule_change_copy_immutable BEFORE UPDATE ON rule_change_copy
    FOR EACH ROW EXECUTE FUNCTION ui2_rule_change_copy_immutable();

-- The only way a copy leaves: older than one year, called by the worker's retention pass.
CREATE OR REPLACE FUNCTION ui2_rule_change_copy_prune() RETURNS BIGINT
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    WITH removed AS (DELETE FROM rule_change_copy WHERE stored_at < now() - interval '1 year' RETURNING 1)
    SELECT count(*) FROM removed
$$;
REVOKE ALL ON FUNCTION ui2_rule_change_copy_prune() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ui2_rule_change_copy_prune() TO ui2_app;

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('rule_change_job', 'settled_reason', 2, 'operator free text (why an unclear job was settled)'),
    ('rule_change_approval', 'reason', 2, 'operator free text (approval reason)'),
    ('rule_change_decision', 'reason', 2, 'operator free text (decision reason)')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS trg_audit_rule_change_approval ON rule_change_approval;
CREATE TRIGGER trg_audit_rule_change_approval AFTER INSERT OR UPDATE OR DELETE ON rule_change_approval
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('approval_id');
DROP TRIGGER IF EXISTS trg_audit_rule_change_decision ON rule_change_decision;
CREATE TRIGGER trg_audit_rule_change_decision AFTER INSERT OR UPDATE OR DELETE ON rule_change_decision
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('decision_id');
DROP TRIGGER IF EXISTS trg_audit_rule_change_copy_read ON rule_change_copy_read;
CREATE TRIGGER trg_audit_rule_change_copy_read AFTER INSERT OR UPDATE OR DELETE ON rule_change_copy_read
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('read_id');

GRANT SELECT, INSERT, UPDATE ON rule_change_approval, rule_change_decision TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rule_change_batch, rule_change_rule TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON rule_change_request TO ui2_app;
GRANT SELECT, INSERT ON rule_change_copy, rule_change_copy_read TO ui2_app;

-- Module-role grants (the V360 pattern): the service approves, decides and reads; it writes neither ledger nor copy.
DO $grants$
DECLARE
    v_rec RECORD;
    v_role TEXT;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('SELECT, INSERT, UPDATE', 'rule_change_approval'),
        ('SELECT, INSERT, UPDATE', 'rule_change_decision'),
        ('SELECT, INSERT, DELETE', 'rule_change_batch'),
        ('SELECT, INSERT, DELETE', 'rule_change_rule'),
        ('SELECT', 'rule_change_request'),
        ('SELECT', 'rule_change_copy'),
        ('SELECT, INSERT', 'rule_change_copy_read')
    ) AS g(privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO ui2_service', v_rec.privs, v_rec.tbl_name);
        END IF;
    END LOOP;
    FOREACH v_role IN ARRAY ARRAY['ui2_backup', 'ui2_worker_general']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.ui2_rule_change_copy_prune() TO %I', v_role);
        END IF;
    END LOOP;
END
$grants$;

CREATE OR REPLACE FUNCTION ui2_apply_change_role_grants(p_role TEXT DEFAULT 'ui2_change')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
    v_rec RECORD;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        BEGIN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', p_role);
        EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
            NULL;
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role) THEN
        RAISE NOTICE 'database role % does not exist; its grants are skipped until it exists', p_role;
        RETURN 1;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', p_role);
    BEGIN
        EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), p_role);
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'CONNECT on database % was not granted to % (not the database owner)', current_database(), p_role;
    END;
    FOR v_rec IN SELECT * FROM (VALUES
        ('jobs', 'SELECT, UPDATE'),
        ('job_step_attempt', 'SELECT, INSERT, UPDATE'),
        ('module_runtime_control', 'SELECT'),
        ('runtime_task_lease', 'SELECT, UPDATE, DELETE'),
        ('endpoint_admission', 'SELECT, UPDATE, DELETE'),
        ('runtime_instance_heartbeat', 'SELECT, INSERT, UPDATE'),
        ('event_trigger_settings', 'SELECT'),
        ('devices', 'SELECT'),
        ('endpoints', 'SELECT'),
        ('credentials', 'SELECT'),
        ('credential_references', 'SELECT'),
        ('gate_registry', 'SELECT'),
        ('rule_change_vendor_switch', 'SELECT'),
        ('rule_change_target_permission', 'SELECT'),
        ('rule_change_account_permission', 'SELECT'),
        ('rule_change_manager_certificate', 'SELECT'),
        ('job_live_event', 'SELECT, INSERT'),
        ('rule_change_job', 'SELECT'),
        ('rule_change_part', 'SELECT'),
        ('rule_change_item', 'SELECT'),
        ('rule_change_approval', 'SELECT'),
        ('rule_change_decision', 'SELECT'),
        ('rule_change_batch', 'SELECT, UPDATE'),
        ('rule_change_rule', 'SELECT, UPDATE'),
        ('rule_change_request', 'SELECT, INSERT'),
        ('rule_change_copy', 'SELECT, INSERT')
    ) AS g(tbl_name, privs)
    LOOP
        IF to_regclass('public.' || v_rec.tbl_name) IS NOT NULL THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, p_role);
        END IF;
    END LOOP;
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_release_orphan_quarantines()'),
        ('ui2_quarantine_owner_gone(text)'),
        ('ui2_release_settled_failover_leases(text)'),
        ('ui2_failover_lease_settled(text)'),
        ('ui2_release_settled_config_sync_leases()'),
        ('ui2_config_sync_lease_settled(text)'),
        ('ui2_current_role_module()'),
        ('ui2_schema_version_check(text)'),
        ('ui2_capability_owner_module(text)'),
        ('ui2_next_task_lease_epoch()'),
        ('ui2_job_owner_valid(text,bigint)'),
        ('ui2_manager_reads_paused(text,text)'),
        ('ui2_job_manager_reads_paused(text)')
    ) AS f(signature)
    LOOP
        IF to_regprocedure('public.' || v_rec.signature) IS NOT NULL THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO %I', v_rec.signature, p_role);
        END IF;
    END LOOP;
    EXECUTE format('GRANT UPDATE (admission_grants, admission_wait_ms, drain_ack_at, drain_ack_generation, '
        || 'drain_generation, drain_requested, owner_heartbeat_at, owner_instance, pool_active, pool_idle, pool_pending, '
        || 'pool_timeouts, pool_wait_nanos) ON TABLE public.module_runtime_control TO %I', p_role);
    EXECUTE format('GRANT INSERT (entry_id, manager_device_id, fingerprint_sha256, subject_cn, issuer_cn, not_after) '
        || 'ON TABLE public.rule_change_manager_certificate TO %I', p_role);
    -- V466: the run writes states and outcomes only; it cannot write a job, an approval or a decision otherwise.
    IF to_regclass('public.rule_change_approval') IS NOT NULL THEN
        EXECUTE format('GRANT UPDATE (state, state_reason, updated_at, updated_by) ON TABLE public.rule_change_job TO %I', p_role);
        EXECUTE format('GRANT UPDATE (used_at) ON TABLE public.rule_change_approval TO %I', p_role);
        EXECUTE format('GRANT UPDATE (taken_at) ON TABLE public.rule_change_decision TO %I', p_role);
        EXECUTE format('GRANT UPDATE (outcome, detail, completed_at) ON TABLE public.rule_change_request TO %I', p_role);
    END IF;
    RETURN 0;
END
$fn$;
REVOKE ALL ON FUNCTION ui2_apply_change_role_grants(TEXT) FROM PUBLIC;

SELECT ui2_apply_change_role_grants();

-- Contract section 9: the rule change mails use the existing notification routes. The type CHECK is replaced by a
-- superset (the V438 pattern), so an older image (which skips an unknown type) keeps working.
ALTER TABLE notification_routes DROP CONSTRAINT IF EXISTS notification_routes_type_check;
ALTER TABLE notification_routes ADD CONSTRAINT notification_routes_type_check
    CHECK (type IN ('admin_event', 'login_security', 'backup_failure', 'job_failure',
        'config_change', 'compliance_regression', 'device_health', 'security_scan', 'device_crash_file',
        'backup_size_anomaly', 'log_finding_critical', 'generic_device_connection', 'rule_change')) NOT VALID;
ALTER TABLE notification_routes VALIDATE CONSTRAINT notification_routes_type_check;
INSERT INTO notification_routes(type, enabled, watermark_audit, watermark_time, updated_by)
VALUES ('rule_change', true, 0, now(), 'rule-change-run-migration')
ON CONFLICT (type) DO NOTHING;
