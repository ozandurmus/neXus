-- V286 -- Rule object usage ledger, storage only (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md,
-- FROZEN 2026-11-30, sections 6.3, 10, 11; step L4; ROU-L1 and the storage side of ROU-L2). No intake route, no UI, no
-- device command: this file only creates the tables the later steps (L5 intake, L6 coverage engine) write.
--
-- Aggregates only (ROU-5 stays): every column holds an opaque key, a date, a count or a closed word. The only JSONB
-- column (invalid_by_reason, counts per closed reason word) carries the V146 "no raw key" CHECK (rows, raw, file, csv,
-- mapping, headers: ROU-L1); the observed value sets are encrypted bytes (the artefact cipher, D15: 90 days), not JSONB.
-- Keys (scope = policy id, rule key, object id, device ids) are opaque text built elsewhere (PolicySnapshot.ref) and are
-- never parsed, trimmed, cased or padded here (identity law).
--
-- Tables:
--   rou_ledger_upload          registry, one row per accepted upload; unique per (scope, day, gateway set, variant) so a
--                              re-upload supersedes (6.3, D2); audited by trg_audit_rou_ledger_upload (ids only)
--   rou_ledger_gateway_alias   D7: a security_admin confirms "log value X = enrolled device Y" once per scope; exact equality
--                              on the stored value; audited by trg_audit_rou_ledger_gateway_alias (ids only)
--   rou_ledger_daily           (upload, rule key, dimension, object id) flow count, first, last; held for the 35-day
--                              correction window, then folded (6.3, 10)
--   rou_ledger_cumulative      (scope, rule key, dimension, object id) first seen, last seen, flow count, days seen,
--                              memberSince, removal date, state
--   rou_ledger_coverage        (scope, rule key, day) one coverage word (6.4)
--   rou_ledger_rule            (scope, rule key) identity flag and removal date, so retention can follow a rule removal
--   rou_ledger_value_set       observed value set per upload, rule and cell, encrypted (section 10, D15), 90 days
-- The five tables other than the registry and the alias table are written only inside the audited POLICY_OFFLINE_WRITE
-- action of a registry or alias change, a fold or a retention pass (fn_guard_rou_ledger_write refuses any other write).
-- Their INSERTs and UPDATEs are high-volume derived rows (the registry row is the audited record, as for
-- cutover_assessment_flow, V217); every DELETE is audited by a statement-level trigger (trg_audit_<table>, the V156
-- pattern): one audit_log row per statement and scope with the actor, the action, the scope and the deleted row count,
-- never a key, an object or a value. An operator delete-on-demand (D15) and every retention purge therefore leave a record.
--
-- Expand-safe (MigrationAdditiveFenceTest): new tables, indexes, functions and triggers only. Every statement is repeatable
-- so the dry run can run the file twice in one transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V286_rou_ledger_storage', true);
SELECT set_config('app.action_id', 'rou_ledger_storage_by_migration', true);

-- ------------------------------------------------------------------------------------------------ upload registry
CREATE TABLE IF NOT EXISTS rou_ledger_upload (
    upload_id TEXT PRIMARY KEY CHECK (char_length(upload_id) BETWEEN 8 AND 64),
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 512),
    day DATE NOT NULL,
    gateway_set TEXT[] NOT NULL CHECK (cardinality(gateway_set) BETWEEN 1 AND 200 AND array_position(gateway_set, NULL) IS NULL),
    variant TEXT NOT NULL CHECK (variant IN ('S1', 'S2')),
    collapse_prefix TEXT CHECK (collapse_prefix IS NULL OR char_length(collapse_prefix) BETWEEN 1 AND 16),
    query_version TEXT CHECK (query_version IS NULL OR char_length(query_version) BETWEEN 1 AND 64),
    ledger_time_zone TEXT NOT NULL DEFAULT 'UTC' CHECK (char_length(ledger_time_zone) BETWEEN 1 AND 64),
    digest_sha256 TEXT NOT NULL CHECK (digest_sha256 ~ '^[0-9a-f]{64}$'),
    uploader TEXT NOT NULL CHECK (char_length(uploader) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    status TEXT NOT NULL DEFAULT 'LIVE' CHECK (status IN ('LIVE', 'SEALED')),
    row_count BIGINT NOT NULL CHECK (row_count >= 0),
    attributed_count BIGINT NOT NULL CHECK (attributed_count >= 0),
    unattributable_count BIGINT NOT NULL CHECK (unattributable_count >= 0),
    not_in_snapshot_count BIGINT NOT NULL CHECK (not_in_snapshot_count >= 0),
    invalid_by_reason JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(invalid_by_reason) = 'object'
        AND octet_length(invalid_by_reason::text) <= 4096
        AND NOT invalid_by_reason ?| ARRAY['rows', 'raw', 'file', 'csv', 'mapping', 'headers']),
    CONSTRAINT rou_ledger_upload_key UNIQUE (scope, day, gateway_set, variant)
);
CREATE INDEX IF NOT EXISTS rou_ledger_upload_scope_day ON rou_ledger_upload(scope, day);
CREATE INDEX IF NOT EXISTS rou_ledger_upload_live_day ON rou_ledger_upload(day) WHERE status = 'LIVE';
COMMENT ON TABLE rou_ledger_upload IS
    'Registry of accepted usage-ledger uploads: day, gateway set, variant, a SHA-256 digest of the decompressed bytes (a digest, never content) and counts. Unique per (scope, day, gateway set, variant): a re-upload supersedes. Aggregates only.';

-- ------------------------------------------------------------------------------------------------ gateway alias (D7)
CREATE TABLE IF NOT EXISTS rou_ledger_gateway_alias (
    alias_id TEXT PRIMARY KEY CHECK (char_length(alias_id) BETWEEN 8 AND 64),
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 512),
    log_value TEXT NOT NULL CHECK (char_length(log_value) BETWEEN 1 AND 512),
    device_id TEXT NOT NULL CHECK (char_length(device_id) BETWEEN 1 AND 256),
    confirmed_by TEXT NOT NULL CHECK (char_length(confirmed_by) BETWEEN 1 AND 256),
    confirmed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT rou_ledger_gateway_alias_value UNIQUE (scope, log_value)
);
COMMENT ON TABLE rou_ledger_gateway_alias IS
    'D7: one security_admin confirmation "log value X is enrolled device Y" per scope. log_value is stored exactly as the log writes it; lookup is exact equality, no trim, case fold or other normalization (identity law). The value is a device identity: masked for aiview, never exported, never in an audit row.';

-- ------------------------------------------------------------------------------------------------ daily usage
CREATE TABLE IF NOT EXISTS rou_ledger_daily (
    upload_id TEXT NOT NULL REFERENCES rou_ledger_upload(upload_id) ON DELETE CASCADE,
    rule_key TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 1024),
    dimension TEXT NOT NULL CHECK (dimension IN ('RULE', 'SOURCE', 'DESTINATION', 'SERVICE', 'APPLICATION')),
    object_id TEXT NOT NULL CHECK (char_length(object_id) <= 1024),
    flow_count BIGINT NOT NULL CHECK (flow_count >= 0),
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (upload_id, rule_key, dimension, object_id),
    CONSTRAINT rou_ledger_daily_object CHECK ((dimension = 'RULE') = (object_id = '')),
    CONSTRAINT rou_ledger_daily_span CHECK (last_seen >= first_seen)
);
COMMENT ON TABLE rou_ledger_daily IS
    'Per upload, rule and object: flow count and first/last time. Held for the correction window (35 days), then folded into rou_ledger_cumulative and deleted. Keys, counts and times only.';

-- ------------------------------------------------------------------------------------------------ cumulative usage
CREATE TABLE IF NOT EXISTS rou_ledger_cumulative (
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 512),
    rule_key TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 1024),
    dimension TEXT NOT NULL CHECK (dimension IN ('RULE', 'SOURCE', 'DESTINATION', 'SERVICE', 'APPLICATION')),
    object_id TEXT NOT NULL CHECK (char_length(object_id) <= 1024),
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    flow_count BIGINT NOT NULL DEFAULT 0 CHECK (flow_count >= 0),
    days_seen INTEGER NOT NULL DEFAULT 0 CHECK (days_seen >= 0),
    member_since DATE,
    removed_on DATE,
    state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'MEMBER_REMOVED')),
    PRIMARY KEY (scope, rule_key, dimension, object_id),
    CONSTRAINT rou_ledger_cumulative_object CHECK ((dimension = 'RULE') = (object_id = '')),
    CONSTRAINT rou_ledger_cumulative_seen CHECK ((first_seen IS NULL) = (last_seen IS NULL)
        AND (first_seen IS NULL OR last_seen >= first_seen)
        AND (first_seen IS NOT NULL OR (flow_count = 0 AND days_seen = 0))),
    CONSTRAINT rou_ledger_cumulative_removal CHECK ((state = 'ACTIVE') = (removed_on IS NULL))
);
CREATE INDEX IF NOT EXISTS rou_ledger_cumulative_removed ON rou_ledger_cumulative(removed_on) WHERE removed_on IS NOT NULL;
COMMENT ON TABLE rou_ledger_cumulative IS
    'Per scope, rule and object: first seen, last seen, flow count, days seen, memberSince and removal. The day totals of sealed days; live days are in rou_ledger_daily (cumulative = folded + live). A member row with no traffic has null first/last seen. Aggregates only.';

-- ------------------------------------------------------------------------------------------------ rule-day coverage (6.4)
CREATE TABLE IF NOT EXISTS rou_ledger_coverage (
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 512),
    rule_key TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 1024),
    day DATE NOT NULL,
    coverage_word TEXT NOT NULL CHECK (coverage_word IN ('COVERED', 'COUNTER_COVERED', 'PARTIAL_GATEWAYS', 'NOT_LOGGED',
        'LOG_UNKNOWN', 'RULE_CHANGED', 'LOG_COUNTER_MISMATCH', 'DEGRADED')),
    missing_gateways INTEGER NOT NULL DEFAULT 0 CHECK (missing_gateways >= 0),
    snapshot_basis TEXT NOT NULL DEFAULT 'SNAPSHOT_IN_FORCE' CHECK (snapshot_basis IN ('SNAPSHOT_IN_FORCE', 'SNAPSHOT_NEAREST')),
    PRIMARY KEY (scope, rule_key, day)
);
CREATE INDEX IF NOT EXISTS rou_ledger_coverage_scope_day ON rou_ledger_coverage(scope, day);
COMMENT ON TABLE rou_ledger_coverage IS
    'One closed coverage word per (scope, rule key, day) (amendment 6.4) with the missing-gateway count and the snapshot basis (D11). Never a row or a value.';

-- ------------------------------------------------------------------------------------------------ rule identity record
CREATE TABLE IF NOT EXISTS rou_ledger_rule (
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 512),
    rule_key TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 1024),
    identity_fallback BOOLEAN NOT NULL DEFAULT false,
    added_on DATE NOT NULL,
    removed_on DATE,
    PRIMARY KEY (scope, rule_key),
    CONSTRAINT rou_ledger_rule_span CHECK (removed_on IS NULL OR removed_on >= added_on)
);
CREATE INDEX IF NOT EXISTS rou_ledger_rule_removed ON rou_ledger_rule(removed_on) WHERE removed_on IS NOT NULL;
COMMENT ON TABLE rou_ledger_rule IS
    'One row per ledger rule key: whether the key is a name fallback (7.1), the day it entered the ledger and the day it was removed from the policy (7.4). The removal day starts the 400-day retention of its cumulative and coverage rows (D15).';

-- ------------------------------------------------------------------------------------------------ observed value sets (D15)
CREATE TABLE IF NOT EXISTS rou_ledger_value_set (
    upload_id TEXT NOT NULL REFERENCES rou_ledger_upload(upload_id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (char_length(scope) BETWEEN 1 AND 512),
    rule_key TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 1024),
    cell TEXT NOT NULL CHECK (cell IN ('SOURCE', 'DESTINATION', 'SERVICE', 'APPLICATION')),
    entry_count INTEGER NOT NULL CHECK (entry_count >= 0),
    too_diverse BOOLEAN NOT NULL DEFAULT false,
    sealed_payload BYTEA CHECK (sealed_payload IS NULL OR octet_length(sealed_payload) <= 4194304),
    wrapped_data_key BYTEA,
    key_id TEXT CHECK (key_id IS NULL OR char_length(key_id) BETWEEN 1 AND 64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (upload_id, rule_key, cell),
    CONSTRAINT rou_ledger_value_set_sealed CHECK (
        (too_diverse AND sealed_payload IS NULL AND wrapped_data_key IS NULL AND key_id IS NULL AND entry_count = 0)
        OR (NOT too_diverse AND sealed_payload IS NOT NULL AND wrapped_data_key IS NOT NULL AND key_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS rou_ledger_value_set_scope ON rou_ledger_value_set(scope, created_at);
COMMENT ON TABLE rou_ledger_value_set IS
    'Tuple-derived observed value set per upload, rule and cell, kept only as ciphertext of the artefact cipher (AES-GCM, data key wrapped under the master key) for 90 days (PO Q6, D15), deleted on demand. A set over the cap is stored as too_diverse with no payload (UNKNOWN, never a guess).';

-- ------------------------------------------------------------------------------------------------ guards and audit
-- Every write to the five data tables must run inside the audited POLICY_OFFLINE_WRITE action (the registry/alias audit
-- triggers check the same action); anything else is refused, as fn_guard_cutover_assessment_flow does (V217).
CREATE OR REPLACE FUNCTION fn_guard_rou_ledger_write() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF coalesce(current_setting('app.actor_fingerprint', true), '') = ''
       OR current_setting('app.action_id', true) IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION fn_guard_rou_ledger_write() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_guard_rou_ledger_daily ON rou_ledger_daily;
CREATE TRIGGER trg_guard_rou_ledger_daily BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_daily
    FOR EACH ROW EXECUTE FUNCTION fn_guard_rou_ledger_write();
DROP TRIGGER IF EXISTS trg_guard_rou_ledger_cumulative ON rou_ledger_cumulative;
CREATE TRIGGER trg_guard_rou_ledger_cumulative BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_cumulative
    FOR EACH ROW EXECUTE FUNCTION fn_guard_rou_ledger_write();
DROP TRIGGER IF EXISTS trg_guard_rou_ledger_coverage ON rou_ledger_coverage;
CREATE TRIGGER trg_guard_rou_ledger_coverage BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_coverage
    FOR EACH ROW EXECUTE FUNCTION fn_guard_rou_ledger_write();
DROP TRIGGER IF EXISTS trg_guard_rou_ledger_rule ON rou_ledger_rule;
CREATE TRIGGER trg_guard_rou_ledger_rule BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_rule
    FOR EACH ROW EXECUTE FUNCTION fn_guard_rou_ledger_write();
DROP TRIGGER IF EXISTS trg_guard_rou_ledger_value_set ON rou_ledger_value_set;
CREATE TRIGGER trg_guard_rou_ledger_value_set BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_value_set
    FOR EACH ROW EXECUTE FUNCTION fn_guard_rou_ledger_write();

-- Delete audit of the five data tables (V156 pattern: one audit_log row per statement and scope, with the row count). A delete
-- needs the audit context exactly as the registry audit does; the row carries the scope (the daily table has no scope column:
-- the opaque upload id, whose registry row is audited), the closed operation word and a count, never a rule key, an object id
-- or a value. PostgreSQL allows transition tables on single-event triggers only, hence one AFTER DELETE trigger per table.
CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_daily() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    r RECORD;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    FOR r IN SELECT upload_id AS k, count(*) AS n FROM old_rows GROUP BY upload_id LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state,
                              correlation_run_id)
        VALUES ('rou_ledger_daily', r.k, 'DELETE', actor, action, jsonb_build_object('upload_id', r.k, 'rows', r.n), NULL,
                current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_daily() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_daily ON rou_ledger_daily;
CREATE TRIGGER trg_audit_rou_ledger_daily AFTER DELETE ON rou_ledger_daily
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_rou_ledger_daily();

CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_cumulative() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    r RECORD;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    FOR r IN SELECT scope AS k, count(*) AS n FROM old_rows GROUP BY scope LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state,
                              correlation_run_id)
        VALUES ('rou_ledger_cumulative', r.k, 'DELETE', actor, action, jsonb_build_object('scope', r.k, 'rows', r.n), NULL,
                current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_cumulative() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_cumulative ON rou_ledger_cumulative;
CREATE TRIGGER trg_audit_rou_ledger_cumulative AFTER DELETE ON rou_ledger_cumulative
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_rou_ledger_cumulative();

CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_coverage() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    r RECORD;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    FOR r IN SELECT scope AS k, count(*) AS n FROM old_rows GROUP BY scope LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state,
                              correlation_run_id)
        VALUES ('rou_ledger_coverage', r.k, 'DELETE', actor, action, jsonb_build_object('scope', r.k, 'rows', r.n), NULL,
                current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_coverage() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_coverage ON rou_ledger_coverage;
CREATE TRIGGER trg_audit_rou_ledger_coverage AFTER DELETE ON rou_ledger_coverage
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_rou_ledger_coverage();

CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_rule() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    r RECORD;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    FOR r IN SELECT scope AS k, count(*) AS n FROM old_rows GROUP BY scope LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state,
                              correlation_run_id)
        VALUES ('rou_ledger_rule', r.k, 'DELETE', actor, action, jsonb_build_object('scope', r.k, 'rows', r.n), NULL,
                current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_rule() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_rule ON rou_ledger_rule;
CREATE TRIGGER trg_audit_rou_ledger_rule AFTER DELETE ON rou_ledger_rule
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_rou_ledger_rule();

CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_value_set() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    r RECORD;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    FOR r IN SELECT scope AS k, count(*) AS n FROM old_rows GROUP BY scope LOOP
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state,
                              correlation_run_id)
        VALUES ('rou_ledger_value_set', r.k, 'DELETE', actor, action, jsonb_build_object('scope', r.k, 'rows', r.n), NULL,
                current_setting('app.correlation_run_id', true));
    END LOOP;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_value_set() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_value_set ON rou_ledger_value_set;
CREATE TRIGGER trg_audit_rou_ledger_value_set AFTER DELETE ON rou_ledger_value_set
    REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_rou_ledger_value_set();

-- Registry: canonical gateway set (sorted by byte order, distinct), and the day-overlap refusal of 6.3. The same set and
-- variant on the same day is the supersede case (the unique key; the repository deletes the old row first); an overlapping
-- but different set, or the same set under the other variant, would double count a gateway-day and is refused.
CREATE OR REPLACE FUNCTION fn_guard_rou_ledger_upload() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.gateway_set IS DISTINCT FROM ARRAY(SELECT g FROM (SELECT DISTINCT x AS g FROM unnest(NEW.gateway_set) AS x) s
                                              ORDER BY g COLLATE "C") THEN
        RAISE EXCEPTION 'rou_ledger_gateway_set_not_canonical';
    END IF;
    IF EXISTS (SELECT 1 FROM rou_ledger_upload u
               WHERE u.scope = NEW.scope AND u.day = NEW.day AND u.gateway_set && NEW.gateway_set
                 AND (u.gateway_set <> NEW.gateway_set OR u.variant <> NEW.variant)) THEN
        RAISE EXCEPTION 'rou_ledger_day_overlap';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION fn_guard_rou_ledger_upload() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_guard_rou_ledger_upload ON rou_ledger_upload;
CREATE TRIGGER trg_guard_rou_ledger_upload BEFORE INSERT ON rou_ledger_upload
    FOR EACH ROW EXECUTE FUNCTION fn_guard_rou_ledger_upload();

-- Audit (V146 pattern): the audit rows carry the opaque upload id (and, on the one status change, the closed status word),
-- never a gateway, digest, key, count or day.
CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_upload() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    identity TEXT;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    IF TG_OP = 'INSERT' AND NEW.uploader IS DISTINCT FROM actor THEN RAISE EXCEPTION 'rou_ledger_upload_actor_mismatch'; END IF;
    IF TG_OP = 'UPDATE' THEN
        -- The only change a row may take is LIVE to SEALED by the fold; every other column stays as written.
        IF OLD.status <> 'LIVE' OR NEW.status <> 'SEALED'
           OR NEW.upload_id IS DISTINCT FROM OLD.upload_id OR NEW.scope IS DISTINCT FROM OLD.scope
           OR NEW.day IS DISTINCT FROM OLD.day OR NEW.gateway_set IS DISTINCT FROM OLD.gateway_set
           OR NEW.variant IS DISTINCT FROM OLD.variant OR NEW.digest_sha256 IS DISTINCT FROM OLD.digest_sha256
           OR NEW.uploader IS DISTINCT FROM OLD.uploader OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.row_count IS DISTINCT FROM OLD.row_count OR NEW.attributed_count IS DISTINCT FROM OLD.attributed_count
           OR NEW.unattributable_count IS DISTINCT FROM OLD.unattributable_count
           OR NEW.not_in_snapshot_count IS DISTINCT FROM OLD.not_in_snapshot_count
           OR NEW.invalid_by_reason IS DISTINCT FROM OLD.invalid_by_reason THEN
            RAISE EXCEPTION 'rou_ledger_upload_immutable';
        END IF;
    END IF;
    identity := CASE WHEN TG_OP = 'DELETE' THEN OLD.upload_id ELSE NEW.upload_id END;
    INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state)
    VALUES ('rou_ledger_upload', identity, TG_OP, actor, action,
        CASE WHEN TG_OP = 'INSERT' THEN NULL
             WHEN TG_OP = 'UPDATE' THEN jsonb_build_object('upload_id', identity, 'status', OLD.status)
             ELSE jsonb_build_object('upload_id', identity) END,
        CASE WHEN TG_OP = 'DELETE' THEN NULL
             WHEN TG_OP = 'UPDATE' THEN jsonb_build_object('upload_id', identity, 'status', NEW.status)
             ELSE jsonb_build_object('upload_id', identity) END);
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_upload() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_upload ON rou_ledger_upload;
CREATE TRIGGER trg_audit_rou_ledger_upload BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_upload
    FOR EACH ROW EXECUTE FUNCTION fn_audit_rou_ledger_upload();

CREATE OR REPLACE FUNCTION fn_audit_rou_ledger_gateway_alias() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    actor TEXT := current_setting('app.actor_fingerprint', true);
    action TEXT := current_setting('app.action_id', true);
    identity TEXT;
BEGIN
    IF actor IS NULL OR actor = '' OR action IS DISTINCT FROM 'policy_offline_write' THEN
        RAISE EXCEPTION 'audit_context_missing';
    END IF;
    IF TG_OP = 'UPDATE' THEN RAISE EXCEPTION 'rou_ledger_gateway_alias_immutable'; END IF;
    IF TG_OP = 'INSERT' AND NEW.confirmed_by IS DISTINCT FROM actor THEN RAISE EXCEPTION 'rou_ledger_gateway_alias_actor_mismatch'; END IF;
    identity := CASE WHEN TG_OP = 'DELETE' THEN OLD.alias_id ELSE NEW.alias_id END;
    -- The log value and the device id are device identities: the audit row names only the opaque alias id.
    INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state)
    VALUES ('rou_ledger_gateway_alias', identity, TG_OP, actor, action,
        CASE WHEN TG_OP = 'DELETE' THEN jsonb_build_object('alias_id', identity) ELSE NULL END,
        CASE WHEN TG_OP = 'INSERT' THEN jsonb_build_object('alias_id', identity) ELSE NULL END);
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION fn_audit_rou_ledger_gateway_alias() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_audit_rou_ledger_gateway_alias ON rou_ledger_gateway_alias;
CREATE TRIGGER trg_audit_rou_ledger_gateway_alias BEFORE INSERT OR UPDATE OR DELETE ON rou_ledger_gateway_alias
    FOR EACH ROW EXECUTE FUNCTION fn_audit_rou_ledger_gateway_alias();

-- ------------------------------------------------------------------------------------------------ audit classification
-- Every column of an audited table is classified (V153 convention); the five data tables are audited on DELETE only, with
-- the scope (or upload id) and a count, but their columns are classified all the same. The audit rows hold the opaque id only, but the
-- classification still follows the content: the operator-chosen query label, the digest, the actors and the gateway log
-- value are tier 2; ids, the scope, dates, the variant, the status word, counts and device ids are audited in full
-- (AuditRedactionPolicyTest.AUDITED_IN_FULL, AuditPresentationAllowlist).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('rou_ledger_upload', 'query_version', 2, 'operator-chosen export query label'),
    ('rou_ledger_upload', 'digest_sha256', 2, 'digest of the uploaded file bytes'),
    ('rou_ledger_upload', 'uploader', 2, 'actor fingerprint of the operator'),
    ('rou_ledger_gateway_alias', 'log_value', 2, 'device identity as the log writes it'),
    ('rou_ledger_gateway_alias', 'confirmed_by', 2, 'actor fingerprint of the security_admin'),
    ('rou_ledger_daily', 'rule_key', 2, 'opaque rule key built from policy identifiers'),
    ('rou_ledger_daily', 'object_id', 2, 'opaque policy object key'),
    ('rou_ledger_cumulative', 'rule_key', 2, 'opaque rule key built from policy identifiers'),
    ('rou_ledger_cumulative', 'object_id', 2, 'opaque policy object key'),
    ('rou_ledger_coverage', 'rule_key', 2, 'opaque rule key built from policy identifiers'),
    ('rou_ledger_rule', 'rule_key', 2, 'opaque rule key built from policy identifiers'),
    ('rou_ledger_value_set', 'rule_key', 2, 'opaque rule key built from policy identifiers'),
    ('rou_ledger_value_set', 'sealed_payload', 1, 'ciphertext of an observed value set'),
    ('rou_ledger_value_set', 'wrapped_data_key', 1, 'wrapped data key -- cryptographic material outside its key lifecycle')
ON CONFLICT (table_name, column_name) DO NOTHING;

-- ------------------------------------------------------------------------------------------------ grants
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_upload TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_gateway_alias TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_daily TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_cumulative TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_coverage TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_rule TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON rou_ledger_value_set TO ui2_app;

-- Module-role grants (the V242 / V261 / V282 pattern): the ledger is written and read by ui2-service, like
-- policy_offline_analysis.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_upload TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_gateway_alias TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_daily TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_cumulative TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_coverage TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_rule TO ui2_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rou_ledger_value_set TO ui2_service;
    END IF;
END
$grants$;
