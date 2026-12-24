-- V425 -- the bank's IPAM network list, imported from an Infoblox CSV export (PO 2026-12-23; the API account comes later).
-- A network row is what the IPAM says about one block, plus what a person assigned to it (zone, role, environment). It is
-- an operator classification: never evidence, never an identity or authorization input, and nothing here places an address
-- in a Zone Matrix zone. No row is a command, a credential or a device write.
--   ipam_network        one row per (network view, IPv4 block). A block missing from a later import is marked
--                       (missing_since), never deleted. A person's value wins over the IPAM value and survives imports.
--   ipam_label_mapping  which label an IPAM value suggests (editable data, not code).
--   ipam_network_label  the label suggestions and decisions of a network (the V420 labels, a table of their own).
-- Audit: ipam_network and ipam_network_label have statement-level, count-only triggers (one audit_log row per statement: a row count and the
-- source; never an address, comment or attribute value), the V411 shape. ipam_label_mapping is small and audited per row
-- with its value redacted. Every statement is repeatable and only adds.
SELECT set_config('app.actor_fingerprint', 'migration:V425_ipam_networks', true);
SELECT set_config('app.action_id', 'ipam_networks_by_migration', true);

CREATE TABLE IF NOT EXISTS ipam_network (
    network_id TEXT PRIMARY KEY CHECK (char_length(network_id) = 36),
    source TEXT NOT NULL CHECK (source IN ('CSV', 'API')),
    network_view TEXT NOT NULL CHECK (char_length(network_view) BETWEEN 1 AND 128),
    block CIDR NOT NULL CHECK (family(block) = 4),
    disabled BOOLEAN NOT NULL,
    vlan TEXT CHECK (vlan IS NULL OR char_length(vlan) BETWEEN 1 AND 1000),
    comment TEXT CHECK (comment IS NULL OR char_length(comment) BETWEEN 1 AND 2000),
    ipam_zone TEXT CHECK (ipam_zone IS NULL OR char_length(ipam_zone) BETWEEN 1 AND 256),
    ipam_role TEXT CHECK (ipam_role IS NULL OR char_length(ipam_role) BETWEEN 1 AND 256),
    ipam_environment TEXT CHECK (ipam_environment IS NULL OR char_length(ipam_environment) BETWEEN 1 AND 256),
    ipam_ip_type TEXT CHECK (ipam_ip_type IS NULL OR char_length(ipam_ip_type) BETWEEN 1 AND 256),
    ipam_lb_role TEXT CHECK (ipam_lb_role IS NULL OR char_length(ipam_lb_role) BETWEEN 1 AND 256),
    ipam_company TEXT CHECK (ipam_company IS NULL OR char_length(ipam_company) BETWEEN 1 AND 256),
    ipam_location TEXT CHECK (ipam_location IS NULL OR char_length(ipam_location) BETWEEN 1 AND 256),
    ipam_node TEXT CHECK (ipam_node IS NULL OR char_length(ipam_node) BETWEEN 1 AND 256),
    ipam_application_origin TEXT CHECK (ipam_application_origin IS NULL OR char_length(ipam_application_origin) BETWEEN 1 AND 256),
    ipam_dependency_status TEXT CHECK (ipam_dependency_status IS NULL OR char_length(ipam_dependency_status) BETWEEN 1 AND 256),
    zone_set TEXT CHECK (zone_set IS NULL OR char_length(zone_set) BETWEEN 1 AND 64),
    zone_set_by TEXT CHECK (zone_set_by IS NULL OR char_length(zone_set_by) BETWEEN 1 AND 200),
    zone_set_at TIMESTAMPTZ,
    role_set TEXT CHECK (role_set IS NULL OR char_length(role_set) BETWEEN 1 AND 64),
    role_set_by TEXT CHECK (role_set_by IS NULL OR char_length(role_set_by) BETWEEN 1 AND 200),
    role_set_at TIMESTAMPTZ,
    environment_set TEXT CHECK (environment_set IS NULL OR char_length(environment_set) BETWEEN 1 AND 64),
    environment_set_by TEXT CHECK (environment_set_by IS NULL OR char_length(environment_set_by) BETWEEN 1 AND 200),
    environment_set_at TIMESTAMPTZ,
    -- The value the product shows: a person's value, else the IPAM value. Zone "10.0.0.0" is an unconfirmed IPAM
    -- meaning, so it reads as no zone (never a guess); the IPAM value itself stays in ipam_zone.
    zone TEXT GENERATED ALWAYS AS (COALESCE(zone_set, CASE WHEN ipam_zone = '10.0.0.0' THEN NULL ELSE ipam_zone END)) STORED,
    role TEXT GENERATED ALWAYS AS (COALESCE(role_set, ipam_role)) STORED,
    environment TEXT GENERATED ALWAYS AS (COALESCE(environment_set, ipam_environment)) STORED,
    -- "ZONE:Dmz,ROLE:Db": words of the comment that name another value than the attribute. Derived, never a value.
    conflict TEXT CHECK (conflict IS NULL OR char_length(conflict) BETWEEN 1 AND 500),
    first_imported_at TIMESTAMPTZ NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL,
    missing_since TIMESTAMPTZ,
    CONSTRAINT ipam_network_block UNIQUE (network_view, block)
);
CREATE INDEX IF NOT EXISTS ipam_network_by_block ON ipam_network (block, network_view);
COMMENT ON TABLE ipam_network IS
    'IPAM network list: one row per network view and IPv4 block, the IPAM attributes and what a person assigned. Marked missing, never deleted. An operator classification, never evidence or an authorization input.';

-- A network row is never deleted.
CREATE OR REPLACE FUNCTION fn_ipam_network_keep() RETURNS trigger AS $fn$
BEGIN
    RAISE EXCEPTION 'IPAM_NETWORK_KEPT';
END
$fn$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_ipam_network_keep() FROM PUBLIC;
DROP TRIGGER IF EXISTS ipam_network_keep ON ipam_network;
CREATE TRIGGER ipam_network_keep BEFORE DELETE ON ipam_network FOR EACH ROW EXECUTE FUNCTION fn_ipam_network_keep();

-- Audit: one row per statement that changed something: how many rows and which source. The audit context is required
-- exactly as fn_audit_capture requires it.
CREATE OR REPLACE FUNCTION fn_audit_ipam_network() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor  TEXT := current_setting('app.actor_fingerprint', true);
    v_action TEXT := current_setting('app.action_id', true);
    v_rows   BIGINT;
    v_source TEXT;
BEGIN
    IF v_actor IS NULL OR v_actor = '' OR v_action IS NULL OR v_action = '' THEN
        RAISE EXCEPTION 'audit_context_missing on %: actor or action not set in this transaction', TG_TABLE_NAME;
    END IF;
    SELECT count(*), string_agg(DISTINCT source, ',' ORDER BY source) INTO v_rows, v_source FROM ipam_network_new;
    IF v_rows > 0 THEN
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
        VALUES (TG_TABLE_NAME, 'batch', TG_OP, v_actor, v_action, NULL,
                jsonb_build_object('rows', v_rows, 'source', v_source), current_setting('app.correlation_run_id', true));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_audit_ipam_network() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_audit_ipam_network_insert ON ipam_network;
CREATE TRIGGER tr_audit_ipam_network_insert AFTER INSERT ON ipam_network
    REFERENCING NEW TABLE AS ipam_network_new FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_network();
DROP TRIGGER IF EXISTS tr_audit_ipam_network_update ON ipam_network;
CREATE TRIGGER tr_audit_ipam_network_update AFTER UPDATE ON ipam_network
    REFERENCING NEW TABLE AS ipam_network_new FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_network();

CREATE TABLE IF NOT EXISTS ipam_label_mapping (
    mapping_id TEXT PRIMARY KEY CHECK (char_length(mapping_id) = 36),
    attribute TEXT NOT NULL CHECK (attribute IN ('ZONE', 'ROLE', 'ENVIRONMENT')),
    value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 30),
    -- NULL: a person decided that this value suggests nothing.
    label_id TEXT REFERENCES estate_label(label_id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200)
);
CREATE UNIQUE INDEX IF NOT EXISTS ipam_label_mapping_value ON ipam_label_mapping (attribute, lower(value));
COMMENT ON TABLE ipam_label_mapping IS 'Which label an IPAM attribute value suggests for a network. Editable data; a label is never evidence.';

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('ipam_label_mapping', 'value', 2, 'operator free text, a value of the bank''s IPAM attributes'),
    ('ipam_label_mapping', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_ipam_label_mapping ON ipam_label_mapping;
CREATE TRIGGER tr_audit_ipam_label_mapping AFTER INSERT OR UPDATE OR DELETE ON ipam_label_mapping
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('mapping_id');

-- Labels of networks. A table of their own: the V420 assignment table keeps its CHECK constraints (this migration only
-- adds). A removed label or group keeps its rows; every read leaves them out, so bringing it back brings them back.
CREATE TABLE IF NOT EXISTS ipam_network_label (
    assignment_id TEXT PRIMARY KEY CHECK (char_length(assignment_id) = 36),
    label_id TEXT NOT NULL REFERENCES estate_label(label_id),
    network_id TEXT NOT NULL REFERENCES ipam_network(network_id),
    state TEXT NOT NULL CHECK (state IN ('SUGGESTED', 'APPROVED', 'REJECTED')),
    source TEXT NOT NULL CHECK (source IN ('NETWORK_VALUE', 'OPERATOR')),
    reason_kind TEXT CHECK (reason_kind IS NULL OR reason_kind IN ('NETWORK_ZONE', 'NETWORK_ROLE', 'NETWORK_ENVIRONMENT')),
    matched_part TEXT CHECK (matched_part IS NULL OR char_length(matched_part) <= 30),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    CONSTRAINT ipam_network_label_pair UNIQUE (label_id, network_id)
);
CREATE INDEX IF NOT EXISTS ipam_network_label_by_network ON ipam_network_label (network_id);
COMMENT ON TABLE ipam_network_label IS 'Label suggestions and decisions of IPAM networks. A label is an operator''s classification, never evidence.';

-- Only an undecided suggestion may be deleted; a decision stays.
CREATE OR REPLACE FUNCTION fn_ipam_network_label_keep() RETURNS trigger AS $fn$
BEGIN
    IF OLD.state <> 'SUGGESTED' THEN
        RAISE EXCEPTION 'IPAM_NETWORK_LABEL_KEPT';
    END IF;
    RETURN OLD;
END
$fn$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
REVOKE ALL ON FUNCTION fn_ipam_network_label_keep() FROM PUBLIC;
DROP TRIGGER IF EXISTS ipam_network_label_keep ON ipam_network_label;
CREATE TRIGGER ipam_network_label_keep BEFORE DELETE ON ipam_network_label FOR EACH ROW EXECUTE FUNCTION fn_ipam_network_label_keep();

-- Count-only, one audit row per statement, as for ipam_network (an import suggests tens of thousands of pairs).
CREATE OR REPLACE FUNCTION fn_audit_ipam_network_label() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor  TEXT := current_setting('app.actor_fingerprint', true);
    v_action TEXT := current_setting('app.action_id', true);
    v_rows   BIGINT;
    v_states TEXT;
BEGIN
    IF v_actor IS NULL OR v_actor = '' OR v_action IS NULL OR v_action = '' THEN
        RAISE EXCEPTION 'audit_context_missing on %: actor or action not set in this transaction', TG_TABLE_NAME;
    END IF;
    SELECT count(*), string_agg(DISTINCT state, ',' ORDER BY state) INTO v_rows, v_states FROM changed_rows;
    IF v_rows > 0 THEN
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
        VALUES (TG_TABLE_NAME, 'batch', TG_OP, v_actor, v_action, NULL,
                jsonb_build_object('rows', v_rows, 'state', v_states), current_setting('app.correlation_run_id', true));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_audit_ipam_network_label() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_audit_ipam_network_label_insert ON ipam_network_label;
CREATE TRIGGER tr_audit_ipam_network_label_insert AFTER INSERT ON ipam_network_label
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_network_label();
DROP TRIGGER IF EXISTS tr_audit_ipam_network_label_update ON ipam_network_label;
CREATE TRIGGER tr_audit_ipam_network_label_update AFTER UPDATE ON ipam_network_label
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_network_label();
DROP TRIGGER IF EXISTS tr_audit_ipam_network_label_delete ON ipam_network_label;
CREATE TRIGGER tr_audit_ipam_network_label_delete AFTER DELETE ON ipam_network_label
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_network_label();

GRANT SELECT, INSERT, UPDATE ON ipam_network TO ui2_app;
GRANT SELECT, INSERT, UPDATE ON ipam_label_mapping TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ipam_network_label TO ui2_app;

-- Module-role grants (the V360 pattern): the IPAM routes run in ui2-service only.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'ipam_network'),
        ('ui2_service', 'SELECT, INSERT, UPDATE', 'ipam_label_mapping'),
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'ipam_network_label')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;

-- The starting mapping (brief of 2026-12-23): Role and Zone give Purpose, Environment gives Environment. A value that is
-- not listed suggests nothing and counts as "needs a decision". Edited on the mapping route; seeded once.
INSERT INTO ipam_label_mapping (mapping_id, attribute, value, label_id, updated_by)
SELECT gen_random_uuid()::text, v.attribute, v.value, l.label_id, 'ipam-networks-migration'
FROM (VALUES
    ('ROLE', 'Db', 'DB'),
    ('ROLE', 'App', 'APP'),
    ('ROLE', 'App/Web', 'APP'),
    ('ROLE', 'Mf', 'MF'),
    ('ROLE', 'Management', 'MANAGEMENT'),
    ('ROLE', '3rdparty', 'PARTNER'),
    ('ZONE', 'Intranet', 'INTRANET'),
    ('ZONE', 'Extranet', 'PARTNER'),
    ('ZONE', 'Dmz', 'DMZ'),
    ('ZONE', 'Public', 'INTERNET'),
    ('ENVIRONMENT', 'Production', 'PRODUCTION'),
    ('ENVIRONMENT', 'Test', 'TEST_ODM'),
    ('ENVIRONMENT', 'ODM', 'TEST_ODM')
) AS v(attribute, value, seed_key)
JOIN estate_label l ON l.seed_key = v.seed_key
ON CONFLICT (attribute, lower(value)) DO NOTHING;
