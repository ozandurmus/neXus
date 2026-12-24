-- V436 -- the data center network table and the VRF -> firewall policy mapping (PO 2026-12-24).
-- The table is the bank's own list of data center networks: VLAN id and name, network, VRF, VLAN group, tenant and the
-- network of the second site. Its VRF says which firewall policy stands in front of a network, or that the network hangs on
-- a switch without a firewall. That link is a person's mapping, never guessed from a name. Both are an operator
-- classification: never evidence, never an identity or authorization input, no command, no credential, no device write.
--   ipam_dc_network   the uploaded rows. A new upload replaces the whole table; a row has no life of its own.
--   ipam_vrf_mapping  one row per VRF: a firewall policy, or "switch, no firewall". Kept across uploads; removable.
-- The V425 IPAM network list is not touched.
-- Audit: ipam_dc_network has statement-level, count-only triggers (one audit_log row per statement: a row count; never a
-- network or a name), the V425 shape. ipam_vrf_mapping is small and audited per row with its names redacted. Every
-- statement is repeatable and only adds.
SELECT set_config('app.actor_fingerprint', 'migration:V436_ipam_dc_networks', true);
SELECT set_config('app.action_id', 'ipam_dc_networks_by_migration', true);

CREATE TABLE IF NOT EXISTS ipam_dc_network (
    row_id TEXT PRIMARY KEY CHECK (char_length(row_id) = 36),
    vlan_id TEXT CHECK (vlan_id IS NULL OR char_length(vlan_id) BETWEEN 1 AND 64),
    vlan_name TEXT CHECK (vlan_name IS NULL OR char_length(vlan_name) BETWEEN 1 AND 256),
    network CIDR NOT NULL CHECK (family(network) = 4),
    vrf TEXT CHECK (vrf IS NULL OR char_length(vrf) BETWEEN 1 AND 128),
    vlan_group TEXT CHECK (vlan_group IS NULL OR char_length(vlan_group) BETWEEN 1 AND 256),
    tenant TEXT CHECK (tenant IS NULL OR char_length(tenant) BETWEEN 1 AND 256),
    second_site_network CIDR CHECK (second_site_network IS NULL OR family(second_site_network) = 4),
    imported_at TIMESTAMPTZ NOT NULL
);
COMMENT ON TABLE ipam_dc_network IS
    'Data center network table as uploaded; replaced as a whole. An operator classification, never evidence or an authorization input.';

CREATE TABLE IF NOT EXISTS ipam_vrf_mapping (
    mapping_id TEXT PRIMARY KEY CHECK (char_length(mapping_id) = 36),
    -- The VRF exactly as written in the table: identifiers are opaque, no case or punctuation is normalized.
    vrf TEXT NOT NULL CHECK (char_length(vrf) BETWEEN 1 AND 128),
    target TEXT NOT NULL CHECK (target IN ('POLICY', 'SWITCH')),
    -- The stored policy's opaque id; its name is read from the stored policy list, never copied here.
    policy_id TEXT CHECK (policy_id IS NULL OR char_length(policy_id) BETWEEN 1 AND 500),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    CONSTRAINT ipam_vrf_mapping_vrf UNIQUE (vrf),
    CONSTRAINT ipam_vrf_mapping_target CHECK ((target = 'POLICY') = (policy_id IS NOT NULL))
);
COMMENT ON TABLE ipam_vrf_mapping IS
    'Which firewall policy stands in front of a VRF, or that the VRF is on a switch without a firewall. Set by a person.';

CREATE OR REPLACE FUNCTION fn_audit_ipam_dc_network() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor  TEXT := current_setting('app.actor_fingerprint', true);
    v_action TEXT := current_setting('app.action_id', true);
    v_rows   BIGINT;
BEGIN
    IF v_actor IS NULL OR v_actor = '' OR v_action IS NULL OR v_action = '' THEN
        RAISE EXCEPTION 'audit_context_missing on %: actor or action not set in this transaction', TG_TABLE_NAME;
    END IF;
    SELECT count(*) INTO v_rows FROM changed_rows;
    IF v_rows > 0 THEN
        INSERT INTO audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, before_state, after_state, correlation_run_id)
        VALUES (TG_TABLE_NAME, 'batch', TG_OP, v_actor, v_action, NULL,
                jsonb_build_object('rows', v_rows), current_setting('app.correlation_run_id', true));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fn_audit_ipam_dc_network() FROM PUBLIC;
DROP TRIGGER IF EXISTS tr_audit_ipam_dc_network_insert ON ipam_dc_network;
CREATE TRIGGER tr_audit_ipam_dc_network_insert AFTER INSERT ON ipam_dc_network
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_dc_network();
DROP TRIGGER IF EXISTS tr_audit_ipam_dc_network_update ON ipam_dc_network;
CREATE TRIGGER tr_audit_ipam_dc_network_update AFTER UPDATE ON ipam_dc_network
    REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_dc_network();
DROP TRIGGER IF EXISTS tr_audit_ipam_dc_network_delete ON ipam_dc_network;
CREATE TRIGGER tr_audit_ipam_dc_network_delete AFTER DELETE ON ipam_dc_network
    REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION fn_audit_ipam_dc_network();

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('ipam_vrf_mapping', 'vrf', 2, 'a VRF name of the bank''s network'),
    ('ipam_vrf_mapping', 'policy_id', 2, 'the stored id of a firewall policy'),
    ('ipam_vrf_mapping', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_ipam_vrf_mapping ON ipam_vrf_mapping;
CREATE TRIGGER tr_audit_ipam_vrf_mapping AFTER INSERT OR UPDATE OR DELETE ON ipam_vrf_mapping
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('mapping_id');

GRANT SELECT, INSERT, DELETE ON ipam_dc_network TO ui2_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ipam_vrf_mapping TO ui2_app;

-- Module-role grants (the V360 pattern): the IPAM routes run in ui2-service only.
DO $grants$
DECLARE
    v_rec RECORD;
BEGIN
    FOR v_rec IN SELECT * FROM (VALUES
        ('ui2_service', 'SELECT, INSERT, DELETE', 'ipam_dc_network'),
        ('ui2_service', 'SELECT, INSERT, UPDATE, DELETE', 'ipam_vrf_mapping')
    ) AS g(role_name, privs, tbl_name)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_rec.role_name) THEN
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', v_rec.privs, v_rec.tbl_name, v_rec.role_name);
        END IF;
    END LOOP;
END
$grants$;
