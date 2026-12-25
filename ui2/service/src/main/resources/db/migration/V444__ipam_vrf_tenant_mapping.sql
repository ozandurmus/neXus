-- V444 -- the VRF mapping knows the site (PO 2026-12-24). The same VRF name occurs at both data centers, told apart by the
-- tenant column, and a different firewall stands in front of it at each site. The mapping key is therefore VRF plus tenant
-- (both exactly as written; a row without a tenant is its own key), and a key carries a second, optional target for the
-- second-site network of its rows. Without one the second-site network is not mapped: it never takes the first target.
-- A new table and not two columns on ipam_vrf_mapping: that table's UNIQUE (vrf) would have to be dropped, and an image
-- that still runs during a rollout writes with ON CONFLICT (vrf). ipam_vrf_mapping (V436) is left as it is and is no
-- longer read; its rows are copied below with no tenant, so each keeps answering for a row without a tenant only.
-- Every statement is repeatable and only adds. Audit and masking as in V436: audited per row, names redacted.
SELECT set_config('app.actor_fingerprint', 'migration:V444_ipam_vrf_tenant_mapping', true);
SELECT set_config('app.action_id', 'ipam_vrf_tenant_mapping_by_migration', true);

CREATE TABLE IF NOT EXISTS ipam_vrf_tenant_mapping (
    mapping_id TEXT PRIMARY KEY CHECK (char_length(mapping_id) = 36),
    -- VRF and tenant exactly as written in the table: identifiers are opaque, no case or punctuation is normalized.
    vrf TEXT NOT NULL CHECK (char_length(vrf) BETWEEN 1 AND 128),
    tenant TEXT CHECK (tenant IS NULL OR char_length(tenant) BETWEEN 1 AND 256),
    target TEXT NOT NULL CHECK (target IN ('POLICY', 'SWITCH')),
    -- The stored policy's opaque id; its name is read from the stored policy list, never copied here.
    policy_id TEXT CHECK (policy_id IS NULL OR char_length(policy_id) BETWEEN 1 AND 500),
    second_target TEXT CHECK (second_target IS NULL OR second_target IN ('POLICY', 'SWITCH')),
    second_policy_id TEXT CHECK (second_policy_id IS NULL OR char_length(second_policy_id) BETWEEN 1 AND 500),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL CHECK (char_length(updated_by) BETWEEN 1 AND 200),
    CONSTRAINT ipam_vrf_tenant_mapping_key UNIQUE NULLS NOT DISTINCT (vrf, tenant),
    CONSTRAINT ipam_vrf_tenant_mapping_target CHECK ((target = 'POLICY') = (policy_id IS NOT NULL)),
    CONSTRAINT ipam_vrf_tenant_mapping_second_target
        CHECK ((second_target IS NOT DISTINCT FROM 'POLICY') = (second_policy_id IS NOT NULL))
);
COMMENT ON TABLE ipam_vrf_tenant_mapping IS
    'Which firewall policy stands in front of a VRF of a tenant, or that it is on a switch without a firewall; the second target is for the second-site network. Set by a person.';

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('ipam_vrf_tenant_mapping', 'vrf', 2, 'a VRF name of the bank''s network'),
    ('ipam_vrf_tenant_mapping', 'tenant', 2, 'a tenant name of the bank''s network'),
    ('ipam_vrf_tenant_mapping', 'policy_id', 2, 'the stored id of a firewall policy'),
    ('ipam_vrf_tenant_mapping', 'second_policy_id', 2, 'the stored id of a firewall policy'),
    ('ipam_vrf_tenant_mapping', 'updated_by', 2, 'actor fingerprint of the operator')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_ipam_vrf_tenant_mapping ON ipam_vrf_tenant_mapping;
CREATE TRIGGER tr_audit_ipam_vrf_tenant_mapping AFTER INSERT OR UPDATE OR DELETE ON ipam_vrf_tenant_mapping
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('mapping_id');

INSERT INTO ipam_vrf_tenant_mapping (mapping_id, vrf, target, policy_id, updated_at, updated_by)
    SELECT mapping_id, vrf, target, policy_id, updated_at, updated_by FROM ipam_vrf_mapping
ON CONFLICT DO NOTHING;

GRANT SELECT, INSERT, UPDATE, DELETE ON ipam_vrf_tenant_mapping TO ui2_app;

-- Module-role grants (the V360 pattern): the IPAM routes run in ui2-service only.
DO $grants$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.ipam_vrf_tenant_mapping TO ui2_service;
    END IF;
END
$grants$;
