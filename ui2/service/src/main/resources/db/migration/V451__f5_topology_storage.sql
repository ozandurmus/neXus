-- barrier-release: V451 only widens the CHECK constraints of the V439 topology tables by the F5 words, drops two NOT NULLs
-- behind a CHECK that keeps them for the APIC and NetScaler rows, and adds columns and one table; no existing column, grant
-- or application SQL changes, so an older image keeps working on this schema.
-- V451 -- the topology tables of V439 admit the F5 BIG-IP (lane R4).
-- Authority: docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md (FROZEN), section 6;
-- docs/design/PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md (RATIFIED). No command, gate row, job type, schedule or route:
-- the confirm and read jobs are later lanes.
--
-- A source is the registered devices row (vendor f5_bigip). Requests S1..S10 are the rows of contract section 4.1.
--   S1  ts_lb_setting.software_version   the major.minor number only
--   S2  no data row: the partition count is the request's object_count
--   S3  ts_route_domain                  numbers as is; a route domain name is not stored
--   S4  ts_address (LB_SELF)             floating addresses of a candidate pair are these rows; no pair is stored
--   S5  ts_route (CONFIG_DERIVED)        configured routes
--   S6  ts_route (DEVICE_TABLE)          the device's own static and dynamic table, kept beside S5 and never merged
--   S7  ts_virtual_server, ts_binding    (service_type holds the protocol; a pool is a SERVICE_GROUP binding)
--   S8  ts_backend_group, ts_backend
--   S9  ts_binding (SNAT_TRANSLATION)    server_key is the SNAT pool
--   S10 ts_address_set (LB_SNAT_TRANSLATION)  set_key is the translation address object
-- NULL is UNKNOWN (yes/no words: unknown). Names are keyed hashes and, for VS- and POOL-, pseudonym labels. Nothing on the
-- contract's "never stored" list has a column. Every statement is repeatable.
SELECT set_config('app.actor_fingerprint', 'migration:V451_f5_topology_storage', true);
SELECT set_config('app.action_id', 'f5_topology_storage_by_migration', true);

ALTER TABLE topology_source_read_run DROP CONSTRAINT IF EXISTS topology_source_read_run_source_kind_check;
ALTER TABLE topology_source_read_run ADD CONSTRAINT topology_source_read_run_source_kind_check
    CHECK (source_kind IN ('ACI_APIC', 'CITRIX_ADC', 'F5_BIGIP'));

ALTER TABLE topology_source_read_request DROP CONSTRAINT IF EXISTS topology_source_read_request_request_id_check;
ALTER TABLE topology_source_read_request ADD CONSTRAINT topology_source_read_request_request_id_check
    CHECK (request_id IN ('A0a', 'A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10', 'A11', 'A12', 'A13', 'A14', 'A0b',
        'N0a', 'N15', 'N5', 'N6', 'N7', 'N9', 'N11a', 'N11b', 'N12a', 'N12b', 'N12c', 'N12d', 'N13a', 'N13b', 'N0b',
        'S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7', 'S8', 'S9', 'S10'));
-- PARSER_NOT_VALIDATED (contract 7): a row whose parser is not validated answered with objects; only their count is kept.
ALTER TABLE topology_source_read_request DROP CONSTRAINT IF EXISTS topology_source_read_request_outcome_check;
ALTER TABLE topology_source_read_request ADD CONSTRAINT topology_source_read_request_outcome_check
    CHECK (outcome IN ('OK', 'NO_OBJECTS_RETURNED', 'NOT_SENT', 'HTTP_ERROR', 'DEVICE_ERROR', 'TIMEOUT', 'UNREADABLE',
        'TRUNCATED', 'INCONSISTENT', 'UNEXPECTED_CONTENT', 'PARSER_NOT_VALIDATED'));
ALTER TABLE topology_source_read_request DROP CONSTRAINT IF EXISTS topology_source_read_request_parser_check;
ALTER TABLE topology_source_read_request ADD CONSTRAINT topology_source_read_request_parser_check
    CHECK (outcome <> 'PARSER_NOT_VALIDATED' OR request_id IN ('S8', 'S9', 'S10'));

ALTER TABLE topology_source_class_read DROP CONSTRAINT IF EXISTS topology_source_class_read_request_id_check;
ALTER TABLE topology_source_class_read ADD CONSTRAINT topology_source_class_read_request_id_check
    CHECK (request_id IN ('A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10', 'A11', 'A12', 'A13', 'A14', 'N15', 'N5',
        'N6', 'N7', 'N9', 'N11a', 'N11b', 'N12a', 'N12b', 'N12c', 'N12d', 'N13a', 'N13b',
        'S1', 'S2', 'S3', 'S4', 'S5', 'S6', 'S7', 'S8', 'S9', 'S10'));

-- S3. vlan_keys NULL: unknown; an empty list: none listed.
CREATE TABLE IF NOT EXISTS ts_route_domain (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id = 'S3'),
    row_no INTEGER NOT NULL,
    td INTEGER CHECK (td >= 0),
    parent_td INTEGER CHECK (parent_td >= 0),
    strict TEXT CHECK (strict IN ('yes', 'no', 'unknown')),
    vlan_keys TEXT[] CHECK (array_position(vlan_keys, NULL) IS NULL
        AND array_to_string(vlan_keys, ',') ~ '^([0-9a-f]{64}(,[0-9a-f]{64})*)?$'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- S4. The address carries its prefix length; NULL: a self address whose value is not proven.
ALTER TABLE ts_address ADD COLUMN IF NOT EXISTS floating TEXT CHECK (floating IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_address ADD COLUMN IF NOT EXISTS vlan_key TEXT CHECK (vlan_key ~ '^[0-9a-f]{64}$');
ALTER TABLE ts_address ADD COLUMN IF NOT EXISTS traffic_group_key TEXT CHECK (traffic_group_key ~ '^[0-9a-f]{64}$');
ALTER TABLE ts_address ALTER COLUMN address DROP NOT NULL;
ALTER TABLE ts_address DROP CONSTRAINT IF EXISTS ts_address_address_check;
ALTER TABLE ts_address ADD CONSTRAINT ts_address_address_check CHECK (address IS NOT NULL OR role = 'LB_SELF');
ALTER TABLE ts_address DROP CONSTRAINT IF EXISTS ts_address_request_id_check;
ALTER TABLE ts_address ADD CONSTRAINT ts_address_request_id_check CHECK (request_id IN ('A6', 'N5', 'N6', 'S4'));
ALTER TABLE ts_address DROP CONSTRAINT IF EXISTS ts_address_role_check;
ALTER TABLE ts_address ADD CONSTRAINT ts_address_role_check
    CHECK (role IN ('ACI_L3OUT_IF', 'LB_SNIP', 'LB_VIP', 'LB_VLAN_BINDING', 'LB_SELF'));

-- S10.
ALTER TABLE ts_address_set DROP CONSTRAINT IF EXISTS ts_address_set_request_id_check;
ALTER TABLE ts_address_set ADD CONSTRAINT ts_address_set_request_id_check CHECK (request_id IN ('A13', 'N5', 'S10'));
ALTER TABLE ts_address_set DROP CONSTRAINT IF EXISTS ts_address_set_set_kind_check;
ALTER TABLE ts_address_set ADD CONSTRAINT ts_address_set_set_kind_check
    CHECK (set_kind IN ('PBR_DESTINATION', 'LB_SNIP', 'LB_SNAT_TRANSLATION'));

-- S5 and S6. destination NULL: an F5 route whose destination is not proven; the row still counts as a route.
ALTER TABLE ts_route ALTER COLUMN destination DROP NOT NULL;
ALTER TABLE ts_route DROP CONSTRAINT IF EXISTS ts_route_destination_check;
ALTER TABLE ts_route ADD CONSTRAINT ts_route_destination_check
    CHECK (destination IS NOT NULL OR request_id IN ('S5', 'S6'));
ALTER TABLE ts_route DROP CONSTRAINT IF EXISTS ts_route_request_id_check;
ALTER TABLE ts_route ADD CONSTRAINT ts_route_request_id_check CHECK (request_id IN ('A7', 'N7', 'S5', 'S6'));
ALTER TABLE ts_route DROP CONSTRAINT IF EXISTS ts_route_next_hop_kind_check;
ALTER TABLE ts_route ADD CONSTRAINT ts_route_next_hop_kind_check
    CHECK (next_hop_kind IN ('IP', 'DISCARD', 'INTERFACE', 'POOL', 'UNKNOWN'));
ALTER TABLE ts_route DROP CONSTRAINT IF EXISTS ts_route_evidence_grade_check;
ALTER TABLE ts_route ADD CONSTRAINT ts_route_evidence_grade_check
    CHECK (evidence_grade IN ('CONFIG_DERIVED', 'DEVICE_TABLE') AND (evidence_grade = 'DEVICE_TABLE') = (request_id = 'S6'));

-- S7. The F5 kinds are those of TOPOLOGY_SOURCES_DESIGN section 2.5; the columns V439 requires and no F5 row reads say
-- unknown.
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS source_network CIDR;
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS translate_address TEXT
    CHECK (translate_address IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS translate_port TEXT CHECK (translate_port IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS vlan_mode TEXT CHECK (vlan_mode IN ('enabled', 'disabled', 'UNKNOWN'));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS vlan_keys TEXT[] CHECK (array_position(vlan_keys, NULL) IS NULL
    AND array_to_string(vlan_keys, ',') ~ '^([0-9a-f]{64}(,[0-9a-f]{64})*)?$');
-- Whether a pool is named (the pool itself is the ts_binding row): "no" is the documented default, unknown is not "no".
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS pool_present TEXT CHECK (pool_present IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS source_translation TEXT
    CHECK (source_translation IN ('automap', 'snat', 'none', 'UNKNOWN'));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS snat_pool_key TEXT CHECK (snat_pool_key ~ '^[0-9a-f]{64}$');
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS rules_present TEXT CHECK (rules_present IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_virtual_server ADD COLUMN IF NOT EXISTS policies_present TEXT
    CHECK (policies_present IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_virtual_server DROP CONSTRAINT IF EXISTS ts_virtual_server_request_id_check;
ALTER TABLE ts_virtual_server ADD CONSTRAINT ts_virtual_server_request_id_check CHECK (request_id IN ('N9', 'N13a', 'S7'));
ALTER TABLE ts_virtual_server DROP CONSTRAINT IF EXISTS ts_virtual_server_kind_check;
ALTER TABLE ts_virtual_server ADD CONSTRAINT ts_virtual_server_kind_check
    CHECK (kind IN ('LB', 'CS', 'STANDARD', 'FORWARDING', 'OTHER', 'UNKNOWN') AND (kind IN ('LB', 'CS')) = (request_id <> 'S7'));

-- S7 (virtual server -> pool) and S9 (SNAT pool -> translation address object).
ALTER TABLE ts_binding DROP CONSTRAINT IF EXISTS ts_binding_request_id_check;
ALTER TABLE ts_binding ADD CONSTRAINT ts_binding_request_id_check
    CHECK (request_id IN ('N11a', 'N11b', 'N13b', 'S7', 'S9'));
ALTER TABLE ts_binding DROP CONSTRAINT IF EXISTS ts_binding_target_kind_check;
ALTER TABLE ts_binding ADD CONSTRAINT ts_binding_target_kind_check
    CHECK (target_kind IN ('SERVICE_GROUP', 'SERVICE', 'LB_SERVER', 'SNAT_TRANSLATION'));

-- S8.
ALTER TABLE ts_backend_group ADD COLUMN IF NOT EXISTS allow_snat TEXT CHECK (allow_snat IN ('yes', 'no', 'unknown'));
ALTER TABLE ts_backend_group DROP CONSTRAINT IF EXISTS ts_backend_group_request_id_check;
ALTER TABLE ts_backend_group ADD CONSTRAINT ts_backend_group_request_id_check CHECK (request_id IN ('N12a', 'N12c', 'S8'));
ALTER TABLE ts_backend DROP CONSTRAINT IF EXISTS ts_backend_request_id_check;
ALTER TABLE ts_backend ADD CONSTRAINT ts_backend_request_id_check CHECK (request_id IN ('N12b', 'N12c', 'N12d', 'S8'));

-- S1. Major.minor only (D-1): the shape refuses a build or edition text.
ALTER TABLE ts_lb_setting ADD COLUMN IF NOT EXISTS software_version TEXT
    CHECK (software_version ~ '^[0-9]{1,3}\.[0-9]{1,3}$');
ALTER TABLE ts_lb_setting DROP CONSTRAINT IF EXISTS ts_lb_setting_request_id_check;
ALTER TABLE ts_lb_setting ADD CONSTRAINT ts_lb_setting_request_id_check CHECK (request_id IN ('N15', 'N5', 'S1'));

INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('ts_virtual_server', 'source_network', 2, 'the source filter of a virtual server')
ON CONFLICT (table_name, column_name) DO NOTHING;

-- Grants of the one new table, as V439.
GRANT SELECT, INSERT, UPDATE, DELETE ON ts_route_domain TO ui2_app;

DO $grants$
DECLARE
    v_role TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
        GRANT SELECT ON TABLE public.ts_route_domain TO ui2_service;
    END IF;
    FOREACH v_role IN ARRAY ARRAY['ui2_diagnostics', 'ui2_worker_general']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.ts_route_domain TO %I', v_role);
        END IF;
    END LOOP;
END
$grants$;
