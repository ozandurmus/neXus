-- V439 -- storage for what the approved Cisco ACI APIC and NetScaler reads say about routes and policy.
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED: the literals of
-- the two contracts); SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md lane A1 and section 6.2;
-- NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md lane N4, sections 5 and 6; TOPOLOGY_SOURCES_DESIGN_2026_11_14.md section 2.5.
-- No command, gate row, job type, schedule or route: parsers, confirm and read jobs are later lanes.
--
-- A source is the registered devices row (vendor cisco_apic or citrix_adc), not a table of its own (contract X-2).
--   topology_source_read_run      one per read: state, closed failure code, actor, start and end.
--   topology_source_read_request  the outcome and object count of each approved request of a run.
--   topology_source_class_read    which run the stored rows of one request come from, and when it was read. A request that
--                                 failed leaves this row and its data rows as they were, so they keep their own age.
--   ts_*                          the parsed rows. All hang on one class_read and are replaced with it (cascade).
-- Deleting the source device deletes all of its rows.
--
-- Names: a stored name or object id is a keyed hash (join only, never returned) or a pseudonym label; the CHECK on each such
-- column refuses anything else, so a raw name cannot be stored. Addresses are inet / cidr. Every other text column holds a
-- closed word or a shape-checked token. No column holds a response body, an error text, a MAC, a secret or a domain name.
-- Audit: the run table is audited (actor redacted); the other tables are the collected answers of an audited run and carry no
-- trigger. Every statement is repeatable and only adds.
SELECT set_config('app.actor_fingerprint', 'migration:V439_topology_source_storage', true);
SELECT set_config('app.action_id', 'topology_source_storage_by_migration', true);

CREATE TABLE IF NOT EXISTS topology_source_read_run (
    run_id TEXT PRIMARY KEY CHECK (run_id ~ '^[0-9a-f-]{36}$'),
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('ACI_APIC', 'CITRIX_ADC')),
    state TEXT NOT NULL CHECK (state IN ('RUNNING', 'COMPLETE', 'PARTIAL', 'FAILED')),
    failure_code TEXT CHECK (failure_code IS NULL OR failure_code ~ '^[A-Z][A-Z0-9_]{0,59}$'),
    requested_by TEXT NOT NULL CHECK (char_length(requested_by) BETWEEN 1 AND 200),
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS topology_source_read_run_by_device ON topology_source_read_run (device_id, started_at DESC);
COMMENT ON TABLE topology_source_read_run IS 'One read of one topology source. No response body and no error text from the source.';

CREATE TABLE IF NOT EXISTS topology_source_read_request (
    run_id TEXT NOT NULL REFERENCES topology_source_read_run(run_id) ON DELETE CASCADE,
    request_id TEXT NOT NULL CHECK (request_id IN ('A0a', 'A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10', 'A11',
        'A12', 'A13', 'A14', 'A0b', 'N0a', 'N15', 'N5', 'N6', 'N7', 'N9', 'N11a', 'N11b', 'N12a', 'N12b', 'N12c', 'N12d',
        'N13a', 'N13b', 'N0b')),
    outcome TEXT NOT NULL CHECK (outcome IN ('OK', 'NO_OBJECTS_RETURNED', 'NOT_SENT', 'HTTP_ERROR', 'DEVICE_ERROR', 'TIMEOUT',
        'UNREADABLE', 'TRUNCATED', 'INCONSISTENT', 'UNEXPECTED_CONTENT')),
    object_count INTEGER CHECK (object_count >= 0),
    read_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (run_id, request_id)
);
COMMENT ON TABLE topology_source_read_request IS 'The outcome of each approved request of a run.';

CREATE TABLE IF NOT EXISTS topology_source_class_read (
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    request_id TEXT NOT NULL CHECK (request_id IN ('A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8', 'A9', 'A10', 'A11', 'A12',
        'A13', 'A14', 'N15', 'N5', 'N6', 'N7', 'N9', 'N11a', 'N11b', 'N12a', 'N12b', 'N12c', 'N12d', 'N13a', 'N13b')),
    run_id TEXT NOT NULL REFERENCES topology_source_read_run(run_id),
    read_at TIMESTAMPTZ NOT NULL,
    row_count INTEGER NOT NULL CHECK (row_count >= 0),
    PRIMARY KEY (device_id, request_id)
);
COMMENT ON TABLE topology_source_class_read IS
    'The run and time the stored rows of one request come from. No row: never read completely, which is not the same as empty.';

-- ACI objects that routes and contracts hang on. parent_key: BD and L3Out and vzAny -> VRF, EPG -> BD, external EPG -> L3Out.
CREATE TABLE IF NOT EXISTS ts_aci_object (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A1', 'A2', 'A3', 'A4', 'A5', 'A10')),
    row_no INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('VRF', 'BD', 'L3OUT', 'EPG', 'EXTERNAL_EPG', 'VZANY')),
    object_key TEXT NOT NULL CHECK (object_key ~ '^[0-9a-f]{64}$'),
    label TEXT CHECK (label ~ '^(VRF|BD|L3O|EPG|EXT)-[0-9a-f]{12}$'),
    tenant_key TEXT CHECK (tenant_key ~ '^[0-9a-f]{64}$'),
    tenant_label TEXT CHECK (tenant_label ~ '^TEN-[0-9a-f]{12}$'),
    parent_key TEXT CHECK (parent_key ~ '^[0-9a-f]{64}$'),
    enforcement TEXT CHECK (enforcement IN ('enforced', 'unenforced', 'UNKNOWN')),
    preferred_group TEXT CHECK (preferred_group IN ('yes', 'no', 'unknown')),
    attribute_based TEXT CHECK (attribute_based IN ('yes', 'no', 'unknown')),
    unicast_routing TEXT CHECK (unicast_routing IN ('yes', 'no', 'unknown')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Bridge domain and EPG gateway subnets and external EPG prefixes.
CREATE TABLE IF NOT EXISTS ts_aci_subnet (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A2', 'A3', 'A5')),
    row_no INTEGER NOT NULL,
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('BD', 'EPG', 'EXTERNAL_EPG')),
    owner_key TEXT NOT NULL CHECK (owner_key ~ '^[0-9a-f]{64}$'),
    network CIDR NOT NULL,
    gateway INET,
    scope_flags TEXT[] NOT NULL CHECK (scope_flags <@ ARRAY['private', 'public', 'shared', 'import-security', 'export-rtctrl',
        'import-rtctrl', 'shared-rtctrl', 'shared-security', 'UNKNOWN']::text[]),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Addresses the source owns on the data plane: L3Out interfaces (A6), own SNIP and VIP addresses (N5) and the VLAN each
-- subnet is bound to (N6). Management addresses are never stored.
CREATE TABLE IF NOT EXISTS ts_address (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A6', 'N5', 'N6')),
    row_no INTEGER NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ACI_L3OUT_IF', 'LB_SNIP', 'LB_VIP', 'LB_VLAN_BINDING')),
    owner_key TEXT CHECK (owner_key ~ '^[0-9a-f]{64}$'),
    address INET NOT NULL,
    td INTEGER CHECK (td >= 0),
    vlan_id INTEGER CHECK (vlan_id >= 0),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Sets of addresses: the destinations of a redirect policy (A13) and the SNIP addresses of one traffic domain (N5).
CREATE TABLE IF NOT EXISTS ts_address_set (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A13', 'N5')),
    row_no INTEGER NOT NULL,
    set_kind TEXT NOT NULL CHECK (set_kind IN ('PBR_DESTINATION', 'LB_SNIP')),
    set_key TEXT CHECK (set_key ~ '^[0-9a-f]{64}$'),
    td INTEGER CHECK (td >= 0),
    address INET NOT NULL,
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Configured routes. owner_key: the L3Out of an APIC static route (its VRF comes from the L3Out).
CREATE TABLE IF NOT EXISTS ts_route (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A7', 'N7')),
    row_no INTEGER NOT NULL,
    owner_key TEXT CHECK (owner_key ~ '^[0-9a-f]{64}$'),
    td INTEGER CHECK (td >= 0),
    destination CIDR NOT NULL,
    next_hop_kind TEXT NOT NULL CHECK (next_hop_kind IN ('IP', 'DISCARD', 'INTERFACE', 'UNKNOWN')),
    next_hop INET,
    vlan_id INTEGER CHECK (vlan_id >= 0),
    evidence_grade TEXT NOT NULL DEFAULT 'CONFIG_DERIVED' CHECK (evidence_grade = 'CONFIG_DERIVED'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Contracts. name_key is the keyed hash of the bare name, which is how a device selection names a contract.
CREATE TABLE IF NOT EXISTS ts_contract (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id = 'A8'),
    row_no INTEGER NOT NULL,
    contract_key TEXT NOT NULL CHECK (contract_key ~ '^[0-9a-f]{64}$'),
    name_key TEXT CHECK (name_key ~ '^[0-9a-f]{64}$'),
    label TEXT NOT NULL CHECK (label ~ '^CTR-[0-9a-f]{12}$'),
    tenant_key TEXT CHECK (tenant_key ~ '^[0-9a-f]{64}$'),
    tenant_label TEXT CHECK (tenant_label ~ '^TEN-[0-9a-f]{12}$'),
    scope TEXT CHECK (scope IN ('context', 'tenant', 'global', 'application-profile', 'UNKNOWN')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Which EPG, external EPG or vzAny provides or consumes which contract.
CREATE TABLE IF NOT EXISTS ts_contract_relation (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A3', 'A5', 'A10')),
    row_no INTEGER NOT NULL,
    group_key TEXT NOT NULL CHECK (group_key ~ '^[0-9a-f]{64}$'),
    relation TEXT NOT NULL CHECK (relation IN ('PROVIDES', 'CONSUMES')),
    contract_key TEXT CHECK (contract_key ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- One filter reference or attached service graph of a contract subject. direction: BOTH for the subject itself, IN for the
-- consumer-to-provider terminal, OUT for the other.
CREATE TABLE IF NOT EXISTS ts_contract_clause (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id = 'A8'),
    row_no INTEGER NOT NULL,
    contract_key TEXT NOT NULL CHECK (contract_key ~ '^[0-9a-f]{64}$'),
    subject_key TEXT NOT NULL CHECK (subject_key ~ '^[0-9a-f]{64}$'),
    kind TEXT NOT NULL CHECK (kind IN ('FILTER', 'GRAPH')),
    direction TEXT NOT NULL CHECK (direction IN ('BOTH', 'IN', 'OUT')),
    filter_key TEXT CHECK (filter_key ~ '^[0-9a-f]{64}$'),
    action TEXT CHECK (action IN ('permit', 'deny', 'UNKNOWN')),
    reverse_ports TEXT CHECK (reverse_ports IN ('yes', 'no', 'unknown')),
    graph_key TEXT CHECK (graph_key ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Filter entries: the fabric's own words and port values ("tcp", "unspecified", "443"), never a name.
CREATE TABLE IF NOT EXISTS ts_filter_entry (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id = 'A9'),
    row_no INTEGER NOT NULL,
    filter_key TEXT NOT NULL CHECK (filter_key ~ '^[0-9a-f]{64}$'),
    ether_type TEXT CHECK (ether_type ~ '^([a-z0-9_-]{1,32}|UNKNOWN)$'),
    protocol TEXT CHECK (protocol ~ '^([a-z0-9_-]{1,32}|UNKNOWN)$'),
    source_from TEXT CHECK (source_from ~ '^([a-z0-9_-]{1,32}|UNKNOWN)$'),
    source_to TEXT CHECK (source_to ~ '^([a-z0-9_-]{1,32}|UNKNOWN)$'),
    destination_from TEXT CHECK (destination_from ~ '^([a-z0-9_-]{1,32}|UNKNOWN)$'),
    destination_to TEXT CHECK (destination_to ~ '^([a-z0-9_-]{1,32}|UNKNOWN)$'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Service graph nodes: templates (A11) and rendered instances (A14).
CREATE TABLE IF NOT EXISTS ts_graph_node (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('A11', 'A14')),
    row_no INTEGER NOT NULL,
    graph_key TEXT NOT NULL CHECK (graph_key ~ '^[0-9a-f]{64}$'),
    graph_name_key TEXT CHECK (graph_name_key ~ '^[0-9a-f]{64}$'),
    graph_label TEXT CHECK (graph_label ~ '^SGR-[0-9a-f]{12}$'),
    node_key TEXT CHECK (node_key ~ '^[0-9a-f]{64}$'),
    node_name_key TEXT CHECK (node_name_key ~ '^[0-9a-f]{64}$'),
    contract_key TEXT CHECK (contract_key ~ '^[0-9a-f]{64}$'),
    func_type TEXT CHECK (func_type IN ('GoTo', 'GoThrough', 'L1', 'L2', 'None', 'UNKNOWN')),
    routing_mode TEXT CHECK (routing_mode IN ('Redirect', 'unspecified', 'UNKNOWN')),
    rendered_state TEXT CHECK (rendered_state IN ('applied', 'applying', 'failed-to-apply', 'none', 'UNKNOWN')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Device selection: per connector of a graph node, which redirect policy, bridge domain, external EPG and device.
CREATE TABLE IF NOT EXISTS ts_device_selection (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id = 'A12'),
    row_no INTEGER NOT NULL,
    selection_key TEXT NOT NULL CHECK (selection_key ~ '^[0-9a-f]{64}$'),
    contract_name_key TEXT CHECK (contract_name_key ~ '^[0-9a-f]{64}$'),
    graph_name_key TEXT CHECK (graph_name_key ~ '^[0-9a-f]{64}$'),
    node_name_key TEXT CHECK (node_name_key ~ '^[0-9a-f]{64}$'),
    connector TEXT CHECK (connector IN ('consumer', 'provider', 'UNKNOWN')),
    redirect_policy_key TEXT CHECK (redirect_policy_key ~ '^[0-9a-f]{64}$'),
    bridge_domain_key TEXT CHECK (bridge_domain_key ~ '^[0-9a-f]{64}$'),
    external_group_key TEXT CHECK (external_group_key ~ '^[0-9a-f]{64}$'),
    logical_device_key TEXT CHECK (logical_device_key ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Policy based redirect policies; their destination addresses are the PBR_DESTINATION sets. The MAC is never stored.
CREATE TABLE IF NOT EXISTS ts_redirect_policy (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id = 'A13'),
    row_no INTEGER NOT NULL,
    policy_key TEXT NOT NULL CHECK (policy_key ~ '^[0-9a-f]{64}$'),
    label TEXT NOT NULL CHECK (label ~ '^PBR-[0-9a-f]{12}$'),
    hashing TEXT CHECK (hashing IN ('sip-dip-prototype', 'sip', 'dip', 'UNKNOWN')),
    resilient_hash TEXT CHECK (resilient_hash IN ('yes', 'no', 'unknown')),
    threshold_enabled TEXT CHECK (threshold_enabled IN ('yes', 'no', 'unknown')),
    down_action TEXT CHECK (down_action IN ('permit', 'deny', 'bypass', 'UNKNOWN')),
    destination_type TEXT CHECK (destination_type IN ('L1', 'L2', 'L3', 'UNKNOWN')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Load balancing (N9) and content switching (N13a) virtual servers. NULL is unknown.
CREATE TABLE IF NOT EXISTS ts_virtual_server (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('N9', 'N13a')),
    row_no INTEGER NOT NULL,
    server_key TEXT NOT NULL CHECK (server_key ~ '^[0-9a-f]{64}$'),
    label TEXT NOT NULL CHECK (label ~ '^VS-[0-9a-f]{12}$'),
    kind TEXT NOT NULL CHECK (kind IN ('LB', 'CS')),
    td INTEGER CHECK (td >= 0),
    address INET,
    ip_pattern INET,
    ip_mask INET,
    address_range INTEGER CHECK (address_range >= 0),
    port INTEGER CHECK (port BETWEEN 0 AND 65535),
    service_type TEXT CHECK (service_type ~ '^[A-Z][A-Z0-9_]{0,31}$'),
    redirection_mode TEXT CHECK (redirection_mode IN ('IP', 'MAC', 'IPTUNNEL', 'TOS', 'UNKNOWN')),
    enabled TEXT NOT NULL CHECK (enabled IN ('yes', 'no', 'unknown')),
    listen_policy TEXT NOT NULL CHECK (listen_policy IN ('yes', 'no', 'unknown')),
    backup_server TEXT NOT NULL CHECK (backup_server IN ('yes', 'no', 'unknown')),
    content_switching TEXT NOT NULL CHECK (content_switching IN ('yes', 'no', 'unknown')),
    net_profile TEXT NOT NULL CHECK (net_profile IN ('yes', 'no', 'unknown')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Which service group, service or default LB server a virtual server is bound to.
CREATE TABLE IF NOT EXISTS ts_binding (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('N11a', 'N11b', 'N13b')),
    row_no INTEGER NOT NULL,
    server_key TEXT NOT NULL CHECK (server_key ~ '^[0-9a-f]{64}$'),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('SERVICE_GROUP', 'SERVICE', 'LB_SERVER')),
    target_key TEXT NOT NULL CHECK (target_key ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Service groups (N12a) and services (N12c). use_source_ip NULL: a service without the setting inherits the global mode.
CREATE TABLE IF NOT EXISTS ts_backend_group (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('N12a', 'N12c')),
    row_no INTEGER NOT NULL,
    group_kind TEXT NOT NULL CHECK (group_kind IN ('SERVICE_GROUP', 'SERVICE')),
    group_key TEXT NOT NULL CHECK (group_key ~ '^[0-9a-f]{64}$'),
    label TEXT NOT NULL CHECK (label ~ '^POOL-[0-9a-f]{12}$'),
    td INTEGER CHECK (td >= 0),
    service_type TEXT CHECK (service_type ~ '^[A-Z][A-Z0-9_]{0,31}$'),
    use_source_ip TEXT CHECK (use_source_ip IN ('yes', 'no', 'unknown')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- The real servers: members of a service group (N12b), the address of a service (N12c) and server objects (N12d), which
-- join by real_server_key. A server has no label. dns_named: the server is defined by a domain name, which is not stored.
CREATE TABLE IF NOT EXISTS ts_backend (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('N12b', 'N12c', 'N12d')),
    row_no INTEGER NOT NULL,
    entry_kind TEXT NOT NULL CHECK (entry_kind IN ('MEMBER', 'SERVER')),
    group_key TEXT CHECK (group_key ~ '^[0-9a-f]{64}$'),
    real_server_key TEXT CHECK (real_server_key ~ '^[0-9a-f]{64}$'),
    address INET,
    port INTEGER CHECK (port BETWEEN 0 AND 65535),
    td INTEGER CHECK (td >= 0),
    dns_named TEXT CHECK (dns_named IN ('yes', 'no', 'unknown')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Global modes (N15) and whether a cluster address exists among the own addresses (N5).
CREATE TABLE IF NOT EXISTS ts_lb_setting (
    device_id TEXT NOT NULL,
    request_id TEXT NOT NULL CHECK (request_id IN ('N15', 'N5')),
    row_no INTEGER NOT NULL,
    use_source_ip TEXT CHECK (use_source_ip IN ('yes', 'no', 'unknown')),
    use_subnet_ip TEXT CHECK (use_subnet_ip IN ('yes', 'no', 'unknown')),
    layer3_mode TEXT CHECK (layer3_mode IN ('yes', 'no', 'unknown')),
    cluster_address TEXT CHECK (cluster_address IN ('yes', 'no', 'unknown')),
    PRIMARY KEY (device_id, request_id, row_no),
    FOREIGN KEY (device_id, request_id) REFERENCES topology_source_class_read(device_id, request_id) ON DELETE CASCADE
);

-- Audit (UI2_0_B1_02A section 4). The address columns are registered although their tables carry no trigger (TS 2.5).
INSERT INTO audit_redaction_policy (table_name, column_name, tier, reason) VALUES
    ('topology_source_read_run', 'requested_by', 2, 'actor fingerprint of the operator'),
    ('ts_aci_subnet', 'network', 2, 'a network of the bank'),
    ('ts_aci_subnet', 'gateway', 2, 'a gateway address of the bank'),
    ('ts_address', 'address', 2, 'a data plane address'),
    ('ts_address_set', 'address', 2, 'a data plane address'),
    ('ts_route', 'destination', 2, 'a routed network'),
    ('ts_route', 'next_hop', 2, 'a next hop address'),
    ('ts_virtual_server', 'address', 2, 'a virtual server address'),
    ('ts_virtual_server', 'ip_pattern', 2, 'a virtual server address pattern'),
    ('ts_virtual_server', 'ip_mask', 2, 'the mask of an address pattern'),
    ('ts_backend', 'address', 2, 'a real server address')
ON CONFLICT (table_name, column_name) DO NOTHING;

DROP TRIGGER IF EXISTS tr_audit_topology_source_read_run ON topology_source_read_run;
CREATE TRIGGER tr_audit_topology_source_read_run AFTER INSERT OR DELETE ON topology_source_read_run
    FOR EACH ROW EXECUTE FUNCTION fn_audit_capture('run_id');
DROP TRIGGER IF EXISTS tr_audit_topology_source_read_run_state ON topology_source_read_run;
CREATE TRIGGER tr_audit_topology_source_read_run_state AFTER UPDATE ON topology_source_read_run
    FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION fn_audit_capture('run_id');

-- Grants: ui2_app, and the module roles by the V360 pattern. The routes (later) run in ui2-service; the reads run in a
-- worker (the measurement jobs of these vendors run in the diagnostics module today).
GRANT SELECT, INSERT, UPDATE, DELETE ON topology_source_read_run, topology_source_read_request, topology_source_class_read,
    ts_aci_object, ts_aci_subnet, ts_address, ts_address_set, ts_route, ts_contract, ts_contract_relation,
    ts_contract_clause, ts_filter_entry, ts_graph_node, ts_device_selection, ts_redirect_policy, ts_virtual_server,
    ts_binding, ts_backend_group, ts_backend, ts_lb_setting TO ui2_app;

DO $grants$
DECLARE
    v_role TEXT;
    v_table TEXT;
BEGIN
    FOREACH v_table IN ARRAY ARRAY['topology_source_read_run', 'topology_source_read_request', 'topology_source_class_read',
        'ts_aci_object', 'ts_aci_subnet', 'ts_address', 'ts_address_set', 'ts_route', 'ts_contract', 'ts_contract_relation',
        'ts_contract_clause', 'ts_filter_entry', 'ts_graph_node', 'ts_device_selection', 'ts_redirect_policy',
        'ts_virtual_server', 'ts_binding', 'ts_backend_group', 'ts_backend', 'ts_lb_setting']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_service') THEN
            EXECUTE format('GRANT SELECT ON TABLE public.%I TO ui2_service', v_table);
        END IF;
        FOREACH v_role IN ARRAY ARRAY['ui2_diagnostics', 'ui2_worker_general']
        LOOP
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
                EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO %I', v_table, v_role);
            END IF;
        END LOOP;
    END LOOP;
END
$grants$;
