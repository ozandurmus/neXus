-- barrier-release: V446 replaces ui2_job_module (V445's mapping plus device_confirm_citrix_adc in the inventory branch and netscaler_topology_read in the diagnostics branch) and adds gate rows; no column or application SQL changes, so an older image keeps working on this schema.
-- V446 -- NetScaler enrolment confirm and regular read (NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md lanes N5 and N6).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; section 2.3 the
-- fifteen literals, section 4 the enrolment rule). Read-only; started by hand only, no schedule.
--   1. The fifteen requests N0a, N15, N5-N13b and N0b, literals byte for byte as the contract writes them, class 0 read (N0a
--      and N0b are the only POSTs: they start and end an API session and change no configuration), retry none, 30 s. Their
--      own platform scope, so the measurement rows (V421, MEASUREMENT_ONLY) keep their own keys. No identity, partition,
--      bound-policy, paged or stat request is approved and none is added.
--   2. ui2_job_module: V445's mapping byte-for-byte plus device_confirm_citrix_adc (inventory) and netscaler_topology_read
--      (diagnostics).
-- Every statement is repeatable (ON CONFLICT DO NOTHING, replace).
SELECT set_config('app.actor_fingerprint', 'migration:V446_netscaler_topology_read', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('citrix_read_n0a', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'POST /nitro/v1/config/login', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the device_confirm_citrix_adc job (one nsmode read for the confirm) and the netscaler_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     '401, a refused or rejected login or no session -> run FAILED (AUTH_FAILED, SESSION_START_FAILED, LOGIN_ACCEPTED_NO_SESSION), no read, no second attempt; a changed pinned certificate stops before the request (CERTIFICATE_CHANGED); no retry',
     'the request body carries the user and secret of the credential store reference (kind api_password), body only, sent only over the pinned certificate; the session value is kept in memory only; the unit identity stays UNKNOWN',
     '["outcome"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N0a'),
    ('citrix_read_n15', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/nsmode', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the device_confirm_citrix_adc job (one nsmode read for the confirm) and the netscaler_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'forwarding mode flags only; the answer is held in memory, parsed and discarded',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N15'),
    ('citrix_read_n5', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/nsip?attrs=ipaddress,netmask,type,td,state,arp', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N5'),
    ('citrix_read_n6', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/vlan_nsip_binding?bulkbindings=yes', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N6'),
    ('citrix_read_n7', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,Static,permanent,direct', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N7'),
    ('citrix_read_n9', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,backupvserver,listenpolicy,netprofile', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N9'),
    ('citrix_read_n11a', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N11a'),
    ('citrix_read_n11b', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N11b'),
    ('citrix_read_n12a', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N12a'),
    ('citrix_read_n12b', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N12b'),
    ('citrix_read_n12c', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,serviceconftype2', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N12c'),
    ('citrix_read_n12d', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/server?attrs=name,ipaddress,domain,td', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N12d'),
    ('citrix_read_n13a', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,listenpolicy,netprofile', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N13a'),
    ('citrix_read_n13b', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'GET /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the netscaler_topology_read job, started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'HTTP error, non-zero errorcode, unreadable or timed out -> that class FAILED, earlier data kept, the next row is read; errorcode 0 without the resource key -> NO_OBJECTS_RETURNED, earlier data kept; over 16 MiB -> TRUNCATED; HTTP 401 -> session lost, the rest not sent and the run PARTIAL; a secret-shaped key name stops the run; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N13b'),
    ('citrix_read_n0b', 'citrix_adc', 'citrix_adc_topology_source', 'not_applicable', 'HTTPS',
     'POST /nitro/v1/config/logout', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the device_confirm_citrix_adc job (one nsmode read for the confirm) and the netscaler_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session sent as the NITRO_AUTH_TOKEN cookie: N0a first, the reads strictly serial in the approved order, one new connection per request, no redirect, at most 2 requests per second, N0b last in a finally path; no session timeout value is sent; 30 s per request, 16 MiB per answer, 15 minutes per run; one run per unit and at most two source runs at once',
     'any outcome is recorded and ignored; no retry; not sent after a changed certificate',
     'the request body is fixed and holds no value; the answer is not parsed',
     '["outcome"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.3 (RATIFIED); docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md section 3.1 row N0b')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_citrix_adc','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','netscaler_topology_read','f5_bigip_ssh_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect','nxos_configuration_read') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;
