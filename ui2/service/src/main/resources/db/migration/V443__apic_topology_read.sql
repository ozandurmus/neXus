-- barrier-release: V443 replaces ui2_job_module (V442's mapping plus device_confirm_cisco_apic in the inventory branch and apic_topology_read in the diagnostics branch) and adds gate rows; no column or application SQL changes, so an older image keeps working on this schema.
-- V443 -- Cisco ACI APIC enrolment confirm and regular read (SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md lane A4).
-- Authority: docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md (RATIFIED; section 2.2 the
-- sixteen literals, section 4 the enrolment rule). Read-only; started by hand only, no schedule.
--   1. The sixteen requests A0a, A1-A7, A9, A10, A8, A11-A14, A0b, literals byte for byte as the contract writes them, class 0
--      read (A0a and A0b are the only POSTs: they start and end an API session and change no fabric object), retry none, 30 s.
--      Their own platform scope, so the measurement rows (V410, MEASUREMENT_ONLY) keep their own keys. Not approved and not
--      added: A0c (refresh), A15 (ESG count), any other request.
--   2. ui2_job_module: V442's mapping byte-for-byte plus device_confirm_cisco_apic (inventory) and apic_topology_read
--      (diagnostics).
-- Every statement is repeatable (ON CONFLICT DO NOTHING, replace).
SELECT set_config('app.actor_fingerprint', 'migration:V443_apic_topology_read', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('apic_read_a0a', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'POST /api/aaaLogin.json', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the device_confirm_cisco_apic job (one page of A1 for the confirm) and the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'login refused, no token or a transport failure -> run FAILED, nothing else is sent; a changed pinned certificate stops before the request (CERTIFICATE_CHANGED); no retry',
     'the request body carries the user and secret of the credential store reference (kind api_password), body only, sent only over the pinned certificate; the token is kept in memory only; the fabric identity stays UNKNOWN',
     '["outcome"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A0a'),
    ('apic_read_a1', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/fvCtx.json?order-by=fvCtx.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the device_confirm_cisco_apic job (one page of A1 for the confirm) and the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A1'),
    ('apic_read_a2', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&order-by=fvBD.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A2'),
    ('apic_read_a3', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd,fvRsProv,fvRsCons,fvSubnet&order-by=fvAEPg.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A3'),
    ('apic_read_a4', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A4'),
    ('apic_read_a5', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet,fvRsProv,fvRsCons&order-by=l3extInstP.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A5'),
    ('apic_read_a6', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember,l3extIp&order-by=l3extRsPathL3OutAtt.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A6'),
    ('apic_read_a7', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A7'),
    ('apic_read_a9', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vzEntry.json?order-by=vzEntry.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A9'),
    ('apic_read_a10', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv,vzRsAnyToCons&order-by=vzAny.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A10'),
    ('apic_read_a8', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,vzInTerm,vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A8'),
    ('apic_read_a11', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode&order-by=vnsAbsGraph.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A11'),
    ('apic_read_a12', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx,vnsRsLIfCtxToSvcRedirectPol,vnsRsLIfCtxToBD,vnsRsLIfCtxToInstP,vnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A12'),
    ('apic_read_a13', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest&order-by=vnsSvcRedirectPol.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A13'),
    ('apic_read_a14', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst&order-by=vnsGraphInst.dn|asc&page=<N>&page-size=500', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'refused, unreadable or timed out -> that class FAILED and the next row is read; over the size or page limit or a changed total -> TRUNCATED or INCONSISTENT, never used in part; session lost -> the remaining rows are not sent and the run is PARTIAL; an unexpected class or a secret-shaped property stops the run; earlier data is kept; no retry',
     'configuration objects; the answer is held in memory, parsed to the closed values of the parse scope and discarded; names are stored only as keyed hashes or pseudonym labels, addresses as addresses of the read-only view',
     '["outcome", "objectCount"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A14'),
    ('apic_read_a0b', 'cisco_apic', 'cisco_apic_topology_source', 'not_applicable', 'HTTPS',
     'POST /api/aaaLogout.json', 'read', 'SIGNED_OFF', 30, 'none',
     'issued solely by the device_confirm_cisco_apic job (one page of A1 for the confirm) and the apic_topology_read job, each started by hand by a security_admin until the unit kind is validated on a real unit; then at most one scheduled run a day in the 06:00 job window (no schedule exists yet)',
     'one endpoint per run, one login, one session: A0a first, the reads strictly serial in the approved order, at most 2 requests per second, A0b last in a finally path; no token refresh, the run ends 60 s before refreshTimeoutSeconds; 30 s per request, 16 MiB per answer, at most 200 pages of 500, 15 minutes per run; one run per unit and at most two source runs at once',
     'any outcome is recorded and ignored; no retry',
     'the request body carries the user name only; the answer is not parsed',
     '["outcome"]'::jsonb,
     'docs/design/PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md section 2.2 (RATIFIED); docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md section 3.2 row A0b')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','device_confirm_cisco_apic','device_confirm_cisco_nxos','nxos_inventory_read','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement','apic_topology_read','citrix_adc_command_measurement','f5_bigip_ssh_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;
