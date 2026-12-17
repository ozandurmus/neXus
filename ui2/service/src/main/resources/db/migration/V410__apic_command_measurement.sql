-- barrier-release: V410 replaces ui2_job_module (V408's mapping plus apic_command_measurement in the diagnostics branch) and widens the system_log_measurement vendor/source CHECK by the cisco_apic sources; no other mapping, column or application SQL changes, so an older image keeps working on this schema.
-- V410 -- Cisco ACI APIC read-only driver in measurement mode (PO 2026-12-17: onboarding order network, then load balancer, then
-- APIC; the orchestrator starts the next step; docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 1-3, DRAFT; same
-- pattern as V396, the Cisco Nexus measurement). This is NOT the per-command execution approval of AGENTS.md PO amendment
-- 2026-09-26: every row below is MEASUREMENT_ONLY and nothing runs until the server setting UI2_APIC_MEASURE_ALLOWED names it
-- (empty by default).
--   1. The 18 request rows A0a, A0c, A0b (session start, refresh, end) and A1..A15 (class reads), literals exactly as the proposal
--      writes them (unencoded, <N> = the loop's page number), class 0 read (A0a and A0b are the only POSTs: they start and end an
--      API session for the read account and change no fabric object), retry none, 30 s each. sign_off_state MEASUREMENT_ONLY
--      (accepted since V396): GateResolver resolves it UNKNOWN for every caller, so no collection, diagnostic read or capability
--      step can issue such a row; only ApicCommandMeasurement resolves it.
--   2. ui2_job_module: V408's mapping byte-for-byte plus apic_command_measurement in the diagnostics branch.
--   3. system_log_measurement: the V408 vendor/source list plus vendor cisco_apic with one source per row (the gate id). The V151
--      summary checks (typed status, no raw-body keys) are unchanged; a row holds the sanitized projection only.
-- Every statement is repeatable (ON CONFLICT DO NOTHING, drop-then-create), so the dry run can run the file twice inside one
-- rolled-back transaction.
SELECT set_config('app.actor_fingerprint', 'migration:V410_apic_command_measurement', true);
SELECT set_config('app.action_id', 'gate_registry_update_by_migration', true);

INSERT INTO gate_registry (gate_id, vendor, platform_role_scope, shell_context, transport_kind,
    canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, max_frequency,
    session_reuse_rule, unsupported_behavior_ref, secret_output_risk, safe_telemetry_fields,
    source_document_pointer)
VALUES
    ('apic_measure_a0a', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'POST /api/aaaLogin.json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'one A0a per run, the first request; every approved row runs in that one session in the fixed issue order; A0b in a finally path; no parallel or second session; logins serialized per address and port',
     '401 or 403 -> run FAILED (AUTH_FAILED); any other non-200, non-JSON or no token -> FAILED (SESSION_START_FAILED); no read is sent, no second attempt',
     'high: the request body carries the user and secret from the credential store (kind api_password), body only, never URL or log, sent only after the bank-CA TLS validation; the answer token is kept in memory only and never written; everything except token and refreshTimeoutSeconds is dropped; any other property name containing pwd, password, passwd, secret or key withdraws the session',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "tokenPresent", "refreshTimeoutSecondsPresent", "refreshTimeoutSeconds", "sessionCookiePresent", "secretPresence"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A0a (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a0c', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/aaaRefresh.json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'only when the setting names it (AQ-3 option a): sent before a read once half of the login answer refreshTimeoutSeconds has elapsed, inside the 15 minute run ceiling; the new token replaces the old one in memory',
     'non-200 -> the run stops issuing reads, the remaining rows are recorded NOT_ISSUED (SESSION_EXPIRED); A0b still issued; no second attempt',
     'the answer carries a new token, kept in memory only and never written; everything else dropped; any other property name containing pwd, password, passwd, secret or key withdraws the session',
     '["outcome", "httpStatus", "refreshCount", "tokenPresent", "refreshTimeoutSeconds", "secretPresence"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A0c (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a0b', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'POST /api/aaaLogout.json', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the last request of the run, in a finally path, only when A0a started a session; the session also ends by timeout when no refresh follows (CT-A1)',
     'any outcome is recorded and ignored; whether it ends the session is contradicted by the guide itself (CT-A1), so no claim is built on it',
     'the request body carries the user name only (body only, never URL or log); the answer is not parsed',
     '["outcome", "httpStatus", "elapsedMs", "refreshCount", "runWallMs"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A0b (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a1', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvCtx.json?order-by=fvCtx.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A1 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a2', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&order-by=fvBD.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A2 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a3', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd,fvRsProv,fvRsCons,fvSubnet&order-by=fvAEPg.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A3 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a4', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A4 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a5', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet,fvRsProv,fvRsCons&order-by=l3extInstP.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A5 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a6', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember,l3extIp&order-by=l3extRsPathL3OutAtt.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A6 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a7', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A7 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a8', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,vzInTerm,vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A8 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a9', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzEntry.json?order-by=vzEntry.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A9 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a10', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv,vzRsAnyToCons&order-by=vzAny.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A10 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a11', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode&order-by=vnsAbsGraph.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A11 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a12', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx,vnsRsLIfCtxToSvcRedirectPol,vnsRsLIfCtxToBD,vnsRsLIfCtxToInstP,vnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A12 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a13', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest&order-by=vnsSvcRedirectPol.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A13 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a14', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst&order-by=vnsGraphInst.dn|asc&page=<N>&page-size=500', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session: its token sent as the APIC-cookie on every page; requests strictly serial in the approved issue order, at most 2 per second; run ceiling 15 minutes; no redirect followed; at most 200 pages of 500',
     'non-200 -> that read FAILED with its outcome class, the run continues; non-JSON -> NOT_JSON; over 16 MiB -> OVER_CAP; total count changed between pages -> INCONSISTENT; more than 200 pages -> TRUNCATED; zero objects is a result; no retry',
     'none expected (configuration objects, no credential class); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "pageCount", "totalCount", "objectCountByClass", "classNamesPresent", "propertyNamesByClass", "valueClassCounts", "addressCounts", "secretPresence", "unexpectedClassPresent"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A14 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)'),
    ('apic_measure_a15', 'cisco_apic', 'cisco_apic_cluster', 'not_applicable', 'HTTPS',
     'GET /api/class/fvESg.json?rsp-subtree-include=count', 'read', 'MEASUREMENT_ONLY', 30, 'none',
     'measurement only: issued solely by the apic_command_measurement job (security_admin), one row once per job (a paged read once per page), only while the server setting UI2_APIC_MEASURE_ALLOWED names this row (empty by default)',
     'the run one A0a session token as the APIC-cookie; one request, no paging; first read of the run',
     'non-200 on a release without the class -> ESG presence UNKNOWN; a count above 0 keeps the fabric UNKNOWN; the count answer shape is UNVERIFIED: a wrapper class the literal does not name is UNEXPECTED_CONTENT and stops the run; no retry',
     'none expected (a number); any property name containing pwd, password, passwd, secret or key, or any class the literal does not name, discards the answer unparsed (UNEXPECTED_CONTENT) and stops the run; names, counts and closed value classes only; dn, tDn, names and addresses never stored; raw response discarded',
     '["outcome", "httpStatus", "elapsedMs", "sizeBucket", "totalCount", "countValue", "classNamesPresent", "secretPresence", "unexpectedClassPresent", "unexpectedClassNames"]'::jsonb,
     'docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md row A15 (DRAFT; PO 2026-12-17 order network, load balancer, APIC: build in measurement mode; execution needs the PO measurement approval of the row set)')
ON CONFLICT (gate_id) DO NOTHING;

CREATE OR REPLACE FUNCTION ui2_job_module(capability TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT AS $$
 SELECT CASE
 WHEN capability IN ('cp_policy_collect','pan_policy_collect') THEN 'policy'
 WHEN capability IN ('cp_gateway_backup','cp_spark_sftp_backup','cp_gaia_snapshot','pan_device_state_backup','cp_mds_export','https_vendor_backup','rdw_cc_config_backup','asa_config_backup','fgt_config_backup','credential_canary') THEN 'backup'
 WHEN capability IN ('device_confirm_check_point','device_confirm_palo_alto','device_confirm_https','device_confirm_cisco_asa','device_confirm_fortigate','cp_inventory_collect','pan_inventory_collect','https_inventory_collect','asa_inventory_collect','fgt_inventory_collect','cp_discovery_enumerate','pan_discovery_enumerate','rdw_discovery_enumerate','fmg_discovery_enumerate','bcmc_discovery_enumerate') THEN 'inventory'
 WHEN capability IN ('cp_failover_readiness','pan_failover_readiness','cp_cluster_failover','pan_cluster_failover','pan_failover_config_sync','asa_cluster_failover','fgt_failover_readiness','fgt_cluster_failover') THEN 'failover'
 WHEN capability IN ('diagnostic_read','fmg_interface_detail','pan_syslog_measure','cp_system_log_collect','pan_system_log_collect','cp_spike_layout_review','path_validation','static_route_preview','cp_support_bundle','pan_support_bundle','asa_support_bundle','fgt_support_bundle','nexus_command_measurement','cp_hitcount_retention_measurement','f5_bigip_command_measurement','apic_command_measurement') THEN 'diagnostics'
 WHEN capability IN ('cp_configuration_collect','pan_configuration_collect','fgt_configuration_collect','asa_configuration_collect','proxysg_configuration_collect') THEN 'configuration'
 WHEN capability = 'packet_analysis_run' THEN 'packet_analysis'
 WHEN capability = 'script_run' THEN 'script_runner'
 ELSE NULL END
$$;

ALTER TABLE system_log_measurement DROP CONSTRAINT IF EXISTS system_log_measurement_vendor_source_check;
ALTER TABLE system_log_measurement ADD CONSTRAINT system_log_measurement_vendor_source_check CHECK (
    (vendor = 'palo_alto' AND source IN ('pan_system', 'pan_config'))
    OR (vendor = 'check_point' AND source IN (
        'cp_syslog_measure_stat', 'cp_syslog_measure_stat_ext',
        'cp_syslog_measure_ls_sa', 'cp_syslog_measure_ls_spike', 'cp_syslog_measure_ls_hcp', 'cp_syslog_measure_ls_crash',
        'cp_syslog_measure_tail_messages', 'cp_syslog_measure_tail_fwd', 'cp_syslog_measure_tail_cpd',
        'cp_syslog_measure_tail_cpwd', 'cp_syslog_measure_tail_fwk', 'cp_syslog_measure_tail_spike',
        'cp_syslog_measure_tail_spike_csv', 'cp_syslog_measure_head_sar', 'cp_syslog_measure_hcp_listing',
        'cp_spike_layout_review', 'cp_policy_global_properties_hit_count'))
    OR (vendor = 'cisco_nxos' AND source IN (
        'nxos_measure_n1', 'nxos_measure_n2', 'nxos_measure_n3', 'nxos_measure_n4', 'nxos_measure_n5', 'nxos_measure_n6',
        'nxos_measure_n7', 'nxos_measure_n8', 'nxos_measure_n9', 'nxos_measure_n10', 'nxos_measure_n11', 'nxos_measure_n12',
        'nxos_measure_n13', 'nxos_measure_n14', 'nxos_measure_n15', 'nxos_measure_n16'))
    OR (vendor = 'f5_bigip' AND source IN (
        'f5_measure_f0a', 'f5_measure_f1', 'f5_measure_f2', 'f5_measure_f3', 'f5_measure_f4', 'f5_measure_f5',
        'f5_measure_f6', 'f5_measure_f7', 'f5_measure_f8', 'f5_measure_f9'))
    OR (vendor = 'cisco_apic' AND source IN (
        'apic_measure_a0a', 'apic_measure_a0c', 'apic_measure_a0b', 'apic_measure_a1', 'apic_measure_a2', 'apic_measure_a3',
        'apic_measure_a4', 'apic_measure_a5', 'apic_measure_a6', 'apic_measure_a7', 'apic_measure_a8', 'apic_measure_a9',
        'apic_measure_a10', 'apic_measure_a11', 'apic_measure_a12', 'apic_measure_a13', 'apic_measure_a14', 'apic_measure_a15')));
