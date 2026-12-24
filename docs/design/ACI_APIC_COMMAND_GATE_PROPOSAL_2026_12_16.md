# Cisco ACI APIC read-only topology source — exact-literal command gate proposal

## Status

**DRAFT -- DO NOT FREEZE. Every row: PROPOSED -- awaiting PO approval.** This document is a network-device command
gate *proposal* (`docs/AI_DEVELOPMENT_PROTOCOL.md` "Network-device command gate") for the APIC reads of
`TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT, "TS design") section 3.1. It is the T0 exact-literal step that TS design
section 6 places before the T3 measurement. It approves no request, gate row, frequency, request context or credential
use; no request has been sent to any APIC, device or host; nothing was measured. It does not touch the capability gate
registry, `ui2/`, migrations or any `*Allowlist.java`. Movement: `DOCS`. Written 2026-12-16.

**Build status (2026-12-17, PO order network -> load balancer -> APIC; the orchestrator started this step).** The 18
request literals A0a, A0c, A0b and A1-A15 are in the gate registry as `MEASUREMENT_ONLY` rows `apic_measure_a0a`,
`apic_measure_a0c`, `apic_measure_a0b`, `apic_measure_a1` .. `apic_measure_a15` (migration V410, fixture
`gate_registry_fixture.yaml`), byte-identical to section 2 (the table's escaped pipe written as the pipe), class 0 read, 30 s,
retry none. `GateResolver` resolves that state `UNKNOWN`, so no collection, diagnostic read or capability step can issue them;
only the security_admin-started `apic_command_measurement` job (typed intent on `POST /api/v2/diagnostics`, no UI) can, each
row only while the server setting `UI2_APIC_MEASURE_ALLOWED` names it (empty by default: nothing runs; any row named without
A0a refuses the whole setting; A0c runs only when named, AQ-3 option a; without it the run ends 60 s before the login
answer's `refreshTimeoutSeconds`, option b). Vendor token `cisco_apic` is registered `DRAFT` over `https` as role
`management_server` through add-single / add-batch with no confirm job, like `cisco_nxos`. The section 3 projection is the
only stored output (`system_log_measurement`, vendor `cisco_apic`). No request has been sent: the worker has no APIC REST
channel, because the existing HTTPS device client trusts by endpoint pinning and 2026-11-14 Q4 requires bank-CA chain
validation (TS step T2, section 6 item 2), so every job is refused `APIC_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE` before contact.
This is still not the per-command execution approval of the 2026-09-26 amendment. Open, reported and not reconciled: (1) the
bank-CA channel (its own build and review); (2) as for Nexus and F5, how a `DRAFT` unit is admitted to the measurement job
under FROZEN EC-J1; (3) the section 1 secret-output guard matches `key` anywhere in a property name, so a model property
whose name contains `key` (not verified in this repository) would stop the run at the first read that carries it; (4) the
A15 count answer shape is UNVERIFIED: if APIC wraps the count in a class the literal does not name, A15 is
`UNEXPECTED_CONTENT` and, being first in the issue order, stops the run (the projection names that class so the PO can
decide).

**Addendum 2026-12-23** (this document stays DRAFT; no row is approved by it). Open item (1): the channel is built on the
endpoint certificate pin (`PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md`), which supersedes the "No TOFU
pin" wording of section 1 for this vendor. Open item (3), checked against Cisco's model reference
(`jsonmeta/<package>/<Class>.json`): the one property of the approved classes that carries a guard word is `ownerKey`, on
`fvCtx`, `fvBD`, `l3extOut`, `vzBrCP`, `vnsAbsGraph`, `vnsAbsNode`, `vnsSvcRedirectPol`, `vnsGraphInst` and `vnsNodeInst`
(also on `aaaUserDomain` of the login answer); `fvCtx` is the first object read, so the run would have stopped there. A
public APIC 4.0(3d) login answer (unofficialaciguide `aci-auth.ipynb`, not a Cisco statement) also carries
`aaaLogin.changePassword`, which would have stopped the run at A0a. Exactly these two names are now exempt, by exact
case-sensitive match (`changePassword` in the A0a / A0c answers only); their values are never read. Every other match of
the five words still discards the row. Open item (4) stands: the model reference has a count class (`moCount`) that A15's
literal does not name.

**Addendum 2026-12-24.** The rows were measured once against one APIC on 2026-12-23 and 2026-12-24; section 8 records
the value-free result. Statements above that no request has been sent describe 2026-12-17.

An APIC REST read is a network-device read exactly like a CLI read: every gate column of the Nexus proposal
(`NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md`, whose shape this document copies) applies.

Planned step: PO 2026-12-16 09:00 (chat, `po-decisions` log): "network (Nexus) -> LB (F5) -> APIC; research commands
guided by what Tufin does; F5 and APIC gate proposals follow after Nexus". The PO confirmed the APIC account is
read-all (PO 2026-12-16 10:12).

Approval path for each row (AGENTS.md, PO amendment 2026-09-26, ad hoc parser diagnostics): the Product Owner reviews
the exact code, the exact literal, the target scope and the sanitized output projection (§3), approves the literal,
and exactly one measurement run is made against the PO-chosen fabric (TS design §6 step T3). "Approval of one command
does not approve the next." Only after the measurement record is committed may a row be proposed for the live read
set (a gate-registry change in step T6, with its own PO approval). The 2026-11-14 approval of the TS literal tables
was "in principle" only (Q13: "exact literals come back after T3"); it is not an approval of any row below.

Authority and inputs: AGENTS.md "Network action taxonomy", "Vendor semantics law", "Raw-evidence law", "Identity
law", "Diagnostic-path law"; `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED; Q2 role `read-all`, Q4
bank-CA TLS, Q13 in-principle approval); `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED; Q2
topology source, no inventory; Q11 first fabric chosen by the PO; Q12 contract evaluation is P5b; Q13 no endpoint
reads); TS design §2.3, §2.6, §3.0, §3.1, §3.4, §6 (DRAFT, guide only);
`TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` ("T1 draft", DRAFT -- DO NOT FREEZE) §3, §4.4, §5.3, §6;
`ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md` (DRAFT; R0-R13 and §6.7, context only). DRAFT documents guide this
proposal; none of them is implementation authority, and this one is not either.

## 0. Research results

### 0.1 What Tufin documents it needs from Cisco ACI (reference only, not authority)

Tufin's knowledge centre refuses automated fetches (HTTP 403 on 2026-12-16), so nothing below was read on the page
itself. Every item is graded **excerpt** (search-result summary of an official Tufin page, page not loaded) and must
be re-read on the live page before it is cited as exact. Tufin is a reference for coverage, never for semantics.

| # | Tufin claim (excerpt) | Page | Effect on this proposal |
| --- | --- | --- | --- |
| TF-1 | The APIC account needs "Read (Read Only, or Read/Write) permissions for all information on the Cisco ACI device" | "Monitoring Cisco ACI", https://forum.tufin.com/support/kc/latest/Content/Suite/10023.htm | consistent with `read-all` in domain `all` (T1 §6); Tufin's "Read/Write" alternative is not taken (least privilege) |
| TF-2 | "Only a single APIC is supported for each ACI fabric"; more than one controller address needs a load balancer in front | same page | TS §2.2 registers several endpoints per source; this proposal reads from one endpoint per run (§1) |
| TF-3 | All devices must support TLS 1.2 | same page | no change; TLS trust is the bank CA (TS §2.3) |
| TF-4 | Tenant views list contracts and subjects with direction, service graph name, consumers, providers and filters; VRF views show policy control status and preferred group | "Cisco ACI Fabric Visibility in TOS", https://forum.tufin.com/support/kc/latest/Content/Suite/Cisco_ACI_Visibility.htm | same object families as A1, A3, A5, A8-A10 |
| TF-5 | External routed networks and external interfaces are shown; L3Out static routes, nodes and interfaces are part of ACI topology (a release note fixes them missing in 5.4.00) | same page; "Bug Fixes", https://forum.tufin.com/support/kc/latest/Content/ReleaseNotes/Common_RN_TOS/Bugs.htm | same families as A4, A6, A7 |
| TF-6 | Path search computes traffic ACI redirects to firewalls "only under specific conditions": unmanaged service-graph elements, service graph templates, bridge domains for their interfaces, device selection policies; PBR entries with interface IP and MAC optional | same visibility page | same families as A11-A14; Tufin binds by service-graph interface name, this design binds by PBR destination address (TS §5.0) |
| TF-7 | OSPF and BGP routing supported for ACI devices; ESG-based path analysis added in a 2026-era release | same page; "What's New in R25-2" (search hit, not read) | Overwatch keeps runtime fabric routes out (TS Q10, A-RT1) and ESGs as a count only (A15) |
| TF-8 | Polling versus event subscription; the exact API calls Tufin makes | not found | UNKNOWN |

### 0.2 Official Cisco sources used (read 2026-12-16 unless marked)

- **APIC-REST**: Cisco APIC REST API Configuration Guide, Release 4.2(x) and Later, "Using the REST API",
  https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/all/apic-rest-api-configuration-guide/cisco-apic-rest-api-configuration-guide-42x-and-later/m_using_the_rest_api.html
  — sections read: "About the REST API" ("Authentication"), "Authenticating and Maintaining an API Session",
  "Logging In", "Read and Write Operations and Filters" ("Query Filters"), "Applying Query Scoping Filters",
  "Composing Query Filter Expressions", "Sorting and Paginating Query Results", "Log Record Query Enhancements",
  "Guidelines and Limitations", "Configuring HTTP and HTTPS Throttling Using the CLI".
- **APIC-MIM**: Cisco APIC management information model reference ("latest", byte-identical to `model-doc-611` for
  the classes compared in the T1 draft), per-class metadata
  `https://pubhub.devnetcloud.com/media/model-doc-latest/docs/doc/jsonmeta/<package>/<Class>.json` — read by the T1
  draft on 2026-12-16 (34 classes); not re-read in this pass ("via T1").
- **APIC-PBR**, **APIC-L4L7**, **APIC-CG**, **APIC-L3WP**, **APIC-SEC62**, **APIC-ESG61**: as listed in T1 draft §8
  ("via T1").

Facts from APIC-REST this proposal rests on (verbatim excerpts, section in brackets):

| Id | Fact | Section |
| --- | --- | --- |
| R-L1 | Login: `POST https://apic-ip-address/api/aaaLogin.json` with "an aaa:User object with the name and password attributes"; the answer "includes a session timeout period in seconds and a token that represents the session"; the token "is also returned as a cookie" named `APIC-cookie` | Authenticating and Maintaining an API Session; Authentication |
| R-L2 | Refresh: "Sent as a GET message with no message body or as a POST message with the aaaLogin message body"; "this method resets the session timer"; "The response contains a new session token and cookie"; "The token changes each time that the session is refreshed". No explicit URL example; the general form `/api/<methodName>.json` gives `/api/aaaRefresh.json` (MEDIUM) | same |
| R-L3 | Logout: POST with "an aaa:User object with the name attribute", answer "an empty data structure". **The page contradicts itself**: the method list says it "logs out the user and closes the session"; the "Logging In" note says it "returns a response but does not end a session. Your session ends after a refresh timeout when you stop sending aaaRefresh messages" (contradiction CT-A1, §5) | same; Logging In |
| R-L4 | "The default session timeout period is 600 seconds or 10 minutes"; the guide's own example answer shows `refreshTimeoutSeconds` 300 — the timeout is a fabric setting, not a constant | same |
| R-Q1 | Options: `query-target` {self, children, subtree}; `target-subtree-class`; `query-target-filter` (at most 20 attribute-value expressions); `rsp-subtree` {no, children, full}, default no; `rsp-subtree-class`; `rsp-subtree-include` (categories audit-logs, event-logs, faults, fault-records, health, health-records, relations, stats, tasks; options `count`, `no-scoped`, `required`; `count` is "a count of matching subtrees but not the subtrees themselves"); `rsp-prop-include` {all, naming-only, config-only}, `config-only` = "only the configurable properties", applies only when `rsp-subtree` is not `no` | Query Filters; Applying Query Scoping Filters |
| R-Q2 | `order-by` `classname.property\|{asc,desc}`, ascending by default; `page` from 0; `page-size` "number of objects per page", maximum not stated | Sorting and Paginating Query Results |
| R-Q3 | "Beginning with the 5.1(1) release ... limited to 2000 per page" (stated under log-record queries; whether it covers class queries is UNKNOWN), lifted for `page=0` from 5.2(3); "Cisco APIC does not respond with more than 100,000 objects"; queries get "a maximum of 90 seconds" | Log Record Query Enhancements; Guidelines and Limitations |
| R-Q4 | "By default, only HTTPS is enabled"; no default port stated (443 may be omitted from the URL) | About the REST API |
| R-Q5 | HTTP/HTTPS throttling is configurable on the fabric ("maximum rate of requests per second", 1-100), described as AAA login throttling; the guide advises clients to "retry from 3 to 5 times" on a timeout | Configuring HTTP and HTTPS Throttling; Guidelines and Limitations |

R-Q5's retry advice is **not** followed: TS §2.6 and gate item 5 keep "no retry" (stability over speed); a timed-out
class is `FAILED` and previous data stays.

## 1. Values common to every row

| Gate item | Value |
| --- | --- |
| 2 Class | A1-A15: `CLASS_0_READ` (HTTP `GET`, reads configuration and rendered-state objects only). A0a login, A0c refresh, A0b logout: **session rows, not configuration writes**. A0a and A0b are the only non-GET requests; they create or end an API session for the read account and change no fabric object. Stated explicitly because `POST` is otherwise the APIC configuration-write verb (TS §3.4 pins every other `POST`, `PUT`, `DELETE` as never issued) |
| 3 Vendor / platform / transport / context | Cisco ACI, APIC cluster, vendor token `cisco_apic` (proposed, not in the registry); REST over HTTPS to one registered APIC endpoint per run (TF-2; TS §2.2 ordinal order on failure is a later-run concern); JSON only; the worker's existing HTTPS client (`HttpsDeviceClient`: no redirects, same-host paths only); TLS validated against the bank CA installed by security_admin as the topology-source trust anchor, certificate must name the endpoint used, any failure refuses the connection **before** the credential is sent (TS §2.3, Q4). No TOFU pin; the 2026-09-21 Palo Alto TLS decision does not extend here |
| Account | One dedicated local or remote APIC user per cluster, security domain `all`, role `read-all`, read privilege (T1 §6; PO 2026-11-14 Q2; PO 2026-12-16 10:12). Owned by the bank's network team |
| Credential | By reference only: credential kind `api_password` in the existing encrypted credential store, `credential_reference_id` on the source row. User and secret are filled into the A0a body by code; never in a URL, log, run record or this document |
| 4 Timeout | 30 s per request, response cap 16 MiB, run ceiling 15 min, at most 200 pages per class (TS §2.6, §3.0). APIC's own 90 s query maximum (R-Q3) is above the 30 s client timeout |
| 5 Retry | None. A failure, timeout, refusal or over-cap answer ends that read with its outcome (`FAILED`, `TRUNCATED`); the run continues with the next read; previous stored data is kept (TS §2.6) |
| 6 Maximum frequency | **Measurement**: exactly one PO-approved run against the PO-chosen fabric (§6 AQ-1), started by a person. **After approval** (TS §2.6, Q5): one run per source at a time, at most two source runs at once, daily in the 06:00 window plus manual; at most 2 requests per second inside a run |
| 7 Session reuse | One session per run: A0a once, every approved row in that session in the fixed issue order (§2), A0c only if AQ-3 chooses it, A0b in a `finally` path. Logins serialized per `address:port`; no parallel session, no second session in the same run |
| Paging | `page=<N>` (zero-based, generated by the loop), `page-size=500`, `order-by=<class>.dn\|asc` (R-Q2). 500 is below the 2000 cap (R-Q3). Pages are separate queries; a total that changes between pages makes the class `INCONSISTENT` (TS §2.6). That `order-by` makes pages stable is an inference, not a Cisco statement (T1 A-Q2, UNKNOWN) |
| Wire form | Literals are shown unencoded. The client query-string-encodes them (`\|` as `%7C`, `,` as `%2C`); the measurement records whether the APIC accepts that form (status per row) |
| `query-target-filter` | **None proposed.** Every row reads its whole class; filtering by value (for example `routingMode`) would hide the vocabulary the measurement must count (T1 A-N1: the Cisco example writes `redirect` in lower case) |
| `rsp-prop-include` | **Not proposed (default `all`).** `config-only` would drop non-configurable properties the rows need — A14 `configSt` is read-only (T1 A-G1) — and whether relation `tDn` values count as configurable is UNKNOWN in this pass. The parser drops every property outside its parse scope in memory instead (§4 lists the variant as not proposed) |
| Output handling | In memory only; class allowlist per row (the classes named in the literal); every property outside the row's parse scope dropped before parsing; raw body discarded (raw-evidence law). Names (tenant, VRF, BD, EPG, contract, graph, L3Out) are stored only as keyed hash plus masked label (TS §2.5, Q7); addresses masked for aiview (`SubnetPreservingIpMasker`) |
| Secret-output guard | Before parsing any row: if a property name in the answer contains `pwd`, `password`, `passwd`, `secret`, `key` (case-insensitive, whole answer), or the answer carries a class not named in the literal, the row's answer is discarded unparsed and the row is `FAILED (UNEXPECTED_CONTENT)`; in the measurement run this also stops the run (§3). The login answer is exempt only for the session token, which is kept in memory and never written anywhere |
| Identity | `dn` and every relation `tDn` are opaque identifiers (identity law): compared byte-for-byte, never case-folded, split for meaning beyond the documented containment, or shown |
| Parse scope | Every property and class name below is **UNVERIFIED until measured**: taken from the model reference (via T1), never yet seen in the bank's answers |
| Scope | Fabric-wide (all tenants, all VRFs) by design: the class queries have no tenant, VRF or BD filter; the account sees what domain `all` grants. Per-row scope notes say where an object lives |

## 2. The rows

Columns: Why; Release (model release of the class or attribute; "model 6.1(1)" = the model read, MEDIUM, T1 §3);
Unsupported behaviour; Secret risk (and what is dropped before parsing); Safe telemetry; Parse scope (UNVERIFIED);
Tufin (§0.1, reference only); Source; Status. Size class is **UNKNOWN until measured** for every row and is not
repeated per row. `read-all` in domain `all` is expected to read every row (T1 §6, APIC-SEC62 via T1) — **MEDIUM until
M-A1**; the `ops` privilege alone would not read `vzAny` (T1 §6).

### 2.1 Session rows

| # | Exact literal | Why | Release | Unsupported behaviour | Secret risk | Safe telemetry | Parse scope | Tufin | Source | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A0a | `POST /api/aaaLogin.json` body `{"aaaUser":{"attributes":{"name":"<USER>","pwd":"<SECRET>"}}}`; `<USER>`, `<SECRET>` from credential kind `api_password` by reference | Session start (not a configuration write) | REST guide 4.2(x) and later | 401/403 or any non-200 → run `FAILED (AUTH_FAILED)`; nothing stored is replaced; no second attempt; the V207 alert pattern (12-hex digest of the reference) | **Request** carries the secret: body only, never URL, never logged; TLS validated first. **Answer** carries the session token (secret, memory only) and user/session attributes whose full list was not read (UNKNOWN): everything except the token and `refreshTimeoutSeconds` is dropped before parsing | outcome class; `refreshTimeoutSeconds` (number, M-A5); token present yes/no; `APIC-cookie` header present yes/no | `token`, `refreshTimeoutSeconds` | TF-1 | APIC-REST R-L1, R-L4 | PROPOSED -- awaiting PO approval |
| A0c | `GET /api/aaaRefresh.json` (no body; sends the current `APIC-cookie`) — **only if AQ-3 chooses option (a)** | Keep the session alive past `refreshTimeoutSeconds` within the 15-minute run ceiling | REST guide 4.2(x) and later; URL form MEDIUM (R-L2) | non-200 → the run stops issuing reads, the remaining classes are `FAILED (SESSION_EXPIRED)`, run `PARTIAL`; A0b still issued | Answer carries a new token (secret, memory only, replaces the old one); all else dropped before parsing | outcome class; refresh count; new token present yes/no | `token`, `refreshTimeoutSeconds` | TF-8 (UNKNOWN) | APIC-REST R-L2 | PROPOSED -- awaiting PO approval |
| A0b | `POST /api/aaaLogout.json` body `{"aaaUser":{"attributes":{"name":"<USER>"}}}` | Session end, issued in a `finally` path | REST guide 4.2(x) and later | any outcome is recorded and ignored; whether it ends the session is contradicted by the guide itself (CT-A1): the session also ends by timeout when no refresh follows | Request carries the user name (body only); answer is "an empty data structure", nothing parsed | outcome class | none | TF-8 (UNKNOWN) | APIC-REST R-L3 | PROPOSED -- awaiting PO approval |

### 2.2 Read rows

`<N>` is the page number generated by the loop; no value comes from a user or a page (TS §3.0).

| # | Exact literal | Why | Release | Unsupported behaviour | Secret risk | Safe telemetry | Parse scope | Tufin | Source | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | `GET /api/class/fvCtx.json?order-by=fvCtx.dn\|asc&page=<N>&page-size=500` | VRFs (routing contexts), enforcement and direction | class model 6.1(1); `pcEnfDir` since 1.2(1i) | non-200 → VRFs `UNKNOWN`, every fabric hop `UNKNOWN (TOPOLOGY_SOURCE_NOT_READ)`; zero VRFs is a result; `pcEnfPref`/`pcEnfDir` value outside vocabulary → that VRF `UNKNOWN` | None expected (configuration object, no credential class) | VRF count; value-class counts of `pcEnfPref` and `pcEnfDir` | `dn`, `pcEnfPref`, `pcEnfDir` (T1 4.4 addition) | TF-4 | APIC-MIM `fvCtx` via T1 A-E1, A-E2 | PROPOSED -- awaiting PO approval |
| A2 | `GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&order-by=fvBD.dn\|asc&page=<N>&page-size=500` | Bridge domains, gateway subnets, their VRF | model 6.1(1) | non-200 → BD gateways `UNKNOWN`; BD without `fvRsCtx` → that BD `UNKNOWN` | None expected | BD count; subnet count; counts of `unicastRoute` yes/no, `virtual` true, `ctrl` containing `no-default-gateway`; address family counts | BD `dn`, `unicastRoute`; `fvSubnet` `ip`, `scope`, `virtual`, `ctrl` (T1 4.4 addition); `fvRsCtx` `tDn` | TF-4 | APIC-MIM `fvBD`, `fvSubnet`, `fvRsCtx` via T1 A-B1, A-B2 | PROPOSED -- awaiting PO approval |
| A3 | `GET /api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd,fvRsProv,fvRsCons,fvSubnet&order-by=fvAEPg.dn\|asc&page=<N>&page-size=500` | EPGs: BD, provided / consumed contracts, EPG subnets | `pcEnfPref` since 1.2(2g); `prefGrMemb` since 2.1(1h) | non-200 → EPG selectors `UNKNOWN`; `isAttrBasedEPg` true → classification of its BD `AMBIGUOUS` (T1 A-G4) | None expected | EPG count; relation counts per class; counts of `isAttrBasedEPg` true, `prefGrMemb` include | `dn`, `pcEnfPref` (intra-EPG isolation, T1 R-1), `prefGrMemb`, `isAttrBasedEPg`; relation `tDn`, `fvRsProv` `matchT`; `fvSubnet` `ip` | TF-4 | APIC-MIM `fvAEPg` via T1 A-G2-A-G4 | PROPOSED -- awaiting PO approval |
| A4 | `GET /api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn\|asc&page=<N>&page-size=500` | L3Outs and their VRF | model 6.1(1) | non-200 → L3Out attachments `UNKNOWN` | None expected (routing-protocol children are not in `rsp-subtree-class`, §4) | L3Out count; `l3extRsEctx` count | `dn`; `l3extRsEctx` `tDn` | TF-5 | APIC-MIM `l3extOut` via T1 A-L0 | PROPOSED -- awaiting PO approval |
| A5 | `GET /api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet,fvRsProv,fvRsCons&order-by=l3extInstP.dn\|asc&page=<N>&page-size=500` | External EPGs, their classifying subnets, contracts | `pcEnfPref` since 5.2(1g) | non-200 → external selectors `UNKNOWN` | None expected | external EPG count; subnet count; per-scope-flag counts; count of default-route subnets with `import-security` | `dn`, `prefGrMemb`, `pcEnfPref`; `l3extSubnet` `ip`, `scope`; relation `tDn` | TF-4, TF-5 | APIC-MIM `l3extInstP`, `l3extSubnet` via T1 A-L1, A-L2 | PROPOSED -- awaiting PO approval |
| A6 | `GET /api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember,l3extIp&order-by=l3extRsPathL3OutAtt.dn\|asc&page=<N>&page-size=500` | L3Out interface addresses incl. the vPC SVI shared secondary address (a firewall's next hop into the fabric) | model 6.1(1) | non-200 → `ACI_L3OUT_IF` attachments `UNKNOWN`; `ifInstT` outside vocabulary → that interface `UNKNOWN` | None expected; leaf path `tDn` is an identity, hashed, never shown | interface count; `ifInstT` value-class counts; `l3extMember` count by `side`; `l3extIp` count | `dn`, `addr`, `ifInstT`, `tDn` (hashed); `l3extMember` `side`, `addr`; `l3extIp` `addr` | TF-5 | APIC-MIM via T1 A-I1 | PROPOSED -- awaiting PO approval |
| A7 | `GET /api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn\|asc&page=<N>&page-size=500` | L3Out static routes and next hops | model 6.1(1) | non-200 → static routes `UNKNOWN`; no `ipNexthopP` or `type` `none` → next-hop kind `DISCARD`; several next hops of different `pref` → order `UNKNOWN` | None expected | route count; next-hop count; `type` value-class counts | `dn`, `ip`, `pref` (T1 4.4 addition); `ipNexthopP` `nhAddr`, `type`, `pref` | TF-5 | APIC-MIM via T1 A-I2 | PROPOSED -- awaiting PO approval |
| A8 | `GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,vzInTerm,vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn\|asc&page=<N>&page-size=500` | Contracts, subjects, filters, graph attachment per subject and per direction | `action` since 3.2(1l) | non-200 → every redirect statement `UNKNOWN`; subject with in/out terms → per-direction redirect `UNKNOWN` until M-A4 shows the shape | None expected | contract count; subject count; counts of subjects with terms, with per-direction graph relations, with a deny filter beside a graph (M-A4) | `dn`, `scope`; `vzSubj` `revFltPorts`, `consMatchT`, `provMatchT`; `vzRsSubjFiltAtt` `tDn`, `action`; graph relations `tDn`; per-direction `vzRsFiltAtt` `tDn` | TF-4 | APIC-MIM via T1 A-C1-A-C3, A-R1 | PROPOSED -- awaiting PO approval |
| A9 | `GET /api/class/vzEntry.json?order-by=vzEntry.dn\|asc&page=<N>&page-size=500` | Filter entries (protocol, ports) | model 6.1(1) | non-200 → filters `UNKNOWN`, every redirect statement using them `UNKNOWN` | None expected | entry count; `etherT` and `prot` value-class counts; `unspecified` counts | `dn`, `etherT`, `prot`, `dFromPort`, `dToPort`, `sFromPort`, `sToPort` | TF-4 | APIC-MIM via T1 A-C4 | PROPOSED -- awaiting PO approval |
| A10 | `GET /api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv,vzRsAnyToCons&order-by=vzAny.dn\|asc&page=<N>&page-size=500` | VRF-wide contracts | model 6.1(1) | non-200 → VRF-wide redirects `UNKNOWN`; a role without the needed privilege gets an empty or refused answer (M-A1) | None expected | `vzAny` count; relation counts; `prefGrMemb` value-class counts | `dn`, `prefGrMemb`; relation `tDn` | TF-4 | APIC-MIM via T1 A-G3, A-C5 | PROPOSED -- awaiting PO approval |
| A11 | `GET /api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode&order-by=vnsAbsGraph.dn\|asc&page=<N>&page-size=500` | Service graph templates and nodes (redirect nodes) | `filterBetweenNodes` since 4.2(3j) | non-200 → no redirect drawn, fabric hops `UNKNOWN (FABRIC_POLICY_NOT_MODELLED)` | None expected | graph count; node count; value-class counts of `funcType`, `routingMode` **with case** (M-A2), `isCopy` true | `dn`; node `dn`, `funcType`, `routingMode` (case-insensitive parse), `isCopy` (T1 4.4 addition) | TF-6 | APIC-MIM via T1 A-N1 | PROPOSED -- awaiting PO approval |
| A12 | `GET /api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx,vnsRsLIfCtxToSvcRedirectPol,vnsRsLIfCtxToBD,vnsRsLIfCtxToInstP,vnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn\|asc&page=<N>&page-size=500` | Device selection: per connector, redirect policy, BD or external EPG | model 6.1(1) | non-200 → redirect binding `UNKNOWN`; more than one matching selection policy (`any` wildcards) → `FABRIC_REDIRECT_BINDING: AMBIGUOUS` | None expected | selection-policy count; connector count; count with `any` in any selector (M-A6); count of `l3Dest` false; per-relation-class counts | `dn`, `ctrctNameOrLbl`, `graphNameOrLbl`, `nodeNameOrLbl` (hashed); `vnsLIfCtx` `connNameOrLbl`, `l3Dest` (T1 4.4 addition); relation `tDn` | TF-6 | APIC-MIM via T1 A-R2 | PROPOSED -- awaiting PO approval |
| A13 | `GET /api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest&order-by=vnsSvcRedirectPol.dn\|asc&page=<N>&page-size=500` | PBR policies and destinations (binding to an enrolled firewall by `ip`) | `destType` since 4.1; `srcMacRewriteEnabled` since 5.0(1k); `isL3OutPbr` since 5.2(1g); `resilientHashEnabled` since 3.2 | non-200 → no redirect bound; `AnycastEnabled` true → `AMBIGUOUS`; `programLocalPodOnly` true → `FABRIC_POLICY_NOT_MODELLED`; destination order or weight not readable → `PBR_HASH_SYMMETRY_UNVERIFIED` | None expected. `mac` is an identifier: compared in memory, never stored or reported | policy count; destination count; value-class counts of `hashingAlgorithm`, `thresholdDownAction`, `destType`; counts of `AnycastEnabled`, `programLocalPodOnly`, `isL3OutPbr` true; presence of a weight-like property name (M-A7) | `dn`, `hashingAlgorithm`, `resilientHashEnabled`, `thresholdEnable`, `thresholdDownAction`, `minThresholdPercent`, `maxThresholdPercent`, `destType`, `AnycastEnabled`, `programLocalPodOnly`, `isL3OutPbr` (T1 4.4 additions); destination `ip`, `ip2`, `mac` (compare only), `podId`, answer order | TF-6 | APIC-MIM via T1 A-D1, A-H1, A-H2, A-T1 | PROPOSED -- awaiting PO approval |
| A14 | `GET /api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst&order-by=vnsGraphInst.dn\|asc&page=<N>&page-size=500` | Rendered graph instances (a redirect is drawn only when `applied`) | model 6.1(1) | non-200 → every redirect `UNKNOWN (FABRIC_POLICY_NOT_MODELLED)` | None expected; `configInfo` is free text and is **not** parsed | instance count; `configSt` value-class counts; node count | `dn`, `configSt`; node `dn`, `funcType`, `routingMode` | TF-6 | APIC-MIM via T1 A-G1 | PROPOSED -- awaiting PO approval |
| A15 | `GET /api/class/fvESg.json?rsp-subtree-include=count` | Whether endpoint security groups exist (count only; TS §5.4a) | class since 5.0(1k) | non-200 on an APIC that predates the class → ESG presence `UNKNOWN` unless the team reports the release (M-A9); count above 0 keeps the affected fabric `UNKNOWN` | None (a number) | the count | the count only (answer shape UNVERIFIED) | TF-7 | APIC-REST R-Q1 (`count`); APIC-MIM `fvESg` via T1 A-ES1 | PROPOSED -- awaiting PO approval |

Issue order within the one session: A0a, A15, A1, A2, A3, A4, A5, A6, A7, A9, A10, A8, A11, A12, A13, A14, A0b; A0c
interleaved by elapsed time if AQ-3 chooses it. A15 goes first because it returns one number: it proves TLS, the
login, the role and the request form at the smallest possible answer before any object list is read.

Request budget: 2 + (sum of pages over 15 classes) + refreshes. At 2 requests per second the page count, not the
rate, bounds the wall time; the page count is UNKNOWN until measured (M-A5).

## 3. Measurement run and its sanitized projection

The measurement is TS §6 step T3 for the APIC kind: exactly one run, every approved row once, against the APIC cluster
the PO chooses (AQ-1), started by a person, through the existing controlled application path (AGENTS.md
"Diagnostic-path law"): the worker's HTTPS client with the bank-CA trust manager, the credential by reference. HOST-A
is never a jump host and no person or agent issues these requests by hand.

For each row the run produces, and the agent reports, only:

- outcome class: `OK` / `HTTP_4XX` (with the status code) / `HTTP_5XX` / `TIMEOUT` / `TLS_REFUSED` / `OVER_CAP` /
  `NOT_JSON` / `UNEXPECTED_CONTENT`;
- elapsed milliseconds; response size bucket (< 4 KiB, < 64 KiB, < 1 MiB, < 16 MiB, over cap); page count;
- the answer's total-count number and the object count per class in the answer;
- the set of property names per class (names only, sorted) and the set of class names present;
- value-class counts only for the closed-vocabulary properties named in the parse scope (for example `routingMode`:
  `Redirect` 3, `redirect` 0, `unspecified` 12); any value outside the documented vocabulary is counted as `OTHER`,
  never printed (it could be free text);
- presence booleans: any property name containing `pwd`, `password`, `passwd`, `secret`, `key`; any class not named
  in the literal; a `true` discards that row unparsed and stops the run (the remaining rows are recorded `NOT_ISSUED`);
- for address-bearing properties: count present, count empty, IPv4 / IPv6 family counts — never an address;
- session: A0a outcome, `refreshTimeoutSeconds`, refresh count, A0b outcome, run wall time (M-A5).

Never in the projection: `dn` or `tDn` values, object names (tenant, VRF, BD, EPG, external EPG, contract, graph,
L3Out, selection policy), descriptions, addresses, MACs, pod or node identifiers, the user name, the token. The record
is committed as `docs/design/ACI_APIC_COMMAND_MEASUREMENT_<date>.md` (one section per row) before any row is proposed
for the live read set. Where a projection item answers a T1 §5.3 question it names it (M-A1 to M-A8).

## 4. Candidates not proposed

| Candidate | Source of the idea | Why not proposed |
| --- | --- | --- |
| `rsp-prop-include=config-only` on A2-A14 | brief; R-Q1 | drops non-configurable properties (`configSt`, T1 A-G1); `tDn` classification UNKNOWN; inert on A1, A9, A15 (needs `rsp-subtree`); the in-memory parse scope gives the same protection without the risk |
| `vnsRsSvcRedirectPol` in A12 `rsp-subtree-class` | T1 CT-5 (L4-L7 guide example) | not a class in the model read; naming an unknown class may fail the whole A12 request. M-A3 is answered instead by counting `vnsLIfCtx` that carry no model-named redirect relation while a `Redirect` node exists (correction to T1 M-A3, §5) |
| `fvTenant` (R1), `vnsLDevVip` (R12) | ACI design R0-R13 | dropped by TS §3.1 (tenant is in every `dn`; firewall bound by PBR address) |
| `fvCEp`, `fvIp` (endpoints), ESG contents (`fvESg` subtree, selectors) | ACI design; TF-7 | PO 2026-12-15 Q13 (no endpoint reads now); ESG count only (TS §5.4a) |
| `uribv4Route`, `uribv4Nexthop`; OSPF / BGP runtime | TS A-RT1; TF-7 | TS Q10 (configuration-derived routes with caveat, revisit after T9) |
| routing-protocol policy subtrees of L3Out (`bgpPeerP`, `ospfIfP` and similar; names not verified in this pass) | Tufin OSPF/BGP support (TF-7) | not needed for static fabric attachment; such policies may carry authentication material, so they stay outside every `rsp-subtree-class` |
| `vnsRsIPSLAMonitoringPol`, backup redirect policy relation | T1 A-T1, A-MS1 | runtime tracking state is not read; backup relation name comes from M-A8 field-name presence first |
| `rsp-subtree-include=faults,health,stats,audit-logs,event-logs` | R-Q1 | TS §3.4 "never issued" |
| websocket subscriptions, `/api/mo/...` writes, any other `POST`/`PUT`/`DELETE` | R-Q1; TF-8 | TS §3.4 "never issued" |
| `aaa*` (other than A0a-A0c), `pki*` classes, `pkiWebTokenData` read for the timeout | T1 A-Q1 | security and credential configuration; the login answer already carries `refreshTimeoutSeconds` |
| `topSystem` / firmware reads for the APIC release | T1 A-V1 | release is reported by the team (TS Q11, M-A9) |

## 5. Contradictions and corrections (reported, not reconciled)

| # | Finding | Effect | Handling |
| --- | --- | --- | --- |
| CT-A1 | APIC-REST says `aaaLogout` "logs out the user and closes the session" and, in "Logging In", that it "returns a response but does not end a session" (R-L3). T1 A-Q1 quotes only the first | a logged-out token may stay valid until the timeout | A0b still issued; the token never leaves memory; no claim is built on logout ending the session |
| CT-A2 | TS §2.3 "no token refresh" with a 15-minute run ceiling, against a 600 s default timeout that is itself a fabric setting (the guide's example shows 300 s, R-L4) | a run may lose its session mid-read | AQ-3; whichever option, the run uses the `refreshTimeoutSeconds` the login answer carries, never an assumed 600 |
| CT-A3 | T1 M-A3 asks "which redirect relation name appears under `vnsLIfCtx`", but A12 names only the model class in `rsp-subtree-class`, so the legacy name could never appear | M-A3 as written cannot be answered | proposed T1 correction: M-A3 counts connectors without a model-named redirect relation under graphs that carry a `Redirect` node |
| CT-A4 | TS §3.1 A6 uses `rsp-subtree=children` with `l3extMember`; T1 A-I1 says `l3extIp` is contained by `l3extMember` as well as by `l3extRsPathL3OutAtt` | `children` would miss the per-side secondary addresses | A6 proposed here with `rsp-subtree=full` |
| CT-A5 | R-Q5 advises 3-5 client retries on timeout; TS §2.6 and the gate say no retry | none (stability first) | no retry kept |

The T1 draft and TS design are not edited by this document; the T1 freeze applies accepted corrections.

## 6. Order of approval

1. PO answers AQ-1 to AQ-6 (§7); the network team creates the account and installs nothing on the fabric for
   Overwatch.
2. Prerequisites outside this document: TS step T2 (topology-source registry, bank-CA trust manager, credential
   reference) is **not built** (`ui2/` has no `topology_source` class or migration on 2026-12-16), so the measurement
   needs T2 or a measurement-only job of the Nexus kind (`nexus_command_measurement`: rows held `MEASUREMENT_ONLY`,
   a server allow setting empty by default). That is a later build with its own gate-registry change and PO approval.
3. PO approves the session rows A0a, A0b (and A0c if AQ-3 = a) together with the 15 read literals as **one set for one
   run**, after reviewing the exact code and the §3 projection. Recommendation over one-at-a-time (the Nexus NQ-1
   form): each APIC run costs the team a login window and one fabric session, the rows are approved in principle as a
   table (Q13), and the stop rule in §3 ends the run at the first unexpected content.
4. One measurement run; record committed (§3).
5. T1 freeze with the measured answers; then T6 gate rows (migration + fixture) for the live read set, separately
   approved.

## 7. Questions for the PO

| # | Question | Recommendation |
| --- | --- | --- |
| AQ-1 | Which APIC fabric is measured first (2026-12-15 Q11: "the pair and fabric crossed by the most baseline flows")? | The fabric crossed by the most baseline flows, as Q11 says; if the baseline (P2) is not yet ready, the fabric whose firewalls carry PBR-inserted flows the bank's engineers already check by hand. One cluster, one endpoint |
| AQ-2 | A15 (`fvESg` count): approve as count only, and treat a count above 0 as "fabric `UNKNOWN` where ESGs apply" until a separate ESG proposal? | Yes. Count only; no ESG content read in this step. A count of 0 on a release that has the class closes the 5.4a ESG question for that fabric; a refused query on an older release stays `UNKNOWN` until the team reports the release |
| AQ-3 | Session past `refreshTimeoutSeconds` (T1 Q-2): (a) add A0c `GET /api/aaaRefresh.json`, refreshed when half of the login answer's `refreshTimeoutSeconds` has elapsed, keeping the 15-minute ceiling; or (b) no refresh, cap an APIC run at `refreshTimeoutSeconds` minus 60 s (9 minutes at the default) and fail longer runs `PARTIAL`? | **(a)**. Pros: a large fabric completes; the refresh reads and changes no fabric object; it follows the guide's own session model (R-L2); it survives a fabric timeout set below 600 s. Cons: one more literal and code path; the token changes on every refresh. (b) pros: no new literal, simplest. (b) cons: a fabric with many pages never completes (every run `PARTIAL`, the class order decides what is always missing), and a fabric timeout set at 300 s halves the budget. Asking the team to raise the timeout is a fabric-wide configuration change for Overwatch's convenience and is not recommended |
| AQ-4 | Multi-Pod / Multi-Site, the APIC release, and other facts the reads cannot see (T1 Q-5, M-A9): ask the team, or add reads? | Ask the team with the account request: APIC release per fabric; Multi-Pod in use (and whether location-aware PBR or `programLocalPodOnly` is used); Multi-Site / Nexus Dashboard Orchestrator managing any tenant (stretched BDs, `virtual` subnets); Remote Leaf; backup PBR policies; Layer 1/2 PBR. Record answers as `feature_confirmations`; until answered, affected paths stay `UNKNOWN` (2026-12-15 Q16). No topology, pod or site reads in this step |
| AQ-5 | Approve the T1 §4.4 additions as built into the literals here (A1 `pcEnfDir`, A2 `ctrl`, A6 `l3extIp` with `rsp-subtree=full`, A7 `pref`, A8 per-direction graph relations, A11 `isCopy`, A12 `l3Dest` and `vnsRsLIfCtxToInstP`, A13 the five policy flags and destination order)? | Yes, as part of the one measured set; each only widens the parse scope of a read already approved in principle, and none adds a class outside the configuration families of TS §3.1 |
| AQ-6 | `rsp-prop-include=config-only`: leave out (default `all`, parse-scope drop in memory) as proposed, or add to A2-A13? | Leave out (§1, §4). If the PO wants the smaller answers, add it after the measurement shows which needed properties survive it |

## 8. Measured 2026-12-23 and 2026-12-24 (value-free)

One APIC, PO-approved read-only requests, rows `apic_measure_*`. Only outcomes, class names and property names are recorded.
One controller of one fabric is one unit: nothing below is proven for another fabric or release. The measurement approval
is not an approval for a regular read set; every row in §2 stays `PROPOSED` for that purpose.

The supplied results carry no counts, value classes, sizes, timings, page counts or `refreshTimeoutSeconds`; each is
`UNKNOWN` here. An `OK` read row means, by the projection's own rules, that the secret-output guard did not trip and that
no class outside the literal appeared. A class the literal names but the answer does not carry is "not seen", never "does
not exist".

| Row | Outcome | Readable | Classes seen | Named in the literal, not seen | What it answers |
| --- | --- | --- | --- | --- | --- |
| A0a | `OK`, 200 | yes | session | - | TS section open item (1): the pinned channel and the login work against this unit |
| A0b | `OK`, 200 | yes | session | - | The logout request is accepted; CT-A1 (whether it ends the session) stays `UNKNOWN` |
| A0c | `UNKNOWN`, `NOT_DUE` | not sent | - | - | AQ-3 is not answered: the refresh was never issued, so its URL form stays MEDIUM |
| A1 | `OK`, 200 | yes | `fvCtx` | - | `pcEnfPref` and `pcEnfDir` exist (AQ-5) |
| A2 | `OK`, 200 | yes | `fvBD`, `fvRsCtx`, `fvSubnet` | - | `fvSubnet` `ctrl`, `virtual`, `scope` and `fvBD` `unicastRoute` exist (AQ-5) |
| A3 | `OK`, 200 | yes | `fvAEPg`, `fvRsBd`, `fvRsCons`, `fvRsProv`, `fvSubnet` | - | `pcEnfPref`, `prefGrMemb`, `isAttrBasedEPg`, `matchT` exist |
| A4 | `OK`, 200 | yes | `l3extOut`, `l3extRsEctx` | - | VRF relation `tDn` exists |
| A5 | `OK`, 200 | yes | `fvRsCons`, `fvRsProv`, `l3extInstP`, `l3extSubnet` | - | External subnets and contract relations exist |
| A6 | `OK`, 200 | yes | `l3extIp`, `l3extRsPathL3OutAtt` | `l3extMember` | `rsp-subtree=full` is accepted and `l3extIp` returns (CT-A4, AQ-5). Per-side vPC addresses are `UNKNOWN` |
| A7 | `OK`, 200 | yes | `ipNexthopP`, `ipRouteP` | - | `pref` on route and next hop exists (AQ-5) |
| A8 | `OK`, 200 | yes | `vzBrCP`, `vzRsSubjFiltAtt`, `vzRsSubjGraphAtt`, `vzSubj` | `vzInTerm`, `vzOutTerm`, `vzRsFiltAtt`, `vzRsInTermGraphAtt`, `vzRsOutTermGraphAtt` | M-A4 (per-direction shape) stays `UNKNOWN` |
| A9 | `OK`, 200 | yes | `vzEntry` | - | Protocol and port properties exist |
| A10 | `OK`, 200 | yes | `vzAny`, `vzRsAnyToCons`, `vzRsAnyToProv` | - | M-A1 for `vzAny`: this account on this fabric reads it |
| A11 | `OK`, 200 | yes | `vnsAbsGraph`, `vnsAbsNode` | - | `funcType`, `routingMode`, `isCopy` exist; their case and values (M-A2) are `UNKNOWN` |
| A12 | `OK`, 200 | yes | `vnsLDevCtx`, `vnsLIfCtx`, `vnsRsLDevCtxToLDev`, `vnsRsLIfCtxToBD`, `vnsRsLIfCtxToSvcRedirectPol` | `vnsRsLIfCtxToInstP` | M-A3: the model-named redirect relation is returned. Counts were not supplied. `l3Dest` exists |
| A13 | `OK`, 200 | yes | `vnsRedirectDest`, `vnsSvcRedirectPol` | - | M-A7: a property `weight` exists on the destination; its meaning is `UNKNOWN`. `AnycastEnabled`, `programLocalPodOnly`, `isL3OutPbr` exist |
| A14 | `OK`, 200 | yes | `vnsGraphInst`, `vnsNodeInst` | - | `configSt` exists; its values are `UNKNOWN` |
| A15 | no result supplied | - | - | - | AQ-2 and ESG presence stay `UNKNOWN`; open item (4) stands |

M-A1 is otherwise answered for A1-A14 (200 and a non-empty answer). M-A5, M-A6, the counts of M-A8, M-A9, AQ-1's
choice of fabric, AQ-4 and AQ-6 are not answered. The backup redirect relation (M-A8) was not requested. Open item (3):
`fvCtx` and other classes carry `ownerKey` and passed the guard, so the exact-name exemption holds on this unit.

Property names per class (names only):

- A1 `fvCtx`: annotation, bdEnforcedEnable, childAction, descr, dn, extMngdBy, ipDataPlaneLearning, knwMcastAct, lcOwn, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, pcEnfDir, pcEnfDirUpdated, pcEnfPref, pcTag, scope, seg, status, uid, userdom, vrfId, vrfIndex
- A2 `fvBD`: OptimizeWanBandwidth, annotation, arpFlood, bcastP, childAction, configIssues, descr, dn, enableRogueExceptMac, epClear, epMoveDetectMode, extMngdBy, hostBasedRouting, intersiteBumTrafficAllow, intersiteL2Stretch, ipLearning, ipv6McastAllow, lcOwn, limitIpLearnToSubnets, llAddr, mac, mcastARPDrop, mcastAllow, modTs, monPolDn, mtu, multiDstPktAct, name, nameAlias, ownerKey, ownerTag, pcTag, scope, seg, serviceBdRoutingDisable, status, type, uid, unicastRoute, unkMacUcastAct, unkMcastAct, userdom, v6unkMcastAct, vmac
- A2 `fvRsCtx`: annotation, childAction, extMngdBy, forceResolve, lcOwn, modTs, monPolDn, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnFvCtxName, uid, userdom
- A2 and A3 `fvSubnet`: annotation, childAction, configIssues, ctrl, debugMessage, descr, extMngdBy, ip, ipDPLearning, lcOwn, modTs, monPolDn, name, nameAlias, preferred, rn, scope, status, uid, userdom, virtual
- A3 `fvAEPg`: annotation, childAction, configIssues, configSt, descr, dn, exceptionTag, extMngdBy, floodOnEncap, fwdCtrl, hasMcastSource, isAttrBasedEPg, isSharedSrvMsiteEPg, lcOwn, matchT, modTs, monPolDn, name, nameAlias, pcEnfPref, pcTag, pcTagAllocSrc, prefGrMemb, prio, scope, shutdown, status, triggerSt, txId, uid, userdom
- A3 `fvRsBd`: annotation, childAction, extMngdBy, forceResolve, lcOwn, modTs, monPolDn, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnFvBDName, uid, userdom
- A3 and A5 `fvRsCons`: accessPrivilege, annotation, childAction, ctrctUpd, deplInfo, extMngdBy, forceResolve, intent, lcOwn, modTs, monPolDn, prio, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnVzBrCPName, triggerSt, uid, updateCollection, userdom
- A3 and A5 `fvRsProv`: accessPrivilege, annotation, childAction, ctrctUpd, extMngdBy, forceResolve, intent, lcOwn, matchT, modTs, monPolDn, prio, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnVzBrCPName, triggerSt, uid, updateCollection, userdom
- A4 `l3extOut`: annotation, childAction, descr, dn, enforceRtctrl, extMngdBy, lcOwn, modTs, monPolDn, mplsEnabled, name, nameAlias, ownerKey, ownerTag, policyAtBLOnly, status, targetDscp, uid, userdom, vxlanEnabled
- A4 `l3extRsEctx`: annotation, childAction, extMngdBy, forceResolve, lcOwn, modTs, monPolDn, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnFvCtxName, uid, userdom
- A5 `l3extInstP`: annotation, childAction, configIssues, configSt, descr, dn, exceptionTag, extMngdBy, floodOnEncap, isSharedSrvMsiteEPg, lcOwn, matchT, mcast, modTs, monPolDn, name, nameAlias, pcEnfPref, pcTag, pcTagAllocSrc, prefGrMemb, prio, scope, status, targetDscp, triggerSt, txId, uid, userdom
- A5 `l3extSubnet`: aggregate, annotation, childAction, configIssues, debugMessage, descr, extMngdBy, ip, lcOwn, modTs, monPolDn, name, nameAlias, rn, scope, status, uid, userdom
- A6 `l3extRsPathL3OutAtt`: addr, annotation, autostate, childAction, configIssues, descr, dn, encap, encapScope, extMngdBy, forceResolve, ifInstT, ipv6Dad, isMultiPodDirect, lcOwn, llAddr, mac, modTs, mode, monPolDn, mtu, rType, state, stateQual, status, tCl, tDn, tType, targetDscp, uid, userdom
- A6 `l3extIp`: addr, annotation, childAction, descr, extMngdBy, ipv6Dad, lcOwn, modTs, monPolDn, name, nameAlias, rn, status, uid, userdom
- A7 `ipRouteP`: aggregate, annotation, childAction, descr, dn, extMngdBy, fromPfxLen, ip, lcOwn, modTs, monPolDn, name, nameAlias, pref, rtCtrl, status, toPfxLen, type, uid, userdom
- A7 `ipNexthopP`: annotation, childAction, descr, extMngdBy, lcOwn, modTs, monPolDn, name, nameAlias, nhAddr, pref, rn, status, type, uid, userdom
- A8 `vzBrCP`: accessPrivilege, annotation, childAction, configIssues, descr, dn, extMngdBy, intent, lcOwn, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, prio, reevaluateAll, scope, status, targetDscp, uid, userdom
- A8 `vzSubj`: accessPrivilege, annotation, childAction, configIssues, consMatchT, descr, extMngdBy, lcOwn, modTs, monPolDn, name, nameAlias, prio, provMatchT, revFltPorts, rn, status, targetDscp, uid, userdom
- A8 `vzRsSubjFiltAtt`: accessPrivilege, action, annotation, childAction, directives, extMngdBy, forceResolve, lcOwn, modTs, monPolDn, priorityOverride, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnVzFilterName, uid, userdom
- A8 `vzRsSubjGraphAtt`: accessPrivilege, annotation, childAction, directives, extMngdBy, forceResolve, lcOwn, modTs, monPolDn, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnVnsAbsGraphName, uid, userdom
- A9 `vzEntry`: accessPrivilege, annotation, applyToFrag, arpOpc, childAction, dFromPort, dToPort, descr, dn, etherT, extMngdBy, icmpv4T, icmpv6T, lcOwn, matchDscp, modTs, monPolDn, name, nameAlias, prot, sFromPort, sToPort, stateful, status, tcpRules, uid, userdom
- A10 `vzAny`: annotation, childAction, configSt, descr, dn, extMngdBy, lcOwn, matchT, modTs, monPolDn, name, nameAlias, pcTag, prefGrMemb, status, txId, uid, useAnyDef, userdom
- A10 `vzRsAnyToCons`: annotation, childAction, deplInfo, extMngdBy, forceResolve, intent, lcOwn, modTs, monPolDn, prio, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnVzBrCPName, uid, updateCollection, userdom
- A10 `vzRsAnyToProv`: annotation, childAction, extMngdBy, forceResolve, intent, lcOwn, matchT, modTs, monPolDn, prio, rType, rn, state, stateQual, status, tCl, tContextDn, tDn, tRn, tType, tnVzBrCPName, uid, updateCollection, userdom
- A11 `vnsAbsGraph`: annotation, childAction, configInfo, configIssues, configSt, descr, dn, extMngdBy, filterBetweenNodes, lcOwn, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, status, svcRuleType, type, uiTemplateType, uid, userdom
- A11 `vnsAbsNode`: annotation, childAction, configIssues, configSt, descr, extMngdBy, funcTemplateType, funcType, isCopy, lcOwn, managed, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, rn, routingMode, sequenceNumber, shareEncap, status, uid, unkMacUcastAct, userdom
- A12 `vnsLDevCtx`: annotation, childAction, context, ctrctNameOrLbl, descr, dn, extMngdBy, graphNameOrLbl, lcOwn, modTs, monPolDn, name, nameAlias, nodeNameOrLbl, status, uid, userdom
- A12 `vnsLIfCtx`: acl, annotation, childAction, configIssues, configSt, connNameOrLbl, ctxDn, descr, extMngdBy, l3Dest, lcOwn, modTs, monPolDn, name, nameAlias, permitHandoff, permitLog, prefGrMemb, rn, ruleType, status, uid, userdom
- A12 `vnsRsLDevCtxToLDev`, `vnsRsLIfCtxToBD`, `vnsRsLIfCtxToSvcRedirectPol`: annotation, childAction, extMngdBy, forceResolve, lcOwn, modTs, monPolDn, rType, rn, state, stateQual, status, tCl, tDn, tType, uid, userdom
- A13 `vnsSvcRedirectPol`: AnycastEnabled, annotation, childAction, descr, destType, dn, extMngdBy, hashingAlgorithm, isL3OutPbr, lcOwn, maxThresholdPercent, minThresholdPercent, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, pcTag, programLocalPodOnly, resilientHashEnabled, sortByName, srcMacRewriteEnabled, status, thresholdDownAction, thresholdEnable, uid, userdom
- A13 `vnsRedirectDest`: annotation, childAction, ctxSeg, descr, destName, extMngdBy, ip, ip2, lcOwn, mac, modTs, monPolDn, name, nameAlias, podId, rn, status, uid, userdom, weight
- A14 `vnsGraphInst`: absGraphAnnotation, childAction, configInfo, configIssues, configSt, ctrctDn, descr, dn, graphDn, isCloudRedirect, lcOwn, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, reqEPgClassIds, reqEPgVlans, reqExtInEncs, reqExtOutEncs, reqFabInEncs, reqRevFabInEncs, scopeDn, status, type, usedEPgClassIds, usedEPgVlans, usedExtInEncs, usedExtOutEncs, usedFabInEncs, usedRevFabInEncs
- A14 `vnsNodeInst`: childAction, configIssues, configSt, ctxName, descr, encap, funcTemplateType, funcType, isCopy, lcOwn, ldevInst, managed, modTs, monPolDn, name, nameAlias, ownerKey, ownerTag, rn, routingMode, sequenceNumber, shareEncap, status, unkMacUcastAct

## Cross-references

- `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) §2.3, §2.6, §3.0, §3.1, §3.4, §5.4a, §6.
- `TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` (DRAFT -- DO NOT FREEZE) §3, §4.4, §5.3, §6, §7 Q-2, Q-5.
- `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED); `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED).
- `ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md` (DRAFT) R0-R13, §6.7 — context only.
- `NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md` — the shape and approval path this document follows.
- `docs/AI_DEVELOPMENT_PROTOCOL.md` — the gate's ten items.
