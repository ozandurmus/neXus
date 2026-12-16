# Tufin SecureTrack oracle — exact-request gate (path analysis stage P1)

## Status

**DRAFT -- DO NOT FREEZE.** Written 2026-12-16. Movement: `DOCS` (document only). Every row below is **PROPOSED --
awaiting PO approval after measurement**. This document authorizes no request to Tufin, no code, no migration, no
gate-registry row and no credential. It is not a network-device command gate entry (Tufin is not a managed device);
it applies the same discipline to REST requests, as `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` C-5 and
`PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` Q4 require ("each exact request approved by the PO after
measurement").

Constrained by: `TUFIN_ORACLE_SECURITY_REVIEW_DRAFT_2026_12_16.md` (credential boundary, TLS, data classes, read-only
layers, failure modes). Plan sections used: §3.2 (fields the comparison needs), §3.3 (correlation), §3.4 (levels),
§3.6 (evidence age), §3.7 (storage). Masking: synthetic values only (`FW-TANGO-04`, `192.0.2.10`, `198.51.100.20`);
no real host, address, account, device or rule name appears here.

## 1. What is known about the API, and what is not

- **Customer SecureTrack version: UNKNOWN** until measured (R0) or stated by the customer's Tufin administrator.
- **Official reference: NOT READ.** Tufin's "Introduction to REST API" knowledge-centre document (seen only as a
  search result on 2026-12-16, not read in full) places SecureTrack resources under `https://<host>/securetrack/api/`
  and the version-specific reference at `https://<host>/securetrack/apidoc/` on each server, with online copies in the
  Tufin Knowledge Center. The reference for the customer's version has not been read; no claim below rests on it.
- Candidate path templates below come from third-party mirrors (an OpenAPI mirror listing `GET /topology/path` with
  `traffic_allowed` / `is_fully_routed` response fields) and from the resource kinds the 2026-12-15 out-of-product S2
  script read. They are **candidates**, not facts (AGENTS.md vendor semantics law: no gap is filled from general
  model or product knowledge). Each template, parameter and field is fixed only by the official reference for the
  measured version plus the measurement run.
- Real-environment observations available today (`POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md`, counts only):
  Check Point rules from Tufin joined Overwatch rules by rule UID (63,154 of 68,749 matched, representation-only
  normalization: case-insensitive hex, braces stripped); Tufin exposes **no PAN-OS rule uuid** (S2 joined Palo Alto
  rules by exact rule name, duplicates excluded as `AMBIGUOUS`). The S2 result does not record field names.

### 1.1 Field grades

| Grade | Meaning |
| --- | --- |
| HIGH | Stated in the official SecureTrack REST API reference **for the customer's measured version**, and present with the stated shape in the P1 measurement. |
| MEDIUM | Exactly one of the two: official reference read but not yet measured, **or** real-environment corroboration (S2 or the measurement) without the official reference for that version. |
| UNKNOWN | Neither. The default for every field today. A level whose field is UNKNOWN at run time is `NOT_EVALUABLE`. |

No field can be HIGH while the version is UNKNOWN.

## 2. Common properties of every row

| Property | Value (proposed) |
| --- | --- |
| Method | GET only (security review §7, `TUFIN-1`); a row whose official form is not GET is not admitted without PO question G-2 |
| Transport | HTTPS, TLS 1.2+, bank-CA trust PEM, host-name verification, `/32` egress (security review §3.3, §4) |
| Authentication | the dedicated read-only account; scheme UNKNOWN (form fixed by the reference; the secret is built into the request in memory only) |
| Headers | `Accept: application/json`; no other client-supplied header except authentication |
| Parameters | only those named in the row; typed and URL-encoded by the builder; none from the browser |
| Concurrency | one run in the product, one request in flight |
| Response handling | JSON only; size cap per row; streaming parse to the row's projection; body discarded; comments and free text never parsed |
| Logging | request id, status class, duration, byte count, item count, masked flow reference; never the query string, a header or a body |
| Failure classes | security review §8 |

## 3. Proposed requests

Columns: **Path** is a candidate template (form UNKNOWN until the reference for the measured version is read).
Timeouts are connect / read. Retry counts are additional attempts, only on connect failure, read timeout or 5xx other
than 503; never on 401, 403, 404, 429 or 503.

### R0 — Server version

| Field | Value |
| --- | --- |
| Method / path | GET, form **UNKNOWN** (a version or product-information resource of the reference) |
| Parameters | none |
| Purpose | Detect the SecureTrack version at the start of every run; compare it locally with the version the approved rows were measured against; refuse the run `VERSION_UNMEASURED` on a difference |
| Fields used (grade) | version token (UNKNOWN) |
| Frequency | once per run (P1 measurement once; P2 once; standing checkpoint weekly and per engine release, Q10) |
| Timeout / retry | 10 s / 15 s; 1 retry |
| Page size | n/a |
| Output projection kept | `MATCH` / `MISMATCH` of the version against the approved measured version; the version string itself only in the measurement record (CLASS 1) |
| Secret-output risk | none expected |
| Status | **PROPOSED -- awaiting PO approval after measurement** |

### R1 — Device list

| Field | Value |
| --- | --- |
| Method / path | GET, candidate `/securetrack/api/devices` (UNKNOWN) |
| Parameters | pagination (candidate `start`, `count`; UNKNOWN); no name or address filter |
| Purpose | Device correlation (Q6, plan §3.3): the set of Tufin device references and, per device, any proven identifier both tools expose, compared locally with Overwatch's stored value |
| Fields used (grade) | Tufin device reference (UNKNOWN); vendor / device class (UNKNOWN); proven identifier for correlation — e.g. management-plane object UID or vendor serial, exact opaque string (UNKNOWN whether exposed at all); management / domain parent reference (UNKNOWN). Device name and management address arrive but are **not used** (identity law: presentation identity is no join key) |
| Frequency | once per correlation refresh: P1 once; then only when the PO or a `security_admin` requests a refresh, at most once per run |
| Timeout / retry | 10 s / 30 s per page; 1 retry per page |
| Page size | 100 (proposed; maximum UNKNOWN) |
| Output projection kept | per Overwatch device: correlation outcome `MATCH` / `MISMATCH` / `AMBIGUOUS` / `MISSING` and the Tufin device reference as an opaque string (correlation table, never shown to aiview); counts by vendor class; field-name enumeration in the measurement record |
| Secret-output risk | low; device names, management addresses, models, OS versions (CLASS 2) arrive and are discarded |
| Status | **PROPOSED -- awaiting PO approval after measurement** |

### R2 — Device interfaces

| Field | Value |
| --- | --- |
| Method / path | GET, candidate per-device interface or topology-interface resource (form **UNKNOWN**) |
| Parameters | Tufin device reference (opaque, taken from the correlation table only) |
| Purpose | (a) correlation by interface address set where no shared identifier exists (plan §3.3); (b) mapping Tufin interface references on a path answer to Overwatch interfaces for L2 hop placement |
| Fields used (grade) | interface reference (UNKNOWN); interface address / prefix (UNKNOWN); zone or security-zone binding (UNKNOWN) |
| Frequency | once per correlated or candidate device per correlation refresh |
| Timeout / retry | 10 s / 30 s; 1 retry |
| Page size | 100 if paged (UNKNOWN) |
| Output projection kept | address-set relationship `MATCH` / `MISMATCH` / `AMBIGUOUS` per device pair; in-run interface map (transient, discarded at run end) |
| Secret-output risk | low; real interface addresses and names (CLASS 2) |
| Status | **PROPOSED -- awaiting PO approval after measurement**; dropped if R1 gives a proven identifier for every sampled device |

### R3 — Path / policy analysis query (the request the plan needs)

| Field | Value |
| --- | --- |
| Method / path | GET, candidate `/securetrack/api/topology/path` (third-party mirror only; form **UNKNOWN** until measured — including whether it is a GET, how the service is expressed, and whether an "include incomplete path" switch exists). The path-image resource is **excluded** |
| Parameters | source IPv4 host, destination IPv4 host, service (TCP or UDP and one destination port; syntax UNKNOWN), taken only from the PO-approved sample (Q7); synthetic example `192.0.2.10` → `198.51.100.20`, TCP 443 |
| Purpose | Tufin's second opinion for comparison levels L1-L5 (plan §3.4); never an input to Trace (Q5) |
| Fields used (grade) | overall verdict, candidate `traffic_allowed` (UNKNOWN, mirror only); completeness marker, candidate `is_fully_routed` and any "incomplete / unrouted" element (UNKNOWN); ordered devices crossed as Tufin device references (UNKNOWN); per device ingress / egress interface or zone (UNKNOWN); per device matching rule reference and action (UNKNOWN); per device NAT before / after (UNKNOWN); per device policy revision used (UNKNOWN). Any one missing makes its level `NOT_EVALUABLE` (plan §3.2) |
| Frequency | one request per sampled flow per run; at most the sample size (200 at P2); P1 measurement: 3-5 flows chosen by the PO from the sample; standing checkpoint weekly and per engine release |
| Timeout / retry | 10 s / 120 s (proposed; set from measured durations); 1 retry; spacing 2 s between path queries |
| Page size | n/a |
| Output projection kept | per flow and level: `MATCH` / `MISMATCH` / `NOT_EVALUABLE` with reason; Tufin verdict class (`ALLOWED` / `DENIED` / `UNDECIDED`) as an enum for the decidability counts; correlated Overwatch device ids per hop. No device name, rule name, rule text, address, interface name or NAT value |
| Secret-output risk | medium: rule names, object names, addresses, interfaces and NAT translations (CLASS 2) arrive; rule comments may carry anything (treated as possibly CLASS 3) and are never parsed |
| Status | **PROPOSED -- awaiting PO approval after measurement** |

### R4 — Per-device matching-rule query (conditional)

| Field | Value |
| --- | --- |
| Method / path | GET, a per-device policy-analysis / matching-rules resource (form **UNKNOWN**) |
| Parameters | Tufin device reference (from the correlation table), source, destination, service (as R3) |
| Purpose | L3 deciding-rule comparison only where R3 does not carry a rule reference, or for an Overwatch hop absent from Tufin's path (to separate an L1 from an L3 difference) |
| Fields used (grade) | matching rule reference (UNKNOWN); action (UNKNOWN); first-match marker (UNKNOWN) |
| Frequency | at most one per firewall hop per flow; only when the condition above holds |
| Timeout / retry | 10 s / 60 s; 1 retry |
| Page size | n/a, or 100 (UNKNOWN) |
| Output projection kept | L3 outcome per hop |
| Secret-output risk | medium, as R3 |
| Status | **PROPOSED -- awaiting PO approval after measurement**; dropped if the measurement shows R3 carries rule references and actions |

### R5 — Per-device rules (rule-reference resolution)

| Field | Value |
| --- | --- |
| Method / path | GET, candidate `/securetrack/api/devices/{id}/rules` (resource kind read by the S2 script; form UNKNOWN) |
| Parameters | Tufin device reference; pagination (UNKNOWN) |
| Purpose | Resolve the Tufin rule reference on a path answer to the vendor rule UID, so L3 compares vendor identity, never Tufin's internal numbering |
| Fields used (grade) | Tufin rule reference (UNKNOWN); Check Point rule UID (**MEDIUM**: corroborated by the S2 join, official reference not read); Palo Alto rule uuid (**MEDIUM: absent** per S2); Palo Alto rule name (UNKNOWN as an identity — see G-3); action (UNKNOWN) |
| Frequency | only for devices on at least one path answer in the run; once per device per run |
| Timeout / retry | 10 s / 60 s per page; 1 retry per page |
| Page size | 100 (proposed; maximum UNKNOWN) |
| Output projection kept | transient in-run map Tufin rule reference → vendor rule UID (discarded at run end); per hop L3 outcome; counts of rules read |
| Secret-output risk | medium-high: full rule text, object names, addresses and comments (CLASS 2, comments possibly CLASS 3) for whole rule bases arrive; only the two reference fields and the action are parsed. A field-selection or single-rule lookup that avoids whole rule bases is preferred if the reference offers one (G-5) |
| Status | **PROPOSED -- awaiting PO approval after measurement** |

### R6 — Device revisions (evidence age)

| Field | Value |
| --- | --- |
| Method / path | GET, candidate `/securetrack/api/devices/{id}/revisions` (resource kind read by the S2 script; form UNKNOWN) |
| Parameters | Tufin device reference; pagination or "latest only" selector (UNKNOWN) |
| Purpose | Evidence-age alignment (plan §3.6 rung 4): whether Tufin's policy revision on a hop is newer than Overwatch's snapshot for that device |
| Fields used (grade) | revision time (UNKNOWN; time zone semantics UNKNOWN); latest / active marker (UNKNOWN) |
| Frequency | once per correlated device on a path per run |
| Timeout / retry | 10 s / 30 s; 1 retry |
| Page size | 1-10 (latest only if supported) |
| Output projection kept | per hop `EVIDENCE_SKEW` true / false / `NOT_EVALUABLE`; never the revision id or time |
| Secret-output risk | low; revision ids, times and possibly an administrator name (CLASS 2) arrive and are discarded |
| Status | **PROPOSED -- awaiting PO approval after measurement** |

### Not proposed

| Resource | Why not |
| --- | --- |
| Cleanup C01 (fully shadowed), rule last usage | read by the S2 script for Policy Insights; not needed for path parity. A standing Policy Insights cross-check would need its own rows and approval |
| Path image | an image of the customer's topology; nothing to compare; CLASS 2 picture |
| SecureChange, tickets, any POST / PUT / PATCH / DELETE | out of scope; read-only boundary (security review §2, §7) |
| Bulk object / network-object / zone dumps | not needed by any level; whole-estate CLASS 2 data |

## 4. Approval procedure per row

Two approvals per row, following the 2026-09-26 ad hoc parser-diagnostics amendment (AGENTS.md):

1. **Measurement approval (M).** The PO reviews the exact code, the exact request (row + parameters), the target
   scope (which devices / which 3-5 sample flows) and the sanitized projection, then approves that one measurement.
   The measurement keeps only: HTTP status class, duration, response bytes, item counts, the field-name enumeration
   (names and JSON types, no values) and presence booleans of the row's fields. It is recorded in a measurement record
   (`docs/design/TUFIN_ORACLE_MEASUREMENT_RECORD_<date>.md`, counts and names only). Approval of one row's
   measurement does not approve the next.
2. **Product approval (P).** With the official reference for the measured version read and the measurement record
   committed, each field is graded (§1.1), the row's form is written exactly (path, parameters, page size, timeouts),
   and the PO approves the row for product use. The row's status becomes `APPROVED`, and `TUFIN-2` pins the code's
   request set to exactly the approved rows. A version change (R0 `MISMATCH`) returns every row to measurement.

Order proposed: R0 → R1 → R2 (if needed) → R6 → R3 → R5 → R4 (if needed).

## 5. Questions for the PO

| # | Question | Recommendation |
| --- | --- | --- |
| G-1 | Get the customer's SecureTrack version and the official reference for it from the Tufin administrator (an export of the server's API reference, or the matching Knowledge Center page) before any product request | Yes; R0 then only re-checks the version at run start |
| G-2 | If the official reference offers the path query (R3) or the matching-rules query (R4) only as a non-GET read query, may it be admitted | Not by default. Only if the reference states it is a read-only query, with its own row, its own measurement and approval, and a named, single exception in `TUFIN-1` |
| G-3 | Palo Alto L3 correlation: Tufin exposes no PAN-OS rule uuid (S2). Join by exact rule name within one rulebase, duplicates `AMBIGUOUS`, compared locally, never stored (the S2 method) | Yes, but only after the PAN-OS rule-name uniqueness semantic is cited from official Palo Alto documentation in R5; until then Palo Alto L3 is `NOT_EVALUABLE` |
| G-4 | Where approved rows live: this document plus a closed request enum pinned by `TUFIN-2`, not the device `gate_registry` / capability gate files | Yes; Tufin is not a device, and the capability gate files stay device-command authority |
| G-5 | R5 reads whole rule bases to resolve a few references. Prefer a single-rule or field-selected lookup if the reference offers one | Yes; R5 in whole-rulebase form only if no narrower form exists, and only for devices on a path in the run |
| G-6 | Run the measurements through the product's own oracle reader in measurement mode, in the dedicated pod with the dedicated account, rather than through an out-of-product script | Yes: the credential never leaves the product boundary and the measured client is the one later approved |
| G-7 | Accept the proposed starting values (page size 100, timeouts as listed, one retry, 2 s path-query spacing, 3-5 measurement flows) | Yes, as starting values; replaced by measured values at product approval |
| G-8 | Keep R2 and R4 conditional (dropped if R1 / R3 carry what the levels need) | Yes |
