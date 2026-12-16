# Tufin SecureTrack oracle — security review of the new credential boundary (path analysis stage P1)

## Status

**DRAFT -- DO NOT FREEZE.** Written 2026-12-16. Movement: `DOCS` (document only). It authorizes no code, migration,
deploy file, NetworkPolicy, gate row, credential, account or request to Tufin. Nothing here may be built until the
Product Owner answers §12 and a later revision says `FROZEN`. Written without contacting Tufin, HOST-A or any device.

Authority it works under:

- `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED): Q4 (dedicated read-only SecureTrack
  account, bank-CA TLS, each exact request approved by the PO after measurement, aiview may start masked comparison
  runs), Q5 (Tufin output never feeds Trace), Q6 (device correlation), Q9 (outcomes table).
- `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` (DRAFT, plan) §3.2-§3.8 and stage P1 — guidance, not authority.
- AGENTS.md: diagnostic-path law, raw-evidence law, identity law, sensitive identity reporting law, UNKNOWN /
  fail-closed law, vendor semantics law; `PRIVACY_AND_DATA_HANDLING.md` (CLASS 0-3).
- The credential store is governed by `PO_DECISION_RECORD_2026_09_14_DEVICE_ADD_ENTRY_PEER_FOLLOW_AND_CREDENTIAL_STORE.md` CS-1..CS-5
  (the `CredentialStoreCipher` class: AES-256-GCM encryption with its key supplied as a mounted file).
- Precedents reused, not restated: `V188__path_analysis_validation.sql` (transient plan, outcome-only rows, IPv4
  literals rejected by CHECK), `deploy/ui2/59-advisory-fetch-cronjob.yaml` (one-destination egress, hand-made policy for
  the deployment-specific address), `LDAP_SERVICE_BIND_DESIGN_2026_11_11.md` (trust PEM, write-only secret, TLS failure
  classes).

Companion: `TUFIN_ORACLE_REQUEST_GATE_DRAFT_2026_12_16.md` (the exact-request rows this review constrains).

Masking: synthetic values only (`FW-TANGO-04`, `CLS-ROMEO-01`, `192.0.2.0/24`, `198.51.100.0/24`, the SecureTrack
server is written `st.example.invalid` / `192.0.2.50`). No real hostname, address, account name, rule name or
credential appears here.

## 1. What is new and why it needs a review

Overwatch has never read a customer system that is not a managed network device. Tufin SecureTrack is a
customer-owned policy-management server that holds the **whole estate's** firewall rule bases, objects, topology and
revision history. A read-only account on it is therefore a high-value credential even though it cannot change
anything: whoever holds it can read the policy of every device Tufin monitors (§10 R-1).

AGENTS.md diagnostic-path law: "a genuinely separate path requires its own security/command review". No existing
controlled application path reaches Tufin, so this is that review. The network-device command gate does not name a
REST server; the companion gate document applies the same discipline per request (plan C-5).

Out-of-product precedent (context, counts only): on 2026-12-15 an orchestrator-side, out-of-product script read five
SecureTrack REST resources read-only for the Policy Insights S2 cross-check (device list, per-device rules, cleanup
C01, rule last usage, device revisions); the path-analysis API was not called
(`POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md`). That script is not a product path and this review does not
legitimize it as one; §11 item 6 asks for its retirement once the dedicated account exists.

## 2. Scope

In scope: one product workload reading SecureTrack over HTTPS with one dedicated read-only account, for (a) device
correlation (Q6), (b) comparison runs of sampled flows (plan §3.4), (c) evidence-age alignment (revision times).

Out of scope, and refused by design: any write to Tufin; SecureChange (change workflow) and any ticket API; path
images; Tufin as an input to Trace or to any Overwatch verdict (Q5); browsing Tufin data on a screen; storing Tufin
responses; the Estate view (stopped, PO 2026-11-23); any change to how Overwatch reaches devices.

## 3. Credential boundary

### 3.1 Where the credential lives

| Item | Decision proposed | Never |
| --- | --- | --- |
| Account | One dedicated SecureTrack account, created by the customer's Tufin administrator at the PO's request, read-only role, API access only where Tufin allows it, no SecureChange access, scoped to the devices / domains the sample needs if Tufin supports scoping (UNKNOWN, §12 Q-S3) | a personal account, a shared team account, the account the S2 script used, an administrator account |
| Secret storage | The existing credential store (CS-1): a `credentials` row of kind API password, encrypted at rest with `CredentialStoreCipher` under the credential-store key; written once by a `security_admin`, never returned by any API, screen, CLI, log, audit row or exception (CS-2) | an environment variable, a ConfigMap, a new Kubernetes Secret holding the password, a file in the image, a repository file, a CLI argument, a URL (no `user:pass@host`), a browser payload |
| Purpose binding | The row carries a purpose that only the oracle reader may resolve (new purpose value, e.g. `TUFIN_ORACLE`, name proposed); the reader refuses any other row, and no device job may resolve a `TUFIN_ORACLE` row (architecture test, §7) | the Tufin credential backing a device, or a device credential reaching Tufin |
| Resolution | Decrypted in memory in the oracle workload at request time only (CS-3 spirit), held for the run, never written back, never put in a thread name, MDC or metric label | caching the clear secret across runs |
| Connection settings | Base host name, port, trust PEM and credential reference held as settings rows edited by a `security_admin` (LDAP settings pattern), every change audited; host name and trust material are CLASS 2 configuration, not secrets | a host typed by an operator per run, or a host coming from the browser |
| Rotation | Replace-only (CS-2); a rotation is a `security_admin` action, audited; the next run uses the new secret; failures after rotation are `AUTH_FAILED`, never retried in a loop | rotation by editing a manifest |

### 3.2 Which pod may use it

The pods that mount the credential-store key today are service, worker, backup and policy. None is suitable as is:
the policy pod's NetworkPolicy already allows TCP 443 to `0.0.0.0/0` (`deploy/ui2/57-policy-deployment.yaml`), and
Kubernetes NetworkPolicies add up, so "egress to one host only" cannot be expressed for code running there.

Proposed: a **dedicated oracle-reader workload** (component name proposed: `tufin-oracle`), modelled on
`ui2-advisory-fetch`:

- its own ServiceAccount with `automountServiceAccountToken: false`;
- the credential-store key mounted read-only as a `_FILE` secret (needed to decrypt the one row);
- a database role that can read only the oracle connection settings, the purpose-bound credential row (through a
  filtered view, design detail for the implementation build), the PO's flow sample and the device-correlation table,
  and write only the oracle outcome tables (Q9) and its own job rows;
- no SSH, no route to any managed device, no internet, no proxy;
- one comparison run at a time (concurrency `Forbid` / single claim).

Residual: the credential-store key is one key for the whole store (CS-1), so a compromised oracle pod could decrypt
any row it can read; the filtered view and the absence of any device egress are the mitigation (§10 R-2, §11 item 2).
A per-purpose key is an option (§12 Q-S2).

### 3.3 Egress to one host only

Default-deny NetworkPolicy for the oracle pod; allowed egress:

1. DNS (kube-dns, 53 UDP/TCP) — only if the host name is resolved in-cluster; see below;
2. the database pod, TCP 5432 (or the service's internal port if the implementation goes through the service);
3. the SecureTrack server, one `ipBlock` `/32` (synthetic `192.0.2.50/32`), TCP 443 only.

Item 3 is a hand-made policy on the host (the address is deployment configuration, never committed), exactly as
`ui2-advisory-fetch-proxy` is. Without it the reader reaches nothing and the run ends `COLLECTION_FAILED
(EGRESS_BLOCKED)`, which is the safe default. No ingress (`ingress: []`) except what the job engine needs, if any.

The TLS check is made against the configured host name (§4), so the connection is pinned by both the `/32` policy
and the certificate name. If SecureTrack sits behind a load-balanced address or moves, the run fails closed and an
administrator changes the hand-made policy; it never widens to a range.

## 4. TLS

- HTTPS only, TLS 1.2 or later; the connection fails closed on any trust or name error.
- Trust: the bank CA chain supplied as a trust PEM in the connection settings (1..10 `CERTIFICATE` blocks, parsed as
  X.509 and inside the validity window at save time — LDAP `trust_pem` rules). The JDK default trust store is not
  used for this connection, so a public CA cannot vouch for the SecureTrack host.
- Host-name verification on (certificate SAN against the configured host name); connecting by IP requires the
  certificate to carry that IP as a SAN, otherwise the host name is used.
- **No verification bypass.** `PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md` covers Palo Alto only
  and does not extend to Tufin (AGENTS.md Palo Alto section: "This general rule stands for any future vendor or
  environment that does not carry that same decision"). There is no `TRUST_ANY` mode, no environment switch and no
  per-run override; an architecture test refuses a trust-all `TrustManager` or a permissive `HostnameVerifier` in the
  oracle package (§7).
- Failure classes (reported, never retried into success): `TLS_TRUST_FAILED`, `TLS_NAME_MISMATCH`,
  `TLS_HANDSHAKE_FAILED`.

## 5. Data that comes back, and what is kept

### 5.1 Classification of Tufin responses

| Data in a response | CLASS (`PRIVACY_AND_DATA_HANDLING.md`) | Handling |
| --- | --- | --- |
| Device names / host names, management addresses, device models and OS versions | CLASS 2 (real hostnames, management IPs, topology) | parsed in memory; names never used as a join key (identity law); never stored, logged or shown |
| Tufin-internal device and rule references (numeric / opaque ids) | CLASS 2 (topology identity in a customer system) | stored only in the correlation table and transient run state as opaque strings; never shown to aiview; never cast or normalized |
| Vendor rule UIDs | CLASS 2 | compared locally as exact opaque strings (S2 used a representation-only normalization for Check Point UIDs; any such rule is stated in the gate row); the relationship is stored, not the value |
| Rule text: sources, destinations, services, actions, comments, rule names, object names, group members | CLASS 2 (management object names, real routes / addresses); comments are free text and may contain anything, so they are treated as possibly CLASS 3 | parsed only for the fields a gate row names; comments never parsed; never stored |
| Addresses, interfaces, zones, routes and NAT translations on a path answer | CLASS 2 | compared locally with Overwatch's own answer; outcome stored; values discarded |
| Revision ids and times | CLASS 2 (ids) / CLASS 1 (an age) | the age relative to the Overwatch snapshot is kept as an evidence-age class (`EVIDENCE_SKEW` or not) |
| Response field names, counts, HTTP status classes, durations | CLASS 1 | kept in the measurement record and the run ledger |
| The account's secret | CLASS 3 | never leaves the credential store except in memory for the request header |

### 5.2 Only derived outcomes and counts are stored

Raw-evidence law: response in memory → minimum parse → outcome codes, counts, opaque references → response discarded.

- **Stored**: per run — run id, actor, start / end, request counts by request id and status class, durations; per
  flow — the flow's sample reference, per-level outcome `MATCH` / `MISMATCH` / `NOT_EVALUABLE` with a reason code
  (plan §3.4), decidability classes (`OVERWATCH_UNDECIDED`, `TUFIN_UNDECIDED`), the correlated Overwatch device ids;
  per device — the correlation outcome (`MATCH` / `MISMATCH` / `AMBIGUOUS` / `MISSING`) and confirmation by a
  `security_admin` (Q6).
- **Never stored**: any response body or fragment, path image, rule text, object name, device name, Tufin's verdict
  text, address, port of a Tufin answer, or the HTTP request line with its query string.
- The flow tuple the comparison needs (addresses, protocol, port) lives in the PO's sample, which is the input, not
  Tufin output. While a flow is being compared it is a transient plan, nulled when the flow leaves `PENDING`
  (V188 `plan` precedent, tier-2 audit redaction); outcome rows carry a CHECK that rejects an IPv4 literal (V188
  `checks` precedent) and reason codes are `^[A-Z0-9_]+$`.
- Logs carry request ids (`R1`, `R3`, ...), status class, duration, byte count and the masked flow reference; never
  the URL query string, a header, or a body. Exceptions are mapped to failure classes before they are logged.

### 5.3 Masking for aiview

- Every comparison, correlation and triage surface reads through the masked projection: Overwatch devices appear as
  `TopologyNamePseudonymizer` pseudonyms (`FW-TANGO-04`, `CLS-ROMEO-01`), flows as masked tuples (synthetic-range
  rendering), Tufin references not at all.
- aiview may **start** a comparison run (Q4) only over a stored, PO-approved sample (by sample id); it cannot enter a
  free flow tuple, choose a device, or see an unmasked result. Rationale: a free tuple would let a masked viewer use
  the oracle to learn real verdicts for addresses of its choice (§10 R-9). §12 Q-S5.
- aiview never confirms a correlation (that is `security_admin`, Q6) and never edits connection settings or the
  credential.
- Every screen action has a CLI equivalent with the same masking (PO P1 rule).

## 6. Rate limits and load on Tufin

SecureTrack is a production system of the customer; a path query can be expensive on its side (topology engine).
Proposed ceilings, all set after measurement (gate rows carry the per-request values):

- one run at a time across the product; one request in flight per run;
- minimum spacing between requests (proposed 1 s; path queries proposed 2 s), adjusted from the measured durations;
- per-run ceilings: device-list pages and revision reads bounded by the correlated device count; path queries
  ≤ sample size (200 at P2, Q7) plus nothing else;
- runs outside the customer's stated busy window (Q-S4); the standing checkpoint (weekly, Q10) inherits the same
  ceilings;
- a server answer of 429 or 503 stops the run (`TUFIN_THROTTLED` / `TUFIN_UNAVAILABLE`); no retry storm.

## 7. Read-only guarantees

Three independent layers; any one alone is insufficient:

1. **Tufin side**: the account's role is read-only (customer-administered; the PO's account request states it).
2. **Client code**: the oracle HTTP client exposes one method — GET — and builds requests only from a closed enum of
   approved request ids, each with a fixed path template and a fixed parameter set (gate document rows). Parameters
   are typed (IPv4 literal, port 1-65535, protocol enum, Tufin device reference as an opaque string matched against
   the correlation table) and URL-encoded by the builder; no path, parameter name or value originates in the browser
   (AGENTS.md "No Browser → device path", applied to Tufin).
3. **Architecture tests** (`ui2/architecture-tests`, to be written in the implementation build):
   - `TUFIN-1`: no class in the oracle package issues an HTTP method other than GET (no `POST`, `PUT`, `PATCH`,
     `DELETE`, no `method(...)` with a non-GET literal);
   - `TUFIN-2`: the set of request ids and path templates equals the set of gate rows marked `APPROVED` (pinned list);
   - `TUFIN-3`: no trust-all `TrustManager`, no permissive `HostnameVerifier`, no `http://` literal in the package;
   - `TUFIN-4`: the Trace / path-engine packages do not depend on the oracle package (Q5: Tufin output never feeds
     Trace), and the oracle package writes only the oracle outcome tables;
   - `TUFIN-5`: only the oracle package may resolve a `TUFIN_ORACLE` credential, and it may resolve nothing else.

If the official reference shows that the path query exists only as a non-GET read query, it is not silently admitted:
the gate row says so and the PO decides (gate document, PO question G-2).

## 8. Failure modes

Collection failure is never a mismatch (UNKNOWN / fail-closed law). Every failure ends the affected flow or run
`NOT_EVALUABLE` or `COLLECTION_FAILED` with a reason; nothing falls back to another authority.

| Failure | Detection | Outcome | Retry |
| --- | --- | --- | --- |
| Egress blocked / DNS failure / connect refused | connect error | run `COLLECTION_FAILED (EGRESS_BLOCKED / CONNECT_FAILED)` | once after 30 s, then stop |
| TLS trust / name / handshake error | handshake | run `COLLECTION_FAILED (TLS_*)` | none |
| 401 | status | run stops `AUTH_FAILED`; no further request (account lockout risk) | none |
| 403 on a request | status | that request id `NOT_PERMITTED`; flows needing it `NOT_EVALUABLE`; run continues only if the row allows | none |
| 404 on a device-scoped request | status | that device `NOT_EVALUABLE (TUFIN_DEVICE_GONE)` | none |
| 429 / 503 | status | run stops `TUFIN_THROTTLED` / `TUFIN_UNAVAILABLE` | none in the run; next scheduled run |
| other 5xx / read timeout | status / timer | the flow `NOT_EVALUABLE (TUFIN_ERROR / TUFIN_TIMEOUT)` | once, per row |
| Response larger than the cap / not JSON / nesting too deep | size counter, content type, parser limits | `NOT_EVALUABLE (RESPONSE_REJECTED)` | none |
| A field the comparison needs is absent | parser | the matching level `NOT_EVALUABLE (FIELD_MISSING)` (plan §3.2) | none |
| Unknown new fields | parser | ignored; counted in the run ledger by name count only | — |
| Tufin answers "incomplete / unrouted" | field (form UNKNOWN) | `TUFIN_UNDECIDED`, not a mismatch | — |
| Pagination drift (items added between pages) | total count changes | that list read `NOT_EVALUABLE (PAGINATION_DRIFT)`; correlation not updated | once |
| Revision newer than the Overwatch snapshot on a hop | revision time | `NOT_EVALUABLE (EVIDENCE_SKEW)`, re-run in a common window (plan §3.6) | — |
| SecureTrack version changed since measurement | version read (form UNKNOWN) or schema-drift signal | run refuses `VERSION_UNMEASURED` until the gate rows are re-measured and re-approved | none |
| Credential row missing / undecryptable | resolver | refuses before any contact (`SB-16` spirit) | none |

## 9. What Tufin's own audit will show

Form UNKNOWN until the customer's Tufin administrator confirms it (§12 Q-S6). Expected, to be confirmed:

- every API call logged against the dedicated account name, with source address (the cluster egress address of the
  oracle pod), time, resource path and probably the query string;
- therefore the sampled flows' addresses and ports, and the Tufin device references, appear in Tufin's logs. That is
  CLASS 2 data inside the customer's own system, which already holds it; it does not leave the customer boundary;
- the account's last-login / session records.

Overwatch's own ledger mirrors this from its side (run id, request id, time, status class, count) so the two can be
reconciled without either side exporting values. The account name makes Overwatch's traffic attributable and
distinguishable from people and from the S2 script.

## 10. Threats and mitigations

| # | Threat | Mitigation | Residual |
| --- | --- | --- | --- |
| R-1 | Theft of the Tufin credential gives read access to the whole estate's policy | dedicated account; least scope on Tufin (if supported); secret only in the encrypted store; purpose binding; dedicated pod; one-host egress; Tufin audit; rotation by `security_admin` | read-only scope is still the whole estate unless Tufin scoping exists (Q-S3) |
| R-2 | Oracle pod compromise decrypts other credential-store rows | filtered database view (only the purpose-bound row readable); no device egress, no SSH, no internet; no service-account token | the key is one key per store; a per-purpose key closes it (Q-S2) |
| R-3 | Secret leaks into env, ConfigMap, logs, exceptions, metrics, a URL | store-only (§3.1); no `user:pass@` URL; header built in memory; exception mapping before logging; log redaction test | none expected beyond a coding error, caught by tests and review |
| R-4 | Man-in-the-middle / impersonated SecureTrack | bank-CA trust PEM only, host-name verification, TLS 1.2+, `/32` egress, `TUFIN-3` test | compromise of the bank CA itself |
| R-5 | Accidental or induced write to Tufin | read-only role; GET-only client; closed request enum; `TUFIN-1` / `TUFIN-2` | a Tufin defect that changes state on a GET (not expected; no mitigation on our side) |
| R-6 | Parameter injection / request smuggling via a flow tuple | typed parameters, PO-approved sample only, builder-side URL encoding, no browser-originated path or parameter | none expected |
| R-7 | Hostile or malformed response (huge body, deep nesting, XML entities) | JSON only (`Accept: application/json`, content type checked), size cap, depth and item caps, streaming parse, no XML parser | none expected |
| R-8 | Tufin data leaks into storage or screens | outcome-only tables; transient plan nulled; IPv4-literal CHECK; reason-code CHECK; masked projection; no response retained | a new free-text column added later without the same CHECKs (review rule) |
| R-9 | aiview (masked viewer) uses the oracle to learn real verdicts | aiview starts runs only over a stored PO-approved sample; no free tuple; masked results | knowledge that "flow #17 matches" (masked) |
| R-10 | Tufin's answer silently becomes Overwatch's answer | Q5; `TUFIN-4`; comparison stores levels, not Tufin values; triage needs rungs 1-3 (plan §3.6) | none expected |
| R-11 | Load on the customer's SecureTrack (an unintended DoS) | one run, one request in flight, spacing, per-run ceilings, stop on 429 / 503, off-peak schedule | heavy path queries on a busy server; measured in P1 |
| R-12 | Account lockout by repeated failed logins | stop on the first 401; no retry; rotation is explicit | one failed attempt per run after a rotation mistake |
| R-13 | Misattribution by identity guessing (names, inferred ordinals) | identity law: correlation only by proven identifiers compared locally plus `security_admin` confirmation; uncorrelated = `NOT_EVALUABLE` | a device Tufin and Overwatch see under no shared identifier stays uncompared |
| R-14 | Stale Tufin topology or policy treated as current | revision time per hop; `EVIDENCE_SKEW`; Tufin is a second opinion only | none expected |
| R-15 | The out-of-product S2 script remains a parallel path with its own credential | not a product path; retire after the dedicated account exists (§11 item 6) | until retired, it is outside this review's controls |

## 11. Residual risks (stated for the PO)

1. A read-only SecureTrack account is still a whole-estate read credential (R-1). Accepting this review accepts that
   Overwatch will hold one.
2. One credential-store key protects every stored credential (R-2); the oracle pod is one more holder of it.
3. Tufin's audit form, version and account-scoping capability are UNKNOWN until the customer's administrator answers.
4. The official API reference for the customer's version has not been read; every field grade in the gate document is
   UNKNOWN or MEDIUM until it is (vendor semantics law).
5. The flow addresses of the sample will sit in Tufin's own logs (§9).
6. The S2 script and whatever credential it used are outside this boundary (R-15).

## 12. Questions for the PO

| # | Question | Recommendation |
| --- | --- | --- |
| Q-S1 | Run the oracle reader in a dedicated workload (own pod, own ServiceAccount without token, one-host egress, credential-store key mounted) rather than inside the policy or worker pod | Yes: the policy pod already allows 443 to any address, so one-host egress can only be enforced in a dedicated pod |
| Q-S2 | Keep the one credential-store key (CS-1) for the Tufin row, or give oracle credentials their own key | Keep the existing store and key now (the brief names the existing store); restrict the pod's database role to the purpose-bound row; revisit a per-purpose key with the Script Execution credential store design |
| Q-S3 | Ask the Tufin administrator, together with the account request, to scope the account to the devices / domains the sample needs, API only, no SecureChange | Yes; if Tufin cannot scope, accept the whole-estate read and record it |
| Q-S4 | Run windows for comparison runs and the weekly checkpoint | Outside the customer's busy hours, agreed with the Tufin administrator; one run at a time |
| Q-S5 | aiview starts comparison runs only over a stored, PO-approved sample (no free flow tuple) | Yes |
| Q-S6 | Ask the Tufin administrator what SecureTrack audits for API calls (fields, retention) and record the answer (counts / field names only) | Yes, before the measurement run |
| Q-S7 | Retire the out-of-product S2 script's Tufin access once the dedicated account exists, and do not reuse its credential | Yes |
| Q-S8 | Connection settings (host, trust PEM, credential reference) as `security_admin`-edited settings rows (LDAP pattern) with the `/32` NetworkPolicy hand-made on the host | Yes |
