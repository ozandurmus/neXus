# Cisco Nexus switch and Cisco ACI APIC — onboarding and regular read contract

## Status

**DRAFT -- DO NOT FREEZE, except the parts approved by**
`PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md` (RATIFIED, 2026-12-24):
the literals of 3.1 and 3.2, the frequency of 3.3, the enrolment rules of 4.1 and 4.2, and the answers to D-1, D-2, D-4,
D-5, D-6 and D-8 as that record words them. Everything else stays DRAFT and approves no command, request, gate row,
frequency, command context, credential use, migration or code. Written 2026-12-24, document only; no device was contacted
to write it.

## 0. Inputs

- Measured: `NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md` section 6 and `ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md`
  section 8 (one switch, one APIC; outcomes and names only). **One unit is one unit**; what it does not show is `UNKNOWN`.
- Design: `NEXUS_READONLY_ONBOARDING_DRAFT_2026_12_16.md` (DRAFT), `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT, "TS").
- Ratified or frozen: `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md`,
  `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md`,
  `PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md`,
  `PO_DECISION_RECORD_2026_12_23_SSH_FIRST_KEY_ACCEPTED.md`,
  `PO_DECISION_RECORD_2026_12_23_TOPOLOGY_MEASUREMENT_DRAFT_ADMISSION.md`.
- Request (PO, relayed by the lane brief): onboard these devices properly, no longer only as test devices.

## 1. What the measurement settles for a regular read

| Area | Settled enough to build a parser | Still `UNKNOWN` |
| --- | --- | --- |
| Switch identity | `proc_board_id` and the `serialnum` name exist | that an entry is named `Chassis`; how the two serials relate |
| Switch routing | VRF, interface and route answers are strict JSON with the expected nesting | every value vocabulary (state, route source, `attached`), secondary addresses, discard and cross-VRF routes |
| Gateway role | `show hsrp brief` is accepted | its column layout; VRRP (refused) |
| vPC, PBR | nothing (refused) | whether either is configured |
| Filtering | ACL entry names exist | bindings (no interface or direction key seen), object groups (empty answer) |
| ACI configuration | A1-A14 answer with the expected main classes and property names | every value and count; `l3extMember`, contract in/out terms, `vnsRsLIfCtxToInstP` (not seen) |
| ACI session | login, logout, pinned channel | refresh (A0c), `refreshTimeoutSeconds`, endpoint security groups (A15) |

A key name is not a field contract (AGENTS.md "Vendor semantics law"). Each parser lane takes every value meaning from
official documentation; a value it cannot establish is stored as `unknown` or NULL, never mapped by resemblance.

## 2. What becomes visible

### 2.1 Enrolled switch (vendor `cisco_nxos`, role `gateway`)

| Fact | Inventory | Path topology |
| --- | --- | --- |
| Chassis serial, board id, model, NX-OS version | yes | node identity reference only |
| Feature on/off for a closed list (HSRP, VRRP, vPC, interface VLAN, NAT, PBR) | yes | caveat source |
| VDC count and each VDC's state | yes; non-default VDCs are shown as "not collected" | no |
| VRFs | yes | one routing context each |
| Interfaces and their IPv4 addresses per VRF | yes | segments and attachment |
| Routes per VRF, with ECMP | yes | next-hop resolution |
| HSRP group, own state, virtual address | yes | gateway attachment; only the member's own state decides "active" |
| vPC, VRRP, PBR, ACLs, object groups | shown as **not read** | hop caveats; an ACL verdict is never drawn |
| Backup, configuration, compliance, lifecycle, system log, failover | **none** (2026-12-15 Q3) | none |

A switch hop in Trace (`router` kind, stage P6) is a later build with its own path-design amendment. Until then the
stored data is Inventory only.

`ENROLLED` makes a device eligible for read-class jobs in general. Every other scheduler and collector (backup,
configuration, compliance, discovery, lifecycle, failover) must therefore exclude `cisco_nxos` and `cisco_apic`, pinned
by a test. Whether each already filters by vendor is `UNKNOWN` until the confirm lane audits it.

### 2.2 Enrolled APIC (vendor `cisco_apic`, role `management_server`): a topology source only

The ratified records give the APIC no inventory (2026-11-14 section 1; 2026-12-15 Q2). This draft follows them; the
contradiction with "onboarded properly, visible in Inventory" is X-1 (section 8, decision D-4).

| Visible | Where |
| --- | --- |
| The registered unit, its enrollment state, certificate pin state, last read (time, outcome, per-row state, object counts) | device registry and a topology-source status view |
| VRFs, bridge-domain / EPG / external-EPG subnets, L3Out interface addresses and static routes, redirect statements | **topology source only**: path topology input, never Inventory, device counts, Reports or alerts about a device |
| Controller version, serial, health, faults, endpoints, tenants as inventory | not read |

The stored data feeds Trace only after the ACI vendor-semantics freeze (TS step T1) and the path-design amendment.

## 3. The regular read set

Every literal is byte-identical to a measured row. Class is `CLASS_0_READ` (APIC session rows: session only, no
configuration write). Refused, empty, not-issued and unmeasured rows are **not** in the set.

### 3.1 Switch, in issue order

| Order | Row | Exact literal | Timeout |
| --- | --- | --- | --- |
| 1 | N1 | `show version \| json` | 30 s |
| 2 | N2 | `show inventory \| json` | 30 s |
| 3 | N10 | `show feature \| json` | 30 s |
| 4 | N3 | `show vdc \| json` | 30 s |
| 5 | N4 | `show vrf \| json` | 30 s |
| 6 | N5 | `show ip interface vrf all \| json` | 60 s |
| 7 | N6 | `show ip route vrf all \| json` | 120 s |
| 8 | N7 | `show hsrp brief` | 30 s |

Identity is read first so a strict identity posture can stop before anything else; this changes the gate proposal's
order (N10 first). Left out: N8, N9, N11, N12, N16 (refused), N15 (empty), N13 and N14 (accepted, but no binding can be
read and ACL semantics are not frozen; decision D-2).

Session: one SSH session per device per run, the existing persistent interactive shell, EXEC mode, no `enable`, no
terminal setting, the pager answered with a space, each literal sent once, no retry. Host key handling is the existing one
(2026-10-14 and 2026-12-23 records). Credential by reference only.

### 3.2 APIC, in issue order

`<N>` is generated by the page loop. Literals are shown unencoded; the client query-encodes them.

| Order | Row | Exact literal |
| --- | --- | --- |
| 1 | A0a | `POST /api/aaaLogin.json` (body by credential reference, as gated) |
| 2 | A1 | `GET /api/class/fvCtx.json?order-by=fvCtx.dn\|asc&page=<N>&page-size=500` |
| 3 | A2 | `GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet,fvRsCtx&order-by=fvBD.dn\|asc&page=<N>&page-size=500` |
| 4 | A3 | `GET /api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd,fvRsProv,fvRsCons,fvSubnet&order-by=fvAEPg.dn\|asc&page=<N>&page-size=500` |
| 5 | A4 | `GET /api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn\|asc&page=<N>&page-size=500` |
| 6 | A5 | `GET /api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet,fvRsProv,fvRsCons&order-by=l3extInstP.dn\|asc&page=<N>&page-size=500` |
| 7 | A6 | `GET /api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember,l3extIp&order-by=l3extRsPathL3OutAtt.dn\|asc&page=<N>&page-size=500` |
| 8 | A7 | `GET /api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn\|asc&page=<N>&page-size=500` |
| 9 | A9 | `GET /api/class/vzEntry.json?order-by=vzEntry.dn\|asc&page=<N>&page-size=500` |
| 10 | A10 | `GET /api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv,vzRsAnyToCons&order-by=vzAny.dn\|asc&page=<N>&page-size=500` |
| 11 | A8 | `GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj,vzRsSubjFiltAtt,vzRsSubjGraphAtt,vzInTerm,vzOutTerm,vzRsFiltAtt,vzRsInTermGraphAtt,vzRsOutTermGraphAtt&order-by=vzBrCP.dn\|asc&page=<N>&page-size=500` |
| 12 | A11 | `GET /api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode&order-by=vnsAbsGraph.dn\|asc&page=<N>&page-size=500` |
| 13 | A12 | `GET /api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx,vnsRsLIfCtxToSvcRedirectPol,vnsRsLIfCtxToBD,vnsRsLIfCtxToInstP,vnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn\|asc&page=<N>&page-size=500` |
| 14 | A13 | `GET /api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest&order-by=vnsSvcRedirectPol.dn\|asc&page=<N>&page-size=500` |
| 15 | A14 | `GET /api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst&order-by=vnsGraphInst.dn\|asc&page=<N>&page-size=500` |
| 16 | A0b | `POST /api/aaaLogout.json` (in a `finally` path) |

Left out: A0c (never issued) and A15 (no result). Two consequences:

- Without A0c the session is not refreshed: the run ends 60 s before the login answer's `refreshTimeoutSeconds` (the
  measurement job's current behaviour) and is `PARTIAL`; whether a full read fits is `UNKNOWN`.
- Without A15, endpoint security groups are unread, so by TS 5.4a every fabric routed or redirected hop stays `UNKNOWN`
  unless a recorded team confirmation settles the feature.

Limits (as gated or TS 2.6): 30 s per request, 16 MiB per answer, 200 pages per row, 15 minutes per run, at most
2 requests per second, at most two source runs at once, one endpoint per run, one login, no retry.

### 3.3 Frequency

| Phase | Proposed |
| --- | --- |
| Until the unit kind is `REAL_ENV_VALIDATED` | manual only, one run per unit at a time |
| After that | one scheduled run per unit per day in the 06:00 Europe/Istanbul job window, outside business hours (default 08:00-20:00) |

No concurrency is added for switches. A manual run by a person keeps the existing business-hours acknowledgement. The 2026-11-14 record (Q5) already decides
"daily 06:00 plus manual" for the APIC, so "at most once a day" binds the schedule, not manual runs. More often than
once a day scheduled needs a new gate review.

### 3.4 What happens on failure

| Event | Switch | APIC |
| --- | --- | --- |
| Connection, login or trust failure | job `FAILED` with one closed code; rows `NOT_SENT`; no retry | run `FAILED`; a changed certificate stops before any request (`CERTIFICATE_CHANGED`) |
| One row refused, empty, unreadable or timed out | that class `not read`; the next row is sent | that class `FAILED`; the next row is read |
| Answer over the size or page limit, or total changes between pages | that class `not read` | `TRUNCATED` or `INCONSISTENT`; never used in part |
| Session lost or expired | the rest `NOT_SENT` | the rest not issued; run `PARTIAL` |
| Secret-shaped content | section 5 | unexpected class or property: the run stops (as in the measurement) |
| Earlier data | kept and shown with its own age and "not read this run" | replaced per class only by a complete read; stale 24 h after a missed scheduled read (Q5) |

"Not read" is never shown as zero, none or OK. A failed run notifies `security_admin` through the existing job-failure path.

## 4. Identity gate and enrollment

### 4.1 Switch

| Token | Measured field | Role |
| --- | --- | --- |
| Primary | `serialnum` of the chassis entry (N2) | evidence identity of the physical switch |
| Secondary | `proc_board_id` (N1) | second opaque token; its relation to the primary is `UNKNOWN` |

Both are compared as exact strings after the same whitespace trim on both sides: no case folding, zero stripping,
truncation or numeric cast. Host name, address and vPC or HSRP values are never identity.

`DRAFT` → `ENROLLED` by a new confirm capability for `cisco_nxos` (the confirm is admissible against `DRAFT` under
2026-09-14 B; its first-contact gate entry for N1 and N2 needs approval):

1. A `security_admin` starts the confirm. The transport records the first host key; N1 and N2 are sent.
2. No baseline yet: the observed tokens become the baseline (the confirm reads facts, none are typed).
3. Chassis serial read: `ENROLLED`. Missing or unreadable: the device stays `DRAFT` with a closed reason.
4. A later difference is the existing warn-and-continue identity warning (refuse under the strict posture); the baseline
   is never silently replaced.

### 4.2 APIC

**No measured row carries a controller or fabric identity.** A certificate is transport trust, not a fabric identity.
The proposal (decision D-5):

- `DRAFT` → `ENROLLED` by a confirm that needs: certificate pinned (CP-1), login `OK` (A0a), one `OK` page of A1, logout.
- The comparison that exists is the pinned certificate fingerprint of `address:port`, byte for byte; a different one
  stops the connection until a `security_admin` accepts it (CP-2, CP-3).
- Fabric identity is recorded and shown as `UNKNOWN`. Configuration object ids (`uid`, `dn`) are not used for it.
- The first contact does not prove who answered (stated in the 2026-12-23 pinning record).

## 5. Reading an answer

### 5.1 The JSON rejoin rule as it works today (switch)

`NexusMeasurementProjection` on the lines collected by the interactive shell (terminal width 4096):

1. Parse the text as received: it must start with `{`, be one JSON object and have nothing after it.
2. If that fails and there is more than one line, remove every `\r` and `\n` and parse again under the same rule.
3. No bracket, quote or comma is repaired. The result is recorded as `SINGLE_LINE` or `REJOINED`.

The record also notes whether all lines but the last had the full terminal width; today nothing depends on it.

### 5.2 What the regular parser must refuse

Refused means the class is `not read`; nothing from the answer is stored.

- timeout, a refused command, a lost session, an answer over the in-memory bound (16 MiB);
- a first line shaped like a CLI error; an empty answer (never read as "none");
- text that is not one object after the two reads: cut off, several values, trailing text, not starting with `{`;
- duplicate keys in one object (new: the current mapper does not check this);
- a `TABLE_*` without its `ROW_*`, or a `ROW_*` that is neither one object nor an array of objects (one row is an object);
- an identity field that is absent, blank or not a text value;
- a field name containing `auth`, `key`, `pass` or `secret` (whole answer discarded); in the text row (N7), any line
  containing one of these words;
- in N7, a header or line that does not match the documented columns exactly.

Unknown extra fields are ignored; a known field with a value outside its documented vocabulary makes that item `UNKNOWN`.
The APIC parser keeps the measurement's guards: class allowlist per literal, secret-shaped property names (with the two
exact-name exemptions), strict JSON, bounded depth.

## 6. Storage and masking

Raw answers are held in memory and discarded; nothing raw is stored, logged or put in a job transcript. Every new key
gets its masking rule in the same change that first returns it; until then the masked view shows counts only.

### 6.1 Switch

| Stored field | aiview form |
| --- | --- |
| chassis serial, board id | `SN-` token (existing serial rule, also for the new key) |
| model (`productid` of the chassis), NX-OS version | as is (product facts); version = `nxos_ver_str`, `UNKNOWN` if `kickstart_ver_str` is present and differs |
| device name (registry, not `host_name`) | `SW-` pseudonym (new kind) |
| VDC id and state token; VDC count | as is; VDC names are not stored |
| feature word (closed list) and state token | as is |
| VRF name; VRF state token | existing `vrf` pseudonym; token as is |
| interface name | existing `interface` pseudonym |
| interface address and prefix, route prefix, next hop, HSRP virtual address | subnet-preserving address mask |
| interface state tokens, route source token, preference, metric, ECMP flag | as is; the raw `clientname` text is not stored |
| route outgoing interface | existing `interface` pseudonym |
| HSRP group, priority, preempt flag, own state | as is; the peer address columns are not stored |
| per-row outcome and read time | closed codes, as is |

Not stored: `host_name`, MACs, interface counters, descriptions, route age and tags, non-chassis inventory entries.

### 6.2 APIC (TS 2.5 tables; 2026-11-14 Q7: raw names are not stored)

| Stored field | aiview form |
| --- | --- |
| every `dn` / `tDn`, including leaf paths | keyed HMAC for joins only; never returned |
| tenant, VRF, BD, EPG, external EPG, L3Out, contract, graph, redirect policy names | pseudonym label only (new namespaces `TEN-`, `VRF-`, `BD-`, `EPG-`, `EXT-`, `L3O-`, `CTR-`, `SGR-`, `PBR-`) |
| source label and site | `TSRC-` pseudonym (new) |
| subnets, L3Out interface and next-hop addresses, redirect destination addresses | subnet-preserving address mask |
| closed-vocabulary properties (enforcement, scope, flags, hashing, threshold, rendered state) | as is; an unknown word is stored as `UNKNOWN`, not as text |
| filter protocol and ports | as is |
| endpoint address, certificate fingerprint | existing address mask and existing certificate display |

Not stored: MACs (the redirect MAC is compared in memory only), `uid`, `userdom`, `annotation`, `descr`, `encap`,
timestamps, the token, the user name.

Pseudonym kinds to add: `SW`, `TSRC`, and the APIC namespaces above. New namespaces, not a change to the existing `vrf`
kind, so names already handed out stay the same.

## 7. F5 and NetScaler

Out of this contract: the F5 unit gives no web answer yet and NetScaler has no regular read. **Correction 2026-12-24:**
this sentence said NetScaler had no read yet; one unit has since been read once by the measurement run
(`CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md` section 9), and its regular read contract is drafted in
`NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md`. Both would reuse the confirm-on-pin path (4.2, subject to their own
identity evidence), the existing certificate store, the topology-source read run, failure and staleness rules (3.3, 3.4),
the `TSRC-` kind and the daily schedule. Their literals, parsers, tables and `VS-` / `POOL-` kinds are their own work.
NetScaler's certificate rule is its own record (`PO_DECISION_RECORD_2026_12_23_CITRIX_ADC_CERTIFICATE_PINNING.md`).

## 8. Contradictions (reported, not reconciled)

| # | Between | Finding |
| --- | --- | --- |
| X-1 | request in this lane brief vs 2026-11-14 §1 and 2026-12-15 Q2 (RATIFIED) | "Onboarded properly, visible in Inventory" for the APIC against "no inventory". Needs a successor record to change |
| X-2 | TS 2.1, 2.2 (DRAFT) vs the built registration | TS says a source is no row in `devices` and never in device counts; `cisco_apic` is registered as a `devices` row |
| X-3 | 2026-12-23 admission record §1 (FROZEN) vs 2026-12-15 Q3 (RATIFIED) | The former calls the Nexus switch a topology source; the latter an enrolled read-only network device with inventory reads. This draft follows Q3 for what is stored |
| X-4 | TS 2.3 (DRAFT) vs 2026-12-23 pinning record (RATIFIED) | TS still says bank CA and no trust on first use; the record replaces that for F5 and APIC |
| X-5 | TS 2.3 (DRAFT) vs APIC gate AQ-3 | "No token refresh" against a proposed refresh row; this draft leaves A0c out |

## 9. Build plan

Lanes of at most a day. No migration number is reserved. Parser lanes are proven by synthetic samples only; each stays
`AUTOMATED_VALIDATED` until a real run.

| Lane | Content | Migrations |
| --- | --- | --- |
| S1 | Shared NX-OS answer reader (5.1, 5.2); parsers N1, N2, N10, N3, N4 | 0 |
| S2 | Parsers N5, N6 | 0 |
| S3 | N7 text parser from the vendor's documented columns | 0 |
| S4 | Switch confirm: capability, first-contact rows N1 and N2, exclusion of other schedulers | 1 |
| S5 | Switch storage not held today (per-row state, VDC, feature, FHRP); VRF, interface and route tables are reused if their checks allow | 1 |
| S6 | Switch read job and the regular gate rows | 1 |
| S7 | Switch inventory view, `SW-` kind, masking tests, CLI | 0 |
| A1 | Topology-source storage for the APIC (read run and TS 2.5 tables) | 1 |
| A2 | Parsers A1-A7 | 0 |
| A3 | Parsers A8-A14; redirect statements stored, not yet used by Trace | 0 |
| A4 | APIC confirm, read job, regular gate rows | 1 |
| A5 | APIC masking kinds, status view, CLI | 0 |
| X1 | Daily 06:00 schedule for both, after real-environment validation | 0, or 1 if the existing schedule store cannot hold it |

Order: decisions D-1 to D-8, then S1-S7 and A1-A5 (the two tracks are independent), then X1. Gate rows and fixtures are
guarded paths, so S4, S6 and A4 are held for release by the existing rules. Trace hops are not in this plan.

## 10. Decisions for the Product Owner

| # | Question | Recommendation |
| --- | --- | --- |
| D-1 | Approve the eight switch literals of 3.1 and the frequency of 3.3 for regular use? | Yes: they are the answered rows that give Inventory and routing, with one run a day at most once validated |
| D-2 | ACL reads N13-N15 now? | No: defer until ACL semantics are frozen and a switch with a bound ACL and an object group has been measured (this delays part of 2026-12-15 Q3, it does not drop it) |
| D-3 | The refused rows (VRRP, vPC, PBR)? | Leave them out and ask the network team which of the three are in use, then measure again only on a switch where one is |
| D-4 | Should the APIC appear in Inventory (X-1, X-2)? | No: keep the ratified topology-source decision and exclude its registry row from device inventory and counts |
| D-5 | APIC identity gate with no measured identity field? | Enroll on certificate pin, login and one A1 page with fabric identity shown `UNKNOWN`, and research an identity read as a separate measurement |
| D-6 | Approve the APIC set of 3.2 for regular use, without session refresh? | Yes: accept `PARTIAL` on a long run, and consider A0c only if a real run shows the set does not fit |
| D-7 | Measure A15 (endpoint security group count) once? | Yes, before the APIC reader ships, because without it every fabric hop stays `UNKNOWN` |
| D-8 | Switch enrollment rule of 4.1 (chassis serial required, board id second)? | Yes: it rests on the physical unit's own entry and fails closed if that entry is not found |

## Cross-references

- `NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md`, `ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md` — rows and measured results.
- `TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` (DRAFT) — ACI measurement questions.
- `PO_DECISION_RECORD_2026_09_14B_ENROLLMENT_CONFIRM_IS_THE_ONE_JOB_ADMISSIBLE_AGAINST_DRAFT.md` (FROZEN).
- `DEVICE_FIRST_CONTACT_COMMAND_GATE_ENTRIES.md` — the shape of the confirm's gate entry.

## Real-environment validation and daily schedule (2026-12-25)

Both unit kinds of this contract are `REAL_ENV_VALIDATED` (one unit each, 2026-12-25): the switch read was `COMPLETE`
with 187 routes; the APIC read was `COMPLETE`. The scheduled frequency of 3.3 therefore applies: one run per enrolled, not
disabled unit per day at 06:00 Europe/Istanbul, under the existing "Inventory collection" scheduled job family (same
switch, same system actor, same admission). A complete read made earlier the same day is that day's read; a missed or
failed scheduled run is not repeated that day; the limit of two concurrent source runs holds. The Generic Devices page
shows the age of the last complete read and the next planned one; data is stale 24 hours after a missed scheduled read.
The `max_frequency` text of the gate rows (V442, V443) still reads "manual only, until the unit kind is validated", which
this section satisfies; no gate row changed.
