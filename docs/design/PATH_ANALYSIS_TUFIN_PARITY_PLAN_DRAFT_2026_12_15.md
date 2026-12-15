# Path analysis — onboarding load balancers, data-centre switches and ACI, and Tufin parity: plan

**Status: DRAFT -- questions answered by PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md** (it stays a plan, not a contract; DO NOT FREEZE). Planning document only. It authorizes no code, migration, gate row, device command,
API request or credential. Every device or API read named below is a **candidate** that needs the network-device
command gate (`docs/AI_DEVELOPMENT_PROTOCOL.md`; AGENTS.md "Network action taxonomy", 2026-09-26 amendment; decision
D-7 of `PO_DECISION_RECORD_2026_11_03_PATH_ANALYSIS_PHASE_A.md`) and the Product Owner's approval of the exact literal
before anything issues it. Every vendor semantic marked UNKNOWN stays UNKNOWN until an official source and a measured
sample settle it (AGENTS.md "Vendor semantics law").

- Date: 2026-12-15. Movement: `ARCHITECTURE` (document only). Written without contacting any device, host, APIC, load
  balancer or Tufin server.
- Input direction (PO, 2026-12-15, given in the task brief): Tufin SecureTrack (read-only API, customer-owned) becomes
  a standing validation checkpoint for Overwatch. Tufin's device list holds F5 BIG-IP (about 154), Cisco Nexus (45),
  ACI tenants (42) and fabrics, routers and firewalls. Overwatch planned but has not onboarded the load-balancer,
  switch and ACI parts. Next direction: onboard them and raise path analysis to Tufin-like or better accuracy.
- Masking: synthetic values only (`FW-TANGO-04`, `CLS-ROMEO-01`, `LB-KILO-03`, `SW-SIERRA-02`, `TEN-ALPHA`,
  `192.0.2.0/24`, `198.51.100.0/24`). The `LB-` and `SW-` prefixes are illustrative; no such pseudonym kind exists yet.

Inputs read: `PATH_ANALYSIS_DESIGN.md` (FROZEN), `PATH_ANALYSIS_ARCHITECTURE_BRIEF.md`, both cross reviews
(`PATH_ANALYSIS_CROSS_REVIEW_FABLE.md`, `PATH_ANALYSIS_CROSS_REVIEW_ARGON.md`), `PATH_ANALYSIS_A6_COMMAND_PROPOSAL.md`
(RATIFIED rows 1-5), `PATH_ANALYSIS_A6_UDP_PROPOSAL.md` (DRAFT), `PATH_ANALYSIS_PHASE_B_ARCHITECTURE_2026_11_05.md`
(DRAFT), `LOAD_BALANCER_ARCHITECTURE_2026_11_05.md` (DRAFT — DO NOT FREEZE), `ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md`
(DRAFT), `ACI_STEP1_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md`, `ACI_CUTOVER_WATCH_AMENDMENT_2026_11_30.md`,
`EXEC_HOME_AND_TRACE_DESIGN_SPEC_2026_11_05.md` (DRAFT), `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) with
`PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED), `PRODUCT_DIRECTION_RECORD.md` DR-1, backlog items
`path_analysis_phase_b`, `topology_sources_apic_citrix_f5` and `aci_segmentation_step1*` in `project/QUEUE.md`, and the
engine source under `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/pathanalysis/`.

## 0. Authority findings (reported, not reconciled)

| # | Finding | Handling in this plan |
| --- | --- | --- |
| C-1 | `PRODUCT_DIRECTION_RECORD.md` DR-1 ("Tufin path authority — ACCEPT": Overwatch consumes Tufin-provided paths and does not build its own topology/path engine) contradicts the ratified Phase A record that built Trace. The contradiction is already reported in `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §10 item 1 and is still open. The 2026-12-15 direction (Tufin as a validation oracle, Overwatch's own engine raised to parity) settles it in practice, but it exists only in a task brief, not in a repository record. | The plan assumes the 2026-12-15 direction. PO question Q1 asks for a decision record that amends DR-1 before any stage below becomes a contract. |
| C-2 | The brief says "onboard into inventory/topology". `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED) says APIC, Citrix ADC and F5 BIG-IP are **topology sources only**: no inventory, backup, configuration plane, compliance, HA or lifecycle. | The plan follows the ratified record (read-only topology sources). Q2 asks whether "inventory" in the 2026-12-15 direction is meant to change it. |
| C-3 | Cisco Nexus switches have no design and no decision. The architecture brief puts routers and L3 switches in Phase D; the topology-source class is closed to three kinds ("a new kind needs its own design and literal approval", `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` §2.1). | §2.4 lists the minimum evidence; Q3 asks which integration form Nexus takes. No literal is proposed. |
| C-4 | Citrix ADC is in the 2026-11-14 record but not in Tufin's device list as given. Tufin cannot serve as the oracle for Citrix hops. | Citrix stays in the topology-source plan (T5) and is validated against the network team's documented paths (T9), not against Tufin. Q14. |
| C-5 | No repository record authorizes Overwatch to read Tufin. Tufin is not a network device, so the device command gate does not name it, but it is a new credential boundary into a customer-owned system (AGENTS.md "Diagnostic-path law": a separate path needs its own security/command review). | Every Tufin request is treated exactly like a gated literal: security review, official API reference read for the customer's version, PO approval of the exact request, measurement run (§3.2, stage P1). Q4. |
| C-6 | `PATH_ANALYSIS_PHASE_B_ARCHITECTURE_2026_11_05.md` B5 takes LB data from "LB L1/L2" (managed devices); the 2026-11-14 record replaced that with topology-source reads. | Already handled by `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` §0; this plan uses the topology-source form. |

## 1. Where path analysis stands today

### 1.1 What the engine models (repository facts)

| Area | State | Where |
| --- | --- | --- |
| Units in the graph | Check Point (gateways, ClusterXL, VSX virtual systems), Palo Alto (vsys, virtual routers), Cisco ASA, FortiGate (per VDOM). Any other vendor is filtered out of the build | `topology/TopologyInput.java:35-38` (`supportedVendor`), `topology/TopologyBuilder.java:133` |
| Node kinds | `ROUTING_CONTEXT`, `CLUSTER_UNIT`, `CLOUD`. `lb_virtual_server`, `aci_vrf`, `router` are reserved names only | `topology/TopologyGraph.java:38-39` |
| Segments and next hops | Built in memory from stored inventory interface prefixes; a route next hop resolves to a unit, an ambiguous set, or a cloud | `topology/NextHopResolver.java:42-66` |
| Routes | Runtime route tables from inventory (`device_route`, `is_active`, `is_ecmp`, `next_hop_kind`, V184); VSX per-VS `table all` (V187) | `PATH_ANALYSIS_DESIGN.md` §2-§3 |
| Policy per hop | Three-valued first-match lookup: CP ordered and inline layers, PAN pre/local/post with target selectors, ASA access groups by `nameif`, FortiGate by interface; `policy_target_binding` (V185) | `policy/HopPolicyEvaluator.java`, `query/PathPolicyBinder.java` |
| NAT per hop | CP and PAN NAT evaluated (CP pre/post tuple both evaluated, `CP_ACCESS_NAT_ORDER_UNKNOWN`); ASA and FortiGate NAT not evaluated (`ASA_NAT_NOT_EVALUATED`, `FGT_NAT_NOT_EVALUATED` → hop UNKNOWN when a rule may touch the tuple); chained single-address NAT only | `policy/HopNatEvaluator.java:39-62` |
| Query space | IPv4 hosts, TCP or UDP, one destination port; source port not modelled; ICMP refused | `engine/PathQuery.java:21,49,80` |
| Branching and limits | ECMP 8 per hop, 16 in total, `ecmpTruncated`; work budget | `engine/PathEngine.java:182,318-326` |
| Return path | Routing-only walk back from every unit on the delivered segment, NAT undone; stateful-unit set comparison; asymmetric → UNKNOWN + `OUT_OF_STATE_DROP_LIKELY` | `PathEngine.returnPath`, `walkBack`; `engine/PathReasons.java:88,106` |
| Exit | A route into a cloud ends `EXITS_KNOWN_TOPOLOGY` (overall UNKNOWN) or `ALLOWED_TO_EDGE` (D-4) | `engine/PathEngine.java:339,879-882` |
| Unsupported vendor hop | `UNSUPPORTED_NODE_VENDOR` | `engine/PathEngine.java:372-381`, `query/PathPolicyBinder.java:108` |
| ACI awareness | Only a caveat: a Trace touching a stored cutover segment carries `FABRIC_REDIRECT_NOT_MODELLED` | `query/CutoverSegmentCaveat.java:24` |
| Device-side validation (A6) | CP `ip route get`, PAN FIB / security / NAT matchers, TCP only, single-vsys PAN only; outcomes `MATCH` / `MISMATCH` / `NOT_EVALUABLE` stored in `path_validation*` (V188) | `validation/PathValidationPlanner.java`, `ui2/job-engine/.../pathvalidation/PathValidation.java`, `PATH_ANALYSIS_A6_COMMAND_PROPOSAL.md` |
| Screens | Path analysis and Trace | `ui2/frontend/src/product-modules/policy/PathAnalysisScreen.tsx`, `TraceScreen.tsx` |

### 1.2 What it cannot see

The data-centre part of a path is invisible today:

1. **Load balancers.** A firewall route whose next hop is an F5 self IP lands in a cloud. A destination that is a VIP
   is never translated to its pool members, so the server-side path (and any firewall behind it) is never evaluated.
   SNAT is never applied, so the return walk targets the wrong address.
2. **ACI fabric.** Bridge-domain gateways and L3Out interfaces are not units; any route into the fabric exits the
   known topology. Contracts are not evaluated. Policy-based redirect (service graph / PBR) is ignored, so a redirected
   flow is drawn along the routing-table path, which may cross a different firewall than the one the fabric uses.
3. **Data-centre switches (Cisco Nexus).** SVI gateways, VRF routing, static and dynamic routes and router ACLs on
   Nexus are not read. Any path whose source or destination sits behind a Nexus gateway starts or ends in a cloud;
   an ACL on an SVI that drops the flow is never seen.

Consequence: in a data-centre flow most results are `UNKNOWN (EXITS_KNOWN_TOPOLOGY)` or `ALLOWED_TO_EDGE`, and a
decided verdict can be wrong in two ways Tufin would catch: the LB translation changes which firewall policy applies
downstream, or the fabric redirects to another firewall.

### 1.3 Other known accuracy limits that a Tufin comparison will expose

Recorded in the existing drafts; listed so the baseline (stage P2) can attribute mismatches to them rather than to
the missing device classes:

- Return-path false asymmetry: every unit on the delivered segment starts a return branch (Phase B B2).
- CP VSX virtual-system policy binding: `POLICY_CONTEXT_UNPROVEN` on every VS hop (Phase B B4, B0 research).
- ICMP not supported; UDP not validated by A6 (Phase B B1; UDP literals in `PATH_ANALYSIS_A6_UDP_PROPOSAL.md`, DRAFT).
- Pool / range NAT not expressible (Phase B B3); ASA and FortiGate NAT not evaluated.
- Multi-vsys PAN hops `NOT_EVALUABLE` in A6 (no vsys-targeted literal approved).
- PAN App-ID: `application-default` matched on default ports with an "App-ID assumed" caveat (D-5).

### 1.4 State of the planned onboarding

`TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) holds the agreed shape for F5, Citrix and APIC: T0 (decision) is done;
T1 (vendor-semantics freeze and design amendment) through T9 (real-environment validation) have not started. No
`topology_source*` migration or class exists in `ui2/` (checked 2026-12-15). Backlog: `topology_sources_apic_citrix_f5`
P2 in progress; `path_analysis_phase_b` P2 planned; `aci_segmentation_step1` P1 in progress (capability 1 uses Trace
but does not need the fabric overlay).

## 2. Onboarding order and minimum evidence per device class

### 2.1 Order

Recommended order, to be confirmed by the baseline measurement (stage P2):

| Order | Class | Why here |
| --- | --- | --- |
| 1 | F5 BIG-IP (topology source, `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` T4/T7) | VIP → member translation is the single change most visible in Trace results; the read set is small (F0-F7); the semantics draft exists |
| 2 | ACI APIC (T6/T8), then ACI contract evaluation (new stage P5b) | Fabric routing and PBR decide which firewall a data-centre flow crosses; largest correctness risk for verdicts that are decided today |
| 3 | Cisco Nexus | No design yet (C-3); needs a vendor-semantics pass from nothing; likely the most hops by count, but each hop is usually routing plus an optional ACL |
| parallel | Citrix ADC (T5) | Disjoint files from F5; validated against the team's documented paths because Tufin does not list it (C-4) |

The baseline decides the final order with data: for every sampled flow, Tufin's path lists the devices it crosses
(form UNKNOWN until P1, §3.2). The count of sampled flows whose Tufin path crosses each class — LB, Nexus, ACI — and
in which a firewall verdict depends on that hop is the ordering metric. A class that no sampled flow crosses moves
last.

### 2.2 F5 BIG-IP — minimum evidence

Integration form: topology source `F5_BIGIP` per the ratified 2026-11-14 record (one source per HA pair, Auditor
account, bank-CA TLS, daily read). Candidate reads are the rows of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` §3.3,
approved **in principle only** (Q13, 2026-11-14); each exact literal comes back for approval after the T3 measurement.

| Decision the hop needs | Minimum evidence | Candidate read (TS §3.3) | Gate |
| --- | --- | --- | --- |
| Is the destination a VIP, and which virtual server matches | virtual server destination / mask, port, protocol, source match, VLAN scope, enabled, type flags (forwarding / reject) | F4 `ltm/virtual?expandSubcollections=true` | Needs the network-device command gate; not approved |
| Which members can receive it | pool → member address and port | F5 `ltm/pool?expandSubcollections=true` | Needs the gate; not approved |
| Destination translation | `translateAddress`, `translatePort` | F4 | as above |
| Source translation (SNAT) | `sourceAddressTranslation` type and pool; SNAT pool → translation addresses; self IPs for automap | F4, F6, F7, F1 | Needs the gate; pool "allow SNAT" field name UNKNOWN until T3 |
| Where the LB attaches and how it routes after translation | self IPs (floating / non-floating), VLANs, route domains, static routes (config-derived) | F1, F2, F3 | Needs the gate |
| Whether the pool choice is decidable | presence of iRules and LTM policies (booleans only, bodies never read) | F4 | as above |

Semantics still UNKNOWN (T1 must settle or keep them as reason codes): virtual-server precedence when several match,
handling of non-VIP traffic crossing the LB, behaviour of disabled / reject virtual servers, the `%<id>` route-domain
suffix form, whether a collection GET spans all partitions. Member health, persistence and AFM are not read; the hop
carries `LB_MEMBER_HEALTH_NOT_READ` and `LB_NOT_A_POLICY_ENFORCER` (TS §5.4).

### 2.3 Cisco ACI (APIC) — minimum evidence

Integration form: topology source `ACI_APIC` (read-only `read-all` account, bank-CA TLS). Candidate reads are
`TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` §3.1 rows A0a-A15, approved in principle only.

| Decision the hop needs | Minimum evidence | Candidate read (TS §3.1) | Gate |
| --- | --- | --- | --- |
| Which VRF and selector (EPG / external EPG) an address belongs to | BD subnets and their VRF, EPG subnets, external-EPG subnets with scope | A1, A2, A3, A5 | Needs the network-device command gate; not approved |
| Fabric routing toward a firewall or out of the fabric | L3Out and its VRF, L3Out interface addresses, L3Out static routes | A4, A6, A7 | Needs the gate |
| Whether a contract permits the flow (stage P5b, beyond the TS design) | contracts, subjects, filter attachment with `action`, per-direction terms, filter entries, `vzAny` relations, enforcement preference, preferred-group membership | A3, A5, A8, A9, A10 | Needs the gate; contract **evaluation** semantics need their own freeze (see below) |
| Whether and where the flow is redirected | service graph nodes (`funcType`, `routingMode`), device selection per connector, PBR policy and destination addresses, hashing, threshold / down action, rendered state | A8, A11, A12, A13, A14 | Needs the gate |
| Whether an unmodelled construct may change the path | endpoint-security-group count | A15 | Needs the gate |

Gaps the TS design leaves and this plan adds:

- **Contract evaluation.** TS §5.2 draws a fabric hop as `ALLOWED` with `FABRIC_CONTRACTS_NOT_EVALUATED`, which is
  never a plain verdict. Tufin evaluates contracts (architecture brief §1), so parity needs a contract evaluator: an
  enforced VRF permits only what a contract between the two selectors allows (whitelist), with `vzAny`, preferred
  group, intra-EPG isolation, taboo contracts, deny filter actions, `revFltPorts` and priority between permit and
  deny as the semantics to freeze. All of these are UNKNOWN in the repository today and need an A0-style pass from
  official Cisco documentation (stage P5b). Taboo contracts (`vzTaboo`) are not in the A-list; if the freeze shows them
  load-bearing, a further literal comes back for approval.
- **Address-to-EPG classification.** EPG membership is by port, VLAN or VM attachment, not by address. Without endpoint
  reads (`fvCEp` / `fvIp`, deliberately not proposed) a bridge-domain subnet shared by several EPGs gives
  `AMBIGUOUS_BD_SHARED` (ACI design §6.6). This is probably the largest structural difference from a tool that reads
  learned endpoints. Q13 asks whether to measure its effect in the baseline before proposing any endpoint read.
- **Dynamic L3Out routes.** Learned prefixes are not read (`FABRIC_DYNAMIC_ROUTE_NOT_READ`); leaf runtime tables
  (`uribv4Route`) stay a later option (TS §3.1, Q10 of 2026-11-14).

### 2.4 Cisco Nexus — minimum evidence (no design exists yet)

Integration form is open (Q3). Whatever the form, the hop needs the facts below. All reads are **candidates for a
future gate document**, not proposals: the exact command or NX-API request, transport, context, timeout and frequency
are decided by the gate after a vendor-semantics pass and a measurement record.

| Decision the hop needs | Minimum evidence | Candidate source (form UNKNOWN) | Gate |
| --- | --- | --- | --- |
| Routing context | VRFs and their interfaces | a VRF listing read | Needs the network-device command gate; not approved |
| Attachment and gateway role | interface (SVI, routed port, sub-interface) addresses and prefixes per VRF; first-hop redundancy virtual addresses (HSRP / VRRP) and which member is active | interface address read per VRF; FHRP state read | Needs the gate |
| Forwarding decision | runtime IPv4 routing table per VRF, including ECMP and next-hop kind (connected, static, dynamic, null) | route table read per VRF | Needs the gate |
| Policy-based routing | route-maps applied to interfaces for PBR | configuration section read | Needs the gate; until read, a hop carries a `PBR_PRESENT`-style caveat only if presence is known, else UNKNOWN |
| Filtering | router ACLs bound to interfaces (in / out) and their entries; VLAN access maps if used | configuration section read | Needs the gate |
| Translation | NAT presence (expected rare on data-centre switches) | configuration section read | Needs the gate; NAT present → hop UNKNOWN until modelled |
| vPC pair identity | pair membership as an operational unit (evidence identity ≠ operational identity) | vPC state read | Needs the gate |

Semantics to freeze before any Nexus hop is decided (all UNKNOWN in the repository): router ACLs are **stateless**, so
the return direction must be evaluated against the reverse ACL and a Nexus hop is not a stateful unit for the
asymmetry check; implicit deny at the end of an ACL; order of ACL, PBR and routing on ingress; ACL behaviour on an SVI
for routed versus bridged traffic; the meaning of an FHRP virtual address as an attachment (a VIP corroborates, never
identifies — AGENTS.md identity law). Identity: serials and device identifiers are opaque; a vPC pair is a unit only on
both members' own evidence (one-sided peer claims stay one-sided).

### 2.5 Routers and firewalls already in Tufin

Routers in Tufin's list are outside the brief's three classes. The baseline reports how many sampled flows cross a
router hop; if that count is material, routers follow Nexus with the same form decision (Q3 applies). Firewalls are
already modelled (§1.1); their gaps are handled by the Phase B items, ordered by baseline triage (stage P7).

## 3. Accuracy definition and measurement

### 3.1 Principle

Tufin is a **second opinion, not truth**. A disagreement between Overwatch and Tufin is a question, answered by
evidence of higher grade than either tool (§3.6). Tufin output never feeds the Overwatch engine, never closes an
Overwatch UNKNOWN and never changes a verdict: the comparison stays independent (same rule as A6, where the device's
own answer is compared, not imported).

### 3.2 What is read from Tufin (candidates; form UNKNOWN)

Tufin's SecureTrack publishes a REST API with a topology path query (source, destination, service → the devices and
the rules on the path) and per-device policy analysis. The exact paths, parameters, response fields, version
differences and authentication form were **not read on an official page** for this draft: search results on
2026-12-15 showed only third-party mirrors and connector documentation, and the reference Tufin states is served by
each SecureTrack server itself. Everything about the API is therefore UNKNOWN until stage P1 reads the reference for
the customer's SecureTrack version.

Minimum fields the comparison needs from a Tufin path answer (to be confirmed present in P1; any one missing makes the
matching comparison level `NOT_EVALUABLE`):

| Need | Purpose |
| --- | --- |
| ordered list of devices crossed, as Tufin device references | hop sequence comparison |
| per device: ingress / egress interface or zone | hop placement comparison |
| per device: matching rule reference and its action | deciding-rule comparison |
| per device: NAT applied (before / after) | translation comparison |
| overall path verdict and Tufin's own "incomplete / unknown" markers | verdict comparison |
| per device: policy revision time used | evidence-age alignment |

Handling rules (proposed): dedicated read-only SecureTrack account; TLS validated against the bank CA; credential in
the existing encrypted store; one comparison run at a time; GET (or Tufin's documented read query) only; response
parsed in memory to opaque references and outcome codes, raw response discarded (raw-evidence law); no Tufin
response, path image or rule text stored or shown; rate and run ceilings set after measurement.

### 3.3 Device correlation

A Tufin device reference and an Overwatch unit are different identifiers; neither is cast, normalized or joined by
name (identity law; presentation identity ≠ security identity). Proposed method (Q6): a correlation table built by
local comparison of proven identifiers where both tools expose them (for example a vendor serial or management-plane
object UID compared as exact opaque strings, interface address sets compared locally), each pair recorded as `MATCH`
/ `MISMATCH` / `AMBIGUOUS` / `MISSING`, and confirmed by a `security_admin`. An unconfirmed or ambiguous device makes
every hop on it `NOT_EVALUABLE (DEVICE_CORRELATION)`. Rule correlation uses the vendor's own rule UID compared as an
exact opaque string; where Tufin exposes no vendor UID, the rule level is `NOT_EVALUABLE`. Values are never reported,
only relationships.

### 3.4 Comparison levels and outcomes

Each sampled flow (source host, destination host, protocol, destination port; synthetic example: `192.0.2.10` →
`198.51.100.20`, TCP 443) is evaluated by Overwatch Trace and by Tufin within one evidence window. Each level gets
`MATCH`, `MISMATCH` or `NOT_EVALUABLE` with a reason:

| Level | MATCH when | NOT_EVALUABLE when |
| --- | --- | --- |
| L1 hop sequence | same ordered set of correlated devices (ECMP: Tufin's devices are one of Overwatch's branches) | a device uncorrelated; either side truncated; Overwatch branch exits into a cloud (`EXITS_KNOWN_TOPOLOGY`) |
| L2 hop placement | per hop, same ingress and egress interface or zone (compared locally) | a side gives no interface / zone |
| L3 deciding rule | per firewall hop, same vendor rule UID and action | Overwatch rule withheld or hop UNKNOWN; Tufin gives no rule UID |
| L4 translation | per hop, same before / after tuple (compared locally) | either side marks NAT not evaluated |
| L5 verdict | same overall verdict among `ALLOWED` / `DENIED` | Overwatch `UNKNOWN` / `PARTIAL` / `ALLOWED_TO_EDGE`, or Tufin incomplete |

Flow outcome: `MATCH` when every evaluable level matches and L5 is evaluable; `MISMATCH` when any level mismatches;
`NOT_EVALUABLE` otherwise. An Overwatch UNKNOWN facing a Tufin decided verdict is **not a mismatch**; it is counted
separately as a decidability gap (`OVERWATCH_UNDECIDED`), with Overwatch's reason code. The reverse
(`TUFIN_UNDECIDED`) is counted the same way. Both are reported; neither is hidden in the agreement rate.

### 3.5 Metrics (all counts say what they count)

- **Coverage**: flows with L5 evaluable ÷ flows sampled, per stratum.
- **Agreement**: L5 `MATCH` ÷ L5 evaluable, and the same for L1-L4, per stratum.
- **Decidability**: Overwatch decided flows ÷ sampled, beside Tufin decided flows ÷ sampled.
- **Triaged error**: after triage (§3.6), confirmed Overwatch defects and confirmed Tufin divergences, as counts.
- Strata: by device classes crossed (firewall only, + F5, + ACI, + Nexus, + router), by firewall vendor, and by
  Tufin verdict.

Proposed parity criterion (Q8): on a fresh stratified sample, for every stratum the PO has onboarded,
(a) zero untriaged mismatches; (b) zero open confirmed Overwatch defects; (c) L5 agreement ≥ 95 % of flows both tools
decide; (d) Overwatch decidability no more than 10 percentage points below Tufin's. "Better than Tufin" is claimed per
stratum only when, additionally, triage confirms Tufin divergences that Overwatch got right, or Overwatch is UNKNOWN
with a named reason where Tufin gave a decided answer that triage shows unproven. Numbers are proposals; the PO sets
them.

### 3.6 Mismatch triage

Each mismatch gets one triage record (masked, outcome codes only). Evidence ladder, highest first:

1. **Device's own answer**: an approved A6 matcher on the hop (CP `ip route get`, PAN FIB / security / NAT match).
   Outranks both tools. Not available for LB, ACI or Nexus hops until a matcher is found, gated and approved.
2. **Official vendor documentation** for the semantic in question.
3. **Network team's documented path** for the flow (masked), recorded as `MATCH` / `MISMATCH`.
4. **Evidence age**: Tufin's policy revision time versus Overwatch's snapshot and inventory times. A difference that
   spans a policy change makes the flow `NOT_EVALUABLE (EVIDENCE_SKEW)`, re-run in a common window.

Triage classes: `OVERWATCH_DEFECT` (fix in Overwatch, with a golden test built from the masked case),
`TUFIN_DIVERGENT` (Overwatch kept; the case becomes a golden test proving the Overwatch answer), `EVIDENCE_SKEW`,
`MODEL_GAP` (an Overwatch UNKNOWN reason that should have fired but did not — treated as a defect), `SEMANTICS_UNKNOWN`
(neither side provable; becomes an UNKNOWN reason code in Overwatch, never Tufin's answer copied in).

Overwatch is never changed merely to agree with Tufin. A change needs evidence from rungs 1-3.

### 3.7 Storage, rights, masking

- Outcomes only, following the `path_validation` precedent (V188): run, flow (masked tuple), per-level outcome and
  reason, correlated unit references, triage class. No Tufin response, rule text, name or raw address beyond the
  existing masking rules. A new table needs a migration whose number is reserved at build time (none here). Q9.
- Every comparison and triage surface is masked for aiview; aiview may start comparison runs on masked inputs if the
  PO extends the 2026-10-04 diagnostic-read decision to Tufin (Q4).
- Every screen action has a CLI equivalent (PO P1 rule).

### 3.8 Standing checkpoint

A fixed sample (the parity sample plus every triaged mismatch) re-runs on a schedule (Q10) and on every engine
release; a flow that moves from `MATCH` to `MISMATCH` raises a regression for triage. The re-run never blocks a
release automatically (warn, do not refuse — PO 2026-11-18), but an untriaged regression blocks a parity claim.

## 4. Staged roadmap

Each stage is its own build with `SCOPE → AUDIT → CONTRACT → IMPLEMENT → TARGETED_TEST → REGRESSION → HUMAN_REAL_ENV
→ STATE_UPDATE → HANDOVER`. Network-facing stages stay `AUTOMATED_VALIDATED` until their real-environment step. Sizes
are engineer-days, excluding PO and team time; TS-step sizes are those of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` §6.

| Stage | Content | Depends on | Size | Done when |
| --- | --- | --- | --- | --- |
| P0 | PO answers Q1-Q16; decision record amending DR-1 (Q1) and recording Tufin as validation oracle | this draft | — | a RATIFIED record in `docs/design/` closes C-1, C-2, C-5 and names the answers |
| P1 | Tufin oracle access: security review of the new credential boundary; read the SecureTrack API reference for the customer's version (A0 style: every field used graded HIGH / MEDIUM / UNKNOWN); exact-request gate document; PO approval; one measurement run (counts and field presence only); read-only reader with the handling rules of §3.2; device correlation (§3.3) | P0 | 6 | measurement record committed; correlation table populated and confirmed for the sampled devices; reader pinned to the approved request set by an architecture test |
| P2 | Baseline: stratified sample (Q7) run through today's Trace and Tufin; levels, metrics, triage of every mismatch | P1 | 3 + PO / team | baseline report: per-stratum coverage, agreement, decidability; every mismatch triaged; device-class crossing counts that fix the onboarding order (§2.1) |
| P3 | T1 vendor-semantics freeze (F5, Citrix, ACI PBR) and `PATH_ANALYSIS_DESIGN.md` amendment; T2 topology-source registry | P0 (P2 for ordering only) | 3 + 5 | T1 document FROZEN; registry merged with `TS-1` / `TS-2` architecture tests green |
| P4 | F5: T3 measurement, exact-literal approval, T4 reader, T7 Trace LB hops | P3 | 1 + 4 + 6 | F5 stratum re-measured against Tufin: criteria (a)-(d) of §3.5 met, or every gap named as an UNKNOWN reason with a PO-accepted triage |
| P5a | ACI: T3, T6 reader, T8 fabric routing and redirect overlay | P3 | 1 + 5 + 6 | ACI stratum (routing and redirect) re-measured; redirect target derived by address (never by list); criteria as P4 |
| P5b | ACI contract evaluation: A0-style freeze of contract semantics (§2.3), evaluator, `FABRIC_CONTRACTS_NOT_EVALUATED` removed where the freeze covers the case | P5a | 3 + 7 | contract-level L3/L5 agreement on the ACI stratum meets the criteria; unfrozen constructs stay named UNKNOWN |
| P6 | Nexus: integration-form decision (Q3), NX-OS vendor-semantics freeze (§2.4), gate document and measurement, reader, `router` hop kind with stateless ACL evaluation | P0, P2 | 3 + 3 + 6 + 7 | Nexus stratum re-measured; criteria met; vPC / FHRP identity tests green |
| P5c | Citrix: T5 reader on the T7 LB hop | P3 | 4 | T9 comparison with the team's documented paths for PO-chosen flows (no Tufin oracle, C-4) |
| P7 | Firewall-side gaps ordered by P2 triage counts: B2 return-gateway candidates, B4 VSX binding, B1 UDP / ICMP validation, B3 NAT sets, ASA / FortiGate NAT | P2 | per Phase B | each item: the triaged mismatches it explains re-run to `MATCH` or a named UNKNOWN |
| P8 | Parity declaration: fresh stratified sample; real-environment validation (T9) | P4-P7 as onboarded | 2 + PO | §3.5 criteria met on the fresh sample for each onboarded stratum; status `REAL_ENV_VALIDATED` for those strata; standing checkpoint (§3.8) scheduled |

Recommended first move after P0: P1 and P3 in parallel (disjoint: one is a reader for Tufin, the other a semantics
freeze and a registry), then P2 before any reader for F5 is built, so the baseline exists before the first change.

## 5. Questions for the PO

| # | Question | Recommendation |
| --- | --- | --- |
| Q1 | Record the 2026-12-15 direction: Overwatch owns its path engine; Tufin is a validation oracle (second opinion), not the path authority. This amends DR-1 and closes the reported DR-1 contradiction. | Yes: a new decision record that supersedes DR-1's "consume Tufin paths" clause and keeps its "missing evidence stays UNKNOWN" clause |
| Q2 | Does "onboard into inventory" change the 2026-11-14 decision that F5, Citrix and APIC are topology sources with no inventory? | No: keep topology sources; revisit only if the baseline shows an inventory fact (HA state, health) causes mismatches |
| Q3 | Cisco Nexus (and routers): enrolled read-only network devices on the existing SSH transport with inventory reads for VRFs, interfaces, routes and FHRP state plus ACL sections; or a fourth topology-source kind | Enrolled read-only devices on the existing transport (runtime routes fit the inventory plane; diagnostic-path law prefers the existing path); inventory reads only, no backup or compliance in the first step |
| Q4 | Tufin access: a dedicated read-only SecureTrack account, bank-CA TLS, each exact request approved after measurement; may aiview start masked comparison runs? | Yes to all four |
| Q5 | Confirm that Tufin output is never an input to Trace (never closes an UNKNOWN, never sets a next hop) | Yes |
| Q6 | Device correlation: local comparison of proven identifiers plus `security_admin` confirmation, uncorrelated devices `NOT_EVALUABLE` | Yes |
| Q7 | Sample: size, source and strata | 200 flows to start, about 40 per stratum, chosen by the PO with the network team; flows from cutover-assessment uploads may be used as candidates |
| Q8 | Parity criteria (§3.5): zero untriaged mismatches, zero open confirmed defects, ≥ 95 % L5 agreement where both decide, decidability within 10 points of Tufin | Accept as the starting thresholds; review after P2 |
| Q9 | Store comparison outcomes in a table (outcomes only, like `path_validation`), or only inside a generated report | Table, so the standing checkpoint can detect regressions |
| Q10 | Standing checkpoint cadence | Weekly re-run of the fixed sample and on every engine release |
| Q11 | Which F5 pair and which APIC fabric come first (2026-11-14 Q3 said one of each) | The pair and fabric crossed by the most baseline flows |
| Q12 | Add ACI contract evaluation (P5b) to the topology-source scope, beyond PBR | Yes, as its own freeze after P5a |
| Q13 | ACI endpoint reads (`fvCEp` / `fvIp`) for address-to-EPG classification | Not now; measure the share of mismatches caused by shared bridge domains in P2 first |
| Q14 | Citrix ADC: keep it in the plan without a Tufin oracle; ask the team whether Tufin monitors Citrix at all | Yes; ask the team |
| Q15 | Priority: raise `topology_sources_apic_citrix_f5` and the baseline-driven Phase B items from P2 to P1 to match this P1 direction | Yes for topology sources; Phase B items by P2 triage counts |
| Q16 | Answers still pending from the 2026-11-14 Q12 (endpoint security groups, preferred group, multi-site, DSR, Citrix cluster): who chases them with the network team, and by when | The PO asks the team before P3 starts; until then the affected paths stay UNKNOWN |

## 6. Not in this plan

IPv6; load-balancer member health and persistence; F5 AFM and other non-LTM modules; iRule bodies; any write to any
device, fabric or Tufin; Tufin SecureChange (change workflow); the Estate view (stopped, PO 2026-11-23).

## Sources

Repository documents and source files are cited inline. Tufin API: search on 2026-12-15 returned only third-party
material (an OpenAPI mirror, connector documentation) and Tufin knowledge-centre pages that were not read in full;
no claim in this draft rests on them. The official reference is to be read in stage P1.
