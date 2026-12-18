# Policy Insights: rule cleanup and consolidation workflows (design)

## Status

**DRAFT (2026-12-18). Not implementation authority.** Written from a PO request of 2026-12-18 (section 0) and extended
the same day with timed-rule workflows (Flow 6) and a sector NSPM / vendor feature comparison (sections 9, 11, 12, 16).
This design adds to the frozen Policy Insights documents and contradicts none of them. Where it needs one of them
changed, it names the change as a proposed amendment (section 13) and a PO question (section 15). Until the PO answers
and freezes it, nothing here authorizes code, a migration, a route, a report template change, a device command, a gate
row or any device write.

Read before this document, and built on:

| Document | Status | What this design takes from it |
|---|---|---|
| `POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` | Part R FROZEN, Part W DRAFT -- DO NOT FREEZE | Action queues, basket, proposal ledger, `POL-01`, passive observation (Part R); the future write path and its gates W-G1..W-G10 (Part W) |
| `PO_DECISION_RECORD_2026_12_07_POLICY_INSIGHTS_PART_R.md` | RATIFIED | Part R approved; 180-day Unused default; `security_admin` approves alone; Part W prohibited |
| `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` | FROZEN | Steps S1-S12; section 8 (S12 merge proposal shape); section 9 (rule label, counters as the manager reports them, one screen) |
| `RULE_OBJECT_USAGE_CONTRACT.md` | FROZEN | Rule object usage, object states `USED` / `NOT_SEEN` / `NOT_AUDITABLE` / `UNKNOWN` |
| `RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md` | FROZEN (despite the file name) | The daily usage ledger, covered days, D1 = 90 covered days, I13, I14, ledger I11 |
| `ROU_CHECK_POINT_SPLUNK_EXPORT_MEASUREMENT_2026_11_30.md` | Measurement record | The Check Point Splunk column preset |
| `RULE_RECERTIFICATION_CONTRACT.md` | DRAFT rev 2.2 | Owner review, KEEP / REMOVE / MODIFY, verification by the next collection (context only, not authority) |
| `PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md` | RATIFIED | Q7: "a human-readable change list first; vendor command scripts need a separate later decision; policy writes stay unapproved" |
| `ZONE_MATRIX_CONTRACT.md` | FROZEN | Bank CIDR segmentation matrix, four-eyes published versions, `ZM-01` auditor report, ended-schedule `NOT_APPLICABLE` rule (2026-12-12 note) |
| `PATH_ANALYSIS_DESIGN.md` | FROZEN | Multi-hop IPv4 route, NAT and security-policy trace, return-path check, A6 device validation (`V188`) |

Code read on `main`:
- Policy & Insights (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/`, `ui2/platform-core/.../policy/`,
  `ui2/worker-policy/`): `PolicyInsights`, `PolicyHygiene`, `PolicyRuleMetrics`, `PolicySchedule`, `CheckPointSchedule`,
  `PolicyScheduleExpiry`, `PolicyScheduleState`, `PolicyRuleQuery`, `PolicyMerge`, `PolicyMergeShape`,
  `PolicyProposalMerges`, `PolicyPartialShadow`, `PolicyReorder` (safe reorder), `PolicyUnionCover`,
  `PolicyRecertificationBridge`, `PolicyProposalService`, `PolicyProposalObservation`, `RuleVersion`,
  `PolicyDisabledRuleFacts`, `PolicyDomainIndex`, `PanObjectInsights`, `PolicyInsightsUnusedMember`,
  `PolicyInsightsObservedNarrower`, `PolicyInsightCounts`, `PolicyInsightFleetReader`, `PolicyInsightTrend`,
  `PolicyInsightChangeTrace`, `PolicyLookup`, `CutoverAssessment`;
- Adjacent policy, segmentation, trace and compliance planes: `ZoneMatrixEvaluator`, `ZoneMatrixPolicyBridge`,
  `ZoneMatrixRunService`, `ZoneMatrixEvidenceReport` (`ui2/service/.../zonematrix/`), `PathEngine`, `HopPolicyEvaluator`,
  `HopNatEvaluator`, `PathValidationPlanner` (`ui2/service/.../pathanalysis/`), `ComplianceFramework`,
  `CheckPointComplianceCatalog`, `PaloAltoComplianceCatalog`, `FortinetAsaComplianceCatalog`
  (`ui2/worker-compliance/`);
- Persistence, reports & UI: migrations V120/V208 (rule history & change actor), V188 (path validation), V216/V220/V267
  (zone matrix), V344 (proposal ledger), V353 (`POL-01`), V364 (unused threshold setting), V406 (counter samples), V411
  (insight counts); `ReportTemplate` (`RPT-02`, `ZM-01`, `ACI-01`, `ADM-01`, `POL-01`), `PolicyProposalReportBuilder`;
  frontend `product-modules/policy/policyInsightActions.ts`.

Examples are synthetic only (`FW-TANGO-04`, `192.0.2.x`). No device command was run and no device or host was reached
for this document.

## 0. The PO request (2026-12-18)

Verbatim (Turkish), as the PO wrote it:

> 1- Kural hitcountu x gün eski ise disable etme, silme akışı, önce politika seçerim raporlar, aksiyon olarak disable ve
> silme olur,
> 2- Shadow kurallar için şu an olduğu gibi politika paketi içinde öneriler gelir seçerim disable, delete yada reorder bir
> üstüne taşıma yani
> 3- Kural konsolidasyonu, bir politika paketindeki kurallar Kaynak, hedef, servis ve aksiyon kriterlerince değerlendirilir
> (süreliler dahil edilmez asla)
> Merge edilebilir alanlar merge edilerek 2 kural yerine yada 3 kural yerine tek kural yazılır. Bu kural yazılırken diğer
> üçünün en üstüne yazılır ve diğerleri disable edilir. Ya da ilk adım yeni kural yazılır, diğerleri 1 hafta sonra
> disable edilir. 1 hafta sonra silinir gibi bir akış olabilir.
> - Userli kurallar ile düz kurallar birleştirilmez.
> \* Comment kısımları birbirinin sonuna arada boşluk olarak eklenir 12312413 51231241 gibi. asla bunlar birbirine
> yapışmaz. Palo alto için Comment kısmı kadar / ya da description Name tarafında bu girdiler varsa bunlar da aynı şekilde
> yeni kuralda birleştirilir.
> 4-Kullanılmayan obje temizliği
> 5- Splunk logu verip Kullanılmayan obje tespitinin yapılması.
> Tüm bu işler için Kapsam > Seçim > Aksiyon > Rapor > Aksiyon.n > Rapor.n şeklinde raporlar oluşturulması
> ve insightta yaptığımız benim unuttuğum ekstra varsa ... burayı artık iş bitirecek noktaya getirelim

English translation:

> 1- If a rule's hit count is X days old: a disable and delete flow. First I select a policy, it reports; the actions are
> disable and delete.
> 2- For shadowed rules, as today, proposals come within the policy package; I choose disable, delete or reorder, that
> is, moving it above.
> 3- Rule consolidation: the rules in a policy package are evaluated by the source, destination, service and action
> criteria (time-limited rules are never included).
> The mergeable fields are merged, and one rule is written instead of 2 or 3 rules. This rule is written above the
> others, at the top, and the others are disabled. Or, as a first step the new rule is written, the others are disabled
> one week later, and deleted one week after that; a flow like this could work.
> - Rules with users and plain rules are not merged together.
> \* The comment fields are appended one after the other with a space between them, like 12312413 51231241. They are
> never glued together. For Palo Alto, as with the comment field, if these entries exist in the description or the name,
> they are combined in the new rule in the same way.
> 4- Unused object cleanup.
> 5- Detecting unused objects by supplying a Splunk log.
> For all these jobs, reports are created in the form Scope > Selection > Action > Report > Action.n > Report.n,
> and if there is anything extra we built in Insights that I have forgotten ... let us now bring this to the point where
> it gets the job done.

Follow-up PO directives (2026-12-18, verbatim, Turkish):

> Ayrıca Süreli kural tespiti bu kurallara işlem yapma da insighta dahil olmalı. Ve Tufinle de karşılaştır sektörün
> önemli nspm çözümleriyle de burada eklenecek feature varsa orayı da kontrata dahil edip tek seferde aradan çıkartırız.

> Zaten çoğunu cover ettik bu insight tarafını düşünürken getir, ne eksik ne fazla çıkartalım ve adım adım ilerleyelim
> artık.

English translation:

> Also, timed-rule detection and taking action on those rules must be included in Insights. And compare it with Tufin
> and with the sector's major NSPM solutions too; if there is any feature to add here, we will include that in the
> contract as well and get it out of the way in one go.

> We already covered most of it when thinking through this Insights side; bring it in, let us lay out what is missing
> and what is extra, and move forward step by step now.

## 1. In short

- Almost every finding the PO names already exists on `main`: the Unused queue (I10), the Shadowed queue (I1-I4), safe
  reorder (I7), adjacent merge candidates (I5) with the S12 merge shape, expired and expiring-soon timed rules (I9),
  disabled rules with disabled-since age (I8), broad rules (I6), unused and duplicate objects (I11, I12), and log-based
  unused members, observed-narrower ranges and unused objects (I13, I14, ledger I11). Proposals are stored, approved and
  reported (`POL-01`), and a later collection marks them observed.
- What is missing is the **job**: a record that carries one cleanup from the first choice to the last observed change,
  over several stages and weeks, with a report at every stage that points to the report before it. Section 3 defines
  this **cleanup run** (`Scope > Selection > Action.1 > Report.1 > ... > Action.n > Report.n`), shared across every
  included flow.
- Core flows 1-6 (sections 4-9):
  - **Flows 1 & 2** (unused rules, shadowed rules): staged disable-then-delete with a hit check between stages, plus
    proven `I7` safe reorder on shadowed overlaps.
  - **Flow 3** (consolidation): merges of 2 to 5 rules differing in source, destination or service into one new rule
    above the top-most member, with a staged lifecycle (A or B), carried text/tags, and an observation matcher that
    recognizes the newly created rule (`CREATED_OBSERVED`). Timed rules stay unconditionally excluded.
  - **Flows 4 & 5** (unused objects `I11`, Splunk log-based unused members `I13` and ledger `I11`): object-scope
    proposals with multi-stage group-to-member cascade and cell-member removal.
  - **Flow 6** (timed / scheduled rules, section 9): Check Point `time`/`time-group` and Palo Alto `schedule`
    detection across expired, expiring within `N` days, bounded daily-hours windows (settling and closing the open
    `policy_insights_onetime_hours_range_schedule` question), open-ended recurring schedules, and unknown schedules;
    staged disable/delete on expired rules, expiring-soon reports, and `EXTEND_SCHEDULE` as a W0-only change plan with
    a shared-schedule safety check.
- **NSPM / vendor benchmark and gap flows 7-13** (sections 11-12): comparing Overwatch (`main` + this design) against
  Tufin, AlgoSec, FireMon, Skybox, Check Point native and Palo Alto native confirms Overwatch already covers most of
  the NSPM hygiene, segmentation (Zone Matrix), multi-hop trace, log-usage and PCI-DSS / CIS compliance surface, while
  adding formal soundness and coverage honesty others lack. Of the remaining Insights-fitting gaps (scoped as Flows
  7-13), four are recommended to **include now** in this contract -- **Flow 7** (long-disabled rule deletion `I8`),
  **Flow 8** (duplicate object consolidation `I12`), **Flow 9** (broad-rule risk ranking `S8` + staged catch-all
  narrowing from `I14` after ledger real-env `L10`), and **Flow 10** (read-only pre-change what-if check for a planned
  rule) -- and three are recommended to **defer** (Flow 11 Palo Alto port-to-App-ID migration, Flow 12 throughput
  reordering, Flow 13 object renaming).
- **No device write is possible today.** Every disable, delete, reorder, create or object removal on a device is a
  configuration write (`CLASS_3_CONFIGURATION_WRITE`, and `CLASS_4_POLICY_DEPLOYMENT` for the install), prohibited by
  `AGENTS.md`. Section 10 sets out **W0** (Overwatch writes the approved plan, the administrator applies it, Overwatch
  verifies after the next collection) and **W1** (Overwatch applies it through the gated Part W path, after a new PO
  decision record). **Recommendation: W0 for all included flows now**; W1 only through the Part W gates, with "disable
  an unused rule" as the first pilot candidate, and `EXTEND_SCHEDULE` remaining W0 change-plan only permanently.
- One defect found while reading the code: the passive observation of `MERGE_RULES` still expects the older merge model
  (the surviving rule keeps its identity and the merged rule disappears). An administrator who applies the S12 shape
  (new rule, members disabled) gets `DRIFTED` or `PENDING`, never `MERGE_OBSERVED` (section 6.8).
- Section 15 collects every PO question (`Q1-Q34`, recommended answer first) so **one poll settles the whole contract**,
  and section 16 ends the document with a **12-step delivery plan** ordered by value to the PO, placing all read-only
  detection and report steps before multi-stage W0 run steps, and all W0 steps before any write-boundary step.

## 2. What already exists (shared building blocks)

| Building block | On `main` | Where |
|---|---|---|
| Insight types I1-I14 for Check Point and Palo Alto, grades `PROVEN` .. `NOT_EVALUABLE` | Yes | `PolicyInsights` (`VENDORS = CP, PAN`) |
| Six action queues (Expired, Disabled, Shadowed, Unused, Broad, Reorder & merge) plus Objects and Not evaluated cards; cards equal rows | Yes | `policyInsightActions.ts`, next-phase design 9.2 |
| Basket across pages; one option per rule per proposal (deduplicated by rule key) | Yes | Part R 2.3 |
| Stored proposals `DRAFT -> SUBMITTED -> APPROVED / REJECTED / WITHDRAWN`, pinned `ruleHash` + `objectsHash`, `409 RULE_CHANGED_WHILE_REVIEWING`, immutable once approved | Yes | V344, `PolicyProposalService`, `RuleVersion` |
| Option kinds `DELETE_RULE`, `DISABLE_RULE`, `REORDER_RULE`, `MERGE_RULES`, `KEEP_WITH_REASON` | Yes (closed by a V344 CHECK) | V344, `PolicyProposalService.OPTIONS` |
| Passive observation after a complete collection (`DISABLE_OBSERVED`, `REMOVAL_OBSERVED`, `REORDER_OBSERVED`, `MERGE_OBSERVED`, `KEPT_INVALIDATED`, `DRIFTED`) | Yes; the merge case has the defect of 6.8 | `PolicyProposalObservation` |
| `POL-01` report (PDF, CSV, formatted XLSX), proposal mode or queue mode | Yes | `ReportTemplate.POL_01`, `PolicyProposalReportBuilder` |
| S12 merge shape: new rule at the top-most member, members disabled (never deleted), carried name/comment/description joined by one space | Yes, pairs only | `PolicyMergeShape` |
| Unused threshold: one installation setting (default 180 days), view pills 90/180/365/Custom | Yes | V364, next-phase S3 |
| Check Point counter samples (history of hit counters per collection) | Built, sampling **off** until the PO switches it on | V406, S7 build record |
| Disabled-since age and last modifier for disabled rules | Yes | `PolicyDisabledRuleFacts` (V120, V208) |
| Last recorded change of each rule a finding names | Yes | `PolicyInsightChangeTrace` (S9) |
| Stored counts per package per collection, fleet overview, trend | Yes | V411, S4-S6 |
| Usage ledger from daily Splunk uploads; I13, I14, ledger I11 | Yes (automated tests; not real-environment validated) | ledger amendment L9, `PolicyInsightsUnusedMember`, `PolicyInsightsObservedNarrower` |
| Recertification bridge | Seam only, `UNWIRED`; no badges render | `PolicyRecertificationBridge` |
| A record chaining several proposals and reports of one cleanup over weeks | **No** | section 3 |

## 3. The cleanup run: Scope > Selection > Action > Report > Action.n > Report.n

### 3.1 What a run is

A **cleanup run** is one job of one flow (sections 4-9 and 12) on one scope. It is a stored record that chains every
step of the job. It holds identifiers, closed words, counts, dates and digests only; names and addresses stay in the
stored snapshot and in the proposals, and reach a masked role only through `PolicyPrivacy`.

| Step | What the operator does | What the run records |
|---|---|---|
| **Scope** | Picks the flow and the scope: one package (flows 1-3, 5-7, 9, 10) or one object scope (flows 4, 8); sets the flow's parameters (threshold days, expiring horizon days, lifecycle option A or B, waiting days). Start point: the fleet overview (S5) or the package's Insights tab. | Flow kind, scope ids, vendor, the snapshot pin (`collected_at`, complete or not, SHA-256), the counter collection time, the parameters. |
| **Selection** | Ticks the candidates in the flow's queue and chooses an option per candidate. Excluded candidates stay listed with their reason. | Candidate count, selected count, excluded count by closed reason, and a selection digest (SHA-256 over the ordered rule keys, pinned hashes and options). |
| **Action.1** | Approves stage 1. Stage 1 is a normal Part R proposal (V344), linked to the run. | Proposal id, proposal digest, approver, approval time. |
| **Report.1** | Generated at approval of stage 1. It is the change plan the administrator applies (W0). | Report run id and the SHA-256 of the report bytes. |
| *(between stages)* | The administrator applies the plan outside Overwatch (W0). Overwatch observes the next complete collections, waits, then runs the stage gate (3.4). | Observation results per item, the observing collection time, the stage gate result per item. |
| **Action.n** | Approves stage n, built from the items that passed the gate of stage n-1 (held items are listed and may be overridden with a reason). | Same as Action.1, plus the id of stage n-1. |
| **Report.n** | Generated at approval of stage n. It opens with the observed outcome of stage n-1, then the plan of stage n. | Same as Report.1, plus the id and digest of Report.n-1. |
| **Final report** | Generated when the last stage is observed, or when the run is closed early. | Same, with the closing state. |

Each report names the report before it (its run id, generation time and SHA-256), so the chain can be checked from the
last report back to the first. A report that is printed again is labelled "reprint of Report.n" and carries the same
digest references; it does not replace the stage report in the chain. Report artefacts are kept 30 days (Reports R1);
the run keeps the digests while the run exists, and a report whose previous artefact has expired says so ("previous
report expired; recorded digest ...") instead of hiding the link.

An optional **Report.0** (candidate report) is the existing `POL-01` queue-mode report printed at Scope. When printed from
inside a run it is recorded as Report.0 and Report.1 refers to it. This covers the PO's "first I select a policy, it
reports".

### 3.2 Report content (common to all flows)

Every stage report is a `POL-01` document (same masking, same formats) with a run block added:

1. **Run header:** run id, flow, scope (package or object scope, vendor), stage n of planned m, lifecycle option,
   generated at and by, `MASKED` or `RAW`, the previous report's id, time and SHA-256.
2. **Evidence age:** the snapshot `collected_at` the stage was built on, whether it was complete, the counter collection
   time, and for flow 5 the ledger's covered-day window. Every age is the age of the evidence, never the click time.
3. **Outcome of the previous stage** (from stage 2 on): per item the observation word (`DISABLE_OBSERVED`,
   `REMOVAL_OBSERVED`, `REORDER_OBSERVED`, `CREATED_OBSERVED` (new, 6.8), `EXTEND_OBSERVED` (new, 9.3),
   `REPLACE_OBSERVED` (new, 12.2), `NOT_OBSERVED_YET`, `DRIFTED`), the collection that observed it, and the stage gate
   result (3.4).
4. **This stage's plan:** the ordered change list (the existing `POL-01` change-board table), per item the evidence the
   choice rests on and its warnings.
5. **Held and excluded items:** every item that did not pass the gate or was excluded, with its closed reason and
   count; an override shows who overrode it and that a reason was given (the reason text itself is `RAW` only).
6. **What happens next:** the earliest date of the next stage (observing collection time + waiting days) and its
   preconditions.
7. **Coverage honesty block** (existing): rules decided, not evaluable by reason; `+N more` on every capped list.
8. **Fixed sentences** (existing), plus for W0: "Overwatch has not changed any firewall or management server. The
   administrator applies this plan; Overwatch verifies it from the next complete policy collection."

### 3.3 Run states

`OPEN` (Scope and Selection being edited) -> `STAGE_APPROVED` (Action.n approved, Report.n issued) -> `WAITING_OBSERVATION`
-> `WAITING_PERIOD` (observed; the waiting days run from the observing collection) -> `GATE_READY` (the gate ran; Action.n+1
can be built) -> ... -> `CLOSED_COMPLETE` | `CLOSED_PARTIAL` (closed with items held or not observed) | `CANCELLED` (with a
reason; stages already approved stay valid and are listed).

A run whose scope gets a newer snapshot keeps working: each stage re-pins its items against the latest complete
snapshot, and an item whose `ruleHash` or `objectsHash` changed since the previous stage is held as `DRIFTED` (fail
closed), never carried silently.

### 3.4 The stage gate (between Action.n and Action.n+1)

Run for every item before it may enter the next stage. Each check gives `PASS`, `HOLD` (with a closed reason) or
`UNKNOWN` (with a closed reason; treated as `HOLD`).

1. **Observed.** The item's change of stage n was observed in a complete collection. Incomplete collections never
   conclude anything (existing rule).
2. **Waited.** At least the waiting period (default 7 days, PO question Q5) has passed since the observing collection.
3. **Unchanged.** The rule's `ruleHash` and `objectsHash` equal the hashes observed after stage n (for a disabled
   member, the hash of its disabled state).
4. **No new hits.** The rule shows no new hit since the observing collection:
   - a new hit is proven when the reported last-hit time is later than the observing collection time, or when the hit
     count increased;
   - no new hit is shown when the count did not increase and the last-hit time is not later; for Check Point a
     **decreasing** count is not treated as a reset: the vendor research record (S7, section 3.3 row 3.2) says counts
     can decrease as old data leaves the retained period, so the gate words it "count decreased" and still looks at
     the last-hit time;
   - no counter returned, a Palo Alto target that did not answer, or an unreadable date: `UNKNOWN`.
   The comparison uses the run's own per-stage pins (hit count, last hit, source, collection time, stored with the run)
   and, where the PO has switched on counter samples (Check Point, V406), the samples between the two collections.
5. **Still in the expected state.** A disabled member is still disabled; a deleted rule is still absent; a new merged
   rule (flow 3) is still present, enabled and unchanged.

A `HOLD` is a warning, not a refusal (PO 2026-11-18): the item is left out of the next stage by default, and the operator
may put it back with a reason; the report lists the override. Security and integrity refusals stay (RBAC, `aiview`,
unknown rule, digest race).

### 3.5 Storage (needs PO approval and one migration)

One new table pair beside the V344 proposal ledger: `policy_cleanup_run` (header: run id, flow, scope, vendor, parameters,
state, created/closed by and at) and `policy_cleanup_run_step` (append-only: step number, kind, proposal id, report run
id, report SHA-256, previous step id, per-item gate results as closed words and counts, per-item hit pins as numbers and
dates). The V344 tables stay unchanged except that a proposal gains an optional link to its run step (or the link lives
only in the run step; to be fixed in the contract). The migration number comes from `reserve-migration.sh` when a lane
builds it; no number is taken here. Retention: like the proposal ledger (kept while the policy exists).

Authorization: creating and advancing a run is `policy_proposal_write`; approving a stage is `policy_proposal_approve`
(`security_admin`); reading a run and its reports is `policy_read` and `report_read`, masked for `aiview`. No new device
action exists.

## 4. Flow 1: rules not hit for X days (disable, then delete)

### 4.1 Exists

- The Unused queue: I10, `SUPPORTED`. A rule is unused when the manager's last-hit date is older than the threshold at
  collection time, or when it has zero hits and no last-hit date (next-phase design 9.2). Threshold: installation
  setting, default 180 days, pills 90/180/365/Custom.
- Sub-lists: old last hit; zero hits; "no counter returned" shown apart, never as unused.
- The usage ledger's per-rule log evidence on the Unused queue, including a flag for "unused by the counter but seen in
  the logs".
- The Check Point zero-hit and retention caveat on the Unused view.
- Proposal options `DISABLE_RULE` (default) and `DELETE_RULE` (warned); `POL-01`; `DISABLE_OBSERVED` and
  `REMOVAL_OBSERVED`.

### 4.2 Missing

- A two-stage job: disable now, delete after the waiting period, with the gate of 3.4. Today one proposal holds one
  option per rule, so disable-then-delete needs two proposals that nothing links.
- A warning for **recently created rules**: a rule first seen in rule history fewer than X days ago can show zero hits
  only because it is new. Rule history (V120) gives the first observed time; the selection should warn (never refuse)
  and say "first observed N days ago (evidence: rule history)". Where history does not reach back far enough, the
  warning says "first observation UNKNOWN".
- A note in the selection that real-environment evidence exists of a counter gap: the S2 result record lists Check
  Point rules with no Overwatch hit in 90 days but a hit in the customer's other tool. This is why the default is
  disable first.

### 4.3 Chain

| Step | Content |
|---|---|
| Scope | One package; threshold X days (default the installation setting); waiting days (default 7). Report.0 optional: the Unused queue as `POL-01` queue mode. |
| Selection | Rows of the Unused queue. Per rule: **Disable, then delete** (default), **Delete now** (warned: "behaviour may change; counters do not prove zero seasonal need"), **Keep with reason**. Pre-excluded with counts: no counter returned, target missing, already disabled (they belong to Flow 7, the Disabled queue), rules with a schedule (they belong to Flow 6, the Timed / Expired queue). Warnings: seen in logs, first observed less than X days ago, Check Point retention caveat. |
| Action.1 / Report.1 | Stage 1 proposal: `DISABLE_RULE` for staged rules, `DELETE_RULE` for delete-now rules. Report.1 lists per rule the hit count, last hit, counter source and collection time, the log flag, the chosen option and the plan. |
| Gate 1 -> 2 | 3.4 for every staged rule: disable observed, waiting days passed, rule still disabled and unchanged, no new hits. |
| Action.2 / Report.2 | Stage 2 proposal: `DELETE_RULE` for the rules that passed. Report.2 opens with the stage 1 outcome (disable observed or not, gate result per rule) and lists held rules. |
| Final report | Removal observed per rule; counts: selected, disabled, deleted, held, kept, not observed. |

## 5. Flow 2: shadowed rules (disable, delete, or move above)

### 5.1 Exists

- The Shadowed queue with three sub-lists: Redundant (I1, and I3 with the same action, `PROVEN`, no behaviour change),
  Conflict (I2, and I3 with a different action or an Apply Layer rule), Partly shadowed (I4, linked to the I7 safe
  reorder result).
- Options `DELETE_RULE`, `DISABLE_RULE`, `REORDER_RULE` (move above the covering or overlapping rule), `KEEP_WITH_REASON`,
  with warnings on non-proven choices.
- Safe reorder I7: a proven move of an I4 rule above the broad rule it overlaps, `SAFE` (no behaviour change) or
  `SAFE_INSPECTION_CHANGES`; stacked preview of a ticked subset; Check Point "allow moves across sections" toggle.

### 5.2 What each option means (plain words, from the engines)

| Finding | Delete or disable | Move above |
|---|---|---|
| Redundant (I1, I3 same action) | No verdict change for stored intent: the rule is never reached. Recommended. | Verdict unchanged for its traffic; its log or profile setting may then apply instead of the covering rule's ("verdict-safe, inspection changes" unless the settings are equal). Rarely useful. |
| Conflict (I2, I3 different action) | No verdict change: the rule is never reached. But the rule may express an intent that was never enforced; deleting it drops that intent. Warned. | **Changes behaviour**: the rule's own action starts to apply to its traffic. This is the fix when the rule is the intended one. Warned "behaviour changes". |
| Partly shadowed (I4) | **Changes behaviour** for the part not covered by earlier rules. Warned. | When I7 proves the move `SAFE`: no behaviour change; when `SAFE_INSPECTION_CHANGES`: verdict unchanged, settings change; otherwise not offered as safe. |

### 5.3 Missing

- The staged option "disable, then delete after the waiting period" (same as flow 1), offered as default for conflict
  and partly shadowed rules; "delete now" stays the default for `PROVEN` redundant rules.
- A contradiction check: a rule proven fully shadowed (I1, I2, I3) cannot be hit in stored intent. If its counter shows
  a hit after the snapshot's collection time, stored intent and the gateway disagree (installation state is not
  verified). Selection and the gate show this as "shadowed but hit" and hold the item by default.
- Default move target for I1 and I3: above the first covering rule (I3: the earliest rule of the covering set); today the
  operator picks the target.

### 5.4 Chain

| Step | Content |
|---|---|
| Scope | One package. Waiting days (default 7). |
| Selection | Shadowed queue rows; per rule Delete now / Disable, then delete / Move above / Keep with reason, defaults as in 5.3. Move above for I4 uses the stacked I7 preview of the ticked subset. |
| Action.1 / Report.1 | Stage 1: deletes, disables and moves. Report.1 carries per rule the covering rules (`+N more`), the proof grade, the behaviour-change word and the plan; moves get the before/after order appendix. |
| Gate 1 -> 2 | Only for staged rules: 3.4, including the "shadowed but hit" check. Moves need only observation (`REORDER_OBSERVED`); no second stage. |
| Action.2 / Report.2 | Deletes of staged rules that passed. |
| Final report | Observed removals and moves; held items. |

## 6. Flow 3: rule consolidation (several rules become one)

### 6.1 Exists

- I5: two **adjacent** enabled rules of one section that differ in exactly one cell and have the same full effect
  signature (action, logging, profile settings, install-on). Anchors are never merged: a rule with a **user**,
  application or **time** constraint, an unresolved object, an auto-generated flag, a negated cell, an Apply Layer rule.
- Proposal merges after proven moves (`PolicyProposalMerges`): chains merge pair by pair.
- S12 shape (`PolicyMergeShape`, next-phase design section 8): new rule at the position of the top-most member; the
  differing cell is the union; all members disabled, never deleted; carried name, comment and description joined by one
  space, empty values skipped, never truncated; the description adds "Merged from rules <ids>"; vendor field limits
  `UNKNOWN` and flagged; rollback line; "new rule starts without usage history".

### 6.2 Missing

- Groups of more than two rules in one shape: today the proposal view marks a chained pair `CHAINED_MERGE` and shows no
  shape for it (`PolicyProposalView`, `PolicyMergeShape`).
- Non-adjacent members (rules of the same section with other rules between them).
- Palo Alto tags: today a tag difference makes the pair `SETTING_DIFFERS`; the PO wants tags combined like comments.
- The staged lifecycle (options A and B, 6.7) and the hit check.
- Observation of the S12 shape (6.8).
- A run-level choice of the lifecycle option, and a Consolidate view that lists groups (today merges appear inside the
  Reorder & merge queue as pairs).

### 6.3 Eligibility rules (all must hold; anything else is `NOT_EVALUABLE` with a closed reason, never merged on a guess)

1. **One package, one evaluation scope, one section.** Check Point: one ordered layer, one section (the existing Q9
   reading; crossing sections only with the existing explicit toggle). Palo Alto: one device group, one phase (pre or
   post); a rule inherited from another device group is never a member. If stored data shows that a Check Point layer is
   shared by other packages, the report lists those packages (the change affects them too); if this cannot be read, it
   says `UNKNOWN`.
2. **Same action and the same full effect signature**: logging, profile or profile group, install-on / targets, zones
   (Palo Alto `from` / `to`), and every other collected setting equal. An uncollected part equals nothing (existing
   rule).
3. **No schedule or time constraint, ever.** A rule with a Check Point time object (other than `Any`), a Palo Alto
   schedule, or a Check Point time column that was not collected is never a member (today these are anchors; this
   stays). Even a rule whose schedule has already expired is excluded from consolidation and handled exclusively by
   Flow 6 (section 9), so an expired temporary rule is never folded into a permanent rule.
4. **No user-based rule mixed with a plain rule.** A user-based rule is one with a Check Point access role or identity
   object in a cell, or a Palo Alto `source-user` other than `any`. Today such rules are anchors and are never merged at
   all, which is stricter than the PO's rule. Merging two user-based rules with identical user references is possible
   in principle (6.4 still holds when the user part is an equal factor) but is not proposed in the first slice (PO
   question Q10).
5. **Exactly one differing dimension**, and it is source, destination or service (PO question Q9: application must be
   equal, because the PO named only these three). All other cells are equal **both** by value (the engine's match box)
   **and** by reference (the same objects, so the new rule can copy them verbatim); objects with equal values under
   different names (I12 duplicates) do not count as equal.
6. **No negated cell** in any member.
7. **Not already redundant.** If one member's differing cell already contains another member's, the smaller rule is
   redundant (I1) when it is below; it goes to flow 2 instead.
8. **Members: at least 2, at most the cap** (PO question Q8; recommended 5). A rule is a member of at most one group per
   run. When a rule could join two different groups (for example by service with some rules and by destination with
   others), the screen shows both and the operator picks one; the default is the group with more members, then the one
   whose top-most member is higher.
9. **Placement is proven** (6.5).

### 6.4 Proof that the merged rule matches exactly the union and nothing more

Write a rule's match as a product of its cells: `M(r) = S(r) x D(r) x V(r) x C(r)`, where `S` is source, `D` destination,
`V` service, and `C` everything else that must match (application, zones, user, install-on target). Let members
`r1 .. rk` have equal `S`, `D` and `C` and differ only in `V`. The new rule `n` has `S(n) = S`, `D(n) = D`, `C(n) = C` and
`V(n) = V(r1) U ... U V(rk)`.

- A packet `(s, d, v, c)` is matched by some member iff `s in S`, `d in D`, `c in C` and `v in V(ri)` for some `i`, iff
  `v in V(r1) U ... U V(rk)`, iff it is matched by `n`. So `M(n) = M(r1) U ... U M(rk)`: exactly the union, nothing more.
- The same holds for `S` or `D` as the differing dimension.
- **Why only one dimension may differ:** with `r1 = S1 x D1` and `r2 = S2 x D2`, the rule `(S1 U S2) x (D1 U D2)` also
  matches `S1 x D2` and `S2 x D1`, which neither member matched. That widens the policy, so it is refused.
- **Why no negated cell:** a negated cell is a complement; the union of two complements is not the complement of the
  union, so "union of the cells" would not be the union of the matches.
- The engine checks this on the computed boxes before offering a group (as `PolicyMerge` does for pairs today:
  `box(merged) == box(a) U box(b)`), extended to k members. The new cell is the union of **references**, in rule order,
  deduplicated; no new object is created.

### 6.5 Placement: above the first member, and when members are not adjacent

The new rule is written **directly above the top-most member** (the PO's "on top of the others"). The top-most member's
traffic is then decided at the same place as before. A lower member's traffic moves up to this position. That changes
nothing only if every enabled rule strictly between the new position and that member, which shares packets with the
member, has the member's verdict effect, or is placed on disjoint gateways: exactly the crossed-rule proof of I7
(`PolicyReorder`). So:

- adjacent members (no enabled rule between them): placement is proven by construction;
- non-adjacent members: each lower member needs the I7 crossed-rule proof for the rules between; an anchor between them
  blocks the member (fail closed); a member that fails is left out of the group with the reason `CROSSING_NOT_PROVEN`,
  and the rest of the group is re-checked;
- disabled rules between members match nothing and are skipped (existing reading).

During option B's first week the members stay enabled below the new rule; they are then fully covered by it with the
same action (I1, redundant), so behaviour is unchanged and they should get no new hits. That is what the gate checks.

### 6.6 Carried text, name and tags

- **Comment** (Check Point `comments`; Palo Alto `description`, which the stored model keeps as the rule's comment):
  members' values in rule order, joined by **exactly one space**, empty values skipped, never trimmed, cut or otherwise
  changed (`PolicyMergeShape.carried`, as frozen in S12). Example: `CHG-12312413` and `CHG-51231241` become
  `CHG-12312413 CHG-51231241`, never `CHG-12312413CHG-51231241`. Whether an exact duplicate value is kept once is PO
  question Q12.
- **Description** (Palo Alto): as above; then " Merged from rules <ids>" with the members' rule identifiers verbatim.
  Check Point access rules have no separate description in the stored model; the identifiers line goes to the end of the
  comment, after one space (PO question Q13).
- **Name**: the S12 rule (names in rule order joined by one space). Two checks are added: the name must not equal the
  name of any other rule in the same Palo Alto rulebase chain (Palo Alto joins hit counters by rule name, and the S2
  record treats names as unique within a rulebase), checked against the stored snapshot; and the vendor length and
  character limits stay `UNKNOWN` until vendor documentation research and are flagged, never cut. The operator may
  replace the proposed name; the replacement is warned when it collides or is empty (PO question Q15).
- **Tags** (Palo Alto): the union of the members' tag names in rule order, each once. Tags then stop blocking a merge
  (today `SETTING_DIFFERS`). Target tags (`target-tags`, where a rule is installed) are placement, not labels, and must
  stay equal (PO question Q14).
- The full carried values appear in the preview, the proposal, `POL-01` and the CLI; `aiview` sees "text present" for
  operator text (existing masking).

### 6.7 Lifecycle options

| | Option A: write and disable at once | Option B: staged (PO's second form) |
|---|---|---|
| Stage 1 | Add the new rule above the top-most member **and** disable every member, in one change. | Add the new rule above the top-most member. Members stay enabled. |
| Gate 1 -> 2 | New rule observed (6.8); waiting days; members still disabled, no new hits; new rule unchanged. | New rule observed; waiting days (7); members unchanged and **no new hits** since the observing collection. |
| Stage 2 | Delete the members (only if the PO allows deletion; today S12 says "never delete", PO question Q7). | Disable every member. |
| Gate 2 -> 3 | -- | Waiting days (7); members still disabled, no new hits; new rule present, enabled, unchanged. |
| Stage 3 | -- | Delete the members (same PO question Q7). |
| Rollback | Stage 1: re-enable members, disable the new rule. After deletion: only from the report's stored rule content, by hand (W0). | Stage 1: disable or delete the new rule. Stage 2: re-enable members. After deletion: as A. |
| Pros | Fast: one change window; the package shrinks at once. | A full week in which old and new rules run side by side; any new hit on a member shows the new rule is not enforced as planned, before anything is disabled. |
| Cons | No side-by-side week: a mistake in applying the new rule (wrong position, missing install) shows only as lost traffic. | Three change windows over at least 14 days; the package temporarily has more rules. |

Recommendation: **B as the default**, A selectable per run (PO question Q6). In both options, a member with a new hit
is held, and the run report says so.

Hit counters: the new rule starts without usage history (S12 item 5). The Check Point research record notes a published
defect symptom ("hit count on specific rules does not increment after they were recently created / re-ordered"); a new
rule with zero hits is therefore no evidence on its own. The gate relies on the members' counters, not on the new rule's.

### 6.8 Observation of the new rule (defect and fix)

Today `PolicyProposalObservation.evaluateMerge` follows the older design 6.3 model: one member survives (keeps its
identity, its cell widened) and the other disappears. When an administrator applies the S12 shape, both members are
still present (disabled, so their `ruleHash` changed) and a new rule exists; the item reads `DRIFTED` or `PENDING`, never
`MERGE_OBSERVED`. This is a gap between the S12 amendment and the R-7 observation, both on `main`.

Proposed fix (part of the consolidation lane): a new observation word `CREATED_OBSERVED` for the new rule. The new rule's
identity does not exist before it is created, so it is found by content, fail closed: a rule key absent from the stage's
pinned snapshot, in the same layer and section (Palo Alto: device group and phase), directly above the top-most member
(disabled rules between are ignored), whose cells equal the planned cells by reference and whose action and settings
equal the planned ones. Exactly one match: `CREATED_OBSERVED`, and its rule key is pinned in the run from then on. No
match: `NOT_OBSERVED_YET`. Several matches: `AMBIGUOUS` (held). A different position or content: `DRIFTED` with the
closed reason (position differs, cell differs, setting differs). Members are observed with the existing
`DISABLE_OBSERVED` and `REMOVAL_OBSERVED`.

### 6.9 Chain

| Step | Content |
|---|---|
| Scope | One package; lifecycle A or B (default B); waiting days (default 7); member cap. |
| Selection | Consolidate view: groups, each with members (rule labels), differing dimension, the union cell, the carried name/comment/description/tags, the placement proof (adjacent, or crossed rules proven), `NOT_EVALUABLE` groups by reason. Operator ticks groups, may drop members (the group is re-checked), may edit the name (warned). |
| Action.1 / Report.1 | Stage 1 proposal (A: create + disable; B: create). Report.1 shows per group the members, the new rule's full content and position, the proof sentence, the carried text in full, the "vendor limit not established" flag, rollback, and the next stage date. |
| Gate 1 -> 2 | 6.7, using `CREATED_OBSERVED` and the member hit check. |
| Action.2 / Report.2 | B: disable members. A: delete members (if allowed). Report.2 opens with the stage 1 outcome: new rule observed or not, per member the hit check. |
| Gate 2 -> 3 (B) | 6.7. |
| Action.3 / Report.3 (B) | Delete members (if allowed). |
| Final report | Per group: new rule observed, members disabled/deleted, held members; rule count before and after for the package. |

## 7. Flow 4: unused object cleanup

### 7.1 Definition (per vendor)

An object is **unused** in a scope when no rule (security or NAT) of any package in that scope, and no group, refers to
it. "Any package of the same scope" means every package whose rules may refer to the object's definition:

| | Check Point | Palo Alto |
|---|---|---|
| Object scope | The management domain that defines the object. An object defined in another domain (for example a global object) is never proposed from one domain. | The location that defines the object: `Shared` or one device group. References count from that device group and every descendant device group (inventory contract R2/R3). |
| References counted on `main` | Every collected rule of the domain's packages and every group member (`PolicyDomainIndex`). Not collected: VPN, gateway topology, threat prevention references (named reason `CP_OUTSIDE`). | Security, NAT and default rules (pre and post) and static group members (`PanObjectInsights`). Not collected: other rulebases (decryption, PBF, QoS ...), templates and template stacks, Panorama settings, firewall-local rules, object tags and dynamic address group filters. |
| Grade on `main` (I11) | `PROVEN` only when the management's own unused-object report says unused and no stored reference contradicts it; `INDICATED` when no stored reference exists but the report does not confirm it; otherwise not evaluated with a reason. | At most `INDICATED` (references outside the collected scope cannot be ruled out); `NOT_EVALUABLE` when any scope of the chain was not read or is older than the run. |
| Never proposed | `any`, unresolved, tag and dynamic objects; objects the management reports in use outside collected rules. | Dynamic objects and dynamic address groups; predefined objects. |

Duplicates (I12) are `PROVEN` within one scope (equal type and values) and are scoped as Flow 8 (`CONSOLIDATE_OBJECT`,
section 12.2) so duplicate references are replaced in stage 1 and unreferenced duplicates deleted in stage 2.

### 7.2 Exists

- I11 and I12 for both vendors, the Objects card, `insights.csv` and `objects.csv` exports.

### 7.3 Missing

- Object options in proposals: `REMOVE_OBJECT` (next-phase step S10, "Part R amendment"). V344's CHECK closes
  `option_kind` and `finding_queue`, so this needs a migration and a Part R amendment.
- A proposal keyed by object scope, not by package: V344 pins one `policy_id` per proposal, while an object belongs to a
  domain or a Palo Alto location shared by several packages.
- An object version pin (like `ruleHash`): the object's type, values and members, so a changed object is held.
- **Cascade over stages**: removing an unused group can make its members unused. The run fits this: stage 1 removes
  unused groups and leaf objects; the gate re-computes I11 on the next complete collection; stage 2 proposes the members
  that became unused, and so on, until a stage finds nothing new.

### 7.4 Chain

| Step | Content |
|---|---|
| Scope | One object scope (Check Point domain; Palo Alto `Shared` or device group). The scope lists the packages whose references were counted, and the named reasons for references that cannot be counted. |
| Selection | I11 rows; `PROVEN` pre-ticked, `INDICATED` listed with a warning and ticked only by the operator (PO question Q16). Per object: Remove / Keep with reason. |
| Action.1 / Report.1 | Stage 1 proposal (`REMOVE_OBJECT`). Report.1: per object type, grade, rule and group reference counts (zero), the uncounted reference kinds, the plan. |
| Gate | Removal observed in a complete collection of the inventory; the waiting period does not apply (removing an unreferenced object changes no match). |
| Action.n / Report.n | The cascade: objects that became unused after stage n-1. |
| Final report | Objects removed per stage, held, kept; object count of the scope before and after. |

## 8. Flow 5: unused objects from a Splunk log

### 8.1 Definition and evidence grade

From the usage ledger (frozen amendment): an object member of a rule is **not seen** when the daily uploaded logs
(Splunk export, pre-aggregated per day) attributed no flow in that member for at least **N covered days** (D1: N = 90).
A covered day counts only when every enforcing gateway of the rule was uploaded for that day and the rule logs; calendar
days do not count. Two findings result:

- **I13, unused member inside a used rule**: the rule carries traffic, but this member of one of its cells saw none for
  90 covered days. Grade `SUPPORTED`, never `PROVEN`.
- **Ledger I11, unused object** (Check Point only): the object is referenced only by rules of this package, only
  directly in source, destination or service cells, in no group, and every such rule holds an I13 for it. Grade
  `SUPPORTED`. Palo Alto is not evaluated (references from other device groups are not counted).

Every finding carries the contract wording: "Not seen in the covered period. This is not proof that the object is
unused." `UNKNOWN`, `NOT_AUDITABLE` (for example `any`, negated cells, application groups), `NOT_LOGGED` (the rule does
not log) and Cisco ASA members never yield a finding. Below 90 covered days a member shows "Under observation, not seen
for N days".

Log intake today: the Check Point Splunk preset exists (measurement record 2026-11-30); Palo Alto logs go through the
generic CSV path until a Palo Alto measurement record exists (ROU-9).

### 8.2 Missing

- Proposal options for log-based findings: **remove a member from a rule's cell** (`REMOVE_MEMBER`, new; a rule change,
  `MODIFY` in recertification words) and `REMOVE_OBJECT` for ledger I11. Both need the Part R amendment of 7.3.
- Never proposed: removing the **last** member of a cell (the cell would become empty, and what an empty cell means to
  the vendor is `UNKNOWN`; the screen suggests flow 1 or flow 2 for the rule instead); removing a member from a group
  that other rules also use (only from the rule's own cell, or from the group when this rule is the group's only user,
  as the ledger amendment row I13 says).
- A link from the Rule object usage upload screen to "start a cleanup run from these findings".

### 8.3 Chain

| Step | Content |
|---|---|
| Scope | One package (the ledger scope is one stored policy). The scope shows the ledger's covered-day window, uploads, coverage gaps and the readiness counts. |
| Selection | I13 rows (member removals) and ledger I11 rows (object removals), `SUPPORTED`, with covered days, window, calendar facts and gaps. Per row: Remove / Keep with reason / Send to recertification (once it exists). |
| Action.1 / Report.1 | Stage 1 proposal. Report.1 prints the contract wording on every page that lists a finding. |
| Gate 1 -> 2 | Change observed (the rule's cell no longer holds the member: `objectsHash` / cell content); for ledger I11, no rule references the object any more. |
| Action.2 / Report.2 | Remove the objects that became unreferenced (cascade into flow 4's option). |
| Final report | Members removed, objects removed, held; the covered-day window the decision rested on. |

## 9. Flow 6: timed (scheduled) rules

### 9.1 Detection on `main` and what Flow 6 adds

Timed rules restrict enforcement to calendar windows or repeating hours using Check Point `time` / `time-group` objects
(`rule.extras["time"]`) or Palo Alto `schedule` objects (`rule.extras["schedule"]`). Both vendors are already parsed and
evaluated on `main` (`PolicySchedule`, `CheckPointSchedule`, `PolicyRuleMetrics.time`, `PolicyScheduleState`,
`PolicyInsights.scheduleInsight`):

| Aspect | Check Point (`CP`) | Palo Alto (`PAN`) |
|---|---|---|
| **Object kinds & collection** | `time` and `time-group` from the rulebase `objects-dictionary`, joined on read with the stored domain object inventory (`PolicyQueryService.breadthObjects`, 2026-11-28) when the rulebase dictionary holds only a stub or member-less `time-group`. Uncollected `time` column (`time-uncollected`) -> `SCHEDULE_UNKNOWN`. | `schedule` object parsed from `schedule-type/non-recurring/member` (`YYYY/MM/DD@HH:MM-YYYY/MM/DD@HH:MM`, multiple intervals retained verbatim as `Window`s, `kind = "one-time"`) or `schedule-type/recurring/daily\|weekly/<day>/member` (`HH:MM-HH:MM`, `kind = "recurring"`, `start = null`, `end = null`). |
| **Time zone & 26 h safety margin** | API documentation notes ISO offsets on time bounds are ignored and each gateway applies its own timezone (`POLICY_INSIGHTS_P1_NOTES.md` §Check Point time objects). When the gateway's configured IANA zone is stored (`snapshot.withScheduleZone`), bounds are evaluated in that zone (`timezoneKnown = true`, 0 h margin). Otherwise `timezone = "UNKNOWN"` (PO 2026-11-30 B10) and expiry is `PROVEN` only **26 hours** (`UNKNOWN_TIMEZONE_EXPIRY_MARGIN`, PO 2026-12-01) past `end`; inside the 26 h window status stays `unknown` (`ZONE_UNKNOWN`). | Same rule in `PolicySchedule`: configured device IANA zone when stored (`timezoneKnown = true`), else `UNKNOWN` with the 26 h post-end margin and 105-offset agreement check (`UTC-12:00` to `UTC+14:00`) for `active` / `upcoming`. |
| **Multi-schedule & group rules** | Union over resolved leaf schedules (`PolicyRuleMetrics.time`, `PolicyInsights.resolveSchedules`, depth <= 32, budget 2048): `expired` (`PROVEN`) only when **every** non-`any` leaf has ended (closing instant = latest `endInstant()`); `expiring` (`PROVEN`) only when not yet expired and every leaf has a finite `end` that is already ended or within `N` days (`expiring_horizon_days`, default 14, range 1-90, wire sub-kind `EXPIRING_14D`). Any `any` leaf (`end-never` with no windows) makes the rule `always` (not timed). | Single `schedule` reference per PAN security rule; `non-recurring` objects with several date-time members retain every interval and close at `max(Window::end)`. PAN `recurring` (`daily` / `weekly`) carries no calendar end date (`end = null`), so it never becomes `EXPIRED` or `EXPIRING_14D`. |
| **Recurrence gaps (fail closed)** | `Daily`, `Weekly`, `Monthly` parsed. `Interval` (or unreadable weekdays/month-days) keeps proven `start`/`end` via `boundsOnly(start, end)`: `expired` past `end` (+ margin), `upcoming` before `start`, `unknown` inside bounds. | Any schedule carrying both `non-recurring` and `recurring`, an empty window list, or a midnight-crossing single range (`from > to`) parses as `unknown` (`SCHEDULE_UNKNOWN`). |

*(Note: Cisco ASA and FortiGate are outside `PolicyInsights.VENDORS` (`{CP, PAN}`) today; their schedule collection is
tracked separately under `policy_collection_gaps__asa_fgt_schedule_build`.)*

Today the `Expired` queue (`I9`) surfaces three sub-kinds: `EXPIRED` (`PROVEN`), `EXPIRING_14D` (`PROVEN`, meaning
"expires within the configured horizon `N` days", 1-90, default 14), and `SCHEDULE_UNKNOWN` (`NOT_EVALUABLE`). Rules
whose schedules are currently **open-ended recurring** (`end == null`) or **bounded further than `N` days out** produce
no `I9` row, so an operator auditing *all* timed rules in a package has to leave Insights and run a `PolicyRuleQuery`
(`time='bound'` or `recurring=true`) on the Rules tab.

Flow 6 turns the `Expired` queue into the complete **Timed rules** workbench (keeping wire queue slug `expired` for
compatibility) with five one-click sub-filters:

1. **Already expired (`EXPIRED`, `PROVEN`, default selected):** schedule has ended (past the 26 h margin when timezone
   is unknown). Ready for cleanup (disable/delete) or a W0 extension plan.
2. **Expiring within `N` days (`EXPIRING_14D`, `PROVEN`):** closes within `[now, now + N days]` (`N` = run parameter,
   defaulting to the installation's `expiring_horizon_days` setting, 14 days). Primary actions: **Report expiring**
   (`Report.0`) or **Extend (W0 change plan)** before traffic drops.
3. **Bounded (> `N` days left, read-only / keep):** active or upcoming rules whose every schedule leaf has a finite
   `end` beyond `N` days (including bounded schedules with daily/weekly/monthly hours). Listed for visibility and
   `Report.0` inventory; no cleanup action pre-selected.
4. **Open-ended recurring (`end == null`, read-only / review):** Palo Alto `recurring` (`daily` / `weekly`) and Check
   Point `end-never: true` time objects with `Daily` / `Weekly` / `Monthly` recurrence or daily `hours-ranges`. Never
   expires automatically; surfacing them lets policy owners confirm permanent business-hours intent (`KEEP_WITH_REASON`)
   or spot a temporary rule mistakenly created with `end-never`.
5. **Schedule unknown (`SCHEDULE_UNKNOWN`, `NOT_EVALUABLE`):** listed with its closed reason (`ZONE_UNKNOWN` inside the
   26 h margin, `time-uncollected`, unresolved time stub, `Interval` recurrence inside bounds); excluded from batch
   selection by default.

### 9.2 Answering the open `policy_insights_onetime_hours_range_schedule` question

Backlog item `policy_insights_onetime_hours_range_schedule` (opened 2026-11-26 in `15753699`, carried in
`POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md`) records an open reviewer question for the PO about Check Point `time`
objects that have **no recurrence pattern** (`recurrence` absent or `recurrence.pattern = "None"`), a `start` / `end`
bound (or `end-never`), **and** enabled daily `hours-ranges` (for example `08:00-18:00`).

In `CheckPointSchedule.java` (lines 18-26), this shape is currently parsed as:

```text
PolicySchedule(kind = "recurring", start, end, dailyWindows, UNKNOWN_ZONE, timezoneKnown = false)
```

because the enabled `hours-ranges` apply as daily wall-clock windows between `start` and `end`. Examining every caller
on `main` shows two distinct effects -- one already sound, one a classification distortion that Flow 6 resolves:

1. **Expiry (`EXPIRED`), expiring-soon (`EXPIRING_14D`) and active-window evaluation are already sound.**
   - In `PolicySchedule.statusIn`, `start` and `end` are checked **before** `kind` and `windows`. Once `now` is past
     `end` (plus 26 h when the device timezone is unknown), status is `"expired"` (`PROVEN`) regardless of whether
     `kind` is `"one-time"` or `"recurring"` (the same kind-independent proof recorded in `ZONE_MATRIX_CONTRACT.md`
     §5.3, note of 2026-12-12).
   - Likewise, `PolicySchedule.expiring(now, horizon)` depends solely on `end != null`, `start <= end`, and `end`
     falling inside `[now, now + horizon]`, accepting both `"one-time"` and `"recurring"`.
   - Inside `[start, end]`, official Check Point Management API documentation defines `start`/`end` and `hours-ranges`
     as separate fields without an explicit interaction matrix when `recurrence` is `None` (`POLICY_INSIGHTS_P1_NOTES.md`
     line 214). Evaluating `hours-ranges` as daily wall-clock windows (which fail closed to `"unknown"` / `ZONE_UNKNOWN`
     whenever the gateway timezone is unknown and candidate offsets disagree, and never claim `"expired"` before `end`)
     is fail-closed and never drops an active rule into cleanup early.
   - When `end-never: true` (`end == null`) is combined with `recurrence: None` and enabled `hours-ranges`, the object
     has no end date and restricts every day to those hours; keeping `end == null` ensures it is never marked `EXPIRED`
     or `EXPIRING_14D`.
2. **Where `kind = "recurring"` misleads operators: bounded change windows vs permanent recurring rules.**
   - Because `PolicyScheduleState.recurring` and `PolicyRuleQuery` (`recurring=true`) test `"recurring".equals(s.kind())`,
     a 3-day temporary change window (`2026-10-01` to `2026-10-03`, `recurrence: None`, `hours-ranges: 08:00-18:00`) is
     reported as **recurring** alongside permanent `end-never` business-hours schedules.
   - **How Flow 6 answers and closes `policy_insights_onetime_hours_range_schedule` (PO question Q23):**
     - Keep `CheckPointSchedule` and `PolicySchedule` time-status / expiry evaluation **unchanged** (zero risk to
       Hygiene, Lookup, Trace or Zone Matrix proofs).
     - Classify timed rules on the Flow 6 screen, badges and `POL-01` reports by **whether the schedule has a finite
       closing bound (`windowCloses != null`)**, separating **Bounded (one-time)** (`windows.isEmpty()`, `end != null`),
       **Bounded (daily/repeating hours)** (`!windows.isEmpty()`, `end != null` -- covering Check Point one-time +
       `hours-ranges` as well as bounded weekly/monthly windows), and **Open-ended recurring** (`end == null`).
     - All bounded shapes (`end != null`) flow automatically into `EXPIRING_14D` as `end` approaches and into `EXPIRED`
       once `end` (+ 26 h if timezone unknown) passes; only `end == null` shapes sit in `Open-ended recurring`.
     - Once the PO confirms Q23, backlog item `policy_insights_onetime_hours_range_schedule` is closed as answered by
       this contract (with one small UI/service classification test in Step 1 of section 16; no device command).

### 9.3 Actions, shared-schedule safety guard, and consolidation exclusion

| Timed sub-kind | Offered actions | Notes and warnings |
|---|---|---|
| **Already expired (`EXPIRED`, `PROVEN`)** | • **Disable, then delete** *(recommended 2-stage default, Q24)*<br>• **Delete now** *(1-stage `DELETE_RULE`)*<br>• **Extend (W0 change plan only)** (`EXTEND_SCHEDULE`)<br>• **Keep with reason** (`KEEP_WITH_REASON`) | An expired rule matches no new sessions in stored management intent (`PROVEN`, caveat `INSTALL_STATE_NOT_VERIFIED`; PAN-OS documentation also notes schedule transitions apply to new sessions, not already-established ones). Staged disable-then-delete catches unpushed policy edits or quarterly reuse before final deletion; **Delete now** remains one click away without a policy refusal. |
| **Expiring <= `N` days (`EXPIRING_14D`, `PROVEN`)** | • **Report expiring** (`Report.0` `POL-01` queue report, default)<br>• **Extend (W0 change plan only)** (`EXTEND_SCHEDULE`)<br>• **Disable / Delete** *(warned: "Schedule has not ended yet -- behaviour changes immediately")*<br>• **Keep with reason** | Lets policy owners notify rule requestors `N` days ahead (default 14, 1-90) or plan an approved W0 renewal before traffic stops. |
| **Bounded (> `N` days) & Open-ended recurring** | • **Report inventory** (`Report.0`)<br>• **Keep with reason** *(attest recurring intent)*<br>• **Disable / Delete** *(warned: "Schedule is active/upcoming -- behaviour changes")* | Read-only review by default; never pre-ticked for disable or delete. |
| **Schedule unknown (`SCHEDULE_UNKNOWN`, `NOT_EVALUABLE`)** | • Listed by closed cause; excluded from batch cleanup by default *(individual selection warned, never refused)* | `ZONE_UNKNOWN` rows automatically move to `EXPIRED` once the 26 h margin elapses without needing a device timezone read. |

**`EXTEND_SCHEDULE` (change plan only, W0 permanently) and the shared-schedule guard:**
- Overwatch never creates or mutates `time` or `schedule` objects on a firewall or management server. Even if Part W
  (W1) later opens for `DISABLE_RULE` or `DELETE_RULE`, **`EXTEND_SCHEDULE` stays strictly a W0 change-plan option**.
- When the operator chooses `EXTEND_SCHEDULE`, they enter a target `proposedEndDate` (`YYYY-MM-DD`, checked `> current
  scheduleEnd`) and a ticket/reason reference.
- **Shared-schedule check (mandatory on every `EXTEND_SCHEDULE` item):** a Check Point `time` object or Palo Alto
  `schedule` object is an independent object that several rules can share. Before building the W0 plan, Overwatch counts
  how many collected rules in the object's scope (`PolicyDomainIndex` across the Check Point domain; collected rules of
  the Palo Alto device-group chain) reference the same schedule object:
  - if referenced **only** by rules selected for the same `proposedEndDate` (and with the standard caveat for uncollected
    scopes), the W0 plan permits updating the schedule object's end date or binding a new schedule object;
  - if referenced by **any unselected rule** (or defined in Palo Alto `Shared` / a parent group where sibling device
    groups were not all evaluated), the W0 plan attaches warning `SHARED_SCHEDULE_OBJECT` (*"Schedule object is shared
    with K other collected rules: create and bind a new schedule object for this rule; do not extend the shared object
    in place"*).
- **Passive observation (`EXTEND_OBSERVED`):** after the next complete policy collection, an `EXTEND_SCHEDULE` item is
  marked `EXTEND_OBSERVED` when the rule is still present and enabled, its non-schedule cells and action match the
  pinned version, and its resolved closing instant (`PolicyRuleMetrics.windowCloses`) is now at or after
  `proposedEndDate` (whether achieved by editing an exclusive schedule object or binding a new dedicated schedule
  object). Removing the schedule (`always` / `end-never`) instead of extending it to a finite end date is flagged as
  `DRIFTED` (`SCHEDULE_MADE_PERMANENT`) rather than silently accepted!

**Timed rules stay excluded from consolidation (Flow 3):**
- As fixed in section 6.3 rule 3, **no timed rule -- whether active, upcoming, expiring, recurring, expired or
  `SCHEDULE_UNKNOWN` -- ever enters Flow 3 consolidation**. Merging a timed rule with a permanent rule would either drop
  the time limit (widening access forever) or impose a schedule on permanent traffic; merging an already-expired rule
  into an active rule would resurrect dead access. Expired rules are cleaned up in Flow 6, never merged.

### 9.4 Chain (under W0 / W1)

| Step | Content |
|---|---|
| **Scope** | One package; expiring horizon `N` days (default installation setting, 14 days, 1-90); waiting days for 2-stage expired cleanup (default 7). Optional **Report.0**: one-click `POL-01` report of `Expiring <= N days`, `Already expired`, or all timed rules in the package. |
| **Selection** | Timed queue rows split by the five sub-filters of 9.1. `Already expired` rows pre-select **Disable, then delete** (or **Delete now** / **Extend (W0 plan)** / **Keep**). `Expiring <= N days` rows offer **Report only**, **Extend (W0 plan)** with `proposedEndDate`, or warned **Disable / Delete**. Per row: schedule label, bounded vs open-ended kind, end date + 26 h unknown-zone note, hit count & last hit, and shared-schedule reference count (`used by K rules`). |
| **Action.1 / Report.1** | Stage 1 proposal (`DISABLE_RULE`, `DELETE_RULE`, `EXTEND_SCHEDULE`, `KEEP_WITH_REASON`). Report.1 prints the W0 change plan, including `proposedEndDate` and any `SHARED_SCHEDULE_OBJECT` instruction on extensions. |
| **Gate 1 -> 2** | For 2-stage expired rules (`Disable, then delete`): section 3.4 gate (`DISABLE_OBSERVED`, 7 waiting days, unchanged, zero new hits). Single-stage `DELETE_RULE` and `EXTEND_SCHEDULE` items verify directly (`REMOVAL_OBSERVED`, `EXTEND_OBSERVED`, or `DRIFTED` / `SCHEDULE_MADE_PERMANENT`) without a second proposal stage. |
| **Action.2 / Report.2** | Stage 2 proposal: `DELETE_RULE` for disabled expired rules that passed Gate 1 -> 2. Report.2 opens with Stage 1 outcomes (`DISABLE_OBSERVED`, `EXTEND_OBSERVED`, `REMOVAL_OBSERVED`, held items). |
| **Final report** | Complete chain summary: expired rules disabled and deleted, expiring rules reported or extended (`EXTEND_OBSERVED`), held items (including any rule turned permanent instead of extended), and remaining `SCHEDULE_UNKNOWN` count. |

## 10. Write boundary: W0 and W1

Every disable, delete, reorder, create, schedule change or object removal on a management server is
`CLASS_3_CONFIGURATION_WRITE`, and the policy install that makes it effective is `CLASS_4_POLICY_DEPLOYMENT`. Both are
prohibited today (`AGENTS.md`, Network action taxonomy; the written exceptions -- class 1 `RB.x` recovery writes,
scheduled-script writes of 2026-09-22 and one static route add or delete of 2026-11-18 -- do not cover policy rules).
Nothing in this design changes that.

| | **W0: plan by Overwatch, change by the administrator** | **W1: Overwatch applies the change** |
|---|---|---|
| What happens | Overwatch produces the approved stage plan (Report.n). The administrator applies it in the vendor's console or with the vendor's own tools. Overwatch verifies the result from the next complete collection and runs the gate. | Overwatch's change unit (`ui2-change`) applies the approved stage through the gated Part W path: revision pin, live pre-check, pre-send ledger, no automatic retry, `OUTCOME_UNKNOWN` quarantine. |
| What it needs | Nothing new for a human-readable change list (exists: `POL-01`). A **vendor-native script or import file** (for example a Check Point management API batch or a Palo Alto configuration command list) needs a PO decision, because decision Q7 of 2026-11-24 reserved "vendor command scripts" for a separate later decision; and each format needs official vendor documentation research before it is generated (vendor semantics law). Overwatch would not run such a script. | Part W gates W-G1..W-G10: vendor documentation closing U-CP-1..6 and U-PAN-1..5, a frozen execution contract, an external council, a ratified PO decision record amending `AGENTS.md`, per-literal command-gate sign-off, a one-target read-only W0 measurement, a single-package pilot. Creating a rule (flows 3, 9b) and mutating/removing objects or schedules (flows 4, 5, 6 extend, 8) are outside Part W's wave W1 scope. |
| Pros | Possible now. The administrator keeps the vendor session, locks, publish and install. No write credential in Overwatch. Verification is real: the next collection shows what landed. | Fewer manual steps and no transcription errors; exact pinning to the approved plan. |
| Cons | Manual effort per stage; the plan can be applied incorrectly (the gate catches it as `DRIFTED` or `NOT_OBSERVED_YET`). | Months of prerequisite work; a new security boundary (write credentials, a write pod); vendor semantics still `UNKNOWN` for positioning, publish isolation and rollback. |

Recommendation per flow (core flows 1-6 and included gap flows 7-10):

| Flow | Recommendation | Why |
|---|---|---|
| **1 Unused rules** | **W0 now.** First W1 pilot candidate later: `DISABLE_RULE` only. | Disable is the most reversible write and is already in Part W wave W1. |
| **2 Shadowed rules** | **W0 now.** W1 for disable/delete after flow 1's pilot; moves only after U-CP-2 / U-PAN-4 (positioning semantics) are closed. | Move semantics across sections are `UNKNOWN`. |
| **3 Consolidation** | **W0 only** for the foreseeable future. | Rule creation is outside Part W wave W1; carried-text limits are `UNKNOWN`; the staged lifecycle already gives the administrator three small changes. |
| **4 Unused objects** | **W0 only.** | Object removal is outside Part W; references outside the collected scope (Palo Alto templates, Check Point VPN) are invisible to Overwatch, while the administrator's console sees them. |
| **5 Splunk-based** | **W0 only**, ideally paired with owner review (recertification) once wired. | Evidence is `SUPPORTED`, never `PROVEN`. |
| **6 Timed rules** | **W0 now.** W1 later for `DISABLE_RULE` / `DELETE_RULE` on `EXPIRED` rules after flow 1's pilot; **`EXTEND_SCHEDULE` stays W0 change-plan only permanently**. | Expired disable/delete is already in Part W wave W1; schedule-object creation/editing has shared-object blast radius and is outside Part W. |
| **7 Long-disabled rules** *(12.1)* | **W0 now.** W1 `DELETE_RULE` candidate after flow 1's pilot. | Rules are already disabled for >= N days (`PROVEN` `I8`), matching Part W wave W1 delete scope. |
| **8 Duplicate objects** *(12.2)* | **W0 only.** | Rewriting object references across rules/groups and deleting duplicates touches uncollected manager scopes; outside Part W. |
| **9 Broad-rule ranking & narrowing** *(12.3)* | **9a read-only report; 9b W0 only** (after ledger real-env `L10`). | Creating a narrower rule from `SUPPORTED` log ranges is outside Part W and relies on the administrator's staged catch-all review. |
| **10 Pre-change what-if check** *(12.4)* | **Read-only W0 assessment** (no device change exists). | Evaluates a planned rule in memory before a change ticket is applied. |

Vendor-native output for W0 (PO question Q2): recommended "yes in principle, one vendor at a time, each after a vendor
documentation research record"; until then the human-readable change list.

## 11. Overwatch coverage audit and NSPM / vendor feature comparison

### 11.1 What Overwatch already covers on `main` (across all six policy and compliance planes)

Before comparing with external NSPM suites, the table below inventories what is **already implemented or contracted on
`main`** across Policy Insights, Zone Matrix, Trace / Path Analysis, Rule Recertification, Rule Object Usage, and
PCI-DSS / Compliance, with the exact repository proof:

| Plane | What Overwatch already covers on `main` | Repository proof (code, migrations, contracts) |
|---|---|---|
| **Policy Insights & Hygiene** | • Four-vendor hygiene engine (`CP`, `PAN`, `ASA`, `FGT`): `shadowed`, `conflict`, `disabled`, `unused`, `expired`, `broad`, `unknown`, plus ASA unreferenced-ACL detection (`ASA_ACL_NOT_REFERENCED` vs `ASA_ACL_USE_UNKNOWN`).<br>• Fourteen graded insights (`I1`-`I14`, `CP` & `PAN`) with closed grades `PROVEN` / `SUPPORTED` / `INDICATED` / `NOT_ESTABLISHED` / `NOT_EVALUABLE`, package decidability split (`decided`, `upToWithLogs`, `waiting` behind blocker `#N`, `notReadable`), and `INSTALL_STATE_NOT_VERIFIED`.<br>• `I1`/`I2` single-rule redundant/conflict; `I3` multi-rule union cover; `I4` partial shadow; `I5` adjacent 1-cell merge + S12 merge shape; `I6` high permissiveness (score >= 4); `I7` proven safe reorder (`SAFE` / `SAFE_INSPECTION_CHANGES`) + stacked subset preview; `I8` disabled rules with `V120` disabled-since age & `V208` modifier attribution; `I9` expired / expiring-within-horizon schedules with 26 h unknown-zone margin; `I10` unused rules (180-day installation default, `V364`) + `V406` CP counter-sample storage (built, sampling switch off); `I11` unused & `I12` duplicate objects (`CP` domain index, `PAN` `Shared`/DG chain); S4-S6 stored counts, fleet ranking & trend (`V411`); S9 last recorded change per insight.<br>• Six one-click Action Queues, cross-page basket, `V344` hash-pinned proposals (`ruleHash` + `objectsHash`, `409 RULE_CHANGED_WHILE_REVIEWING`), `security_admin` approval, R-7 passive observation, and `POL-01` (PDF/CSV/XLSX, `V353`). | `PolicyHygiene.java`, `PolicyInsights.java`, `PolicyUnionCover.java`, `PolicyPartialShadow.java`, `PolicyReorder.java`, `PolicyMerge.java`, `PolicyMergeShape.java`, `PolicyProposal.java`, `PolicyProposalService.java`, `PolicyProposalObservation.java`, `PolicyDisabledRuleFacts.java`, `PolicyDomainIndex.java`, `PanObjectInsights.java`, `PolicyInsightCounts.java`, `PolicyInsightFleetReader.java`, `PolicyInsightTrend.java`, `PolicyInsightChangeTrace.java`, `PolicyProposalReportBuilder.java`, `ReportTemplate.POL_01`; `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN), `POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` (Part R FROZEN), `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN) |
| **Zone Matrix (Segmentation)** | • Bank-defined IPv4/IPv6 CIDR zone partition (longest-prefix match + explicit `UNASSIGNED` row/column, up to 500 zones / 200k blocks; firewall zone names never trusted as security zones).<br>• Immutable, content-hashed, four-eyes-published segmentation matrix versions (`V216`, `V220`).<br>• Continuous evaluation of collected `CP` and `PAN` snapshots (`V267`; `ASA`/`FGT` amendment DRAFT), flagging `VIOLATION` (including `IDENTITY_IGNORED`, `TIME_IGNORED`, `CONDITION_IGNORED`, while skipping ended schedules past the 26 h margin), `COMPLIANT`, `NOT_APPLICABLE`, `NOT_EVALUABLE`, with first-observed tracking and auditor report `ZM-01` (PDF/CSV, `V277`). | `ZoneMatrixEvaluator.java`, `ZonePartition.java`, `ZoneMatrixPolicyBridge.java`, `ZoneMatrixRunService.java`, `ZoneMatrixFindingLifecycle.java`, `ZoneMatrixEvidenceReport.java`, `ReportTemplate.ZM_01`; `ZONE_MATRIX_CONTRACT.md` (FROZEN), `PO_DECISION_RECORD_2026_11_13_ZONE_MATRIX.md` (RATIFIED) |
| **Trace, Path Analysis, Lookup & Cutover** | • Three-valued first-match policy lookup across `CP`, `PAN`, `ASA` and `FGT` (`PolicyLookup`, skipping `PROVEN` expired schedules via `PolicyScheduleExpiry`).<br>• Multi-hop IPv4 TCP/UDP path analysis across `CP` (gateways, ClusterXL, VSX per-VS route tables `V187`), `PAN` (vsys, virtual routers), `ASA` and `FGT` (VDOMs): route resolution (`V184`), hop policy + `CP`/`PAN` NAT translation, ECMP branching, return-path symmetry check (`OUT_OF_STATE_DROP_LIKELY`), and A6 direct device-side FIB/policy/NAT corroboration (`V188`, `MATCH` / `MISMATCH` / `NOT_EVALUABLE`).<br>• Pre-cutover fabric-redirect impact assessment replaying uploaded traffic logs against a target firewall's stored policy (`WOULD_DROP`, `NOT_DECIDED`, `WOULD_ALLOW`) and exporting `ACI-01` (CSV). *(LB, ACI fabric and Nexus switch hops in Trace are planned in `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md`.)* | `PolicyLookup.java`, `PathEngine.java`, `HopPolicyEvaluator.java`, `HopNatEvaluator.java`, `TopologyBuilder.java`, `PathValidationPlanner.java`, `PathValidationJobExecutor.java`, `CutoverAssessment.java`, `ReportTemplate.ACI_01`; `PATH_ANALYSIS_DESIGN.md` (FROZEN), `PATH_ANALYSIS_A6_COMMAND_PROPOSAL.md` (RATIFIED), `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED) |
| **Rule Recertification** | • Product answers ratified (owner model, periodic & cleanup campaigns, `KEEP` / `REMOVE` / `MODIFY` decisions, passive next-collection verification); shared `RuleVersion` (`ruleHash` + `objectsHash`) live on `main`; `PolicyRecertificationBridge` seam present in `PolicyProposalService` (`UNWIRED`, step `S11` waiting on the 10-question council and contract freeze). | `RuleVersion.java`, `PolicyRecertificationBridge.java`; `PO_DECISION_RECORD_2026_11_14_RULE_RECERTIFICATION_PRODUCT_ANSWERS.md` (RATIFIED), `RULE_RECERTIFICATION_CONTRACT.md` (DRAFT rev 2.2, not yet authority) |
| **Rule Object Usage (Splunk / logs)** | • Ad-hoc CSV log-period evaluation (`USED` / `NOT_SEEN` / `NOT_AUDITABLE` / `UNKNOWN`) plus the daily pre-aggregated Splunk CSV usage ledger (`ROU_CHECK_POINT_SPLUNK_EXPORT_MEASUREMENT_2026_11_30.md` preset).<br>• Enforcing-gateway covered-day accounting (`RouEnforcingGateways`, `RouLedgerDayCoverage`, default D1 = 90 covered days), feeding `I13` (`SUPPORTED` unused member inside a used rule), `I14` (`SUPPORTED` observed-narrower source/destination/service replacement proposals in `PolicyInsightsObservedNarrower`), and Check Point ledger `I11` (`SUPPORTED` unused object). | `RouCoverageEngine.java`, `RouLedgerDayIntake.java`, `RouLedgerDayCoverage.java`, `RouObservedValueSets.java`, `RouLedgerReadiness.java`, `PolicyInsightsUnusedMember.java`, `PolicyInsightsObservedNarrower.java`; `RULE_OBJECT_USAGE_CONTRACT.md` (FROZEN), `RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md` (FROZEN) |
| **PCI-DSS & Framework Compliance** | • Automated configuration/OS compliance assertions across `CP` Gaia, `PAN` PAN-OS, `ASA` and `FortiGate`, mapped to **PCI-DSS v4.0.1**, **CIS Benchmark**, **NIST SP 800-53 Rev 5**, **COBIT 2019**, and **Financial Baseline** (evidence-area mapping, never a certification claim).<br>• Auditor reports in Central Reports (`REPORTS_R1_CONTRACT.md` FROZEN): `RPT-02` (framework compliance & evidence coverage, PDF/XLSX/CSV), `ZM-01` (segmentation violations, supporting PCI-DSS 1.2/1.3 network segmentation reviews), `POL-01` (ruleset hygiene & change board proposals, supporting PCI-DSS 1.2.7 6-month ruleset review evidence), `ADM-01` (administrator accounts & MFA gaps), `RPT-17` / `LIC-01` (lifecycle, advisories, licenses), `RPT-03` (backups), `RPT-05` (HA readiness). | `ComplianceFramework.java`, `CheckPointComplianceCatalog.java`, `PaloAltoComplianceCatalog.java`, `FortinetAsaComplianceCatalog.java`, `ComplianceAssertionEngine.java`, `ReportTemplate.java`; `REPORTS_R1_CONTRACT.md` (FROZEN), `UI2_COMPLIANCE_MICROSERVICE_ARCHITECTURE.md` |

### 11.2 Feature comparison: Overwatch vs Tufin, AlgoSec, FireMon, Skybox and vendor-native tools

Evidence rule (requirement 2 and `AGENTS.md` "Vendor semantics law"): only official public vendor documentation (or, for
Skybox, Skybox Security's own Common Criteria Security Target in the official Common Criteria registry, because Skybox
ceased operations in February 2025 and took `skyboxsecurity.com` manuals offline) is used. Every non-obvious external
claim cites a numbered source `[Xn]` from the URL table below; where public vendor documentation does not settle a
point, the cell states `UNKNOWN`. For Overwatch, **`[main]`** denotes code shipped on `main` and **`[+design]`** denotes
an addition in this DRAFT.

| # | Feature | Overwatch (`main` + this design) | Tufin (SecureTrack / SecureChange) | AlgoSec (Firewall Analyzer / FireFlow) | FireMon (Security Manager / Policy Planner / Optimizer) | Skybox (Firewall Assurance / Change Manager) | Check Point native (SmartConsole Hit Count / Policy Insights) | Palo Alto native (PAN-OS Policy Optimizer / Panorama / AIOps BPA) |
|---|---|---|---|---|---|---|---|---|
| **1** | **Unused rules** | **`[main]`** `I10` (`CP`, `PAN`) + Hygiene (`ASA`, `FGT`), 180d default (`V364`), counter-vs-log flag, `V406` CP counter samples (off until switched on). **`[+design]`** Flow 1 staged disable -> 7d hit gate -> delete, new-rule age warning (`V120`), + Flow 7 long-disabled delete (`I8`). | **Yes.** SecureTrack Cleanup Browser (`C05` disabled, zero-hit unused rules over lookback window) + Rule & Object Usage report `[T1, T2, T7]`. | **Yes.** AFA policy optimization identifies zero-hit unused rules over an observation window `[A1]`. | **Yes.** Security Manager *Unused Rules Report* and Policy Optimizer dormancy routing `[F1, F6]`. | **Yes** (high-level rule cleanup/optimization stated in `[S1]`; exact lookback/counter mechanics `UNKNOWN`, docs offline). | **Yes.** SmartConsole *Hit Count* (tracks hits independent of logging, default 3-month DB retention) + AI Insights *Disable unmatched rules* & *Delete disabled rules* `[C1, C2]`. | **Yes.** PAN-OS Policy Optimizer *Rule Usage* (`Unused` in lookback / all time; highlights 30/90d cleanups) + AIOps BPA checks `[P2, P7]`. |
| **2** | **Shadow / redundant** | **`[main]`** `I1` single-rule redundant, `I2` single-rule conflict, `I3` multi-rule union cover (`PROVEN`), `I4` partial shadow (`CP`, `PAN`); sound `CP`/`PAN`/`ASA`/`FGT` single-rule shadow in `PolicyHygiene`. **`[+design]`** Flow 2 staged disable-then-delete, "shadowed but hit" contradiction hold, default move target. | **Yes.** SecureTrack Cleanup Browser `C01` (*Fully shadowed and redundant rules*); notes L7/App-ID inspection caveat `[T1, T2]`. Multi-rule union cover: `UNKNOWN` from public docs. | **Yes.** AFA detects covered (shadowed), duplicate and redundant rules `[A1]`. Multi-rule union cover proof: `UNKNOWN` (deep `techdocs` login-gated). | **Yes.** Security Manager *Removable Rules Report* flags shadowed and redundant rules `[F2, F8]`. | **Yes** (rule cleanup/optimization stated in `[S1]`; exact shadow sub-types `UNKNOWN`). | **Partial.** Policy verification alerts on basic hide/shadow rules in legacy/specific conditions (`sk123572`, `sk161574` notes cases where verification does not alert) `[C5, C6]`; AI Insights focuses on log-unmatched rules/objects `[C2]`. | **Partial.** PAN-OS emits *Rule Shadow* warnings at commit time / CLI `show shadow-warning` `[P4, P5]`; does not evaluate multi-rule union cover or conflict vs partial-shadow queues. |
| **3** | **Consolidation / merge** | **`[main]`** `I5` adjacent 1-cell merge + `PolicyProposalMerges` after `I7` moves + S12 merge shape (new rule at top, members disabled, carried name/comment/description joined by single space). **`[+design]`** Flow 3: `2..5` rules, non-adjacent via `I7` crossing proof, PAN tags union, lifecycle B (write -> 7d -> disable -> 7d -> delete), `CREATED_OBSERVED`, timed/user exclusions. | **Yes.** SecureTrack *Rule Consolidation* & APG rule consolidation suggest combining compatible rules `[T3, T4]`. Exact carried-comment/staged-disable semantics: `UNKNOWN`. | **Yes.** AFA *Policy Optimization* recommends consolidating similar rules `[A1]`. Non-adjacent crossing proof / comment concatenation rules: `UNKNOWN`. | **Yes.** Security Manager *Rule Consolidation Report* identifies mergeable rules `[F7]`. Automated multi-stage write/disable/delete lifecycle: `UNKNOWN`. | **UNKNOWN** (`[S1]` states "clean up, optimize and recertify firewall rules" without naming rule-merge mechanics). | **UNKNOWN / Not documented** in `Access-Control-AI-Insights.htm` (which lists 4 insight actions: remove unmatched objects, replace objects, delete disabled rules, disable unmatched rules `[C2]`). | **Partial.** Policy Optimizer *Add to Rule* merges discovered applications into an existing App-ID rule `[P1]`; general L3/L4 multi-rule consolidation is in offline *Expedition* tool `[P6]`, not PAN-OS. |
| **4** | **Rule recertification** | **`[main]`** `RuleVersion` (`ruleHash` + `objectsHash`) + `PolicyRecertificationBridge` seam (`UNWIRED`); product answers ratified (`2026-11-14`), full owner-campaign contract `RULE_RECERTIFICATION_CONTRACT.md` is `DRAFT` rev 2.2 awaiting 10-question council + step `S11`. | **Yes.** SecureChange *Rule Recertification* workflows + Marketplace *Rule Lifecycle Management (RLM)* app assign owners, expiry timers, and trigger decommissioning `[T5, T6]`. | **Yes.** FireFlow / AppViz automate periodic business-owner rule recertification campaigns `[A3]`. | **Yes.** *Policy Optimizer* routes rules by expiration, dormancy or failed controls to owners to *Certify* or *Decertify* `[F6]`. | **Yes.** Automated rule recertification workflows stated in `[S1]`. | **No native multi-owner campaign workflow** documented in SmartConsole (administrators track rule comments/time objects manually; `UNKNOWN` beyond external portals). | **No native recertification workflow** documented in PAN-OS / Panorama (`UNKNOWN` in AIOps public docs `[P7, P8]`). |
| **5** | **Unused objects** | **`[main]`** `I11`: Check Point `PolicyDomainIndex` (`PROVEN` when manager unused-object report agrees, else `INDICATED`; flags uncollected VPN/topology `CP_OUTSIDE`); Palo Alto `PanObjectInsights` (`INDICATED` across `Shared`/descendant DGs) + CP ledger `I11` (`SUPPORTED`). **`[+design]`** Flow 4 `REMOVE_OBJECT` with multi-stage group-to-member cascade. | **Yes.** Cleanup Browser `C06` (unattached network objects), `C08` (empty groups), `C15` (unused objects with zero log hits) `[T1, T2]`. | **Yes.** AFA identifies unattached/unused network and service objects and empty groups for cleanup `[A1]`. | **Yes.** Security Manager *Object Usage Report* identifies unreferenced objects `[F9]`. | **UNKNOWN** (not separately enumerated in `[S1]`; vendor docs offline). | **Yes.** SmartConsole *Object Explorer* filter for unreferenced/unused objects (`Where Used`) + cross-domain search in MDSM `[C3]`. | **Partial.** Panorama *Manage Unused Shared Objects* toggles pushing unused `Shared` objects to firewalls, and *Expedition* cleans unused objects offline `[P6]`; no built-in multi-stage cascade cleanup run in PAN-OS. |
| **6** | **Duplicate objects** | **`[main]`** `I12` (`PROVEN` within one CP domain or one PAN scope: exact type and resolved value equality). **`[+design]`** Flow 8 `CONSOLIDATE_OBJECT`: 2-stage replace references in collected rules/groups -> verify 0 references -> delete duplicates (W0). | **Yes.** Cleanup Browser detects duplicate network and service objects `[T1, T2]`. | **Yes.** AFA flags duplicate address and service objects `[A1]`. | **Yes.** Security Manager *Duplicate Objects Report* `[F3, F8]`. | **UNKNOWN** (not separately enumerated in `[S1]`; vendor docs offline). | **Partial / Manual.** SmartConsole search/API scripting; no documented AI Insight action in `[C2]` for deduplicating equal-value objects (`UNKNOWN` beyond SK db tools). | **Offline tool only.** Palo Alto *Expedition* detects and merges duplicate objects during migration/cleanup `[P6]`; not built into PAN-OS Policy Optimizer `[P1-P3]`. |
| **7** | **Overly permissive / risky rules** | **`[main]`** `I6` (`PROVEN` `High` permissiveness score >= 4 from `Any` cells, `/0..16` CIDRs, `>=1024`-port ranges, security zones) + Zone Matrix `VIOLATION` (`ZONE_MATRIX_CONTRACT.md`) + `I14` observed-narrower ranges (`PolicyInsightsObservedNarrower`). **`[+design]`** Flow 9a closed-reason risk ranking (`S8`) + Flow 9b staged catch-all narrowing from `I14` (after `L10`). | **Yes.** SecureTrack audits permissive rules against *Unified Security Policy (USP)* zone matrices; *APG* suggests tighter rules from traffic logs `[T5, T8, T9]`. | **Yes.** AFA risk scoring flags `Any` / risky services; *Intelligent Policy Tuner* suggests tightening from logs `[A1, A2]`. | **Yes.** Security Manager *Risk Analyzer* & failed-control indicators score risky/broad rules `[F4, F5]`. | **Yes.** Firewall Assurance detects security/compliance policy violations across east-west and north-south rules `[S1]`. | **Yes.** *Compliance Blade* checks permissive rule best practices `[C4]`; AI Insights *Remove unmatched objects* & *Replace existing objects* narrow broad rules from logs `[C2]`. | **Yes.** Policy Optimizer flags `any` app/service rules (*No App Specified*, *Unused Apps*) `[P1, P3]`; AIOps *Best Practice Assessment (BPA)* checks permissive rules and profile gaps `[P7]`. |
| **8** | **Expired / timed rules** | **`[main]`** `I9` (`CP` `time`/`time-group` joined with domain inventory, `PAN` `schedule`): `EXPIRED` (`PROVEN`, 26 h unknown-zone margin), `EXPIRING_14D` (`PROVEN`, configurable 1-90d, default 14d), `SCHEDULE_UNKNOWN` (`NOT_EVALUABLE`); Lookup, Trace and Zone Matrix skip `PROVEN` expired rules. **`[+design]`** Flow 6: bounded daily-hours vs open-ended recurring split (closes `policy_insights_onetime_hours_range_schedule`), staged disable/delete on expired, expiring report, `EXTEND_SCHEDULE` W0 plan with shared-schedule guard. | **Yes.** Tracks rule schedule expiry and RLM recertification expiration timers, routing expired rules to SecureChange decommissioning `[T1, T5, T6]`. Timezone-margin handling: `UNKNOWN`. | **Yes.** AFA flags expired time-bound rules and routes temporary access to FireFlow for renewal or removal `[A1, A3]`. Timezone-margin handling: `UNKNOWN`. | **Yes.** Policy Optimizer tracks firewall schedule expiry and FireMon rule-documentation review expiry dates to trigger workflows `[F3, F6]`. | **UNKNOWN** (lifecycle management stated in `[S1]`; schedule-object parsing details offline). | **Partial.** Gateways stop matching expired `time` objects, and SmartConsole filters time objects; `Access-Control-AI-Insights.htm` `[C2]` does not list an automated expired-time-rule cleanup insight (`UNKNOWN` if added in newer cloud feeds). | **Partial.** PAN-OS enforces `non-recurring` and `recurring` schedules on new sessions `[P9]`; Policy Optimizer `[P1-P3]` has no dedicated expired-schedule cleanup queue. |
| **9** | **Cleanup workflow with approval** | **`[main]`** Part R `V344` server-stored proposals (`DRAFT -> SUBMITTED -> APPROVED / REJECTED / WITHDRAWN`), `ruleHash` + `objectsHash` drift refusal (`409`), `security_admin` approval, `POL-01` report, passive observation (`R-7`). **`[+design]`** Section 3 multi-stage `policy_cleanup_run` chaining `Scope > Selection > Action.1 > Report.1 > Gate > Action.n > Report.n` via SHA-256 digests under W0. | **Yes.** SecureChange *Rule Decommissioning* workflow with multi-step stakeholder approvals and audit trail `[T6]`. | **Yes.** FireFlow cleanup / rule-removal change tickets with customizable approval steps `[A1, A3]`. | **Yes.** Policy Optimizer -> Policy Planner ticketing and approval workflow (including ITSM integration) `[F6, F10]`. | **Yes.** Skybox Change Manager customizable approval and rule-deprovisioning workflows `[S1]`. | **Single-admin UI action, not multi-stage ticketed approval.** SmartConsole AI Insights offers *Apply / Decline / Decide Later* (plus SmartConsole workflow/session publish), without multi-week staged hit-gated cleanup runs `[C2]`. | **No built-in approval workflow.** Policy Optimizer applies edits into candidate config for Panorama/PAN-OS commit; formal multi-stage approval relies on Panorama commit locks or external ITSM `[P1, P2]`. |
| **10** | **Change automation (design / provision / verify)** | **`[main]`** **Design:** `POL-01` change plans + S12 merge shape. **Provision:** *deliberately prohibited today* (`AGENTS.md`, Part W `DRAFT -- DO NOT FREEZE` behind gates `W-G1..W-G10`, W0 human-applied). **Verify:** passive post-collection observation (`PolicyProposalObservation`), P1 install monitoring (`PolicyInstallMonitoringService`), A6 live path validation (`V188`). **`[+design]`** Multi-stage W0 plans + stage hit gate + optional human-run vendor script (Step 11, after Q2 & vendor research) + single-action W1 pilot last (Step 12). | **Yes (full W1).** SecureChange *Designer* computes rule/object edits, provisions to supported managers/devices, and *Verifier* checks post-change topology/ACL match `[T10, T11, T12]`. | **Yes (full W1).** FireFlow designs, provisions/pushes policy changes to devices, and validates implementation `[A3]`. | **Yes (full W1).** Policy Planner designs rule placement, provisions changes to supported platforms, and verifies post-change state `[F10]`. | **Yes (full W1).** Change Manager automates change workflows and pre/post validation `[S1]`. | **Same-vendor direct edit.** SmartConsole / Management API edits and installs Check Point policies directly (single vendor only) `[C1, C2]`. | **Same-vendor direct edit.** Panorama / PAN-OS XML API commits and pushes Palo Alto policies directly (single vendor only) `[P1]`. |
| **11** | **Compliance reports** | **`[main]`** `RPT-02` (PCI-DSS v4.0.1, CIS, NIST 800-53, COBIT 2019, Financial Baseline across `CP`, `PAN`, `ASA`, `FGT`), `ZM-01` (Zone Matrix segmentation evidence), `POL-01` (cleanup & proposal audit), `ADM-01` (admin accounts & 2FA gaps), `RPT-17` / `LIC-01` (lifecycle & advisories), `RPT-03` (backups), `RPT-05` (HA readiness), all with `aiview` masked projection (`ReportTemplate.java`). **`[+design]`** SHA-256 chained stage reports on `POL-01`. | **Yes.** SecureTrack *USP* & regulatory reports (PCI DSS, ISO 27001, NERC CIP, SOX) + Device Audit Report `[T8, T13]`. | **Yes.** AFA pre-built regulatory compliance reports (PCI DSS, ISO 27001, SOX, HIPAA, NERC, etc.) `[A2]`. | **Yes.** Security Manager *Compliance and Assessment Report* (PCI DSS, NIST, NERC CIP, custom controls) `[F4]`. | **Yes.** Out-of-the-box and custom regulatory compliance policies and reporting `[S1]`. | **Yes (CP only).** Check Point *Compliance Software Blade* evaluates CP gateways/policies against best practices and regulatory frameworks `[C4]`. | **Partial (PAN only).** AIOps *Best Practice Assessment (BPA)* scores PAN-OS/Panorama posture against Palo Alto best practices and compliance mappings `[P7, P8]`. |
| **12** | **Risk / what-if analysis** | **`[main]`** `CutoverAssessment` (`ACI-01`: what-if replay of logged segment traffic against target firewall policy before cutover) + Zone Matrix publish diff + `PolicyProposal` stacked in-memory reorder/merge equivalence proof. **`[+design]`** Flow 10 read-only pre-change what-if check for a planned rule (Zone Matrix verdict, already-covered/conflict check, `I5` merge-instead suggestion, `I6`/service risk reasons). | **Yes.** SecureChange *Risk Analysis Tool* tests requested access tuples against USP matrices before provisioning `[T11]`. | **Yes.** FireFlow / AFA run pre-change topology path and risk/compliance *What-If* simulation before approval `[A2, A3]`. | **Yes.** Policy Planner runs pre-change *Risk Analyzer* & compliance checks on proposed rules `[F5, F10]`. | **Yes.** Change Manager validates proposed changes for policy violations, security gaps and new vulnerabilities `[S1]`. | **No pre-change cross-zone risk simulator** in base Hit Count / AI Insights; Compliance Blade recalculates blade warnings on candidate edits `[C4]`. | **No pre-change segmentation risk simulator** in Policy Optimizer; PAN-OS `test security-policy-match` tests single tuples on device CLI. |
| **13** | **Rule ordering optimization** | **`[main]`** **Correctness / un-shadowing promotion:** `I7` (`PolicyReorder`) proves safe promotion of partially shadowed `I4` rules (`SAFE` vs `SAFE_INSPECTION_CHANGES`) with stacked preview. **Throughput reordering:** explicitly excluded (*"should not do"*, FROZEN 2026-12-09 design §4). **`[+design]`** Flow 2 keeps `I7` + default move targets; Flow 12 keeps throughput reordering excluded. | **Partial.** SecureChange Designer places new rules and `Updating and Committing Policy Changes` supports reordering `[T12]`; standalone throughput hit-rate reordering engine: `UNKNOWN` in public KC links. | **Yes.** AFA recommends rule reordering both to fix covered rules and to optimize rule evaluation performance `[A1]`. | **Partial.** Policy Planner recommends optimal placement for new rules and *Removable Rules* flags shadowed order issues `[F2, F10]`; automated hit-rate throughput reordering: `UNKNOWN`. | **UNKNOWN** (general optimization stated in `[S1]`; reorder mechanics offline). | **Manual.** Administrators reorder rules in SmartConsole; `Access-Control-AI-Insights.htm` `[C2]` does not document automated rule reordering. | **Partial.** Policy Optimizer *Create Cloned Rule* places the new App-ID rule directly above the legacy port rule `[P1]`; no general rulebase reorder engine. |
| **14** | **Log-based usage (Splunk / syslog)** | **`[main]`** Daily pre-aggregated Splunk CSV usage ledger (CP preset measured `2026-11-30`; PAN via generic CSV pending `ROU-9`) with enforcing-gateway covered-day accounting (90 covered days -> `I13` unused cell member, `I14` narrower source/dest/service ranges, CP ledger `I11`) + `CutoverAssessment` CSV intake. *(No live syslog listener in Insights; system-log intake is separate.)* **`[+design]`** Flow 5 (`REMOVE_MEMBER`, ledger `I11`) + Flow 9b (`I14` staged catch-all narrowing). | **Yes.** SecureTrack ingests live device **syslog** for rule/object usage & APG, and integrates with Splunk via the Tufin SecureTrack App `[T4, T14, T15]`. | **Yes.** AFA ingests firewall traffic logs / syslog for unused-rule detection and Intelligent Policy Tuner, and forwards events to SIEM/Splunk `[A1]`. | **Yes.** Security Manager ingests traffic logs via Central Syslog / SIEM feeds to drive usage and Unused Rules / Object Usage reports `[F1, F9, F11]`. | **UNKNOWN** from `[S1]` alone (syslog/usage correlation details were in offline user guides). | **Yes (CP Logs).** AI Insights analyzes Check Point SmartLog / cloud-telemetry traffic logs to recommend *Disable unmatched rules*, *Remove unmatched objects* and *Replace existing objects* `[C2]`. | **Yes (PAN Traffic Logs).** Policy Optimizer aggregates PAN-OS session-end traffic logs on-box/Panorama to track *Rule Usage* and observed App-IDs `[P1, P2, P3]`. |
| **15** | **App-ID migration (port-based to App-ID)** | **`[main]`** **Not built.** `PolicyInsightsObservedNarrower` narrows `SOURCE`, `DESTINATION` and `SERVICE` only (line 70: *"the application column is not mapped yet"*); PAN predefined App-IDs are scored in permissiveness (`PolicyRuleMetrics.PREDEFINED`) but PAN App-ID dependency trees are not collected. **`[+design]`** Scoped as Flow 11 (12.5), recommended **DEFER** (Panorama Policy Optimizer already does this natively on-box). | **No standalone port-to-App-ID migration wizard** documented in public KC (SecureTrack reads PAN App-IDs in rules/logs `[T16]`, while migration is done in PAN Policy Optimizer). | **Partial / visibility.** AlgoSec parses App-ID and maps rules to business apps (`AppViz`) `[A1, A3]`; automated port-to-App-ID rule cloning wizard: `UNKNOWN` in public docs. | **No standalone migration wizard documented.** FireMon normalizes PAN App-ID fields in rules/logs, with no standalone port-to-App-ID converter documented at `docs.firemon.com` `[F10]`. | **UNKNOWN** (not mentioned in `[S1]`; vendor docs offline). | **Not applicable** (Palo Alto PAN-OS App-ID concept; Check Point Application Control uses separate inline/ordered layers or blades). | **Yes -- gold-standard native tool.** PAN-OS *Policy Optimizer* (*No App Specified* -> monitor traffic -> *Create Cloned Rule* above legacy rule / *Add to Rule* / *Match Usage*, resolving App-ID dependencies) + *Expedition* `[P1, P3, P6]`. |
| **16** | **Object normalization / naming** | **`[main]`** Multi-vendor semantic normalization in memory (`PolicyNormalization`) + `I12` exact-value duplicate detection + `I11` unused/empty objects + S12 carried-name collision check. **No object-renaming or naming-regex enforcement workflow.** **`[+design]`** Flow 8 deduplicates equal-value objects; object renaming scoped as Flow 13 (12.7) and recommended **DEFER**. | **Yes (during change design).** SecureChange *Designer* enforces object reuse and vendor/corporate object naming conventions when designing changes `[T10, T17]`. Bulk rename of existing estate objects: `UNKNOWN`. | **Yes (during change design).** FireFlow enforces object reuse and corporate naming conventions on change tickets `[A3]`. Bulk rename cleanup flow: `UNKNOWN`. | **Partial.** Security Manager normalizes objects across vendors and searches/audits rule documentation & duplicate objects `[F3, F8]`; automated bulk object-renaming engine: `UNKNOWN`. | **Partial.** `[S1]` documents multi-vendor ruleset normalization; object naming-convention enforcement mechanics `UNKNOWN` (docs offline). | **Manual / API.** SmartConsole / `mgmt_cli` allows renaming by UID without breaking rule references, but no native naming-convention cleanup insight is documented in `[C2]`. | **Offline tool only.** *Expedition* normalizes/renames objects before import `[P6]`; in live PAN-OS/Panorama, object name is the primary key, so renaming requires updating references or Panorama rename actions. |

**Public vendor documentation sources cited above:**
- **Tufin (`forum.tufin.com` Knowledge Center):**
  - `[T1]` Cleanup Browser: `https://forum.tufin.com/support/kc/latest/Content/ST2/SecurityPolicyManagement/SecurityPolicyCleanup/CleanupBrowser.htm` (and `https://forum.tufin.com/support/kc/latest/Content/SecTrack/Cleanup_Browser.htm`)
  - `[T2]` Cleanup Configuration (`C01`, `C05`, `C06`, `C08`, `C15`): `https://forum.tufin.com/support/kc/latest/Content/ST2/SecurityPolicyManagement/SecurityPolicyCleanup/CleanupConfiguration.htm`
  - `[T3]` Rule Consolidation: `https://forum.tufin.com/support/kc/latest/Content/SecTrack/Rule_Consolidation.htm`
  - `[T4]` Automatic Policy Generator (APG) & APG Consolidation: `https://forum.tufin.com/support/kc/latest/Content/SecTrack/Automatic_Policy_Generation.htm` and `https://forum.tufin.com/support/kc/latest/Content/SecTrack/APG_CLI_Rule_Consolidation.htm`
  - `[T5]` Rule Lifecycle Management / Recertification Workflow: `https://forum.tufin.com/support/kc/latest/Content/Marketplace/RLM/creating_a_rule_recertification_workflow.htm`
  - `[T6]` SecureChange Rule Decommissioning: `https://forum.tufin.com/support/kc/latest/Content/SecChange/rule_decommission.htm`
  - `[T7]` Rule and Object Usage Report: `https://forum.tufin.com/support/kc/latest/Content/SecureTrack/Rule_and_Object_Usage_Report.htm`
  - `[T8]` Unified Security Policy (USP) & PCI DSS: `https://forum.tufin.com/support/kc/latest/Content/SecTrack/Unified_Security_Policy.htm` and `https://forum.tufin.com/support/kc/latest/Content/SecureTrack/USP_PCI_DSS.htm`
  - `[T9]` Security Policy Compliance and Audit: `https://forum.tufin.com/support/kc/latest/Content/SecureTrack/Security_Policy_Compliance_and_Audit.htm`
  - `[T10]` SecureChange Designer & Automated Change Design: `https://forum.tufin.com/support/kc/latest/Content/SecureChange/Designer.htm` and `https://forum.tufin.com/support/kc/latest/Content/SecureChange/Automated_Change_Design.htm`
  - `[T11]` SecureChange Verifier & Risk Analysis Tool: `https://forum.tufin.com/support/kc/latest/Content/SecureChange/VerifyingAccessRequests.htm` and `https://forum.tufin.com/support/kc/latest/Content/SecureChange/UsingtheRiskAnalysisTool.htm`
  - `[T12]` Updating and Committing Policy Changes: `https://forum.tufin.com/support/kc/latest/Content/SecureChange/Updating_and_Committing_Policy_Changes.htm`
  - `[T13]` Tufin Device Audit Report: `https://forum.tufin.com/support/kc/latest/Content/Suite/3736.htm`
  - `[T14]` Sending Additional Information Using Syslog: `https://forum.tufin.com/support/kc/latest/Content/SecureTrack/Syslog_Additional_Info.htm`
  - `[T15]` Navigating SecureTrack: `https://forum.tufin.com/support/kc/latest/Content/ST2/GettingStarted/Navigating-ST.htm`
  - `[T16]` Palo Alto Networks Support in SecureTrack: `https://forum.tufin.com/support/kc/latest/Content/SecureTrack/Palo_Alto_Networks.htm`
  - `[T17]` Vendor Requirements for Naming: `https://forum.tufin.com/support/kc/latest/Content/SecureChange/Vendor_Requirements_for_Device_Names.htm`
- **AlgoSec (`www.algosec.com` and `techdocs.algosec.com`; note: deep `asms-help` sub-pages behind the main portal require customer login, so mechanics not stated on public pages are marked `UNKNOWN`):**
  - `[A1]` Firewall Policy Cleanup & Optimization: `https://www.algosec.com/solutions/firewall-policy-cleanup-optimization/`
  - `[A2]` Security Policy Risk Mitigation & Compliance: `https://www.algosec.com/solutions/security-policy-risk-mitigation/`
  - `[A3]` AlgoSec FireFlow Change Automation & Recertification: `https://www.algosec.com/products/fireflow/` and `https://www.algosec.com/fireflow/`
  - `[A4]` ASMS Technical Documentation Portal & AFA Device Collection: `https://techdocs.algosec.com/en/asms/a33.00/asms-help/content/afa-admin/overview.htm` and `https://techdocs.algosec.com/en/asms/a33.10/asms-help/content/afa-admin/enabling-data-collection-for.htm`
- **FireMon (`docs.firemon.com` and `www.firemon.com`):**
  - `[F1]` Unused Rules Report: `https://docs.firemon.com/feature/Content/Security_Manager/Reports/Choose_a_Report_to_Run/Unused_Rules_Report.htm`
  - `[F2]` Removable Rules Report (shadowed / redundant): `https://docs.firemon.com/feature/Content/Security_Manager/Reports/Choose_a_Report_to_Run/Removable_Rules_Report.htm` (and `https://docs.firemon.com/sm/latest/content/reports/reports_library/analysis_reports/removable_rules_report.htm`)
  - `[F3]` Duplicate Objects Report & Rule Documentation: `https://docs.firemon.com/feature/Content/Security_Manager/Reports/Choose_a_Report_to_Run/Duplicate_Objects_Report.htm` and `https://docs.firemon.com/feature/Content/Security_Manager/Administration/Rule_Documentation.htm`
  - `[F4]` Compliance and Assessment Report: `https://docs.firemon.com/feature/Content/Security_Manager/Reports/Choose_a_Report_to_Run/Compliance_and_Assessment_Report.htm`
  - `[F5]` Risk Analyzer: `https://docs.firemon.com/feature/Content/Risk_Analyzer/About_Risk_Analyzer.htm`
  - `[F6]` Policy Optimizer (rule recertification routing): `https://docs.firemon.com/feature/Content/Policy_Optimizer/How_Rules_Route_To_Policy_Optimizer.htm`
  - `[F7]` Rule Consolidation Report: `https://docs.firemon.com/sm/latest/content/reports/reports_library/analysis_reports/rule_consolidation_report.htm`
  - `[F8]` Duplicate Objects Report (`sm/latest`): `https://docs.firemon.com/sm/latest/content/reports/reports_library/analysis_reports/duplicate_objects_report.htm`
  - `[F9]` Object Usage & Object Search Reports: `https://docs.firemon.com/sm/latest/content/reports/reports_library/usage_reports/object_usage_report.htm` and `https://docs.firemon.com/sm/latest/content/reports/reports_library/analysis_reports/object_search_report.htm`
  - `[F10]` Policy Planner: `https://docs.firemon.com/feature/Content/Policy_Planner/About_Policy_Planner.htm` and `https://www.firemon.com/products/policy-planner/`
  - `[F11]` Central Syslog Configuration: `https://docs.firemon.com/feature/Content/Administration/System/Central_Syslog_Servers.htm`
- **Skybox Security (ceased operations February 2025; `skyboxsecurity.com` manuals offline):**
  - `[S1]` *Skybox Security Suite Security Target v1.0* (Skybox-authored formal evaluation specification listed in the official Common Criteria Certified Products registry): `https://www.commoncriteriaportal.org/products/`
- **Check Point (`sc1.checkpoint.com` and `support.checkpoint.com`):**
  - `[C1]` Analyzing the Rule Base Hit Count (R81.20 / R82 Security Management Admin Guide): `https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_SecurityManagement_AdminGuide/Content/Topics-SECMG/Analyzing-the-Rule-Base-Hit-Count.htm`
  - `[C2]` Access Control AI Insights (Policy Insights in SmartConsole, R82 Security Management Admin Guide): `https://sc1.checkpoint.com/documents/latest/WebAdminGuides/EN/CP_R82_SecurityManagement_AdminGuide/Content/Topics-SECMG/Access-Control-AI-Insights.htm`
  - `[C3]` Network Object Explorer & Cross-Domain Search (Unused / Where Used objects): `https://sc1.checkpoint.com/documents/latest/WebAdminGuides/EN/CP_R81_Multi-DomainSecurityManagement_AdminGuide/Content/Topics-MDSG/Cross-Domain-Search.htm`
  - `[C4]` Compliance Software Blade: `https://sc1.checkpoint.com/documents/latest/WebAdminGuides/EN/CP_R81_SecurityManagement_AdminGuide/Content/Topics-SECMG/Compliance.htm`
  - `[C5]` Policy verification hide/shadow behavior (`sk123572`, `sk161574`): `https://supportcenter.checkpoint.com/s/article/sk123572` and `https://supportcenter.checkpoint.com/s/article/sk161574`
  - `[C6]` Management API Reference (`show-access-rulebase`, `show-time`, `add-time`): `https://sc1.checkpoint.com/documents/latest/APIs/index.html#cli/show-access-rulebase~v2.2.1` and `https://sc1.checkpoint.com/documents/latest/APIs/index.html#web/show-time`
- **Palo Alto Networks (`docs.paloaltonetworks.com` and `knowledgebase.paloaltonetworks.com`):**
  - `[P1]` Migrate Port-Based Policy to App-ID Using Policy Optimizer: `https://docs.paloaltonetworks.com/pan-os/content/netsec-mgt/best-practices/migrate-port-based-policy-expedition/migrate-to-application-based-policy-using-policy-optimizer`
  - `[P2]` Policy Optimizer -- Remove Unused Rules & View Policy Rule Usage: `https://docs.paloaltonetworks.com/pan-os/content/pan-os-policy-optimizer/remove-unused-rules` and `https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/view-policy-rule-usage.html`
  - `[P3]` Policy Optimizer -- Rules with Unused Applications: `https://docs.paloaltonetworks.com/pan-os/content/pan-os-policy-optimizer/identify-security-policy-rules-with-unused-applications`
  - `[P4]` Shadow Rule Commit Warnings KB: `https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClVXCA0`
  - `[P5]` Shadow Warning CLI Verification KB: `https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA14u000000c8Cn`
  - `[P6]` Panorama Unused Shared Objects & Expedition Cleanup: `https://docs.paloaltonetworks.com/panorama/9-1/panorama-admin/manage-firewalls/manage-device-groups/manage-unused-shared-objects` and `https://docs.paloaltonetworks.com/pan-os/content/netsec-mgt/best-practices/migrate-port-based-policy-expedition`
  - `[P7]` AIOps for NGFW -- Best Practices for NGFWs: `https://docs.paloaltonetworks.com/aiops/aiops-for-ngfw/aiops-for-ngfw-admin/best-practices-for-ngfw`
  - `[P8]` AIOps for NGFW Overview: `https://docs.paloaltonetworks.com/aiops/aiops-for-ngfw/aiops-for-ngfw-admin/aiops-for-ngfw`
  - `[P9]` PAN-OS Schedule Objects: `https://docs.paloaltonetworks.com/pan-os/content/pan-os-admin/policy-objects/objects-schedules`

### 11.3 What is missing vs what Overwatch has that others lack ("the extra")

#### A. Missing items -- separated by which plane owns them

1. **Missing inside Policy Insights (scoped as Flows 7-13 in section 12):**
   - **Long-disabled rule deletion run (`Flow 7`):** `I8` lists disabled rules with `V120` disabled-since age, but Flows
     1-6 had no run flow to purge rules already disabled for `>= 90/180` days (Tufin `C05`, Check Point *Delete disabled
     rules*).
   - **Duplicate object consolidation run (`Flow 8`):** `I12` (`PROVEN`) detects equal-value objects on `main`, but
     lacked a 2-stage replace-references-then-delete workflow.
   - **Risk-ranked broad rules and staged catch-all narrowing (`Flow 9`):** `I6` and `I14` exist on `main` and `S8`
     ranking is frozen in principle (`2026-12-09` D5), but broad rules are not yet risk-ranked on the queue or wired
     into a safe clone-above-catch-all narrowing run (comparable to Tufin APG, AlgoSec Intelligent Policy Tuner, and
     Check Point AI Insights staging).
   - **Pre-change what-if check for a planned rule (`Flow 10`):** `CutoverAssessment` handles fabric-redirect traffic
     replay, while Insights lacks a quick single-rule what-if report (*"if I add this rule at `#P`, does it violate Zone
     Matrix, is it already shadowed, can it merge into `#K`, or does it shadow lower rules?"*).
   - **Port-based to App-ID migration (`Flow 11`), throughput rule reordering (`Flow 12`), and bulk object renaming /
     naming normalization (`Flow 13`):** evaluated in section 12 and recommended to **defer / exclude**.
2. **Owned by adjacent Overwatch planes (already contracted or planned; not duplicated inside Insights):**
   - **Multi-owner periodic recertification campaigns** -> `RULE_RECERTIFICATION_CONTRACT.md` (`DRAFT` rev 2.2, waiting
     on the 10-question council) + step `S11` wiring `PolicyRecertificationBridge`.
   - **Automated device provisioning (pushing rule edits to firewalls/managers)** -> reserved **Overwatch Change**
     (`ui2-change`, Part W `DRAFT -- DO NOT FREEZE`), held behind gates `W-G1..W-G10` and `AGENTS.md` class 3/4 write
     prohibition.
   - **Data-centre LB, ACI fabric and Nexus switch hops in multi-hop path trace** -> `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md`
     and `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md`.
   - **Cisco ASA and FortiGate in Policy Insights (`I1`-`I14`)** -> already in `PolicyHygiene` and `PolicyLookup`; joins
     Insights after `asa_fortigate_policy_model` real-environment validation (`POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md`
     §4 `Later`).

#### B. What Overwatch has that others lack ("the extra")

1. **Formal three-valued soundness, explicit evidence grades (`PROVEN` .. `NOT_EVALUABLE`), and coverage honesty
   (`PolicyHygiene`, `PolicyInsights`):** Overwatch never hides unresolved FQDNs, dynamic groups, uncollected fields or
   budget caps behind a green percentage or composite "optimization score". Every screen and `POL-01` report prints how
   many rules were `decided`, the ceiling `upToWithLogs`, which earlier blocker `#N` holds `waiting` rules, and
   `INSTALL_STATE_NOT_VERIFIED` on every management-intent finding.
2. **Symbolic equivalence proofs for multi-rule union cover (`I3`), safe promotion (`I7`, distinguishing `SAFE` from
   `SAFE_INSPECTION_CHANGES`), stacked subset previews (`PolicyProposal`), and `k`-rule exact box-union merges with
   non-adjacent crossing proof (Flow 3):** proves mathematically that `M(merged) == U M(ri)` and that crossing
   intermediate rules preserves every packet's verdict, while preserving every change ticket in comments/descriptions
   verbatim separated by a single space.
3. **26-hour unknown-timezone expiry margin and 105-offset agreement proof (`PolicySchedule`):** prevents false
   "expired" cleanups on gateways whose local timezone was not collected -- a real failure mode when Check Point time
   objects ignore ISO timezone offsets.
4. **Enforcing-gateway covered-day log accounting (`RouEnforcingGateways`, `RouLedgerDayCoverage`):** a calendar day
   counts toward the 90-day log-unused threshold *only* when every gateway enforcing the rule supplied logs for that day
   and the rule had logging on, eliminating false "unused" claims caused by SIEM/syslog collection outages.
5. **Zero-write-credential governance with hash-pinned proposals (`409 RULE_CHANGED_WHILE_REVIEWING`) and SHA-256
   chained multi-stage cleanup reports (`Report.0 -> Report.1 -> ... -> Report.n`):** delivers full change-board auditability,
   passive post-collection verification, and inter-stage hit gates in **W0** without granting an NSPM tool write
   credentials onto crown-jewel firewall managers.
6. **Built-in deterministic post-parsing masking (`aiview` / `TopologyNamePseudonymizer` / `PolicyPrivacy` /
   `ReportDocumentMasker`):** every queue, diff, trace, segmentation report and `POL-01` export works identically in
   masked mode (`FW-TANGO-04`, `192.0.2.x`), enabling safe external review, troubleshooting and governance without raw
   topology exposure.
7. **Operational planes unified in the same evidence platform:** direct-device HA/ClusterXL/VSX/FGCP/ASA failover
   readiness and fenced failover execution (`RPT-05`), encrypted config backups with size/log anomaly checks (`RPT-03`),
   direct-device path FIB/NAT corroboration (`PathValidation` A6), pre-cutover ACI flow replay (`ACI-01`), and offline
   Packet Analysis + Data Sanitizer -- capabilities outside traditional NSPM tools.

## 12. Gaps to close in Policy Insights (Flows 7..13: include vs defer)

Each Insights-fitting gap from section 11.2 is scoped below in the same `Scope > Selection > Action > Report > Action.n >
Report.n` chain and `W0/W1` write boundary, with an explicit **INCLUDE** or **DEFER** recommendation:

| Flow | Gap closed (table row) | Backing evidence on `main` | Stages & write boundary | Recommendation | PO question |
|---|---|---|---|---|---|
| **Flow 7** | Long-disabled rules cleanup (rows 1, 9; Tufin `C05`, CP *Delete disabled rules*) | `I8` (`PROVEN`) + `PolicyDisabledRuleFacts` (`V120` disabled-since, `V208` modifier) | 1 stage (`DELETE_RULE`) + passive `REMOVAL_OBSERVED`; **W0 now** (W1 after Flow 1 pilot) | **INCLUDE** | Q27 |
| **Flow 8** | Duplicate object consolidation (row 6) | `I12` (`PROVEN` equal type & values in one CP domain or PAN scope) | 2 stages: Stage 1 replace refs (`CONSOLIDATE_OBJECT`) -> Gate (0 refs) -> Stage 2 `REMOVE_OBJECT`; **W0 only** | **INCLUDE** | Q28 |
| **Flow 9** | Overly permissive / risky rule ranking & log narrowing (rows 7, 14) | `I6` (`High` breadth) + `ZoneMatrixEvaluator` + `S8` (frozen D5) + `I14` (`PolicyInsightsObservedNarrower`, `SUPPORTED`) | **9a:** read-only `S8` risk ranking + `Report.0`. **9b:** 3-stage clone-above-catch-all (`NARROW_RULE`) -> 0-hit gate -> disable -> delete; **W0 only** (9b after `L10` real-env) | **INCLUDE** (9a now; 9b after `L10` real-env) | Q29, Q30, Q31 |
| **Flow 10** | Pre-change what-if check for a planned rule (row 12) | `ZoneMatrixEvaluator`, `PolicyHygiene`, `PolicyUnionCover`, `PolicyMerge`, `PolicyRuleMetrics` | Read-only assessment + `POL-01` what-if `Report.0` (0 write stages); **W0 read-only** | **INCLUDE** | Q32 |
| **Flow 11** | Port-based to App-ID migration on Palo Alto (row 15) | Not mapped in `PolicyInsightsObservedNarrower` (line 70); `ROU-9` PAN log preset open; PAN App-ID dependencies uncollected | Would be 3-stage clone-above-port-rule (`W0 only`) | **DEFER** (covered natively on-box by PAN Policy Optimizer; awaits `ROU-9`) | Q33 |
| **Flow 12** | Throughput / hit-rate rule reordering (row 13) | Correctness reorder `I7` is already in Flow 2; throughput reorder is *"should not do"* in FROZEN 2026-12-09 design §4 | Would be 1-stage `REORDER_RULE` (`W0`) | **DEFER / EXCLUDE** (keep frozen exclusion) | Q33 |
| **Flow 13** | Bulk object renaming & naming-convention normalization (row 16) | `I11` covers empty/unused groups (Flow 4), `I12` covers value duplicates (Flow 8); no naming-regex table exists | Would be 1-2 stage rename plan (`W0 only`) | **DEFER** (high PAN primary-key blast radius for cosmetic gain) | Q33 |

### 12.1 Flow 7: long-disabled rules cleanup (`I8`) -- Recommend: INCLUDE

- **Why:** Flow 1 disables unused active rules and deletes them 7 days later, leaving behind legacy rules that were
  *already* disabled months ago (`I8`). Both Tufin (`C05`) and Check Point AI Insights (*Delete disabled rules*) treat
  long-disabled rules as an immediate, zero-verdict-change cleanup win.
- **Chain & boundary (`W0` now):**
  - **Scope:** One package; minimum disabled age `D` days (default **90 days**; pills `All`, `>= 30d`, `>= 90d`,
    `>= 180d`). Optional `Report.0`: `POL-01` Disabled queue report.
  - **Selection:** `I8` (`PROVEN`) rows matching age `>= D`. Rules disabled at the oldest stored snapshot
    (`FIRST_COLLECTION`) show *"Disabled at first collection <date>"* (never an invented age) and carry a warning when
    selected under an age filter. Options: **`DELETE_RULE`** (default for `OBSERVED >= D`), **`KEEP_WITH_REASON`**
    (cold-standby / DR rule).
  - **Action.1 / Report.1:** Single-stage `DELETE_RULE` proposal (the rule is already disabled, so a disable stage is
    redundant) + W0 change plan showing disabled-since evidence, last modifier (`V208`), and comment preview.
  - **Gate & Final report:** Next complete collection verifies `REMOVAL_OBSERVED` (or `DRIFTED` if re-enabled in the
    meantime).

### 12.2 Flow 8: duplicate object consolidation (`I12`) -- Recommend: INCLUDE

- **Why:** Overwatch already computes `I12` (`PROVEN` within one Check Point domain or one Palo Alto `Shared` / device
  group scope: identical object type and identical resolved values), and frozen next-phase design `S10` already planned
  `CONSOLIDATE_OBJECT`. Without replacing references first, duplicate objects stay referenced and Flow 4 (`I11`) can
  never remove them.
- **Chain & boundary (`W0` only):**
  - **Scope:** One object scope (Check Point domain; Palo Alto `Shared` or one device group). Lists counted packages and
    uncollected reference kinds (same honesty block as Flow 4, section 7.1).
  - **Selection:** `I12` duplicate clusters (`PROVEN`). Per cluster, one **canonical surviving object** `c` is chosen
    (default: highest collected reference count, tie-broken lexicographically; operator may pick any member of the
    cluster, or `KEEP_WITH_REASON`). Excluded: dynamic, tag, unresolved objects, and cross-scope Palo Alto overrides
    (`PanObjectInsights.PRECEDENCE`).
  - **Action.1 / Report.1 (Stage 1 -- Replace references, `CONSOLIDATE_OBJECT`):** W0 plan listing every collected rule
    cell and group in the scope that references each duplicate `d_i`, instructing replacement with `c` (`objectHash` and
    referencing `ruleHash`/`objectsHash` pinned), plus an explicit check instruction for uncollected manager surfaces
    (Check Point VPN/topology, Palo Alto templates/Decryption/PBF).
  - **Gate 1 -> 2:** Complete collection observes `c` unchanged (`REPLACE_OBSERVED`) and `d_i` now at **zero** collected
    rule/group references (`I11`). No waiting period is required because `c` and `d_i` had `PROVEN` identical resolved
    values, so packet matching is unchanged.
  - **Action.2 / Report.2 (Stage 2 -- Delete unreferenced duplicates, `REMOVE_OBJECT`):** W0 plan to delete `d_i` (warned
    on `INDICATED` uncollected-reference scopes, exactly as Flow 4).
  - **Final report:** `REMOVAL_OBSERVED` per duplicate object; scope object count before and after.

### 12.3 Flow 9: broad / risky rule ranking (`S8`) and staged catch-all narrowing (`I14`) -- Recommend: INCLUDE

- **Why:** Closes parity with Tufin *APG*, AlgoSec *Intelligent Policy Tuner*, and Check Point AI Insights (*Replace
  existing objects* with staging), using engines Overwatch already has (`I6`, `ZoneMatrixEvaluator`, and
  `PolicyInsightsObservedNarrower` `I14`) while honoring frozen decision `D5` (reasons/points, never a percentage) and
  `D8` (no `I14` proposal before ledger real-env validation `L10`).
- **Two-part delivery under one contract shape:**
  - **Flow 9a (Read-only `S8` risk ranking on the `Broad` queue and `POL-01` `Report.0` -- ships immediately):** Every
    `I6` (`High` permissiveness) rule is ranked by a closed, PO-approved reason table (Q29, Q30): (1) Zone Matrix
    outcome on the latest published matrix (`VIOLATION` highest, then `VIOLATION` with `IDENTITY_IGNORED` /
    `TIME_IGNORED`, then `NOT_EVALUABLE`), (2) `Any` source + `Any` destination + `Any` service combinations, (3) match
    against a closed high-risk service table (cleartext/admin/database ports: FTP, SSH, Telnet, RPC/SMB, SQL/DB, RDP,
    SNMP, `Any`), and (4) active hit count vs zero hits. Displayed solely as ordered closed reason badges and points
    (never a risk percentage).
  - **Flow 9b (Staged catch-all narrowing run from `I14`, `NARROW_RULE`, `W0` only -- unlocked once `rou_ledger_l10_real_env`
    validates the ledger):**
    - **Scope:** One package with `>= 90` covered log days (`D1`). Waiting days between stages (default 7, configurable
      up to 90).
    - **Selection:** `I14` (`SUPPORTED`) candidates on `LOGGED` `I6` rules (`PolicyInsightsObservedNarrower`: up to 10
      existing narrower objects + smallest prefixes/port ranges covering observed `SOURCE`, `DESTINATION`, `SERVICE`
      values). Never edits the broad rule in place!
    - **Action.1 / Report.1 (Stage 1 -- Write narrower rule above catch-all):** W0 plan to create the narrower rule
      **directly above** the broad `I6` rule (inheriting action, profile/logging, zones, install-on, and carried comment
      `"Narrowed from rule <id>"`), keeping the original broad rule **enabled** directly below it with logging on as a
      safety catch-all.
    - **Gate 1 -> 2:** `CREATED_OBSERVED` on the narrower rule + waiting period + **zero new hits (and zero newly logged
      flows) on the original broad catch-all rule below it**. Any hit on the broad catch-all rule proves real traffic
      outside the 90-day observed set and **HOLDS** Stage 2 automatically, preventing an outage.
    - **Action.2 / Report.2 (Stage 2 -- Disable broad catch-all):** `DISABLE_RULE` on the broad rule.
    - **Gate 2 -> 3 & Action.3 / Report.3 (Stage 3 -- Delete broad catch-all):** Waiting period + still disabled + zero
      new hits -> `DELETE_RULE` on the broad rule; `Final report` records before/after breadth and covered-day window.

### 12.4 Flow 10: pre-change what-if check for a planned rule -- Recommend: INCLUDE (read-only)

- **Why:** Closes pre-change policy what-if parity (row 12, and `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` §4
  `Later` *"what-if check for a planned rule"*) with zero new collector or device contact, stopping redundant or
  segmentation-violating rules *before* an administrator writes them.
- **Chain & boundary (read-only `W0` assessment, `Report.0` only):**
  - **Scope:** One stored package, target section/phase, and proposed insertion position `P` (default: top of section,
    or above/below a named rule).
  - **Selection (candidate input):** Source, destination, service, application, zones (`PAN`), install-on targets, and
    action (`accept` / `drop`), entered using existing stored object references or CIDR/port literals (warned, never
    refused on policy grounds).
  - **Evaluation & Report.0 (`POL-01` what-if mode):** Pure in-memory run over `snapshot + candidate@P` reporting four
    deterministic checks:
    1. **Zone Matrix segmentation check:** `COMPLIANT`, `VIOLATION` (listing violating zone pairs and cells against the
       published matrix version), or `NOT_EVALUABLE`.
    2. **Reachability at position `P`:** whether earlier rules `1..P-1` already cover the candidate (`I1`/`I3`
       redundant -- *"no new rule needed; already allowed by rule #K"*), conflict with it (`I2`), or partially overlap
       it (`I4`).
    3. **Consolidation alternative (`I5`):** whether an existing rule in the section already differs in only one cell
       and can be widened safely instead of adding another rule.
    4. **Downstream impact & breadth (`I6`):** which existing rules `P..end` the candidate would newly shadow or
       conflict with, plus its `PolicyRuleMetrics` permissiveness score and high-risk service reasons.
  - Stored optionally as an immutable read-only assessment / `POL-01` report artefact (SHA-256 audited, masked for
    `aiview`); creates no device write stage.

### 12.5 Flow 11: port-based to App-ID migration (Palo Alto) -- Recommend: DEFER

- **Scoped shape (if ever enabled):** On a `PAN` package whose usage ledger maps the `application` column (after
  `ROU-9`), select `I6` / port-based rules (`application = any`), stage 1 write a cloned App-ID rule above the port rule
  (`service = application-default` or observed ports), gate on zero hits on the legacy port rule below, stage 2 disable
  legacy rule, stage 3 delete.
- **Why DEFER:** (1) `PolicyInsightsObservedNarrower` does not yet map the `application` column and `ROU-9` (Palo Alto
  log export measurement) is still open; (2) PAN-OS App-ID definitions carry implicit `depends-on` application trees in
  vendor content updates that Overwatch does not collect (`PolicyRuleMetrics.PREDEFINED`), so generating an App-ID list
  from Splunk logs alone can omit required parent applications; (3) Panorama / PAN-OS **Policy Optimizer** already ships
  this exact workflow natively on the firewall/Panorama with full live App-ID dependency metadata (`[P1]`).

### 12.6 Flow 12: rule ordering optimization for throughput -- Recommend: DEFER / EXCLUDE

- **Scoped shape:** Moving high-hit rules higher up in a section when `PolicyReorder`'s crossed-rule equivalence check
  proves `SAFE`.
- **Why DEFER / EXCLUDE:** Correctness reordering (`I7` un-shadowing promotion) is already included in Flow 2.
  Throughput-only reordering was explicitly placed in **Out of scope ("should not do")** in FROZEN
  `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` §4 because modern firewall lookup engines do not scan rules linearly
  in software, and promoting high-hit rules churns rule order and change history without measurable forwarding benefit.

### 12.7 Flow 13: bulk object renaming and naming-convention normalization -- Recommend: DEFER

- **Scoped shape:** Check stored object names against a per-vendor naming template (for example `HOST-*`, `NET-*`,
  `GRP-*`) and emit a W0 rename plan (`Report.1`) verified on the next collection.
- **Why DEFER:** Unreferenced empty groups are already cleaned up by Flow 4 (`I11`) and duplicate-value objects by Flow
  8 (`I12`). In Palo Alto PAN-OS XML, an object's **name is its primary identifier** in every rule and group across the
  device-group hierarchy (unlike Check Point UIDs), giving bulk renames a wide `CLASS_3` blast radius for purely
  cosmetic gain. Naming standards are better enforced on *new* objects when Overwatch Change (Part W) is designed later.

## 13. Amendments this design would need (none made here)

1. **Part R amendment** (`POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` section 2):
   - the multi-stage cleanup run (`policy_cleanup_run`, `policy_cleanup_run_step`, section 3) and chained `POL-01` run
     block (plus `POL-01` read-only what-if mode for Flow 10);
   - new option kinds `EXTEND_SCHEDULE` (W0-only, Flow 6), `REMOVE_OBJECT` (Flows 4, 5, 8), `CONSOLIDATE_OBJECT` (Flow
     8), `REMOVE_MEMBER` (Flow 5), and `NARROW_RULE` (Flow 9b, gated on `L10` real-env);
   - new observation words `CREATED_OBSERVED` (6.8, also used by 9b), `EXTEND_OBSERVED` and `SCHEDULE_MADE_PERMANENT`
     drift reason (9.3), and `REPLACE_OBSERVED` (12.2);
   - finding queues / modes for consolidation, timed sub-filters (bounded vs open-ended recurring, closing
     `policy_insights_onetime_hours_range_schedule`), object-scope proposals (`objectHash` version pin), and Flow 10
     what-if check.
   - Needs Flyway migrations (extending V344/V353 CHECKs, run tables, object-scope proposal header), numbers reserved at
     implementation time via `reserve-migration.sh`.
2. **S12 amendment** (`POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` section 8): groups of 2 to the cap (default 5);
   non-adjacent members with the `I7` crossing proof; differing dimension limited to source, destination, service; Palo
   Alto tags carried; name collision check; item 2 "disable -- never delete" extended with a delete stage after the
   gate; lifecycle options A and B; timed rules (even expired ones) kept unconditionally excluded.
3. **Observation fix** (R-7): `CREATED_OBSERVED` for the S12 shape (6.8). Inside the frozen Part R intent; a test-backed
   correction, no decision needed beyond the S12 amendment.
4. **S8 closed ranking table** (`POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` row S8 / D5): fixes the closed
   Zone Matrix + `Any`-selector + high-risk service reason table for Flow 9a (Q29, Q30).
5. **Decision Q7 of 2026-11-24**: only if the PO wants vendor-native W0 output (Step 11).
6. **Part W**: unchanged and still prohibited; W1 for `DISABLE_RULE` / `DELETE_RULE` (Flows 1, 2, 6 expired, 7) enters
   only after gates `W-G1..W-G10` and a new ratified PO decision record (Step 12), while `EXTEND_SCHEDULE`, rule
   creation (Flows 3, 9b) and object removal/consolidation (Flows 4, 5, 8) remain W0.

## 14. UNKNOWN (stays fail-closed)

- Vendor field length and character limits for rule name, comment, description and tags (both vendors).
- Whether a Check Point policy install, rule creation or move resets or delays hit counts (S7 research, item 3.3);
  member aggregation on clusters.
- Check Point's exact gateway enforcement matrix when a `time` object sets `recurrence: None` alongside enabled
  `hours-ranges` *inside* the `[start, end]` dates, and the `Interval` recurrence pattern's day/hour fields
  (`POLICY_INSIGHTS_P1_NOTES.md` line 214): kept fail-closed (`unknown` / `ZONE_UNKNOWN` when timezone is unstored;
  `expired` proven only past `end` + 26 h margin).
- Palo Alto rule `@uuid` behaviour on recreate and move (U-PAN-3); positioning across sections (U-CP-2, U-PAN-4).
- Palo Alto App-ID implicit dependency graph (`depends-on` / `implicit-use-applications` in vendor content packs, not
  present in collected XML configuration -- one reason Flow 11 is deferred).
- What an empty rule cell means after a member removal, per vendor (last-member removal is never proposed).
- Whether a Check Point layer is shared by packages not collected by Overwatch.
- References to objects and schedule objects from parts of the configuration Overwatch does not collect (7.1, 9.3).
- External NSPM mechanics marked `UNKNOWN` in section 11.2 where a vendor shut down its public documentation portal
  (Skybox Security, February 2025) or gates deep product manuals behind customer login (`techdocs.algosec.com`).

## 15. Questions for the PO (recommended answer first -- one poll settles the contract)

### Core cleanup architecture and Flows 1-5

1. **Q1 Write path.** All included flows run as W0 (Overwatch plans and verifies, the administrator applies) until Part
   W is approved. Recommended: **yes**.
2. **Q2 Vendor-native W0 output** (amends 2026-11-24 Q7). Recommended: **yes in principle, one vendor at a time, each
   after a vendor documentation research record**; until then the human-readable change list. Alternative: change list
   only.
3. **Q3 Cleanup run record** (section 3, one migration). Recommended: **yes**.
4. **Q4 Report chain.** Each stage report opens with the previous stage's observed outcome and names the previous report
   by id and SHA-256; Report.0 (candidate list) optional. Recommended: **yes**.
5. **Q5 Waiting period.** Default **7 days**, counted from the collection that observed the stage applied (not from
   approval), an installation setting (1 to 90 days). Recommended: **yes**.
6. **Q6 Consolidation lifecycle default.** Recommended: **B (write new, disable after 7 days, delete after 7 more days)
   as default; A selectable per run**.
7. **Q7 Deletion in consolidation** (amends S12 "never delete"). Recommended: **allow deleting members as the last stage,
   only after the gate passes (members still disabled, no new hits)**.
8. **Q8 Members per merge.** Recommended: **2 to 5**.
9. **Q9 Differing dimension.** Recommended: **source, destination or service only; application must be equal**.
10. **Q10 User-based rules.** Recommended: **never merged in the first release** (stricter than "not with plain
    rules"); merging two user-based rules with identical user references is a later step.
11. **Q11 Non-adjacent members.** Recommended: **allowed when the I7 crossed-rule proof holds for every rule between;
    never across sections unless the operator turns on the existing Check Point toggle**.
12. **Q12 Identical carried values** (for example the same change number in two comments). Recommended: **keep each
    distinct value once (exact equality, no other normalization)**. Alternative: keep every value as frozen today.
13. **Q13 Check Point "Merged from rules <ids>" line.** Recommended: **append to the end of the new rule's comment after
    one space** (no description field in the stored Check Point model).
14. **Q14 Palo Alto tags.** Recommended: **union of the members' tags in rule order, each once; tags no longer block a
    merge; target tags must stay equal**.
15. **Q15 Name of the merged rule.** Recommended: **the S12 concatenated name by default, checked for collisions; the
    operator may replace it (warned, never refused)**.
16. **Q16 Unused objects selection.** Recommended: **`PROVEN` objects pre-ticked; `INDICATED` objects listed and ticked
    only by the operator, with the uncounted reference kinds shown**.
17. **Q17 Log-based findings.** Recommended: **keep D1 (90 covered days); add `REMOVE_MEMBER` and `REMOVE_OBJECT`; never
    propose removing the last member of a cell**.
18. **Q18 Flow 1 default.** Recommended: **disable first, delete after the waiting period and the gate; "delete now"
    available with a warning**.
19. **Q19 Recently created rules in flow 1.** Recommended: **warn (never refuse) when rule history first observed the
    rule fewer than X days ago**.
20. **Q20 Shadowed rule with hits.** Recommended: **show "shadowed but hit" and hold the item by default; the operator
    may override with a reason**.
21. **Q21 First W1 pilot, when Part W gates are met.** Recommended: **disable of unused rules (flow 1) only; the vendor
    stays open (Q-R4)**.

### Flow 6 (timed / scheduled rules)

22. **Q22 Timed rules flow (`Flow 6`) and consolidation exclusion.** Include Flow 6 (Check Point `time`/`time-group` and
    Palo Alto `schedule` rules) in the cleanup run and `POL-01` report chain under W0, and keep **all** timed rules
    (even already-expired ones) unconditionally excluded from Flow 3 consolidation. Recommended: **yes**.
23. **Q23 Check Point one-time schedule with `hours-ranges` (closes `policy_insights_onetime_hours_range_schedule`).**
    Keep `PolicySchedule` time/expiry evaluation unchanged (proven expired past `end`, plus 26 h when gateway timezone
    is unknown; fail closed inside bounds when timezone is unknown), classify Flow 6 sub-filters and badges by finite
    closing bound (**Bounded (one-time)** and **Bounded (daily/repeating hours)** with `end != null` vs **Open-ended
    recurring** with `end == null`), and close backlog item `policy_insights_onetime_hours_range_schedule`. Recommended:
    **yes**.
24. **Q24 Expired rule default action in Flow 6.** Recommended: **`Disable, then delete` (2-stage with 7-day wait and
    hit check) as the pre-selected default; `Delete now` (1-stage) selectable with one click**. Alternative: `Delete
    now` as default for `PROVEN` expired schedules.
25. **Q25 Expiring-within-`N`-days horizon and actions in Flow 6.** Use the installation's `expiring_horizon_days`
    setting (default **14 days**, range 1-90, overridable per run); offer **Report expiring (`Report.0`)** and **Extend
    (W0 change plan)** as primary actions, warning (`Behaviour changes`) if an operator picks immediate disable/delete
    before expiry. Recommended: **yes**.
26. **Q26 Extend action (`EXTEND_SCHEDULE`) and shared-schedule guard.** Keep `EXTEND_SCHEDULE` as a **W0 change plan
    only permanently** (never a device write in W0 or W1), requiring a `proposedEndDate` and ticket/reason, warning to
    create a new dedicated schedule object whenever the current schedule object is shared with unselected rules (or in
    an uncounted scope), and verifying passively as `EXTEND_OBSERVED` (flagging `SCHEDULE_MADE_PERMANENT` as `DRIFTED`
    if the schedule was removed instead of extended). Recommended: **yes**.

### NSPM gap flows (Flows 7-13) and step-by-step delivery

27. **Q27 Flow 7 -- Long-disabled rules cleanup (`I8`).** Include a 1-stage `DELETE_RULE` W0 cleanup run for rules
    already disabled in `I8`, with default filter **observed disabled >= 90 days** (pills `All`, `>= 30d`, `>= 90d`,
    `>= 180d`; `FIRST_COLLECTION` rules flagged and warned). Recommended: **yes, include**.
28. **Q28 Flow 8 -- Duplicate object consolidation (`I12`).** Include a 2-stage W0 cleanup run (`CONSOLIDATE_OBJECT`
    replace references in collected rules/groups -> verify 0 collected references -> `REMOVE_OBJECT` delete duplicates),
    defaulting the surviving canonical object to the most-referenced object in the scope. Recommended: **yes, include**.
29. **Q29 Flow 9a -- Broad-rule risk ranking (`S8` in `Broad` queue & `POL-01`).** Rank `I6` broad rules using closed
    reason badges and points joining Zone Matrix outcome (`VIOLATION` / `TIME_IGNORED` / `NOT_EVALUABLE`), `Any`
    selector combinations, a closed high-risk service list, and hit presence (reasons only, never a percentage, per
    frozen D5). Recommended: **yes, include**.
30. **Q30 Closed high-risk service table for Flow 9a (`S8`).** Seed the closed high-risk service reason table with
    cleartext, remote-admin and database ports (`tcp/21` FTP, `tcp/22` SSH, `tcp/23` Telnet, `tcp/135,137-139,445`
    RPC/SMB, `tcp/1433,1521,3306,5432` DB, `tcp/3389` RDP, `udp/161` SNMP, plus `Any` service), changed only by contract
    amendment. Recommended: **yes**.
31. **Q31 Flow 9b -- Staged catch-all narrowing from logs (`I14` `NARROW_RULE`).** Include in this contract as a
    3-stage W0 run (Stage 1 write narrower rule directly above the broad `I6` rule while keeping the broad rule enabled
    below as a logged catch-all -> wait & hold if catch-all gets any hit -> Stage 2 disable broad rule -> Stage 3 delete
    broad rule), gated in delivery on `rule_recertification_campaigns__rou_ledger_l10_real_env` (frozen D8).
    Recommended: **yes, include (build after L10 real-env)**.
32. **Q32 Flow 10 -- Pre-change what-if check for a planned rule.** Include a read-only W0 check and `POL-01` report
    evaluating a candidate rule at position `P` against Zone Matrix segmentation, earlier covering/conflicting rules,
    `I5` merge-instead candidates, and `I6` breadth before the rule is added. Recommended: **yes, include as a read-only
    step**.
33. **Q33 Deferred / excluded NSPM items (Flows 11, 12, 13).** Defer Flow 11 (Palo Alto port-to-App-ID migration,
    handled natively on-box by Panorama Policy Optimizer and awaiting `ROU-9`), keep Flow 12 excluded (throughput rule
    reordering, per frozen 2026-12-09 `"should not do"`), and defer Flow 13 (bulk object renaming / naming-convention
    normalization). Recommended: **yes, defer Flows 11 and 13 and keep Flow 12 excluded**.
34. **Q34 Step-by-step delivery order.** Deliver in section 16 order (`Steps 1-12`): read-only detection and report
    steps (`Steps 1-5`) first, W0 multi-stage chained cleanup runs (`Steps 6-10`) second, and W0 vendor-native export
    (`Step 11`) plus the W1 single-action pilot (`Step 12`) strictly last. Recommended: **yes**.

## 16. Step-by-step delivery plan

Ordering rules (PO 2026-12-18):
- **Every step ships alone** with an immediate, operator-visible screen or report result and full `aiview` masked
  verification.
- **Ordered by value to the PO, with all pure read-only detection and report steps (`Steps 1-5`) before any ledgered
  multi-stage W0 run step (`Steps 6-10`), and all W0 steps before any vendor-command export (`Step 11`) or W1
  device-write boundary step (`Step 12`).**
- Steps 1-11 make **zero device contact** and issue **zero new device commands**. Migrations in Steps 6 and 9 reserve
  their Flyway version numbers via `reserve-migration.sh` when their lane starts.

| Step | Size | Shippable scope | Operator-visible result | Dependency on PO answers & gates |
|---|---|---|---|---|
| **1** | **S** | **Timed-rule detection completion & queue `Report.0` refinements (Flows 1, 2, 6 read-only half):** add bounded (`end != null`, with or without daily `hours-ranges`) vs open-ended recurring (`end == null`) sub-filters and badges on the Timed/Expired queue (closing `policy_insights_onetime_hours_range_schedule`), shared-schedule reference counts (`used by K rules`), recently-created rule age warning (`V120` `< X` days) on Unused, and `"shadowed but hit"` flag on Shadowed, all printed in `POL-01` queue reports (`Report.0`). | Operators immediately filter expired, expiring-soon, bounded daily-hours and open-ended recurring timed rules, see shared-schedule and new-rule warnings, and export one-click `POL-01` expiring/candidate reports (PDF/CSV/XLSX). | **Q19, Q20, Q22, Q23, Q25** (zero migrations). |
| **2** | **S** | **S12 merge passive observation fix (`CREATED_OBSERVED`, section 6.8):** teach `PolicyProposalObservation` to match a newly created merged rule directly above disabled members by fail-closed cell/action/setting equality on 2-rule S12 proposals. | Saved S12 merge proposals verify cleanly as `CREATED_OBSERVED` + `DISABLE_OBSERVED` after the next policy collection instead of showing false `DRIFTED` / `PENDING`. | **None** (bug fix inside already-frozen Part R R-7 and S12; zero migrations). |
| **3** | **M** | **Broad-rule risk ranking & prioritized `POL-01` report (`S8` + Flow 9a, read-only):** join `I6` broad rules with the latest published Zone Matrix verdict (`VIOLATION` / `TIME_IGNORED` / `NOT_EVALUABLE`), `Any`-cell combinations, the closed high-risk service table, and hit facts; sort the `Broad` queue and `POL-01` queue report by closed risk reasons. | Policy owners see which broad rules violate segmentation or expose high-risk admin/DB services at the top of the `Broad` queue and export a ranked `POL-01` remediation report. | **Q29, Q30** (builds on frozen 2026-12-09 D5; zero migrations). |
| **4** | **M** | **Multi-rule consolidation discovery & read-only preview report (Flow 3 read-only half):** extend `PolicyMerge` and `PolicyMergeShape` to `2..5` rules (source, destination or service differing; non-adjacent members proven via `I7` crossing check; carried comments/descriptions/names + PAN tags union; name-collision and shared-layer warnings; timed and user rules excluded) + Consolidate candidate view & `POL-01` `Report.0`. | Operators inspect multi-rule consolidation groups per package, see the exact merged rule shape and carried ticket numbers, and print a candidate consolidation report (`Report.0`). | **Q8-Q15, Q22** (S12 amendment; zero migrations). |
| **5** | **M** | **Pre-change what-if check & `POL-01` report for a planned rule (Flow 10, read-only):** pure in-memory evaluation of a candidate rule at position `P` of a stored package against Zone Matrix, shadowing/conflict (`I1`-`I4`), `I5` merge-instead alternatives, downstream newly-shadowed rules, and `I6` breadth. | Before opening or approving a firewall ticket, operators run a 1-screen what-if check and download a `POL-01` proof showing whether the planned rule violates segmentation, is already covered, or can merge into an existing rule. | **Q32** (zero migrations). |
| **6** | **L** | **Cleanup run ledger, stage gate, SHA-256 report chain (`Scope > Selection > Action.n > Report.n`), Flow 1 (Unused rules) & Flow 7 (Long-disabled rules) under W0:** add `policy_cleanup_run` and `policy_cleanup_run_step` (1 migration), the 5-check stage gate (observed, waited 7d, unchanged, no new hits, expected state), the `POL-01` chained run block, and end-to-end W0 runs for Flow 1 (disable -> 7d gate -> delete) and Flow 7 (1-stage delete of `I8` rules disabled `>= 90d`). | Operators execute multi-week unused-rule and long-disabled-rule cleanups from selection to verified removal, with every stage's `POL-01` report cryptographically chained to the previous stage's outcome. | **Q1, Q3, Q4, Q5, Q18, Q19, Q27, Q34** + Step 1 (Part R amendment; 1 migration). |
| **7** | **M** | **Flow 6 (Timed rules W0 run: expired disable/delete + `EXTEND_SCHEDULE` W0 plan) & Flow 2 (Shadowed rules W0 run):** plug timed rules and shadowed/conflict/partial-shadow rules into Step 6's cleanup run; add `EXTEND_SCHEDULE` (`proposedEndDate`, `SHARED_SCHEDULE_OBJECT` guard, `EXTEND_OBSERVED` / `SCHEDULE_MADE_PERMANENT` verification) and default move targets + staged disable-then-delete for conflict/partial shadows. | Operators run full W0 cleanup and extension-plan workflows on expired, expiring and shadowed rules with chained stage reports and automatic holds on shared schedules or `"shadowed but hit"` anomalies. | **Q20, Q22, Q24, Q25, Q26** + Steps 1, 6 (extends proposal option/observation vocabulary). |
| **8** | **M** | **Flow 3 multi-stage consolidation W0 run (Lifecycle B write -> 7d -> disable -> 7d -> delete, plus Lifecycle A):** connect Step 4's `k`-rule consolidation groups and Step 2's `CREATED_OBSERVED` matcher to Step 6's cleanup run and member hit-count gate. | Operators execute safe 3-stage rule consolidation over two weeks: Stage 1 writes the merged rule above enabled members, the gate verifies zero new hits on members, Stage 2 disables members, and Stage 3 deletes them, with chained `POL-01` reports at each stage. | **Q6, Q7** + Steps 2, 4, 6. |
| **9** | **M** | **Object-scope proposals, Flow 4 (Unused objects `I11` cascade) & Flow 8 (Duplicate objects `I12` replace-then-delete) under W0:** add object-scope proposal pinning (`objectHash`, `REMOVE_OBJECT`, `CONSOLIDATE_OBJECT`, 1 migration), delivering multi-stage group-to-member cascade deletion (Flow 4) and 2-stage duplicate reference replacement + deletion (Flow 8). | Administrators clean up unused and duplicate objects across a Check Point domain or Palo Alto `Shared`/device-group scope stage by stage, automatically catching group members freed by Stage 1. | **Q16, Q28** + Step 6 (Part R amendment; 1 migration). |
| **10** | **M** | **Log-backed W0 cleanup runs: Flow 5 (Splunk `I13` member removal & CP ledger `I11`) and Flow 9b (`I14` staged catch-all narrowing):** add `REMOVE_MEMBER` (never last cell member) and `NARROW_RULE` (write narrower rule above `I6` broad rule -> wait & verify 0 hits on broad catch-all -> disable -> delete), launched directly from Insights or Rule Object Usage. | Splunk log coverage drives safe, staged least-privilege pruning of unused group/rule members and broad catch-all rules under W0, holding automatically if the broad catch-all sees residual traffic. | **Q17, Q31** + Steps 3, 6, 9 + real-env validation of the usage ledger (`rule_recertification_campaigns__rou_ledger_l10_real_env`, frozen D8). |
| **11** | **M** | **Vendor-native W0 command / batch export (one vendor at a time, human-executed):** generate a copyable vendor command sheet / API batch alongside `POL-01` for an approved W0 stage (never executed by Overwatch), after an official vendor documentation research record closes syntax, positioning and field-limit `UNKNOWN`s for that vendor. | Administrators apply approved W0 stage plans without manual re-typing while Overwatch keeps zero write credentials and zero device contact. | **Q2 = yes** (amends 2026-11-24 Q7) + completed official vendor documentation research record per vendor + Steps 6-9. |
| **12** | **L** | **First W1 controlled device-write pilot (`DISABLE_RULE` on Flow 1 unused rules only, in `ui2-change`):** hand off an approved Flow 1 Stage 1 `DISABLE_RULE` proposal to `Overwatch Change` for revision-pinned, pre-checked, ledgered execution on a single pilot package. | First fenced automated policy disable in `Overwatch Change`, verified by the next complete collection before Stage 2. | **Q1, Q21** + Step 6 + **all Part W gates `W-G1..W-G10`** (vendor semantic closure, frozen Part W contract, external council, ratified PO decision record amending `AGENTS.md`, per-literal command gate, W0 read-only measurement, single-package pilot). |
