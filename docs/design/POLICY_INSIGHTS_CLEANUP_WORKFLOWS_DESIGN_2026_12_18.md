# Policy Insights: rule cleanup and consolidation workflows (design)

## Status

**DRAFT (2026-12-18). Not implementation authority.** Written from a PO request of 2026-12-18 (section 0). This design
adds to the frozen Policy Insights documents and contradicts none of them. Where it needs one of them changed, it names
the change as a proposed amendment (section 11) and a PO question (section 14). Until the PO answers and freezes it,
nothing here authorizes code, a migration, a route, a report template change, a device command, a gate row or any
device write.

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

Code read on `main` (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/`): `PolicyInsights`,
`PolicyMerge`, `PolicyMergeShape`, `PolicyProposalMerges`, `PolicyPartialShadow`, `PolicyReorder` (safe reorder),
`PolicyUnionCover`, `PolicyRecertificationBridge`, `PolicyProposalService`, `PolicyProposalObservation`, `RuleVersion`,
`PolicyDisabledRuleFacts`, `PolicyDomainIndex`, `PanObjectInsights`, `PolicyInsightsUnusedMember`,
`PolicyInsightsObservedNarrower`, `PolicyInsightCounts`, `PolicyInsightFleetReader`, `PolicyInsightTrend`,
`PolicyInsightChangeTrace`; migrations V344 (proposal ledger), V364 (unused threshold setting), V406 (counter samples),
V411 (insight counts); `ReportTemplate.POL_01`, `PolicyProposalReportBuilder`; the frontend
`product-modules/policy/policyInsightActions.ts`.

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

## 1. In short

- Almost every finding the PO names already exists on `main`: the Unused queue (I10), the Shadowed queue (I1-I4), safe
  reorder (I7), adjacent merge candidates (I5) with the S12 merge shape, unused and duplicate objects (I11, I12), and
  log-based unused members and objects (I13, ledger I11). Proposals are stored, approved and reported (`POL-01`), and a
  later collection marks them observed.
- What is missing is the **job**: a record that carries one cleanup from the first choice to the last observed change,
  over several stages and weeks, with a report at every stage that points to the report before it. Section 3 defines
  this **cleanup run** (`Scope > Selection > Action.1 > Report.1 > ... > Action.n > Report.n`), shared by all five flows.
- Missing per flow: staged disable-then-delete with a hit check between stages (flows 1 and 2); merges of 2 or more
  rules into one new rule, with a staged lifecycle and an observation that recognizes the new rule (flow 3); object
  options in proposals (flow 4); a member/object removal option fed by the Splunk-based usage ledger (flow 5).
- **No device write is possible today.** Every disable, delete, reorder, create or object removal on a device is a
  configuration write (`CLASS_3_CONFIGURATION_WRITE`, and `CLASS_4_POLICY_DEPLOYMENT` for the install), prohibited by
  `AGENTS.md`. Section 9 sets out two honest options: **W0** (Overwatch writes the approved plan, the administrator
  applies it, Overwatch verifies after the next collection) and **W1** (Overwatch applies it through the gated Part W
  path, after a new PO decision record). **Recommendation: W0 for all five flows now**; W1 only through the Part W
  gates, with "disable an unused rule" as the first pilot candidate.
- One defect found while reading the code: the passive observation of `MERGE_RULES` still expects the older merge model
  (the surviving rule keeps its identity and the merged rule disappears). An administrator who applies the S12 shape
  (new rule, members disabled) gets `DRIFTED` or `PENDING`, never `MERGE_OBSERVED` (section 6.8).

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

A **cleanup run** is one job of one flow (sections 4-8) on one scope. It is a stored record that chains every step of the
job. It holds identifiers, closed words, counts, dates and digests only; names and addresses stay in the stored snapshot
and in the proposals, and reach a masked role only through `PolicyPrivacy`.

| Step | What the operator does | What the run records |
|---|---|---|
| **Scope** | Picks the flow and the scope: one package (flows 1-3, 5) or one object scope (flow 4); sets the flow's parameters (threshold days, lifecycle option A or B, waiting days). Start point: the fleet overview (S5) or the package's Insights tab. | Flow kind, scope ids, vendor, the snapshot pin (`collected_at`, complete or not, SHA-256), the counter collection time, the parameters. |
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
   `REMOVAL_OBSERVED`, `REORDER_OBSERVED`, `CREATED_OBSERVED` (new, 6.8), `NOT_OBSERVED_YET`, `DRIFTED`), the collection
   that observed it, and the stage gate result (3.4).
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
| Selection | Rows of the Unused queue. Per rule: **Disable, then delete** (default), **Delete now** (warned: "behaviour may change; counters do not prove zero seasonal need"), **Keep with reason**. Pre-excluded with counts: no counter returned, target missing, already disabled (they belong to the Disabled queue), rules with a schedule (they belong to the Expired queue). Warnings: seen in logs, first observed less than X days ago, Check Point retention caveat. |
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
3. **No schedule or time constraint, ever.** A rule with a Check Point time object, a Palo Alto schedule, or a Check
   Point time column that was not collected is never a member (today these are anchors; this stays).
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

Duplicates (I12) are `PROVEN` within one scope (equal type and values) and are the input of a later "consolidate
objects" option (S10); they are listed but not part of this flow's first slice.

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

## 9. Write boundary: W0 and W1

Every disable, delete, reorder, create or object removal on a management server is `CLASS_3_CONFIGURATION_WRITE`, and the
policy install that makes it effective is `CLASS_4_POLICY_DEPLOYMENT`. Both are prohibited today (`AGENTS.md`, Network
action taxonomy; the written exceptions -- class 1 `RB.x` recovery writes, scheduled-script writes of 2026-09-22 and one
static route add or delete of 2026-11-18 -- do not cover policy rules). Nothing in this design changes that.

| | **W0: plan by Overwatch, change by the administrator** | **W1: Overwatch applies the change** |
|---|---|---|
| What happens | Overwatch produces the approved stage plan (Report.n). The administrator applies it in the vendor's console or with the vendor's own tools. Overwatch verifies the result from the next complete collection and runs the gate. | Overwatch's change unit (`ui2-change`) applies the approved stage through the gated Part W path: revision pin, live pre-check, pre-send ledger, no automatic retry, `OUTCOME_UNKNOWN` quarantine. |
| What it needs | Nothing new for a human-readable change list (exists: `POL-01`). A **vendor-native script or import file** (for example a Check Point management API batch or a Palo Alto configuration command list) needs a PO decision, because decision Q7 of 2026-11-24 reserved "vendor command scripts" for a separate later decision; and each format needs official vendor documentation research before it is generated (vendor semantics law). Overwatch would not run such a script. | Part W gates W-G1..W-G10: vendor documentation closing U-CP-1..6 and U-PAN-1..5, a frozen execution contract, an external council, a ratified PO decision record amending `AGENTS.md`, per-literal command-gate sign-off, a one-target read-only W0 measurement, a single-package pilot. Creating a rule (flow 3) and removing an object (flows 4, 5) are not yet in Part W's wave W1 scope at all; they would need their own contract rows. |
| Pros | Possible now. The administrator keeps the vendor session, locks, publish and install. No write credential in Overwatch. Verification is real: the next collection shows what landed. | Fewer manual steps and no transcription errors; exact pinning to the approved plan. |
| Cons | Manual effort per stage; the plan can be applied incorrectly (the gate catches it as `DRIFTED` or `NOT_OBSERVED_YET`). | Months of prerequisite work; a new security boundary (write credentials, a write pod); vendor semantics still `UNKNOWN` for positioning, publish isolation and rollback. |

Recommendation per flow:

| Flow | Recommendation | Why |
|---|---|---|
| 1 Unused rules | **W0 now.** First W1 pilot candidate later: `DISABLE_RULE` only. | Disable is the most reversible write and is already in Part W wave W1. |
| 2 Shadowed rules | **W0 now.** W1 for disable/delete after flow 1's pilot; moves only after U-CP-2 / U-PAN-4 (positioning semantics) are closed. | Move semantics across sections are `UNKNOWN`. |
| 3 Consolidation | **W0 only** for the foreseeable future. | Rule creation is outside Part W wave W1; carried-text limits are `UNKNOWN`; the staged lifecycle already gives the administrator three small changes. |
| 4 Unused objects | **W0 only.** | Object removal is outside Part W; references outside the collected scope (Palo Alto templates, Check Point VPN) are invisible to Overwatch, the administrator's console sees them. |
| 5 Splunk-based | **W0 only**, ideally through owner review (recertification) once it exists. | Evidence is `SUPPORTED`, never `PROVEN`. |

Vendor-native output for W0 (PO question Q2): recommended "yes in principle, one vendor at a time, each after a vendor
documentation research record"; until then the human-readable change list.

## 10. Already built in Insights (in case it was forgotten)

| Built | What it does for the PO | Where it shows |
|---|---|---|
| I1 / I2 / I3 | Rule never reached: covered by one earlier rule (same or other action) or by several together. | Shadowed queue |
| I4 + I7 | Partly shadowed rules, and proven safe moves above the broad rule they overlap; stacked preview of a ticked subset. | Shadowed and Reorder & merge queues |
| I5 + S12 | Adjacent merge candidates and the merge shape (new rule, members disabled, carried text). | Reorder & merge queue, proposal, `POL-01` |
| I6 | Broad rules (high permissiveness). | Broad queue |
| I8 | Disabled rules with "disabled since" age and last modifier, 30/90/180-day pills. | Disabled queue |
| I9 | Expired schedules, and schedules expiring within the configured horizon (default 14 days, 1-90), apart from unknown schedules. | Expired queue |
| I10 | Unused rules by the manager's counters, one installation threshold (180 days), counter-vs-log flag. | Unused queue |
| I11 / I12 | Unused and duplicate objects. | Objects card |
| I13 / I14 / ledger I11 | From uploaded logs: unused members, observed narrower values for broad rules, unused objects. | Broad and Objects, Rule object usage |
| Proposals + approval | Stored, hash-pinned, one-click approve by `security_admin`, refused when rules changed during review. | Saved proposals |
| Passive observation | Marks approved changes as seen after the next complete collection; resurfaces a "kept" rule when it changes. | Saved proposals, `POL-01` |
| `POL-01` | PDF, CSV, XLSX of a proposal or a queue. | Every queue and proposal |
| S4 / S5 / S6 | Stored counts per collection, fleet overview ranked by a queue, trend per package. | Insights opening view, package trend |
| S9 | The last recorded change of each rule a finding names. | Insight detail |
| S7 counter samples | History of Check Point hit counters per collection (sampling off until switched on). | Insight detail |
| Recertification | Contract DRAFT, bridge unwired: no owner review yet. | -- |

## 11. Amendments this design would need (none made here)

1. **Part R amendment** (`POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` section 2): the cleanup run (section 3); option
   kinds `REMOVE_OBJECT` and `REMOVE_MEMBER`; finding queues for consolidation and objects; object-scope proposals; the
   object version pin. Needs migrations (V344 CHECKs and the run tables), numbers from `reserve-migration.sh`.
2. **S12 amendment** (`POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` section 8): groups of 2 to the cap; non-adjacent
   members with the I7 crossing proof; differing dimension limited to source, destination, service; Palo Alto tags
   carried; name collision check; item 2 "disable -- never delete" extended with a delete stage after the gate; lifecycle
   options A and B.
3. **Observation fix** (R-7): `CREATED_OBSERVED` for the S12 shape (6.8). Inside the frozen Part R intent; a test-backed
   correction, no decision needed beyond the S12 amendment.
4. **Decision Q7 of 2026-11-24**: only if the PO wants vendor-native W0 output.
5. **Part W**: unchanged and still prohibited; W1 for these flows would extend its scope (rule creation, object removal)
   through its own gates.

## 12. Delivery order after the PO answers (each lane ships alone, zero device contact)

| Lane | Scope | Needs |
|---|---|---|
| C-1 | Observation fix `CREATED_OBSERVED` for the S12 shape, pairs only. | No new decision: a correction inside the frozen S12 shape and R-7 observation |
| C-2 | Cleanup run record, stage gate, run reports chaining (`POL-01` run block); flow 1 end to end. | Part R amendment; one migration |
| C-3 | Flow 2 staged options, "shadowed but hit" check, default move targets. | C-2 |
| C-4 | Consolidation groups (k members, non-adjacent with crossing proof, tags, name check), Consolidate view, lifecycle A/B. | S12 amendment; C-1, C-2 |
| C-5 | Object options and object-scope proposals; flow 4 with cascade. | Part R amendment; one migration |
| C-6 | Flow 5: `REMOVE_MEMBER`, ledger I11 removals, link from Rule object usage. | C-5 |
| C-7 | Vendor-native W0 export, one vendor. | Q2 yes; vendor documentation research record |

## 13. UNKNOWN (stays fail-closed)

- Vendor field length and character limits for rule name, comment, description and tags (both vendors).
- Whether a Check Point policy install, rule creation or move resets or delays hit counts (S7 research, item 3.3); member
  aggregation on clusters.
- Palo Alto rule `@uuid` behaviour on recreate and move (U-PAN-3); positioning across sections (U-CP-2, U-PAN-4).
- What an empty rule cell means after a member removal, per vendor.
- Whether a Check Point layer is shared by packages not collected by Overwatch.
- References to objects from parts of the configuration Overwatch does not collect (7.1).

## 14. Questions for the PO (recommended answer first)

1. **Q1 Write path.** All five flows run as W0 (Overwatch plans and verifies, the administrator applies) until Part W is
   approved. Recommended: **yes**.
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
19. **Q19 Recently created rules in flow 1.** Recommended: **warn (never refuse) when rule history first observed the rule
    fewer than X days ago**.
20. **Q20 Shadowed rule with hits.** Recommended: **show "shadowed but hit" and hold the item by default; the operator
    may override with a reason**.
21. **Q21 First W1 pilot, when Part W gates are met.** Recommended: **disable of unused rules (flow 1) only; the vendor
    stays open (Q-R4)**.
22. **Q22 Delivery order.** Recommended: **section 12 order, C-1 first (observation fix), then C-2 (run record with flow
    1)**.
