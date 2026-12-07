# Policy Insights made actionable: queues, baskets, ledgered proposals, reports, and the future Change path — design

## Status

DRAFT — pending PO review (2026-12-07). Companion actionable-workflow design to `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN, PO 2026-11-24) and `PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md` (RATIFIED), aligned with `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED, decisions M1–M4). Not implementation authority: authorizes no device write, database migration, route, `ActionRegistry` entry, capability-gate row, or deployment manifest until reviewed and frozen by the Product Owner. All examples use synthetic masked identities (`FW-TANGO-04`, `CLS-ROMEO-01`, `192.0.2.0/24`, `198.51.100.0/24`, `00000000-0000-4000-8000-000000000001`).

## 0. Executive summary

The Product Owner wants **Policy Insights** to move from a passive inspection drawer to an active, low-click daily workbench:
- **Expired (time-limited) rules:** one click to focus and select expired rules, choose disable or delete, and produce an auditable report.
- **Disabled rules:** one click to list disabled rules (with how long each has been observed disabled), generate a report, and mark them for deletion.
- **Shadowed rules:** Overwatch proposes concrete options (`DELETE`, `DISABLE`, `REORDER`, or `KEEP_WITH_REASON`) per finding or selection, and the PO (or an authorized approver) approves the choice.
- **Reorder proposals:** interactive selection of proven safe promotions and adjacent merges, with stacked equivalence proof and few clicks from review to approval.

Because `AGENTS.md` ("Network action taxonomy") and `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (M1, M4) separate read/analysis planes from device-mutating planes, this design splits delivery cleanly into two parts:

1. **Part R — Read & Ledgered Proposal Workbench (Overwatch Policy Manager / `ui2-policy`, zero device contact, can ship now):**
   Replaces today's row-by-row drawer and browser-only `localStorage` change list with **six one-click Action Queues**, **multi-select baskets** across pages, **interactive subset reorder previews**, **one-click stored PDF/CSV reports** via the existing Reports pipeline (`POL-01`), **durable server-side proposal records** with an **Approve** step pinned to rule/object hashes (`ruleHash` + `objectsHash`) and audited under one `correlation_id`, passive **post-collection verification** (`REMOVAL_OBSERVED`, `DISABLE_OBSERVED`, `REORDER_OBSERVED`), and **Rule Recertification links**. Typical workflows drop from `2N + 3` clicks for `N` rules to **3 clicks** regardless of `N`.
2. **Part W — Controlled Device Execution (reserved Overwatch Change / `ui2-change`, future, currently prohibited):**
   Defines the future cross-module hand-off from an `APPROVED` proposal record in Policy Manager (`/m/policy/rules?tab=insights`) to execution in **Overwatch Change** (`/m/change/proposals/<proposal_id>`), covering Check Point (MDS Management API) and Palo Alto Networks (Panorama XML API), revision pinning, Stage B live drift checks, dry-run/preview, two-tier rollback (pre-signed inverse commands + pinned encrypted backup artefacts in Overwatch Recovery), `OUTCOME_UNKNOWN` target quarantine, `security_admin` solo execution vs optional per-role two-person approval (PO M4), and the exact chain of decision records, FROZEN contracts, command-gate rows, and vendor-documentation `UNKNOWN`s required before a single line of write code is permitted.

---

## 1. What exists today and the gap to the PO's wish

### 1.1 Findings and analysis engines on `main` (`NXS-LOCAL-0427`)

All live Policy Insights and Hygiene engines run read-only in `ui2-service` over stored `PolicySnapshot` rows (`ui2/platform-core/src/main/java/com/securityexpert/nexus/ui2/policy/PolicySnapshot.java`), contacting no network device:

| Capability | Live implementation files | Current behavior on `main` |
|---|---|---|
| **Hygiene verdicts & per-rule classes** | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyHygiene.java`, `PolicyNormalization.java`, `PolicyRuleMetrics.java`, `PolicyScheduleExpiry.java`, `PolicyScheduleState.java`, `PolicyHygieneFleetSummary.java` | Computes `shadowed` (`REDUNDANT`), `conflict` (`CONFLICT`), `broad`, `unused`, `expired`, `disabled`, and `unknown` across `CP`, `PAN`, `ASA`, and `FGT`. Sound mode is live; upper-bound IP-level legacy mode (`PolicyLegacyView.java`, `PolicyHygiene.analyzeLegacy`) is on `main` but unwired outside tests (`POLICY_HYGIENE_MODES_AND_RESOLUTION_DESIGN_2026_11_13.md` status note). Check Point time-object schedules join stored domain inventory (`PolicyQueryService.breadthObjects`, 2026-11-28). |
| **Insight catalogue (`I1`–`I13`) & grades** | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyInsights.java`, `PolicyUnionCover.java`, `PolicyRegion.java`, `PolicyPartialShadow.java`, `PolicyMerge.java`, `PolicyReorder.java`, `PolicyEffectSignature.java`, `PolicyDomainIndex.java`, `PanObjectInsights.java`, `PolicyInsightsUnusedMember.java`, `PolicyInsightsUnusedMemberFacts.java` | Evaluates **Check Point (`CP`) and Palo Alto (`PAN`)** packages (`PolicyInsights.VENDORS = Set.of("CP", "PAN")`; `ASA` and `FGT` return `supported=false`). Emits fixed grades (`PROVEN`, `SUPPORTED`, `INDICATED`, `NOT_ESTABLISHED`, `NOT_EVALUABLE`), package decidability counts, and `INSTALL_STATE_NOT_VERIFIED` caveats across `I1` (single-rule redundant), `I2` (single-rule conflict), `I3` (multi-rule union cover), `I4` (partial shadow, same action), `I5` (adjacent 1-cell merge), `I6` (High permissiveness score ≥ 4), `I7` (proven safe promote above overlapping broad rule: `SAFE` or `SAFE_INSPECTION_CHANGES`), `I8` (disabled), `I9` (expired or expiring-within-14-days schedule, or `NOT_EVALUABLE` incomplete schedule), `I10` (zero/old hits — currently `INDICATED` because P3 counter-sample storage `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md` remains `DRAFT -- DO NOT FREEZE`), `I11` (unused object), `I12` (duplicate objects), and `I13` (`SUPPORTED` unused member inside a used rule from the Rule Object Usage Ledger). |
| **Insights routes & AIView masking** | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyController.java` (L65–104), `PolicyQueryService.java` (L1070–1130, L1378–1445, L1525–1530), `PolicyPrivacy.java`, `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/routes/PolicyRoutes.java` (L89–92) | `GET /api/v2/policy/policies/{id}/insights?page&type&grade&days` (200/page), `GET .../insights.csv`, `GET .../insight?insightId&days`, and `GET .../proposal?days&acrossSections`, all gated by `ActionRegistry.POLICY_READ` and projected for `replay_viewer` (`aiview`) via `PolicyPrivacy` closed vocabularies and rule/object pseudonyms. |
| **Insights UI & Hygiene UI** | `ui2/frontend/src/screens/PolicyScreen.tsx` (L252–269), `PolicyInsightsTab.tsx`, `PolicyInsightDetail.tsx`, `policyInsightActions.ts`, `PolicyHygieneTab.tsx`, `PolicyHygieneFleet.tsx` | `Policy > Insights` (`?screen=policy&tab=insights`, second tab of the `Judge` group). Renders package overview bar, engine counters (`I3`/`I4`/`I5`/`I7`), `NotEvaluableBlock`, `PanObjectsBlock`, type chips, dropdown filters (`type`, `grade`, `days`), and a 200-row paged table with no row checkboxes. |

### 1.2 Proposals and change lists today

| Surface | Live implementation files | Current behavior and limitations |
|---|---|---|
| **Stacked reorder & merge engine** | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/policy/PolicyProposal.java`, `PolicyProposalMerges.java`, `PolicyProposalView.java` | Builds an in-memory `PolicySnapshot` (G6) applying `I7` safe moves sequentially (with scope-local re-evaluation and optional Check Point `acrossSections=true` per Q9), followed by `I5` adjacent merges (`PolicyProposalMerges`), under a shared work budget. `PolicyProposalView` caches per snapshot (`MAX_CACHED = 4`), caps candidates at **`MAX_SUBJECTS = 25`** and **`MAX_MERGE_STEPS = 25`** (printing `"+N more not tried"`), and caps section order windows at `MAX_ORDER_RULES = 200` (`"+N more"`). |
| **Reorder proposal UI** | `ui2/frontend/src/screens/PolicyProposalPanel.tsx`, `policyProposalModel.ts` | Collapsed `<Accordion>` below the paged insight table (`"Show reorder proposal"`). Runs all-or-nothing on the first 25 candidates in stored rule order; the operator cannot select/deselect specific moves and re-verify the stacked proof, nor persist or approve the proposal on the server. |
| **Browser-only change list** | `ui2/frontend/src/screens/policyInsightActions.ts` (L290–481), `PolicyInsightDetail.tsx` (`ActionCard`, `ChangeListPanel`), `PolicyInsightsTab.tsx` (L143, L159–172) | Clicking a suggested action inside the single-row `InsightDetail` drawer (or `"Add the proposal to the change list"` in `PolicyProposalPanel`) saves a `ChangeItem` in browser `localStorage` under `nx.policyInsights.changeList.v1:{masked\|plain}:{policy}` (max 500 items). **Nothing is stored in PostgreSQL:** another administrator or browser cannot see it, the PO cannot review or approve it in Overwatch, there is no `audit_log` entry, and there is no `ruleHash`/`objectsHash` version pin to detect rule drift. |

### 1.3 Reports and related governance contracts today

- **Ad-hoc Policy downloads (`PolicyController.java`, `policyInsightActions.ts`, `policyHygieneFleetCsv.ts`):**
  - Server-streamed CSVs: `GET /api/v2/policy/policies/{id}/insights.csv` (`PolicyQueryService.insightsCsv`), `hygiene.csv` (`PolicyQueryService.hygieneCsv`), and `rules.csv` (`PolicyRulesCsv.java`, capped at 20,000 rows with `X-Rows-Capped: true`).
  - Browser-built downloads: `policy-change-list-<timestamp>.txt` and `.csv` (`changeListText` / `changeListCsv` in `policyInsightActions.ts`), and fleet hygiene CSV (`PolicyHygieneFleet.tsx`).
  - **Gap:** None of these supports **PDF**, none stores an encrypted artefact in the 30-day artefact store, none records a pre-stream SHA-256 audit row, and none filters to an operator's multi-select cleanup basket.
- **Central Reports R1/R2 engine (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/report/`):**
  - `ReportTemplate.java` (L19–59), `ReportsController.java`, `ReportParameters.java`, `ReportService.java`, `PdfReportRenderer.java`, `CsvReportRenderer.java`, `XlsxReportRenderer.java`, and `ReportDocumentMasker.java` implement the FROZEN `REPORTS_R1_CONTRACT.md` pipeline for 9 closed templates (`RPT-01`, `RPT-02`, `RPT-03`, `RPT-05`, `RPT-17`, `ZM-01`, `ACI-01`, `ADM-01`, `LIC-01`).
  - **Gap:** **Zero Policy Insights, rule-hygiene basket, or proposed-change templates exist in `ReportTemplate.java`.**
- **Adjacent contracts and module decisions:**
  - `RULE_RECERTIFICATION_CONTRACT.md` (`DRAFT` rev 2.2, awaiting the 10-question decision council): defines `ruleHash` + `objectsHash` (`hashVersion`), owners, periodic/cleanup campaigns, `KEEP` / `REMOVE` / `MODIFY` decisions, and passive post-collection verification, but is owner-campaign-driven rather than a fast firewall-admin hygiene queue and is not yet frozen or built.
  - `RuleUsageLedgerReadinessController.java` & `RouLedgerReadiness.java` (`GET /api/v2/policy/policies/{id}/rule-usage-ledger/readiness`): reports how many rules have reached covered log days unlocking `I13` / log-backed review.
  - `PolicyInstallMonitoringController.java` (`GET /api/v2/operations/policy-install/status`, `OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md` FROZEN): read-only install status; P2–P4 verify/install (`OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17.md`) remain `DRAFT`.
  - `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED, M1–M4) and `MODULE_INDEPENDENCE_PHASE2_2026_12_07.md` §3 (D1–D7): Policy Insights and proposed-change records live in **Overwatch Policy Manager** (`ui2-policy`); all class 3/4 writes live exclusively in reserved **Overwatch Change** (`ui2-change`), where `security_admin` acts alone and two-person approval is optional and configurable for other roles (M4).

### 1.4 Summary gap matrix against the PO's request

| PO requirement (2026-12-07) | Today on `main` | Click cost today (`N` rules) | Gap closed by Part R (now) vs Part W (future) |
|---|---|---|---|
| **One click to select expired (time-limited) rules and disable or delete them, with a report** | `I9` mixes already-expired rules, schedules expiring within 14 days, and `NOT_EVALUABLE` incomplete schedules under one chip; no checkboxes; one-by-one drawer into `localStorage`; no PDF report; no write. | `2N + 4` clicks (manual check per drawer to avoid expiring-soon rules) | **Part R:** Split `Expired` queue (`EXPIRED` vs `EXPIRING_14D` vs `SCHEDULE_UNKNOWN`), 1-click *Select all expired*, batch `DISABLE` / `DELETE` proposal + 1-click `POL-01` PDF/CSV report (**3 clicks**). **Part W:** Execute disable/delete in `Change`. |
| **One click to list disabled rules, report, and delete them** | `I8` chip lists disabled rules without *disabled-since* age, without checkboxes, without stored PDF/CSV basket report, and without server proposal or write. | `2N + 3` clicks | **Part R:** `Disabled` queue enriched with *Observed disabled since* from `policy_rule_history` (`V120`), age sub-filters (All / ≥30d / ≥90d / ≥180d), 1-click *Select all*, 1-click `POL-01` report + `DELETE` proposal (**3 clicks**). **Part W:** Execute delete in `Change`. |
| **For shadowed rules, propose options (delete, disable, reorder) and the PO approves** | `I1`/`I2`/`I3`/`I4` require opening each row's drawer; no `KEEP_WITH_REASON` to mute reviewed rules; no server persistence; no PO **Approve** step. | `2N + 2` clicks, zero approval trail | **Part R:** Unified `Shadowed` queue (`I1`+`I3-SAME` redundant, `I2`+`I3-DIFF` conflict, `I4` partial) with inline `[Delete \| Disable \| Reorder \| Keep]` controls, batch apply, and **Approve** step recording an immutable, hash-pinned proposed-change record. **Part W:** Hand-off `proposal_id` to `Change`. |
| **Reorder proposals; everything effective, few clicks** | Collapsed bottom accordion; fixed top-25 black-box pass (`MAX_SUBJECTS = 25`); no per-move checkboxes; dumps to `localStorage`; no formal change-board PDF. | Disconnected from table; uneditable | **Part R:** First-class `Reorder & Merge` queue; operator ticks/unticks candidate `I7` moves & `I5` merges (+ CP `acrossSections`), previews stacked symbolic proof on that exact subset, approves in 1 click, exports `POL-01` PDF/CSV. **Part W:** Execute move sequence in `Change`. |

---

## 2. Part R — Read side and ledgered proposals (no device write, can ship now)

### 2.1 Architectural boundary and module placement

- **Module & runtime ownership:** Every screen, route, and read/ledger operation in Part R lives inside **Overwatch Policy Manager** (`policy` module; canonical URL `/m/policy/rules?tab=insights`, legacy URL `?screen=policy&tab=insights` preserved permanently) and executes in `ui2-service` / `ui2-policy` using stored database rows only (`PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` M1; `MODULE_INDEPENDENCE_PHASE2_2026_12_07.md` §3: *"The Policy Insights companion session should place its read and analysis work in the policy unit and stop at the proposed-change record"*).
- **Zero device contact, zero write credentials:** Part R issues no SSH, CLI, or HTTPS XML/REST command to any device or management server, generates no raw vendor CLI/XML mutation script (`PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md` Q7), and holds no device write credentials.
- **Warn, do not refuse, on policy grounds (PO 2026-11-18):** When an operator chooses an option whose safety is not `PROVEN` (for example, `DELETE_RULE` on an `INDICATED` `I10` zero-hit rule, on an `I2` conflict rule, on an `I6` broad rule, or on an `I9` schedule expiring within 14 days), the UI and service attach explicit, structured `policyWarnings[]` and display the `Behaviour may change` badge, **never refusing** the operator's policy judgment. Server-side refusal is reserved strictly for security, authorization, and data-integrity invariants (`403` RBAC / `aiview`, `404` unknown policy/rule, `409 SNAPSHOT_CHANGED_DURING_APPROVAL` when the underlying rule version drifted while reviewing, or `400` malformed payload / missing required `KEEP_WITH_REASON` justification).
- **Honesty invariants (`AGENTS.md`):**
  - `UNKNOWN` or `NOT_EVALUABLE` is never shown as `0` or `OK`; every queue header prints its `NOT_EVALUABLE` count and reason beside the actionable count.
  - Every count states what it counts (e.g., *"18 expired rules (of 412 enabled security rules; +9 schedule evidence incomplete)"*).
  - Every capped list prints `"+N more"`.
  - Every age shown is the age of the underlying policy/counter evidence (`snapshot.collected_at`, `hits_collected_at`), never the time a proposal or report was clicked.

### 2.2 Action Queues per finding kind (few-clicks workspace)

Inside **Overwatch Policy Manager › Policy › Insights**, the top filter strip is organized into **six one-click Action Queue cards** (plus `All insights` and `Saved proposals (K)`). Selecting a queue card filters the table immediately, reveals queue-appropriate columns, pre-configures the default recommended batch option, and enables one-click **Select all matching in queue** (across all pages, not just the 200 rows rendered on page 1):

| Queue slug & card title | Backing insight / hygiene source | Sub-filters (1 click) | Queue-specific columns & evidence | Default & offered options (`option_kind`) | Target click budget |
|---|---|---|---|---|---|
| **1. `expired` — Expired rules** | `I9` (`PolicyScheduleExpiry` / `PolicyHygiene` `expired` + schedule `unknown`) | • **Already expired** *(default selected)*: `"Stored schedule has expired."` (`PROVEN`)<br>• **Expiring ≤ 14 d**: `"Stored schedule expires within 14 days."` (`PROVEN`, not yet expired)<br>• **Schedule unknown**: `"Schedule evidence is incomplete."` (`NOT_EVALUABLE`, listed for visibility) | Rule `#` & name, Layer/Section, Schedule object & stored end timestamp (with CP 26 h timezone-buffer note), Hit count & last hit, Install-on targets. | • **`DISABLE_RULE`** *(1-click primary)*<br>• **`DELETE_RULE`** *(1-click primary)*<br>• `KEEP_WITH_REASON` *(e.g. recurring seasonal window to be renewed)* | **3 clicks:** `Expired` → `Select all N already expired` → `Propose Disable (or Delete) & Report`. |
| **2. `disabled` — Disabled rules** | `I8` (`Rule.enabled() == false`, `PROVEN`) joined with `policy_rule_history` (`V120`) and `policy_change_actor_link` (`V208`) | • **All disabled** *(default)*<br>• **Observed ≥ 30 d**<br>• **Observed ≥ 90 d**<br>• **Observed ≥ 180 d**<br>*(Rules already disabled at the oldest stored snapshot show `"Disabled at first collection <date>"`, never an invented duration.)* | Rule `#` & name, Layer/Section, **Observed disabled since** (timestamp & age from `V120` revision where `enabled` transitioned `true -> false`, or first-collection marker), Last modifier attribution (`VENDOR_STAMPED` / `MATCHED` / `AMBIGUOUS` / `UNKNOWN`), Comment preview (masked in `aiview`). | • **`DELETE_RULE`** *(1-click primary; carries holding-period caveat when disabled age < threshold)*<br>• `KEEP_WITH_REASON` *(intentional cold-standby / DR rule)* | **3 clicks:** `Disabled` → `Select all N` (or `≥ 90 d`) → `Propose Delete & Report`. |
| **3. `shadowed` — Shadowed & conflicting rules** | `I1` (single-rule redundant), `I3` (multi-rule union cover), `I2` (single-rule conflict), `I4` (partial shadow, same action) | • **Redundant (same action)** *(default)*: `I1` + `I3` (`coverAction=SAME`), `PROVEN` *"No behaviour change"*<br>• **Conflict (different action / inline)**: `I2` + `I3` (`DIFFERENT` / `INLINE_LAYER`)<br>• **Partly shadowed**: `I4` (links to `I7` safe reorder status) | Rule `#` & name, Sub-kind badge (`Redundant` / `Conflict` / `Partly shadowed`), Covering / overlapping earlier rules (`#` & name, `+N more`), Action relation, Linked `I7` reorder safety (`SAFE` / `SAFE_INSPECTION_CHANGES` / `ANCHOR_BLOCKED` / `UNSAFE`), Side-by-side drawer button. | • **`DELETE_RULE`** *(recommended default for `PROVEN` `I1` & `I3-SAME`: "No behaviour change"; warned on `I2`/`I4`)*<br>• **`DISABLE_RULE`** *(holding-period alternative)*<br>• **`REORDER_RULE`** *(move above covering/overlapping rule: uses `I7` proof when `I4` has one; carries `"Not verdict-safe — behaviour may change"` warning on `I2` conflict moves)*<br>• **`KEEP_WITH_REASON`** | **3 clicks** for redundant cleanup; **2–3 clicks** per conflict/partial decision + **1 click** for PO to **Approve**. |
| **4. `unused` — Unused N days** | `I10` (`PolicyHygiene` `unused` at configurable `days`, default `90` or `180` per PO recertification Q4) + `RouLedgerReadiness` log-coverage badge | • **Known old last hit** (`lastHit` predates `days`)<br>• **Zero hits (window unknown / measured)**<br>• **Hits missing / not evaluable** (shown separately, never as unused) | Rule `#` & name, Hit count, First/Last hit, Counter collection age, Counter window grade (`INDICATED` until P3 counter samples or ROU log window makes it `SUPPORTED`), ROU covered log days (link to Rule Object Usage). | • **`DISABLE_RULE`** *(recommended default per Q5: "Disable for one window with logging on")*<br>• **`DELETE_RULE`** *(warned `INDICATED` / `SUPPORTED`: counters/logs do not prove zero seasonal need)*<br>• **`KEEP_WITH_REASON`** | **3 clicks:** `Unused` → `Select matching` → `Propose Disable & Report`. |
| **5. `broad` — Broad scope** | `I6` (`High` permissiveness score ≥ 4) + `I13` (`SUPPORTED` unused object member inside a used rule) | • **Any-any accept rules**<br>• **High permissiveness (`I6`)**<br>• **Unused cell members (`I13`)** | Rule `#` & name, Permissiveness score & selector reasons (`Any source/dest/service`, wide CIDR/port range), Hit count, `I13` unused member count & covered log window, Deep link to `Rule object usage` (`?screen=rule_usage&policy_id=<id>&rule=<ruleId>`). | • **`KEEP_WITH_REASON`** *(record business justification / link recertification)*<br>• **`DISABLE_RULE`** / **`DELETE_RULE`** *(warned `NOT_ESTABLISHED`: residual traffic unknown without logs)*<br>• *(Open in Rule Object Usage / Cutover)* | **2 clicks** to inspect or record justified retention / export audit report. |
| **6. `reorder` — Reorder & merge candidates** | `I7` (`PolicyReorder` safe promotions) + `I5` (`PolicyMerge` / `PolicyProposalMerges` adjacent 1-cell merges) | • **Proven no-change moves (`SAFE` + `I5`)** *(pre-ticked)*<br>• **Verdict-safe, inspection changes (`SAFE_INSPECTION_CHANGES`)**<br>• **CP `Allow moves across sections` toggle** (Q9)<br>• **Refused / blocked summary** (`anchorBlocked`, `unsafeDifferentEffect`, `crossesSection`) | Step order `#`, Candidate rule → Target broad rule `B` (or surviving rule `a` ← merged rule `b` + differing cell), Crossed rules count & proof (`disjoint` / `same verdict effect`), Effect badge (`No behaviour change` vs `Verdict-safe, inspection changes`), Live stacked Before/After preview. | • **`REORDER_RULE`** (`subject` above `B`)<br>• **`MERGE_RULES`** (`b` into `a`)<br>• **`KEEP_WITH_REASON`** *(pin rule in current position)* | **3 clicks:** `Reorder candidates` (safe moves pre-selected) → `Preview stacked order` (or auto-computed) → `Approve Reorder Proposal & Report`. |

*(Note on object hygiene `I11` unused objects and `I12` duplicate objects: both remain accessible under `All insights` and `Objects` tab filters and are exportable via `insights.csv` and `POL-01`; Part R focuses the four primary rule action options on security rules per the PO's request, while keeping `option_kind` extensible to `REMOVE_OBJECT` / `CONSOLIDATE_OBJECT` in a later slice.)*

### 2.3 Multi-select baskets, sticky action bar, and interactive subset reorder preview

```text
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ Policy: Corp-Perimeter (CP) · Snapshot collected 3h ago (Complete)              [Saved proposals]│
├────────────────┬────────────────┬───────────────────┬───────────────┬─────────────┬──────────────┤
│ Expired: 14    │ Disabled: 37   │ Shadowed: 52      │ Unused 180d:  │ Broad: 19   │ Reorder: 21  │
│ (+3 exc. ≤14d, │ (29 ≥ 90d,     │ (38 redundant,    │ 64 INDICATED  │ (+4 I13     │ moves, 6     │
│  +5 unknown)   │  8 < 90d)      │  5 conflict, 9 I4)│ (+11 no hits) │  members)   │ merges       │
└────────────────┴────────────────┴───────────────────┴───────────────┴─────────────┴──────────────┘
  [✓] Select all 14 already-expired rules across package   Sub-filter: [Already expired (14) ▾]
┌───┬────────┬──────────────────┬─────────────────┬──────────────────────┬─────────────────────────┐
│ ✓ │ #42    │ Temp-Vendor-VPN  │ Access Layer    │ Ended 2026-09-30     │ [Disable ●] [Delete] [Keep]
│ ✓ │ #108   │ Q3-Migration-SSH │ Access Layer    │ Ended 2026-10-15     │ [Disable ●] [Delete] [Keep]
└───┴────────┴──────────────────┴─────────────────┴──────────────────────┴─────────────────────────┘
┌─ Sticky Basket Bar ──────────────────────────────────────────────────────────────────────────────┐
│ 14 rules in basket (14 Disable · 0 Delete · 0 Reorder · 0 Keep) · 0 PROVEN no-change ·           │
│ 14 Behaviour may change · Evidence: snapshot 3h ago                                              │
│ Bulk set option: [Disable ▾]  [Report CSV] [Report PDF]  [Save Draft]  [Approve Proposal (14) ▸] │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

1. **Cross-page selection model:**
   - Each row carries a checkbox keyed by `(insightId, primaryRuleId)`.
   - Clicking **"Select all N matching in queue"** selects every insight matching the active queue and sub-filter across the full cached `PolicyInsights.Report` (not merely the 200 rows on the current page), displaying the exact count `N` and what it counts.
   - A rule involved in multiple findings (for example, both `I8` disabled and `I9` expired, or both `I4` partial shadow and `I7` safe reorder) is **de-duplicated by `ruleKey` inside one basket**: choosing a new option on the same rule replaces or merges its basket entry with an explicit badge (`"Rule #108 also has expired schedule; replaced Disable with Delete"`), preventing contradictory instructions in one proposal.
2. **Interactive subset reorder & merge preview (`POST /api/v2/policy/policies/{id}/proposals/preview`):**
   - Today's `GET .../proposal` takes no body and runs only the first 25 `I7` candidates in stored order.
   - Part R adds a read-only, stateless `POST /api/v2/policy/policies/{id}/proposals/preview` endpoint (gated by `ActionRegistry.POLICY_READ`, running inside `PolicyBulkhead` `heavy.run`, storing nothing and contacting no device).
   - Request body: `{ "moveRuleIds": ["<ruleId>", ...], "mergeSurvivingRuleIds": ["<ruleId>", ...], "acrossSections": false, "days": 90 }`.
   - Engine execution: runs `PolicyProposal.propose(snapshot, selectedMoveRuleIds, TOTAL_WORK, RULE_WORK)` (capped at `MAX_PREVIEW_SUBJECTS = 100` per preview call; if more are selected, returns `truncated = true` and `notTriedNote = "+N more not tried"`) followed by `PolicyProposalMerges` filtered to `mergeSurvivingRuleIds`.
   - Because stacked safety depends on move order (`POLICY_INSIGHTS_P1_NOTES.md` P2c-2b: unchecking move A can cause move B to cross an unmoved overlapping rule, or unlock move C), the preview recomputes `packageVerdict` (`EQUIVALENT` / `CHANGES` / `NOT_PROVEN` / `NO_MOVES`), `label` (`"no behaviour change"` vs `"verdict-safe, inspection changes"`), per-step proofs, and Before/After section windows for the **exact operator-checked subset** before approval.

### 2.4 Durable Proposal Records and the Approve step (ledgered, no device contact)

Part R replaces browser `localStorage` as the source of record with server-persisted, version-pinned **Policy Change Proposals** stored in PostgreSQL (one reserved Flyway migration via `reserve-migration.sh` in Lane R-4):

#### 2.4.1 Lifecycle state machine

```mermaid
stateDiagram-v2
    [*] --> DRAFT: Create / save basket (policy_proposal_write)
    DRAFT --> DRAFT: Edit items, options, or reasons
    DRAFT --> SUBMITTED: Submit for approval (policy_proposal_write)
    DRAFT --> APPROVED: One-click Propose & Approve (security_admin / policy_proposal_approve)
    SUBMITTED --> APPROVED: Approve pinned digest (policy_proposal_approve)
    SUBMITTED --> REJECTED: Reject with reason (policy_proposal_approve)
    DRAFT --> WITHDRAWN: Withdraw (author / policy_proposal_write)
    SUBMITTED --> WITHDRAWN: Withdraw (author / policy_proposal_write)
    APPROVED --> OBSERVED_PARTIAL: Later complete collection shows subset applied externally
    APPROVED --> OBSERVED_COMPLETE: Later complete collection shows all edits applied externally
    OBSERVED_PARTIAL --> OBSERVED_COMPLETE: Remaining edits observed on complete collection
    APPROVED --> STALE_SNAPSHOT: Later collection alters a pinned ruleHash/objectsHash differently
```

- **One-click approval for the PO / `security_admin`:** Consistent with `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (M4: `security_admin` acts alone), an actor holding `policy_proposal_approve` (`security_admin`) can click **"Approve Proposal"** directly from a basket or `DRAFT` without an extra `SUBMITTED` round-trip. Roles holding only `policy_proposal_write` (such as `onboarding_admin` today, or a future `policy_engineer` role once `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §4.3 freezes) click **"Submit Proposal"** (`DRAFT -> SUBMITTED`), placing it in the package's approval queue for `security_admin` (or a configured approver).
- **Immutability once `APPROVED`:** An `APPROVED` proposal row and its item rows are write-once (`BEFORE UPDATE` / `BEFORE DELETE` trigger refusing mutation of pinned hashes, options, decider/approver principals, and `proposal_digest`). To revise an `APPROVED` proposal, the operator clicks **"Clone to new draft"**, which creates a fresh `DRAFT` carrying `supersedes_proposal_id`.

#### 2.4.2 Proposed-change schema and rule-version pinning

1. **`policy_change_proposal` (header):**
   - `proposal_id` (`UUID PRIMARY KEY`), `correlation_id` (`UUID NOT NULL`, propagated to `audit_log` and Reports / future Change hand-offs).
   - `policy_id` (`TEXT NOT NULL` — opaque `policy_snapshot.policy_id`), `source_id` (`TEXT NOT NULL`), `container_id` (`TEXT NOT NULL`), `vendor` (`TEXT NOT NULL CHECK (vendor IN ('CP', 'PAN'))`).
   - `title` (`TEXT NOT NULL`, 1–120 printable chars), `change_ticket_ref` (`TEXT NULL`, optional in Part R, validated printable token), `summary_note` (`TEXT NULL`, 0–2000 printable chars, masked for `replay_viewer`).
   - **Snapshot & revision pin:** `snapshot_collected_at` (`TIMESTAMPTZ NOT NULL`), `snapshot_complete` (`BOOLEAN NOT NULL`), `snapshot_sha256` (`BYTEA NOT NULL`, 32 bytes), `vendor_revision_ref` (`TEXT NULL` — stored Check Point last-published session UID or Palo Alto revision marker when present in stored metadata, else `NULL`), `across_sections` (`BOOLEAN NOT NULL DEFAULT false`), `package_equivalence` (`TEXT NOT NULL`: `EQUIVALENT`, `CHANGES`, `NOT_PROVEN`, `MIXED_NON_EQUIVALENT`).
   - `state` (`TEXT NOT NULL`: `DRAFT`, `SUBMITTED`, `APPROVED`, `REJECTED`, `WITHDRAWN`), `observation_state` (`TEXT NOT NULL`: `NOT_APPLICABLE`, `WAITING_COLLECTION`, `OBSERVED_PARTIAL`, `OBSERVED_COMPLETE`, `STALE_SNAPSHOT`).
   - `proposal_digest` (`BYTEA NULL`, 32-byte SHA-256 over canonical JSON of header pins + ordered items; populated on `SUBMITTED`/`APPROVED` and verified on approval so `409 PROPOSAL_CHANGED_DURING_APPROVAL` refuses any race).
   - Principal & timestamp columns (server-populated canonical principal IDs via `PrincipalCanonicalization`, never client-supplied): `created_by`, `created_at`, `submitted_by`, `submitted_at`, `approved_by`, `approved_at`, `rejected_by`, `rejected_at`, `rejection_reason`, `supersedes_proposal_id`.

2. **`policy_change_proposal_item` (one row per rule decision in execution/rule order):**
   - `item_id` (`UUID PRIMARY KEY`), `proposal_id` (`UUID NOT NULL REFERENCES policy_change_proposal`), `step_order` (`INTEGER NOT NULL`).
   - **Rule identity & version pin (shared with `RULE_RECERTIFICATION_CONTRACT.md` §5.2):**
     - `rule_key` (`TEXT NOT NULL` — `uuid:<uid>` or `name:` fallback from `V120`), `rule_id` (`TEXT NOT NULL` — snapshot rule id), `inline_parent_path` (`TEXT NOT NULL DEFAULT ''`), `identity_fallback` (`BOOLEAN NOT NULL`).
     - `stored_rule_number` (`INTEGER NOT NULL`), `stored_rule_name` (`TEXT NOT NULL` — masked via `PolicyPrivacy` for `replay_viewer`), `section_id` (`TEXT NOT NULL`).
     - `hash_version` (`SMALLINT NOT NULL DEFAULT 1`), `rule_hash` (`BYTEA NOT NULL`, 32 bytes), `objects_hash` (`BYTEA NULL`, 32 bytes; `NULL` with `objects_hash_unknown = true` when object depth/cycle limit makes it `UNKNOWN`).
   - **Finding & option:**
     - `finding_queue` (`TEXT NOT NULL`: `expired`, `disabled`, `shadowed`, `unused`, `broad`, `reorder`), `insight_type` (`TEXT NOT NULL`: `I1`..`I10`, `I13`), `evidence_grade` (`TEXT NOT NULL`: `PROVEN`..`NOT_EVALUABLE`), `evidence_codes_json` (`JSONB NOT NULL` — closed evidence strings & counter window numbers only; `CHECK` constraint forbids raw address keys).
     - `option_kind` (`TEXT NOT NULL`: `DELETE_RULE`, `DISABLE_RULE`, `REORDER_RULE`, `MERGE_RULES`, `KEEP_WITH_REASON`).
     - Option parameters: `target_rule_key` (`TEXT NULL` — `promoteAbove` rule `B` for `REORDER_RULE`, or surviving rule `a` for `MERGE_RULES`), `target_rule_hash` (`BYTEA NULL`), `differing_cell` (`TEXT NULL`), `change_effect` (`TEXT NOT NULL`: `NO_BEHAVIOUR_CHANGE`, `VERDICT_SAFE_INSPECTION_CHANGES`, `BEHAVIOUR_MAY_CHANGE`, `RETENTION_NOTE`), `policy_warnings_json` (`JSONB NOT NULL` — closed warning codes), `decision_reason` (`TEXT NULL`, required 10–2000 chars for `KEEP_WITH_REASON`, optional otherwise; withheld from `replay_viewer`).
   - **Passive observation columns (updated only via append-only event projection after completed collections):** `item_observation` (`PENDING`, `DISABLE_OBSERVED`, `REMOVAL_OBSERVED`, `REORDER_OBSERVED`, `MERGE_OBSERVED`, `DRIFTED`, `KEPT_VALID`, `KEPT_INVALIDATED`), `observed_at` (`TIMESTAMPTZ NULL`).

3. **`policy_change_proposal_event` (append-only ledger):**
   - Records `CREATED`, `UPDATED`, `SUBMITTED`, `APPROVED`, `REJECTED`, `WITHDRAWN`, `REPORT_GENERATED`, and post-collection `OBSERVATION_RECORDED` events with actor principal, UTC timestamp, `proposal_digest`, and snapshot `collected_at`.
   - Every state transition also emits one row to the central `audit_log` tagged `product_module = 'policy'` and `correlation_id` (`OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §7.1), logging only opaque IDs, option counts, and SHA-256 digests.

4. **Approval integrity gate (`RULE_CHANGED_WHILE_REVIEWING`):**
   - When `POST /api/v2/policy/policies/{id}/proposals/{proposalId}/approve` runs, the service loads the latest stored complete `PolicySnapshot` for `policy_id`, recomputes `(rule_hash, objects_hash)` for every item, and checks that `proposal_digest` matches the client's `expectedProposalDigest`. If a background policy collection updated any involved rule or covering/target rule since the draft was built, approval fails closed with `409 RULE_CHANGED_WHILE_REVIEWING` naming the drifted items so the PO never approves stale rule state; the UI offers one-click **"Refresh draft against latest snapshot"**.

### 2.5 One-click Report / Export via existing Reports (`POL-01` CSV & PDF)

To satisfy *"with a report"* in one click while preserving Overwatch's single masking, audit, and 30-day encrypted artefact pipeline (`REPORTS_R1_CONTRACT.md` FROZEN):

1. **New template `POL-01` in `ReportTemplate.java`:**
   - ID: `POL-01`, Title: `"Policy Insights cleanup and change proposal"`, Audience: `"Security / Change Board / Auditor"`.
   - Formats: **`PDF` and `CSV`** (`Set.of(ReportFormat.PDF, ReportFormat.CSV)`, matching `ZM-01` and `ADM-01`; `XLSX` refused with `INVALID_FORMAT` unless requested later).
   - Required underlying domain read: `List.of(ActionRegistry.POLICY_READ)` (plus `REPORT_READ` / `REPORT_GENERATE`, and `REPORT_RAW_VIEW` when `projection = "RAW"`).
2. **Parameters (`ReportParameters.java`):**
   - Accepts either:
     - **Proposal / Basket mode:** `proposal_id` (opaque UUID of a stored `DRAFT`, `SUBMITTED`, or `APPROVED` proposal — exact rules in the operator's basket or PO-approved record), OR
     - **Queue snapshot mode:** `policy_id` + `finding_queue` (`expired`, `disabled`, `shadowed`, `unused`, `broad`, `reorder`, `all`) + optional `unused_days` (`1..36500`, default `90`), enabling a one-click report of all disabled or all expired rules even before creating a proposal.
   - Refuses `proposal_id` / `finding_queue` on every other template (`INVALID_PARAMETER`), fail-closed like `ACI-01` (`assessment_id`) and `ZM-01`.
3. **One-click UX from Policy Insights:**
   - Every Action Queue toolbar, the sticky Basket Bar, and every saved/approved Proposal card has **`Report (PDF)`** and **`Report (CSV)`** buttons.
   - Clicking either button (if from an unsaved basket, auto-saves a `DRAFT` proposal first or passes `proposal_id`) calls `POST /api/v2/reports/runs` (`projection: "MASKED"` for `aiview` or by default; `"RAW"` selectable for holders of `report_raw_view`), polls/streams `GET /api/v2/reports/runs/{runId}/download` as soon as the in-process `ReportExecutor` finishes (typically < 1–2 s, zero device contact, no job window required), and displays a toast link: **`Open in Reports History ↗`** (`/reports?run=<runId>&from=policy&correlation_id=<uuid>`).
   - The existing fast `GET .../insights.csv` stream remains untouched for raw full-table spreadsheet dumps.
4. **`POL-01` document sections (`ReportDocument` → single `ReportDocumentMasker` pass → OpenPDF & RFC 4180 CSV with formula guard):**
   - **Header & freshness block:** Product version, generated at (UTC) & by, `MASKED` vs `RAW`, package name & vendor, `snapshot_collected_at` & age, snapshot completeness (`COMPLETE` vs `INCOMPLETE`), hit-counter collection age, `proposal_id`, `state` (`DRAFT` / `SUBMITTED` / `APPROVED`), `proposal_digest` (SHA-256), `correlation_id`, `approved_by` & `approved_at`.
   - **Coverage & `UNKNOWN` honesty block (never omitted):** Total enabled security rules, disabled rules, outside-security (NAT) rules, `decided` count, `NOT_EVALUABLE` / `UNKNOWN` counts by reason (so a list of 14 expired rules also states `+5 rules with incomplete schedule evidence not evaluated`).
   - **Action & behavioural-effect summary:** Counts by `option_kind` (`DELETE_RULE`, `DISABLE_RULE`, `REORDER_RULE`, `MERGE_RULES`, `KEEP_WITH_REASON`) cross-tabulated by `change_effect` (`No behaviour change`, `Verdict-safe, inspection changes`, `Behaviour may change`, `Retention note`) and `evidence_grade`.
   - **Ordered change-board table:** Step `#`, Rule `#` & Name, Opaque Rule Key/UID, Layer/Section, Finding & Grade, Key Evidence (schedule end / disabled-since age / hit count & window / covering or crossed rules & proof), Chosen Option, Effect & Policy Warnings, `ruleHash` / `objectsHash` prefix, Reason (`RAW` only; `"reason present"` in `MASKED`), and Passive Observation status (`WAITING_COLLECTION` / `REMOVAL_OBSERVED` / etc.).
   - **Before / After order appendix (when `REORDER_RULE` or `MERGE_RULES` items exist):** Changed scopes with slot positions before and after, moved rules marked, merged rules struck, `+N more` cap indicator.
   - **Mandatory fixed honesty sentences:**
     - *"Overwatch records proposed policy changes and owner/administrator approvals; it has not modified any firewall or management server."*
     - *"All findings reflect parsed management policy intent as of the snapshot timestamp above; gateway installation state is not verified (INSTALL_STATE_NOT_VERIFIED)."*

### 2.6 Passive verification and Rule Recertification links

1. **Shared `RuleVersion` pure function (no duplicate hashing):**
   - Part R implements `RuleVersion.compute(snapshot, rule)` (`ruleHash`, `objectsHash`, `hashVersion = 1`) following the exact field specification of `RULE_RECERTIFICATION_CONTRACT.md` §5.2 (Step 1 of its delivery plan). When `RULE_RECERTIFICATION_CONTRACT.md` freezes after its decision council, Recertification imports the same pure class without migration rework.
2. **Passive post-collection observation (zero device contact):**
   - After each **completed** policy collection (`snapshot.ruleComplete() == true`; incomplete checkpoints never conclude removal), Overwatch compares open `APPROVED` proposals of that `policy_id` against the new snapshot:
     - `DELETE_RULE`: rule key absent from the complete snapshot → `REMOVAL_OBSERVED` (if disabled instead of deleted, marked `DISABLE_OBSERVED` while keeping deletion pending, matching Recertification Q10).
     - `DISABLE_RULE`: rule present with `enabled == false` → `DISABLE_OBSERVED`.
     - `REORDER_RULE`: subject rule present in the same layer above `target_rule_key` → `REORDER_OBSERVED`.
     - `MERGE_RULES`: `merged` rule absent and `surviving` rule's differing cell equals the union → `MERGE_OBSERVED`.
     - `KEEP_WITH_REASON`: stays `KEPT_VALID` while `(rule_hash, objects_hash)` match; flips to `KEPT_INVALIDATED` automatically when either hash changes, resurfacing the rule in the active queue!
3. **Bidirectional links with Rule Recertification (once Recertification ships):**
   - Each row in `Policy > Insights` displays the rule's derived Recertification badge (`CERTIFIED`, `DUE`, `OVERDUE`, `REMOVAL_REQUESTED`, `NEVER_REVIEWED`, `UNKNOWN`) and owner hint (`last changed on manager by <actor>` from `V208`, never auto-assigned as identity).
   - Rules with `KEEP_WITH_REASON` in Insights link directly to the rule's Recertification history; conversely, an undecided finding owned by an application team can be enrolled into a Recertification `CLEANUP` campaign (`?screen=recertification&from=policy` / `/m/policy/recertification`) when the firewall team needs business-owner sign-off before approving `DELETE_RULE` or `DISABLE_RULE`.

### 2.7 RBAC and AIView (`replay_viewer`) rules for Part R

| Action ID (`ActionRegistry`) | Allowed roles (`RoleToken`) | Scope in Part R | `replay_viewer` (`aiview`) behavior |
|---|---|---|---|
| `policy_read` *(existing)* | `security_admin`, `onboarding_admin`, `replay_viewer` *(+ future `policy_engineer` / `compliance_admin` per module structure §4.3)* | Read Action Queues, insights, interactive subset reorder preview (`POST .../proposals/preview`), and saved proposals (`GET .../proposals`, `GET .../proposals/*`). | **Allowed, strictly masked** via `PolicyPrivacy`: rule/object/section/gateway names pseudonymized (`FW-TANGO-04`), closed enums for options/grades/warnings/states, free-text reasons projected as `"reason present"` / `"absent"`, covered by `ReplayViewerResponseMaskingArchTest`. |
| `policy_proposal_write` *(new, non-device)* | `security_admin`, `onboarding_admin` *(+ future `policy_engineer`)* | Create/edit/withdraw `DRAFT` proposals, `KEEP_WITH_REASON` items, and `SUBMITTED` state (`POST/PUT .../proposals*`). | **Refused (`403`)**. |
| `policy_proposal_approve` *(new, non-device)* | `security_admin` *(+ optional future approver roles)* | Approve (`APPROVED`) or reject (`REJECTED`) a proposal, locking `proposal_digest` and rule hashes. Break-glass local `root` excluded like Zone Matrix publish (`RULE_RECERTIFICATION_CONTRACT.md` §8.1). | **Refused (`403`)**. |
| `report_read` / `report_generate` *(existing)* | `security_admin`, `operation_admin`, `operator`, `replay_viewer` *(+ `policy_read` required for `POL-01`; widen to `onboarding_admin`/`compliance_admin` in module structure Step 2)* | Preview, generate, and download `POL-01` CSV and PDF reports. | **Allowed (`MASKED` only)**; `RAW` requires `report_raw_view` and is unconditionally refused to `replay_viewer`. |

---

## 3. Part W — Write side (future: Overwatch Change / `ui2-change`)

> [!CAUTION]
> **Constitutional prohibition in force (`AGENTS.md` + PO M4):** Disabling, deleting, merging, or reordering firewall rules (`ActionClass.CLASS_3_CONFIGURATION_WRITE`) and installing or pushing policies to gateways (`ActionClass.CLASS_4_POLICY_DEPLOYMENT`) are **strictly prohibited** at current product maturity. Nothing in this document authorizes any Part W code, migration, write credential, `ui2-change` deployment, or capability-gate entry. Every command literal in §3.2–§3.3 is an **UNAPPROVED candidate** for vendor-documentation verification and literal-by-literal PO command-gate sign-off.

### 3.1 Cross-module flow: from approved proposal in Policy Manager to execution in Overwatch Change

Per `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (M1, M3, M4), `MODULE_INDEPENDENCE_PHASE2_2026_12_07.md` §3 (D1, D3), and `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §5–§7:

```mermaid
sequenceDiagram
    participant Op as "Operator / PO (Browser)"
    participant PM as "Policy Manager (ui2-service / ui2-policy)"
    participant DB as "PostgreSQL (proposal + change ledger)"
    participant ChgUI as "Change Module Routes (ui2-service)"
    participant ChgPod as "ui2-change Worker (NEVER_GENERAL)"
    participant Mgmt as "CP MDS or PAN Panorama"

    Op->>PM: Select queue items -> Approve Proposal
    PM->>DB: Write immutable APPROVED policy_change_proposal (proposal_id, proposal_digest, ruleHash/objectsHash, correlation_id)
    Op->>ChgUI: Follow opaque link /m/change/proposals/{proposal_id}?from=policy&correlation_id={uuid}
    ChgUI->>DB: Re-authorize Change module + reload proposal server-side (403 if unentitled)
    ChgUI->>Op: Render compiled dry-run plan, revision pin, backup pin & M4 approval status
    Op->>ChgUI: Authorize execution (+ business-hours ack if 08:00-20:00 Europe/Istanbul)
    ChgUI->>DB: Verify env lock + DB kill switch + per-target allowlist + M4 single/two-person rule -> enqueue change job
    ChgPod->>DB: Claim job (role=change, NEVER_GENERAL) -> verify fresh Recovery backup artefact_id
    ChgPod->>Mgmt: Stage B read-only live pre-check (verify revision pin, rule hashes, no concurrent lock/pending edits)
    ChgPod->>DB: Commit pre-send ledger row (mutation_possible = true, command_sha256); abort if ledger write fails
    ChgPod->>Mgmt: Execute CLASS_3 rule edits -> verify/validate -> optional CLASS_4 install/push (zero auto-retry)
    ChgPod->>DB: Record COMPLETED (or OUTCOME_UNKNOWN + target quarantine) + emit operations_change mail
```

1. **Hard isolation of `ui2-change` (`NEVER_GENERAL`):**
   - `ui2-policy` never receives write credentials and never imports write command gates (it parses large untrusted vendor payloads on long collection runs).
   - `ui2-change` runs as its own pod (`Recreate`, 1 replica, 0 replicas until contracted), with its own DB login role (`ui2_change`: `SELECT` on approved proposals and backup manifests, insert-only on `change_dispatch_ledger`), its own Kubernetes `ServiceAccount` and egress `NetworkPolicy` (management appliances only), its own scoped credential-store decryption reach (write credentials unreadable by any other pod), and an **ArchUnit fence** asserting that only `ui2-change` can instantiate or dispatch `CLASS_3_CONFIGURATION_WRITE` or `CLASS_4_POLICY_DEPLOYMENT` capability gates.
2. **Opaque hand-off and anti-confused-deputy check:**
   - Once `change` is enabled, an `APPROVED` proposal in Policy Manager renders one hand-off link: `/m/change/proposals/<proposal_id>?from=policy&correlation_id=<correlation_id>` (carrying opaque UUIDs only, never hostnames, IPs, or rule names).
   - `RouteActionGate` re-authorizes the caller against the `change` module (`403 MODULE_ACCESS_DENIED` if unentitled), reloads the proposal from PostgreSQL, and applies `PrivacyMaskingResponseBodyAdvice` (`replay_viewer` has `NONE` entitlement to `change` and receives `403` on every `change` route).
3. **Approval model (`security_admin` alone vs optional two-person approval — PO M4):**
   - **`security_admin` acts alone (PO M4):** When the authenticated session holds `RoleToken.SECURITY_ADMIN`, one `security_admin` may create/approve the proposal, authorize the Change execution request, and trigger execution without a second human approver (`requested_by == approved_by == executed_by` is valid for `security_admin`).
   - **Optional, configurable two-person approval for other write-enabled roles (PO M4):** For any non-`security_admin` role granted write eligibility in `Change` (e.g., a future `policy_engineer` or sub-team role), a server-side policy table (`change_role_approval_policy`, editable only by `security_admin` and audited) configures `approval_mode` per role (`TWO_PERSON_REQUIRED` default, or `SINGLE_ACTOR` where explicitly delegated by `security_admin`). When `TWO_PERSON_REQUIRED` applies:
     - `approver != requester` (compared via NFKC-normalized `PrincipalCanonicalization`; self-approval returns `409 SELF_APPROVAL_FORBIDDEN`);
     - the second approval binds `(change_request_id, proposal_digest, approved_command_sha256_set, window_from, window_until)` with max 24 h validity and **no `scheduled_for` automatic execution**;
     - immediately before crossing `mutation_possible = true`, `ui2-change` re-verifies live session/principal active state and role bindings in PostgreSQL.
4. **Two-stage execution boundary (Management Commit vs Gateway Install) & Safety Gates:**
   - Every execution separates **Stage W-A (`CLASS_3_CONFIGURATION_WRITE`: apply rule disable/delete/reorder to management & publish/partial-commit)** from **Stage W-B (`CLASS_4_POLICY_DEPLOYMENT`: pre-install verify + push/install to gateways)**. Operators may run Stage W-A alone (staging the approved cleanup in MDS/Panorama for a later maintenance-window install) or Stage W-A followed by Stage W-B with an explicit install confirmation.
   - **Dual kill switch & per-target allowlist:** Requires both `NEXUS_POLICY_CHANGE_MUTATION_ENABLED=true` (env hard lock, default `false`) and `change_policy_write_enabled=ON` (audited DB kill switch, default `OFF`; any write/ops admin can turn `OFF`, only `security_admin` can turn `ON`), plus explicit `writes_allowed = true` set by `security_admin` on the target management container and every target gateway.
   - **Business-hours guard (`08:00–20:00 Europe/Istanbul`):** Refuses dispatch with `409 BUSINESS_HOURS_CONFIRM_REQUIRED` unless `X-Nexus-Business-Hours-Ack: true` is supplied for that request (rechecked at worker pre-write fence; once `mutation_possible = true` is crossed, in-flight publish/commit completes so a management session is never left half-applied, matching V168 §2.5 parity).

### 3.2 Vendor flow 1: Check Point (Multi-Domain Server / SmartCenter)

*(Estate context: Check Point MDS R82 JHF take 127; domain-scoped packages; ClusterXL and VSX targets. Wave W1 scope: security access-rule `DISABLE_RULE`, `DELETE_RULE`, and `REORDER_RULE` within one ordered access layer; NAT rules, implied rules, inline-layer structural edits, and `MERGE_RULES` excluded from Wave W1.)*

1. **Revision pin & Stage B live pre-check (read-only before opening a write session):**
   - **Pinned on request:** `(source_id, domain_uid, package_uid, snapshot_sha256, pinned_last_published_session_uid, ordered items [{rule_uid, layer_uid, rule_hash, objects_hash, target_above_rule_uid}])` + pinned Recovery backup `artefact_id` (`cp_mds_backup` within max freshness age, e.g., ≤ 24 h).
   - **Live check on MDS:**
     1. Read `show-last-published-session` (`cp_policy_last_published_session`) and active unpublished sessions (`show-sessions` — new read gate if needed): if another administrator holds locks or unpublished changes in the domain, or if a newer session modified the target layer since `snapshot_collected_at`, **abort fail-closed (`CONCURRENT_SESSION_ACTIVE` / `REVISION_DRIFT_DETECTED`)**.
     2. Read each target `rule_uid` (and `target_above_rule_uid` / crossed range for `REORDER_RULE`) via `show-access-rule layer '<LAYER_UID>' uid '<RULE_UID>' details-level full` and recompute `rule_hash` + `objects_hash`: any mismatch aborts before login (`RULE_DRIFT_DETECTED`).
2. **Dry-run / preview:**
   - Before approval/execution, Overwatch compiles the deterministic ordered step plan (exact API verbs, opaque UIDs, forward SHA-256 command hashes, and pre-signed inverse plan) and displays the symbolic equivalence proof (`PolicyProposal`) + optional log-replay result (`PolicyLookup`).
   - Management validation check: `mgmt_cli -d '<DOMAIN>' -f json verify-policy policy-package '<PKG_UID>'` polled via `show-task` (`cp_policy_show_task`). *(Whether `verify-policy` can validate an unpublished session prior to `publish` is **`UNKNOWN` — Table 3.B U-CP-3**.)*
3. **Candidate `CLASS_3_CONFIGURATION_WRITE` commands (UNAPPROVED — dedicated write credential, never `-r true` ambient root):**
   - Open named session (via HTTPS Management REST API `/web_api/login` or SSH `mgmt_cli login`, subject to MDS fork-storm safety measurement **U-CP-1**): set session name/description `Overwatch <correlation_id> <change_ticket_ref>`.
   - **Disable rule:** `set access-rule layer '<LAYER_UID>' uid '<RULE_UID>' enabled false`
   - **Delete rule:** `delete access-rule layer '<LAYER_UID>' uid '<RULE_UID>'`
   - **Reorder rule:** `set access-rule layer '<LAYER_UID>' uid '<RULE_UID>' new-position.above '<TARGET_ABOVE_RULE_UID>'` *(exact relative positioning syntax across section headers verified under **U-CP-2**)*
   - **Abort before publish:** On any non-zero/error reply while session is open and unpublished, execute `discard` and close session (`NO_PERSISTENT_MUTATION` if `publish` was never sent).
   - **Publish:** Record `mutation_possible = true` for publish step → `publish` → poll `show-task task-id '<TASK_UID>' details-level full` to `succeeded`, capturing the new `published_session_uid`.
4. **Candidate `CLASS_4_POLICY_DEPLOYMENT` commands (UNAPPROVED — optional Stage W-B):**
   - Pre-install verify: `verify-policy policy-package '<PKG_UID>'` → poll `show-task`.
   - Install pinned session: `install-policy policy-package '<PKG_UID>' targets.1 '<TARGET_UID>' ... access true threat-prevention false install-on-all-cluster-members-or-fail true revision '<PUBLISHED_SESSION_UID>'` → poll `show-task` → corroborate direct gateway enforcement via `cpstat -f policy fw` (`cp_policy_install_cpstat` / `device_policy_install`) and trigger an immediate changed-domain policy collection.
5. **Rollback:**
   - **Pre-publish failure:** `discard` drops the unpublished session cleanly.
   - **Tier 1a — Pre-signed inverse rule commands (within 60-minute single-`security_admin` emergency window, modelled on `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md` §3):**
     - Inverse of `DISABLE_RULE`: `set access-rule layer '<LAYER_UID>' uid '<RULE_UID>' enabled true` + `publish` (+ `install-policy` if Stage W-B ran).
     - Inverse of `REORDER_RULE`: `set access-rule layer '<LAYER_UID>' uid '<RULE_UID>' new-position.above|below '<ORIGINAL_NEIGHBOR_UID>'` + `publish` (+ `install-policy`).
     - Inverse of `DELETE_RULE` (gateway fast-revert vs management recreate): re-installing `install-policy ... revision '<PRE_CHANGE_SESSION_UID>'` restores gateway enforcement if R82 MDS supports historical-revision install (**U-CP-4**), while restoring the deleted rule in the latest MDS database requires `add access-rule` from the Stage B pre-change rule snapshot (which mints a new `rule_uid` — **U-CP-6**) or MDS session/backup restore.
   - **Tier 2 — Backup recovery via Overwatch Recovery (`ui2-backup`):** Every execution pins a verified encrypted `cp_mds_backup` `artefact_id` before crossing `mutation_possible = true` and links `/m/recovery/fleet?artefact=<artefact_id>&from=change&correlation_id=<uuid>` for operator-attended MDS domain restore (`mds_restore` / `migrate_server`; UI restore remains disabled).

### 3.3 Vendor flow 2: Palo Alto Networks (Panorama XML API)

*(Estate context: 1 Panorama managing 54 device groups and 38 firewalls / 128 VSYS over `PAN_XML_API`. Wave W1 scope: device-group `pre-rulebase` or `post-rulebase` security rules — `DISABLE_RULE`, `DELETE_RULE`, and `REORDER_RULE` inside one phase and one device group. Direct non-Panorama firewall local rules are out of Wave W1 or require a separate direct-firewall flow.)*

1. **Revision pin & Stage B live pre-check:**
   - **Pinned on request:** `(source_id, device_group, rulebase_phase [pre-rulebase|post-rulebase], snapshot_sha256, target_firewall_serials, ordered items [{rule_name, rule_uuid, rule_hash, objects_hash, target_above_rule_name, original_neighbor_rule_name}])` + pinned Recovery backup `artefact_id`s (`pan_running_config` for Panorama + `pan_device_state` / `pan_running_config` for target firewalls, ≤ 24 h old).
   - **Critical Panorama candidate-config safety check:**
     - Overwatch uses a dedicated Panorama admin principal `<OVERWATCH_CHANGE_ADMIN>` (distinct from the read-only collector principal).
     - Query `<check><pending-changes/></check>`, `<show><config><locks/></config></show>`, and `<show><config><list><changes/></list></config></show>` (exact XML paths verified under **U-PAN-1**): if any uncommitted candidate edit or config lock touches the target `<DG>` or `Shared` scope, **abort fail-closed (`PENDING_CANDIDATE_CHANGES` / `CONFIG_LOCKED`)** so Overwatch never commits or collides with a human administrator's in-progress Panorama edits.
     - Read live running XPath `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='<DG>']/<PHASE>/security/rules/entry[@name='<RULE_NAME>']`: verify `@uuid == pinned_rule_uuid`, recompute `rule_hash` + `objects_hash`, verify neighbor order, and save the exact pre-change rule XML element in memory for inverse compilation. Any mismatch aborts (`RULE_DRIFT_DETECTED`).
2. **Dry-run / preview:**
   - Deterministic XML API command-plan + inverse-plan preview (with SHA-256 command hashes) + symbolic/replay equivalence proof.
   - Pre-push Panorama validation: `type=commit&action=all&cmd=<commit-all><shared-policy><validate-only/><device-group><entry name='<DG>'><devices><entry name='<SERIAL>'/>...</devices></entry></device-group></shared-policy></commit-all>` polled via `<show><jobs><id><JOB_ID></id></jobs></show>` (**U-PAN-5**).
3. **Candidate `CLASS_3_CONFIGURATION_WRITE` commands (UNAPPROVED — Panorama HTTPS XML API):**
   - XPath base `<RULES_XPATH>`: `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='<DG>']/<pre-rulebase|post-rulebase>/security/rules`
   - **Disable rule:** `type=config&action=set&xpath=<RULES_XPATH>/entry[@name='<RULE_NAME>']&element=<disabled>yes</disabled>`
   - **Delete rule:** `type=config&action=delete&xpath=<RULES_XPATH>/entry[@name='<RULE_NAME>']`
   - **Reorder rule:** `type=config&action=move&xpath=<RULES_XPATH>/entry[@name='<RULE_NAME>']&where=before&dst=<TARGET_ABOVE_RULE_NAME>`
   - **Admin- & DG-scoped partial commit (never global `type=commit`!):**
     `type=commit&action=partial&cmd=<commit><partial><admin><member><OVERWATCH_CHANGE_ADMIN></member></admin><device-group><member><DG></member></device-group><shared-object>excluded</shared-object></partial><description>Overwatch <CORRELATION_ID> <TICKET></description></commit>` → poll `<show><jobs><id><JOB_ID></id></jobs></show>` until `status=FIN` and `result=OK` (exact `<partial>` schema verified under **U-PAN-1**).
   - **Pre-commit candidate revert on step error:** `<revert><config><partial><admin><member><OVERWATCH_CHANGE_ADMIN></member></admin></partial></config></revert>` (**U-PAN-2**).
4. **Candidate `CLASS_4_POLICY_DEPLOYMENT` commands (UNAPPROVED — optional Stage W-B push to managed firewalls):**
   - Validate-only push first (`<validate-only/>`), then:
     `type=commit&action=all&cmd=<commit-all><shared-policy><device-group><entry name='<DG>'><devices><entry name='<SERIAL>'/>...</devices></entry></device-group><include-template><no/></include-template></shared-policy></commit-all>` → poll Panorama job → corroborate on each target firewall via `<show><jobs><all/></jobs></show>` (`pan_policy_install_show_jobs` / `device_policy_install`) and Panorama `<show><devicegroups/></show>` (`IN_SYNC`), then trigger policy collection.
5. **Rollback:**
   - **Tier 1 — Pre-signed inverse XML API commands (within 60-minute single-`security_admin` window):**
     - Inverse of `DISABLE_RULE`: `action=set` `<disabled>no</disabled>` + `commit partial` (+ `commit-all`).
     - Inverse of `REORDER_RULE`: `action=move&where=before|after&dst=<ORIGINAL_NEIGHBOR>` + `commit partial` (+ `commit-all`).
     - Inverse of `DELETE_RULE`: `action=set&xpath=<RULES_XPATH>&element=<entry name='<RULE_NAME>' ...>...</entry>` from the Stage B pre-change rule definition + `action=move` back to original neighbor + `commit partial` (+ `commit-all`) (UUID preservation verified under **U-PAN-3**). *(Global Panorama `<load><config><version>` is avoided for Tier 1 because it overwrites candidate state across all device groups.)*
   - **Tier 2 — Backup recovery via Overwatch Recovery (`ui2-backup`):** Pinned `pan_running_config` (Panorama) and `pan_device_state` / `pan_running_config` (firewalls) encrypted artefacts linked by opaque `artefact_id` (`/m/recovery/fleet?artefact=<artefact_id>&from=change&correlation_id=<uuid>`) for operator-attended XML import/restore.

### 3.4 `OUTCOME_UNKNOWN` fencing and target quarantine (both vendors)

Following the proven failover (`V133`–`V143`) and static-route (`OPERATIONS_STATIC_ROUTE_CHANGE_CONTRACT_DRAFT_2026_11_17.md` §2.5) operational-safety envelope:

1. **Pre-send durable ledger fence:** Before every mutating transport call, `ui2-change` commits an append-only `change_dispatch_ledger` row (`step_no`, `gate_id`, `command_sha256`, `mutation_possible = true`, `pinned_backup_artefact_ids`). If the database insert fails, **zero bytes are sent to the vendor transport**.
2. **Zero automatic retry or auto-rollback:** Once `mutation_possible = true` is committed for a step, `ui2-change` performs **no automatic transport retry, no job requeue, and no automatic rollback** on timeout, connection reset, missing task/job ID, or partial cluster result (`partially succeeded`).
3. **Quarantine on `OUTCOME_UNKNOWN`:** Any uncertain transport or task outcome transitions the request and job to **`OUTCOME_UNKNOWN`**, inserts a durable **`change_target_quarantine`** lock on the management container (`domain` / `device_group`) and all assigned target gateways (blocking subsequent policy writes, static-route writes, and HA failovers on those targets), and immediately dispatches a masked alert mail on the `operations_change` notification route (containing opaque IDs, timestamps, step number, and link — never rule names, IPs, or raw vendor errors).
4. **Human reconciliation only:** `ui2-change` may surface read-only `CLASS_0` task/job/session status (`show-task`, `<show><jobs><id>`, `device_policy_install`) to show what landed, but only an explicit `security_admin` reconciliation (`JOB_RECONCILE` with mandatory reason, audited) clears the quarantine.

### 3.5 Exact required governance artifacts and command-gate entries for Part W

#### Table 3.A — Required Decision Record, FROZEN Contracts, and Command-Gate Entries

| # | Artifact kind | Exact path / identifier | What it must establish before any Part W code or gate row lands |
|---:|---|---|---|
| **1** | **PO Decision Record** *(model: `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`)* | `docs/design/PO_DECISION_RECORD_<YYYY_MM_DD>_POLICY_RULE_CHANGES_AND_INSTALL.md` (`RATIFIED`) | Constitutional carve-out with exact replacement text for `AGENTS.md` ("Network action taxonomy") and `docs/AI_DEVELOPMENT_PROTOCOL.md` (lines ~210 and ~234–235), permitting bounded `CLASS_3_CONFIGURATION_WRITE` (rule disable, delete, reorder) and `CLASS_4_POLICY_DEPLOYMENT` (verify & install/push) in `ui2-change` only; ratifying PO M4 (`security_admin` solo execution + optional configurable two-person approval for other roles), 60-minute single-`security_admin` Tier 1 inverse rollback, unlimited append-only ledger retention, single-package/single-vendor `W1` pilot gate, and exclusion of ASA/FortiGate/scheduled writes. |
| **2** | **External 3-Seat Decision Council** | `docs/design/POLICY_CHANGE_EXECUTION_COUNCIL_<YYYY_MM_DD>.md` | Executed exclusively through authorized external CLI consultation scripts (`scripts/consult_argon.py`, `scripts/consult_fable_design.py`; `AGENTS.md` "External model and second-opinion consultation law", `GOV_PO_ROLE_MIGRATION.md` §7) reviewing identity/M4 approval, vendor session/commit isolation, and `OUTCOME_UNKNOWN` recovery. |
| **3** | **FROZEN Module & Isolation Contracts** | • `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` (`FROZEN`)<br>• `docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` (`FROZEN`, Phase 2 D4)<br>• Amendment to `docs/design/MODULE_POD_RUNTIME_CONTRACT.md` §1 (`FROZEN`) | Freezes `policy` vs `change` route/UI ownership, `403` module gate, `correlation_id`, `ReplayViewerResponseMaskingArchTest`, least-privilege `ui2_change` DB role, `change` (`NEVER_GENERAL`) runtime claim role, and per-pod credential-store decryption scoping so `ui2-policy` and `ui2-service` cannot decrypt write credentials. |
| **4** | **FROZEN Policy Change Execution Contract** | a future POLICY_CHANGE_EXECUTION_CONTRACT (not yet written; to be `FROZEN`) | Full specification of Stage W-A (`CLASS_3`) and Stage W-B (`CLASS_4`), revision pin, Stage B pre-checks, dual kill switch, per-target allowlist, business-hours fence, Recovery backup pin, `OUTCOME_UNKNOWN` quarantine, ArchUnit `CLASS_3`/`CLASS_4` fence, `ActionRegistry` entries (`policy_change_read`, `policy_change_request`, `policy_change_approve`, `policy_change_execute`, `policy_change_rollback`, `policy_change_kill_switch_on/off`), and `W0 -> W1 -> W2` rollout gates. |
| **5** | **Check Point Command-Gate Entries** *(PO literal-by-literal sign-off + `gate_registry_fixture.yaml` + `*Allowlist.java`)* | • `cp_change_show_sessions` (`CLASS_0_READ` — active locks/unpublished sessions check)<br>• `cp_change_show_access_rule` (`CLASS_0_READ` — single-rule Stage B hash verification)<br>• `cp_change_session_login` / `cp_change_session_discard` (`CLASS_3_CONFIGURATION_WRITE`)<br>• `cp_change_set_access_rule_enabled` (`CLASS_3_CONFIGURATION_WRITE` — disable & inverse re-enable)<br>• `cp_change_delete_access_rule` / `cp_change_add_access_rule_inverse` (`CLASS_3_CONFIGURATION_WRITE`)<br>• `cp_change_set_access_rule_position` (`CLASS_3_CONFIGURATION_WRITE` — reorder & inverse)<br>• `cp_change_publish` (`CLASS_3_CONFIGURATION_WRITE`)<br>• `cp_change_verify_policy` (`CLASS_3_CONFIGURATION_WRITE` / management verify task)<br>• `cp_change_install_policy` (`CLASS_4_POLICY_DEPLOYMENT` — pinned `revision`)<br>*(Reuses existing `cp_policy_last_published_session`, `cp_policy_show_task`, `cp_policy_install_cpstat` where context/frequency match, or adds `change`-scoped read gates if session/frequency differs.)* | Each entry requires vendor, transport (`HTTPS_WEB_API` vs `SSH_EXEC`), shell/context, timeout, zero-retry rule, max frequency, session reuse, unsupported-version refusal, secret-output redaction, safe telemetry, and 1-target `W0` read/dry-run measurement (PO 2026-09-26). |
| **6** | **Palo Alto Command-Gate Entries** *(PO literal-by-literal sign-off + `gate_registry_fixture.yaml` + `*Allowlist.java`)* | • `pan_change_check_pending_and_locks` (`CLASS_0_READ` — `<check><pending-changes/>` & config locks)<br>• `pan_change_get_security_rule_xpath` (`CLASS_0_READ` — Stage B live rule XML & `@uuid` check)<br>• `pan_change_set_rule_disabled` (`CLASS_3_CONFIGURATION_WRITE` — `<disabled>yes\|no</disabled>`)<br>• `pan_change_delete_security_rule` / `pan_change_set_security_rule_inverse` (`CLASS_3_CONFIGURATION_WRITE`)<br>• `pan_change_move_security_rule` (`CLASS_3_CONFIGURATION_WRITE` — `action=move&where=before\|after`)<br>• `pan_change_commit_partial` (`CLASS_3_CONFIGURATION_WRITE` — admin + DG scoped)<br>• `pan_change_revert_partial` (`CLASS_3_CONFIGURATION_WRITE` — pre-commit candidate revert)<br>• `pan_change_commit_all_validate` (`CLASS_3_CONFIGURATION_WRITE` — `<commit-all>...<validate-only/>`)<br>• `pan_change_commit_all_push` (`CLASS_4_POLICY_DEPLOYMENT` — `<commit-all>` DG push)<br>• `pan_change_show_job` (`CLASS_0_READ` — Panorama `<show><jobs><id>` polling) | Same full command-gate dossier per literal + Panorama 12.1 XML schema verification + 1-target `W0` read/validate-only measurement before `W1`. |

#### Table 3.B — Vendor Semantics `UNKNOWN` Pending Official Documentation and Measurement

Per `AGENTS.md` ("Vendor semantics law" and "UNKNOWN / fail-closed law"), none of the following load-bearing behaviors may be assumed from general model knowledge; each must be established from official Check Point R82 / Palo Alto PAN-OS 12.1 documentation and corroborated on a designated non-critical target before `POLICY_CHANGE_EXECUTION_CONTRACT.md` freezes:

| ID | Vendor | Load-bearing semantic currently `UNKNOWN` in repository | Why it matters before freezing Part W |
|---|---|---|---|
| `U-CP-1` | Check Point | **HTTPS `/web_api/` vs SSH `mgmt_cli` process/memory profile on MDS R82 JHF take 127.** Following the MDS fork-storm postmortem (`INCIDENT_2026_11_11_MDS_FORK_STORM.md`), whether HTTPS REST `/web_api/` avoids JVM `mgmt_cli` process-spawn overhead and whether MDS HTTPS API is reachable/trusted from `HOST-A` (`ui2-change` egress). | Determines transport (`HTTPS_API` vs `SSH_EXEC`) and concurrency/session ceiling on MDS. |
| `U-CP-2` | Check Point | **Exact `set access-rule` `new-position` semantics (`above` / `below` UID vs integer index) across section headers.** When rule `r` moves `above` rule `B` (`new-position.above '<B_UID>'`), which section header `r` lands inside when `B` is the first rule under a section header, and whether rule numbers shift deterministically without touching other sections. | Load-bearing for `REORDER_RULE` and its pre-signed inverse position. |
| `U-CP-3` | Check Point | **Whether `verify-policy` evaluates unpublished edits inside the caller's open management session or only the last published domain state.** | Decides whether pre-publish dry-run verification is possible inside an uncommitted session before `publish` vs only after `publish` and before `install-policy`. |
| `U-CP-4` | Check Point | **Behavior of `install-policy ... revision '<SESSION_UID>'` on MDS R82** when newer sessions have been published in the same domain (also flagged `UNKNOWN` in `OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17.md` §1.1), and exact error fields inside `show-task` `task-details[]`. | Determines whether Stage W-B revision-pinned install and Tier 1 fast gateway revert to `<PRE_CHANGE_SESSION_UID>` work reliably on MDS. |
| `U-CP-5` | Check Point | **Hit-counter continuity across `set access-rule ... new-position` (reorder) and `enabled false/true`.** Whether moving a rule by UID preserves or resets its stored gateway/management hit counter. | Affects post-move hit-counter validation (P2 hypothesis check) and P3 counter-sample reset markers. |
| `U-CP-6` | Check Point | **Deleted-rule restoration and UID identity.** Whether Check Point Management API rejects client-supplied `uid` on `add access-rule` (minting a new UID) and whether any API verb (`revert-to-revision` per domain/layer) exists short of full MDS domain restore. | Shapes Tier 1 rollback expectations and audit warnings for `DELETE_RULE` vs `DISABLE_RULE`. |
| `U-PAN-1` | Palo Alto | **Exact Panorama 12.1 `<commit><partial>` isolation guarantees** when `<admin><member><OVERWATCH_CHANGE_ADMIN></member></admin>` is combined with `<device-group><member><DG></member></device-group>`: what happens if another admin has uncommitted candidate edits in the *same* device group or in `Shared`, and which `<check><pending-changes/>` / `<show><config><list><changes/>` read proves clean scope beforehand. | Mandatory to guarantee Overwatch never commits or overwrites a human admin's candidate Panorama changes. |
| `U-PAN-2` | Palo Alto | **Exact Panorama 12.1 XML API syntax for admin-scoped candidate revert** (`<revert><config>...</config></revert>`) when a multi-step edit aborts before `commit partial`. | Required so a failed step 2 of 5 leaves zero orphaned candidate edits on Panorama. |
| `U-PAN-3` | Palo Alto | **Rule `@uuid` preservation and rule-name uniqueness on `DELETE_RULE` Tier 1 inverse (`action=set`) and `REORDER_RULE` (`action=move`).** Whether `action=move` preserves the rule's `@uuid` and per-firewall hit counters (remember `PolicyHitCounts` joins PAN hits by rule name, `POLICY_INSIGHTS_DESIGN_2026_11_24.md` F8), and whether recreating a deleted `<entry>` preserves or regenerates `@uuid`. | Affects hit-counter continuity, `policy_rule_history` (`V120`) continuity, and Tier 1 rollback fidelity. |
| `U-PAN-4` | Palo Alto | **`action=move` across Panorama ancestor/descendant device-group rules and `pre-rulebase` vs `post-rulebase`.** Confirming Panorama XML API refuses cross-DG/cross-phase `move` and how `where=before&dst=<NAME>` behaves at the top of a phase. | Confirms Stage B and command compiler match `PolicyReorder` scope boundaries. |
| `U-PAN-5` | Palo Alto | **Exact `<commit-all><shared-policy><validate-only/>...` XML element nesting and multi-serial HA `<devices>` behavior on Panorama 12.1** (also flagged `UNKNOWN` in `OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17.md` §1.2), plus whether `<include-template><no/></include-template>` is always accepted for security-rule-only pushes. | Required before freezing Stage W-B pre-push validation and HA pair push gates. |

---

## 4. Delivery plan: ordered lanes for Part R and prerequisite chain for Part W

### 4.1 Ordered lanes for Part R (each ships alone, zero device contact)

Every lane below stays inside **Overwatch Policy Manager** (`policy` + `report`), touches zero network-device commands or capability-gate files, and passes scoped Java/Vitest/TypeScript tests, `Ui2ArchitectureTest` (DIR-10), `aiview` masking tests, and governance/privacy gates before commit. *(Requires PO approval of this design's Part R contract before Lane R-4/R-6 migrations are reserved.)*

| Lane | Size | Scope (ships alone) | Touched areas | Migration? | Verification & Definition of Done |
|---:|:---:|---|---|---|---|
| **R-1** | `S` | **Shared `RuleVersion` (`ruleHash` + `objectsHash`) & `I8`/`I9` queue metadata:** Pure `RuleVersion` (`hashVersion = 1`) for `CP` and `PAN` (shared seam with `RULE_RECERTIFICATION_CONTRACT.md` §5.2 step 1); enrich `PolicyInsights` / `PolicyQueryService` with `I9` schedule sub-kind (`EXPIRED`, `EXPIRING_14D`, `SCHEDULE_UNKNOWN`) and `I8` *observed-disabled-since* timestamp/marker from `policy_rule_history` (`V120`) + `V208` actor attribution state. | `ui2/service` (`policy`), `PolicyPrivacy` | None | Per-field hash invariance/invalidation fixture tests; `I8` disabled-since & `I9` split tests; `AiviewInsightsOfflineTopologySweepTest` green. |
| **R-2** | `S–M` | **Six Action Queues & multi-select basket UI:** Add the 6 one-click Action Queue cards (`Expired`, `Disabled`, `Shadowed`, `Unused N days`, `Broad scope`, `Reorder & merge`), sub-filters, per-row checkboxes, *"Select all N matching in queue"* across pages, inline `[Delete \| Disable \| Reorder \| Keep]` controls, rule-key de-duplication, warn-do-not-refuse badges (PO 2026-11-18), and sticky Basket Bar (initially backed by an upgraded client store before R-4/R-5). | `ui2/frontend` (`PolicyInsightsTab`, `PolicyInsightDetail`, `policyInsightActions`) | None | Vitest queue selection, 3-click expired/disabled flows, de-duplication, `UNKNOWN` count visibility, `+N more`, and `tsc --noEmit` green. |
| **R-3** | `M` | **Interactive subset Reorder & Merge preview:** Add stateless `POST /api/v2/policy/policies/{id}/proposals/preview` (`POLICY_READ`, `PolicyBulkhead`) running `PolicyProposal` + `PolicyProposalMerges` over the operator's ticked `moveRuleIds` and `mergeSurvivingRuleIds` (+ `acrossSections`, `MAX_PREVIEW_SUBJECTS = 100` with `+N more not tried`); wire checkboxes and live stacked Before/After preview into the `Reorder & merge` queue. | `ui2/service` (`policy`, `PolicyRoutes` + route golden), `ui2/frontend` (`PolicyProposalPanel`, `policyProposalModel`) | None | Differential subset tests (unchecking move A updates move B's verdict), scale budget test, CLI parity, `aiview` sweep, Vitest green. |
| **R-4** | `M` | **Durable Proposed-Change Records & Approval Ledger (backend):** Create `policy_change_proposal`, `policy_change_proposal_item`, and append-only `policy_change_proposal_event` with immutability triggers; register `policy_proposal_write` and `policy_proposal_approve` in `ActionRegistry` and `PolicyRoutes`; implement `DRAFT -> SUBMITTED -> APPROVED / REJECTED / WITHDRAWN`, 1-click `security_admin` Propose & Approve, `proposal_digest` + `RULE_CHANGED_WHILE_REVIEWING` (`409`) check, `correlation_id` in `audit_log` (`product_module='policy'`), and `PolicyPrivacy` masking. | `ui2/persistence`, `ui2/service` (`policy`, `security`), `ui2/integration-tests` | **Yes (1)** — reserved via `reserve-migration.sh` after PO freeze | PostgreSQL integration tests (immutability triggers, `409` drift refusal, `root`/`aiview` `403`), `aiview` planted-identity sweep, `:architecture-tests:architectureTest`. |
| **R-5** | `M` | **Proposal approval & saved-proposals UI:** Connect the sticky Basket Bar and `Reorder & merge` queue to `R-4` endpoints (`Save Draft`, `Submit`, 1-click `Approve Proposal`, `Reject`, `Clone to draft`); mute `KEEP_WITH_REASON` items from the default *"Unreviewed"* filter while keeping a *"Kept with reason (M)"* pill; add `Saved proposals` drawer/list per package and one-time import/clear of legacy `localStorage` items. | `ui2/frontend` (`PolicyInsightsTab` + proposal components) | None | Vitest full basket-to-approval flow, `409` drift refresh prompt, masked `aiview` rendering, `NoRoleConditionalRenderingInFrontendTest` green. |
| **R-6** | `M` | **One-click Basket & Proposal Report (`POL-01` CSV & PDF via Reports):** Add `ReportTemplate.POL_01` (`PDF`, `CSV`, domain read `POLICY_READ`), `ReportParameters` (`proposal_id` or `policy_id` + `finding_queue`), `PolicyProposalReportBuilder`, `ReportDocumentMasker` coverage, and 1-click **`Report (PDF)`** / **`Report (CSV)`** buttons on every Insights queue and proposal card with deep link to `Reports › History`. | `ui2/service` (`report`, `policy`), `ui2/persistence` (if `report_run` template CHECK widens), `ui2/frontend` (`PolicyInsightsTab`, `ReportsScreen`), `ui2/cli` (`ReportsCli`) | **Yes (1)** if `report_run.template_id` DB CHECK lists enum literals; else None | `ReportMaskingBytesTest` (zero raw hostnames/IPs/reasons in MASKED PDF & CSV bytes), `CsvFormulaGuardParityReportTest`, `ReportsCliParityTest`, renderer goldens, Vitest green. |
| **R-7** | `S–M` | **Passive post-collection observation & Recertification bridge:** Compute `REMOVAL_OBSERVED`, `DISABLE_OBSERVED`, `REORDER_OBSERVED`, `MERGE_OBSERVED`, `KEPT_INVALIDATED`, and `STALE_SNAPSHOT` on completed policy collections (zero device contact); render observation badges on saved proposals and `POL-01`; expose Recertification badge/campaign hook seam for `RULE_RECERTIFICATION_CONTRACT.md`. | `ui2/service` (`policy`), `ui2/frontend` (`PolicyInsightsTab`) | None | Complete-vs-incomplete snapshot observation tests (incomplete snapshot never marks `REMOVAL_OBSERVED`), `KEPT_INVALIDATED` hash-change test, Vitest green. |

### 4.2 Prerequisite chain for Part W (strictly gated, future)

No step in Part W may jump ahead of its predecessor gate:

```mermaid
flowchart TD
    R["Part R Lanes R-1..R-7 Shipped in Policy Manager"] --> WG1["W-G1: Real-Env Validation of Part R Insights & Proposals (aiview + firewall team review)"]
    WG1 --> WG2["W-G2: Official Vendor Doc Research Closing Table 3.B UNKNOWNs (U-CP-1..6, U-PAN-1..5)"]
    MOD["Module Structure Freeze + Phase 2 Step 6 DB Roles (ui2_change) + Per-Pod Credential Scoping"] --> WG3["W-G3: Draft POLICY_CHANGE_EXECUTION_CONTRACT.md + Candidate Gate Dossiers"]
    WG2 --> WG3
    WG3 --> WG4["W-G4: External 3-Seat Decision Council Review (consult_argon.py / consult_fable_design.py)"]
    WG4 --> WG5["W-G5: PO Decision Record Ratified (Amends AGENTS.md & AI_DEVELOPMENT_PROTOCOL.md; Fixes M4 Roles)"]
    WG5 --> WG6["W-G6: PO Freezes POLICY_CHANGE_EXECUTION_CONTRACT.md + Signs Off W0 Read/Verify Literals"]
    WG6 --> WG7["W-G7: Phase W0 — Read-Only Stage B Pre-Checks & Validate-Only Dry-Run Measured on 1 Target"]
    WG7 --> WG8["W-G8: PO Signs Off W1 Write Literals -> Build ui2-change (ArchUnit Fence, Dual Kill Switch, Backup Pin)"]
    WG8 --> WG9["W-G9: Phase W1 — 1 Vendor, 1 Pilot Package Allowlisted -> REAL_ENV_VALIDATED (Disable, Reorder, Delete, Rollback)"]
    WG9 --> WG10["W-G10: Phase W2 — Second Vendor Single-Pilot Validation Before Any Wider Allowlist"]
```

| Gate | Owner / Movement | Required exit evidence before advancing |
|---|---|---|
| **`W-G1`** | `HUMAN_REAL_ENV` (PO / firewall team as `aiview`) | Real-environment validation of `P1`/`P2` insights and Part R proposals on one real Check Point package and one real Palo Alto device group against vendor consoles (`POLICY_INSIGHTS_DESIGN_2026_11_24.md` §9; MATCH/MISMATCH counts only). Advisor trust must be proven in read mode before wiring writes. |
| **`W-G2`** | `ARCHITECTURE` / `DOCS` | Official Check Point R82 and Palo Alto PAN-OS 12.1 documentation citations resolving `U-CP-1..6` and `U-PAN-1..5` (Table 3.B); any semantic vendor docs leave unanswered stays explicitly fail-closed or out of `W1` scope. |
| **`W-G3`** | `ARCHITECTURE` + Prerequisite track | (a) `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` frozen; (b) `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` frozen (`ui2_change` role) and `MODULE_POD_RUNTIME_CONTRACT.md` §1 amended with `change` (`NEVER_GENERAL`); (c) per-pod credential-store decryption scoping proven; (d) `POLICY_CHANGE_EXECUTION_CONTRACT.md` drafted. |
| **`W-G4`** | External CLI Council | Unaltered council outputs committed under `docs/design/` via `scripts/consult_argon.py` / `scripts/consult_fable_design.py`; all blocking findings resolved in the contract draft. |
| **`W-G5`** | Product Owner (`DECIDE`) | `PO_DECISION_RECORD_<DATE>_POLICY_RULE_CHANGES_AND_INSTALL.md` **RATIFIED**, amending `AGENTS.md` and `docs/AI_DEVELOPMENT_PROTOCOL.md` and naming non-`security_admin` role rules under M4. |
| **`W-G6`** | Product Owner (`CONTRACT`) | `POLICY_CHANGE_EXECUTION_CONTRACT.md` marked **FROZEN**; PO signs off `W0` `CLASS_0` Stage B pre-check and validate-only command literals. |
| **`W-G7`** | `IMPLEMENTATION` → `HUMAN_REAL_ENV` (`W0`) | `W0` read-only Stage B drift/lock checks and compiled command/inverse preview verified on 1 Check Point domain and 1 Panorama device group with `mutation_possible = false` always; exact response field shapes recorded as sanitized counts/booleans. |
| **`W-G8`** | Product Owner → `IMPLEMENTATION` (`W1` code) | PO literal-by-literal sign-off of `W1` `CLASS_3`/`CLASS_4` gate rows for **one** first vendor; `ui2-change` unit built with ArchUnit `CLASS_3`/`CLASS_4` fence, dual kill switch (`OFF` by default), per-target allowlist, Recovery backup pin, `OUTCOME_UNKNOWN` quarantine, and `modules/change/` hand-off UI. |
| **`W-G9`** | `HUMAN_REAL_ENV` (`W1` pilot) | One designated non-critical pilot package on the first vendor completes `DISABLE_RULE`, post-check, Tier 1 inverse re-enable, `REORDER_RULE`, `DELETE_RULE`, ledger & `operations_change` mail check, and follow-up policy collection (`OBSERVED_COMPLETE`), reaching `REAL_ENV_VALIDATED` with PO sign-off. |
| **`W-G10`** | Product Owner → `HUMAN_REAL_ENV` (`W2`) | Second vendor onboarded alone through its own literal sign-off and single-package `REAL_ENV_VALIDATED` pilot before widening the per-target allowlist. |

---

## 5. Open questions for Product Owner review (before freezing Part R)

1. **Q-R1 (Default unused threshold in the `Unused N days` queue):** Today `PolicyInsightsTab` defaults `days` to **90 days**, whereas `PO_DECISION_RECORD_2026_11_14_RULE_RECERTIFICATION_PRODUCT_ANSWERS.md` (Q4) fixed **180 days** for cleanup recertification. *Recommendation:* Default the `Unused` Action Queue selector to **180 days** with 1-click pills for `90 d / 180 d / 365 d / Custom`.
2. **Q-R2 (Proposal approval roles in Part R before `policy_engineer` exists):** Today `POLICY_READ` is held by `security_admin`, `onboarding_admin`, and `replay_viewer`. *Recommendation:* Grant `policy_proposal_write` to `security_admin` and `onboarding_admin` (plus `policy_engineer` once created in Module Structure Step 2), and grant `policy_proposal_approve` to `security_admin` (with 1-click *Propose & Approve* for `security_admin`).
3. **Q-R3 (`POL-01` report formats):** *Recommendation:* Ship **PDF and CSV** in Lane R-6 (matching `ZM-01` and `ADM-01`), omitting `XLSX` unless change-board workflows specifically ask for `.xlsx`.
4. **Q-R4 (First vendor for future Part W `W1` pilot):** When Part W prerequisites (`W-G1`–`W-G7`) are eventually met, should `W1` pilot **Check Point MDS** first (matching `PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md` Q1) or **Palo Alto Panorama** first? *(Does not block any Part R lane.)*
