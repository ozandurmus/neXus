<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 139 of 409 lines recovered. -->
<!-- Fable consultation 2026-12-02T20:49:19Z, model claude-fable-5-2; unaltered output -->

# Compliance Screen UX Simplification and Harmonization: Design Report (Fable)

**Status:** DRAFT. Design consultation output; not implementation authority until the Product Owner ratifies it.
**Date:** 2026-12-02
**Role:** REVIEWER (external design consultation, read-only; no files changed, nothing run or rendered).
**Answers:** `docs/design/COMPLIANCE_UX_SIMPLIFICATION_BRIEF_2026_12_02.md`
**Siblings read:** `POLICY_UX_TOPNAV_REDESIGN_FABLE_2026_12_02.md`, `CHANGES_ACTOR_AND_DIFF_UX_FABLE_2026_12_02.md`
**Privacy:** every name below is synthetic (`FW-TANGO-04`, `FW-JULIET-06`, `192.0.2.x`). Counts in mock-ups are illustrative unless they come from the brief.

---

## 0. Verdict

- **The layout problem is real and frontend-only to fix.** About 1,050 px of chrome sits above the first control row (estimate from `sx` values), so on a 900 px viewport no control is visible. The redesign brings that to about 270 px and shows roughly 12 rows.
- **One screen, three views.** A segmented control `Controls | Firewalls | Evidence gaps` replaces the stacked tables. Control families stop being a table and become a grouping of the control table.
- **Five honesty defects sit under the layout.** They are listed in section 1.2. Two are visible today: the `Re-check` button does not re-evaluate anything, and the `Not yet checked` filter does not lead to the 344 data gaps.
- **`By Firewall` and actionable gaps need two small Java slices.** The existing reads cannot answer either without a 118-call fan-out that decrypts each device's configuration.
- **Controls, header and drawer need no backend.** They ship first.

Seven decisions need the Product Owner before coding; they are in section 8.

---

## 1. Findings and contradictions

### 1.1 Contradictions to report (not silently reconciled)

| # | Finding | Consequence |
|---|---|---|
| C1 | The brief places `Export Audit Report` in `complianceReport.ts`. It is an inline function in `ComplianceScreen.tsx:377-402`. `complianceReport.ts` holds only the per-device remediation report. | Slice C3 moves the audit export into `complianceReport.ts`, where it becomes testable. |
| C2 | Deliverable 4 asks the screen to show why evidence is missing. `tests/ComplianceScreen.test.tsx:74` pins the opposite: "names a data gap 'Evidence not collected', never an internal cause". | An earlier review decision and this brief disagree. Decision D4. |
| C3 | Deliverable 1 asks for `Re-check` with a last-check timestamp. The service returns no evaluation time (the headline says "re-check time not recorded"), and the button does not re-check (F1). | The timestamp needs slice J1. The label needs decision D1. |
| C4 | The brief offers "collector failing" as a gap reason. No evaluator ever emits `COLLECTION_FAILED`, `STALE_EVIDENCE` or `PARSER_INCONCLUSIVE`; those `ReasonCode` values are unused. | The screen must not show a reason the evidence does not carry. Section 6 uses only reasons the code can prove. |
| C5 | `HIGH` severity is drawn in the `attn` tone here (`ComplianceScreen.tsx:847`). `tokens.ts` reserves `attn` for "difference observed" on the Configuration plane, and the Policy report draws `HIGH` as `bad`. | One severity scale is needed across the three screens. Decision D6. |

### 1.2 Honesty defects in today's code

| # | Defect | Evidence |
|---|---|---|
| F1 | **`Re-check` re-reads; it does not re-evaluate.** `POST /compliance/evaluate` without a device id returns `getOverview()`, which answers from the stored evaluations. Evaluation is a pure function of the stored configuration and the rule set, and a background pass already runs it every minute. | `ComplianceController.java:62-68`; `ComplianceService.java:383-406` |
| F2 | **A failed evaluation disappears from every total.** The fallback result has no items and no `error` key. The device counts in `evaluated_firewalls` and contributes zero checks: not a pass, not a fail, not a gap. | `ComplianceService.java:790-802`, `:180-185` |
| F3 | **`Not yet checked · N` counts controls; `Data gaps 344` counts checks.** A control with 35 pass, 22 fail and 2 without evidence has status `FAIL`, so its 2 gaps are behind no filter. | `ComplianceService.java:564-565`; `ComplianceScreen.tsx:325` |
| F4 | **The Data Gaps card states one cause for all gaps.** Its note says the command "is not in the collection scope yet". The evaluators produce three causes (section 6). | `ComplianceScreen.tsx:488` |
| F5 | **A firewall never read is in no figure.** The target list holds only devices with a configuration run. "118 of 122" cannot show a firewall that was never collected. I did not verify what the 4 unassessed devices are; the filter admits any non-manager device with a run, of any vendor. | `ComplianceService.java:112-115`, `:448-453` |
| F6 | **A display name is used as a join key.** The "critical · N firewalls" badge counts distinct names in `affected_devices`. A device with no recorded name is dropped, and two devices sharing a name count once. | `ComplianceScreen.tsx:410-411`; `ComplianceService.java:549` |
| F7 | **Three percentages with two denominators.** The row shows `59.3% assured` (pass over all checks) while the header shows the evidenced pass share (pass over pass + fail). | `ComplianceService.java:563` |
| F8 | **One state, five names and three colours.** "Unavailable", "Not yet checked", "Evidence not collected", "no evidence" and "Data gaps" all mean the same thing. It is solid grey in bars, amber on the active filter chip and in the drawer, and grey on the row. It is never hatched. | `ComplianceScreen.tsx:516`, `:720`, `:895`, `:989` |
| F9 | **The audit export does not neutralise spreadsheet formulas.** Its `esc` only quotes. The remediation export's `csv` helper does neutralise them. Its "as of" line is the export clock, not the evaluation time. | `ComplianceScreen.tsx:378-382`; `complianceReport.ts:5-10` |
| F10 | **Smaller items.** A `LOW` control gets amber in the drawer (`:968-979` has no `LOW` case). A failed re-check only writes to the console. Framework, severity, vendor and outcome filters are read from the address once and never written back. | `ComplianceScreen.tsx:289`, `:163-166` |

### 1.3 What the reads provide today

| Need | Available now | Gap |
|---|---|---|
| Fleet and per-framework pass, fail, no-evidence | `GET /compliance/overview` | No evaluation time; no failed-evaluation count. |
| Per-control counts, vendors, frameworks, family | `GET /compliance/controls` | Failing devices as names only; one `missing_reason` per control (the first message found). |
| Per-device rows for one control | `GET /api/v2/compliance/controls/{id}` | No reason code, no read time. |
| One device's checks | `GET /devices/{id}/compliance` | Carries `reasonCode` and `requiredGateEntry`, but reads and decrypts the stored configuration on every call (`evaluateDevice(deviceId)` passes no hash). It must not be fanned out over the fleet. |
| Per-device roll-up for the fleet | `criticalsByDevice()` exists in the service for the estate map | No route exposes all outcomes per device. |

`EstateComplianceScreen` uses the same four reads. Every backend change below is additive, and the Estate screen is not touched.

---

> **[Recovery gap: lines 66-194 of the original were not recovered.]**

| `VENDOR_STAMPED`, `MATCHED` | Name, with a small source icon; tooltip gives the source ("rule last-modifier" / "Panorama config log"). |
| `MATCHED_OUTCOME_PENDING` | Name plus an amber "commit outcome pending" tag. |
| `AMBIGUOUS` | "2 candidates", with the existing "Show candidates" action. |
| `PENDING` | Neutral "Resolving", tooltip with the reason. |
| `UNKNOWN` | Hatched unknown pill, with the reason as a tooltip and as a visible caption when the row is expanded. |
| `UNSUPPORTED` | Neutral "No actor source", distinct from UNKNOWN. |

UNKNOWN keeps the hatched unknown tone everywhere. It must never look neutral or OK.

**Time:** two labelled slots. "Changed" appears only with a proven vendor time and states its basis; "Observed" is the collection time. When only the observation exists, the primary slot reads "Observed 18:02" and no change time is shown.

**Coverage strip:** keep the pills, but reword the count as `79 events` with the state as the word. `Read: 79` reads like an attribution count. Add one attribution line for the page: named, ambiguous and unknown, grouped by reason. That line answers the PO's question directly on the screen.

**Grouping mechanics.** Step 1 is client-side: group adjacent feed events sharing `batch.key`. The header then says "N on this page" when the batch may continue on the next page. Step 2 is a server-side fold, like the existing job fold (`ChangeFeedService.folded`), with children loaded on expand through the policy-changes route. Step 2 changes the ordering time for Check Point batches from vendor time to observation time, so it needs a PO decision (Q7).

### B3. One mental model across the three views

| View | Role | Scope |
|---|---|---|
| Changes → Timeline | Events: batches, commits, installs, jobs, device events. | Estate, filtered. |
| Changes → Policy rule revisions | Per-rule diffs. | Estate, filtered. |
| Policy → Changes | The same component as rule revisions. | Pre-scoped to the selected policy. |

`PolicyChangesTab` already serves the last two. Give it an explicit `scope` prop and a segmented control, "This policy | All policies", defaulting to the selection from the sibling brief's top scope bar. The KPI counts then follow that scope, which fixes the estate-wide counter complaint in that brief. Both views share the batch header, row, actor badge, scope chip and `RuleDiff`. Filters collapse to one row (range presets, scope, actor state, change type, search) with the rest behind "More filters".

---

## Part C — Slices, verification, decisions

### C1. Slices

| # | Slice | Layer | Risk | Tier |
|---|---|---|---|---|
| S1 | Surface stored state and reason: `enrich`/`project` emit the `actor` object, including UNKNOWN reason and `UNSUPPORTED` by vendor; the UI badge reads it. No migration; `changedBy` string unchanged. | service + frontend | Low | Sonnet |
| S2 | `RuleDiff`: delta chips, matrix, unchanged fold, Technical IDs toggle, reidentified chip; replace the JSON chips in `PolicyChangesTab`. | frontend | Low | Sonnet |
| S3 | Timeline batch header, scope chip, time slots, coverage wording; client-side grouping. | frontend + small feed fields | Low–medium | Sonnet |
| S4 | Migration: link-table enum, `outcome`, time and source columns; `policy_actor_coverage`; pending-string migration; masking allowlists. | schema + worker + privacy | **High** | **Opus** for contract and migration; Sonnet for wiring |
| S5 | Check Point window guard and `REMOVED_RULE_NO_VENDOR_STAMP`. | service or resolver | Medium | Sonnet, after A3 is confirmed |
| S6 | Panorama: read telemetry, then rule-field path reference, then widen sources. | worker | Medium; vendor semantics | **Opus** for the contract amendment; Sonnet for code |
| S7 | Server-side batch fold in the feed; actor-state filter; CSV columns. | service + frontend | Medium (paging) | Sonnet |
| S8 | FortiGate / ASA attribution source. | intake or collector | High; new contract | Opus design only, after the fact check |
| T | Fixture and unit tests per slice (below). | tests | — | Haiku |

S1–S3 need no PO decision beyond accepting this design, and they change nothing about what is collected.

### C2. Verification

- **No-fabrication tests (backend):** one case per state and reason, including:
  - a row with no link and reader off;
  - a deferred row older than 14 days;
  - a removed Check Point rule;
  - a stale vendor stamp;
  - two administrators with the same name text;
  - a header aggregate that must not name anyone when rows disagree.

  Extend `PolicyChangesServiceTest`, `ChangeFeedServiceTest`, `PolicyChangeActorResolverTest` and `PanRuleRefTest`.
- **Frontend:** `changeDiffModel` and `RuleDiff` fixtures for each field kind, "show unchanged", IDs absent from the DOM until toggled, and reidentified never hidden. Update `ChangeFeedPanel.test.tsx` and `PolicyChangesTab.test.tsx`, and the roughly ten tests that assert the UNKNOWN literal, which keep passing only if `changedBy` is untouched. Add an accessibility check that every state has a non-colour cue.
- **Privacy:** aiview sweep and leak-audit reference for every new field. Fixtures use masked pseudonyms and `192.0.2.x` only.
- **Schema (S4):** `PolicyChangeActorLinkSchemaTest`, plus the standing migration dry run inside `BEGIN … ROLLBACK`.
- **Real environment (separate gate):** counts only, under aiview — rows by state and reason before and after each slice; for S6 the path-kind and commit-shape counts. S1–S3 are `AUTOMATED_VALIDATED` at most until the PO signs off the screens in aiview.

### C3. Decisions needed from the PO before coding

| # | Question | Recommendation |
|---|---|---|
| Q1 | Start S1–S3 now, ahead of any attribution widening? | Yes. |
| Q2 | Widen the Panorama config-log reader beyond the one trial source? | Only after the telemetry shows that paths resolve to rules; widening before that adds reads but no names. |
| Q3 | May a rule-field path count as naming its rule (G2/G3)? The design text and the code disagree. | Yes if telemetry shows `RULE_FIELD_PATH` entries; record it as an amendment to the 2026-11-12 decision record. |
| Q4 | Show the activator's name (commit/push admin) on batch headers? That stores a name for commit entries, which D2 forbids today. | Yes, header only, masked like other actors. |
| Q5 | Check Point removed-rule attribution through show-changes: enable the trial domain and allow the session admin name to be stored? | Measure the shape first on one domain. |
| Q6 | ASA: is a line-level configuration diff wanted? It requires retaining configuration lines under a new contract. | No; use the parsed-rule diff and keyword counts. |
| Q7 | Server-side batch fold: accept that a folded Check Point batch is ordered by observation time? | Yes, with the basis labelled. |
| Q8 | FortiGate / ASA: show "No actor source" now, and take up an attribution source only after the fact check? | Yes. |
| Q9 | Raise the 14-day resolve limit, or keep it and show `EVIDENCE_AGED_OUT`? | Keep 14 days; show the reason. |

> **[Recovery gap: lines 269-409 of the original were not recovered.]**

