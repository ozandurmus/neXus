# Overwatch UI Design Language v2 & Cross-Screen UX Synthesis (Morning PO Review)

**Status:** DRAFT - awaiting PO decisions D1-D8.

> [!IMPORTANT]
> **Status: DRAFT FOR PRODUCT OWNER REVIEW — Zero coding lanes or schema changes opened.**  
> All code/file references, geometry constants, and palette tokens below are synthesized directly from repository source files and the completed external consultations (`Fable 5.2` + `Carbon High`) dated 2026-12-02 and 2026-12-03. Strictly synthetic entities are used (`FW-TANGO-01`, `CLS-ROMEO-01`, `POLICY-ALPHA`, `DOM-BRAVO-01`, `192.0.2.x`).

---

## 1. Executive Summary

This package consolidates six pairs of external design consultations (`Fable 5.2` + `Carbon High`) into one coherent UI2 design grammar before any v2 shell or P2–P4 write lanes are frozen:

1. **Foundation & Shell (`UI_DESIGN_LANGUAGE_V2`)**: Standardizes Overwatch Light M3 tokens (`m3Theme.ts`, `tokens.ts`), adopts **Shell Option B** (56 px slim rail default below 1600 px + 48 px `TopAppBar` + 48 px `ScopeBar` + 24 px/32 px `ScreenRoot` padding), and evolves existing primitives (`DataTable`, `KpiRow`/`KpiCard`, `StatePanel`, `M3Button`, `M3Tabs`, `ScreenHeader`) in place alongside five new shared components (`ScopeBar`, `FilterToolbar`, `DetailDrawer`, `SelectField`, `Skeleton`/`Loadable`) and `format.ts`.
2. **Policy Screen (`Policy UX & Top-Nav Redesign`)**: Moves the 270 px static left tree into a top `ScopeBar` + popover picker (`policy_id` persisted in URL), scoping `Policy -> Changes` to the selected policy (`POLICY-ALPHA`), removing improper red from `Deny` rules and green from `Low` permissiveness, and hatching unevidenced Insights segments.
3. **Changes & Diff UX (`Changes Actor & Diff UX`)**: Splits **Editor** (rule author) from **Activator** (commit/push/install actor — header only), separates `Observed at collection` from proven vendor `Changed` timestamps, exposes stored `UNKNOWN` / `AMBIGUOUS` / `UNSUPPORTED` provenance states, and unifies raw before/after JSON chips into one shared `RuleDiff` component across Timeline, Revisions, and Policy Changes.
4. **Compliance Simplified (`Compliance UX Simplification`)**: Replaces stacked vertical tables with a 3-mode segmented workspace (`Controls | Firewalls | Evidence gaps`), fixes silent re-evaluation and denominator inconsistencies, exposes failed/unassessed firewalls explicitly outside totals, and adds bounded Java DTOs (`GET /api/v2/compliance/devices`, `newest_evaluated_at` / `oldest_evaluated_at`, `data_gap_breakdown`) so `By Firewall` never confuses 100%-passing with 100%-unevidenced devices.
5. **Operations -> Policy Installation P2–P4**: Separates low-risk **P2 Verify-Only** (`MEASURE_FIRST`: Check Point first, Palo Alto second, FortiManager `MEASURE_FIRST` / Wave 2, ASA/Direct FortiOS `NOT_APPLICABLE`) from **P3 Manual Install** and **P4 Scheduled Auto-Install (`CLASS_4_POLICY_DEPLOYMENT`)**, introduces hierarchical rollup (Package/DG -> Operational Unit `CLS-ROMEO-01` -> Members `FW-TANGO-01` / `FW-TANGO-02`), scoped switches with mandatory `owner + reason + expires_at`, and L1/L2/L3 failure correlation + `policy_install` mail alerts.

An interactive **Overwatch Light-M3 HTML Visual Preview** matching this specification is available at [overwatch_ui_v2_m3_preview.html](file:///Users/OzanDur/.gemini/antigravity/brain/2d24f1a9-27be-4a19-a1dc-70018b606e6b/overwatch_ui_v2_m3_preview.html).

---

## 2. Authoritative Light-M3 Token Baseline (`m3Theme.ts` & `tokens.ts`)

All preview mockups and production components use Overwatch's authoritative `LIGHT` palette (`ui2/frontend/src/theme/m3Theme.ts`):

| Role | Token | Hex | Product Usage Rule |
|---|---|---|---|
| Canvas / Ground | `surface` | `#f5f6f8` | App canvas background |
| Container Lowest | `scLowest` | `#ffffff` | Cards, DataTables, Popovers, Drawers |
| Container Low / Std | `scLow` / `sc` | `#fafbfc` / `#f1f3f6` | Table headers, secondary bands, nested chips |
| Container High / Highest | `scHigh` / `scHighest` | `#e3e7ec` / `#cfd5dd` | Dividers (`surfaceDim`), hover fills, scrollbar tracks |
| Primary Brand / Action | `primary` / `onPrimary` | `#3457d5` / `#ffffff` | Primary CTA, active nav/tab indicator |
| Primary Container | `primaryContainer` / `onPrimaryContainer` | `#eaeefb` / `#1e2f7a` | Active nav pill, selected scope chip |
| Text Primary / Secondary | `onSurface` / `onSurfaceVar` | `#171b22` / `#5f6978` | Ink hierarchy (`outline`: `#9aa3b0`) |
| Verified Good (`good`) | `success` / `successContainer` / `goodInk` | `#0ca30c` / `#e3f5e3` / `#087a08` | **Only** positively corroborated runtime/pass states (never scores or counts) |
| Attention / Warn (`warn`) | `warning` / `warningContainer` / `warningInk` | `#fab219` / `#fdf1d6` / `#8a5a00` | Config drift, ambiguous candidates, `MEDIUM` severity, approaching expiry |
| Fault / Critical (`bad`) | `error` / `errorContainer` / `criticalInk` | `#d03b3b` / `#fbe7e7` / `#cc3636` | Real faults, failed evaluations, `CRITICAL`/`HIGH` findings (never `Deny` rules!) |
| Unknown / Unevidenced | `sc` + diagonal hatch | `#f1f3f6` + stripes | `UNKNOWN`, `NOT_PROVABLE`, `DATA_UNAVAILABLE` post-load only (never skeleton shimmer!) |
| Vendor Accents | `cp` / `vsx` / `pan` | `#c2338a` / `#4a3aa7` / `#d9731a` | Compact square markers only; Cisco ASA & FortiGate swatch alignment requires PO sign-off (C5 below) |
| Brand Strip | `brandInk` / `brandTeal` / `brandBlue` | `#0c1a2b` / `#0a7f96` / `#1f5fe0` | `48 px` `BRAND_BAND_PX` header anchor |

**Typography & Geometry (`tokens.ts` & Shell Constants):**
- `TYPE`: `pageTitle` (`22/28`), `section` (`16/22`), `body` (`14/20`), `label` (`12/16`), `mono` (`13/18`).
- `SPACE` / `RADIUS`: `4..32 px` grid; `pill: 8 px`, `card: 10 px`, `button: 20 px`.
- **Shell Geometry**: `EXPANDED_BY_DEFAULT_PX = 1600`, `FOLDED_PX = 56`, `TopAppBar = 48 px`, `BRAND_BAND_PX = 48 px`, `ScopeBar = 48 px`, `ScreenRoot` padding `24 px` (`< 1600 px`) / `32 px` (`>= 1600 px`), minimum design canvas floor `1176 px` at `1280 px` viewport, first list row at `<= 360 px` from viewport top.
- **Formatting (`format.ts`)**: Thousands commas (`49,902`), 1-decimal percentages (`41.2%`) with explicit denominator in tooltip/ARIA, middle dot joiner (` · `), `GMT+3` timezone, missing values rendered explicitly as `UNKNOWN` (never blank or `0`).

---

## 3. Shared Component Architecture (`UI_DESIGN_LANGUAGE.md` v2)

### Evolved Existing Primitives
- **`DataTable`**: Adds responsive `fitColumns` priorities (`1` always shown / sticky `identity`, `2` hidden first below compact width, `3` overflowed into detail drawer), `PaginationFooter`, and `SelectField`.
- **`KpiRow` / `KpiCard`**: Uses `repeat(N, minmax(0, 1fr))` (`<= 4` standard cards or `<= 6` compact tiles); supports `info` tooltip and explicit `breakdown` denominators; click-to-filter support.
- **`StatePanel`**: Strictly distinguishes `loading` (via `Skeleton`/`Loadable` with `150 ms` delay and `300 ms` min duration — **never hatched**), `empty` (with recovery CTA), `no_match` (with filter-reset CTA), `error` (mandatory `onRetry`), and post-load `UNKNOWN` (diagonal hatch + closed reason wording).

### New Primitives
- **`ScopeBar`**: Unified `48 px` strip (`left` scope selector + badge, `middle` collection/snapshot/evaluation metadata, `right` scoped actions + toggle).
- **`FilterToolbar`**: Single-row sticky toolbar (`<= 5` immediate-apply chips/dropdowns + `More filters ▾` overflow + active removable chips underneath + Enter/`250 ms` debounced search). Removes manual `Apply` buttons.
- **`DetailDrawer`**: Standardized right drawer widths (`480 px` summary / `720 px` triage & evidence / `960 px` full diff & run timelines).
- **`SelectField`**: Accessible M3 select replacing raw browser `<select>` quirks.
- **`Skeleton` / `Loadable`**: Delayed fade-in placeholders preventing flash-of-loading without ever mimicing hatched `UNKNOWN` states.

---

## 4. Screen-by-Screen Alignment Summary

| Screen | Core Structural Change | Key Honesty / Safety Invariant Enforced |
|---|---|---|
| **Policy** ([POLICY_UX_TOPNAV_REDESIGN_FABLE_2026_12_02.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/POLICY_UX_TOPNAV_REDESIGN_FABLE_2026_12_02.md)) | 270 px tree -> `ScopeBar` + popover picker; `?policy_id=` URL persistence; Policy -> Changes scoped to selected policy; merged 1-row rule toolbar. | `Deny` is neutral (not red); `Low` permissiveness is neutral (not green); Insights `not decidable` is hatched (never red/0). |
| **Changes** ([CHANGES_ACTOR_AND_DIFF_UX_FABLE_2026_12_02.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/CHANGES_ACTOR_AND_DIFF_UX_FABLE_2026_12_02.md)) | Shared `RuleDiff` across all 3 views (`Technical IDs` toggle, `Show n unchanged`, `reidentified` badge never hidden); client/server batch folding; 1 attribution summary line. | `Editor` != `Activator` (header only); `Observed` time never impersonates vendor `Changed` time; `UNKNOWN` vs `AMBIGUOUS` vs `UNSUPPORTED` kept distinct. |
| **Compliance** ([COMPLIANCE_UX_SIMPLIFICATION_FABLE_2026_12_02.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/COMPLIANCE_UX_SIMPLIFICATION_FABLE_2026_12_02.md)) | Chrome above first row reduced from `~1050 px` to `~270 px`; `Controls \| Firewalls \| Evidence gaps` segmented view; NIST chip strip + requirement grouping toggle; additive Java `J1`/`J2` slices. | `Re-check` triggers real evaluation when stale; failed & unassessed firewalls counted visibly **outside** totals; exported CSV neutralizes spreadsheet formulas (`=`, `+`, `-`, `@`). |
| **Operations -> Policy Installation** ([OPERATIONS_POLICY_INSTALL_P2_P4_FABLE_2026_12_02.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/OPERATIONS_POLICY_INSTALL_P2_P4_FABLE_2026_12_02.md)) | Stage 1 (P2 Verify) cleanly decoupled from Stage 2 (`CLASS_4` P3/P4); Package/DG -> Unit (`CLS-ROMEO-01`) -> Member (`FW-TANGO-01`/`02`) rollup; Verify on CP package vs PA unit; top-right `Verify / Install / Lock` pill + `Stop all installs` kill switch. | P2 `MEASURE_FIRST` before freezing literals; `OUTCOME_UNKNOWN` opens fail-closed unit hold; `aiview` strictly read-only masked (no verify/install/approve/switch controls rendered). |

---

## 5. Reported Contradictions (`AGENTS.md` Authority Rule — Not Reconciled Silently)

Per `AGENTS.md`, disagreements between authorities or external reviewers are reported explicitly here for Product Owner resolution:

1. **`TopAppBar` `48 px` (`Sign out` placement — UI v2 Fable vs Carbon)**: Fable shrinks `TopAppBar` to `48 px` and moves `Sign out` strictly inside `AccountMenu` to protect `1280 px` width; Carbon favors keeping a compact `Sign out` control visible or explicitly testing overflow before moving it.
2. **ASA & FortiGate Vendor Swatches (`UI_DESIGN_LANGUAGE_V2` Fable vs Carbon)**: `tokens.ts` currently defines `cp`, `vsx`, `pan` only; Fable leaves ASA/FortiGate mapped to neutral `outline` unless extended, whereas Carbon recommends explicit vendor color swatches (`asa`, `ftnt`) for multi-vendor scannability.
3. **`HIGH` Severity Badge Mapping (Compliance C5 / UI v2)**: Existing `ComplianceScreen.tsx:847` draws `HIGH` using `attn`/amber, while Policy uses `bad` (red); `Fable` & `Carbon` propose unifying to **`CRITICAL` = filled `bad` (`#d03b3b`)**, **`HIGH` = outlined `bad` (`#d03b3b`)**, **`MEDIUM` = `warn` (`#fab219`)**, **`LOW` = neutral**.
4. **UI v1 Design Document Status (`UI_DESIGN_LANGUAGE.md` amendment vs supersession)**: Fable proposes amending existing `UI_DESIGN_LANGUAGE.md` to preserve continuity; Carbon recommends tagging `UI_DESIGN_LANGUAGE.md` v1 cleanly and publishing v2 as its own numbered baseline.
5. **Render Harness Gate Location (`AGENTS.md` vs repo state)**: `AGENTS.md` names `tests/test_html_render_harness.py`, which sits in archived `history/tests/` on `ui2`; live frontend/delivery gates today are `Vitest`, `Playwright` (`screens.spec.ts` / overflow checks), Java architecture/source fence tests, and `repository_privacy_check.py`.
6. **Navigation Freeze Threshold (`NAVIGATION_REDESIGN_2026_11_12.md` C3)**: Frozen contract sets `EXPANDED_BY_DEFAULT_PX = 1280` (`248 px` expanded at `1440 px`); changing default folded threshold to `< 1600 px` (UI v2 / Policy Option B) requires an explicit amendment to `NAVIGATION_REDESIGN_2026_11_12.md`.
7. **Compliance Gap Cause Visibility (`ComplianceScreen.test.tsx:74` vs Redesign C2)**: Existing pinned test requires `"Evidence not collected"` without internal causes, conflicting with the redesign requirement to expose structured operator gap causes (`No command approval`, `Collector scope`, etc.).
8. **P1 Policy Install Fortinet Status (Frozen P1 §3.4 vs `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md` §5)**: P1 service classifies enrolled FortiGates as direct/automatic (`NOT_APPLICABLE`), whereas the 2026-11-18 static-route PO record logs FortiGate as `FortiManager-managed`. Requires a single read-only FMG `dvmdb` fact check (`Q2` / `Q11`).
9. **Check Point Per-VS `cpstat` Form (Frozen P1 §1.2 vs `V254` `cp_policy_install_cpstat_vsid`)**: P1 contract prohibits `bash -lc`, while `V254` signed off `bash -lc 'vsenv <VSID> && cpstat -f policy fw'` solely for failover runs.
10. **Panorama Config-Log Field Path (`PanRuleRef.java` vs DRAFT §4.3 — Changes G2/G3)**: DRAFT says rule-field paths resolve to the parent rule, whereas code + `PanRuleRefTest` reject paths deeper than rule entry (waiting on `G1701`/telemetry measurement before widening).
11. **Diff Colors (`+ green` / `- red`) Inside Token Discipline (Policy D3 vs Changes)**: Red/green are reserved for faults and corroborated health elsewhere; keeping `+ green` / `- red` strictly scoped inside `RuleDiff` requires explicit token exception approval.
12. **P3/P4 Constitutional Boundary (`CLASS_4_POLICY_DEPLOYMENT` in `GateRow.java:88` & `2026-11-18` Static Route Record)**: `GateRow.violatesWriteMarkerDenylist()` blocks all `SIGNED_OFF` Class-4 rows unconditionally, and prior amendments exclude Class 4 and all scheduled writes. P3/P4 require explicit constitutional amendments after P2 measurements.

---

## 6. Product Owner Morning Sign-Off Checklist

> [!NOTE]
> Approving **Batch A (UI Design Language v2 + Safe P1/Frontend UX)** does not authorize any firewall write commands. **Batch B (P2 Verification Measurements)** covers bounded read-only measurements only. **Batch C (P3–P4 Class 4)** stays parked until Batch B measurements are recorded.

### Batch A — UI Design Language v2 & UX Harmonization (`D1`–`D8` + Sibling Screen Decisions)
- [ ] **UI-D1 (Shell Rail Default)**: Amend `NAVIGATION_REDESIGN_2026_11_12.md` to fold left rail (`56 px`) by default below `1600 px` (`EXPANDED_BY_DEFAULT_PX = 1600`, user toggle in `localStorage` still wins), with `48 px` `TopAppBar`.
- [ ] **UI-D2 (`Sign out` Control)**: Place `Sign out` exclusively inside `AccountMenu` on the `48 px` bar (or keep compact icon+text)?
- [ ] **UI-D3 (Unified Severity Palette)**: Standardize `CRITICAL` = filled `bad`, `HIGH` = outlined `bad`, `MEDIUM` = `warn`, `LOW` = neutral across Policy, Changes, Compliance, and Operations.
- [ ] **UI-D4 (Scoped Diff Colors)**: Permit green `+ added` / red `− removed` strictly inside `RuleDiff` only; prohibit semantic red on Policy `Deny` rules and green on `Low` permissiveness scores.
- [ ] **UI-D5 (Vendor Swatches & Format Tokens)**: Add explicit swatches for Cisco ASA and FortiGate alongside `cp`/`vsx`/`pan` (`Carbon`), or keep neutral `outline`?
- [ ] **UI-D6 (Changes Batch Fold & Policy Scope)**: Default `Policy -> Changes` to `This policy | All policies` scoped to the selected policy; approve client-side batch grouping first, then server-side fold with observation-time basis label.
- [ ] **UI-D7 (Compliance Honesty & Gap Reasons)**: Approve `3` views (`Controls | Firewalls | Evidence gaps`), showing failed/unassessed firewalls visibly outside totals, removing the duplicate `assured` % from UI cards, and exposing structured closed-enum gap causes (amending `ComplianceScreen.test.tsx:74`).
- [ ] **UI-D8 (Doc Versioning & Pre-Coding Gate)**: Freeze decisions as **UI Design Language v2** (ratified baseline doc in `docs/design/`) before dispatching shell/primitive implementation lanes (`S0`–`S9`).

### Batch B — Operations -> Policy Installation P2 Verify (`MEASURE_FIRST`)
- [ ] **PI-Q1 / PI-Q2 (Stage Split & Vendor Wave 1)**: Approve **Two-Stage / Per-Vendor Freeze** — `P2 Verify` (`Check Point` after M1 measurement, then `Palo Alto` after M2 + lock-read M3); keep Cisco ASA & Direct FortiOS `NOT_APPLICABLE`; run a 1-pass read-only FMG `dvmdb` check before designing FortiManager Wave 2.
- [ ] **PI-Q3 (Verify Actors)**: Permit `security_admin` and `operation_admin` to trigger P2 Verify; keep `aiview` strictly read-only masked (zero trigger/mutate buttons).
- [ ] **PI-Q4 (Panorama Validation Business Hours)**: If M2 proves `validate-only` triggers a firewall-side validation job, allow verify with business-hours confirmation (vs blocking during business hours).

### Batch C — Parked for Post-P2 Measurement (`P3–P4 CLASS_4` Preview Decisions)
- [ ] **PI-Q5 (Approval Model)**: Choose strict **Four-Eyes (`requester != approver`)** for all P3 Manual + P4 Scheduled pins vs Failover-style `ADMIN_SINGLE` for `security_admin` on P3.
- [ ] **PI-Q6 (Revision Pinning & Scope Fixed Flags)**: Pin `P4` nightly window (`21:00–22:30 GMT+3`) to human-approved revision hash (`ABORTED_UNAPPROVED_REVISION_PRESENT` on drift), with `threat-prevention: false` and `<include-template>no</include-template>` fixed.
- [ ] **PI-Q7 (Switches & Expiry)**: Require `owner + reason + expires_at` on all **ON** switches (`24 h` pilot / `7 d` post-pilot / max `30–90 d`); turning **OFF** stays 1 click + reason (never blocked by business-hours wait) and auto-disables schedule after `1` install failure.
