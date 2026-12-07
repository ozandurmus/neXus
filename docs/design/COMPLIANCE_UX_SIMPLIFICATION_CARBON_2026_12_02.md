<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 65 of 372 lines recovered. -->
<!-- Fable consultation 2026-12-02T20:43:11Z, model claude-fable-5-2; unaltered output -->

# Overwatch Policy Screen UX and Navigation Redesign: Design Report (Fable)

**Status:** DRAFT. Design consultation output; not implementation authority until the Product Owner ratifies it.
**Date:** 2026-12-02
**Role:** REVIEWER (external design consultation, read-only; no files changed, nothing run or rendered).
**Answers:** `docs/design/POLICY_UX_TOPNAV_REDESIGN_BRIEF_2026_12_02.md`
**Privacy:** every name below is synthetic (`FW-TANGO-04`, `MNG-ALPHA-01`, `POLICY-ALPHA`, `192.0.2.x`).

---

## 0. Verdict

- **Shell: Option B wins.** Keep the left rail, folded to its existing 56 px rendering by default on laptop widths, and move the `Sources` tree into a top scope bar with a popover picker.
- **The 270 px tree is the real cost, not the navigation.** Removing it gives the rule table +63 % width at 1440 px; Option A adds only 56 px more and costs a second header row on every screen.
- **The Changes tab defect is confirmed in code.** `PolicyChangesTab` is never told which policy is selected, so it always reads the whole estate. This is the cheapest fix and ships first.
- **Three colour uses blur the evidence states.** Each is small to fix; see section 4.

Five decisions need the Product Owner before coding; they are listed in section 6.

---

## 1. Findings and contradictions

### 1.1 Contradictions to report (not silently reconciled)

| # | Finding | Consequence |
|---|---|---|
| C1 | `ui2/frontend/src/shell/AppShell.tsx` does not exist. The shell is `App.tsx` (lines 280–306) + `shell/NavigationRail.tsx` + `shell/TopAppBar.tsx`. | Slices below name the real files. |
| C2 | `PolicyObjectsTab.tsx` does not exist. Objects is `PolicyDomainTabs.tsx` (`PolicyDomainTab tab="Objects"`) plus `PolicyObjectSearch.tsx`. | Same. |
| C3 | `docs/design/NAVIGATION_REDESIGN_2026_11_12.md` is **FROZEN, PO approved**. It fixes the three rail renderings (248 px expanded, 56 px folded, drawer below 1100 px) and D-NAV2 ("folding changes density only, never the entry set"). | Option A replaces a frozen contract; a DRAFT brief cannot authorize that. Option B stays inside it except for one default threshold. |
| C4 | The brief says both columns take "~35 %". From the source constants it is 39 % at 1440 px and 29 % at 1920 px (566 px either way). | The problem is worse than stated on laptops. |

### 1.2 What the code does today

- **Width.** `SIDEBAR_PX = 248`, `ScreenRoot` padding 32 px a side, tree column `270px`, grid gap 16 px, content pane border and padding 34 px.
- **Height.** The elements stacked above the first rule row add up to roughly 500 px (estimated from `sx` values, not measured). They are the top bar (64), screen header, pane title row, snapshot row, 56 px grouped tabs, the Installation disclosure, the filter row, the sticky toolbar and the table header. At a 900 px viewport that leaves about 7 rule rows of 56 px.
- **Selection is not in the address.** `selected` is read from `?policy_id=` once at mount (`PolicyScreen.tsx:362`) and never written back. A reload or shared link loses the open policy.
- **Changes ignores the selection.** `PolicyScreen.tsx:823` renders `<PolicyChangesTab policies={catalog} devices={targets} openRule=… />` with no `selected`. The tab starts from `initialFilters.policy = ""` and its own text says "Estate-wide stored rule revisions".
- **Collection status lives only in the tree.** Running labels, stall alerts, failure details, the transcript and Cancel are all in the source rows. Any design that hides the tree must surface them elsewhere.
- **The folded rail already exists.** It is 56 px, remembered as `nx.rail.collapsed`, and is the default below `EXPANDED_BY_DEFAULT_PX = 1280`.
- **Devices already has its own answer.** `InventoryScreen` uses `ListDetail` with a 40 px collapsed strip (`nx.devices.list.collapsed`).
- **Estate view already has a top-navigation shell.** `EstateShell` is a 56 px header with seven one-word entries and a 46 px lens bar.

### 1.3 Colour uses that conflict with the role table in `theme/tokens.ts`

| Where | Today | Problem |
|---|---|---|
| `actionColor` (`PolicyRuleViewer.tsx:102`) | Deny is `m3.error` | Red is reserved for real fault. A deny rule is not a fault; a rulebase of drops reads as a wall of errors. |
| `permissivenessColor` (`:239`) | Low is `m3.goodInk` (green) | Green means verified good. "Low" is a score, not a verification. |
| `PackageOverview` bar (`PolicyInsightsTab.tsx:51`) | "Not decidable" is `m3.error` | An evidence limit is drawn as a fault. It should be the hatched unknown. |
| Insights type chips (`:184`) | "not evaluated" chip looks the same as a chip with count 0 | Only the label separates not evaluated from nothing found. |

---

## 2. Navigation and scope architecture

### 2.1 Pixel budgets

Rule table width is the usable width inside the content pane. Both options assume the Policy screen's side padding drops from 32 px to 16 px.

| Layout | Table at 1440 px | Table at 1920 px | Chrome above first rule row |
|---|---|---|---|
| Today, rail expanded | 808 | 1288 | about 500 px |

> **[Recovery gap: lines 66-372 of the original were not recovered.]**

