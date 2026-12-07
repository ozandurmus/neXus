<!-- Fable consultation 2026-12-07T13:50:37Z, model claude-fable-5-2; unaltered output -->

# Overwatch UI design revision: clean professional redesign (2026-12-07)

Status: DRAFT (consultation reply; not implementation authority). Author: Fable, product and systems architect. Inputs: all 30 screenshots in `uirev-shots/`, the review doc with both addenda, the v2 synthesis and preview tokens, `navModel.ts`, `ScreenLayout.tsx`, `theme/tokens.ts`. Nothing was built or run; the two mockups were written by hand and have not been rendered in a browser.

**Contradictions to resolve (reported, not reconciled):**

1. **Green on completion words.** `theme/tokens.ts` lists Live, Completed and Compliant under `ok` green. D4 allows green only for verified checks. I render "Completed", "Enrolled" and "On" as neutral words; this needs your confirmation.
2. **Frozen baseline values.** `UI_DESIGN_LANGUAGE.md` and `tokens.ts` fix button radius 20, card radius 10 and five type steps. Both alternatives change these, so the baseline needs an amendment or a v2 freeze (synthesis UI-D8) before any lane starts.
3. **Density.** `tokens.ts` says density is "never by a user toggle". I keep it per screen type and add no toggle.
4. **Delivery plan visibility.** `navModel.ts` locks it by the Admin plane. Your decision says engineering surfaces are aiview-only. The lock rule must change in lane C/G2000.
5. **Route count.** The review doc title says 28 screens; the nav model has 30 leaves. This document covers all 30.

---

## 1. Diagnosis: why it feels heavy

| # | Cause | Evidence (screen, region) |
|---|---|---|
| 1 | Explanation sits above data | Changes: about 1,030 px of paragraphs, read chips and two cards before the first event. Device health: an 8-line rule paragraph between KPIs and table. Lifecycle: first row at about 610 px under 15 KPI tiles. |
| 2 | Everything is a pill | Backups: four pills per row ("Target · locked", "Checked (V1)", "Changed since last", vendor). Changes: three or four chips under every event. Jobs: 50 identical green "Completed" pills. Registry: 136 green "Enrolled" pills. When every row is coloured, colour carries no signal. |
| 3 | Boxes inside boxes | Overview: KPI cards inside a "Fleet" card. Registry: table nested two cards deep. Platform status: shadowed cards holding bordered tiles. Devices: each list row is its own card. |
| 4 | No single page scaffold | Four header patterns (plain, eyebrow, Policy scope card, Diagnostics double title). KPI rows stop at 1,180 px. Scheduled jobs stops at 1,130 px. Support bundles' form has no container. |
| 5 | Text that does not fit | Lifecycle: an 11th column clipped to "F", cells wrapping to 9 lines. Backups: `FW-APOLLO-01-…` hides M1/M2. HA: `FW-` / `ALPHA-01-M2` split across lines. Policy: targets split mid-name. Diagnostics: actor wraps on every row. |
| 6 | Internal language in the UI | `PARTIAL_SNAPSHOT` with a command line (Changes). `OUT_OF_DATE`, "(Phase 1 — read-only)" (Policy installation). `NOT_RECORDED` ×14, `FLUSH_TICK` (Event trigger). CI scan paths (Platform status). "the bank" (Zone matrix). |
| 7 | Colour without meaning | Green on zero counts and ages (Changes, Overview). Red on every fail count (Compliance). Red banner for an unconfigured feature (Event trigger). Amber/orange in categorical bars (Devices). Critical and High look identical. |
| 8 | Controls the reader cannot use | Devices: 3 of 5 header buttons say "Role: not permitted". Rule usage: a grey drop zone. Support bundles: a full form ending in a dead "Collect". HA: an empty Action column. |
| 9 | Typography noise | Mono used for ages ("14  h  ago"), names and KPI text ("02:00 daily"). Mixed 12/13/14 px body sizes in one card (Cutover, Scheduled jobs). Large pill buttons (40 px, radius 20) beside 28 px outlined ones. |

---

## 2. Design language

### Principles (both alternatives)

1. **Data first.** The first data row sits at or above 300 px from the top on every list screen. Rules and caveats live in a "How this is decided" disclosure.
2. **One scaffold.** Header, optional tabs, optional summary, one filter row, content. Every screen uses it.
3. **Words carry state; colour confirms it.** A coloured mark appears only where a fault or a verified check exists. Routine states are plain text.
4. **One accent.** It is used for links, the selected tab or nav item, and the single primary button. It never means a state.
5. **Flat, one level.** A surface never contains another bordered surface. No shadows except on overlays (menu, drawer, dialog).
6. **Text always fits.** Identities never wrap or truncate. Secondary columns drop to the drawer before an identity is cut.

### What is removed

- Cards inside cards; per-row cards in lists.
- Pills for routine states (Completed, Enrolled, On, Checked, Target locked).
- Pill-shaped 40 px buttons, and more than one primary action per page.
- Tables wider than 8 columns at 1366 px; extra columns go to the detail drawer.
- KPI rows of more than 4 cards; KPI tiles that duplicate a filter.
- Paragraphs above tables; duplicate titles; eyebrow labels (the rail already says where you are).
- Mono for anything except addresses, hashes, versions, commands and raw IDs.
- Upper-snake tokens, phase names, tool names and report codes in customer text.
- Manual "Apply" and "Refresh" buttons where the list can refresh on change.
- `—` for absence (use UNKNOWN or "Not collected" with the hatch).

### Tokens

| Token | Alternative A — "Calm cards" | Alternative B — "Ledger" |
|---|---|---|
| Idea | White cards on a light grey canvas, light rail. Direct evolution of the v2 preview. | White page with no cards; sections divided by rules; dark rail. Denser and more editorial. |
| Font stack | `Roboto, "Segoe UI", -apple-system, "Helvetica Neue", Arial, sans-serif` (already the theme font; no new asset) | `system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif` |
| Mono | `"JetBrains Mono", ui-monospace, Menlo, Consolas, monospace` at 12/18 | same |
| Type scale (size/line) | Page title 20/28 semibold · section 15/22 semibold · body 14/20 · table 13/20 · label 12/16 · KPI figure 24/32 | Page title 18/24 semibold · section 14/20 semibold · body 13/20 · table 13/20 · label 11/16 uppercase tracked (column headers only) · KPI figure 22/28 |
| Numbers | `tabular-nums` everywhere; right-aligned in tables | same |
| Spacing scale | 4 · 8 · 12 · 16 · 24 · 32 | 4 · 8 · 12 · 16 · 24 · 32 |
| Page gutter | 24 px below 1600 px, 32 px above | 24 px at all widths |
| Content width | Fluid, max 1560 px, left-aligned | Fluid, max 1680 px |
| Canvas / surface | `#f5f6f8` / `#ffffff` | `#ffffff` / `#f7f8fa` for the detail panel only |
| Borders | `#e3e7ec` card and header; `#eef0f3` row | `#c9cfd8` section rule; `#eceff3` row |
| Ink | `#171b22` primary · `#5f6978` secondary · `#8a93a1` hint | same |
| Accent | Indigo `#3457d5`, tint `#eaeefb` (current `primary`) | Teal `#0b6e80`, tint `#e3f1f4` (near current `brandTeal`) |
| Rail | Light, white, 232 px expanded / 56 px folded | Dark `#101a29`, 216 px expanded / 56 px folded |
| Radius | Card 8 · control 6 · tag 4 | Control 3 · tag 2 · no cards |
| Shadow | None on page; `0 8px 24px rgba(12,26,43,.14)` on overlays | same |
| Row height | Compact 36 px (lists) · comfortable 44 px (summaries, forms) | Compact 32 px · comfortable 40 px |
| Control height | 32 px | 28 px |

Current `SIDEBAR_PX` is 248. Both rail widths are narrower, which touches the frozen navigation contract (`NAVIGATION_REDESIGN_2026_11_12.md`).

### Status colours (D3 / D4, both alternatives)

| Meaning | Rendering | Allowed on |
|---|---|---|
| Verified fault | Red mark `#d03b3b` + word | Not ready, Failed, Expired, a failing check |
| Verified check | Green mark `#0ca30c` + word | Ready, Passed, Verified. Never a count, an age or an absence |
| Attention | Amber mark `#e2a514` + word (ink `#8a5a00`) | Stale evidence, partial read, out of sync, expiring |
| Neutral | Plain text, optional grey mark | Completed, Enrolled, On/Off, Allow, Accept, Deny, Low, every count including 0 |
| UNKNOWN | Hatched grey tag + reason word | UNKNOWN, Not evaluated, Not collected, No evidence. Never during loading |
| Severity | Critical: filled red · High: red outline · Medium: amber tint · Low: grey tint | Findings and controls only |
| Diff | Green `+` / red `−` | Inside `RuleDiff` only |
| Vendor | 8 px square swatch + name | Check Point `#c2338a`, VSX `#4a3aa7`, Palo Alto `#d9731a`, Cisco ASA `#0a7f96`, FortiGate `#6b7a1f`, others `#7a8494` |

The ASA and FortiGate hex values are my proposal; D5 decided that they get a swatch, not which colour. I avoided red for FortiGate so a vendor never reads as a fault.

### Density modes

Density stays per screen type, as in `SCREEN_DENSITY`: compact for list screens, comfortable for summary, object and tool pages. There is no user toggle. Both modes fit 1366 px with the rail folded (content 1,262 px) and must pass the existing 1,176 px floor.

### Recommendation: Alternative A

- It is the look you pointed to (the v2 preview): light surfaces, calm cards, neutral chips, hatched UNKNOWN.
- Its colours are the existing `m3Theme` values, so the token lane mostly changes radius, type steps and row height.
- Cards group mixed screens (Overview, Devices detail, Platform status) better than rules alone.
- B is cleaner on pure table screens, but the dark rail and missing cards are a larger visual break and need more per-screen layout work.

I would take one thing from B into A: the single-line stat strip in place of KPI cards on Operations tabs, where the page header already carries the numbers.

---

## 3. Shell

**Rail** (both; A light, B dark)
- Folded to 56 px by default below 1600 px; the user's toggle is remembered. Accordion groups stay as they are.
- Labels never truncate: "Compliance and security" fits at 232 px (A) and wraps to two lines at 216 px (B).
- Every link and group button uses its label as the accessible name in both states (review N6).
- Footer: one "Masked view" tag (not clipped), the account, and platform health. Health reads product services only; CI and e2e never feed it.
- Locked Administration pages keep a small lock glyph; nothing disappears.

**Page header** — one `ScreenHeader` for all 30 routes

| Slot | Rule |
|---|---|
| Title | The rail label of the page. No eyebrow, no second title. |
| Summary | One line, counts with their denominators ("36 of 45 clusters ready"). Max about 110 characters. |
| Evidence age | Right-aligned, neutral: "Evidence read 16 h ago · 2026-12-07 16:14 GMT+3". Amber only past the stale threshold. |
| Actions | At most one primary. Others are secondary or go in a "More" menu. An action the role lacks is not rendered; one notice line says what the role cannot do. |
| Scope | Screens with a scope (Policy, Changes, Rule object usage) put the `ScopeBar` selector in the title row. |

**In-page tabs.** Underlined text tabs, 13–14 px, no group eyebrows. More than 7 tabs or overflow at 1366 px collapses the tail into "More". Operations keeps its 7 tabs (they fit: about 760 px).

**Filters.** One `FilterToolbar` row inside the table surface: search, up to 4 `SelectField`s, one segmented quick filter with counts, then export on the right. Immediate apply. Active filters show as removable tags on a second row only when set. Each count says its scope ("Failed · 1,180 all time").

**Drawers.** `DetailDrawer` at 480 / 720 / 960 px. A row click opens it; the identity is the only link in the row. On wide screens (≥1440 px) Devices and Policy may dock it as a side panel, as in the mockups.

**States**

| State | Rendering |
|---|---|
| Loading | Skeleton rows after 150 ms. Never hatched. |
| Empty | One panel: title, one sentence, one next step. One per page, not three. |
| No match | "No rows match these filters" + "Clear filters". |
| Error | Neutral panel with a red mark, plain reason, Retry. Filters hidden while errored. |
| UNKNOWN | Hatched tag + closed reason word, inline where the value would be. |
| Restricted | "Your role cannot open this page. Ask a Security Admin for access." No internal reasoning. |
| Not configured | Neutral info panel ("Event-triggered collection is off"). Never red. |

---

## 4. Component rules

**Table**
- Column priority: P1 identity (always, sticky, never cut), P2 the state and the one or two facts the page is about, P3 everything else. P3 hides below 1440 px and lives in the drawer.
- Max 8 visible columns at 1366 px. Lifecycle goes from 11 to 7.
- Identity cells: `nowrap`, medium weight, sans. Lists of identities print one per line, capped with "+N more".
- Row height: one line by default. A second muted line is allowed only in the identity cell.
- Numbers right-aligned, thousands separators, one unit style (MB → GB above 1,024).
- Header: sentence case in A, uppercase 11 px in B. Never truncated; shorten the label instead ("Memory p95").
- One `PaginationFooter` everywhere: "1–50 of 136".
- No per-row checkboxes or action columns when the role has no action.

**Key-value sheet.** Two columns, label 150 px muted, value left-aligned, hairline between rows. Used in every drawer and for settings (Retention, Event receiver). Absent values show the hatched tag and the reason.

**Status mark.** A dot (A) or square (B) plus a word. No background fill. One per row, in the state column.

**Counters (KPI).** At most 4 per page, spanning the content width. Figure, label, one denominator line. Figures are always neutral ink. A KPI that only repeats a filter count becomes the filter.

**Charts.** Categorical series use a non-semantic ramp (accent tints and greys), never amber or red. Pass/fail/no-evidence bars keep green/red/hatch because they show verified results. Sparklines use neutral ink. Every chart prints its denominator and evidence age.

**Chips**

| Allowed | Not allowed |
|---|---|
| Severity tag | Routine state (Completed, Enrolled, On) |
| UNKNOWN hatched tag | Counts and ages |
| Active filter (removable) | Vendor (use swatch + text) |
| Segmented quick filter with counts | Role locks ("Target · locked") |
| "Masked view" tag (once, in the rail) | Job type, result words, version tokens |

**Banners.** Red only for a verified fault that affects the whole page (a failed load keeps a red mark, not a red block). Amber for stale evidence. Neutral for information, role notices and not-configured states. One banner per page at most.

---

## 5. Screen by screen (30 routes)

Templates: **L** list (header, summary, filter row, table, drawer) · **S** summary · **W** workspace (scope + tabs + table + side detail) · **T** tool (input, result, history) · **G** settings sheet.

| # | Route | Tpl | Before → after |
|---|---|---|---|
| 1 | `overview` | S | Cards in a card; 8 tall attention blocks with mono lines. → 4 flat KPIs; attention list as a 5-column table (priority, finding, affected, evidence age, link); framework bars unchanged but with one-decimal percentages; freshness becomes the header's neutral evidence age. |
| 2 | `inventory` | W | 5 pill buttons, card-per-row list, 2,200 px of charts. → Header with one "Export" and a role notice; device table with filter row; detail docks right; fleet charts move behind a "Fleet summary" tab using the neutral ramp; "Live" replaced by evidence age. |
| 3 | `inventory_view_lifecycle` | L | 15 tiles, 11 clipped columns, 9-line cells. → 4 KPIs; other tiles become the segmented filter; 7 columns (Device, Vendor, Version, Severity, Advisories, Next milestone, License expiry); sub-dates in the drawer; opaque rows; standard pagination; GMT+3. |
| 4 | `policy` | W | Card-style header, eyebrow tab groups, split target names, green counts. → `ScopeBar` in the title row; flat tabs (Rules, Objects, Hygiene, Insights, Changes); targets one per line with "+N more"; "out of sync" amber as a word only; rule table with neutral Allow/Deny and a docked rule detail whose title matches the row name. |
| 5 | `trace` | T | Mostly fine. → Masking note becomes a one-line hint under the form; both disclosures use one style; primary button is the page's one primary. |
| 6 | `changes` | L | 1,700 px wide, 1,030 px of chrome, chips on every row. → Scope bar (this policy / all); one "Read coverage: 124 of 126 devices read · 2 failed" line that expands; batch-folded job rows; 5 columns (Time, Actor, Target, Change, Result); plain-language partial-read message with detail behind a disclosure. |
| 7 | `rule_usage` | T | Description twice, grey dead drop zone. → One summary; policy selector in the header; upload zone hidden for roles that cannot upload (one notice); empty panel says what appears after choosing a policy. |
| 8 | `zone_matrix` | W | "the bank", raw tokens, two links to one place. → Neutral wording ("zones your organisation maintains"); coverage line with one link and a hatched UNKNOWN; tabs unchanged. |
| 9 | `cutover` | T | Two loose "Role: not permitted" lines, mixed text sizes. → One role notice; Retention as a key-value sheet; one empty panel with the next step. |
| 10 | `compliance` | L | One-off KPI card, look-alike severities, red counts, 120 px bars. → 4 KPIs; framework as a segmented control; `Controls / Firewalls / Evidence gaps` switch (D7, alternative view); severity tags per D3; neutral counts; 240 px bars; same control across vendors grouped by default; one name for "No evidence". |
| 11 | `backups` | L | 5 KPIs with overflow, 4 pills per row, truncated names. → 4 KPIs (quota moves to Retention); 8 columns; names never cut; "Changed since last backup" as plain text, only "Major change" gets an amber mark; no lock pills; sizes in MB/GB. |
| 12 | `operations` (HA) | L | Narrow readiness card, empty Action column, split member names. → Summary sentence "36 ready: 31 can fail over now, 5 readiness only"; segmented filter; Active/Standby one per line; Action column only when the role has actions; not-evaluated check named in the drawer. |
| 13 | `operations_tab_jobs` | L | 3 KPIs in a 4-slot row, 50 green pills, US date inputs. → Stat strip; State as plain text with a red mark only on Failed; ISO date range field; chip scope labelled; live refresh without a Refresh button. |
| 14 | `operations_tab_health` | L | 8-line rule paragraph, red sparklines, two words for no evidence. → Rule in a disclosure; neutral sparklines; State per D3; one hatched "No source"/UNKNOWN treatment; "sar" suffix removed; header "Memory p95". |
| 15 | `operations_tab_policy_install` | L | Overprinted select, raw tokens, dash counts, no Retry. → Title "Policy installation"; labelled states (Installed, Out of date, Not installed…); counts or UNKNOWN; error panel with Retry; filters hidden while errored. |
| 16 | `operations_tab_routes` | L | Error card only. → Same list template; error panel with reason and Retry; "preview" wording removed. |
| 17 | `operations_tab_script_execution` | L | Jargon paragraph, zero-count chips, orphan "Run now" card. → One plain sentence; no count chips at zero; one empty panel; runner state as a single neutral line; file types in help text. |
| 18 | `operations_tab_event_trigger` | G | Red banner for "off", three empty notices, 14 identical rows. → One neutral "Event-triggered collection is off" panel; receiver and caps as one key-value sheet (caps collapsed); pilot table folds not-recorded runs into one row; pilot table is aiview-only. |
| 19 | `reports` | S | Mixed ID schemes as eyebrows, uneven card heights. → Report list as a table (Report, Audience, Formats, Open) or equal-height cards; codes hidden; overlapping licence reports cross-referenced; "Catalog". |
| 20 | `packet_analysis` | T | Grey button with no reason, small empty text. → Create form shown only to roles that can create; standard empty panel; one-line hint for payload zeroing. |
| 21 | `sanitizer` | T | Long role sentence in the drop zone, four-fact footnote. → One role notice; limits as a 4-row key-value sheet. |
| 22 | `diagnostics` | T | Double title, empty right side, 60+ unpaginated rows with wrapped actors. → One title; device picker as a select in the form row; history as a paginated table; actor on one line ("Masked actor 2D09…"); commands in mono, wrapped inside their cell. |
| 23 | `support_bundles` | T | Uncarded form, raw item tokens, amber Delete. → Form in one surface, hidden when the role cannot collect; items summarised ("5 items cancelled: device busy") with detail in the drawer; Delete neutral with confirmation; names on one line. |
| 24 | `administration_tab_registry` | L | Two nested cards, 45 px rows, checkboxes without actions, 136 green pills. → One surface; compact rows; vendor swatch; "Enrolled" as text; enrollment counts as the segmented filter; no checkboxes for read-only roles. |
| 25 | `administration_tab_access` | G | Internal restricted copy. → Standard restricted panel with a next step; tabs stay with lock glyphs. |
| 26 | `administration_tab_scheduled_jobs` | L | Stops at 1,130 px, two loose notices, "ON" pills. → Full-width table (Job family, Schedule, State, Next window, Last run, Last change); one notice; "On"/"Off" as text. |
| 27 | `administration_tab_platform` | G | Internal restricted copy; engineering tab names. → Restricted panel; tabs renamed "Log analysis" and "Log templates" (reason: customer wording; destinations unchanged). |
| 28 | `administration_tab_platform_status` | S | CI scan card, e2e-driven "degraded", shadowed cards, unlabelled columns. → Security scans and e2e status aiview-only; storage as 4 KPIs plus one table with headers and right-aligned sizes; service health from product pods only; flat surfaces. |
| 29 | `administration_tab_audit` | L | Restricted copy. → Restricted panel; when permitted, the list template (Time, Actor, Action, Target, Result). |
| 30 | `administration_tab_product` | S | Internal planning page in customer nav. → Stays in the nav model, rendered only for aiview/engineering; customers do not see the entry (the one place where "locked, never hidden" yields to your engineering-surface decision). |

---

## 6. Implementation plan

Lanes are ordered and each ships alone. Queued lanes are reused, not redefined: `format.ts`, `SelectField`, `Loadable`, `FilterToolbar`, `DetailDrawer`, `DataTable fitColumns` (G1996), `RuleDiff` (shipped), and review lanes A–L (A=G2008, C=G2000, D=G2003, I=G2001).

| Lane | Scope | Files / areas | Done when |
|---|---|---|---|
| R0 Baseline freeze | Record the chosen alternative as UI Design Language v2; resolve the 5 contradictions above. | `docs/design/` only | You have ratified the document and its status line says FROZEN. |
| R1 Tokens | Type steps, radius, row heights, control height, vendor swatches, categorical ramp, status mark colours. | `theme/tokens.ts`, `theme/m3Theme.ts`, `shell/Charts.tsx` (`SERIES`), `shell/tone.ts` | Token and contrast tests green; no screen file edited; visual diff shows only radius/size shifts. |
| R2 Primitives | `StatusMark` (dot + word), `SeverityTag`, `UnknownTag`; `M3Button` to 32 px / radius 6; `StatusPill` kept as a thin wrapper that routes routine words to plain text. | `shell/StatusPill.tsx`, `shell/M3Widgets.tsx`, `shell/States.tsx` | Completed/Enrolled/On render as text everywhere through the wrapper; severity matches D3 (closes review lane A's component half). |
| R3 Scaffold | `ScreenHeader` with summary, evidence-age and one-primary slots; remove overline; `ScreenRoot` gutters 24/32; `KpiRow` full width, max 4; stat-strip variant. | `shell/ScreenLayout.tsx`, `shell/KpiCard.tsx`, `shell/ObjectHeader.tsx` | All 30 routes use one header; Playwright overflow check passes at 1366 and 1440, rail folded and expanded (extends review lane E). |
| R4 Rail | Width 232, labels never truncated, accessible names, footer (masked tag, health from product services only). | `shell/NavigationRail.tsx`, `shell/RailFooter.tsx`, `shell/PlatformHealthIndicator.tsx` | N5, N6, N8 closed; nav model unchanged apart from the two tab renames in row 27. |
| R5 Table | Column priority on `DataTable` (with G1996), identity cell, one-per-line identity lists, `PaginationFooter` everywhere; migrate hand-built tables. | `shell/DataTable.tsx`; `BackupScreen`, `DiagnosticPanel`, `SupportBundlesScreen`, `HaReadinessList`, Policy containers | No identity wraps or truncates at 1366 px (review lane D done); max 8 columns. |
| R6 States and roles | One empty / error / restricted / not-configured panel set; role notice; unavailable forms and columns not rendered. | `shell/States.tsx`, `shell/actionAccess.ts`, screens named in review lanes F and I | No "Role: not permitted" button text remains; every error has Retry. Server-side permissions untouched. |
| R7 List screens | Apply template L: Jobs, Device health, HA, Backups, Registry, Scheduled jobs, Policy installation, Static routes, Audit. | `JobLogsPanel`, `SystemHealthPanel`, `HaReadinessList`, `BackupScreen`, `DeviceRegistryPanel`, `ScheduledJobsPanel`, `PolicyInstallMonitoringPanel`, `StaticRoutePreviewPanel`, `AuditLogsPanel` | First row ≤300 px from top; one filter row; copy from review lane B applied. |
| R8 Workspaces | Devices (table + docked detail, fleet summary tab), Policy (scope in header, flat tabs, rule detail), Lifecycle rework (lane G), Changes compaction (lane H). | `InventoryScreen`, `FleetSummary`, `DeviceWorkspaceScreen`, `PolicyScreen`, `PolicyRuleViewer`, `LifecycleScreen`, `ChangesScreen`, `ChangeFeedPanel` | N1–N4 closed; Changes fits 1440 px with the first event above 300 px. |
| R9 Summary, tools, settings | Overview, Compliance (plus the D7 alternative view), Reports, Platform status, the tool screens, Event trigger. | `OverviewScreen`, `overview/AttentionList`, `ComplianceScreen`, `ReportsScreen`, `SystemStatusPanel`, `SecurityScanCard`, tool screens, Event trigger panel | Engineering surfaces render for aiview only (lane C); one empty state per tool page. |

Every lane that touches a screen updates `tests/fixtures/uitest/` where a payload or tab changes and runs Vitest, the Playwright overflow spec and the privacy gate. Validation screenshots are taken as aiview.

Order: R0 → R1 → R2 and R3 in parallel → R4, R5, R6 in parallel → R7 → R8 → R9. Review lanes C and I can ship before R0; they remove what looks broken and do not depend on the language choice.

---

## 7. Appendix A — mockups

Both files are self-contained (inline CSS, inline SVG icons, no scripts) and use masked synthetic data. The small strip at the top of the content switches screens.

### Alternative A — "Calm cards" (recommended)

```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Overwatch UI revision - Alternative A</title>
<style>
*{box-sizing:border-box}
:root{--bg:#f5f6f8;--line:#e3e7ec;--row:#eef0f3;--ink:#171b22;--mut:#5f6978;--hint:#8a93a1;--acc:#3457d5;--accbg:#eaeefb;--accink:#1e2f7a;--ctl:#cfd5dd}
body{margin:0;font:13px/20px Roboto,"Segoe UI",-apple-system,"Helvetica Neue",Arial,sans-serif;color:var(--ink);background:var(--bg);font-variant-numeric:tabular-nums}
a{color:var(--acc);text-decoration:none}
input[name=s]{position:absolute;opacity:0;pointer-events:none}
.app{display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}
.rail{background:#fff;border-right:1px solid var(--line);padding:12px 8px;display:flex;flex-direction:column;gap:2px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:8px;padding:4px 8px 14px;font-size:15px;font-weight:600}
.brand i{width:22px;height:22px;border-radius:6px;background:#0c1a2b}
.nv{display:flex;align-items:center;gap:10px;height:32px;padding:0 8px;border-radius:6px;color:#3b4350;white-space:nowrap}
.nv svg{width:16px;height:16px;flex:none;stroke:currentColor;fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
.nv em{margin-left:auto;font-style:normal;color:var(--hint);font-size:11px}
.sub{display:none;margin:0 0 4px 15px;border-left:1px solid var(--line);padding-left:10px}
.sub span{display:block;height:28px;line-height:28px;padding:0 8px;border-radius:6px;color:var(--mut);white-space:nowrap}
#s3:checked~.app .g3 .sub,#s4:checked~.app .g4 .sub,#s5:checked~.app .g5 .sub{display:block}
#s1:checked~.app .n1,#s2:checked~.app .n2,#s3:checked~.app .n3,#s4:checked~.app .n4,#s5:checked~.app .n5{background:var(--accbg);color:var(--accink);font-weight:500}
.rf{margin-top:auto;border-top:1px solid var(--line);padding:10px 8px 2px;display:flex;align-items:center;gap:8px;color:var(--mut);font-size:12px}
.tag{display:inline-block;padding:0 8px;border-radius:4px;background:#eef0f3;color:#4a5361;font-size:12px;line-height:18px;white-space:nowrap}
.main{min-width:0;padding:0 24px 40px}
.mock{display:flex;align-items:center;gap:6px;height:40px;font-size:12px;color:var(--hint);border-bottom:1px dashed var(--ctl);margin-bottom:16px}
.mock label{padding:1px 10px;border-radius:4px;cursor:pointer;color:var(--mut);border:1px solid transparent}
#s1:checked~.app label[for=s1],#s2:checked~.app label[for=s2],#s3:checked~.app label[for=s3],#s4:checked~.app label[for=s4],#s5:checked~.app label[for=s5]{border-color:var(--ctl);background:#fff;color:var(--ink)}
.scr{display:none}
#s1:checked~.app .p1,#s2:checked~.app .p2,#s3:checked~.app .p3,#s4:checked~.app .p4,#s5:checked~.app .p5{display:block}
.ph{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;margin-bottom:16px}
.ph h1{margin:0;font-size:20px;line-height:28px;font-weight:600}
.ph p{margin:2px 0 0;color:var(--mut);font-size:14px}
.ph .r{display:flex;align-items:center;gap:12px;white-space:nowrap}
.age{font-size:12px;color:var(--mut)}
.btn{height:32px;padding:0 12px;border:1px solid var(--ctl);border-radius:6px;background:#fff;font:inherit;font-weight:500;color:var(--ink)}
.btn.pr{background:var(--acc);border-color:var(--acc);color:#fff}
.scope{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 10px;border:1px solid var(--ctl);border-radius:6px;background:#fff;font-size:13px;font-weight:500;margin-left:10px;vertical-align:3px}
.tabs{display:flex;gap:22px;border-bottom:1px solid var(--line);margin-bottom:16px}
.tabs span{padding:8px 0;color:var(--mut);border-bottom:2px solid transparent;margin-bottom:-1px;font-size:14px;white-space:nowrap}
.tabs .a{color:var(--ink);font-weight:500;border-color:var(--acc)}
.card{background:#fff;border:1px solid var(--line);border-radius:8px;margin-bottom:16px;overflow:hidden}
.hd{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 16px;border-bottom:1px solid var(--row)}
.hd h2{margin:0;font-size:15px;line-height:22px;font-weight:600}
.hd small{color:var(--mut);font-size:12px}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.kpi{padding:12px 16px}
.kpi small{display:block;color:var(--mut);font-size:12px;line-height:16px}
.kpi b{display:block;font-size:24px;line-height:32px;font-weight:600;margin:2px 0}
.kpi b i{font-style:normal;font-size:14px;font-weight:400;color:var(--mut)}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-weight:500;font-size:12px;color:var(--mut);padding:8px 12px;background:#fafbfc;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:8px 12px;border-bottom:1px solid var(--row);vertical-align:top}
tr:last-child td{border-bottom:0}
.n{text-align:right}
.id{white-space:nowrap;font-weight:500}
.nw{white-space:nowrap}
.sm{color:var(--mut);font-size:12px}
tr.sel td{background:#f4f6fe}
tr.sel td:first-child{box-shadow:inset 2px 0 0 var(--acc)}
.m{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.m:before{content:"";width:8px;height:8px;border-radius:50%;background:#9aa3b0}
.m.ok:before{background:#0ca30c}.m.bad:before{background:#d03b3b}.m.warn:before{background:#e2a514}
.unk{display:inline-block;padding:0 8px;border-radius:4px;border:1px solid #d5dae1;font-size:12px;line-height:18px;color:#4a5361;white-space:nowrap;background:repeating-linear-gradient(135deg,#f3f4f7 0 4px,#dde1e7 4px 5px)}
.sev{display:inline-block;min-width:62px;text-align:center;padding:0 8px;border-radius:4px;font-size:12px;line-height:18px;font-weight:500;border:1px solid transparent}
.sev.c{background:#c93434;color:#fff}.sev.h{border-color:#c93434;color:#b02a2a;background:#fff}.sev.md{background:#fdf1d6;color:#8a5a00}.sev.l{background:#eef0f3;color:#4a5361}
.v{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.v:before{content:"";width:8px;height:8px;border-radius:2px;background:#7a8494}
.v.cp:before{background:#c2338a}.v.pan:before{background:#d9731a}.v.asa:before{background:#0a7f96}.v.ftn:before{background:#6b7a1f}
.fb{display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:1px solid var(--row)}
.in{display:inline-flex;align-items:center;gap:8px;height:32px;padding:0 10px;border:1px solid var(--ctl);border-radius:6px;background:#fff;color:var(--mut);white-space:nowrap}
.in.q{min-width:220px;color:var(--hint)}
.seg{display:inline-flex;border:1px solid var(--ctl);border-radius:6px;overflow:hidden;background:#fff}
.seg span{padding:0 12px;height:30px;line-height:30px;border-right:1px solid var(--ctl);color:var(--mut);white-space:nowrap}
.seg span:last-child{border-right:0}
.seg .a{background:var(--accbg);color:var(--accink);font-weight:500}
.sp{margin-left:auto}
.split{display:grid;grid-template-columns:minmax(0,1fr) 420px;gap:16px;align-items:start}
.kv{display:grid;grid-template-columns:150px minmax(0,1fr);margin:0;padding:2px 16px 10px}
.kv dt,.kv dd{margin:0;padding:7px 0;border-bottom:1px solid var(--row)}
.kv dt{color:var(--mut)}
.kv dt:nth-last-of-type(1),.kv dd:last-child{border-bottom:0}
.bar{display:flex;height:8px;border-radius:4px;overflow:hidden;background:#eef0f3;width:240px}
.bar i{display:block}
.bar .p{background:#0ca30c}.bar .f{background:#d03b3b}.bar .x{background:repeating-linear-gradient(135deg,#f3f4f7 0 3px,#b9c0ca 3px 4px)}
.fw{padding:12px 16px;border-bottom:1px solid var(--row)}
.fw:last-child{border-bottom:0}
.fw div{display:flex;justify-content:space-between;margin-bottom:6px}
.fw .bar{width:100%}
.ft{display:flex;justify-content:space-between;align-items:center;padding:8px 12px;border-top:1px solid var(--row);color:var(--mut);font-size:12px}
.mono{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.note{color:var(--mut);font-size:12px;margin:-8px 0 16px}
</style></head>
<body>
<svg width="0" height="0" style="position:absolute"><defs>
<symbol id="i1" viewBox="0 0 16 16"><rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/></symbol>
<symbol id="i2" viewBox="0 0 16 16"><rect x="2" y="3" width="12" height="8" rx="1"/><path d="M6 14h4M8 11v3"/></symbol>
<symbol id="i3" viewBox="0 0 16 16"><path d="M4 2h6l3 3v9H4zM6 8h5M6 11h5"/></symbol>
<symbol id="i4" viewBox="0 0 16 16"><path d="M8 2l5 2v4c0 3-2 5-5 6-3-1-5-3-5-6V4zM6 8l1.5 1.5L10 7"/></symbol>
<symbol id="i5" viewBox="0 0 16 16"><path d="M8 10V3M5 6l3-3 3 3M3 11v2h10v-2"/></symbol>
<symbol id="i6" viewBox="0 0 16 16"><path d="M2 8h3l2-4 3 8 2-4h2"/></symbol>
<symbol id="i7" viewBox="0 0 16 16"><path d="M4 2h8v12H4zM6.5 11V9M8 11V6M9.5 11V8"/></symbol>
<symbol id="i8" viewBox="0 0 16 16"><path d="M3 5h10M3 11h10"/><circle cx="6" cy="5" r="1.6"/><circle cx="10" cy="11" r="1.6"/></symbol>
<symbol id="i9" viewBox="0 0 16 16"><circle cx="8" cy="8" r="2.2"/><path d="M8 2v2M8 12v2M2 8h2M12 8h2M3.8 3.8l1.4 1.4M10.8 10.8l1.4 1.4M3.8 12.2l1.4-1.4M10.8 5.2l1.4-1.4"/></symbol>
</defs></svg>
<input type="radio" name="s" id="s1" checked><input type="radio" name="s" id="s2"><input type="radio" name="s" id="s3"><input type="radio" name="s" id="s4"><input type="radio" name="s" id="s5">
<div class="app">
<nav class="rail" aria-label="Main">
  <div class="brand"><i></i>Overwatch</div>
  <div class="nv n1"><svg><use href="#i1"/></svg>Overview</div>
  <div class="nv n2"><svg><use href="#i2"/></svg>Devices</div>
  <div class="g3"><div class="nv"><svg><use href="#i3"/></svg>Policy and changes<em>&#9662;</em></div>
    <div class="sub"><span class="n3">Policy</span><span>Trace</span><span>Changes</span><span>Rule object usage</span><span>Zone matrix</span><span>Cutover impact</span></div></div>
  <div class="g4"><div class="nv"><svg><use href="#i4"/></svg>Compliance and security<em>&#9662;</em></div>
    <div class="sub"><span class="n4">Compliance</span><span>Lifecycle and security</span></div></div>
  <div class="nv"><svg><use href="#i5"/></svg>Backups</div>
  <div class="g5"><div class="nv"><svg><use href="#i6"/></svg>Operations<em>&#9662;</em></div>
    <div class="sub"><span class="n5">HA and failover</span><span>Jobs</span><span>Device health</span><span>Policy installation</span><span>Static routes</span><span>Script execution</span><span>Event trigger</span></div></div>
  <div class="nv"><svg><use href="#i7"/></svg>Reports</div>
  <div class="nv"><svg><use href="#i8"/></svg>Tools<em>&#9662;</em></div>
  <div class="nv"><svg><use href="#i9"/></svg>Administration<em>&#9662;</em></div>
  <div class="rf"><span class="tag">Masked view</span><span>aiview</span></div>
</nav>
<main class="main">
<div class="mock">Mockup screens: <label for="s1">Overview</label><label for="s2">Devices</label><label for="s3">Policy</label><label for="s4">Compliance</label><label for="s5">HA and failover</label></div>

<!-- OVERVIEW -->
<section class="scr p1">
  <div class="ph"><div><h1>Overview</h1><p>136 enrolled devices in 45 clusters and 46 standalone units</p></div>
    <div class="r"><span class="age">Evidence read 16 h ago &middot; 2026-12-07 16:14 GMT+3</span><button class="btn">Export summary</button></div></div>
  <div class="kpis">
    <div class="card kpi"><small>Enrolled devices</small><b>136</b><small>45 clusters &middot; 9 management servers</small></div>
    <div class="card kpi"><small>Clusters ready for failover</small><b>36 <i>of 45</i></b><small>7 blocked &middot; 2 unknown</small></div>
    <div class="card kpi"><small>Backup targets with a stored backup</small><b>129 <i>of 131</i></b><small>2 never backed up</small></div>
    <div class="card kpi"><small>Devices read in the last 24 h</small><b>134 <i>of 136</i></b><small>2 not read for over 72 h</small></div>
  </div>
  <div class="card">
    <div class="hd"><h2>Needs attention</h2><small>4 act now &middot; 5 review &middot; 2 watch</small></div>
    <table>
      <tr><th style="width:96px">Priority</th><th>Finding</th><th>Affected</th><th>Evidence</th><th></th></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>7 HA clusters are not ready for failover</b><div class="sm">Failed checks: configuration sync, cluster IP table</div></td><td class="nw">CLS-TITAN-08, CLS-JULIET-09<div class="sm">+5 more</div></td><td class="nw">Checked 3 h ago</td><td class="nw"><a href="#">HA and failover</a></td></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>2 backup targets have no stored backup</b></td><td class="nw">FW-BEACON-02, FW-BEACON-05</td><td class="nw">Never backed up</td><td class="nw"><a href="#">Backups</a></td></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>62 devices are affected by an actively exploited advisory</b><div class="sm">Listed in the CISA Known Exploited Vulnerabilities catalog</div></td><td class="nw">FW-XRAY-04, FW-DELTA-02<div class="sm">+60 more</div></td><td class="nw">Advisories 12 h old</td><td class="nw"><a href="#">Lifecycle</a></td></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>97 firewalls fail at least one critical check</b><div class="sm">Most widespread: Enforce SSH protocol version 2 only (59 of 59)</div></td><td class="nw">FW-GOLF-02, FW-WHISKEY-04<div class="sm">+95 more</div></td><td class="nw">Evaluated 16 h ago</td><td class="nw"><a href="#">Compliance</a></td></tr>
      <tr><td><span class="m warn">Review</span></td><td><b>24 jobs failed in the last 24 h</b><div class="sm">Most common cause: Palo Alto API key could not be generated (10)</div></td><td class="nw">FW-UNIFORM-09-M2, FW-KILO-01-M1<div class="sm">+1 more</div></td><td class="nw">Latest 4 h ago</td><td class="nw"><a href="#">Jobs</a></td></tr>
      <tr><td><span class="m warn">Review</span></td><td><b>2 devices have not been read for over 72 h</b></td><td class="nw">FW-ALPHA-09, FW-ALPHA-03</td><td class="nw">Oldest read 6 d ago</td><td class="nw"><a href="#">Devices</a></td></tr>
    </table>
    <div class="ft"><span>Showing 6 of 11</span><a href="#">Show all 11</a></div>
  </div>
  <div class="card">
    <div class="hd"><h2>Compliance by framework</h2><small>Technical checks, not an audit certification &middot; evaluated 16 h ago</small></div>
    <div class="fw"><div><b>CIS Benchmark</b><span class="sm">40.4% of evidenced checks pass &middot; 13.8% have no evidence</span></div><div class="bar"><i class="p" style="width:34.8%"></i><i class="f" style="width:51.4%"></i><i class="x" style="width:13.8%"></i></div></div>
    <div class="fw"><div><b>NIST SP 800-53</b><span class="sm">41.2% of evidenced checks pass &middot; 14.0% have no evidence</span></div><div class="bar"><i class="p" style="width:35.4%"></i><i class="f" style="width:50.6%"></i><i class="x" style="width:14%"></i></div></div>
    <div class="fw"><div><b>PCI-DSS v4.0.1</b><span class="sm">34.4% of evidenced checks pass &middot; 17.0% have no evidence</span></div><div class="bar"><i class="p" style="width:28.6%"></i><i class="f" style="width:54.4%"></i><i class="x" style="width:17%"></i></div></div>
    <div class="fw"><div><b>Financial baseline</b><span class="sm">36.8% of evidenced checks pass &middot; 12.7% have no evidence</span></div><div class="bar"><i class="p" style="width:32.1%"></i><i class="f" style="width:55.2%"></i><i class="x" style="width:12.7%"></i></div></div>
  </div>
</section>

<!-- DEVICES -->
<section class="scr p2">
  <div class="ph"><div><h1>Devices</h1><p>136 enrolled devices &middot; 134 read in the last 24 h &middot; 2 not read for over 72 h</p></div>
    <div class="r"><span class="age">Newest read 4 h ago</span><button class="btn">Export inventory</button></div></div>
  <div class="tabs"><span class="a">Device list</span><span>Fleet summary</span></div>
  <p class="note">Your role can view devices. Collecting and adding devices needs the Operation Admin role.</p>
  <div class="split">
    <div class="card">
      <div class="fb"><span class="in q">Search device or cluster</span><span class="in">Vendor &#9662;</span><span class="in">Form &#9662;</span><span class="in">State &#9662;</span></div>
      <table>
        <tr><th>Device or cluster</th><th>Vendor</th><th>Form</th><th>Version</th><th>Evidence age</th><th>State</th></tr>
        <tr class="sel"><td class="id">CLS-ROMEO-01</td><td><span class="v cp">Check Point</span></td><td class="nw">Cluster &middot; 2 members</td><td>R81.20</td><td class="nw">4 h</td><td><span class="m ok">Ready</span></td></tr>
        <tr><td class="id">CLS-ALPHA-01</td><td><span class="v cp">Check Point</span></td><td class="nw">VSX cluster &middot; 2 VS</td><td>R81.20</td><td class="nw">4 h</td><td><span class="m ok">Ready</span></td></tr>
        <tr><td class="id">CLS-BRAVO-07</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Cluster &middot; 4 vsys</td><td>12.1.7-h15</td><td class="nw">4 h</td><td><span class="m bad">Not ready</span></td></tr>
        <tr><td class="id">FW-TANGO-04</td><td><span class="v cp">Check Point</span></td><td class="nw">Standalone gateway</td><td>R82</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-JULIET-06</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Standalone gateway</td><td>11.1.10-h7</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-BRAVO-02</td><td><span class="v asa">Cisco ASA</span></td><td class="nw">Standalone gateway</td><td>9.18(4)50</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-KILO-03</td><td><span class="v ftn">FortiGate</span></td><td class="nw">Standalone gateway</td><td>v7.4.13</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-ALPHA-09</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Standalone gateway</td><td>11.1.13-h12</td><td class="nw">6 d</td><td><span class="m warn">Stale</span></td></tr>
        <tr><td class="id">FW-BRAVO-06</td><td><span class="v">Radware</span></td><td class="nw">Appliance</td><td><span class="unk">Not reported</span></td><td class="nw">4 h</td><td>Read</td></tr>
      </table>
      <div class="ft"><span>1&ndash;9 of 136</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
    </div>
    <div class="card">
      <div class="hd"><div><h2>CLS-ROMEO-01</h2><small><span class="v cp">Check Point</span> &middot; ClusterXL high availability</small></div><span class="m ok">Ready</span></div>
      <div class="tabs" style="margin:0;padding:0 16px"><span class="a">Summary</span><span>Members</span><span>Interfaces</span><span>Routing</span><span>More &#9662;</span></div>
      <dl class="kv">
        <dt>Active member</dt><dd class="id">FW-ROMEO-01-M1</dd>
        <dt>Standby member</dt><dd class="id">FW-ROMEO-01-M2</dd>
        <dt>Software</dt><dd>R81.20 &middot; Jumbo Take 119</dd>
        <dt>Appliance</dt><dd>29200</dd>
        <dt>Management address</dt><dd class="mono">192.0.2.41</dd>
        <dt>Failover readiness</dt><dd>10 of 11 blocking checks passed<div class="sm">1 not evaluated: installed policy parity</div></dd>
        <dt>State sync</dt><dd><span class="unk">UNKNOWN</span> <span class="sm">not collected in the last read</span></dd>
        <dt>Latest backup</dt><dd>13 h ago &middot; 721.3 MB</dd>
        <dt>Configuration read</dt><dd>16 h ago &middot; no change since the previous read</dd>
      </dl>
      <table>
        <tr><th>Member</th><th>Role</th><th>Evidence age</th></tr>
        <tr><td class="id">FW-ROMEO-01-M1</td><td>Active</td><td>4 h</td></tr>
        <tr><td class="id">FW-ROMEO-01-M2</td><td>Standby</td><td>4 h</td></tr>
      </table>
    </div>
  </div>
</section>

<!-- POLICY -->
<section class="scr p3">
  <div class="ph"><div><h1>Policy<span class="scope">POL-ECHO-531 &#9662;</span></h1><p>DOM-PAPA-01 on FW-JULIET-01 (Panorama) &middot; 884 rules &middot; 3 installation targets</p></div>
    <div class="r"><span class="age">Snapshot read 4 h ago &middot; 2026-12-07 12:03 GMT+3</span><button class="btn">Export rules</button></div></div>
  <div class="tabs"><span class="a">Rules</span><span>Objects</span><span>Hygiene</span><span>Insights</span><span>Changes</span></div>
  <div class="split">
    <div class="card">
      <div class="fb"><span class="in q">Search name, object or address</span><span class="in">Action &#9662;</span><span class="in">Finding &#9662;</span><span class="sp sm">884 rules</span></div>
      <table>
        <tr><th class="n">#</th><th>Rule</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Finding</th></tr>
        <tr class="sel"><td class="n">1</td><td class="id">RULE-ZULU-2213</td><td class="nw">ADDR-HOTEL-12</td><td class="nw">ADDR-NOVEMBER-04<div class="sm">+2 more</div></td><td class="nw">SVC-HTTPS</td><td>Allow</td><td><span class="sev h">High</span></td></tr>
        <tr><td class="n">2</td><td class="id">RULE-NOVEMBER-0418</td><td class="nw">ADDR-KILO-07</td><td class="nw">ADDR-PAPA-31</td><td class="nw">SVC-DNS</td><td>Allow</td><td></td></tr>
        <tr><td class="n">3</td><td class="id">RULE-ECHO-1190</td><td class="nw">Any</td><td class="nw">ADDR-NOVEMBER-04</td><td class="nw">SVC-HTTPS</td><td>Allow</td><td><span class="sev md">Medium</span></td></tr>
        <tr><td class="n">4</td><td class="id">RULE-TANGO-0077</td><td class="nw">ADDR-LIMA-02</td><td class="nw">ADDR-GOLF-15</td><td class="nw">SVC-SSH</td><td>Deny</td><td></td></tr>
        <tr><td class="n">5</td><td class="id">RULE-ALPHA-3051</td><td class="nw">ADDR-HOTEL-12</td><td class="nw">ADDR-OSCAR-09</td><td class="nw">SVC-SMTP</td><td>Allow</td><td><span class="sev l">Low</span></td></tr>
        <tr><td class="n">6</td><td class="id">RULE-SIERRA-0902</td><td class="nw">ADDR-MIKE-20</td><td class="nw">ADDR-PAPA-31</td><td class="nw">SVC-NTP</td><td>Allow</td><td></td></tr>
        <tr><td class="n">7</td><td class="id">RULE-DELTA-1466</td><td class="nw">ADDR-QUEBEC-03</td><td class="nw">ADDR-VICTOR-11</td><td class="nw">SVC-SQL</td><td>Allow</td><td><span class="unk">Not decidable</span></td></tr>
        <tr><td class="n">8</td><td class="id">RULE-YANKEE-0001</td><td class="nw">Any</td><td class="nw">Any</td><td class="nw">Any</td><td>Deny</td><td></td></tr>
      </table>
      <div class="ft"><span>1&ndash;8 of 884</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
    </div>
    <div class="card">
      <div class="hd"><div><h2>#1 RULE-ZULU-2213</h2><small>Rule in POL-ECHO-531</small></div><span class="sev h">High</span></div>
      <dl class="kv">
        <dt>Action</dt><dd>Allow</dd>
        <dt>Source</dt><dd class="id">ADDR-HOTEL-12 <span class="sm mono">198.51.100.0/27</span></dd>
        <dt>Destination</dt><dd><div class="id">ADDR-NOVEMBER-04</div><div class="id">ADDR-NOVEMBER-05</div><div class="id">ADDR-NOVEMBER-06</div></dd>
        <dt>Service</dt><dd>SVC-HTTPS <span class="sm">TCP 443</span></dd>
        <dt>Schedule</dt><dd>Always</dd>
        <dt>Logging</dt><dd>At session end</dd>
        <dt>Permissiveness</dt><dd>Low</dd>
        <dt>Finding</dt><dd>Shadowed by rule #3 RULE-ECHO-1190<div class="sm">Rule #3 matches the same destination and service from any source.</div></dd>
        <dt>Last modified</dt><dd><span class="unk">UNKNOWN</span> <span class="sm">not reported by the management server</span></dd>
        <dt>Installed on</dt><dd><div class="id">FW-ORION-09</div><div class="id">FW-ORION-02</div><div class="id">FW-OSCAR-08</div></dd>
      </dl>
      <div class="ft"><a href="#">Open rule history</a><a href="#">Trace a flow through this rule</a></div>
    </div>
  </div>
</section>

<!-- COMPLIANCE -->
<section class="scr p4">
  <div class="ph"><div><h1>Compliance</h1><p>118 of 122 firewalls assessed &middot; 4 not assessed, shown under Evidence gaps</p></div>
    <div class="r"><span class="age">Evaluated 2026-12-07 15:28 GMT+3 &middot; oldest evidence 5 h older</span><button class="btn">Export report</button><button class="btn pr">Re-check</button></div></div>
  <div class="kpis" style="margin-bottom:16px">
    <div class="card kpi"><small>Evidenced checks passing</small><b>40.4%</b><small>of 2,147 checks with evidence</small></div>
    <div class="card kpi"><small>Evidence coverage</small><b>86.2%</b><small>2,147 of 2,491 checks</small></div>
    <div class="card kpi"><small>Critical checks failing</small><b>184</b><small>on 97 firewalls</small></div>
    <div class="card kpi"><small>Checks with no evidence</small><b>344</b><small>unknown, not counted as passing</small></div>
  </div>
  <div class="card">
    <div class="fb"><span class="seg"><span class="a">Controls</span><span>Firewalls</span><span>Evidence gaps</span></span><span class="in">Framework: All &#9662;</span><span class="in">Vendor &#9662;</span><span class="in">Severity &#9662;</span><span class="in q">Search control or reference</span><span class="sp seg"><span class="a">Failing &middot; 42</span><span>No evidence &middot; 14</span><span>Passing &middot; 8</span></span></div>
    <table>
      <tr><th>Control</th><th>Vendor</th><th>Reference</th><th>Severity</th><th class="n">Failing firewalls</th><th>Pass &middot; fail &middot; no evidence</th></tr>
      <tr><td><b>Enforce SSH protocol version 2 only</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.5.3</td><td><span class="sev c">Critical</span></td><td class="n">59 of 59</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
      <tr><td><b>Web management enforces TLS 1.2 or greater</b></td><td><span class="v pan">Palo Alto</span></td><td>CIS 1.3.4</td><td><span class="sev c">Critical</span></td><td class="n">38 of 38</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
      <tr><td><b>Restrict administrative access to bastion subnets</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.5.1</td><td><span class="sev c">Critical</span></td><td class="n">22 of 59</td><td><div class="bar"><i class="p" style="width:59%"></i><i class="f" style="width:37.5%"></i><i class="x" style="width:3.5%"></i></div></td></tr>
      <tr><td><b>Enforce password complexity requirements</b><div class="sm">2 vendor variants</div></td><td><span class="v cp">Check Point</span><br><span class="v pan">Palo Alto</span></td><td>CIS 2.1.2<br>CIS 1.2.6</td><td><span class="sev h">High</span></td><td class="n">96 of 97</td><td><div class="bar"><i class="p" style="width:1%"></i><i class="f" style="width:99%"></i></div></td></tr>
      <tr><td><b>Enforce SNMP v3 with authentication and privacy</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.6.1</td><td><span class="sev h">High</span></td><td class="n">14 of 59</td><td><div class="bar"><i class="p" style="width:73%"></i><i class="f" style="width:23.5%"></i><i class="x" style="width:3.5%"></i></div></td></tr>
      <tr><td><b>Legal warning notice on the login banner</b></td><td><span class="v pan">Palo Alto</span></td><td>CIS 1.2.1</td><td><span class="sev md">Medium</span></td><td class="n">38 of 38</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
      <tr><td><b>Audit log rotation and quota limits</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.4.2</td><td><span class="sev l">Low</span></td><td class="n">59 of 59</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
      <tr><td><b>Define the failover communication link</b></td><td><span class="v asa">Cisco ASA</span></td><td>CIS 2.3.1</td><td><span class="sev h">High</span></td><td class="n"><span class="unk">No evidence on 12</span></td><td><div class="bar"><i class="x" style="width:100%"></i></div></td></tr>
      <tr><td><b>Limit administrator TLS to 1.2 or greater</b></td><td><span class="v ftn">FortiGate</span></td><td>CIS 1.3.4</td><td><span class="sev h">High</span></td><td class="n">0 of 9</td><td><div class="bar"><i class="p" style="width:100%"></i></div></td></tr>
    </table>
    <div class="ft"><span>1&ndash;9 of 64 controls</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
  </div>
</section>

<!-- HA AND FAILOVER -->
<section class="scr p5">
  <div class="ph"><div><h1>Operations</h1><p>36 of 45 clusters ready: 31 can fail over now, 5 readiness only &middot; 7 blocked &middot; 2 unknown</p></div>
    <div class="r"><span class="age">Newest check 3 h ago &middot; job window open now</span><button class="btn">Collection schedules</button></div></div>
  <div class="tabs"><span class="a">HA and failover</span><span>Jobs</span><span>Device health</span><span>Policy installation</span><span>Static routes</span><span>Script execution</span><span>Event trigger</span></div>
  <div class="card">
    <div class="fb"><span class="seg"><span class="a">All &middot; 45</span><span>Can fail over now &middot; 31</span><span>Readiness only &middot; 5</span><span>Blocked &middot; 7</span><span>Unknown &middot; 2</span></span><span class="in q">Search cluster or member</span><span class="in">Vendor &#9662;</span><button class="btn sp">Export CSV</button></div>
    <table>
      <tr><th>Cluster</th><th>Vendor</th><th>Mode</th><th>Active</th><th>Standby</th><th>Readiness</th><th>Blocking checks</th><th>Checked</th></tr>
      <tr><td class="id">CLS-ROMEO-01</td><td><span class="v cp">Check Point</span></td><td class="nw">High availability</td><td class="id">FW-ROMEO-01-M1</td><td class="id">FW-ROMEO-01-M2</td><td><span class="m ok">Ready</span></td><td>10 of 11 passed<div class="sm">1 not evaluated</div></td><td class="nw">3 h ago</td></tr>
      <tr><td class="id">CLS-ALPHA-01</td><td><span class="v cp">Check Point</span></td><td class="nw">VSX &middot; 2 virtual systems</td><td class="id">FW-ALPHA-01-M1</td><td class="id">FW-ALPHA-01-M2</td><td><span class="m ok">Ready</span></td><td>9 of 10 passed<div class="sm">1 not evaluated</div></td><td class="nw">4 h ago</td></tr>
      <tr><td class="id">CLS-BRAVO-08</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Active/passive</td><td class="id">FW-BRAVO-08-M1</td><td class="id">FW-BRAVO-08-M2</td><td><span class="m ok">Ready</span></td><td>7 of 7 passed</td><td class="nw">4 h ago</td></tr>
      <tr><td class="id">CLS-CHARLIE-05</td><td><span class="v cp">Check Point</span></td><td class="nw">VSX &middot; 2 virtual systems</td><td class="id">FW-CHARLIE-05-M1</td><td class="id">FW-CHARLIE-05-M2</td><td><span class="m ok">Ready</span></td><td>8 of 9 passed<div class="sm">1 warning: installed policy parity</div></td><td class="nw">3 h ago</td></tr>
      <tr><td class="id">CLS-TITAN-08</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Active/passive</td><td class="id">FW-TITAN-08-M1</td><td class="id">FW-TITAN-08-M2</td><td><span class="m bad">Not ready</span></td><td>5 of 7 passed<div class="sm">Failed: configuration sync</div></td><td class="nw">3 h ago</td></tr>
      <tr><td class="id">CLS-JULIET-09</td><td><span class="v cp">Check Point</span></td><td class="nw">High availability</td><td class="id">FW-JULIET-09-M1</td><td class="id">FW-JULIET-09-M2</td><td><span class="m bad">Not ready</span></td><td>9 of 11 passed<div class="sm">Failed: cluster IP table</div></td><td class="nw">4 h ago</td></tr>
      <tr><td class="id">CLS-YANKEE-02</td><td><span class="v asa">Cisco ASA</span></td><td class="nw">Active/standby</td><td class="id">FW-YANKEE-02-M1</td><td class="id">FW-YANKEE-02-M2</td><td>Readiness only</td><td>6 of 6 passed<div class="sm">Failover action not available for this vendor</div></td><td class="nw">3 h ago</td></tr>
      <tr><td class="id">CLS-UNIFORM-09</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Active/passive</td><td class="id">FW-UNIFORM-09-M1</td><td><span class="unk">UNKNOWN</span></td><td><span class="unk">UNKNOWN</span></td><td>Collection failed<div class="sm">Not a failed cluster: the standby member could not be read</div></td><td class="nw">3 h ago</td></tr>
    </table>
    <div class="ft"><span>1&ndash;8 of 45 clusters</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
  </div>
</section>
</main></div>
</body></html>
```

### Alternative B — "Ledger"

```html
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Overwatch UI revision - Alternative B</title>
<style>
*{box-sizing:border-box}
:root{--line:#c9cfd8;--row:#eceff3;--ink:#171b22;--mut:#5f6978;--hint:#8a93a1;--acc:#0b6e80;--accbg:#e3f1f4;--accink:#084f5c;--ctl:#c3cad4}
body{margin:0;font:13px/20px system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:var(--ink);background:#fff;font-variant-numeric:tabular-nums}
a{color:var(--acc);text-decoration:none}
input[name=s]{position:absolute;opacity:0;pointer-events:none}
.app{display:grid;grid-template-columns:216px minmax(0,1fr);min-height:100vh}
.rail{background:#101a29;color:#b9c3d1;padding:12px 0;display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:8px;padding:4px 16px 16px;font-size:14px;font-weight:600;color:#fff;letter-spacing:.01em}
.brand i{width:18px;height:18px;border-radius:3px;background:#2fa8bd}
.nv{display:flex;align-items:center;gap:10px;min-height:32px;padding:6px 16px;border-left:3px solid transparent;line-height:18px}
.nv svg{width:15px;height:15px;flex:none;stroke:currentColor;fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
.nv em{margin-left:auto;font-style:normal;color:#6f7c8f;font-size:10px}
.sub{display:none;padding:2px 0 6px}
.sub span{display:block;height:28px;line-height:28px;padding:0 16px 0 41px;border-left:3px solid transparent;color:#9aa6b6;white-space:nowrap}
#s3:checked~.app .g3 .sub,#s4:checked~.app .g4 .sub,#s5:checked~.app .g5 .sub{display:block}
#s1:checked~.app .n1,#s2:checked~.app .n2,#s3:checked~.app .n3,#s4:checked~.app .n4,#s5:checked~.app .n5{background:rgba(255,255,255,.07);color:#fff;border-left-color:#2fa8bd}
.rf{margin-top:auto;border-top:1px solid #243247;padding:10px 16px 2px;display:flex;align-items:center;gap:8px;font-size:12px}
.rf b{font-weight:500;padding:0 6px;border:1px solid #3a4a61;border-radius:2px;color:#d6dde7;line-height:18px}
.main{min-width:0;padding:0 24px 40px}
.mock{display:flex;align-items:center;gap:6px;height:36px;font-size:12px;color:var(--hint);border-bottom:1px dashed var(--ctl)}
.mock label{padding:0 8px;border-radius:2px;cursor:pointer;color:var(--mut);border:1px solid transparent}
#s1:checked~.app label[for=s1],#s2:checked~.app label[for=s2],#s3:checked~.app label[for=s3],#s4:checked~.app label[for=s4],#s5:checked~.app label[for=s5]{border-color:var(--ctl);color:var(--ink)}
.scr{display:none}
#s1:checked~.app .p1,#s2:checked~.app .p2,#s3:checked~.app .p3,#s4:checked~.app .p4,#s5:checked~.app .p5{display:block}
.ph{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:14px 0 12px;border-bottom:1px solid var(--ink)}
.ph h1{margin:0;font-size:18px;line-height:24px;font-weight:600;display:inline}
.ph p{display:inline;margin:0 0 0 14px;color:var(--mut)}
.ph .r{display:flex;align-items:center;gap:12px;white-space:nowrap}
.age{font-size:12px;color:var(--mut)}
.btn{height:28px;padding:0 10px;border:1px solid var(--ctl);border-radius:3px;background:#fff;font:inherit;font-weight:500;color:var(--ink)}
.btn.pr{background:var(--acc);border-color:var(--acc);color:#fff}
.scope{display:inline-flex;align-items:center;height:24px;padding:0 8px;border:1px solid var(--ctl);border-radius:3px;font-size:13px;font-weight:500;margin-left:10px;vertical-align:2px}
.tabs{display:flex;gap:0;border-bottom:1px solid var(--line)}
.tabs span{padding:8px 14px;color:var(--mut);border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.tabs .a{color:var(--ink);font-weight:600;border-color:var(--acc)}
.sec{margin-top:20px}
.hd{display:flex;align-items:baseline;justify-content:space-between;gap:12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.hd h2{margin:0;font-size:14px;line-height:20px;font-weight:600}
.hd small{color:var(--mut);font-size:12px}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border-bottom:1px solid var(--line)}
.kpi{padding:12px 16px;border-left:1px solid var(--row)}
.kpi:first-child{border-left:0;padding-left:0}
.kpi small{display:block;color:var(--mut);font-size:12px;line-height:16px}
.kpi b{display:block;font-size:22px;line-height:28px;font-weight:600;margin:2px 0}
.kpi b i{font-style:normal;font-size:13px;font-weight:400;color:var(--mut)}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-weight:600;font-size:11px;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);padding:8px 10px 6px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:6px 10px;border-bottom:1px solid var(--row);vertical-align:top}
th:first-child,td:first-child{padding-left:0}
.n{text-align:right}
.id{white-space:nowrap;font-weight:600}
.nw{white-space:nowrap}
.sm{color:var(--mut);font-size:12px}
tr.sel td{background:var(--accbg)}
tr.sel td:first-child{padding-left:8px;box-shadow:inset 3px 0 0 var(--acc)}
.m{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.m:before{content:"";width:7px;height:7px;background:#9aa3b0}
.m.ok:before{background:#0ca30c}.m.bad:before{background:#d03b3b}.m.warn:before{background:#e2a514}
.unk{display:inline-block;padding:0 6px;border-radius:2px;border:1px solid #d0d6de;font-size:12px;line-height:16px;color:#4a5361;white-space:nowrap;background:repeating-linear-gradient(135deg,#f6f7f9 0 4px,#dde1e7 4px 5px)}
.sev{display:inline-block;min-width:58px;text-align:center;padding:0 6px;border-radius:2px;font-size:11px;line-height:16px;font-weight:600;letter-spacing:.03em;text-transform:uppercase;border:1px solid transparent}
.sev.c{background:#c93434;color:#fff}.sev.h{border-color:#c93434;color:#b02a2a}.sev.md{background:#fdf1d6;color:#8a5a00}.sev.l{background:#eceff3;color:#4a5361}
.v{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.v:before{content:"";width:3px;height:12px;background:#7a8494}
.v.cp:before{background:#c2338a}.v.pan:before{background:#d9731a}.v.asa:before{background:#0a7f96}.v.ftn:before{background:#6b7a1f}
.fb{display:flex;align-items:center;gap:8px;padding:10px 0}
.in{display:inline-flex;align-items:center;height:28px;padding:0 8px;border:1px solid var(--ctl);border-radius:3px;color:var(--mut);white-space:nowrap}
.in.q{min-width:220px;color:var(--hint)}
.seg{display:inline-flex;border:1px solid var(--ctl);border-radius:3px;overflow:hidden}
.seg span{padding:0 10px;height:26px;line-height:26px;border-right:1px solid var(--ctl);color:var(--mut);white-space:nowrap}
.seg span:last-child{border-right:0}
.seg .a{background:var(--ink);color:#fff;font-weight:500}
.sp{margin-left:auto}
.split{display:grid;grid-template-columns:minmax(0,1fr) 400px;gap:24px;align-items:start}
.side{background:#f7f8fa;border-left:1px solid var(--line);padding:14px 16px;margin-top:10px}
.side h2{margin:0;font-size:15px;line-height:22px;font-weight:600}
.side .tabs span{padding:8px 10px}
.side .tabs span:first-child{padding-left:0}
.kv{display:grid;grid-template-columns:140px minmax(0,1fr);margin:6px 0 10px}
.kv dt,.kv dd{margin:0;padding:6px 0;border-bottom:1px solid #e3e7ec}
.kv dt{color:var(--mut)}
.bar{display:flex;height:6px;overflow:hidden;background:#eceff3;width:220px;margin-top:7px}
.bar i{display:block}
.bar .p{background:#0ca30c}.bar .f{background:#d03b3b}.bar .x{background:repeating-linear-gradient(135deg,#f6f7f9 0 3px,#aeb6c1 3px 4px)}
.ft{display:flex;justify-content:space-between;align-items:center;padding:8px 0;color:var(--mut);font-size:12px}
.mono{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.note{color:var(--mut);font-size:12px;margin:10px 0 0}
</style></head>
<body>
<svg width="0" height="0" style="position:absolute"><defs>
<symbol id="i1" viewBox="0 0 16 16"><rect x="2" y="2" width="5" height="5"/><rect x="9" y="2" width="5" height="5"/><rect x="2" y="9" width="5" height="5"/><rect x="9" y="9" width="5" height="5"/></symbol>
<symbol id="i2" viewBox="0 0 16 16"><rect x="2" y="3" width="12" height="8"/><path d="M6 14h4M8 11v3"/></symbol>
<symbol id="i3" viewBox="0 0 16 16"><path d="M4 2h6l3 3v9H4zM6 8h5M6 11h5"/></symbol>
<symbol id="i4" viewBox="0 0 16 16"><path d="M8 2l5 2v4c0 3-2 5-5 6-3-1-5-3-5-6V4zM6 8l1.5 1.5L10 7"/></symbol>
<symbol id="i5" viewBox="0 0 16 16"><path d="M8 10V3M5 6l3-3 3 3M3 11v2h10v-2"/></symbol>
<symbol id="i6" viewBox="0 0 16 16"><path d="M2 8h3l2-4 3 8 2-4h2"/></symbol>
<symbol id="i7" viewBox="0 0 16 16"><path d="M4 2h8v12H4zM6.5 11V9M8 11V6M9.5 11V8"/></symbol>
<symbol id="i8" viewBox="0 0 16 16"><path d="M3 5h10M3 11h10"/><circle cx="6" cy="5" r="1.6"/><circle cx="10" cy="11" r="1.6"/></symbol>
<symbol id="i9" viewBox="0 0 16 16"><circle cx="8" cy="8" r="2.2"/><path d="M8 2v2M8 12v2M2 8h2M12 8h2M3.8 3.8l1.4 1.4M10.8 10.8l1.4 1.4M3.8 12.2l1.4-1.4M10.8 5.2l1.4-1.4"/></symbol>
</defs></svg>
<input type="radio" name="s" id="s1" checked><input type="radio" name="s" id="s2"><input type="radio" name="s" id="s3"><input type="radio" name="s" id="s4"><input type="radio" name="s" id="s5">
<div class="app">
<nav class="rail" aria-label="Main">
  <div class="brand"><i></i>OVERWATCH</div>
  <div class="nv n1"><svg><use href="#i1"/></svg>Overview</div>
  <div class="nv n2"><svg><use href="#i2"/></svg>Devices</div>
  <div class="g3"><div class="nv"><svg><use href="#i3"/></svg>Policy and changes<em>&#9662;</em></div>
    <div class="sub"><span class="n3">Policy</span><span>Trace</span><span>Changes</span><span>Rule object usage</span><span>Zone matrix</span><span>Cutover impact</span></div></div>
  <div class="g4"><div class="nv"><svg><use href="#i4"/></svg>Compliance and security<em>&#9662;</em></div>
    <div class="sub"><span class="n4">Compliance</span><span>Lifecycle and security</span></div></div>
  <div class="nv"><svg><use href="#i5"/></svg>Backups</div>
  <div class="g5"><div class="nv"><svg><use href="#i6"/></svg>Operations<em>&#9662;</em></div>
    <div class="sub"><span class="n5">HA and failover</span><span>Jobs</span><span>Device health</span><span>Policy installation</span><span>Static routes</span><span>Script execution</span><span>Event trigger</span></div></div>
  <div class="nv"><svg><use href="#i7"/></svg>Reports</div>
  <div class="nv"><svg><use href="#i8"/></svg>Tools<em>&#9662;</em></div>
  <div class="nv"><svg><use href="#i9"/></svg>Administration<em>&#9662;</em></div>
  <div class="rf"><b>Masked view</b><span>aiview</span></div>
</nav>
<main class="main">
<div class="mock">Mockup screens: <label for="s1">Overview</label><label for="s2">Devices</label><label for="s3">Policy</label><label for="s4">Compliance</label><label for="s5">HA and failover</label></div>

<!-- OVERVIEW -->
<section class="scr p1">
  <div class="ph"><div><h1>Overview</h1><p>136 enrolled devices in 45 clusters and 46 standalone units</p></div>
    <div class="r"><span class="age">Evidence read 16 h ago &middot; 2026-12-07 16:14 GMT+3</span><button class="btn">Export summary</button></div></div>
  <div class="kpis">
    <div class="kpi"><small>Enrolled devices</small><b>136</b><small>45 clusters &middot; 9 management servers</small></div>
    <div class="kpi"><small>Clusters ready for failover</small><b>36 <i>of 45</i></b><small>7 blocked &middot; 2 unknown</small></div>
    <div class="kpi"><small>Backup targets with a stored backup</small><b>129 <i>of 131</i></b><small>2 never backed up</small></div>
    <div class="kpi"><small>Devices read in the last 24 h</small><b>134 <i>of 136</i></b><small>2 not read for over 72 h</small></div>
  </div>
  <div class="sec">
    <div class="hd"><h2>Needs attention</h2><small>4 act now &middot; 5 review &middot; 2 watch</small></div>
    <table>
      <tr><th style="width:92px">Priority</th><th>Finding</th><th>Affected</th><th>Evidence</th><th></th></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>7 HA clusters are not ready for failover</b> <span class="sm">&middot; failed checks: configuration sync, cluster IP table</span></td><td class="nw">CLS-TITAN-08, CLS-JULIET-09 <span class="sm">+5 more</span></td><td class="nw">Checked 3 h ago</td><td class="nw"><a href="#">HA and failover</a></td></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>2 backup targets have no stored backup</b></td><td class="nw">FW-BEACON-02, FW-BEACON-05</td><td class="nw">Never backed up</td><td class="nw"><a href="#">Backups</a></td></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>62 devices are affected by an actively exploited advisory</b></td><td class="nw">FW-XRAY-04, FW-DELTA-02 <span class="sm">+60 more</span></td><td class="nw">Advisories 12 h old</td><td class="nw"><a href="#">Lifecycle</a></td></tr>
      <tr><td><span class="m bad">Act now</span></td><td><b>97 firewalls fail at least one critical check</b> <span class="sm">&middot; most widespread: SSH protocol version 2 only</span></td><td class="nw">FW-GOLF-02, FW-WHISKEY-04 <span class="sm">+95 more</span></td><td class="nw">Evaluated 16 h ago</td><td class="nw"><a href="#">Compliance</a></td></tr>
      <tr><td><span class="m warn">Review</span></td><td><b>24 jobs failed in the last 24 h</b> <span class="sm">&middot; most common: Palo Alto API key could not be generated (10)</span></td><td class="nw">FW-UNIFORM-09-M2, FW-KILO-01-M1 <span class="sm">+1 more</span></td><td class="nw">Latest 4 h ago</td><td class="nw"><a href="#">Jobs</a></td></tr>
      <tr><td><span class="m warn">Review</span></td><td><b>2 devices have not been read for over 72 h</b></td><td class="nw">FW-ALPHA-09, FW-ALPHA-03</td><td class="nw">Oldest read 6 d ago</td><td class="nw"><a href="#">Devices</a></td></tr>
    </table>
    <div class="ft"><span>Showing 6 of 11</span><a href="#">Show all 11</a></div>
  </div>
  <div class="sec">
    <div class="hd"><h2>Compliance by framework</h2><small>Technical checks, not an audit certification &middot; evaluated 16 h ago</small></div>
    <table>
      <tr><th>Framework</th><th class="n">Evidenced checks passing</th><th class="n">No evidence</th><th style="width:46%">Pass &middot; fail &middot; no evidence</th></tr>
      <tr><td><b>CIS Benchmark</b></td><td class="n">40.4%</td><td class="n">13.8%</td><td><div class="bar" style="width:100%"><i class="p" style="width:34.8%"></i><i class="f" style="width:51.4%"></i><i class="x" style="width:13.8%"></i></div></td></tr>
      <tr><td><b>NIST SP 800-53</b></td><td class="n">41.2%</td><td class="n">14.0%</td><td><div class="bar" style="width:100%"><i class="p" style="width:35.4%"></i><i class="f" style="width:50.6%"></i><i class="x" style="width:14%"></i></div></td></tr>
      <tr><td><b>PCI-DSS v4.0.1</b></td><td class="n">34.4%</td><td class="n">17.0%</td><td><div class="bar" style="width:100%"><i class="p" style="width:28.6%"></i><i class="f" style="width:54.4%"></i><i class="x" style="width:17%"></i></div></td></tr>
      <tr><td><b>Financial baseline</b></td><td class="n">36.8%</td><td class="n">12.7%</td><td><div class="bar" style="width:100%"><i class="p" style="width:32.1%"></i><i class="f" style="width:55.2%"></i><i class="x" style="width:12.7%"></i></div></td></tr>
    </table>
  </div>
</section>

<!-- DEVICES -->
<section class="scr p2">
  <div class="ph"><div><h1>Devices</h1><p>136 enrolled &middot; 134 read in the last 24 h &middot; 2 not read for over 72 h</p></div>
    <div class="r"><span class="age">Newest read 4 h ago</span><button class="btn">Export inventory</button></div></div>
  <div class="tabs"><span class="a">Device list</span><span>Fleet summary</span></div>
  <p class="note">Your role can view devices. Collecting and adding devices needs the Operation Admin role.</p>
  <div class="split">
    <div>
      <div class="fb"><span class="in q">Search device or cluster</span><span class="in">Vendor &#9662;</span><span class="in">Form &#9662;</span><span class="in">State &#9662;</span></div>
      <table>
        <tr><th>Device or cluster</th><th>Vendor</th><th>Form</th><th>Version</th><th>Evidence age</th><th>State</th></tr>
        <tr class="sel"><td class="id">CLS-ROMEO-01</td><td><span class="v cp">Check Point</span></td><td class="nw">Cluster &middot; 2 members</td><td>R81.20</td><td class="nw">4 h</td><td><span class="m ok">Ready</span></td></tr>
        <tr><td class="id">CLS-ALPHA-01</td><td><span class="v cp">Check Point</span></td><td class="nw">VSX cluster &middot; 2 VS</td><td>R81.20</td><td class="nw">4 h</td><td><span class="m ok">Ready</span></td></tr>
        <tr><td class="id">CLS-BRAVO-07</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Cluster &middot; 4 vsys</td><td>12.1.7-h15</td><td class="nw">4 h</td><td><span class="m bad">Not ready</span></td></tr>
        <tr><td class="id">FW-TANGO-04</td><td><span class="v cp">Check Point</span></td><td class="nw">Standalone gateway</td><td>R82</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-JULIET-06</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Standalone gateway</td><td>11.1.10-h7</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-BRAVO-02</td><td><span class="v asa">Cisco ASA</span></td><td class="nw">Standalone gateway</td><td>9.18(4)50</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-KILO-03</td><td><span class="v ftn">FortiGate</span></td><td class="nw">Standalone gateway</td><td>v7.4.13</td><td class="nw">4 h</td><td>Read</td></tr>
        <tr><td class="id">FW-ALPHA-09</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Standalone gateway</td><td>11.1.13-h12</td><td class="nw">6 d</td><td><span class="m warn">Stale</span></td></tr>
        <tr><td class="id">FW-BRAVO-06</td><td><span class="v">Radware</span></td><td class="nw">Appliance</td><td><span class="unk">Not reported</span></td><td class="nw">4 h</td><td>Read</td></tr>
      </table>
      <div class="ft"><span>1&ndash;9 of 136</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
    </div>
    <aside class="side">
      <div class="hd" style="border:0;padding:0"><h2>CLS-ROMEO-01</h2><span class="m ok">Ready</span></div>
      <div class="sm"><span class="v cp">Check Point</span> &middot; ClusterXL high availability</div>
      <div class="tabs" style="margin-top:8px"><span class="a">Summary</span><span>Members</span><span>Interfaces</span><span>Routing</span><span>More &#9662;</span></div>
      <dl class="kv">
        <dt>Active member</dt><dd class="id">FW-ROMEO-01-M1</dd>
        <dt>Standby member</dt><dd class="id">FW-ROMEO-01-M2</dd>
        <dt>Software</dt><dd>R81.20 &middot; Jumbo Take 119</dd>
        <dt>Appliance</dt><dd>29200</dd>
        <dt>Management address</dt><dd class="mono">192.0.2.41</dd>
        <dt>Failover readiness</dt><dd>10 of 11 blocking checks passed<div class="sm">1 not evaluated: installed policy parity</div></dd>
        <dt>State sync</dt><dd><span class="unk">UNKNOWN</span> <span class="sm">not collected in the last read</span></dd>
        <dt>Latest backup</dt><dd>13 h ago &middot; 721.3 MB</dd>
        <dt>Configuration read</dt><dd>16 h ago &middot; no change since the previous read</dd>
      </dl>
      <a href="#">Open the full device page</a>
    </aside>
  </div>
</section>

<!-- POLICY -->
<section class="scr p3">
  <div class="ph"><div><h1>Policy<span class="scope">POL-ECHO-531 &#9662;</span></h1><p>DOM-PAPA-01 on FW-JULIET-01 (Panorama) &middot; 884 rules &middot; 3 targets</p></div>
    <div class="r"><span class="age">Snapshot read 4 h ago &middot; 2026-12-07 12:03 GMT+3</span><button class="btn">Export rules</button></div></div>
  <div class="tabs"><span class="a">Rules</span><span>Objects</span><span>Hygiene</span><span>Insights</span><span>Changes</span></div>
  <div class="split">
    <div>
      <div class="fb"><span class="in q">Search name, object or address</span><span class="in">Action &#9662;</span><span class="in">Finding &#9662;</span><span class="sp sm">884 rules</span></div>
      <table>
        <tr><th class="n">#</th><th>Rule</th><th>Source</th><th>Destination</th><th>Service</th><th>Action</th><th>Finding</th></tr>
        <tr class="sel"><td class="n">1</td><td class="id">RULE-ZULU-2213</td><td class="nw">ADDR-HOTEL-12</td><td class="nw">ADDR-NOVEMBER-04 <span class="sm">+2 more</span></td><td class="nw">SVC-HTTPS</td><td>Allow</td><td><span class="sev h">High</span></td></tr>
        <tr><td class="n">2</td><td class="id">RULE-NOVEMBER-0418</td><td class="nw">ADDR-KILO-07</td><td class="nw">ADDR-PAPA-31</td><td class="nw">SVC-DNS</td><td>Allow</td><td></td></tr>
        <tr><td class="n">3</td><td class="id">RULE-ECHO-1190</td><td class="nw">Any</td><td class="nw">ADDR-NOVEMBER-04</td><td class="nw">SVC-HTTPS</td><td>Allow</td><td><span class="sev md">Medium</span></td></tr>
        <tr><td class="n">4</td><td class="id">RULE-TANGO-0077</td><td class="nw">ADDR-LIMA-02</td><td class="nw">ADDR-GOLF-15</td><td class="nw">SVC-SSH</td><td>Deny</td><td></td></tr>
        <tr><td class="n">5</td><td class="id">RULE-ALPHA-3051</td><td class="nw">ADDR-HOTEL-12</td><td class="nw">ADDR-OSCAR-09</td><td class="nw">SVC-SMTP</td><td>Allow</td><td><span class="sev l">Low</span></td></tr>
        <tr><td class="n">6</td><td class="id">RULE-SIERRA-0902</td><td class="nw">ADDR-MIKE-20</td><td class="nw">ADDR-PAPA-31</td><td class="nw">SVC-NTP</td><td>Allow</td><td></td></tr>
        <tr><td class="n">7</td><td class="id">RULE-DELTA-1466</td><td class="nw">ADDR-QUEBEC-03</td><td class="nw">ADDR-VICTOR-11</td><td class="nw">SVC-SQL</td><td>Allow</td><td><span class="unk">Not decidable</span></td></tr>
        <tr><td class="n">8</td><td class="id">RULE-YANKEE-0001</td><td class="nw">Any</td><td class="nw">Any</td><td class="nw">Any</td><td>Deny</td><td></td></tr>
      </table>
      <div class="ft"><span>1&ndash;8 of 884</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
    </div>
    <aside class="side">
      <div class="hd" style="border:0;padding:0"><h2>#1 RULE-ZULU-2213</h2><span class="sev h">High</span></div>
      <div class="sm">Rule in POL-ECHO-531</div>
      <dl class="kv">
        <dt>Action</dt><dd>Allow</dd>
        <dt>Source</dt><dd class="id">ADDR-HOTEL-12 <span class="sm mono">198.51.100.0/27</span></dd>
        <dt>Destination</dt><dd><div class="id">ADDR-NOVEMBER-04</div><div class="id">ADDR-NOVEMBER-05</div><div class="id">ADDR-NOVEMBER-06</div></dd>
        <dt>Service</dt><dd>SVC-HTTPS <span class="sm">TCP 443</span></dd>
        <dt>Schedule</dt><dd>Always</dd>
        <dt>Logging</dt><dd>At session end</dd>
        <dt>Permissiveness</dt><dd>Low</dd>
        <dt>Finding</dt><dd>Shadowed by rule #3 RULE-ECHO-1190<div class="sm">Rule #3 matches the same destination and service from any source.</div></dd>
        <dt>Last modified</dt><dd><span class="unk">UNKNOWN</span> <span class="sm">not reported by the management server</span></dd>
        <dt>Installed on</dt><dd><div class="id">FW-ORION-09</div><div class="id">FW-ORION-02</div><div class="id">FW-OSCAR-08</div></dd>
      </dl>
      <a href="#">Open rule history</a> &nbsp;&middot;&nbsp; <a href="#">Trace a flow through this rule</a>
    </aside>
  </div>
</section>

<!-- COMPLIANCE -->
<section class="scr p4">
  <div class="ph"><div><h1>Compliance</h1><p>118 of 122 firewalls assessed &middot; 4 not assessed, shown under Evidence gaps</p></div>
    <div class="r"><span class="age">Evaluated 2026-12-07 15:28 GMT+3</span><button class="btn">Export report</button><button class="btn pr">Re-check</button></div></div>
  <div class="kpis">
    <div class="kpi"><small>Evidenced checks passing</small><b>40.4%</b><small>of 2,147 checks with evidence</small></div>
    <div class="kpi"><small>Evidence coverage</small><b>86.2%</b><small>2,147 of 2,491 checks</small></div>
    <div class="kpi"><small>Critical checks failing</small><b>184</b><small>on 97 firewalls</small></div>
    <div class="kpi"><small>Checks with no evidence</small><b>344</b><small>unknown, not counted as passing</small></div>
  </div>
  <div class="fb"><span class="seg"><span class="a">Controls</span><span>Firewalls</span><span>Evidence gaps</span></span><span class="in">Framework: All &#9662;</span><span class="in">Vendor &#9662;</span><span class="in">Severity &#9662;</span><span class="in q">Search control or reference</span><span class="sp seg"><span class="a">Failing &middot; 42</span><span>No evidence &middot; 14</span><span>Passing &middot; 8</span></span></div>
  <table>
    <tr><th>Control</th><th>Vendor</th><th>Reference</th><th>Severity</th><th class="n">Failing firewalls</th><th>Pass &middot; fail &middot; no evidence</th></tr>
    <tr><td><b>Enforce SSH protocol version 2 only</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.5.3</td><td><span class="sev c">Critical</span></td><td class="n">59 of 59</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
    <tr><td><b>Web management enforces TLS 1.2 or greater</b></td><td><span class="v pan">Palo Alto</span></td><td>CIS 1.3.4</td><td><span class="sev c">Critical</span></td><td class="n">38 of 38</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
    <tr><td><b>Restrict administrative access to bastion subnets</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.5.1</td><td><span class="sev c">Critical</span></td><td class="n">22 of 59</td><td><div class="bar"><i class="p" style="width:59%"></i><i class="f" style="width:37.5%"></i><i class="x" style="width:3.5%"></i></div></td></tr>
    <tr><td><b>Enforce password complexity requirements</b> <span class="sm">&middot; 2 vendor variants</span></td><td><span class="v cp">Check Point</span> &nbsp; <span class="v pan">Palo Alto</span></td><td>CIS 2.1.2, 1.2.6</td><td><span class="sev h">High</span></td><td class="n">96 of 97</td><td><div class="bar"><i class="p" style="width:1%"></i><i class="f" style="width:99%"></i></div></td></tr>
    <tr><td><b>Enforce SNMP v3 with authentication and privacy</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.6.1</td><td><span class="sev h">High</span></td><td class="n">14 of 59</td><td><div class="bar"><i class="p" style="width:73%"></i><i class="f" style="width:23.5%"></i><i class="x" style="width:3.5%"></i></div></td></tr>
    <tr><td><b>Legal warning notice on the login banner</b></td><td><span class="v pan">Palo Alto</span></td><td>CIS 1.2.1</td><td><span class="sev md">Medium</span></td><td class="n">38 of 38</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
    <tr><td><b>Audit log rotation and quota limits</b></td><td><span class="v cp">Check Point</span></td><td>CIS 2.4.2</td><td><span class="sev l">Low</span></td><td class="n">59 of 59</td><td><div class="bar"><i class="f" style="width:100%"></i></div></td></tr>
    <tr><td><b>Define the failover communication link</b></td><td><span class="v asa">Cisco ASA</span></td><td>CIS 2.3.1</td><td><span class="sev h">High</span></td><td class="n"><span class="unk">No evidence on 12</span></td><td><div class="bar"><i class="x" style="width:100%"></i></div></td></tr>
    <tr><td><b>Limit administrator TLS to 1.2 or greater</b></td><td><span class="v ftn">FortiGate</span></td><td>CIS 1.3.4</td><td><span class="sev h">High</span></td><td class="n">0 of 9</td><td><div class="bar"><i class="p" style="width:100%"></i></div></td></tr>
  </table>
  <div class="ft"><span>1&ndash;9 of 64 controls</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
</section>

<!-- HA AND FAILOVER -->
<section class="scr p5">
  <div class="ph"><div><h1>Operations</h1><p>36 of 45 clusters ready: 31 can fail over now, 5 readiness only &middot; 7 blocked &middot; 2 unknown</p></div>
    <div class="r"><span class="age">Newest check 3 h ago &middot; job window open now</span><button class="btn">Collection schedules</button></div></div>
  <div class="tabs"><span class="a">HA and failover</span><span>Jobs</span><span>Device health</span><span>Policy installation</span><span>Static routes</span><span>Script execution</span><span>Event trigger</span></div>
  <div class="fb"><span class="seg"><span class="a">All &middot; 45</span><span>Can fail over now &middot; 31</span><span>Readiness only &middot; 5</span><span>Blocked &middot; 7</span><span>Unknown &middot; 2</span></span><span class="in q">Search cluster or member</span><span class="in">Vendor &#9662;</span><button class="btn sp">Export CSV</button></div>
  <table>
    <tr><th>Cluster</th><th>Vendor</th><th>Mode</th><th>Active</th><th>Standby</th><th>Readiness</th><th>Blocking checks</th><th>Checked</th></tr>
    <tr><td class="id">CLS-ROMEO-01</td><td><span class="v cp">Check Point</span></td><td class="nw">High availability</td><td class="id">FW-ROMEO-01-M1</td><td class="id">FW-ROMEO-01-M2</td><td><span class="m ok">Ready</span></td><td>10 of 11 passed <span class="sm">&middot; 1 not evaluated</span></td><td class="nw">3 h ago</td></tr>
    <tr><td class="id">CLS-ALPHA-01</td><td><span class="v cp">Check Point</span></td><td class="nw">VSX &middot; 2 virtual systems</td><td class="id">FW-ALPHA-01-M1</td><td class="id">FW-ALPHA-01-M2</td><td><span class="m ok">Ready</span></td><td>9 of 10 passed <span class="sm">&middot; 1 not evaluated</span></td><td class="nw">4 h ago</td></tr>
    <tr><td class="id">CLS-BRAVO-08</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Active/passive</td><td class="id">FW-BRAVO-08-M1</td><td class="id">FW-BRAVO-08-M2</td><td><span class="m ok">Ready</span></td><td>7 of 7 passed</td><td class="nw">4 h ago</td></tr>
    <tr><td class="id">CLS-CHARLIE-05</td><td><span class="v cp">Check Point</span></td><td class="nw">VSX &middot; 2 virtual systems</td><td class="id">FW-CHARLIE-05-M1</td><td class="id">FW-CHARLIE-05-M2</td><td><span class="m ok">Ready</span></td><td>8 of 9 passed <span class="sm">&middot; 1 warning: policy parity</span></td><td class="nw">3 h ago</td></tr>
    <tr><td class="id">CLS-TITAN-08</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Active/passive</td><td class="id">FW-TITAN-08-M1</td><td class="id">FW-TITAN-08-M2</td><td><span class="m bad">Not ready</span></td><td>5 of 7 passed <span class="sm">&middot; failed: configuration sync</span></td><td class="nw">3 h ago</td></tr>
    <tr><td class="id">CLS-JULIET-09</td><td><span class="v cp">Check Point</span></td><td class="nw">High availability</td><td class="id">FW-JULIET-09-M1</td><td class="id">FW-JULIET-09-M2</td><td><span class="m bad">Not ready</span></td><td>9 of 11 passed <span class="sm">&middot; failed: cluster IP table</span></td><td class="nw">4 h ago</td></tr>
    <tr><td class="id">CLS-YANKEE-02</td><td><span class="v asa">Cisco ASA</span></td><td class="nw">Active/standby</td><td class="id">FW-YANKEE-02-M1</td><td class="id">FW-YANKEE-02-M2</td><td>Readiness only</td><td>6 of 6 passed <span class="sm">&middot; no failover action for this vendor</span></td><td class="nw">3 h ago</td></tr>
    <tr><td class="id">CLS-UNIFORM-09</td><td><span class="v pan">Palo Alto</span></td><td class="nw">Active/passive</td><td class="id">FW-UNIFORM-09-M1</td><td><span class="unk">UNKNOWN</span></td><td><span class="unk">UNKNOWN</span></td><td>Collection failed <span class="sm">&middot; standby member could not be read</span></td><td class="nw">3 h ago</td></tr>
  </table>
  <div class="ft"><span>1&ndash;8 of 45 clusters</span><span>Rows per page 50 &nbsp; &lsaquo; &nbsp; &rsaquo;</span></div>
</section>
</main></div>
</body></html>
```

---

## Decisions needed from the Product Owner

1. Alternative A or B (I recommend A, with B's stat strip on Operations tabs).
2. Confirm that Completed, Enrolled and On render as neutral text, not green.
3. Approve the ASA `#0a7f96` and FortiGate `#6b7a1f` swatch colours, or name others.
4. Confirm that Delivery plan and the CI/e2e surfaces are not rendered at all for customers (rather than shown locked).
5. Approve freezing the chosen alternative as UI Design Language v2 (lane R0) before any implementation lane opens.
