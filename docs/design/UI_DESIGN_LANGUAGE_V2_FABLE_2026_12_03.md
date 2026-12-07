<!-- RECOVERED PARTIAL 2026-12-07 from the Antigravity session transcript that read this file on 2026-12-03; the original lived only in the deleted worktree nexus-design-policy-ux. 381 of 443 lines recovered. -->
<!-- Argon consultation 2026-12-02T21:47:41Z, model gemini-4-carbon-high, effort high; unaltered output -->

Role: **ENGINEER** (`roles/ENGINEER.md` and `AI_START_HERE.md` read). Following the cold-start reading order next (`AGENTS.md` remainder, `CURRENT_STATE.md`, `AI_HANDOVER.md`, `project/QUEUE.md`, and `docs/design/UI_DESIGN_LANGUAGE.md`) to establish the authoritative baseline for `SESSION START`.
## SESSION START

- **Product baseline**: UI2 (Java/React, repository schema **V278** on `origin/main` `94e11e87` per [CURRENT_STATE.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/CURRENT_STATE.md)); Inventory, Configuration, Compliance, Backups, Operations, Policy, Lifecycle & Security, Packet Analysis, and System Logs operate on masked `aiview` projections; scheduled jobs active per family switch (V203); Cisco ASA and FortiGate identity/HA/readiness live (V209/V210).
- **Engineering baseline**: Active build `NXS-LOCAL-0427` (`AUTOMATED_VALIDATED` as of 2026-11-29); UI design baseline governed by [UI_DESIGN_LANGUAGE.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/UI_DESIGN_LANGUAGE.md) v1 (`FROZEN`, 2026-10-19, amended 2026-11-05).
- **Requested build/task & explicit scope**:
  - **In scope**: `/plan` architecture & design specification for **Overwatch UI Design Language v2** (`docs/design/UI_DESIGN_LANGUAGE.md` v2 evolution), covering M3 color/role discipline, layout/chrome geometry (`56px` rail `< 1600px`, `48px` single-row top bar `>= 1280px`, `ScreenHeader` slot contract, `Estate` view retirement alignment), shared primitive catalog (`ScopeBar`, `ExecutiveStatStrip`, `ResponsiveDataTable`, `DetailDrawer`, `StateEmptyErrorCard`, `SkeletonLoader`, `FilterToolbar`), operator copy/AIView hygiene rules, and a phased Sonnet harmonization & automated enforcement plan (`Ui2ArchitectureTest`, Vitest, `test_html_render_harness.py`).
  - **Out of scope**: Making any source or markdown repository mutations prior to PO plan approval; modifying live FortiGate HA Pair `G1690` or colliding with in-flight feature tracks (`G1687–G1689`, `G1693–G1696`); introducing any backend/device commands or altering evidence semantics.
- **Movement type**: `ARCHITECTURE` / `UI` (Planning phase under `/plan`).
- **Source/tests expected to be inspected**:
  - [UI_DESIGN_LANGUAGE.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/UI_DESIGN_LANGUAGE.md) and the 8 consultation artifacts from `2026-12-02` under `docs/design/`
  - `ui2/frontend/src/theme/m3Theme.ts`, `ui2/frontend/src/theme/tokens.ts`
  - `ui2/frontend/src/shell/*`, `ui2/frontend/src/estate/*` (if still present), `ui2/frontend/src/App.tsx`
  - Representative screens under `ui2/frontend/src/screens/*` (`BackupsScreen`, `LifecycleScreen`, `DeviceHealth`, `Jobs`, `PlatformStatus`, `ZoneMatrix`, `RuleUsageScreen`, `Trace`, `Tools/*`, `DeviceRegistry`, `ScheduledJobs`, `Policy`, `Compliance`, `Changes`)
  - Frontend & Java architecture tests (`ui2/frontend/tests/DesignTokens.test.ts`, `ui2/frontend/tests/DesignLanguageComponents.test.tsx`, `Ui2ArchitectureTest.java`, `tests/test_html_render_harness.py`).
- **Important invariants and risks**:
  - Strict AIView masking law (`FW-TANGO-04`, `CLS-ROMEO-01`, `POLICY-ALPHA`, `192.0.2.x` synthetic examples only; zero real customer/bank/host strings).
  - Fail-closed `UNKNOWN` semantics must never be weakened by `SkeletonLoader` (`UNKNOWN` hatched pill remains mandatory post-load whenever evidence is absent; skeletons apply strictly while `isLoading === true` before initial payload resolution).
  - Existing v1 test hooks (`[data-pill]`, `[data-kpi]`, `[data-state]`, `[data-testid="pagination-footer"]`, etc.) and preview e2e MUI `Alert` constraints (`StatePanel` instead of warning/error `Alert` for non-fatal notices) must remain intact so existing Vitest/Playwright suites stay green during incremental migration.
- **Context intentionally not loaded**: `docs/history/**`, `project/*.json` raw files, `data/`, `output/`, `logs/`, backend collector/worker vendor internals unrelated to UI2 presentation.
- **Recommended model/reasoning tier for next action**: **High** for cross-product `UI_DESIGN_LANGUAGE.md` v2 architecture & contract definition; **Normal (strong)** once frozen for deterministic Slice 1–N component & screen harmonization.
- **Recommended Git lane**: Dedicated `feature/ui-design-language-v2` (or current `nexus-design-policy-ux` worktree branch, verified below) isolated from live `G1690` and in-flight `G1687–G1689` / `G1693–G1696` lanes.
- **Merge-to-`main` gate recommendation**: PO freeze of `UI_DESIGN_LANGUAGE.md` v2 (post Fable 5.2 + Carbon high cross-check), Vitest suite + `DesignTokens` / `DesignLanguageComponents` tests, `Ui2ArchitectureTest`, `test_html_render_harness.py` (if static legacy surfaces touched), `repository_privacy_check.py`, and `git diff --check`.
- **Deployment direction**: `local validation only` for the v2 specification & planning phase (and `staging-like` AIView preview verification once implementation slices run).

---

Governance and project state review is complete. Next, I am inspecting `m3Theme.ts`, `tokens.ts`, `src/shell/`, and workspace branch status to ground the v2 token and chrome contracts in the exact current code.
Finished inspecting `m3Theme.ts`, `tokens.ts`, and the core `src/shell/` components (`NavigationRail`, `TopAppBar`, `ViewModeControl`, `ScreenLayout`, `DataTable`, `KpiCard`, `StatusPill`, `States`, `Timestamp`, `M3Widgets`, `presenters`, `time`). Next, I am reading the eight `2026-12-02` UX redesign consultation reports (`FABLE` + `CARBON`) to align `UI_DESIGN_LANGUAGE.md` v2 and the shared primitive contracts with all recently reviewed screen architectures.
Completed reviewing all eight `2026-12-02` UX consultation reports (`POLICY_UX_TOPNAV_REDESIGN`, `CHANGES_ACTOR_AND_DIFF_UX`, `COMPLIANCE_UX_SIMPLIFICATION`, `OPERATIONS_POLICY_INSTALL_P2_P4` across Fable and Carbon) and mapped the active in-flight worktree lanes (`G1687–G1692`). Next, I am auditing the representative UI2 screens, `estate/` surface, and existing architecture/token test suites (`DesignTokens.test.ts`, `DesignLanguageComponents.test.tsx`, `Ui2ArchitectureTest`, `test_html_render_harness.py`) to locate every concrete audit defect and enforcement hook.
Completed auditing the representative UI2 screens (`BackupScreen`, `LifecycleScreen`, `SystemStatusPanel`, `SystemHealthPanel`, `JobLogsPanel`, `ScheduledJobsPanel`, `StaticRoutePreviewPanel`, `SupportBundlesScreen`, `DiagnosticsScreen`, `TraceScreen`, `RuleUsageScreen`, `DeviceRegistryPanel`, `ZoneMatrixScreen`, `LogFindingCards`, `OverviewScreen`), the 77-file `src/estate/` tree, and the live test/architecture guardrails (`DesignTokens.test.ts`, `DesignLanguageComponents.test.tsx`, `Ui2ArchitectureTest.java`, `NoRoleConditionalRenderingInFrontendTest.java`). Next, I am writing the comprehensive **UI Design Language v2** specification and phased Sonnet harmonization plan artifact.
Wrote the complete UI Design Language v2 architecture specification and 6-slice Sonnet harmonization plan artifact. Next, presenting the artifact link, the four cross-authority findings, and the four bounded Product Owner freeze decisions (`D1`–`D4`).
The complete **UI Design Language v2** architecture specification, shared primitive TypeScript contracts, operator/AIView hygiene rules, automated regression fences, and 6-slice Sonnet harmonization schedule are ready in [ui_design_language_v2_plan.md](file:///Users/OzanDur/.gemini/antigravity-cli/brain/e890fcbf-ac32-4d98-a229-9cfdf862ac71/ui_design_language_v2_plan.md).

### Cross-Authority Findings Flagged (Per [AGENTS.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/AGENTS.md) Authority Hierarchy)

1. **Frozen Navigation Threshold Amendment Needed**: [NAVIGATION_REDESIGN_2026_11_12.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/NAVIGATION_REDESIGN_2026_11_12.md) (`FROZEN`) pins `EXPANDED_BY_DEFAULT_PX = 1280` and `BRAND_BAND_PX = 64` ([NavigationRail.tsx](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/frontend/src/shell/NavigationRail.tsx#L44-L49)). Adopting Option B (`1600px` fold threshold + `48px` single-row [TopAppBar.tsx](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/frontend/src/shell/TopAppBar.tsx)) requires a 2-line amendment recorded alongside freezing [UI_DESIGN_LANGUAGE.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/UI_DESIGN_LANGUAGE.md) v2.
2. **Render Harness Location**: `tests/test_html_render_harness.py` was archived to [test_html_render_harness.py](file:///Users/OzanDur/Codo/nexus-design-policy-ux/history/tests/test_html_render_harness.py) on `2026-11-15` ([pytest.ini](file:///Users/OzanDur/Codo/nexus-design-policy-ux/pytest.ini#L5)) for legacy static HTML. Live UI2 enforcement in the plan uses **Vitest** (`DesignLanguageV2Guardrails.test.tsx`), **Java source fences** (`Ui2DesignLanguageFenceTest.java` alongside [Ui2ArchitectureTest.java](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/architecture-tests/src/test/java/com/securityexpert/nexus/ui2/architecture/Ui2ArchitectureTest.java)), and **Playwright** `1354×969` horizontal-overflow assertions.
3. **`Timestamp` Separator Pin**: [DesignLanguageComponents.test.tsx](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/frontend/tests/DesignLanguageComponents.test.tsx#L227) currently asserts `"2026-10-19 09:00 GMT+3· 4 h ago"` (no space before `·` in [Timestamp.tsx](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/frontend/src/shell/Timestamp.tsx#L50)), which contributes to clipboard/DOM concatenation (`GMT+320 h ago`); Slice 1 normalizes this to `" · "` and updates that assertion.
4. **`Estate` Retirement Scope**: Permanently retiring `Estate` (PO `2026-12-03 00:16`) deletes **77 files** in `ui2/frontend/src/estate/` plus [ViewModeControl.tsx](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/frontend/src/shell/ViewModeControl.tsx) in Slice 2 (sequenced right after `G1687` lands to avoid shell merge conflicts).

---

### Key Product Owner Decisions to Confirm (`D1`–`D4`)

1. **`D1` — Unified Cross-Screen Severity Scale**: Approve `CRITICAL` = `bad` filled, `HIGH` = `bad` outlined (`1px solid m3.error`), `MEDIUM` = `warn`, `LOW` = `neutral` *(Recommended — keeps `attn` strictly for Configuration Alignment `"Difference observed"`)*?
2. **`D2` — `VendorBadge` Swatches for `ASA` & `FTNT`**: Add non-semantic identity swatches (`asa` + `ftnt`) to [m3Theme.ts](file:///Users/OzanDur/Codo/nexus-design-policy-ux/ui2/frontend/src/theme/m3Theme.ts) alongside `cp`/`vsx`/`pan` *(Recommended)*, or keep `ASA`/`FTNT` dots on `m3.outline`?
3. **`D3` — Scoped Diff Color Exception**: Approve the scoped exception in `UI_DESIGN_LANGUAGE.md` v2 allowing `RuleDiff` / `ChangeDiff` (only) to use `ok`/`bad`/`warn` containers paired with `+` / `−` / `~` glyphs and `<ins>` / `<del>` *(Recommended)*?
4. **`D4` — `48px` `TopAppBar` Account Block**: Remove the duplicated inline `displayName + role` two-line stack (already inside `AccountMenu`) while keeping both the `AccountMenu` initials button and a compact `Sign out` button directly visible at `>= 1280px` *(Recommended)*?

---

### Recommended Next Movement & Reasoning Tier

- **Contract Freeze (Slice 0)**: Once `D1`–`D4` are confirmed (and cross-checked with Fable 5.2), write and freeze [UI_DESIGN_LANGUAGE.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/UI_DESIGN_LANGUAGE.md) v2 + the [NAVIGATION_REDESIGN_2026_11_12.md](file:///Users/OzanDur/Codo/nexus-design-policy-ux/docs/design/NAVIGATION_REDESIGN_2026_11_12.md) amendment as a `DOCS` / `ARCHITECTURE` movement at **Normal (strong)** tier.
- **Implementation (Slices 1–5)**: Dispatch `UI` / `IMPLEMENTATION` slices at **Normal (strong)** tier (Claude Sonnet) with unit/fence additions at **Fast/normal** tier (Haiku), keeping live FortiGate HA Pair `G1690` completely untouched. Reply with your decisions on `D1`–`D4` to proceed.

> **[Recovery gap: lines 59-120 of the original were not recovered.]**

- A screen uses `ScreenHeader` or `ScopeBar`, never both.

### 3.4 Height budget for a list screen

Bar 48 + header 48 + stat strip 72 (compact) or 116 (standard) + toolbar 40 + table head 32 + gaps 48. That puts the first data row at about 290 px with a compact strip and about 335 px with a standard strip.

**Rule:** on a `screenType="list"` screen the first data row starts at or above 360 px from the viewport top at 1354 × 969. This is asserted in e2e.

---

## 4. Shared primitive catalog

All live in `ui2/frontend/src/shell/`. Existing test hooks (`data-kpi`, `data-state`, `data-pill`, `pagination-footer`) are kept.

### 4.1 `ScopeBar` (new; Policy, Trace, Rule object usage, Cutover impact)

The slot component the Policy report §3.1 specified. Whichever lane lands first creates it; the contract is:

```ts
interface ScopeBarProps {
  title: string;                       // the h2
  scope: {
    accessibleName: string;            // "Choose policy: POLICY-ALPHA"
    vendor?: VendorKind;
    crumbs: readonly string[];         // source › container › object; the middle truncates first
    count?: string;                    // "9,561 rules"
    expanded: boolean;
    onOpen: () => void;                // the screen owns the picker popover
  } | null;
  emptyScopeLabel: string;             // "Choose a policy · 84 containers"
  facts?: ReactNode;                   // at most four pills or timestamps
  filterChips?: ReactNode;             // removable "Device: FW-TANGO-04 ✕"
  actions?: ReactNode;
  notice?: ReactNode;                  // a second line, only for a warn or bad state
}
```

- 48 px, `scLow` fill on the scope button, `outlineVar` border, `RADIUS.pill`.
- The scope button is `aria-haspopup="dialog"` with `aria-expanded`.
- The evidence-grade statement (`Management intent · not runtime`) is a `fact` in words, never an icon alone.
- An active filter is always visible as a chip.

### 4.2 Stat strip: `KpiRow` and `KpiCard` (evolved; the brief's `ExecutiveStatStrip`)

```ts
interface KpiRowProps { children: ReactNode; ariaLabel?: string; variant?: "standard" | "compact"; }
// KpiCardProps gains:
//   info?: string        — the definition, behind an info icon (replaces header prose)
//   onSelect?: () => void, selected?: boolean   — the tile filters the table below (aria-pressed)
//   breakdown?: ReadonlyArray<{ label: string; value: number | null }>   — a popover for grouped states
```

- **One row, never an orphan.** The grid becomes `repeat(N, minmax(0, 1fr))` with N the child count; the 1180 px cap goes.
- **One to four tiles:** standard or compact. **Five or six:** compact is forced. **Seven or more:** not allowed; a dev-mode warning fires and the lint counts it.
- **Compact tile:** 72 px; label and figure on one line (`TYPE.pageTitle` for the figure), the denominator sentence in the tooltip and the accessible name.
- **Where the other figures go:**
  - States that partition one total are grouped into at most four tiles with a `breakdown` popover (the Operations report's seven states into four).
  - Counts that only filter become count chips in `FilterToolbar`.
  - Lifecycle's 14 cards become four tiles plus chips.
- Below 1100 px the row wraps two by two (compact three by three); never 4 + 1.
- Figures stay neutral. An absent figure is the hatched `UNKNOWN`, as today.

### 4.3 `DataTable` (evolved; the brief's `ResponsiveDataTable`)

```ts
// DataColumn gains:
//   priority?: 1 | 2 | 3      — 1 never hides (default 2)
//   minWidth?: number         — the width below which the column is not useful
//   identity?: boolean        — the row's name column: sticky, nowrap, mono off, title = full value
// DataTableProps gains:
//   loading?: boolean         — skeleton rows (4.6)
//   empty?: ReactNode         — a StatePanel instead of emptyText
//   error?: { title: string; onRetry: () => void; code?: string }
```

- **Fit rule** (a pure function, `fitColumns(columns, width)`, unit-tested):
  - Show every column if the sum of `minWidth` fits the container.
  - Otherwise hide priority 3 from the right, then priority 2.
  - If priority 1 alone does not fit, switch to horizontal scroll with the identity column sticky and a 1 px edge shadow.
- **Hidden columns are stated.** The footer reads `2 columns hidden · Show all`; `Show all` switches to scroll mode. A hidden value is always reachable in the row's `DetailDrawer`.
- **Width comes from a `ResizeObserver` on the container.** With no measurement (jsdom), all columns render, so existing tests are unaffected.
- **Identity column:** `nowrap`, 148 px minimum, 280 px maximum, ellipsis with the full (masked) name in `title`. A name is never wrapped, cut in the middle or re-cased.
- **Pagination:**
  - 50 rows or fewer: no pager; the footer shows the count (`37 targets`).
  - More than 50: pages of 50.
  - `Per page` (50 / 100 / 200) only where the screen offers it, rendered with `SelectField`.
  - `jump` for server-paged lists over 1,000 rows.
- **Sort:** the existing `SortHeaderCell`. One 14 px arrow after the label, `aria-sort` set; an unsorted sortable header shows the arrow on hover and focus only.
- **Numbers** are right-aligned, tabular and formatted by `formatCount`.
- **No MUI `Table*` import outside `shell/DataTable.tsx`.**

### 4.4 `DetailDrawer` (new)

```ts
interface DetailDrawerProps {
  open: boolean; onClose: () => void;
  title: string; overline?: string;           // "Rule 14 · POLICY-ALPHA"
  status?: ReactNode;                         // pills under the title
  size?: "sm" | "md" | "lg";                  // 480 | 720 | 960, each min(100vw, n)
  tabs?: ReadonlyArray<{ id: string; label: string; panel: ReactNode }>;
  actions?: ReactNode;                        // sticky footer; at most one filled
  urlParam?: string;                          // the opaque id written to the address
  onPrev?: () => void; onNext?: () => void;   // step through the list's rows
  children?: ReactNode;
}
```

- Right-hand slide-over, `scLowest`, `e2` shadow, no radius, header 56 px with a close button.
- `role="dialog"`, labelled by the title; focus is trapped and returns to the row.
- `Esc` closes the drawer.
- The address carries an opaque id only, never a name.
- Default `md` (the Compliance report's 720 px); `lg` for diffs and transcripts.
- The list stays visible and scrollable behind it at 1440 px and wider.
- A drawer never opens a second drawer; a deeper object is a link.
- Replaces the direct MUI `Drawer` uses in the `BackupDeviationCard`, `JobTranscriptDrawer`, `RuleUsagePolicyResult` and `PolicyInsightsTab` family. `NavigationRail` keeps its own.

### 4.5 `StatePanel` (evolved; the brief's `StateEmptyErrorCard`)

- **`error` requires `onRetry`.** The props become a discriminated union, so an error card without Retry does not compile. The Retry button is `outlined`. This closes the Static routes dead end.
- **`error` copy:** a human sentence, then `code` in mono. `code` may hold an HTTP status and a correlation id only; never an exception name, enum or path.
- **`empty` requires a next step:** `nextStep` text or `action` with an `href` (the deep-link CTA; Zone matrix `Define zones →`).
- **New variant `no_match`:** `No rows match these filters` with `Clear filters`. It is not `empty`; something exists.
- **`restricted` never offers Retry** (unchanged).
- **Refresh failure with data on screen:** keep the rows and show one `warn` line above the table: `Refresh failed · showing data from 14:02 GMT+3 · Retry`. Data is not replaced by an error card.

### 4.6 `Skeleton` and `Loadable` (new)

```ts
type LoadState<T> =
  | { phase: "loading" }
  | { phase: "ready"; data: T; refreshing?: boolean }
  | { phase: "error"; error: unknown; stale?: T };

<Loadable state={s} skeleton={<Skeleton shape="table" rows={8} />} onRetry={reload}>{(data) => …}</Loadable>
```

- **`UNKNOWN` is a claim about evidence, so it renders only after the read settles.** While `phase` is `loading`, no `UNKNOWN`, no `0`, no "No device to show".
- **After the read settles, fail-closed is unchanged.** An absent value or a failed read is the hatched `UNKNOWN`. The skeleton never times out into a value.
- **Anti-flash timing:** nothing for the first 150 ms; once shown, the skeleton stays at least 300 ms.
- **Refresh keeps the data** and shows a 2 px progress line at the top of the card.
- **Shapes:** `table` (header plus n rows of 32 px), `kpi`, `header`, `text`. Blocks are plain `sc` with a soft pulse; `prefers-reduced-motion` stops it.
- **A skeleton is never hatched;** the hatch means unknown.
- `aria-busy="true"`, `data-skeleton`, a visually hidden `Loading`.
- Under aiview a skeleton never shows a previously cached value.

### 4.7 `SelectField` and action controls

- **`SelectField`** is the only select. A native `<select>` (existing tests keep working) with `appearance: none`, one chevron icon, `RADIUS.pill`, `outline` border, 32 px in toolbars and tables, 40 px in forms.
- The Jobs double chevron is most likely a custom arrow drawn over MUI's own on `TextField select` with `native` (inferred from source, not rendered); one implementation removes the class of bug.
- **Buttons:** `M3Button` only. It gains `size: "md" | "sm"` (40 / 32 px) and `busy`.
- One filled button per screen. All disabled buttons use `DISABLED_STYLE`, whatever the emphasis; this resolves the Trace, Rule object usage and Diagnostics mismatch.
- A link navigates; a button acts. A disabled control states its reason (the existing `lockedReason` and gate suffix).
- **Forms sit in a card** (`scLowest`, `outlineVar`, `RADIUS.card`, 16 px padding) with labels above fields and the actions bottom-right.

### 4.8 `FilterToolbar` (new)

```ts
interface FilterToolbarProps {
  search?: { value: string; onChange: (v: string) => void; placeholder: string };
  selects?: ReadonlyArray<SelectFieldProps>;          // at most three inline
  chips?: ReadonlyArray<{ id: string; label: string; count: number | null; pressed: boolean; onToggle: () => void }>;
  more?: ReactNode;                                   // the "More filters" popover body
  active?: ReadonlyArray<{ label: string; onRemove: () => void }>;   // filters not visible in the row
  result: { shown: number; total: number | null; noun: string };     // "37 of 131 targets"
  actions?: ReactNode;                                // export
  onClear?: () => void;
}
```

- One 40 px row, sticky at the top of the scroll container. Filters apply immediately; there is no Apply button.
- **Count chips are toggles** (`aria-pressed`); with none pressed the list is unfiltered, so there is no `All` chip.
- **Chip count definition:** the number of rows the list would show if that chip alone were pressed, with every other active filter applied. The chip, the KPI tile and the footer read from one model function, so they cannot disagree.
- Chip figures are neutral; pressed is `brand`. A `null` count is the hatched `UNKNOWN`, not `0`.
- Every filter is written to the address through `urlParams.ts`.
- Date and time inputs are entered in display time, carry a visible `GMT+3` suffix and convert through `displayInputToIso`.

---

## 5. Copy, operator hygiene and aiview

### 5.1 Banned in rendered text

| Class | Examples | Instead |
|---|---|---|
| Migration and schema ids | `migration:V203`, `V180` | nothing; a platform fact reads `Database schema up to date` |
| Raw backend enums and snake case | `cp_cluster_failover`, `DATA_UNAVAILABLE`, `OUT_OF_DATE` | `presenters.ts` (`jobTypeLabel`, `statusWord`, reason maps) |
| Internal procedure and contract ids | `cpwd-restart-v1` | a label from `presenters.ts`; the raw id on hover only |
| Repository paths and file names | `docs/design/…`, `*.md`, `*.java`, `project/…` | nothing |
| Internal process words | Product Owner notes, lane ids, `NXS-LOCAL-…`, host register names | nothing; a missing build reads `Build UNKNOWN` |

- **Exempt:** `UNKNOWN`, HA role words, vendor command names on Diagnostics and Script screens where the command is the subject.
- A raw machine value may appear on hover through `<Presented>`, as in v1.
- An unmapped key falls back to sentence case and fails a fixture test, so the map is completed before release.

### 5.2 Formatting (`shell/format.ts`, new; the only place numbers are formatted)

| Kind | Rule | Example |
|---|---|---|
| Count | `formatCount`, en-US grouping | `49,902` |
| Percent | `formatPercent`, one decimal, no space | `41.2%` |
| Ratio | number, `of`, denominator, noun | `123 of 130 targets` |
| Separator | `joinFacts(...)`: space, middle dot, space; skips empty parts | `stored backup · 02:04 · 8 h ago` |
| Instant | `<Timestamp>` only | `2026-12-03 06:49 GMT+3 · 4 h ago` |
| Zone | visible text says `GMT+3`; the IANA name appears only in the account-menu tooltip and in a zone input the operator types | |
| Duration | `formatDuration`; absent is `UNKNOWN` | `3 min 12 s` |

- Screens do not call `formatStamp`, `relativeAge`, `toLocaleString`, `toFixed` or `Intl.*` directly.
- The `GMT+320 h ago` and `readinessto` defects are hand-joined fragments; `Timestamp` and `joinFacts` own the separator so a screen cannot omit it.

### 5.3 aiview integrity (applies to every primitive)

- Fixtures, previews and tests render pseudonyms and `192.0.2.x` only (existing `previewMasking.test.ts`).
- A primitive displays a name exactly as the API returned it: no re-casing, no middle truncation, no derived short form. Ellipsis is visual; `title` holds the same masked string.
- Joins, row keys, drawer addresses and filter parameters use opaque ids, never names.
- Client search and sort operate on the returned (masked) values.
- Export and copy actions emit what is displayed.
- The mask chip is always visible.
- A control the role may not use is not rendered or is locked with its reason; the server remains the authority.

---

## 6. Automated enforcement

### 6.1 `ui2/frontend/tests/designLanguageLint.test.ts` (new, source scan)

It follows the pattern of the existing `noExternalFontsOrUrls.test.ts` and `brandNoLegacyName.test.tsx`, and scans `src/screens`, `src/components` and `src/shell`.

| Rule | Forbidden outside the named owner |
|---|---|
| L1 | `<select`, `component="select"`, `SelectProps={{ native` (owner: `SelectField.tsx`) |
| L2 | `@mui/material/Table*` (owner: `DataTable.tsx`) |
| L3 | `@mui/material/Drawer` (owners: `DetailDrawer.tsx`, `NavigationRail.tsx`) |
| L4 | hex or `rgb(` colour literals (owner: `theme/`) |
| L5 | literal `fontSize`, `borderRadius` (owners: `theme/`, `shell/`) |
| L6 | `m3.error`, `m3.success`, `m3.warning`, `*Ink` (owner: `shell/`) |
| L7 | `toLocaleString(`, `toFixed(`, `Intl.NumberFormat` (owners: `format.ts`, `bytes.ts`) |
| L8 | `Intl.DateTimeFormat`, `formatStamp(`, `relativeAge(`, the literal zone name (owners: `time.ts`, `Timestamp.tsx`) |
| L9 | `@mui/material/Button` (owner: `M3Widgets.tsx`); `CircularProgress` as a panel's loading state |
| L10 | banned-string patterns of 5.1 in string literals and JSX text (comments excluded) |
| L11 | more than six children in a `KpiRow`; a `ScreenHeader` `subtitle` literal over 90 characters |

**Ratchet.** `tests/designLanguageBaseline.json` records today's count per rule and file. The test fails when a count rises, when a file not in the baseline violates, and when a count has fallen but the baseline was not lowered. Slice 1 writes the baseline from the current tree, so it lands green.

Known starting sizes from grep: L2 36 files, L1 about 30 sites, L7 about 80 sites (including `src/estate`, which disappears with the retirement).

### 6.2 Other gates

- **`fitColumns` unit tests** plus a registry test: every list screen exports its column list, and the test asserts the priority-1 `minWidth` sum is at most 1176.
- **Rendered-text test:** mount every preview screen on its fixture and assert `body.textContent` matches none of the banned patterns and none of the join defects (`GMT\+3\d`, a digit directly followed by `h ago`).
- **Enum coverage test:** every enum value in `tests/fixtures/uitest/` resolves through `presenters.ts` without the fallback.
- **Playwright viewport matrix** (existing `e2e/` suites, aiview fixtures) at 1280 × 720, 1354 × 969, 1440 × 900 and 1920 × 1080:
  - no document horizontal scroll;
  - every `[data-no-clip]` element's right edge inside the viewport;
  - first data row at or above 360 px on list screens;
  - with responses delayed 400 ms, no `[data-kpi-word]`, `[data-unknown]` or empty-state card is present before the response.

  jsdom cannot measure layout, so overflow is an e2e gate, not a Vitest one.
- **`Ui2ArchitectureTest`:** one new rule beside `dir8_frontend_is_build_time_only`, reusing `scanForForbiddenTokens`. It checks that the lint test and its baseline exist, that `src/estate` and `ViewModeControl` do not exist after the retirement, and repeats L1 as a hard ban once its baseline reaches zero. The Java rule guards against the Vitest file being deleted.
- **`tests/test_html_render_harness.py`:** this track changes `ui2/frontend` only. The constitution requires the harness green when a payload builder or `tests/fixtures/uitest/` changes, and the enum coverage test may add fixture values, so run it in those slices. I did not check whether the harness renders `ui2` screens.

---

## 7. Phased harmonization plan

Every slice is one revertible commit set, adds no device command and leaves existing tests green. Suggested tier: Sonnet throughout, Haiku for test-only follow-ups; a higher tier only for the Slice 2 shell review.

**Do-not-touch boundary (file ownership, pending the G-number mapping in C4).** This track does not edit:

- **Policy lane:** `PolicyScreen`, `PolicyRuleViewer`, `PolicyDomainTabs`, `PolicyObjectSearch`, `PolicyHygiene*`, `PolicyInsights*`, `PolicyChangesTab`.
- **Changes lane:** `ChangesScreen`, `ChangeFeedPanel`, `ChangeDiff`.
- **Compliance lane:** `ComplianceScreen`, `ComplianceGuidance`.
- **Operations policy-install lane:** `PolicyInstallMonitoringPanel`.
- **FortiGate HA pair and failover:** `screens/failover/*`, `CpFailoverPanel`, `HaReadinessList`, `HaPairLine`.

Those lanes consume the primitives; their baseline counts fall when they ship.

| Slice | Scope | Files | Depends on |
|---|---|---|---|
| **S0** | Estate retirement (already decided): remove `src/estate/`, `ViewModeControl`, the switcher. | `src/estate/`, `shell/ViewModeControl.tsx`, `TopAppBar.tsx`, their tests | — |
| **S1** | Primitives and lint, no screen migration: `format.ts`, `SelectField`, `Skeleton`/`Loadable`, `DetailDrawer`, `FilterToolbar`, `ScopeBar` (if not yet created); additive props on `DataTable`, `KpiRow`/`KpiCard`, `StatePanel`, `M3Button`, `M3Tabs`, `ScreenHeader`; C5–C7 fixes; lint test and baseline; `UI_DESIGN_LANGUAGE.md` v2 text. | `src/shell/*`, `tests/` | D1 |
| **S2** | Shell chrome: 48 px bar, `BRAND_BAND_PX`, 1600 px threshold, `ScreenRoot` padding, viewport-matrix e2e. | `TopAppBar.tsx`, `NavigationRail.tsx`, `ScreenLayout.tsx`, `NavigationRail.test.tsx`, e2e | S0, D2, D3 |
| **S3** | Tables, wave A: Backups, Platform status, Device health, Lifecycle, Device registry, Scheduled jobs, Jobs, Support bundles onto `DataTable` with priorities, `KpiRow` limits, header prose into `info`. | `BackupScreen`, `SystemStatusPanel`, `SystemHealthPanel`, `Lifecycle*`, `DeviceRegistryPanel`, `ScheduledJobsPanel`, `JobLogsPanel`, `SupportBundlesScreen` | S1 |
| **S4** | Loading, empty and error: Overview and Platform status skeletons, Static routes Retry, Zone matrix CTAs. | `OverviewScreen`, `overview/*`, `StaticRoutePreviewPanel`, `zonematrix/*` | S1 |
| **S5** | Controls and forms: Trace, Rule object usage, Diagnostics, Policy snapshot form, Device registry header actions; `SelectField` everywhere outside the boundary. | `TraceScreen`, `RuleUsage*`, `Diagnostic*`, `DeviceLogsPanel`, `DeviceShared` | S1 |
| **S6** | Copy hygiene: presenter entries, banned strings to zero, zone wording, number formatting. | cross-cutting, outside the boundary | S1 |
| **S7** | Drawers and scope: remaining drawers onto `DetailDrawer`; `ScopeBar` on Trace, Rule object usage, Cutover impact. | `BackupDeviationCard`, `JobTranscriptDrawer`, `RuleUsagePolicyResult`, `cutover/*` | S1 |
| **S8** | Administration, Packet analysis (11 native selects), Reports, Sanitizer. | `components/settings/*`, `packetanalysis/*`, `ReportsScreen`, `SanitizerScreen` | S1 |
| **S9** | Close: baseline to zero, delete the baseline file, promote L1–L3 to the Java rule, remove unused older aliases. | tests | all lanes shipped |

**Order and contention.**

- S1 first; S3–S8 are independent of each other and can run as a wave.
- S2 changes the bar height, which Policy's `calc(100dvh - 116px)` depends on, so S2 lands either before the Policy lane's shell slice or in the same commit as its offset change. This is the one real cross-lane coupling.
- `shell/KpiCard.tsx`, `shell/Charts.tsx` and `shell/ScopeBar.tsx` are also named by the Compliance and Policy reports. If those lanes are already dispatched, S1 rebases onto them and only adds what is missing.
- Nothing here touches the FortiGate HA pair work.

**Definition of done per screen slice.**

- Lint counts for its files are zero.
- Viewport matrix green at all four sizes.
- Rendered-text test green.
- aiview screenshots at 1354 × 969, light and dark, attached for PO sign-off.

Status stops at `AUTOMATED_VALIDATED` until that sign-off.

---

## 8. Decisions for the Product Owner

| # | Decision | Recommendation |
|---|---|---|
| D1 | Ratify v2 as the successor of the frozen v1 (v1 marked `SUPERSEDED`), or amend v1 in place. | Amend in place with a dated v2 section; the seven-component table stays valid and tests keep one source. |
| D2 | Raise `EXPANDED_BY_DEFAULT_PX` to 1600 (amends the frozen navigation document). | Yes; same as Policy report D1. |
| D3 | `Sign out`, name and role leave the bar and live in the account menu only. | Yes. If one-click sign-out is wanted, keep only that button; it fits. |
| D4 | Evolve `DataTable`, `KpiRow`, `StatePanel` under their existing names rather than adding the brief's three new names. | Yes. |
| D5 | Stat strip limit: four standard, six compact, never more; the rest become filter chips or a breakdown popover. | Yes. |
| D6 | Formats: `41.2%` without a space, `49,902` with en-US grouping, visible zone always `GMT+3`. | Yes. |
| D7 | Responsive tables hide priority-3 and priority-2 columns with a stated `n columns hidden · Show all`, before falling back to scroll with a sticky name column. | Yes. The alternative is scroll-only, which is simpler but leaves laptops scrolling on most list screens. |
| D8 | Add `RADIUS.dialog = 28` for dialogs, or bring dialogs down to the card radius. | Add the token; it matches what is in use. |

---

**Not verified.** Nothing was rendered or run. Pixel budgets are arithmetic from source constants; bar and height figures are estimates from `sx` values. Adoption and violation counts are grep counts, not a parsed analysis. I did not open most of the audited screens, so the per-screen causes of clipping are inferred from which table implementation each imports. The cause of the Jobs double chevron, whether `PolicyInstallMonitoringPanel`'s path constant is displayed, and whether `test_html_render_harness.py` covers `ui2` are open. The G-numbered lane boundaries could not be checked against the repository.
