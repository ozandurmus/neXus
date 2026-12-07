<!-- Argon consultation 2026-12-07T14:05:11Z, model gemini-4-carbon-high, effort high; unaltered output -->

# Overwatch UI Design Revision — Clean Professional Redesign (2026-12-07)

Status: `DRAFT` (design revision proposal; not implementation authority)  
Role: `ENGINEER` (UI architecture & design consultation; movement: `ARCHITECTURE` / `UI`; recommended tier: `High` to freeze UI Design Language v2, `Normal (strong)` to execute bounded lanes)  
Implementation plan artifact: [ui_design_revision_plan.md](file:///Users/OzanDur/.gemini/antigravity-cli/brain/0d6c36c4-9275-4e00-b68e-5d38193b20d9/ui_design_revision_plan.md)

---

## 1. Diagnosis — Why the Current Product Feels Heavy and Cluttered

Inspecting all 30 deployed `aiview` screenshots ([uirev-shots](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots)) at `1440×900` alongside [ui2/frontend/src](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src) shows that the heaviness comes from **eight concrete structural defects**, not from the breadth of the estate data:

1. **Vertical chrome buries the data before row 1 starts.**
   - [changes.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/changes.jpg) (top `0–1,030 px`): three prose paragraphs, filter chips, two rows of green `Read · 0` pills, an *Automatic reads* card, and a *Last successful read per device* card push the first timeline event below the `900 px` laptop fold — and the page overflows horizontally to `1,700 px`.
   - [inventory_view_lifecycle.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory_view_lifecycle.jpg) (top `0–610 px`): 4 large KPI cards + 11 secondary KPI tiles in 3 rows + a wrapped 2-row filter bar push row 1 to `610 px`, while 11 columns clip at the right edge (`"F"`) and date sub-fields wrap each row to 9 lines (only 4 rows fit on screen).
   - [operations_tab_health.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_health.jpg) (middle band) and [diagnostics.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/diagnostics.jpg) (top left): an 8-line scoring specification paragraph sits above the health table, and Diagnostics prints its title and subtitle twice ([DiagnosticsScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/DiagnosticsScreen.tsx) + [DiagnosticPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/DiagnosticPanel.tsx)).
2. **Cards-inside-cards and broken width caps create visual boxes and ragged right edges.**
   - [overview.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/overview.jpg) (*Fleet* box) and [administration_tab_registry.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_registry.jpg) (table double-nested inside outer cards) draw redundant nested borders.
   - [KpiCard.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/KpiCard.tsx#L67) hardcodes `maxWidth: 1180`, leaving a dead `140 px` gap on the right of [backups.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/backups.jpg), [operations_tab_jobs.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_jobs.jpg), and [operations_tab_health.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_health.jpg), while [administration_tab_scheduled_jobs.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_scheduled_jobs.jpg) stops at `1,130 px` and [administration_tab_platform_status.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_platform_status.jpg) adds drop shadows used nowhere else.
3. **Puffy `40 px` pill buttons and repeated role-lock controls dominate read-only screens.**
   - [M3Widgets.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/M3Widgets.tsx#L65-L80) renders `40 px`-tall `20 px`-radius stadium pills and appends `· Role: not permitted` inside every disabled button. On [inventory.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory.jpg) (header), 3 of 5 massive toolbar pills are locked; on [backups.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/backups.jpg) (table), every row repeats `Target · locked`; on [administration_tab_registry.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_registry.jpg), every row shows a dead checkbox touching the vendor label; on [support_bundles.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/support_bundles.jpg), an uncarded 4-field creation form ends in a dead grey *Collect* button.
4. **Status colour is overused on counts, ages, rule actions, and non-faults — while `UNKNOWN` hatching is invisible.**
   - Green is painted onto `Latest data 16 h ago` ([overview.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/overview.jpg)), `Read · 0` and `read 15 h ago` ([changes.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/changes.jpg)), `3 in sync` ([policy.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/policy.jpg)), `Enabled 0` ([operations_tab_script_execution.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_script_execution.jpg)), and policy `Accept` (live click-through N3, violating D4).
   - Red/amber are painted onto counts (`59 / 59 fail` on [compliance.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/compliance.jpg), KPI figures `62` and `88` on [inventory_view_lifecycle.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory_view_lifecycle.jpg), `over 72 h` donut on [inventory.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory.jpg), `Changed since last` on almost every row of [backups.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/backups.jpg), and a 1% CPU sparkline on [operations_tab_health.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_health.jpg)).
   - `CRITICAL` and `HIGH` render as nearly identical pale pink pills on [compliance.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/compliance.jpg), [inventory_view_lifecycle.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory_view_lifecycle.jpg), and [administration_tab_platform_status.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_platform_status.jpg) (violating D3).
   - On [operations_tab_event_trigger.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_event_trigger.jpg) (top), an unconfigured feature screams a full-width red `GLOBAL HALTED` banner.
   - Meanwhile, `UNKNOWN` pills on [operations_tab_health.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_health.jpg) and [zone_matrix.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/zone_matrix.jpg) look like flat grey pills because [tokens.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/tokens.ts#L85-L109) draws `m3.outlineVar` (`#e3e7ec`) stripes over `m3.scHigh` (`#e3e7ec`) — **zero contrast**.
5. **Identities are truncated at the distinguishing tail or wrapped mid-token.**
   - [backups.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/backups.jpg) (*DEVICE* column) cuts `FW-APOLLO-01-…` and `FW-BRAVO-07…`, hiding `-M1` vs `-M2`.
   - [operations.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations.jpg) (*ROLES* column) wraps every peer mid-name (`Standby: FW-` / `ALPHA-01-M2`); [policy.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/policy.jpg) (*INSTALLATION TARGETS*), [diagnostics.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/diagnostics.jpg), and [support_bundles.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/support_bundles.jpg) split `FW-` / `OSCAR-08` and `FW-` / `HOTEL-08`.
   - With the rail expanded (`248 px`), the Policy rule table clips almost every column (`RULE-NOVE…`, `Acce…`), Device cluster tabs overflow (`Lo…`), `"Compliance and security"` clips to `"Compliance and sec…"` in the rail, and in folded mode (`56 px`) the bottom `masked` badge clips at the left viewport edge.
6. **Raw machine tokens, internal engineering surfaces, and roadmap jargon leak into the operator console.**
   - [administration_tab_platform_status.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_platform_status.jpg) exposes Semgrep/Gitleaks/Trivy findings, repository source paths, and internal registry paths, while a failed `ui2-e2e` test cron job puts an amber `⚠` (`Overwatch degraded`) in the global rail footer of every screen ([PlatformHealthIndicator.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/PlatformHealthIndicator.tsx#L151-L155)).
   - [changes.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/changes.jpg) dumps a raw `PARTIAL_SNAPSHOT` CLI command with UUIDs plus `pan_failover_readiness` and `discovery_run target`; [support_bundles.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/support_bundles.jpg) repeats `CANCELLED (NOT_STARTED_DEVICE_BUSY)` five times in one cell; [zone_matrix.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/zone_matrix.jpg) hardcodes `"IP blocks the bank maintains"` and `CURRENT and COMPLETE`; [operations_tab_policy_install.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_policy_install.jpg) prints `"(Phase 1 — read-only)"`, raw `OUT_OF_DATE` chips with `"-"` counts, an overlapping `"Alltates"` select label, and a bare red error banner without *Retry*.
7. **Font fallback and number/time drift undermine polish.**
   - [m3Theme.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/m3Theme.ts#L175) requests `Roboto` and `JetBrains Mono`, neither of which is bundled in [fonts.css](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/fonts.css), degrading to `Arial` and wide-pitched `Consolas` on Windows laptops (`"1 min  2 s"`). Numbers mix `37333` with `233,714`, `1637.9 MB` with `721.3 MB`, `13.8%` with `14%`, `UTC` with `GMT+3`, and US `mm/dd/yyyy` placeholders.

---

## 2. The Design Language — Principles, Two Alternatives, Tokens & What Is Removed

### Core Principles (Binding Both Alternatives)
1. **Calm light surfaces, one elevation plane**: Never put a card inside a card. Keep zero drop shadows on the page canvas; use `1 px` crisp hairlines and subtle tonal fills so data, not containers, leads the eye.
2. **One restrained accent, strict semantic ink**: Brand cobalt/indigo marks only the single primary CTA, active tab/rail location, and focus ring. Red and green appear **only** on corroborated faults and corroborated passing checks (D3/D4) — never on counts, ages, KPI numerals, `Allow`/`Accept`/`Deny`, or `Low` scope.
3. **Laptop-first density (`1366–1536 px`)**: First table row starts at `≤ 240 px` from the top of the viewport. Every screen works cleanly at `1366×768` and `1440×900` whether the left rail is folded (`56 px`) or expanded (`244 px`), and scales comfortably up to `2560 px`.
4. **Radical evidence honesty**: `UNKNOWN`, `Not evaluated`, and `No evidence` always carry a visible diagonal hatch and a closed-vocabulary reason — never `0`, never `—`, never green. Identities (`FW-TANGO-04-M1`, `CLS-ROMEO-01`, `POL-ECHO-531`, `RULE-ZULU-2213`) are never truncated at the tail or wrapped mid-name.

---

### Two Visible Design Alternatives

| Dimension | **Alternative A — "Crisp Daylight" (Recommended)** | **Alternative B — "Hairline Workbench"** |
|---|---|---|
| **Visual model** | Cool daylight canvas (`#F4F6F9`) with single-layer `#FFFFFF` `1 px`-bordered surface planes (`8 px` radius) and a `#FFFFFF` rail. Refined evolution of the UI v2 preview. | Tinted `#F6F8FA` rail against a pure `#FFFFFF` borderless sheet canvas. Zero card boxes around KPIs or tables; full-bleed horizontal & vertical `1 px` hairlines. |
| **KPI / summary strip** | 4 full-width `1 px`-bordered `#FFFFFF` KPI tiles (`12 px 14 px` pad, `26/30` tabular figure). | Single `54 px` full-bleed horizontal ledger band (`#F9FAFB`) divided by vertical `1 px` hairlines (`21/25` mono tabular figure). |
| **Typography & row density** | `14/20` body, `20/26` page title, `13/18` table cell & mono; **`34 px`** compact rows (`42 px` comfortable) → **16–17 rows** visible at `1440×900`. | `13/18` body, `17/22` inline header title, `12/16` table cell & mono; **`30 px`** workbench rows (`38 px` comfortable) → **20–22 rows** visible at `1440×900`. |
| **Radii & controls** | `8 px` cards & buttons (`32 px` height), `6 px` pills/inputs — crisp enterprise rectangles replacing `40 px` puffy stadium pills. | `4 px` controls & frames (`28 px` button height), `3 px` sharp tags, `2 px` left active bar on selected rail/table rows. |
| **Accent** | Restrained Cobalt `#2B50D8` (`#EAF0FD` soft container, `#1A37A8` ink). | Deep Slate-Navy `#1E40AF` (`#EFF6FF` soft container, `#1E3A8A` ink). |

#### Alternative A ("Crisp Daylight") — Token Specification & Rationale
- **Rationale**: Overwatch spans four screen archetypes (`summary`, `list`, `object` workspace, and `tool` forms). Alternative A's cool `#F4F6F9` ground with single-layer `#FFFFFF` planes gives multi-panel screens (`Overview`, `Devices` cluster workspace, `Trace`, `Reports`) immediate visual grouping without nested boxes, while preserving dark-mode parity via existing `--nx-*` CSS variables in [m3Theme.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/m3Theme.ts).
- **Font stack**: Sans `Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif` (bundle `InterVariable.woff2` + `JetBrainsMono.woff2` in [fonts.css](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/fonts.css) so Windows never falls back to `Arial`/`Consolas`); Mono `"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace`; `font-variant-numeric: tabular-nums` global.
- **Type scale**: `pageTitle` `20 px / 26 px` (`600`, `-0.01em`), `section` `14 px / 20 px` (`600`), `body` `14 px / 20 px` (`400`), `tableCell` & `mono` `12.5–13 px / 18 px` (`400`; `600` on primary identity), `label` `12 px / 16 px` (`500`; `LABEL_UPPER` `11 px / 14 px`, `600`, `0.04em`), `kpiFigure` `26 px / 30 px` (`600` tabular).
- **Spacing & page geometry**: `4 · 8 · 12 · 16 · 20 · 24 px` scale. `ScreenRoot` padding `18 px 24 px 28 px` (`< 1600 px`) / `20 px 32 px 32 px` (`≥ 1600 px`); vertical section gap `14 px` (down from `24 px`); no `maxWidth: 1180` on KPIs or tables (fluid up to `1920 px`, optional `1840 px` outer ceiling on ultra-wide monitors).
- **Light surfaces & borders**: Canvas `#F4F6F9` (`surface`), primary card/rail/drawer `#FFFFFF` (`scLowest`), table head & filter bar `#F8FAFC` (`scLow`), neutral pill & hatch ground `#EEF1F6` (`sc`), hairline `#E2E7EE` (`outlineVar`), control & hatch stripe `#CBD3DF` (`scHighest`), primary ink `#141923`, secondary ink `#525D6F`, muted ink `#7B8698`.
- **Radius & shadow**: `RADIUS = { pill: 6, ctrl: 8, card: 8 }`. Shadow: `none` on all cards/tables/headers; `0 8px 24px rgba(15, 23, 42, 0.10)` strictly on floating menus, popovers, and modal overlays (`e2`).
- **Density modes**: `compact` (`34 px` single-line rows, `10 px` horizontal cell padding) for all tables and list screens; `comfortable` (`42 px` rows, `14–16 px` card padding) for object headers, summary panels, and tool forms.

#### Alternative B ("Hairline Workbench") — Token Specification & Rationale
- **Rationale**: Designed for operators who live inside dense tables (`Policy`, `Compliance`, `HA and failover`, `Jobs`, `Changes`) all day on a `1366–1440 px` laptop. Eliminating card margins, card borders, and vertical gaps recovers an extra `48–70 px` of vertical height and `32 px` of horizontal width, fitting 20+ rows above the fold with zero box clutter.
- **Font stack**: Same self-hosted `Inter` + `JetBrains Mono` stack, tuned one step tighter.
- **Type scale**: `pageTitle` `17 px / 22 px` (`600`, inline with scope metadata), `section` `12.5 px / 18 px` (`600`), `body` `13 px / 18 px` (`400`), `tableCell` `12.5 px / 17 px`, `mono` `12 px / 16 px`, `labelUpper` `10.5 px / 14 px` (`600`, `0.05em`), `kpiFigure` `21 px / 25 px` (`600` mono tabular).
- **Spacing & page geometry**: Zero outer page gutter — full-bleed horizontal bands with `20 px` internal left/right alignment line; `0 px` gap between stacked bands (separated by `1 px solid #E2E8F0`).
- **Light surfaces & borders**: Rail `#F6F8FA`, main sheet `#FFFFFF`, band/header fill `#F9FAFB`, neutral fill `#F1F5F9`, hairline `#E2E8F0`, control border & hatch stripe `#CBD5E1`, primary ink `#0F172A`, secondary ink `#475569`, accent `#1E40AF` (`#EFF6FF` active tint + `2–3 px` left inset bar).
- **Radius, shadow & density**: `RADIUS = { pill: 3, ctrl: 4, card: 4 }`; shadow `none` everywhere except floating popovers; `compact` `30 px` rows, `comfortable` `38 px` rows.

---

### Shared Semantic Status, Severity (D3/D4) & Vendor Identity Swatch (D5) Tokens

| Token / Class | Light Bg / Border | Light Ink | Strict Usage Rule (PO Decisions D3, D4, D5 & `AGENTS.md`) |
|---|---|---|---|
| `CRITICAL` (`badSolid`) | `#CC2E2E` fill, `none` | `#FFFFFF` | **D3**: Critical vulnerability/compliance severity, `Not ready` HA fault, active `Act now` blocker. |
| `HIGH` (`badOutline`) | `#FCE8E8` fill, `1px #CC2E2E` | `#991B1B` | **D3**: High severity findings, `Shadowed` policy rule, failed job state. Visually distinct from Critical at a glance. |
| `MEDIUM` / `warn` | `#FEF2D6` fill, `1px #F3C66F` | `#855300` | **D3/D4**: Medium severity, stale evidence (`> 72 h`), config drift, `AMBIGUOUS` actor, `Broad scope` warning. |
| `LOW` / `neutral` | `#EEF1F6` fill, `1px #E2E7EE` | `#525D6F` | **D3/D4**: Low severity, **all counts & zeroes**, **ages within threshold**, policy `Allow` / `Accept` / `Deny`, `Low` permissiveness, `UNSUPPORTED` provenance, `Delete` action. |
| `Verified Good` (`ok`) | `#E4F5E8` fill, `none` | `#0B6E29` | **D4**: Positively corroborated checks (`Live`, `Identity verified`, `Ready`, `Completed`, `In sync`, `Compliant`). **Never** on counts, ages, or unverified absences. |
| `UNKNOWN` (`hatch`) | `#EEF1F6` + `135°` `#CBD3DF` stripe, `1px #CBD3DF` | `#495466` | `UNKNOWN`, `Not evaluated`, `No evidence`, `Outcome unknown` post-load only (**never** used for loading skeletons). Fixes the invisible `#E3E7EC`-on-`#E3E7EC` bug. |
| `RuleDiff +/-` | `+` `#E4F5E8`/`#0B6E29`; `−` `#FCE8E8`/`#991B1B` | matched | **D4**: Scoped **exclusively** inside `<RuleDiff>` added/removed tokens; forbidden anywhere else. |
| `RoleChip` | Active: `#141923` fill; Standby: `#FFFFFF` + `1px #CBD3DF` | `#FFF` / `#141923` | HA operational roles (`ACTIVE`, `STANDBY`, `PRIMARY`, `PASSIVE`) — identity, never health color. |
| **Vendor Swatches (D5)** | `7×7 px` (`2 px` radius) color square inside neutral `#FFFFFF` outlined `VendorBadge` | `#141923` | `CP` `#C2338A` · `VSX` `#4A3AA7` · `PAN` `#D9731A` · **`ASA` `#0E7490`** · **`FTNT` `#B42318`** · `RDW` `#6D28D9` · `BC` `#0369A1` · `IBX` `#0F766E`. |

### What Is Removed
1. **Cards-inside-cards** (e.g., *Overview › Fleet* outer wrapper around 4 KPI cards; double-nested table cards in *Device registry* and *Operations*).
2. **Puffy `40 px` (`20 px`-radius) stadium buttons** and **repeated `· Role: not permitted` button/row clutter** (per-row `Target · locked` pills on Backups, read-only checkboxes on Registry, empty `ACTION` column on HA, disabled creation forms on Support Bundles and Cutover).
3. **Full-width 11-column clipped tables and multi-line wrapped sub-date cells** (Lifecycle's 9-line cells, Policy's expanded-rail clipped columns, Changes' `1,700 px` overflow).
4. **Prose walls above data** (Changes' 3 paragraphs + 2 coverage cards; Device health's 8-line scoring specification; Diagnostics' duplicate title; Rule object usage's duplicate subtitle).
5. **Decorative status colors on numbers, ages, and policy actions** (green `16 h ago`, green `Read · 0`, green `Accept`, red fail counts, red `over 72 h` donut, row-colored CPU sparklines, red `GLOBAL HALTED` banner for an unconfigured feature).
6. **Customer-visible engineering/CI noise, spec annotations, emoji icons, and raw enum tokens** (`Security scans` CI paths, `Delivery plan` for non-`aiview`, `ui2-e2e` degrading customer health, `(Phase 1 — read-only)`, `"the bank"`, `PARTIAL_SNAPSHOT` CLI dumps, `NOT_STARTED_DEVICE_BUSY`).

### Recommendation
**Adopt Alternative A ("Crisp Daylight")**, incorporating Alternative B's `8 px` crisp rectangular control geometry (already reflected in Alternative A's tokens above) and Alternative B's compact 1-line collapsible ledger strip for secondary counters (*Lifecycle* sub-counts and *Changes* read coverage). Alternative A delivers the calm, light polish of a modern enterprise security console across summary dashboards, split workspaces, forms, and dense tables alike, cuts vertical overhead above tables by **55–75%**, preserves clean dark-mode variable mapping, and requires a fraction of the structural diff in [ui2/frontend/src](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src) compared to stripping `<Card>` wrappers across 30 screens for Alternative B.

---

## 3. Shell Specification (Shared Contract, with A vs B Differences)

1. **Navigation Rail ([NavigationRail.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/NavigationRail.tsx), [navModel.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/navModel.ts), [RailFooter.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/RailFooter.tsx))**
   - **Preserved**: The frozen rail-only shell stays (`56 px` folded default below `1600 px`, expandable and remembered in `nx.rail.collapsed`; three zones: brand + search header, scrolling accordion nav, pinned footer). All 9 top-level domains and all 30 entries remain intact.
   - **Regrouping / Gating rules**:
     - *Engineering visibility fence*: `Administration › Delivery plan` remains in `navModel.ts` for `aiview` (labeled `Delivery plan` with an `aiview` engineering badge) and is omitted for customer roles. `ui2-e2e` and internal CI jobs are excluded from `PlatformHealthIndicator` so they never turn the shell badge `Overwatch degraded` (N8).
     - *Label readability & accessibility*: Expanded rail (`244 px` in **A**, `236 px` in **B**) allows clean 2-line label wrap (`line-height: 16px`) with tighter right chevron margin so `"Compliance and security"` never truncates (N5). Every `<a href>` and accordion `<button>` carries explicit `aria-label={entry.label}` in both folded and expanded states (N6).
     - *Footer clipping fix*: In `56 px` folded mode, `MaskChip` renders a `38 px`-wide `MSK` badge (`title` and `aria-label="aiview · names masked"`), eliminating the left-edge clip seen across all 30 screenshots.
   - **A vs B**: **A** uses a `#FFFFFF` rail against `#F4F6F9` canvas with `8 px`-radius `#EAF0FD` active pills; **B** uses a `#F6F8FA` rail against `#FFFFFF` sheet with a `2 px` left `#1E40AF` active bar.

2. **Unified Page Header & ScopeBar ([ScreenLayout.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/ScreenLayout.tsx), [ScopeBar.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/ScopeBar.tsx))**
   - **One pattern across all 30 screens**:
     - **Left**: Optional area eyebrow (`ADMINISTRATION`, `OPERATIONS`, `COMPLIANCE & SECURITY`, `POLICY & CHANGES`, `TOOLS` — used consistently across all grouped leaves, never haphazardly) + `pageTitle` + **one single-line summary** stating scope, denominator, and evidence age in `GMT+3` (long evaluation rules move behind a `How this is decided ▾` disclosure).
     - **Right**: Evidence-freshness pill (neutral within SLA, `warn` when stale — never green), **one** quiet role notice pill (`Read-only session`) when actions are role-locked instead of multiple disabled `· Role: not permitted` buttons, at most **one** secondary outlined action (`Export CSV`), and at most **one** filled primary action.
     - **Object-scoped screens** (*Policy*, *Zone matrix*, *Rule object usage*) use the `48 px` `ScopeBar` variant: scope picker on the left, snapshot/target facts in the middle, segmented sub-view or primary action on the right.
   - **A vs B**: **A** sets header above cards (`20/26` title + `13/18` subtitle, or `48 px` bordered `#FFFFFF` `ScopeBar`); **B** sets a `46 px` full-bleed `#FFFFFF` bottom-bordered header band (`17/22` inline title + metadata on one baseline).

3. **In-Page Tabs, FilterToolbar & DetailDrawer**
   - **In-page tabs**: Single underline tab strip (`36 px` height, `13 px` label, `12 px` horizontal padding, zero redundant group eyebrows like Policy's colliding `BROWSE / JUDGE / TRACE`). Fits all 7 tabs of *Operations* and all 7 tabs of *Device/Cluster detail* at `1366 px` without horizontal scroll arrows (fixing N4).
   - **`FilterToolbar`**: Single sticky row integrated into the top of the table surface: quick-filter count chips (`≤ 5`, neutral counts, active chip in `accent-soft`), styled `SelectField`s (never raw browser `<select>`, never float-label overlap), `250 ms` debounced search input on the right, and `More filters ▾` overflow. **Zero** manual `Apply` buttons; `Refresh` is a compact `32 px` icon+word button only on live job/pod views.
   - **`DetailDrawer`**: Right-hand sheet at three fixed stops (`480 px` summary/properties, `720 px` evidence & rule/lifecycle detail, `960 px` full diff & transcript), pinned header with exact displayed entity pseudonym, Escape/close button, independent vertical scroll.

4. **Empty, Loading, Error, Restricted & `UNKNOWN` States ([States.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/States.tsx))**
   - **Loading (`Loadable` / `Skeleton`)**: `150 ms` delay before showing, `300 ms` minimum display, calm solid `#E2E7EE` pulse — **never** diagonally hatched.
   - **Empty / No match**: Calm neutral `StatePanel` (`#F8FAFC` fill, `1 px` border), info icon, plain title, one-sentence explanation, and one actionable CTA (e.g., *Clear filters* or *Choose a policy*). When a role cannot create the first object, state which role creates it and hide the dead creation form.
   - **Error**: `StatePanel variant="error"` (`role="alert"`): human sentence explaining what could not be read, optional collapsed technical code, and a **mandatory `Retry` button** (fixing *Policy installation* and *Static routes*). Filters that cannot work while errored are hidden or disabled cleanly.
   - **Restricted**: Calm slate-blue `RestrictedPanel` with operator copy: *"Restricted · <Area>. Viewing or changing this area requires the <Role> role."* (deletes internal copy *"The page is shown so its place in the product can be verified"*).
   - **Post-load `UNKNOWN` / `Not evaluated`**: Always visibly hatched (`#EEF1F6` + `#CBD3DF` diagonal stripes) with closed reason text (`No configuration snapshot`, `Peer read timed out`, `Collector gate not enabled`) — never `0`, `—`, or green.

---

## 4. Component Rules (Shared Contract, with A vs B Differences)

1. **DataTable ([DataTable.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/DataTable.tsx))**
   - **Column budget & `fitColumns` priority**: At most **7 visible columns** at `1366–1440 px` (never 11). Every column declares priority:
     - `P1` (always visible): primary identity (sticky left if horizontal scroll occurs), primary state/verdict, primary metric/reason, evidence age.
     - `P2` (visible at `≥ 1280 px` folded or `≥ 1440 px` expanded): vendor badge, secondary counter/target summary.
     - `P3` (moves into `DetailDrawer` below `1600 px`, e.g., EoSale/EoEngineering sub-dates, raw UID, secondary timestamps).
   - **Unbroken Identity Rule (`<IdentityText>`)**: Device, cluster, VS, policy, and rule names render in `mono` (`font-weight: 600`), `white-space: nowrap`, **never** broken after `FW-` and **never** tail-truncated over `-M1`/`-M2` or ordinal suffixes. Column min-width fits `22 ch` (`~175 px`); multi-entity cells (*HA members*, *Installation targets*) render **one unbroken identity per line** or `first two unbroken + "+N more"` pill with full list in popover/drawer.
   - **Row height & background**: Every row has an explicit opaque `#FFFFFF` background (`#F8FAFC` hover, `accent-soft` selected — fixing *Lifecycle*'s transparent row bug). Row height is **`34 px` in Alternative A** and **`30 px` in Alternative B**; cells stay 1 line (2 lines max only on dedicated stacked member/finding columns). Every paged list uses `PaginationFooter` (`1–50 of 1,248 rules`, `Per page` via `SelectField`).

2. **Key-Value Sheet**
   - Two-column aligned grid (`128 px` muted label column + `minmax(0, 1fr)` value column, `7 px` vertical rhythm in **A**, `6 px` in **B**), machine values (IPs `192.0.2.x`, versions, hashes, timestamps) in `mono` tabular numerals, absent values written `UNKNOWN` (hatched pill when load-bearing), withheld masked fields written `Withheld in masked view (aiview)`.

3. **Status Mark, SeverityPill & VendorBadge**
   - Every status is **word + colour** from the Section 2 table — never a bare coloured dot.
   - One `<SeverityPill>` implements D3 (`Critical` solid red, `High` outlined red, `Medium` amber, `Low` neutral) across *Compliance*, *Lifecycle*, *Device health*, *Policy*, and *Platform status*.
   - One `<VendorBadge>` implements D5 (`7×7 px` vendor colour square + short code `CP`, `VSX`, `PAN`, `ASA`, `FTNT`, `RDW`, `BC`, `IBX` in a crisp neutral outlined badge) in **every** vendor column (*Devices*, *Backups*, *Compliance*, *HA*, *Jobs*, *Device health*, *Registry*).

4. **Counters, KPIs & Formatting (`format.ts`)**
   - **KpiRow**: Spans `100%` of the content container (`grid-template-columns: repeat(N, minmax(0, 1fr))` for `N ≤ 4` standard cards or `N ≤ 5` compact tiles; `maxWidth: 1180` deleted).
   - **Neutral numerals**: KPI figures are **always** neutral `#141923` (`#0F172A` in **B**) — never red or green. If a KPI tracks a fault or an unassessed gap, attach a small `StatusPill` in the card's top-right corner or hatch the `Outside totals` card. Every KPI prints its denominator sentence underneath (`882 pass of 2,183 evidenced checks`).
   - **Formatting (`format.ts`)**: Mandatory en-US thousands commas (`1,448`, `37,333`, `233,714`); automatic byte scaling above `1,024 MB` (`1.60 GB` instead of `1637.9 MB`); consistent `1`-decimal percentages (`14.0%`, `40.4%`); all timestamps via `<Timestamp>` in `GMT+3` (`YYYY-MM-DD HH:mm GMT+3 · 4 h ago`, UTC ISO on hover, ISO `YYYY-MM-DD HH:mm` date-time picker replacing `mm/dd/yyyy`).

5. **Charts**
   - **Pass / Fail / Gap bars**: `10–12 px` high (`8 px` in **B**), full column width (`200–240 px`), `ok-fill` green for evidenced pass, `bad-fill` red for evidenced fail, and **visible diagonal hatch** for `No evidence` / `Not decidable`.
   - **Categorical distribution bars** (*Devices › Software and hardware*): Strictly non-semantic cool palette (`#2B50D8` cobalt, `#0E7490` teal, `#4F46E5` indigo, `#64748B` slate, `#94A3B8` cool grey) — **never** orange, red, or amber (which misread as warnings/faults). Fixed `180 px` label track across all vendor cards so bars start on one vertical axis.
   - **Sparklines** (*Device health*): Neutral `#475569` stroke (`accent` `#2B50D8` on hover), shading red **only** on data points exceeding the `85%` threshold — never inheriting the row's crash-dump `Critical` red for a `1%` CPU line.

6. **Chips — Allowed vs Forbidden**
   - **Allowed**: (a) Corroborated state/severity verdicts (`Ready`, `Not ready`, `Critical`, `High`, `Medium`, `UNKNOWN`), (b) HA role identity (`ACTIVE`, `STANDBY`), (c) Vendor identity (`VendorBadge`), (d) Interactive filter toggles in `FilterToolbar`, and (e) `RuleDiff` `+ added` / `− removed` tokens.
   - **Forbidden**: Wrapping plain counts or ages in coloured chips (`Read · 0`, `read 15 h ago`, `3 in sync`, `18 affected`), repeating `Target · locked` on every table row, stacking duplicate category chips (`Overwatch job` + `Overwatch jobs`), or rendering raw upper-snake enums (`OUT_OF_DATE`, `NOT_RECORDED`).

7. **Banners — When Red Is Allowed**
   - **Red banner allowed ONLY** when a live read or runtime dependency actively failed (`StatePanel variant="error"` with `Retry`, or an emergency kill-switch tripped *during* active operation with unacknowledged faults).
   - **Forbidden**: Using red banners for unconfigured/off features (*Event trigger*'s `GLOBAL HALTED` becomes a calm neutral `StatePanel`: *"Event-triggered collection is off — scheduled 6-hour policy and 00:00 configuration reads remain active"*), RBAC restrictions, or roadmap notes.

---

## 5. Screen-by-Screen Revision — All 30 Routes (`Before → After`)

Differences between **Alternative A** and **Alternative B** apply uniformly across every route: **A** frames each primary workspace block in a single `#FFFFFF` `1 px`-bordered card (`34 px` table rows) on `#F4F6F9`; **B** renders full-bleed hairline bands and `54 px` inline KPI ledgers (`30 px` rows) on a `#FFFFFF` sheet.

### 5.1 Top-Level Estate Screens (Routes 1–3)

1. **Overview (`?screen=overview` — [overview.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/overview.jpg))**
   - *Before*: `Latest data 16 h ago` wears a green dot; 4 small KPIs sit nested inside an outer *Fleet* card; *24 jobs failed* leaks `connect_failed: palo alto key generation failed (10)`; attention ages mix mono and sans; framework percentages mix `13.8%` and `14%`.
   - *After*: Unwrap the outer *Fleet* card into a full-width 4-KPI strip (`26/30` figures); make freshness pill neutral (`Newest read 3 h ago` + amber `2 stale > 72 h`); map failure causes via `presenters.ts` (*Palo Alto key exchange failed (10)*); align all ages in `<Timestamp compact>` and all framework bars to `1`-decimal percentages (`14.0%`, `17.0%`) with visible hatch on *No evidence*.

2. **Devices (`?screen=inventory` — [inventory.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory.jpg), incl. Cluster/Device Detail)**
   - *Before*: Header spans 5 giant `40 px` pills (3 saying `· Role: not permitted`); left list claims `136 Live` while freshness donut colours `over 72 h` red in a half-empty card; software/hardware bars use warning-amber/orange hues and *Other vendors* misaligns by `400 px`; Cluster detail tab strip overflows at `1440 px` (`Lo…`, N4).
   - *After*: Collapse the 3 locked header buttons into one quiet `Read-only session` pill beside `Lifecycle & security` and `Export CSV`; reconcile left list header to `134 read < 24 h · 2 stale (> 72 h)`; pair *Policy installed* and *Data freshness* (`warn` amber for `> 72 h`, never red) side-by-side (`50% / 50%`); switch version bars to the cool non-semantic palette on a shared `180 px` label grid; tighten Cluster detail tabs (`Summary & members`, `Interfaces`, `Routing`, `Configuration`, `Alignment`, `Backups`, `Logs`) so all 7 fit without overflow even with the rail expanded.

3. **Backups (`?screen=backups` — [backups.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/backups.jpg))**
   - *Before*: `DEVICE` truncates `FW-APOLLO-01-…` (hiding `-M1/-M2`); 5 KPI cards stop at `1,267 px` and *Scheduled fleet backup* clips `"2026-12-07 02:00 GMT+3 · 14"`; every row carries `Target · locked`, `Checked (V1)`, and orange `Changed since last` pills; sizes show `1637.9 MB`; denominators conflict (`135` vs `131`).
   - *After*: Widen `DEVICE` to unbroken `<IdentityText>` (`195 px`) and add D5 vendor swatches (incl. `RDW`, `ASA`, `FTNT`); span the 5 compact KPI tiles full width with clean 2-line schedule text; drop the `TARGET` column for `aiview` (replaced by one toolbar role notice), present `Checked (V1)` as plain `Verified` (`V1` on hover), make routine `Changed since last` neutral text (keeping `warn` only on `Major change`), format `1637.9 MB` → `1.60 GB`, and state denominator explicitly (`131 active targets of 135 backup-capable devices`).

### 5.2 Policy and Changes Group (Routes 4–9)

4. **Policy (`?screen=policy` — [policy.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/policy.jpg), Container list + Rule table + Rule detail)**
   - *Before*: Container list lacks pagination (`12 of 84` shown), lacks commas (`37333`), colours `3 in sync` green, wraps `FW-` / `OSCAR-08`, uses `MDS` jargon and colliding `TRACE` eyebrow; expanded-rail rule table clips every column (`RULE-NOVE…`, `Acce…`), colours `Accept` green (N3), and rule detail shows `#1 Unnamed rule` instead of `RULE-ZULU-2213` (N1).
   - *After*: Add `PaginationFooter` (`1–50 of 84 containers`), thousands commas (`37,333`), neutral sync counts (amber only on the words `out of sync`), unbroken target chips (`first 2 + "+N more"`), *"Check Point multi-domain"*, and flat sub-tabs (`Rules & containers · Objects · Hygiene · Insights · Changes`). In the rule workspace, enforce `DataTable fitColumns` so `#`, unbroken `Rule`, `Source → Destination`, `Service`, neutral `Action` (`Accept`/`Deny` per D4), and `Finding` fit cleanly even with the rail expanded, and synchronize the right `DetailDrawer` header with the exact displayed masked rule pseudonym (`RULE-ZULU-2213`).

5. **Trace (`?screen=trace` — [trace.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/trace.jpg))**
   - *Before*: Masking notice banner stops at `880 px` inside a full-width card; `Evaluate path` is a oversized `40 px` pill; bottom *Topology: conflicts and link overrides* uses a tiny blue link triangle inconsistent with *Advanced options*.
   - *After*: Span the calm masking guidance strip smoothly across the form header; align `Source`, `Destination`, `Protocol` (`SelectField`), `Port`, and a crisp `32 px` `Evaluate path` CTA on one compact form row; unify both disclosures (*Advanced options* and *Topology overrides*) under one disclosure component.

6. **Changes (`?screen=changes` — [changes.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/changes.jpg))**
   - *Before*: `1,700 px` horizontal overflow; `1,030 px` of prose, green `Read · 0` chips, and two coverage cards above row 1; raw `PARTIAL_SNAPSHOT` CLI + UUID dump; flood of ungrouped Overwatch job rows with duplicate chips (`Overwatch job` + `Overwatch jobs`), raw `pan_failover_readiness` / `READY`, and misaligned `device clock` vs `GMT+3` timestamps.
   - *After*: Default to **D6 policy scope** (`Selected policy | All policies`) and **batch-fold** routine Overwatch collection/readiness jobs into single expandable batch rows; collapse the top prose, read chips, and two read cards into **one `40 px` collapsible `Read coverage (124/126 current · 2 failed)` strip** (first event starts at `220 px`!); replace manual *Apply feed filters* with `FilterToolbar`; sanitize `PARTIAL_SNAPSHOT` to *"Partial read: management server returned an incomplete page"* (technical detail in disclosure); use `<RuleDiff>` (`+/-` colours scoped inside diff only) and fixed-width right-aligned `<Timestamp>` column (`device clock` badge inline).

7. **Rule object usage (`?screen=rule_usage` — [rule_usage.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/rule_usage.jpg))**
   - *Before*: Description paragraph printed twice at two font sizes; giant grey `Drop a SIEM CSV here · Role: not permitted` slab looks broken; `600 px` of blank void below `Policy snapshot`.
   - *After*: Keep one concise header subtitle; put `ScopeBar` (`Choose policy snapshot` + role notice `Read-only: stored analyses open below; uploading CSV exports requires Operator or Security Admin`) at top, hide the dead grey drop zone for `aiview`, and render a clean `StatePanel variant="empty"` explaining what appears once a policy with stored ledger analyses is chosen.

8. **Zone matrix (`?screen=zone_matrix` — [zone_matrix.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/zone_matrix.jpg))**
   - *Before*: Subtitle hardcodes `"Zones are sets of IP blocks the bank maintains"`; coverage strip prints raw `CURRENT and COMPLETE` with duplicate links (*Coverage details* and *Open Coverage*) and an unhatched grey `UNKNOWN` pill.
   - *After*: Replace customer-specific `"the bank"` with `"your organization"`; apply visible diagonal hatch to `UNKNOWN`; translate `CURRENT and COMPLETE` to *"0 of 124 policies current and complete"*; keep a single *Open coverage →* action.

9. **Cutover impact (`?screen=cutover` — [cutover.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/cutover.jpg))**
   - *Before*: Three stacked cards repeat `"Role: not permitted"` twice as loose lines plus a disabled grey *New segment* button, and *EmptyPanel* uses `"behind the fabric"` jargon.
   - *After*: Fold *Retention (90 days)* into a quiet metadata pill in the page header alongside one `Read-only session` pill (removing the two `"Role: not permitted"` cards and dead *New segment* button for `aiview`), and show one crisp `StatePanel variant="empty"` in plain network language (*"address blocks being migrated and the peers they communicate with"*).

### 5.3 Compliance and Security Group (Routes 10–11)

10. **Compliance (`?screen=compliance` — [compliance.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/compliance.jpg))**
    - *Before*: `CRITICAL` and `HIGH` pills look identical; every `n / m fail` count is red text; three terms name one state (*Not yet checked*, *No evidence*, *Data gaps*); duplicate per-vendor control titles sit ungrouped; raw browser `<select>`s; unzoned seconds in header; single-card divided KPI strip; *Export Audit Report* implies certification.
    - *After*: Enforce **D3 `SeverityPill`** (`Critical` filled red, `High` outlined red, `Medium` amber, `Low` neutral); make `n / m fail` counts neutral ink next to a `220 px` green/red/hatched bar; standardize on **one term (`No evidence`)**; enable requirement grouping across vendors by default with D5 vendor badges; adopt standard 4-card `KpiRow`, `FilterToolbar` + `SelectField`, `GMT+3` `<Timestamp>`, and *Export compliance CSV*. Ship **D7 3-view workspace (`Controls | Firewalls | Evidence gaps`)** with `Outside totals` fail-closed accounting as an opt-in alternative view toggle in the header first.

11. **Lifecycle and security (`?screen=inventory&view=lifecycle` — [inventory_view_lifecycle.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/inventory_view_lifecycle.jpg))**
    - *Before*: Weakest data table in the product — 15 KPI tiles in 3 rows push row 1 to `610 px`, KPI counts `62`/`88` are red/amber, 11th column clips (`"F"`), cells wrap to 9 lines, rows have transparent backgrounds, duplicate link + *Details* action, non-standard `+86 more` pager, `(UTC)` stamp, and `Catalog` vs `Catalogue` mismatch.
    - *After*: Consolidate to **4 standard KPIs** (neutral figures: *Exploited advisory matches*, *Advisory-affected devices*, *Past or < 180 d end of support*, *Not evaluated / no lifecycle data* hatched) + `FilterToolbar` quick chips for the remaining slices; opaque `#FFFFFF` `34 px` (`30 px` in **B**) single-line rows with **7 columns** (`Device` unbroken + D5 `Vendor`, `Model · Version` mono, `Advisories` neutral counts + D3 `SeverityPill`, `HW EoS`, `SW EoS`, `Nearest license expiry`); move EoSale/EoEngineering sub-dates and pending counts into `DetailDrawer` on row click (dropping redundant *Details* link); use `PaginationFooter` and `GMT+3`.

### 5.4 Operations Group (Routes 12–18 — Shared `Operations` Header & 7-Tab Strip)

*Shared Operations frame*: Format header summary with thousands commas (`1,448 finished (24 h) · 24 failed · 36 of 45 clusters ready · Job window open`) and keep one consistent 7-tab strip (`HA and failover`, `Jobs`, `Device health`, `Policy installation`, `Static routes`, `Script execution`, `Event trigger`).

12. **Operations › HA and failover (`?screen=operations` — [operations.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations.jpg))**
    - *Before*: `36 ready` in header vs `Can fail over now · 31` + `Readiness only · 5` chips is unexplained (M1); readiness card stops at `1,270 px` (M3); empty `ACTION` column on every row for `aiview` (M2); `ROLES` breaks `FW-` / `ALPHA-01-M2` mid-name (M4); `"1 not evaluated"` lacks check identity (M5).
    - *After*: Full-width 4-card readiness KPI strip explicitly stating `36 ready (31 can fail over now · 5 readiness-only)`, `7 blocked`, `2 UNKNOWN` (hatched), and latest check age; omit the empty `ACTION` column when the session has no row actions; render `Members` **one unbroken member per line** with `RoleChip` (`ACTIVE` `FW-ALPHA-01-M1` / `STANDBY` `FW-ALPHA-01-M2`) and D5 vendor badges; show the unassessed check name inline/hover as a hatched pill (`1 not evaluated: ARP gate`).

13. **Operations › Jobs (`?screen=operations&tab=jobs` — [operations_tab_jobs.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_jobs.jpg))**
    - *Before*: 3 KPI cards leave a dead 4th slot (`maxWidth: 1180`) and write `1448` without a comma; `24 failed` (24 h) vs `Failed · 1,180` (all time) scope is unmarked; `mm/dd/yyyy` native date inputs; wide-spaced mono durations; unhatched plain-text `UNKNOWN` result.
    - *After*: Full-width 4-KPI row (adding *In flight / queued · 8*) with `1,448` comma formatting; label filter strip `All recorded jobs · 83,967` vs `24 h` KPIs; single-row `FilterToolbar` with `SelectField`s and ISO `GMT+3` range picker; hatched `UNKNOWN` `StatusPill` in `RESULT`.

14. **Operations › Device health (`?screen=operations&tab=health` — [operations_tab_health.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_health.jpg))**
    - *Before*: 8-line prose block with `cpwd-restart-v1 (PROVISIONAL)` sits above the table; `Critical` uses pale pill; `1%` CPU sparkline turns red from row state; `UNKNOWN` pills lack visible hatch and mix with plain `No source`; `MEMORY USED P…` truncates; `sar` repeats in every cell; `UTC` in KPI.
    - *After*: Fold the scoring rule behind a compact `How state is derived ▾` disclosure (removing `PROVISIONAL` internal rule ID from default view); enforce D3 filled-red `Critical` pill; draw sparklines in neutral slate ink; apply visible hatch to `UNKNOWN` and distinguish `Not supported` vs `No evidence` consistently; rename header `Memory p95 (7 d)` (putting `Source: sar` once in column tooltip instead of every cell); convert KPI timestamp to `GMT+3` and add D5 vendor badges.

15. **Operations › Policy installation (`?screen=operations&tab=policy-install` — [operations_tab_policy_install.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_policy_install.jpg))**
    - *Before*: Title prints `"(Phase 1 — read-only)"` and roadmap banner; `"Alltates"` select label overlaps value; raw `OUT_OF_DATE` / `NOT_INSTALLED` coloured chips show `"-"` counts above a bare red error alert with no *Retry*.
    - *After*: Title cleanly *Policy installation*; remove roadmap banner; replace raw tokens with `presenters.ts` labels (`Installed`, `Out of date`, `Not installed`, `Saved`, `Unsaved`, `Not applicable`, hatched `UNKNOWN`) with neutral counts; fix `SelectField` label shrink; when a read fails, hide non-functional filters and show `StatePanel variant="error"` with reason and mandatory **Retry**. When loaded, render Package/DG → Operational Unit (`CLS-ROMEO-01`) → unbroken Members rollup.

16. **Operations › Static routes (`?screen=operations&tab=routes` — [operations_tab_routes.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_routes.jpg))**
    - *Before*: Bare red MUI alert *"Static routes preview could not be loaded / The server did not return the static-route preview state"* with no *Retry* and internal `"preview state"` wording.
    - *After*: Render `StatePanel variant="error"` (*"Could not load stored static routes"*, plain reason sentence, **Retry** CTA). When loaded, show `FilterToolbar` (device/cluster picker, VRF/virtual router, prefix search) + compact 6-column `DataTable` (`Unit`, `Virtual router`, `Destination prefix`, `Next hop / interface`, `Protocol`, `Observed age`).

17. **Operations › Script execution (`?screen=operations&tab=script-execution` — [operations_tab_script_execution.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_script_execution.jpg))**
    - *Before*: Infrastructure jargon subtitle (*"isolated per-run pods… declared egress… versioned credential-store references"*); green `Enabled 0` chip; separate *Script runner unavailable* card with disabled *Run now* button when 0 scripts exist.
    - *After*: One plain operator sentence (*"Run approved operational scripts on a schedule or on demand and review stored transcripts"*); neutral zero-count chips; single `StatePanel variant="empty"` when no scripts are registered (moving supported extensions to tooltip/help and folding runner broker heartbeat into a quiet status pill rather than a dead *Run now* card).

18. **Operations › Event trigger (`?screen=operations&tab=event-trigger` — [operations_tab_event_trigger.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/operations_tab_event_trigger.jpg))**
    - *Before*: Alarming full-width red `GLOBAL HALTED` banner for an unconfigured feature; raw identifiers (`trigger_window_exemption`, `HEARTBEAT_OK`, `FLUSH_TICK`, `NOT_RECORDED`); 3 redundant empty cards; 4-row `not stored` rate-cap table; 14 identical `NOT_RECORDED` pilot rows with `—`.
    - *After*: When unconfigured/off, show **one** calm neutral `StatePanel`: *"Event-triggered collection is off — policy and configuration continue on the 6-hour and daily schedules"* (no red banner, no 3 duplicate empty cards); collapse default receiver rate caps behind a `Default rate limits ▾` disclosure; gate the *Pilot measurement* card to `aiview` only, collapse consecutive unrecorded days into a single hatched summary row (*"2026-11-24 → 2026-12-07 (14 days): Not recorded — UNKNOWN, not zero"*), and replace `—` with `UNKNOWN`.

### 5.5 Reports & Tools Group (Routes 19–23)

19. **Reports (`?screen=reports` — [reports.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/reports.jpg))**
    - *Before*: Four competing ID prefixes (`RPT-01`, `ZM-01`, `ACI-01`, `ADM-01`, `LIC-01`) lead card eyebrows; *Lifecycle and licensing* overlaps *Firewall licenses and expirations*; uneven card heights misalign *Open report* buttons; `Catalogue` vs `Catalog` spelling drift; duplicate `Masked projection` header chip.
    - *After*: Standardize tab spelling on `Catalog`; drop internal code prefixes from card eyebrows (show audience category `EXECUTIVE`, `COMPLIANCE & AUDIT`, `OPERATIONS`, `CHANGE & SEGMENTATION`; keep code ID muted on hover/export); clarify scope difference between *Hardware/software lifecycle & advisories* and *License & contract expirations*; use CSS grid flex-column cards (`mt: "auto"` on footer) so format tags and crisp `32 px` *Open report* buttons align on one horizontal baseline; remove duplicate `Masked projection` badge (already in rail).

20. **Tools › Packet analysis (`?screen=packet_analysis` — [packet_analysis.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/packet_analysis.jpg))**
    - *Before*: 3-line subtitle; *Create case* appears disabled grey without explanation (until a title is typed); *Payload zeroing* has no inline explanation; *No case yet* lacks standard `StatePanel` styling.
    - *After*: Concise 1-line header subtitle (retention & offline guarantee as compact header pills: `Offline analysis · 7-day retention · 2.0 GB max`); add helper caption under *Payload zeroing* (*"Strips frame payload bytes on intake; headers only"*); keep *Create case* visibly interactive (validating empty title on submit or showing subtle hint) since `aiview` is authorized to run masked packet analysis; use standard `StatePanel variant="empty"` for *No cases yet*.

21. **Tools › Data sanitizer (`?screen=sanitizer` — [sanitizer.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/sanitizer.jpg))**
    - *Before*: `Revert` in segmented toggle is greyed without explanation; long inline RBAC matrix sentence sits inside a dashed drop-zone box that cannot be used; 4 facts crammed into one footnote line.
    - *After*: For `aiview` (role-locked for both Sanitize and Revert), replace the unusable dashed drop zone and unexplained disabled toggle with a clean `RestrictedPanel` (*"Sanitizing files requires Operator, Operation Admin, or Security Admin; reverting requires Security Admin or the job creator"*) plus a tidy 3-item key-value specification strip (`Max file size: 2.0 GB`, `Upload retention: deleted on job completion`, `Encrypted token vault: 90 days`).

22. **Tools › Diagnostics (`?screen=diagnostics` — [diagnostics.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/diagnostics.jpg))**
    - *Before*: Double page heading (`Diagnostics` twice with two subtitles); `800×230 px` of empty *Select a device* + *Output* cards above a 60-row unpaginated history table where `Masked actor SN-…`, `FW-CHARLIE-05-` / `M2`, and `bash -lc` commands wrap every row to double height; filled-blue vendor chips match no other screen.
    - *After*: Delete the duplicate inner heading; use standard `FilterToolbar` vendor chips with D5 swatches in the left device picker and compact `StatePanel variant="empty"` in the right runner pane until a device is chosen; convert *Execution history* to `DataTable` with `PaginationFooter` (`1–25 of N`), unbroken `<IdentityText>` device column, single-line actor token (`Operator (masked ref 2d09…)` instead of serial-like `SN-`), and human command label from `presenters.ts` (raw `bash -lc` string on hover / in the *View* output drawer).

23. **Tools › Support bundles (`?screen=support_bundles` — [support_bundles.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/support_bundles.jpg))**
    - *Before*: Full uncarded creation form with `mm/dd/yyyy` input ends in a dead grey *Collect* button for `aiview`; `DEVICE` wraps `FW-` / `HOTEL-08`; `ITEMS` dumps 10 lines of raw `cpdata_collector installed?` and `CANCELLED (NOT_STARTED_DEVICE_BUSY)` five times; timestamps wrap `GMT+3`; *Delete* is coloured warning-amber.
    - *After*: Hide the unavailable creation form for `aiview` behind one header `Read-only session` pill (for authorized roles, house it in a clean drawer/card with ISO `GMT+3` picker); use `DataTable` with unbroken `FW-HOTEL-08`, single-line `<Timestamp>`, summarized `ITEMS` cell (*"5 items cancelled — device remained busy"* with per-item breakdown in `DetailDrawer`), and neutral *Delete* action inside the row `⋮` menu with confirmation.

### 5.6 Administration Group (Routes 24–30 — Consistent `ADMINISTRATION` Eyebrow)

24. **Administration › Device registry (`?screen=administration&tab=registry` — [administration_tab_registry.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_registry.jpg))**
    - *Before*: 2 disabled `· Role: not permitted` header buttons; read-only checkboxes touch `VENDOR` text with `0 px` gap and have no bulk action; `45 px` rows sit double-nested inside two cards; plain-text vendor names; wide dead gap before `ENROLLMENT STATE`.
    - *After*: Replace the 2 locked buttons and per-row checkboxes (when session lacks write grant) with one header `Read-only session` pill; flatten the two top info cards into clickable `FilterToolbar` chips (`Enrolled · 136`, `Last collection failed · 1`, `Draft · 0`); un-nest the table to a single compact `34 px` (`30 px` in **B**) `DataTable` with D5 `<VendorBadge>`, unbroken hostname, balanced column widths, and `12 px` checkbox spacing for admin roles.

25. **Administration › Scheduled jobs (`?screen=administration&tab=scheduled-jobs` — [administration_tab_scheduled_jobs.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_scheduled_jobs.jpg))**
    - *Before*: Content stops at `1,130 px` leaving a `280 px` void; *Refresh* floats beside prose; two loose notice lines sit above the list; uppercase `ON` conflicts with `On`; *"credential canary"* and *"System migration"* jargon.
    - *After*: Span full content width; put `Read <Timestamp>` and `Refresh` in `ScreenHeader` alongside one combined `Read-only · Masked view` pill; convert the 6 job families into a crisp full-width `DataTable` (`Job family & schedule`, `State` sentence-case `On`/`Off`, `Next window`, `Last run`, `Last change` mapped to *"Initial schedule baseline"*).

26–28. **Administration Restricted Pages Template — 3 Routes:**
   - **26. Access and identity** (`?screen=administration&tab=access` — [administration_tab_access.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_access.jpg))
   - **27. Notifications and logging** (`?screen=administration&tab=platform` — [administration_tab_platform.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_platform.jpg))
   - **28. Audit log** (`?screen=administration&tab=audit` — [administration_tab_audit.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_audit.jpg))
   - *Before*: Uneven `Restricted ·   Local identities` spacing; internal QA sentence *"The page is shown so its place in the product can be verified; its content is not available to this account"*; engineering sub-tab names (*Log detection pipeline*, *Template catalog*) on Notifications and logging.
   - *After*: Fix single-space middle-dot separator (`Restricted · Local identities`); replace internal copy with calm operator guidance (*"Viewing or changing <area> requires the Security Administrator role"*); rename engineering sub-tabs on *Notifications and logging* to operator terms (*Email & webhook alerts*, *Device log collection*, *Log event patterns*, *Detection status*, *Rare log events*, *Fleet log findings*).

29. **Administration › Platform status (`?screen=administration&tab=platform-status` — [administration_tab_platform_status.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_platform_status.jpg))**
    - *Before*: *Security scans* card leaks internal CI tools (Semgrep/Gitleaks/Trivy), source file paths, and registry URLs to customers; `ui2-e2e` failure marks the product `Overwatch degraded`; scan table uses forbidden `—` and pale `HIGH` pills; *Largest backup footprint* lacks headers and right-aligned storage figures; drop-shadow cards break theme parity.
    - *After*: Remove drop shadows (`boxShadow: "none"`, `8 px` radius); **exclude CI/e2e jobs (`ui2-e2e`) from customer health** so *Service pods* and the rail badge reflect live product services only; **gate *Security scans* strictly to `aiview`** (labeled `Engineering view · aiview only`, using `0` for counted zeroes, `UNKNOWN` for unrun tools, D3 `SeverityPill`, and full paths on hover/drawer instead of mid-word cuts); give *Largest backup footprint* proper `DataTable` headers with right-aligned tabular `GB` columns.

30. **Administration › Delivery plan (`?screen=administration&tab=product` — [administration_tab_product.jpg](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/administration_tab_product.jpg))**
    - *Before*: Internal engineering roadmap (*"For the Product Owner and engineers"*) appears in customer navigation as a locked tab.
    - *After*: **Visible only to `aiview`** (where it carries an explicit `Engineering surface · visible only in aiview` badge and clean `StatePanel` / table styling); completely hidden from customer roles so customers never see internal build tracking.

---

## 6. Implementation Plan for `ui2/frontend/src` — Ordered, Independently Shippable Lanes

Following **components first, then screens**, the rollout integrates directly with the **seven shared-component lanes already queued** (`format.ts`, `SelectField`, `Loadable`, `FilterToolbar`, `DetailDrawer`, `DataTable fitColumns` [G1996], `RuleDiff`) without duplicating them. Every lane is validated by `vitest`, Playwright (`1366×768` and `1440×900`, rail **both folded and expanded**, `aiview` persona), `python3 tools/privacy/repository_privacy_check.py`, and `git diff --check`.

| Order & Lane | Files / Areas Touched | Definition of Done ("What Done Looks Like") |
|---|---|---|
| **0. UI Design Language v2 Tokens & Shell Fixes** *(Foundation)* | [m3Theme.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/m3Theme.ts), [tokens.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/tokens.ts), [fonts.css](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/theme/fonts.css), [NavigationRail.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/NavigationRail.tsx), [RailFooter.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/RailFooter.tsx), [DesignTokens.test.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/tests/DesignTokens.test.ts) | Chosen alternative tokens (Alt A recommended) active; `Inter` + `JetBrains Mono` bundled; `UNKNOWN_HATCH` visibly striped (`sc` `#EEF1F6` + `scHighest` `#CBD3DF`, contrast tested); D5 vendor tokens (`asa`, `ftnt`, `rdw`, `bc`, `ibx`) defined; rail `"Compliance and security"` untruncated (N5), all rail items have `aria-label` (N6), folded `MSK` badge never clips at `56 px`. |
| **1. Queued Shared Primitives + Scaffold Normalization** *(Components first)* | Queued (`format.ts`, `SelectField`, `Loadable`, `FilterToolbar`, `DetailDrawer`, [DataTable.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/DataTable.tsx) `fitColumns`, [RuleDiff.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/RuleDiff.tsx)) + [KpiCard.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/KpiCard.tsx), [ScreenLayout.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/ScreenLayout.tsx), [M3Widgets.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/M3Widgets.tsx), [States.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/States.tsx) | `KpiRow` `maxWidth: 1180` removed; `M3Button` resized to `32 px` height / `8 px` radius; `SeverityPill` (D3), `VendorBadge` (D5), and `<IdentityText>` exported from `shell/`; `RestrictedPanel` uses operator wording; `DesignLanguageComponents.test.tsx` green. |
| **2. Lane C (G2000) — Engineering Surfaces & Health Fence** *(Size: S)* | [PlatformHealthIndicator.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/PlatformHealthIndicator.tsx), [SystemStatusPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SystemStatusPanel.tsx), [SecurityScanCard.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SecurityScanCard.tsx), [ProjectPlanPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ProjectPlanPanel.tsx), [AdministrationScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/AdministrationScreen.tsx), [navModel.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/navModel.ts) | `ui2-e2e` and internal CI cron jobs excluded from customer `platformHealth()` (rail footer + Platform status, N8); *Security scans*, *Delivery plan*, and *Event trigger* pilot table visible only to `aiview`; drop shadows removed and `—` replaced by `0`/`UNKNOWN` on Platform status. |
| **3. Lane I (G2001) — Operations Error & Select Overlap Fix** *(Size: S)* | [PolicyInstallMonitoringPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PolicyInstallMonitoringPanel.tsx), [StaticRoutePreviewPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/StaticRoutePreviewPanel.tsx) | Bare red MUI alerts replaced by `StatePanel variant="error"` with mandatory `onRetry`; `"Alltates"` select label overlap fixed; `"-"` counts replaced with `UNKNOWN`; `"(Phase 1 — read-only)"` and `"preview state"` removed. |
| **4. Lane A (G2008) — Unified D3/D4 Severity & Neutral Count/Age Sweep** *(Size: M)* | [StatusPill.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/StatusPill.tsx), [ComplianceScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ComplianceScreen.tsx), [LifecycleScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/LifecycleScreen.tsx), [PolicyRuleViewer.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PolicyRuleViewer.tsx), [PolicyScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PolicyScreen.tsx), [SystemHealthPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SystemHealthPanel.tsx), [OverviewScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/OverviewScreen.tsx), [ChangeFeedPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ChangeFeedPanel.tsx), [SupportBundlesScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SupportBundlesScreen.tsx) | `Critical` (filled red) and `High` (outlined red) distinct everywhere; `Allow`/`Accept`/`Deny` and `Low` neutral on Policy table + drawer (N3); all counts, zeroes (`Read · 0`, N7), KPI figures, ages (< threshold), CPU sparklines, and *Delete* render neutral; stale (`> 72 h`) renders `warn`. |
| **5. Lane B — Presenter Label-Map & Copy Sweep** *(Size: M)* | [presenters.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/presenters.ts), [ZoneMatrixScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/zonematrix/ZoneMatrixScreen.tsx), [ScriptExecutionPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ScriptExecutionPanel.tsx), [SupportBundlesScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SupportBundlesScreen.tsx), [backupWords.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/backupWords.tsx), [AttentionList.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/overview/AttentionList.tsx), [ScheduledJobsPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ScheduledJobsPanel.tsx), [ReportsScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ReportsScreen.tsx) | Zero raw upper-snake or snake-case tokens in operator copy; `"the bank"` removed from Zone matrix; `Catalog` / `On` / sentence-case CTAs consistent; numbers/bytes/percentages/timestamps routed through `format.ts` and `<Timestamp>`. |
| **6. Lane D (G2003) & Lane K — Unbroken Identities & Vendor Swatches** *(Size: M)* | [BackupScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/BackupScreen.tsx), [HaReadinessList.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/HaReadinessList.tsx), [PolicyScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PolicyScreen.tsx), [PolicyRuleViewer.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PolicyRuleViewer.tsx), [DiagnosticPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/DiagnosticPanel.tsx), [SupportBundlesScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SupportBundlesScreen.tsx), [DeviceRegistryPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/DeviceRegistryPanel.tsx), [JobLogsPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/JobLogsPanel.tsx) | Zero mid-name wraps (`FW-` / `ALPHA-01-M2`) and zero tail truncations hiding `-M1/-M2` with rail folded OR expanded (N2); Policy rule detail header matches displayed masked rule name (N1); D5 vendor swatch badges rendered in every vendor column. |
| **7. Lane E & Lane F — Scaffold Cleanup & Role-Locked Calmness** *(Size: M)* | [InventoryScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/InventoryScreen.tsx), [DiagnosticsScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/DiagnosticsScreen.tsx), [RuleUsageScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/RuleUsageScreen.tsx), [CutoverScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/CutoverScreen.tsx), [SanitizerScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SanitizerScreen.tsx), [PacketAnalysisScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PacketAnalysisScreen.tsx), [TraceScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/TraceScreen.tsx), [ScheduledJobsPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ScheduledJobsPanel.tsx) | Single header/subtitle per screen; cards-in-cards flattened; Scheduled jobs and Trace banners span full width; one quiet `Read-only session` pill replaces multi-button `· Role: not permitted`, per-row `Target · locked`, read-only checkboxes, empty `ACTION` column, and unusable create forms. |
| **8. Lanes G, H, J, L, M & D7 — High-Density Screen Reworks** *(Parallelizable per screen)* | **G**: [LifecycleScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/LifecycleScreen.tsx) · **H**: [ChangesScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ChangesScreen.tsx), [ChangeFeedPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ChangeFeedPanel.tsx) · **J**: [FleetSummary.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/FleetSummary.tsx), [InventoryClusterPanels.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/InventoryClusterPanels.tsx) · **L**: [SystemHealthPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/SystemHealthPanel.tsx), [DeviceRegistryPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/DeviceRegistryPanel.tsx) · **M**: [OperationsScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/OperationsScreen.tsx), `screens/eventtrigger/*` · **D7**: [ComplianceScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/ComplianceScreen.tsx) | Lifecycle 4 KPIs + 7-col 1-line opaque table + drawer (`≤ 240 px` to row 1); Changes `1,440 px`-fit + 1-line Read coverage + D6 policy scope & batch-folded jobs; Devices aligned cool-palette charts + non-overflowing cluster tabs (N4); HA `36 = 31 + 5` KPI + 1-per-line members; Event trigger calm off-state + collapsed pilot rows; Compliance D7 3-view workspace toggle live. |

---

## 7. Appendix A — Self-Contained Interactive HTML Mockups (`1440×900`)

Both mockups below are completely self-contained (inline CSS, inline stroke SVGs, inline vanilla JS, zero external fonts/scripts/images, strictly masked synthetic pseudonyms `CLS-ROMEO-01`, `FW-TANGO-04`, `POL-ECHO-531`, `RULE-ZULU-2213`, and `192.0.2.x` / `198.51.100.x` RFC 5737 addresses). Each switches interactively across **Overview**, **Devices (list + cluster detail)**, **Policy (rule table + rule detail)**, **Compliance (3-view)**, and **Operations › HA and failover**, and includes a working rail expand/collapse toggle (`56 px` ↔ `244 px` / `236 px`).

### Alternative A — "Crisp Daylight" (Recommended)

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=1440, initial-scale=1.0">
<title>Overwatch — Alternative A: Crisp Daylight</title>
<style>
  *, *::before, *::after { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px; line-height: 20px;
    background: #F4F6F9; color: #141923;
    -webkit-font-smoothing: antialiased;
    font-variant-numeric: tabular-nums;
  }
  :root {
    --bg-canvas: #F4F6F9;
    --bg-surface: #FFFFFF;
    --bg-subtle: #F8FAFC;
    --bg-muted: #EEF1F6;
    --border: #E2E7EE;
    --border-strong: #CBD3DF;
    --ink: #141923;
    --ink-2: #525D6F;
    --ink-3: #7B8698;
    --accent: #2B50D8;
    --accent-soft: #EAF0FD;
    --accent-ink: #1A37A8;
    --ok-bg: #E4F5E8; --ok-ink: #0B6E29; --ok-fill: #15803D;
    --warn-bg: #FEF2D6; --warn-ink: #855300; --warn-border: #F3C66F;
    --bad-fill: #CC2E2E; --bad-bg: #FCE8E8; --bad-ink: #991B1B;
    --cp: #C2338A; --vsx: #4A3AA7; --pan: #D9731A; --asa: #0E7490; --ftnt: #B42318;
    --r-card: 8px; --r-ctrl: 8px; --r-pill: 6px;
    --mono: "JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace;
  }
  .hatch {
    background-color: #EEF1F6;
    background-image: repeating-linear-gradient(135deg, transparent 0 4px, #CBD3DF 4px 5.5px);
    border: 1px solid #CBD3DF;
    color: #495466;
  }
  .bar-hatch {
    background-color: #EEF1F6;
    background-image: repeating-linear-gradient(135deg, #CBD3DF 0 3px, #EEF1F6 3px 6px);
  }
  /* Mockup preview strip */
  .preview-bar {
    height: 36px; background: #141923; color: #E2E7EE;
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 16px; font-size: 12px; border-bottom: 1px solid #2A3242;
  }
  .preview-tabs { display: flex; gap: 4px; }
  .preview-tab {
    background: transparent; border: 1px solid transparent; color: #A6B0C0;
    padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: 500; cursor: pointer;
  }
  .preview-tab:hover { color: #FFFFFF; background: rgba(255,255,255,0.07); }
  .preview-tab.active { background: #2B50D8; color: #FFFFFF; font-weight: 600; }

  /* Rail-only shell */
  .shell { display: flex; min-height: calc(100vh - 36px); }
  .rail {
    width: 56px; background: var(--bg-surface); border-right: 1px solid var(--border);
    display: flex; flex-direction: column; flex-shrink: 0;
    position: sticky; top: 0; height: calc(100vh - 36px);
    transition: width 120ms ease;
  }
  .rail.expanded { width: 244px; }
  .rail-head {
    height: 52px; display: flex; align-items: center; justify-content: center;
    padding: 0 10px; border-bottom: 1px solid var(--border); gap: 10px;
  }
  .rail.expanded .rail-head { justify-content: space-between; padding: 0 14px; }
  .brand-mark {
    width: 28px; height: 28px; border-radius: 7px;
    background: linear-gradient(135deg, #0C1A2B, #0A7F96 55%, #1F5FE0);
    color: #FFF; font-weight: 700; font-size: 12px;
    display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }
  .brand-word { display: none; font-weight: 700; font-size: 15px; color: #0C1A2B; letter-spacing: -0.01em; }
  .rail.expanded .brand-word { display: inline; }
  .rail-fold {
    width: 26px; height: 26px; border-radius: 6px; border: 1px solid var(--border);
    background: var(--bg-surface); color: var(--ink-2); cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; padding: 0;
  }
  .rail-fold:hover { background: var(--bg-subtle); color: var(--ink); }
  .rail-search { padding: 8px; border-bottom: 1px solid var(--border); display: flex; justify-content: center; }
  .rail-search-box {
    display: none; width: 100%; height: 32px; border: 1px solid var(--border);
    border-radius: 6px; padding: 0 10px; font-size: 12.5px; background: var(--bg-subtle); color: var(--ink);
  }
  .rail.expanded .rail-search-box { display: block; }
  .rail.expanded .rail-search-icon { display: none; }
  .rail-nav {
    flex: 1; overflow-y: auto; padding: 8px 6px;
    display: flex; flex-direction: column; gap: 2px; align-items: center;
  }
  .rail.expanded .rail-nav { align-items: stretch; padding: 8px 10px; }
  .nav-btn {
    width: 40px; min-height: 36px; border-radius: 8px; border: 0;
    background: transparent; color: var(--ink-2); cursor: pointer;
    display: flex; align-items: center; justify-content: center; gap: 10px;
    font-size: 13px; font-weight: 500; padding: 6px; text-align: left;
  }
  .rail.expanded .nav-btn { width: 100%; justify-content: flex-start; padding: 6px 10px; }
  .nav-btn:hover { background: var(--bg-subtle); color: var(--ink); }
  .nav-btn.active { background: var(--accent-soft); color: var(--accent-ink); font-weight: 600; }
  .nav-lbl { display: none; line-height: 16px; white-space: normal; }
  .rail.expanded .nav-lbl { display: inline; }
  .nav-sep { width: 32px; height: 1px; background: var(--border); margin: 6px 0; }
  .rail.expanded .nav-sep { width: auto; margin: 6px 4px; }
  .rail-foot {
    border-top: 1px solid var(--border); padding: 8px 6px;
    display: flex; flex-direction: column; align-items: center; gap: 6px;
  }
  .rail.expanded .rail-foot { align-items: stretch; padding: 10px 12px; }
  .mask-badge {
    font-size: 11px; font-weight: 600; border-radius: 5px;
    background: #FBF4DC; color: #7A5C12; border: 1px solid #EAD79C;
    padding: 2px 5px; white-space: nowrap; text-align: center;
  }
  .mask-full { display: none; }
  .rail.expanded .mask-short { display: none; }
  .rail.expanded .mask-full { display: inline; }
  .foot-row { display: flex; align-items: center; justify-content: center; gap: 8px; font-size: 12px; color: var(--ink-2); }
  .rail.expanded .foot-row { justify-content: space-between; }
  .ok-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ok-fill); display: inline-block; }
  .avatar {
    width: 30px; height: 30px; border-radius: 50%;
    background: var(--accent-soft); color: var(--accent-ink);
    font-size: 12px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }

  /* Main canvas */
  .canvas { flex: 1; min-width: 0; padding: 18px 24px 28px; display: flex; flex-direction: column; gap: 14px; }
  .screen { display: none; flex-direction: column; gap: 14px; }
  .screen.active { display: flex; }

  /* Header & ScopeBar */
  .page-head {
    display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  }
  .page-title { font-size: 20px; line-height: 26px; font-weight: 600; margin: 0; letter-spacing: -0.01em; }
  .page-sub { font-size: 13px; line-height: 18px; color: var(--ink-2); margin: 2px 0 0; }
  .head-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  .scopebar {
    min-height: 48px; background: var(--bg-surface); border: 1px solid var(--border);
    border-radius: var(--r-card); padding: 8px 14px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  }

  /* Controls */
  .btn {
    height: 32px; padding: 0 12px; border-radius: var(--r-ctrl);
    border: 1px solid var(--border-strong); background: var(--bg-surface); color: var(--ink);
    font-size: 12.5px; font-weight: 500; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px; white-space: nowrap;
  }
  .btn:hover { background: var(--bg-subtle); }
  .btn.primary { background: var(--accent); border-color: var(--accent); color: #FFFFFF; font-weight: 600; }
  .btn.primary:hover { filter: brightness(0.95); }
  .btn.tonal { background: var(--accent-soft); border-color: #C9D8FA; color: var(--accent-ink); font-weight: 600; }

  .tab-strip {
    display: flex; align-items: center; gap: 2px; border-bottom: 1px solid var(--border);
  }
  .tab-item {
    background: transparent; border: 0; border-bottom: 2px solid transparent;
    padding: 8px 12px; font-size: 13px; font-weight: 500; color: var(--ink-2); cursor: pointer; white-space: nowrap;
  }
  .tab-item:hover { color: var(--ink); }
  .tab-item.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }

  .seg {
    display: inline-flex; background: var(--bg-muted); border: 1px solid var(--border);
    border-radius: var(--r-ctrl); padding: 2px; gap: 2px;
  }
  .seg button {
    border: 0; background: transparent; color: var(--ink-2);
    height: 26px; padding: 0 10px; border-radius: 6px; font-size: 12px; font-weight: 500; cursor: pointer;
  }
  .seg button.active { background: var(--bg-surface); color: var(--ink); font-weight: 600; box-shadow: 0 1px 2px rgba(20,25,35,0.06); }

  /* KPI Strip (always full width, neutral figures) */
  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
  .kpi-card {
    background: var(--bg-surface); border: 1px solid var(--border);
    border-radius: var(--r-card); padding: 12px 14px;
    display: flex; flex-direction: column; gap: 3px; min-width: 0;
  }
  .kpi-lbl { font-size: 11px; line-height: 14px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--ink-2); display: flex; justify-content: space-between; align-items: center; }
  .kpi-fig { font-size: 26px; line-height: 30px; font-weight: 600; color: var(--ink); }
  .kpi-meta { font-size: 12px; line-height: 16px; color: var(--ink-2); }

  /* Surface Card & FilterToolbar */
  .card { background: var(--bg-surface); border: 1px solid var(--border); border-radius: var(--r-card); overflow: hidden; }
  .card-head {
    padding: 10px 14px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .card-title { font-size: 14px; font-weight: 600; margin: 0; }
  .toolbar {
    padding: 8px 12px; background: var(--bg-subtle); border-bottom: 1px solid var(--border);
    display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
  }
  .f-chip {
    height: 26px; padding: 0 9px; border-radius: var(--r-pill);
    border: 1px solid var(--border); background: var(--bg-surface); color: var(--ink-2);
    font-size: 12px; font-weight: 500; cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
  }
  .f-chip.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent-ink); font-weight: 600; }
  .f-input, .f-select {
    height: 28px; padding: 0 9px; border-radius: 6px;
    border: 1px solid var(--border-strong); background: var(--bg-surface); color: var(--ink);
    font-size: 12.5px; outline: none;
  }
  .f-input:focus, .f-select:focus { border-color: var(--accent); }

  /* Pills & Marks */
  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    height: 21px; padding: 0 7px; border-radius: var(--r-pill);
    font-size: 11.5px; font-weight: 600; white-space: nowrap;
  }
  .pill.ok { background: var(--ok-bg); color: var(--ok-ink); }
  .pill.warn { background: var(--warn-bg); color: var(--warn-ink); border: 1px solid var(--warn-border); }
  .pill.crit { background: var(--bad-fill); color: #FFFFFF; }
  .pill.high { background: var(--bad-bg); color: var(--bad-ink); border: 1px solid var(--bad-fill); }
  .pill.neutral { background: var(--bg-muted); color: var(--ink-2); border: 1px solid var(--border); }
  .pill.role-active { background: var(--ink); color: #FFFFFF; letter-spacing: 0.03em; font-size: 11px; }
  .pill.role-standby { background: transparent; color: var(--ink); border: 1px solid var(--border-strong); letter-spacing: 0.03em; font-size: 11px; }

  .v-badge {
    display: inline-flex; align-items: center; gap: 5px;
    height: 20px; padding: 0 6px; border-radius: 5px;
    border: 1px solid var(--border); background: var(--bg-surface);
    font-size: 11px; font-weight: 700; color: var(--ink); letter-spacing: 0.03em; white-space: nowrap;
  }
  .v-sq { width: 7px; height: 7px; border-radius: 2px; flex-shrink: 0; }

  /* Compact Data Table (34px row baseline, unbroken identities) */
  table.dt { width: 100%; border-collapse: collapse; font-size: 13px; }
  table.dt th {
    text-align: left; height: 32px; padding: 0 12px;
    background: var(--bg-subtle); color: var(--ink-2);
    font-size: 11px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase;
    border-bottom: 1px solid var(--border); white-space: nowrap;
  }
  table.dt td {
    height: 34px; padding: 5px 12px; border-bottom: 1px solid var(--border);
    vertical-align: middle; color: var(--ink);
  }
  table.dt tbody tr:last-child td { border-bottom: 0; }
  table.dt tbody tr.clickable { cursor: pointer; }
  table.dt tbody tr.clickable:hover td { background: #F7F9FC; }
  table.dt tbody tr.selected td { background: var(--accent-soft); }
  .id-cell { font-family: var(--mono); font-size: 12.5px; font-weight: 600; white-space: nowrap; color: var(--ink); }
  .mono { font-family: var(--mono); font-size: 12.5px; }
  .num { text-align: right; font-family: var(--mono); font-size: 12.5px; }
  .muted { color: var(--ink-2); font-size: 12px; }
  .table-foot {
    height: 34px; padding: 0 12px; border-top: 1px solid var(--border); background: var(--bg-subtle);
    display: flex; align-items: center; justify-content: space-between; font-size: 12px; color: var(--ink-2);
  }

  /* Stacked ratio bar */
  .ratio-bar {
    height: 10px; border-radius: 5px; overflow: hidden; display: flex;
    background: var(--bg-muted); border: 1px solid var(--border); width: 210px;
  }
  .rb-pass { background: var(--ok-fill); }
  .rb-fail { background: var(--bad-fill); }

  /* Split Layouts */
  .split-devices { display: grid; grid-template-columns: 276px minmax(0, 1fr); gap: 14px; align-items: start; }
  .split-policy { display: grid; grid-template-columns: minmax(0, 1fr) 336px; gap: 14px; align-items: start; }
  .kv-grid { display: grid; grid-template-columns: 124px minmax(0, 1fr); row-gap: 7px; column-gap: 10px; font-size: 12.5px; }
  .kv-k { color: var(--ink-2); font-weight: 500; }
  .kv-v { color: var(--ink); font-weight: 500; }
</style>
</head>
<body>

<div class="preview-bar">
  <div><strong>Overwatch UI v2 — Alternative A (Crisp Daylight · Recommended)</strong> · 1440×900 · Masked session (aiview)</div>
  <div class="preview-tabs" role="tablist" aria-label="Mockup screen switcher">
    <button class="preview-tab active" data-target="overview">1. Overview</button>
    <button class="preview-tab" data-target="devices">2. Devices + Cluster Detail</button>
    <button class="preview-tab" data-target="policy">3. Policy + Rule Detail</button>
    <button class="preview-tab" data-target="compliance">4. Compliance</button>
    <button class="preview-tab" data-target="operations">5. Operations › HA &amp; Failover</button>
  </div>
</div>

<div class="shell">
  <!-- Collapsible Rail-Only Shell -->
  <aside class="rail" id="railA" aria-label="Primary sidebar">
    <div class="rail-head">
      <div style="display:flex;align-items:center;gap:9px;">
        <span class="brand-mark">OW</span>
        <span class="brand-word">Overwatch</span>
      </div>
      <button class="rail-fold" id="foldBtnA" aria-label="Toggle navigation labels" title="Expand or collapse menu">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18l6-6-6-6"/></svg>
      </button>
    </div>
    <div class="rail-search">
      <input class="rail-search-box" type="search" placeholder="Search devices, rules…" aria-label="Global search">
      <button class="nav-btn rail-search-icon" aria-label="Search" title="Search">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
      </button>
    </div>
    <nav class="rail-nav" aria-label="Primary">
      <button class="nav-btn active" data-nav="overview" aria-label="Overview" title="Overview">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
        <span class="nav-lbl">Overview</span>
      </button>
      <button class="nav-btn" data-nav="devices" aria-label="Devices" title="Devices">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/></svg>
        <span class="nav-lbl">Devices</span>
      </button>
      <button class="nav-btn" data-nav="policy" aria-label="Policy and changes" title="Policy and changes">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z"/></svg>
        <span class="nav-lbl">Policy and changes</span>
      </button>
      <button class="nav-btn" data-nav="compliance" aria-label="Compliance and security" title="Compliance and security">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M9 12l2 2 4-4"/><rect x="4" y="3" width="16" height="18" rx="2"/></svg>
        <span class="nav-lbl">Compliance and security</span>
      </button>
      <button class="nav-btn" aria-label="Backups" title="Backups">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7"/><ellipse cx="12" cy="7" rx="8" ry="3"/></svg>
        <span class="nav-lbl">Backups</span>
      </button>
      <button class="nav-btn" data-nav="operations" aria-label="Operations" title="Operations">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M4 12h4l2.5-6 3 12 2.5-6H20"/></svg>
        <span class="nav-lbl">Operations</span>
      </button>
      <button class="nav-btn" aria-label="Reports" title="Reports">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M6 3h9l4 4v14H6z"/><path d="M9 13h6M9 17h4"/></svg>
        <span class="nav-lbl">Reports</span>
      </button>
      <button class="nav-btn" aria-label="Tools" title="Tools">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2-2 1.5-2.5z"/></svg>
        <span class="nav-lbl">Tools</span>
      </button>
      <div class="nav-sep" role="presentation"></div>
      <button class="nav-btn" aria-label="Administration" title="Administration">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1L7 17M17 7l2.1-2.1"/></svg>
        <span class="nav-lbl">Administration</span>
      </button>
    </nav>
    <div class="rail-foot">
      <div class="mask-badge" title="aiview · names masked">
        <span class="mask-short">MSK</span>
        <span class="mask-full">aiview · names masked</span>
      </div>
      <div class="foot-row" title="All 18 service pods running and ready (CI/e2e excluded)">
        <span style="display:inline-flex;align-items:center;gap:6px;"><span class="ok-dot"></span><span class="nav-lbl">Platform OK</span></span>
      </div>
      <div class="foot-row">
        <span class="avatar" title="AIView Auditor (replay_viewer)">AI</span>
        <span class="nav-lbl" style="font-size:12px;color:var(--ink);">aiview<br><span style="color:var(--ink-2);font-size:11px;">Replay viewer</span></span>
      </div>
    </div>
  </aside>

  <main class="canvas">
    <!-- ==================== 1. OVERVIEW ==================== -->
    <section class="screen active" id="scrA-overview">
      <header class="page-head">
        <div>
          <h1 class="page-title">Overview</h1>
          <p class="page-sub">Estate assurance from stored evidence · 136 enrolled devices · 45 clusters · evaluated 2026-12-07 16:14 GMT+3</p>
        </div>
        <div class="head-right">
          <span class="pill neutral">Newest read 3 h ago</span>
          <span class="pill warn">2 devices over 72 h old</span>
        </div>
      </header>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-lbl">Enrolled devices</div>
          <div class="kpi-fig">136</div>
          <div class="kpi-meta">45 clusters · 32 standalone · 9 managers · 5 appliances</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">HA clusters ready <span class="pill ok">Verified</span></div>
          <div class="kpi-fig">36 <span style="font-size:14px;font-weight:500;color:var(--ink-2);">of 45</span></div>
          <div class="kpi-meta">31 can fail over now · 5 readiness only · 7 blocked · 2 UNKNOWN</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Backup targets archived</div>
          <div class="kpi-fig">129 <span style="font-size:14px;font-weight:500;color:var(--ink-2);">of 131</span></div>
          <div class="kpi-meta">02:00 GMT+3 schedule · 2 targets without archive</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Inventory freshness (&lt; 24 h)</div>
          <div class="kpi-fig">134 <span style="font-size:14px;font-weight:500;color:var(--ink-2);">of 136</span></div>
          <div class="kpi-meta">2 stale (&gt; 72 h) · 0 never read</div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title">What to look at today</h2>
          <div style="display:flex;gap:6px;">
            <span class="pill high">Act now · 4</span>
            <span class="pill warn">Review · 5</span>
            <span class="pill neutral">Watch · 2</span>
          </div>
        </div>
        <table class="dt" aria-label="Attention items">
          <thead>
            <tr><th style="width:110px;">Priority</th><th>Finding &amp; affected scope</th><th style="width:180px;">Evidence age</th><th style="width:130px;text-align:right;">Destination</th></tr>
          </thead>
          <tbody>
            <tr>
              <td><span class="pill crit">Act now</span></td>
              <td><strong>7 HA clusters not ready for failover</strong><br><span class="muted"><span class="mono">CLS-TITAN-08, CLS-JULIET-09, CLS-BRAVO-07</span> +4 more · Failed check: Configuration sync, Cluster IP table</span></td>
              <td class="mono muted">checked 3 h ago</td>
              <td style="text-align:right;"><button class="btn" onclick="switchA('operations')">HA readiness →</button></td>
            </tr>
            <tr>
              <td><span class="pill crit">Act now</span></td>
              <td><strong>2 backup targets have no stored archive</strong><br><span class="muted"><span class="mono">FW-BEACON-02, FW-BEACON-05</span> · Counted from artefact store</span></td>
              <td class="mono muted">never archived</td>
              <td style="text-align:right;"><span class="muted" style="font-weight:600;color:var(--accent);">Backups →</span></td>
            </tr>
            <tr>
              <td><span class="pill high">Act now</span></td>
              <td><strong>62 devices match an actively exploited advisory</strong><br><span class="muted"><span class="mono">FW-XRAY-04, FW-DELTA-02, FW-ZULU-03</span> +59 more · Listed in CISA Known Exploited Vulnerabilities</span></td>
              <td class="mono muted">loaded 12 h ago</td>
              <td style="text-align:right;"><span class="muted" style="font-weight:600;color:var(--accent);">Lifecycle →</span></td>
            </tr>
            <tr>
              <td><span class="pill high">Act now</span></td>
              <td><strong>97 firewalls fail at least one critical control</strong><br><span class="muted"><span class="mono">FW-GOLF-02, FW-WHISKEY-04, FW-QUEBEC-07</span> +94 more · Most common: Enforce SSH Protocol v2 Only (59 of 59)</span></td>
              <td class="mono muted">evaluated 1 h ago</td>
              <td style="text-align:right;"><button class="btn" onclick="switchA('compliance')">Compliance →</button></td>
            </tr>
            <tr>
              <td><span class="pill warn">Review</span></td>
              <td><strong>24 collection jobs failed in the last 24 h</strong><br><span class="muted"><span class="mono">FW-UNIFORM-09-M2, FW-UNIFORM-09-M1, FW-KILO-01-M1</span> +21 more · Most common: Palo Alto key exchange failed (10)</span></td>
              <td class="mono muted">latest 4 h ago</td>
              <td style="text-align:right;"><span class="muted" style="font-weight:600;color:var(--accent);">Jobs →</span></td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Compliance by framework</h2>
            <div class="muted">Technical configuration checks against stored snapshots · Not an audit certification</div>
          </div>
          <div style="display:flex;gap:12px;font-size:12px;color:var(--ink-2);align-items:center;">
            <span><span style="display:inline-block;width:9px;height:9px;background:var(--ok-fill);border-radius:2px;margin-right:4px;"></span>Pass</span>
            <span><span style="display:inline-block;width:9px;height:9px;background:var(--bad-fill);border-radius:2px;margin-right:4px;"></span>Fail</span>
            <span><span class="bar-hatch" style="display:inline-block;width:11px;height:9px;border:1px solid #CBD3DF;border-radius:2px;margin-right:4px;"></span>No evidence</span>
          </div>
        </div>
        <table class="dt" aria-label="Framework summary">
          <tbody>
            <tr>
              <td style="width:190px;font-weight:600;">CIS Benchmark</td>
              <td><div class="ratio-bar" style="width:100%;"><div class="rb-pass" style="width:34.8%"></div><div class="rb-fail" style="width:51.4%"></div><div class="bar-hatch" style="width:13.8%"></div></div></td>
              <td class="num" style="width:310px;"><strong>40.4%</strong> of evidenced pass · 13.8% no evidence</td>
            </tr>
            <tr>
              <td style="font-weight:600;">NIST SP 800-53</td>
              <td><div class="ratio-bar" style="width:100%;"><div class="rb-pass" style="width:35.4%"></div><div class="rb-fail" style="width:50.6%"></div><div class="bar-hatch" style="width:14.0%"></div></div></td>
              <td class="num"><strong>41.2%</strong> of evidenced pass · 14.0% no evidence</td>
            </tr>
            <tr>
              <td style="font-weight:600;">PCI-DSS v4.0.1</td>
              <td><div class="ratio-bar" style="width:100%;"><div class="rb-pass" style="width:28.6%"></div><div class="rb-fail" style="width:54.4%"></div><div class="bar-hatch" style="width:17.0%"></div></div></td>
              <td class="num"><strong>34.4%</strong> of evidenced pass · 17.0% no evidence</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- ==================== 2. DEVICES (LIST + CLUSTER DETAIL) ==================== -->
    <section class="screen" id="scrA-devices">
      <header class="page-head">
        <div>
          <h1 class="page-title">Devices</h1>
          <p class="page-sub">136 enrolled devices · 45 clusters · 134 read under 24 h · 2 stale (&gt; 72 h)</p>
        </div>
        <div class="head-right">
          <span class="pill neutral" title="Collection and enrollment require Operator or Security Admin">Read-only session · 3 write/collect actions hidden</span>
          <button class="btn">Lifecycle &amp; security</button>
          <button class="btn primary">Export inventory CSV</button>
        </div>
      </header>

      <div class="split-devices">
        <!-- Left Cluster/Device Navigator -->
        <div class="card">
          <div class="toolbar" style="flex-direction:column;align-items:stretch;">
            <input class="f-input" placeholder="Filter cluster or member…" aria-label="Filter devices">
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;">
              <select class="f-select" aria-label="Vendor"><option>All vendors (7)</option><option>Check Point</option><option>Palo Alto</option><option>Cisco ASA</option><option>Fortinet</option></select>
              <select class="f-select" aria-label="Freshness"><option>All ages (136)</option><option>Read &lt; 24 h (134)</option><option>Stale &gt; 72 h (2)</option></select>
            </div>
          </div>
          <table class="dt" aria-label="Enrolled clusters and devices">
            <tbody>
              <tr class="clickable selected">
                <td>
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <span class="id-cell">CLS-ROMEO-01</span>
                    <span class="v-badge"><span class="v-sq" style="background:var(--cp)"></span>CP</span>
                  </div>
                  <div class="muted">2 members · R81.20 · read 3 h ago</div>
                </td>
              </tr>
              <tr class="clickable">
                <td>
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <span class="id-cell">CLS-BRAVO-07</span>
                    <span class="v-badge"><span class="v-sq" style="background:var(--pan)"></span>PAN</span>
                  </div>
                  <div class="muted">2 members · 4 VSYS · read 4 h ago</div>
                </td>
              </tr>
              <tr class="clickable">
                <td>
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <span class="id-cell">CLS-ECHO-02</span>
                    <span class="v-badge"><span class="v-sq" style="background:var(--vsx)"></span>VSX</span>
                  </div>
                  <div class="muted">VSX · 3 virtual systems · read 3 h ago</div>
                </td>
              </tr>
              <tr class="clickable">
                <td>
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <span class="id-cell">CLS-FOXTROT-07</span>
                    <span class="v-badge"><span class="v-sq" style="background:var(--asa)"></span>ASA</span>
                  </div>
                  <div class="muted">2 members · 9.18(4)50 · read 4 h ago</div>
                </td>
              </tr>
              <tr class="clickable">
                <td>
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <span class="id-cell">CLS-XRAY-05</span>
                    <span class="v-badge"><span class="v-sq" style="background:var(--ftnt)"></span>FTNT</span>
                  </div>
                  <div class="muted">2 members · FortiOS 7.4.13 · read 4 h ago</div>
                </td>
              </tr>
              <tr class="clickable">
                <td>
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                    <span class="id-cell">FW-ALPHA-09</span>
                    <span class="pill warn" style="height:18px;font-size:10.5px;">Stale · 6 d</span>
                  </div>
                  <div class="muted">Standalone · Check Point · read 6 d ago</div>
                </td>
              </tr>
            </tbody>
          </table>
          <div class="table-foot"><span>1–6 of 91 units</span><span>‹ ›</span></div>
        </div>

        <!-- Right Cluster Detail Workspace -->
        <div style="display:flex;flex-direction:column;gap:12px;min-width:0;">
          <div class="card" style="padding:14px 16px;">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;">
              <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <span class="v-badge"><span class="v-sq" style="background:var(--cp)"></span>CP</span>
                  <h2 style="margin:0;font-size:19px;font-weight:600;" class="mono">CLS-ROMEO-01</h2>
                  <span class="pill ok">Live</span>
                  <span class="pill ok">Identity verified</span>
                  <span class="pill ok">HA Ready</span>
                </div>
                <div class="muted" style="margin-top:4px;">Check Point ClusterXL · High availability · Appliance 29200 · Gaia R81.20 Take 119 · Managed by <span class="mono">DOM-BRAVO-01</span></div>
              </div>
              <button class="btn" onclick="switchA('policy')">Open assigned policy (POL-ECHO-531) →</button>
            </div>
            <div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--border);display:flex;gap:8px;flex-wrap:wrap;align-items:center;font-size:12px;color:var(--ink-2);">
              <span>Inventory: <strong class="mono">3 h ago</strong></span> ·
              <span>Configuration: <strong class="mono">15 h ago</strong></span> ·
              <span>Policy: <strong class="mono">4 h ago</strong></span> ·
              <span>Backup: <strong class="mono">13 h ago</strong></span>
              <span style="margin-left:auto;display:inline-flex;gap:5px;">
                <span class="pill neutral">SEE · 2 members</span>
                <span class="pill warn">VERIFY · 3 drift items</span>
                <span class="pill ok">RECOVER · Archived</span>
              </span>
            </div>
          </div>

          <div class="card">
            <div class="tab-strip" style="padding:0 10px;background:var(--bg-subtle);">
              <button class="tab-item active">Summary &amp; members (2)</button>
              <button class="tab-item">Interfaces (18)</button>
              <button class="tab-item">Routing (142)</button>
              <button class="tab-item">Configuration</button>
              <button class="tab-item">Alignment (3)</button>
              <button class="tab-item">Backups (14)</button>
              <button class="tab-item">System logs</button>
            </div>
            <div style="padding:14px;display:grid;grid-template-columns:1fr 1fr;gap:12px;border-bottom:1px solid var(--border);">
              <div class="card" style="padding:12px;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                  <span class="id-cell">FW-TANGO-04</span>
                  <div style="display:flex;gap:5px;"><span class="pill role-active">ACTIVE</span><span class="pill ok">In sync</span></div>
                </div>
                <div class="kv-grid">
                  <span class="kv-k">Management IP</span><span class="kv-v mono">192.0.2.14</span>
                  <span class="kv-k">Cluster sync IP</span><span class="kv-v mono">198.51.100.14</span>
                  <span class="kv-k">Policy installed</span><span class="kv-v mono">POL-ECHO-531 · 2026-12-05 21:32 GMT+3</span>
                  <span class="kv-k">Latest archive</span><span class="kv-v mono">721.3 MB · 13 h ago</span>
                </div>
              </div>
              <div class="card" style="padding:12px;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                  <span class="id-cell">FW-TANGO-05</span>
                  <div style="display:flex;gap:5px;"><span class="pill role-standby">STANDBY</span><span class="pill ok">In sync</span></div>
                </div>
                <div class="kv-grid">
                  <span class="kv-k">Management IP</span><span class="kv-v mono">192.0.2.15</span>
                  <span class="kv-k">Cluster sync IP</span><span class="kv-v mono">198.51.100.15</span>
                  <span class="kv-k">Policy installed</span><span class="kv-v mono">POL-ECHO-531 · 2026-12-05 21:32 GMT+3</span>
                  <span class="kv-k">Latest archive</span><span class="kv-v mono">718.9 MB · 13 h ago</span>
                </div>
              </div>
            </div>
            <table class="dt" aria-label="Cluster virtual interfaces">
              <thead><tr><th>Interface</th><th>Zone / VLAN</th><th>Cluster VIP</th><th>Member parity</th><th>Link state</th></tr></thead>
              <tbody>
                <tr><td class="id-cell">bond0.110</td><td>External ingress · VLAN 110</td><td class="mono">192.0.2.1</td><td><span class="pill neutral">Matched</span></td><td><span class="pill ok">Up (both)</span></td></tr>
                <tr><td class="id-cell">bond1.240</td><td>Core application · VLAN 240</td><td class="mono">198.51.100.1</td><td><span class="pill neutral">Matched</span></td><td><span class="pill ok">Up (both)</span></td></tr>
                <tr><td class="id-cell">eth3</td><td>Dedicated HA sync</td><td class="mono">198.51.100.12/30</td><td><span class="pill neutral">Member-specific IP</span></td><td><span class="pill ok">Up (both)</span></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- ==================== 3. POLICY (RULE TABLE + RULE DETAIL) ==================== -->
    <section class="screen" id="scrA-policy">
      <div class="scopebar">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <strong style="font-size:16px;">Policy</strong>
          <button class="btn tonal">
            <span class="v-sq" style="background:var(--cp)"></span>
            <span class="mono">POL-ECHO-531 · DOM-BRAVO-01</span>
            <span>▾</span>
          </button>
          <span class="pill neutral">Configured intent · not gateway proof</span>
        </div>
        <div class="muted" style="display:flex;gap:10px;align-items:center;">
          <span>Snapshot: <strong class="mono">2026-12-07 12:14 GMT+3 · 4 h ago</strong></span> ·
          <span>Targets: <strong class="mono">CLS-ROMEO-01, CLS-JULIET-09</strong> +2 more</span>
        </div>
        <div class="seg">
          <button class="active">Rules · 1,248</button>
          <button>Objects</button>
          <button>Hygiene</button>
          <button>Insights</button>
          <button>Changes · 14</button>
        </div>
      </div>

      <div class="split-policy">
        <div class="card">
          <div class="toolbar">
            <button class="f-chip active">All · 1,248</button>
            <button class="f-chip">Shadowed · 12</button>
            <button class="f-chip">Broad scope · 7</button>
            <button class="f-chip">Unused 90 d · 34</button>
            <input class="f-input" style="margin-left:auto;width:220px;" placeholder="Search rule, object, address…" aria-label="Search policy rules">
          </div>
          <table class="dt" aria-label="Policy rulebase">
            <thead>
              <tr>
                <th style="width:44px;">#</th>
                <th style="width:156px;">Rule</th>
                <th>Source → Destination</th>
                <th style="width:104px;">Service</th>
                <th style="width:84px;">Action</th>
                <th style="width:124px;">Finding</th>
              </tr>
            </thead>
            <tbody id="policyRowsA">
              <tr class="clickable selected" data-rname="RULE-ZULU-2213" data-rnum="1" data-ract="Accept" data-rsrc="GRP-EDGE-GW (192.0.2.0/24)" data-rdst="SVC-PAYMENT-API (198.51.100.10/32)" data-rsvc="https-443" data-rfind="Verified · Not shadowed">
                <td class="mono">1</td>
                <td class="id-cell">RULE-ZULU-2213</td>
                <td><span class="mono">GRP-EDGE-GW</span> → <span class="mono">SVC-PAYMENT-API</span></td>
                <td class="mono">https-443</td>
                <td><span class="pill neutral">Accept</span></td>
                <td><span class="pill neutral">Low scope</span></td>
              </tr>
              <tr class="clickable" data-rname="RULE-ALPHA-1040" data-rnum="2" data-ract="Deny" data-rsrc="ANY (0.0.0.0/0)" data-rdst="NET-MGMT-CORE (192.0.2.128/25)" data-rsvc="telnet-23, ssh-v1" data-rfind="Explicit block rule · Scoped">
                <td class="mono">2</td>
                <td class="id-cell">RULE-ALPHA-1040</td>
                <td><span class="mono">ANY</span> → <span class="mono">NET-MGMT-CORE</span></td>
                <td class="mono">telnet-23 +1</td>
                <td><span class="pill neutral">Deny</span></td>
                <td><span class="pill neutral">Low scope</span></td>
              </tr>
              <tr class="clickable" data-rname="RULE-HOTEL-0812" data-rnum="3" data-ract="Accept" data-rsrc="NET-PARTNER-VPN (198.51.100.64/26)" data-rdst="ANY" data-rsvc="tcp-8443" data-rfind="Broad destination (ANY)">
                <td class="mono">3</td>
                <td class="id-cell">RULE-HOTEL-0812</td>
                <td><span class="mono">NET-PARTNER-VPN</span> → <span class="mono">ANY</span></td>
                <td class="mono">tcp-8443</td>
                <td><span class="pill neutral">Accept</span></td>
                <td><span class="pill warn">Broad scope</span></td>
              </tr>
              <tr class="clickable" data-rname="RULE-OSCAR-0419" data-rnum="4" data-ract="Accept" data-rsrc="GRP-LEGACY-APP" data-rdst="NET-ARCHIVE-02 (192.0.2.64/27)" data-rsvc="https-443" data-rfind="Shadowed by #1 RULE-ZULU-2213">
                <td class="mono">4</td>
                <td class="id-cell">RULE-OSCAR-0419</td>
                <td><span class="mono">GRP-LEGACY-APP</span> → <span class="mono">NET-ARCHIVE-02</span></td>
                <td class="mono">https-443</td>
                <td><span class="pill neutral">Accept</span></td>
                <td><span class="pill high">Shadowed</span></td>
              </tr>
              <tr class="clickable" data-rname="RULE-VICTOR-0904" data-rnum="5" data-ract="Accept" data-rsrc="OBJ-DYNAMIC-TAG" data-rdst="SVC-BATCH-04 (198.51.100.44/32)" data-rsvc="tcp-9443" data-rfind="UNKNOWN · Dynamic gateway object not collected">
                <td class="mono">5</td>
                <td class="id-cell">RULE-VICTOR-0904</td>
                <td><span class="mono">OBJ-DYNAMIC-TAG</span> → <span class="mono">SVC-BATCH-04</span></td>
                <td class="mono">tcp-9443</td>
                <td><span class="pill neutral">Accept</span></td>
                <td><span class="pill hatch">UNKNOWN</span></td>
              </tr>
            </tbody>
          </table>
          <div class="table-foot"><span>1–5 of 1,248 rules</span><span>Per page: 50 · ‹ ›</span></div>
        </div>

        <!-- Synchronized Rule Detail Sheet (uses exact displayed rule pseudonym) -->
        <aside class="card" style="padding:14px 16px;" aria-label="Selected rule detail">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
            <span class="muted" id="rNumA">Rule #1 · POL-ECHO-531</span>
            <span class="pill neutral" id="rActA">Accept</span>
          </div>
          <h2 style="margin:0 0 12px;font-size:17px;font-weight:600;" class="mono" id="rTitleA">RULE-ZULU-2213</h2>
          <div class="kv-grid" style="padding-bottom:12px;border-bottom:1px solid var(--border);">
            <span class="kv-k">UID on manager</span><span class="kv-v mono" id="rUidA">RULE-ZULU-2213</span>
            <span class="kv-k">Source</span><span class="kv-v mono" id="rSrcA">GRP-EDGE-GW (192.0.2.0/24)</span>
            <span class="kv-k">Destination</span><span class="kv-v mono" id="rDstA">SVC-PAYMENT-API (198.51.100.10/32)</span>
            <span class="kv-k">Service</span><span class="kv-v mono" id="rSvcA">https-443</span>
            <span class="kv-k">Logging</span><span class="kv-v">Session end · forwarded</span>
            <span class="kv-k">Hygiene verdict</span><span class="kv-v" id="rFindA">Verified · Not shadowed</span>
            <span class="kv-k">Hit count (90 d)</span><span class="kv-v mono">184,920 hits · last 4 h ago</span>
          </div>
          <div style="margin-top:12px;">
            <div class="kpi-lbl" style="margin-bottom:6px;">Install targets (unbroken identities)</div>
            <div style="display:flex;flex-wrap:wrap;gap:6px;">
              <span class="pill neutral mono">CLS-ROMEO-01</span>
              <span class="pill neutral mono">CLS-JULIET-09</span>
              <span class="pill neutral">+2 more</span>
            </div>
          </div>
          <div style="margin-top:12px;padding:8px 10px;background:var(--bg-subtle);border:1px solid var(--border);border-radius:6px;font-size:12px;color:var(--ink-2);">
            <strong>Operator comment:</strong> Withheld in masked view (aiview).
          </div>
        </aside>
      </div>
    </section>

    <!-- ==================== 4. COMPLIANCE (D7 3-VIEW WORKSPACE) ==================== -->
    <section class="screen" id="scrA-compliance">
      <header class="page-head">
        <div>
          <h1 class="page-title">Compliance</h1>
          <p class="page-sub">118 of 122 firewalls evaluated · Last check 2026-12-07 15:28 GMT+3 · 1 h ago (oldest 5 h ago)</p>
        </div>
        <div class="head-right">
          <div class="seg" id="compTabsA">
            <button class="active" data-cv="controls">Controls · 64</button>
            <button data-cv="firewalls">Firewalls · 118 (+4 outside)</button>
            <button data-cv="gaps">Evidence gaps · 344</button>
          </div>
          <button class="btn">Re-check stale</button>
          <button class="btn primary">Export compliance CSV</button>
        </div>
      </header>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-lbl">Evidenced passing</div>
          <div class="kpi-fig">40.4%</div>
          <div class="kpi-meta">882 pass of 2,183 checks with evidence</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Evidence coverage</div>
          <div class="kpi-fig">86.4%</div>
          <div class="kpi-meta">2,183 evidenced of 2,527 applicable checks</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Critical &amp; high failing</div>
          <div class="kpi-fig">184</div>
          <div class="kpi-meta">Failing checks across 97 evaluated firewalls</div>
        </div>
        <div class="kpi-card hatch">
          <div class="kpi-lbl" style="color:#495466;">Outside totals <span class="pill hatch" style="height:18px;">UNKNOWN</span></div>
          <div class="kpi-fig">4 units</div>
          <div class="kpi-meta" style="color:#495466;">1 evaluation failed · 3 no configuration read</div>
        </div>
      </div>

      <div class="card" id="cvA-controls">
        <div class="toolbar">
          <button class="f-chip active">All · 64</button>
          <button class="f-chip">Failing · 42</button>
          <button class="f-chip">No evidence · 14</button>
          <button class="f-chip">Passing · 8</button>
          <select class="f-select" aria-label="Severity"><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
          <select class="f-select" aria-label="Vendor"><option>All vendors (grouped)</option><option>Check Point</option><option>Palo Alto</option><option>Cisco ASA</option><option>Fortinet</option></select>
          <input class="f-input" style="margin-left:auto;width:210px;" placeholder="Search control or CIS/NIST ID…" aria-label="Search controls">
        </div>
        <table class="dt" aria-label="Compliance controls">
          <thead>
            <tr><th>Control &amp; vendor scope</th><th style="width:112px;">Severity</th><th style="width:155px;">Failing / Evaluated</th><th style="width:235px;">Pass · Fail · No evidence</th></tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>Enforce SSH Protocol Version 2 Only</strong><br><span class="muted">CIS 2.5.3 · Check Point (59), Palo Alto (38) · Grouped requirement</span></td>
              <td><span class="pill crit">Critical</span></td>
              <td class="mono">59 / 97 fail</td>
              <td><div class="ratio-bar"><div class="rb-pass" style="width:39%"></div><div class="rb-fail" style="width:61%"></div></div></td>
            </tr>
            <tr>
              <td><strong>Restrict Administrative Access to Bastion Subnets</strong><br><span class="muted">CIS 2.5.1 · Check Point · 2 units have no evidence</span></td>
              <td><span class="pill crit">Critical</span></td>
              <td class="mono">22 / 57 fail · 2 gap</td>
              <td><div class="ratio-bar"><div class="rb-pass" style="width:59%"></div><div class="rb-fail" style="width:37%"></div><div class="bar-hatch" style="width:4%"></div></div></td>
            </tr>
            <tr>
              <td><strong>Enforce Central Remote Syslog / SIEM Forwarding</strong><br><span class="muted">NIST AU-4 · Palo Alto (38), Fortinet (9)</span></td>
              <td><span class="pill high">High</span></td>
              <td class="mono">38 / 47 fail</td>
              <td><div class="ratio-bar"><div class="rb-pass" style="width:19%"></div><div class="rb-fail" style="width:81%"></div></div></td>
            </tr>
            <tr>
              <td><strong>Configure Signed NTP Synchronization Peers</strong><br><span class="muted">NIST AU-8 · Check Point · 4 snapshots partial</span></td>
              <td><span class="pill warn">Medium</span></td>
              <td class="mono">6 / 55 fail · 4 gap</td>
              <td><div class="ratio-bar"><div class="rb-pass" style="width:82%"></div><div class="rb-fail" style="width:11%"></div><div class="bar-hatch" style="width:7%"></div></div></td>
            </tr>
            <tr>
              <td><strong>Configure Administrative Session Banner Notice</strong><br><span class="muted">NIST AC-8 · Palo Alto</span></td>
              <td><span class="pill neutral">Low</span></td>
              <td class="mono">3 / 38 fail</td>
              <td><div class="ratio-bar"><div class="rb-pass" style="width:92%"></div><div class="rb-fail" style="width:8%"></div></div></td>
            </tr>
            <tr>
              <td><strong>Define Failover Control-Link Encryption</strong><br><span class="muted">CIS 2.3.1 · Cisco ASA · Collector gate not enabled for section</span></td>
              <td><span class="pill high">High</span></td>
              <td class="mono muted">No evidence on 12</td>
              <td><div class="ratio-bar"><div class="bar-hatch" style="width:100%"></div></div></td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="card" id="cvA-firewalls" style="display:none;">
        <table class="dt" aria-label="Compliance by firewall">
          <thead><tr><th>Firewall / Operational unit</th><th>Vendor</th><th class="num">Pass</th><th class="num">Fail</th><th class="num">No evidence</th><th>Assessment state</th></tr></thead>
          <tbody>
            <tr><td class="id-cell">FW-TANGO-04</td><td><span class="v-badge"><span class="v-sq" style="background:var(--cp)"></span>CP</span></td><td class="num">26</td><td class="num">0</td><td class="num">0</td><td><span class="pill ok">Compliant (evidenced)</span></td></tr>
            <tr><td class="id-cell">FW-JULIET-06</td><td><span class="v-badge"><span class="v-sq" style="background:var(--pan)"></span>PAN</span></td><td class="num">18</td><td class="num">7</td><td class="num">2</td><td><span class="pill high">7 failing · 2 no evidence</span></td></tr>
            <tr><td class="id-cell">FW-BRAVO-09</td><td><span class="v-badge"><span class="v-sq" style="background:var(--asa)"></span>ASA</span></td><td class="num">UNKNOWN</td><td class="num">UNKNOWN</td><td class="num">14</td><td><span class="pill hatch">UNKNOWN · Outside totals (no config read)</span></td></tr>
          </tbody>
        </table>
      </div>

      <div class="card" id="cvA-gaps" style="display:none;padding:14px 16px;">
        <h3 style="margin:0 0 8px;font-size:14px;">Evidence gaps (344 checks without evidence — never counted as pass or 0)</h3>
        <div class="kv-grid">
          <span class="kv-k">Collector scope</span><span class="kv-v">198 checks — section requires a read command not yet enabled for that vendor</span>
          <span class="kv-k">Missing snapshot</span><span class="kv-v">102 checks — 3 enrolled firewalls have no stored configuration read yet</span>
          <span class="kv-k">Partial read</span><span class="kv-v">44 checks — stored section truncated during paging</span>
        </div>
      </div>
    </section>

    <!-- ==================== 5. OPERATIONS > HA AND FAILOVER ==================== -->
    <section class="screen" id="scrA-operations">
      <header class="page-head">
        <div>
          <h1 class="page-title">Operations</h1>
          <p class="page-sub">1,448 jobs finished (24 h) · 24 failed · 36 of 45 clusters ready · Job window open (12:00–13:00 GMT+3)</p>
        </div>
        <div class="head-right">
          <span class="pill neutral">Read-only view · Failover execution hidden for this role</span>
          <button class="btn">Collection schedules</button>
        </div>
      </header>

      <div class="tab-strip">
        <button class="tab-item active">HA and failover</button>
        <button class="tab-item">Jobs</button>
        <button class="tab-item">Device health</button>
        <button class="tab-item">Policy installation</button>
        <button class="tab-item">Static routes</button>
        <button class="tab-item">Script execution</button>
        <button class="tab-item">Event trigger</button>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-lbl">Ready clusters (31 + 5)</div>
          <div class="kpi-fig">36 <span style="font-size:14px;font-weight:500;color:var(--ink-2);">of 45</span></div>
          <div class="kpi-meta">31 can fail over now · 5 readiness-only vendor</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Blocked clusters</div>
          <div class="kpi-fig">7</div>
          <div class="kpi-meta">Failed one or more blocking readiness checks</div>
        </div>
        <div class="kpi-card hatch">
          <div class="kpi-lbl" style="color:#495466;">Readiness unknown <span class="pill hatch" style="height:18px;">UNKNOWN</span></div>
          <div class="kpi-fig">2</div>
          <div class="kpi-meta" style="color:#495466;">Missing independent peer corroboration</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-lbl">Latest readiness pass</div>
          <div class="kpi-fig">3 h ago</div>
          <div class="kpi-meta">2026-12-07 13:11 GMT+3 · 45 clusters enrolled</div>
        </div>
      </div>

      <div class="card">
        <div class="toolbar">
          <button class="f-chip active">All clusters · 45</button>
          <button class="f-chip">Can fail over now · 31</button>
          <button class="f-chip">Readiness only · 5</button>
          <button class="f-chip">Blocked · 7</button>
          <button class="f-chip">UNKNOWN · 2</button>
          <select class="f-select" aria-label="Filter vendor"><option>All vendors</option><option>Check Point</option><option>Palo Alto</option><option>Cisco ASA</option><option>Fortinet</option></select>
          <input class="f-input" style="margin-left:auto;width:200px;" placeholder="Search cluster or member…" aria-label="Search HA clusters">
          <button class="btn">Export CSV</button>
        </div>
        <table class="dt" aria-label="HA clusters readiness">
          <thead>
            <tr>
              <th style="width:120px;">Status</th>
              <th style="width:210px;">Cluster</th>
              <th style="width:265px;">Members (one per line)</th>
              <th>Blocking checks &amp; unassessed gates</th>
              <th style="width:118px;">Checked</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><span class="pill ok">Ready</span></td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;"><span class="id-cell">CLS-ROMEO-01</span><span class="v-badge"><span class="v-sq" style="background:var(--cp)"></span>CP</span></div>
                <div class="muted">High availability · Can fail over</div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;"><span class="pill role-active">ACTIVE</span><span class="id-cell">FW-TANGO-04-M1</span></div>
                <div style="display:flex;align-items:center;gap:6px;"><span class="pill role-standby">STANDBY</span><span class="id-cell">FW-TANGO-04-M2</span></div>
              </td>
              <td>10 of 11 blocking checks passed · <span class="pill hatch" title="Non-blocking unassessed gate: ARP table parity">1 not evaluated (ARP gate)</span></td>
              <td class="mono muted">3 h ago</td>
            </tr>
            <tr>
              <td><span class="pill ok">Ready</span></td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;"><span class="id-cell">CLS-FOXTROT-04</span><span class="v-badge"><span class="v-sq" style="background:var(--pan)"></span>PAN</span></div>
                <div class="muted">Active/passive · Can fail over</div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;"><span class="pill role-active">ACTIVE</span><span class="id-cell">FW-FOXTROT-04-M1</span></div>
                <div style="display:flex;align-items:center;gap:6px;"><span class="pill role-standby">PASSIVE</span><span class="id-cell">FW-FOXTROT-04-M2</span></div>
              </td>
              <td>7 of 7 blocking checks passed · Peer independently corroborated</td>
              <td class="mono muted">3 h ago</td>
            </tr>
            <tr>
              <td><span class="pill ok">Ready</span></td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;"><span class="id-cell">CLS-QUEBEC-03</span><span class="v-badge"><span class="v-sq" style="background:var(--asa)"></span>ASA</span></div>
                <div class="muted">Readiness only · Execution off</div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;"><span class="pill role-active">PRIMARY</span><span class="id-cell">FW-QUEBEC-03-M1</span></div>
                <div style="display:flex;align-items:center;gap:6px;"><span class="pill role-standby">STANDBY</span><span class="id-cell">FW-QUEBEC-03-M2</span></div>
              </td>
              <td>8 of 8 blocking checks passed · Saved configuration relation verified</td>
              <td class="mono muted">3 h ago</td>
            </tr>
            <tr>
              <td><span class="pill crit">Not ready</span></td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;"><span class="id-cell">CLS-BRAVO-07</span><span class="v-badge"><span class="v-sq" style="background:var(--pan)"></span>PAN</span></div>
                <div class="muted">Active/passive · Blocked</div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;"><span class="pill role-active">ACTIVE</span><span class="id-cell">FW-BRAVO-07-M1</span></div>
                <div style="display:flex;align-items:center;gap:6px;"><span class="pill role-standby">PASSIVE</span><span class="id-cell">FW-BRAVO-07-M2</span></div>
              </td>
              <td>5 of 7 passed · <strong style="color:var(--bad-ink);">Failed: Running configuration not synchronized, HA2 link down</strong></td>
              <td class="mono muted">4 h ago</td>
            </tr>
            <tr>
              <td><span class="pill hatch">UNKNOWN</span></td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;"><span class="id-cell">CLS-GOLF-05</span><span class="v-badge"><span class="v-sq" style="background:var(--ftnt)"></span>FTNT</span></div>
                <div class="muted">FGCP active-passive</div>
              </td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;"><span class="pill role-active">PRIMARY</span><span class="id-cell">FW-GOLF-05-M1</span></div>
                <div style="display:flex;align-items:center;gap:6px;"><span class="pill hatch">UNKNOWN</span><span class="id-cell">FW-GOLF-05-M2</span></div>
              </td>
              <td>Standby member <span class="mono">FW-GOLF-05-M2</span> SSH read timed out · One-sided claim never treated as ready</td>
              <td class="mono muted">4 h ago</td>
            </tr>
          </tbody>
        </table>
        <div class="table-foot"><span>1–5 of 45 clusters</span><span>‹ ›</span></div>
      </div>
    </section>
  </main>
</div>

<script>
  function switchA(id) {
    document.querySelectorAll('.preview-tab').forEach(b => b.classList.toggle('active', b.dataset.target === id));
    document.querySelectorAll('.rail-nav .nav-btn[data-nav]').forEach(b => b.classList.toggle('active', b.dataset.nav === id));
    document.querySelectorAll('.screen').forEach(s => s.classList.toggle('active', s.id === 'scrA-' + id));
  }
  document.querySelectorAll('.preview-tab').forEach(b => b.addEventListener('click', () => switchA(b.dataset.target)));
  document.querySelectorAll('.rail-nav .nav-btn[data-nav]').forEach(b => b.addEventListener('click', () => switchA(b.dataset.nav)));
  document.getElementById('foldBtnA').addEventListener('click', () => {
    document.getElementById('railA').classList.toggle('expanded');
  });
  document.querySelectorAll('#policyRowsA tr').forEach(row => {
    row.addEventListener('click', () => {
      document.querySelectorAll('#policyRowsA tr').forEach(r => r.classList.remove('selected'));
      row.classList.add('selected');
      document.getElementById('rTitleA').textContent = row.dataset.rname;
      document.getElementById('rUidA').textContent = row.dataset.rname;
      document.getElementById('rNumA').textContent = 'Rule #' + row.dataset.rnum + ' · POL-ECHO-531';
      document.getElementById('rActA').textContent = row.dataset.ract;
      document.getElementById('rSrcA').textContent = row.dataset.rsrc;
      document.getElementById('rDstA').textContent = row.dataset.rdst;
      document.getElementById('rSvcA').textContent = row.dataset.rsvc;
      document.getElementById('rFindA').textContent = row.dataset.rfind;
    });
  });
  document.querySelectorAll('#compTabsA button').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#compTabsA button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      ['controls', 'firewalls', 'gaps'].forEach(k => {
        document.getElementById('cvA-' + k).style.display = (k === btn.dataset.cv) ? 'block' : 'none';
      });
    });
  });
</script>
</body>
</html>
```

### Alternative B — "Hairline Workbench"

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=1440, initial-scale=1.0">
<title>Overwatch — Alternative B: Hairline Workbench</title>
<style>
  *, *::before, *::after { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 13px; line-height: 18px;
    background: #FFFFFF; color: #0F172A;
    -webkit-font-smoothing: antialiased;
    font-variant-numeric: tabular-nums;
  }
  :root {
    --rail-bg: #F6F8FA;
    --sheet: #FFFFFF;
    --band: #F9FAFB;
    --muted-bg: #F1F5F9;
    --line: #E2E8F0;
    --line-strong: #CBD5E1;
    --ink: #0F172A;
    --ink-2: #475569;
    --ink-3: #64748B;
    --accent: #1E40AF;
    --accent-soft: #EFF6FF;
    --ok-bg: #DCFCE7; --ok-ink: #166534; --ok-fill: #16A34A;
    --warn-bg: #FEF3C7; --warn-ink: #92400E; --warn-border: #F59E0B;
    --bad-fill: #B91C1C; --bad-bg: #FEE2E2; --bad-ink: #991B1B;
    --cp: #C2338A; --vsx: #4A3AA7; --pan: #D9731A; --asa: #0E7490; --ftnt: #B42318;
    --r: 4px;
    --mono: "JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace;
  }
  .hatch {
    background-color: #F1F5F9;
    background-image: repeating-linear-gradient(135deg, transparent 0 4px, #CBD5E1 4px 5.5px);
    border: 1px solid #CBD5E1;
    color: #334155;
  }
  .bar-hatch {
    background-color: #F1F5F9;
    background-image: repeating-linear-gradient(135deg, #CBD5E1 0 3px, #F1F5F9 3px 6px);
  }
  /* Mockup preview strip */
  .preview-bar {
    height: 34px; background: #0F172A; color: #E2E8F0;
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 16px; font-size: 12px;
  }
  .preview-tabs { display: flex; gap: 3px; }
  .preview-tab {
    background: transparent; border: 0; color: #94A3B8;
    padding: 4px 10px; border-radius: 4px; font-size: 12px; font-weight: 500; cursor: pointer;
  }
  .preview-tab:hover { color: #FFFFFF; background: rgba(255,255,255,0.08); }
  .preview-tab.active { background: #1E40AF; color: #FFFFFF; font-weight: 600; }

  /* Rail-only shell: tinted #F6F8FA rail on pure white sheet */
  .shell { display: flex; min-height: calc(100vh - 34px); }
  .rail {
    width: 52px; background: var(--rail-bg); border-right: 1px solid var(--line);
    display: flex; flex-direction: column; flex-shrink: 0;
    position: sticky; top: 0; height: calc(100vh - 34px);
    transition: width 120ms ease;
  }
  .rail.expanded { width: 236px; }
  .rail-head {
    height: 46px; display: flex; align-items: center; justify-content: center;
    padding: 0 8px; border-bottom: 1px solid var(--line); gap: 8px;
  }
  .rail.expanded .rail-head { justify-content: space-between; padding: 0 12px; }
  .brand-mark {
    width: 24px; height: 24px; border-radius: 4px;
    background: #0F172A; color: #FFF; font-weight: 700; font-size: 11px;
    display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }
  .brand-word { display: none; font-weight: 700; font-size: 14px; color: var(--ink); letter-spacing: -0.01em; }
  .rail.expanded .brand-word { display: inline; }
  .rail-fold {
    width: 24px; height: 24px; border-radius: 4px; border: 1px solid var(--line-strong);
    background: var(--sheet); color: var(--ink-2); cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; padding: 0;
  }
  .rail-search { padding: 6px; border-bottom: 1px solid var(--line); display: flex; justify-content: center; }
  .rail-search-box {
    display: none; width: 100%; height: 28px; border: 1px solid var(--line-strong);
    border-radius: 4px; padding: 0 8px; font-size: 12px; background: var(--sheet); color: var(--ink);
  }
  .rail.expanded .rail-search-box { display: block; }
  .rail.expanded .rail-search-icon { display: none; }
  .rail-nav {
    flex: 1; overflow-y: auto; padding: 6px 4px;
    display: flex; flex-direction: column; gap: 1px; align-items: center;
  }
  .rail.expanded .rail-nav { align-items: stretch; padding: 6px 8px; }
  .nav-btn {
    width: 38px; min-height: 32px; border-radius: 4px; border: 0;
    background: transparent; color: var(--ink-2); cursor: pointer;
    display: flex; align-items: center; justify-content: center; gap: 9px;
    font-size: 12.5px; font-weight: 500; padding: 5px; text-align: left;
  }
  .rail.expanded .nav-btn { width: 100%; justify-content: flex-start; padding: 5px 8px; }
  .nav-btn:hover { background: #EAEFF5; color: var(--ink); }
  .nav-btn.active {
    background: var(--sheet); color: var(--accent); font-weight: 600;
    box-shadow: inset 2px 0 0 var(--accent), 0 0 0 1px var(--line);
  }
  .nav-lbl { display: none; line-height: 15px; white-space: normal; }
  .rail.expanded .nav-lbl { display: inline; }
  .nav-sep { width: 28px; height: 1px; background: var(--line); margin: 5px 0; }
  .rail.expanded .nav-sep { width: auto; margin: 5px 2px; }
  .rail-foot {
    border-top: 1px solid var(--line); padding: 8px 4px;
    display: flex; flex-direction: column; align-items: center; gap: 6px;
  }
  .rail.expanded .rail-foot { align-items: stretch; padding: 8px 10px; }
  .mask-badge {
    font-size: 10.5px; font-weight: 700; border-radius: 3px;
    background: #FEF3C7; color: #78350F; border: 1px solid #FCD34D;
    padding: 1px 4px; text-align: center; letter-spacing: 0.02em;
  }
  .mask-full { display: none; }
  .rail.expanded .mask-short { display: none; }
  .rail.expanded .mask-full { display: inline; }
  .foot-row { display: flex; align-items: center; justify-content: center; gap: 6px; font-size: 11.5px; color: var(--ink-2); }
  .rail.expanded .foot-row { justify-content: space-between; }
  .ok-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok-fill); display: inline-block; }
  .avatar {
    width: 26px; height: 26px; border-radius: 4px;
    background: #0F172A; color: #FFFFFF;
    font-size: 11px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center;
  }

  /* Pure White Borderless Sheet Canvas */
  .sheet { flex: 1; min-width: 0; background: var(--sheet); display: flex; flex-direction: column; }
  .screen { display: none; flex-direction: column; }
  .screen.active { display: flex; }

  /* Full-bleed Header Band (46px–54px) */
  .head-band {
    padding: 12px 20px; border-bottom: 1px solid var(--line);
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  }
  .head-title { font-size: 17px; line-height: 22px; font-weight: 600; margin: 0; letter-spacing: -0.01em; display: inline; }
  .head-meta { font-size: 12px; color: var(--ink-2); margin-left: 10px; }
  .head-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  /* Inline Hairline KPI Ledger (Zero card boxes) */
  .ledger {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr));
    border-bottom: 1px solid var(--line); background: var(--band);
  }
  .ledger-cell {
    padding: 10px 20px; border-right: 1px solid var(--line);
    display: flex; flex-direction: column; gap: 2px; min-width: 0;
  }
  .ledger-cell:last-child { border-right: 0; }
  .l-lbl { font-size: 10.5px; font-weight: 600; letter-spacing: 0.05em; text-transform: uppercase; color: var(--ink-2); display: flex; justify-content: space-between; }
  .l-val { font-size: 21px; line-height: 25px; font-weight: 600; color: var(--ink); font-family: var(--mono); }
  .l-sub { font-size: 11.5px; color: var(--ink-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  /* Controls & Inline Filter Strip */
  .btn {
    height: 28px; padding: 0 10px; border-radius: var(--r);
    border: 1px solid var(--line-strong); background: var(--sheet); color: var(--ink);
    font-size: 12px; font-weight: 500; cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
  }
  .btn:hover { background: var(--band); }
  .btn.primary { background: var(--accent); border-color: var(--accent); color: #FFFFFF; font-weight: 600; }

  .tab-bar {
    display: flex; gap: 4px; padding: 0 20px; border-bottom: 1px solid var(--line); background: var(--sheet);
  }
  .tab-b {
    border: 0; background: transparent; border-bottom: 2px solid transparent;
    padding: 8px 10px; font-size: 12.5px; font-weight: 500; color: var(--ink-2); cursor: pointer;
  }
  .tab-b.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }

  .filter-bar {
    padding: 7px 20px; border-bottom: 1px solid var(--line); background: var(--sheet);
    display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
  }
  .chip {
    height: 24px; padding: 0 8px; border-radius: var(--r);
    border: 1px solid var(--line); background: var(--band); color: var(--ink-2);
    font-size: 11.5px; font-weight: 500; cursor: pointer;
  }
  .chip.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); font-weight: 600; }
  .inp, .sel {
    height: 26px; padding: 0 8px; border-radius: var(--r);
    border: 1px solid var(--line-strong); background: var(--sheet); color: var(--ink); font-size: 12px;
  }

  .seg { display: inline-flex; border: 1px solid var(--line-strong); border-radius: var(--r); overflow: hidden; }
  .seg button {
    border: 0; border-right: 1px solid var(--line); background: var(--sheet); color: var(--ink-2);
    height: 26px; padding: 0 10px; font-size: 11.5px; font-weight: 500; cursor: pointer;
  }
  .seg button:last-child { border-right: 0; }
  .seg button.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }

  /* Sharp Architectural Pills */
  .tag {
    display: inline-flex; align-items: center; gap: 4px;
    height: 19px; padding: 0 6px; border-radius: 3px;
    font-size: 11px; font-weight: 600; white-space: nowrap;
  }
  .tag.ok { background: var(--ok-bg); color: var(--ok-ink); }
  .tag.warn { background: var(--warn-bg); color: var(--warn-ink); border: 1px solid #FCD34D; }
  .tag.crit { background: var(--bad-fill); color: #FFFFFF; }
  .tag.high { background: var(--bad-bg); color: var(--bad-ink); border: 1px solid var(--bad-fill); }
  .tag.neutral { background: var(--muted-bg); color: var(--ink-2); border: 1px solid var(--line); }
  .tag.role-a { background: var(--ink); color: #FFFFFF; font-size: 10.5px; letter-spacing: 0.04em; }
  .tag.role-s { background: transparent; color: var(--ink); border: 1px solid var(--line-strong); font-size: 10.5px; letter-spacing: 0.04em; }

  .v-tag {
    display: inline-flex; align-items: center; gap: 4px;
    height: 18px; padding: 0 5px; border-radius: 3px;
    border: 1px solid var(--line); background: var(--sheet);
    font-size: 10.5px; font-weight: 700; color: var(--ink);
  }
  .v-dot { width: 6px; height: 6px; border-radius: 1px; }

  /* 30px High-Density Hairline Grid */
  table.wb { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  table.wb th {
    text-align: left; height: 28px; padding: 0 14px;
    background: var(--band); color: var(--ink-2);
    font-size: 10.5px; font-weight: 600; letter-spacing: 0.05em; text-transform: uppercase;
    border-bottom: 1px solid var(--line); white-space: nowrap;
  }
  table.wb td {
    height: 30px; padding: 3px 14px; border-bottom: 1px solid var(--line);
    vertical-align: middle; color: var(--ink);
  }
  table.wb tbody tr.click { cursor: pointer; }
  table.wb tbody tr.click:hover td { background: #F8FAFC; }
  table.wb tbody tr.sel td { background: var(--accent-soft); }
  table.wb tbody tr.sel td:first-child { box-shadow: inset 3px 0 0 var(--accent); }
  .id { font-family: var(--mono); font-size: 12px; font-weight: 600; white-space: nowrap; }
  .mono { font-family: var(--mono); font-size: 12px; }
  .num { text-align: right; font-family: var(--mono); font-size: 12px; }
  .sub { color: var(--ink-2); font-size: 11.5px; }

  .sec-bar {
    padding: 8px 20px; background: var(--band); border-bottom: 1px solid var(--line);
    display: flex; justify-content: space-between; align-items: center; font-weight: 600; font-size: 12.5px;
  }
  .ratio { height: 8px; border-radius: 2px; overflow: hidden; display: flex; background: var(--muted-bg); width: 200px; }
  .r-p { background: var(--ok-fill); }
  .r-f { background: var(--bad-fill); }

  /* Bordered Pane Splits (hairline dividers instead of floating cards) */
  .pane-devices { display: grid; grid-template-columns: 264px minmax(0, 1fr); min-height: calc(100vh - 82px); }
  .pane-left { border-right: 1px solid var(--line); display: flex; flex-direction: column; }
  .pane-policy { display: grid; grid-template-columns: minmax(0, 1fr) 356px; min-height: calc(100vh - 120px); }
  .pane-right { border-left: 1px solid var(--line); padding: 14px 16px; background: var(--band); }
  .kv { display: grid; grid-template-columns: 118px minmax(0, 1fr); row-gap: 6px; column-gap: 8px; font-size: 12px; }
  .kv-k { color: var(--ink-2); }
</style>
</head>
<body>

<div class="preview-bar">
  <div><strong>Overwatch UI v2 — Alternative B (Hairline Workbench · High-Density Sheet)</strong> · 1440×900 · Masked session (aiview)</div>
  <div class="preview-tabs" role="tablist" aria-label="Mockup screen switcher">
    <button class="preview-tab active" data-target="overview">1. Overview</button>
    <button class="preview-tab" data-target="devices">2. Devices + Cluster Detail</button>
    <button class="preview-tab" data-target="policy">3. Policy + Rule Detail</button>
    <button class="preview-tab" data-target="compliance">4. Compliance</button>
    <button class="preview-tab" data-target="operations">5. Operations › HA &amp; Failover</button>
  </div>
</div>

<div class="shell">
  <aside class="rail" id="railB" aria-label="Primary sidebar">
    <div class="rail-head">
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="brand-mark">OW</span>
        <span class="brand-word">Overwatch</span>
      </div>
      <button class="rail-fold" id="foldBtnB" aria-label="Toggle navigation labels" title="Expand or collapse menu">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18l6-6-6-6"/></svg>
      </button>
    </div>
    <div class="rail-search">
      <input class="rail-search-box" type="search" placeholder="Jump or filter…" aria-label="Global search">
      <button class="nav-btn rail-search-icon" aria-label="Search" title="Search">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
      </button>
    </div>
    <nav class="rail-nav" aria-label="Primary">
      <button class="nav-btn active" data-nav="overview" aria-label="Overview" title="Overview">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/></svg>
        <span class="nav-lbl">Overview</span>
      </button>
      <button class="nav-btn" data-nav="devices" aria-label="Devices" title="Devices">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="4" width="18" height="6"/><rect x="3" y="14" width="18" height="6"/></svg>
        <span class="nav-lbl">Devices</span>
      </button>
      <button class="nav-btn" data-nav="policy" aria-label="Policy and changes" title="Policy and changes">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z"/></svg>
        <span class="nav-lbl">Policy and changes</span>
      </button>
      <button class="nav-btn" data-nav="compliance" aria-label="Compliance and security" title="Compliance and security">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M9 12l2 2 4-4"/><rect x="4" y="3" width="16" height="18"/></svg>
        <span class="nav-lbl">Compliance and security</span>
      </button>
      <button class="nav-btn" aria-label="Backups" title="Backups">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7"/><ellipse cx="12" cy="7" rx="8" ry="3"/></svg>
        <span class="nav-lbl">Backups</span>
      </button>
      <button class="nav-btn" data-nav="operations" aria-label="Operations" title="Operations">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M4 12h4l2.5-6 3 12 2.5-6H20"/></svg>
        <span class="nav-lbl">Operations</span>
      </button>
      <button class="nav-btn" aria-label="Reports" title="Reports">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M6 3h9l4 4v14H6z"/></svg>
        <span class="nav-lbl">Reports</span>
      </button>
      <button class="nav-btn" aria-label="Tools" title="Tools">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2-2 1.5-2.5z"/></svg>
        <span class="nav-lbl">Tools</span>
      </button>
      <div class="nav-sep" role="presentation"></div>
      <button class="nav-btn" aria-label="Administration" title="Administration">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/></svg>
        <span class="nav-lbl">Administration</span>
      </button>
    </nav>
    <div class="rail-foot">
      <div class="mask-badge" title="aiview · names masked">
        <span class="mask-short">MSK</span>
        <span class="mask-full">aiview · masked</span>
      </div>
      <div class="foot-row" title="18 of 18 service pods ready">
        <span style="display:inline-flex;align-items:center;gap:5px;"><span class="ok-dot"></span><span class="nav-lbl">Platform OK</span></span>
      </div>
      <div class="foot-row">
        <span class="avatar">AI</span>
        <span class="nav-lbl" style="font-size:11.5px;color:var(--ink);">aiview · Replay</span>
      </div>
    </div>
  </aside>

  <main class="sheet">
    <!-- ==================== 1. OVERVIEW ==================== -->
    <section class="screen active" id="scrB-overview">
      <div class="head-band">
        <div>
          <h1 class="head-title">Overview</h1>
          <span class="head-meta">136 enrolled devices · 45 clusters · evaluated 2026-12-07 16:14 GMT+3</span>
        </div>
        <div class="head-actions">
          <span class="tag neutral">Newest read 3 h ago</span>
          <span class="tag warn">2 stale (&gt; 72 h)</span>
        </div>
      </div>

      <div class="ledger">
        <div class="ledger-cell">
          <div class="l-lbl">Enrolled devices</div>
          <div class="l-val">136</div>
          <div class="l-sub">45 clusters · 32 standalone · 9 managers · 5 appliances</div>
        </div>
        <div class="ledger-cell">
          <div class="l-lbl">HA clusters ready <span class="tag ok">Verified</span></div>
          <div class="l-val">36 / 45</div>
          <div class="l-sub">31 failover-enabled · 5 readiness-only · 7 blocked · 2 UNKNOWN</div>
        </div>
        <div class="ledger-cell">
          <div class="l-lbl">Backup archives</div>
          <div class="l-val">129 / 131</div>
          <div class="l-sub">02:00 GMT+3 daily · 2 without archive</div>
        </div>
        <div class="ledger-cell">
          <div class="l-lbl">Read within 24 h</div>
          <div class="l-val">134 / 136</div>
          <div class="l-sub">2 over 72 h old · 0 never read</div>
        </div>
      </div>

      <div class="sec-bar">
        <span>What to look at today (11 findings)</span>
        <span style="display:flex;gap:5px;"><span class="tag crit">Act now · 4</span><span class="tag warn">Review · 5</span><span class="tag neutral">Watch · 2</span></span>
      </div>
      <table class="wb" aria-label="Attention items">
        <thead><tr><th style="width:94px;">Tier</th><th style="width:310px;">Finding</th><th>Affected units &amp; cause</th><th style="width:130px;">Evidence age</th><th style="width:110px;text-align:right;">Open</th></tr></thead>
        <tbody>
          <tr>
            <td><span class="tag crit">Act now</span></td>
            <td><strong>7 HA clusters not ready for failover</strong></td>
            <td class="sub"><span class="mono">CLS-TITAN-08, CLS-JULIET-09, CLS-BRAVO-07</span> +4 more · Config sync, Cluster IP table</td>
            <td class="mono sub">checked 3 h ago</td>
            <td style="text-align:right;"><button class="btn" onclick="switchB('operations')">HA readiness</button></td>
          </tr>
          <tr>
            <td><span class="tag crit">Act now</span></td>
            <td><strong>2 backup targets have no stored archive</strong></td>
            <td class="sub"><span class="mono">FW-BEACON-02, FW-BEACON-05</span> · Counted from artefact store</td>
            <td class="mono sub">never archived</td>
            <td style="text-align:right;"><span class="sub" style="color:var(--accent);font-weight:600;">Backups →</span></td>
          </tr>
          <tr>
            <td><span class="tag high">Act now</span></td>
            <td><strong>62 devices match an exploited advisory</strong></td>
            <td class="sub"><span class="mono">FW-XRAY-04, FW-DELTA-02, FW-ZULU-03</span> +59 more · CISA KEV catalog match</td>
            <td class="mono sub">loaded 12 h ago</td>
            <td style="text-align:right;"><span class="sub" style="color:var(--accent);font-weight:600;">Lifecycle →</span></td>
          </tr>
          <tr>
            <td><span class="tag high">Act now</span></td>
            <td><strong>97 firewalls fail a critical control</strong></td>
            <td class="sub"><span class="mono">FW-GOLF-02, FW-WHISKEY-04, FW-QUEBEC-07</span> +94 more · SSH Protocol v2 Only (59/59)</td>
            <td class="mono sub">evaluated 1 h ago</td>
            <td style="text-align:right;"><button class="btn" onclick="switchB('compliance')">Compliance</button></td>
          </tr>
          <tr>
            <td><span class="tag warn">Review</span></td>
            <td><strong>24 jobs failed in the last 24 h</strong></td>
            <td class="sub"><span class="mono">FW-UNIFORM-09-M2, FW-UNIFORM-09-M1, FW-KILO-01-M1</span> +21 more · Palo Alto key exchange failed (10)</td>
            <td class="mono sub">latest 4 h ago</td>
            <td style="text-align:right;"><span class="sub" style="color:var(--accent);font-weight:600;">Jobs →</span></td>
          </tr>
          <tr>
            <td><span class="tag warn">Review</span></td>
            <td><strong>2 devices not read for over 72 h</strong></td>
            <td class="sub"><span class="mono">FW-ALPHA-09, FW-ALPHA-03</span> · Last inventory read 6 d ago</td>
            <td class="mono sub">oldest 6 d ago</td>
            <td style="text-align:right;"><button class="btn" onclick="switchB('devices')">Devices</button></td>
          </tr>
        </tbody>
      </table>

      <div class="sec-bar">
        <span>Compliance by framework · Technical checks (not an audit certification)</span>
        <span class="sub">Pass (green) · Fail (red) · No evidence (hatched)</span>
      </div>
      <table class="wb" aria-label="Compliance frameworks">
        <tbody>
          <tr><td style="width:190px;font-weight:600;">CIS Benchmark</td><td><div class="ratio" style="width:100%;"><div class="r-p" style="width:34.8%"></div><div class="r-f" style="width:51.4%"></div><div class="bar-hatch" style="width:13.8%"></div></div></td><td class="num" style="width:290px;"><strong>40.4%</strong> evidenced pass · 13.8% no evidence</td></tr>
          <tr><td style="font-weight:600;">NIST SP 800-53</td><td><div class="ratio" style="width:100%;"><div class="r-p" style="width:35.4%"></div><div class="r-f" style="width:50.6%"></div><div class="bar-hatch" style="width:14.0%"></div></div></td><td class="num"><strong>41.2%</strong> evidenced pass · 14.0% no evidence</td></tr>
          <tr><td style="font-weight:600;">PCI-DSS v4.0.1</td><td><div class="ratio" style="width:100%;"><div class="r-p" style="width:28.6%"></div><div class="r-f" style="width:54.4%"></div><div class="bar-hatch" style="width:17.0%"></div></div></td><td class="num"><strong>34.4%</strong> evidenced pass · 17.0% no evidence</td></tr>
          <tr><td style="font-weight:600;">Financial baseline</td><td><div class="ratio" style="width:100%;"><div class="r-p" style="width:32.1%"></div><div class="r-f" style="width:55.2%"></div><div class="bar-hatch" style="width:12.7%"></div></div></td><td class="num"><strong>36.8%</strong> evidenced pass · 12.7% no evidence</td></tr>
        </tbody>
      </table>
    </section>

    <!-- ==================== 2. DEVICES (LIST + CLUSTER DETAIL) ==================== -->
    <section class="screen" id="scrB-devices">
      <div class="head-band">
        <div>
          <h1 class="head-title">Devices</h1>
          <span class="head-meta">136 enrolled · 45 clusters · 134 read &lt; 24 h · 2 stale (&gt; 72 h)</span>
        </div>
        <div class="head-actions">
          <span class="tag neutral">Read-only (aiview) · Collect &amp; enroll hidden</span>
          <button class="btn">Lifecycle &amp; security</button>
          <button class="btn primary">Export CSV</button>
        </div>
      </div>

      <div class="pane-devices">
        <div class="pane-left">
          <div style="padding:8px 10px;border-bottom:1px solid var(--line);display:flex;flex-direction:column;gap:6px;background:var(--band);">
            <input class="inp" placeholder="Filter unit name…" aria-label="Filter devices">
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:5px;">
              <select class="sel" aria-label="Vendor"><option>All vendors</option><option>Check Point</option><option>Palo Alto</option><option>Cisco ASA</option><option>Fortinet</option></select>
              <select class="sel" aria-label="Freshness"><option>All ages</option><option>&lt; 24 h (134)</option><option>&gt; 72 h (2)</option></select>
            </div>
          </div>
          <table class="wb" aria-label="Unit directory">
            <tbody>
              <tr class="click sel"><td><div style="display:flex;justify-content:space-between;"><span class="id">CLS-ROMEO-01</span><span class="v-tag"><span class="v-dot" style="background:var(--cp)"></span>CP</span></div><div class="sub">2 members · R81.20 · 3 h ago</div></td></tr>
              <tr class="click"><td><div style="display:flex;justify-content:space-between;"><span class="id">CLS-BRAVO-07</span><span class="v-tag"><span class="v-dot" style="background:var(--pan)"></span>PAN</span></div><div class="sub">2 members · 4 VSYS · 4 h ago</div></td></tr>
              <tr class="click"><td><div style="display:flex;justify-content:space-between;"><span class="id">CLS-ECHO-02</span><span class="v-tag"><span class="v-dot" style="background:var(--vsx)"></span>VSX</span></div><div class="sub">3 virtual systems · 3 h ago</div></td></tr>
              <tr class="click"><td><div style="display:flex;justify-content:space-between;"><span class="id">CLS-FOXTROT-07</span><span class="v-tag"><span class="v-dot" style="background:var(--asa)"></span>ASA</span></div><div class="sub">2 members · 9.18(4)50 · 4 h ago</div></td></tr>
              <tr class="click"><td><div style="display:flex;justify-content:space-between;"><span class="id">CLS-XRAY-05</span><span class="v-tag"><span class="v-dot" style="background:var(--ftnt)"></span>FTNT</span></div><div class="sub">2 members · FortiOS 7.4 · 4 h ago</div></td></tr>
              <tr class="click"><td><div style="display:flex;justify-content:space-between;"><span class="id">FW-ALPHA-09</span><span class="tag warn">6 d old</span></div><div class="sub">Standalone · Check Point</div></td></tr>
            </tbody>
          </table>
        </div>

        <div style="display:flex;flex-direction:column;min-width:0;">
          <div style="padding:12px 20px;border-bottom:1px solid var(--line);background:var(--band);">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div style="display:flex;align-items:center;gap:8px;">
                <span class="v-tag"><span class="v-dot" style="background:var(--cp)"></span>CP</span>
                <strong class="mono" style="font-size:16px;">CLS-ROMEO-01</strong>
                <span class="tag ok">Live</span>
                <span class="tag ok">Identity verified</span>
                <span class="tag ok">HA Ready</span>
              </div>
              <button class="btn" onclick="switchB('policy')">Assigned policy: POL-ECHO-531 →</button>
            </div>
            <div class="sub" style="margin-top:4px;">Check Point ClusterXL · 29200 · Gaia R81.20 Take 119 · Domain <span class="mono">DOM-BRAVO-01</span> · Inventory 3 h ago · Config 15 h ago · Backup 13 h ago</div>
          </div>

          <div class="tab-bar">
            <button class="tab-b active">Members (2)</button>
            <button class="tab-b">Interfaces (18)</button>
            <button class="tab-b">Routing (142)</button>
            <button class="tab-b">Configuration</button>
            <button class="tab-b">Alignment (3)</button>
            <button class="tab-b">Backups (14)</button>
            <button class="tab-b">Logs</button>
          </div>

          <div style="display:grid;grid-template-columns:1fr 1fr;border-bottom:1px solid var(--line);">
            <div style="padding:12px 20px;border-right:1px solid var(--line);">
              <div style="display:flex;justify-content:space-between;margin-bottom:6px;"><span class="id">FW-TANGO-04</span><span style="display:flex;gap:4px;"><span class="tag role-a">ACTIVE</span><span class="tag ok">In sync</span></span></div>
              <div class="kv">
                <span class="kv-k">Management IP</span><span class="mono">192.0.2.14</span>
                <span class="kv-k">Sync interface</span><span class="mono">198.51.100.14 (eth3)</span>
                <span class="kv-k">Installed policy</span><span class="mono">POL-ECHO-531 · 2026-12-05 21:32 GMT+3</span>
                <span class="kv-k">Latest archive</span><span class="mono">721.3 MB · 13 h ago</span>
              </div>
            </div>
            <div style="padding:12px 20px;">
              <div style="display:flex;justify-content:space-between;margin-bottom:6px;"><span class="id">FW-TANGO-05</span><span style="display:flex;gap:4px;"><span class="tag role-s">STANDBY</span><span class="tag ok">In sync</span></span></div>
              <div class="kv">
                <span class="kv-k">Management IP</span><span class="mono">192.0.2.15</span>
                <span class="kv-k">Sync interface</span><span class="mono">198.51.100.15 (eth3)</span>
                <span class="kv-k">Installed policy</span><span class="mono">POL-ECHO-531 · 2026-12-05 21:32 GMT+3</span>
                <span class="kv-k">Latest archive</span><span class="mono">718.9 MB · 13 h ago</span>
              </div>
            </div>
          </div>

          <div class="sec-bar"><span>Cluster interfaces (18)</span><span class="sub">Both members corroborated</span></div>
          <table class="wb" aria-label="Cluster interfaces">
            <thead><tr><th>Interface</th><th>Role / VLAN</th><th>Cluster VIP</th><th>Member parity</th><th>State</th></tr></thead>
            <tbody>
              <tr><td class="id">bond0.110</td><td>External ingress · VLAN 110</td><td class="mono">192.0.2.1</td><td><span class="tag neutral">Matched</span></td><td><span class="tag ok">Up (2/2)</span></td></tr>
              <tr><td class="id">bond1.240</td><td>Application core · VLAN 240</td><td class="mono">198.51.100.1</td><td><span class="tag neutral">Matched</span></td><td><span class="tag ok">Up (2/2)</span></td></tr>
              <tr><td class="id">eth3</td><td>ClusterXL sync</td><td class="mono">198.51.100.12/30</td><td><span class="tag neutral">Member-specific</span></td><td><span class="tag ok">Up (2/2)</span></td></tr>
              <tr><td class="id">mgmt</td><td>Out-of-band management</td><td class="mono">192.0.2.14 / .15</td><td><span class="tag neutral">Member-specific</span></td><td><span class="tag ok">Up (2/2)</span></td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- ==================== 3. POLICY (RULE TABLE + RULE DETAIL) ==================== -->
    <section class="screen" id="scrB-policy">
      <div class="head-band">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <h1 class="head-title">Policy</h1>
          <button class="btn"><span class="v-dot" style="background:var(--cp)"></span><span class="mono">POL-ECHO-531 · DOM-BRAVO-01</span> ▾</button>
          <span class="tag neutral">Configured intent · not gateway proof</span>
          <span class="sub">Snapshot <span class="mono">2026-12-07 12:14 GMT+3</span> · Targets: <span class="mono">CLS-ROMEO-01, CLS-JULIET-09</span> +2 more</span>
        </div>
        <div class="seg">
          <button class="active">Rules · 1,248</button>
          <button>Objects</button>
          <button>Hygiene</button>
          <button>Insights</button>
          <button>Changes · 14</button>
        </div>
      </div>

      <div class="filter-bar">
        <button class="chip active">All · 1,248</button>
        <button class="chip">Shadowed · 12</button>
        <button class="chip">Broad scope · 7</button>
        <button class="chip">Unused 90 d · 34</button>
        <input class="inp" style="margin-left:auto;width:230px;" placeholder="Search rule name, UID, object…" aria-label="Search policy rules">
      </div>

      <div class="pane-policy">
        <div>
          <table class="wb" aria-label="Policy rules">
            <thead><tr><th style="width:46px;">#</th><th style="width:164px;">Rule</th><th>Source → Destination</th><th style="width:116px;">Service</th><th style="width:86px;">Action</th><th style="width:128px;">Finding</th></tr></thead>
            <tbody id="policyRowsB">
              <tr class="click sel" data-rname="RULE-ZULU-2213" data-rnum="1" data-ract="Accept" data-rsrc="GRP-EDGE-GW (192.0.2.0/24)" data-rdst="SVC-PAYMENT-API (198.51.100.10/32)" data-rsvc="https-443" data-rfind="Verified · Not shadowed">
                <td class="mono">1</td><td class="id">RULE-ZULU-2213</td><td><span class="mono">GRP-EDGE-GW</span> → <span class="mono">SVC-PAYMENT-API</span></td><td class="mono">https-443</td><td><span class="tag neutral">Accept</span></td><td><span class="tag neutral">Low scope</span></td>
              </tr>
              <tr class="click" data-rname="RULE-ALPHA-1040" data-rnum="2" data-ract="Deny" data-rsrc="ANY (0.0.0.0/0)" data-rdst="NET-MGMT-CORE (192.0.2.128/25)" data-rsvc="telnet-23, ssh-v1" data-rfind="Explicit block · Scoped">
                <td class="mono">2</td><td class="id">RULE-ALPHA-1040</td><td><span class="mono">ANY</span> → <span class="mono">NET-MGMT-CORE</span></td><td class="mono">telnet-23 +1</td><td><span class="tag neutral">Deny</span></td><td><span class="tag neutral">Low scope</span></td>
              </tr>
              <tr class="click" data-rname="RULE-HOTEL-0812" data-rnum="3" data-ract="Accept" data-rsrc="NET-PARTNER-VPN (198.51.100.64/26)" data-rdst="ANY" data-rsvc="tcp-8443" data-rfind="Broad destination (ANY)">
                <td class="mono">3</td><td class="id">RULE-HOTEL-0812</td><td><span class="mono">NET-PARTNER-VPN</span> → <span class="mono">ANY</span></td><td class="mono">tcp-8443</td><td><span class="tag neutral">Accept</span></td><td><span class="tag warn">Broad scope</span></td>
              </tr>
              <tr class="click" data-rname="RULE-OSCAR-0419" data-rnum="4" data-ract="Accept" data-rsrc="GRP-LEGACY-APP" data-rdst="NET-ARCHIVE-02 (192.0.2.64/27)" data-rsvc="https-443" data-rfind="Shadowed by #1 RULE-ZULU-2213">
                <td class="mono">4</td><td class="id">RULE-OSCAR-0419</td><td><span class="mono">GRP-LEGACY-APP</span> → <span class="mono">NET-ARCHIVE-02</span></td><td class="mono">https-443</td><td><span class="tag neutral">Accept</span></td><td><span class="tag high">Shadowed</span></td>
              </tr>
              <tr class="click" data-rname="RULE-VICTOR-0904" data-rnum="5" data-ract="Accept" data-rsrc="OBJ-DYNAMIC-TAG" data-rdst="SVC-BATCH-04 (198.51.100.44/32)" data-rsvc="tcp-9443" data-rfind="UNKNOWN · Dynamic gateway object not collected">
                <td class="mono">5</td><td class="id">RULE-VICTOR-0904</td><td><span class="mono">OBJ-DYNAMIC-TAG</span> → <span class="mono">SVC-BATCH-04</span></td><td class="mono">tcp-9443</td><td><span class="tag neutral">Accept</span></td><td><span class="tag hatch">UNKNOWN</span></td>
              </tr>
              <tr class="click" data-rname="RULE-KILO-1180" data-rnum="6" data-ract="Accept" data-rsrc="NET-BRANCH-12 (192.0.2.192/26)" data-rdst="SVC-DNS-CORE (198.51.100.53/32)" data-rsvc="dns-udp-53" data-rfind="Verified · Not shadowed">
                <td class="mono">6</td><td class="id">RULE-KILO-1180</td><td><span class="mono">NET-BRANCH-12</span> → <span class="mono">SVC-DNS-CORE</span></td><td class="mono">dns-udp-53</td><td><span class="tag neutral">Accept</span></td><td><span class="tag neutral">Low scope</span></td>
              </tr>
            </tbody>
          </table>
        </div>

        <aside class="pane-right" aria-label="Rule inspector">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span class="sub" id="rNumB">Rule #1 · POL-ECHO-531</span>
            <span class="tag neutral" id="rActB">Accept</span>
          </div>
          <h2 style="margin:4px 0 12px;font-size:15px;" class="mono" id="rTitleB">RULE-ZULU-2213</h2>
          <div class="kv" style="padding-bottom:10px;border-bottom:1px solid var(--line);">
            <span class="kv-k">UID on manager</span><span class="mono" id="rUidB">RULE-ZULU-2213</span>
            <span class="kv-k">Source</span><span class="mono" id="rSrcB">GRP-EDGE-GW (192.0.2.0/24)</span>
            <span class="kv-k">Destination</span><span class="mono" id="rDstB">SVC-PAYMENT-API (198.51.100.10/32)</span>
            <span class="kv-k">Service</span><span class="mono" id="rSvcB">https-443</span>
            <span class="kv-k">Track</span><span>Log · Session end</span>
            <span class="kv-k">Finding</span><span id="rFindB">Verified · Not shadowed</span>
            <span class="kv-k">Hit count (90 d)</span><span class="mono">184,920 · last 4 h ago</span>
          </div>
          <div style="margin-top:10px;">
            <div class="l-lbl" style="margin-bottom:5px;">Install targets</div>
            <div style="display:flex;gap:4px;flex-wrap:wrap;">
              <span class="tag neutral mono">CLS-ROMEO-01</span>
              <span class="tag neutral mono">CLS-JULIET-09</span>
              <span class="tag neutral">+2 more</span>
            </div>
          </div>
          <div style="margin-top:12px;padding:7px 9px;background:var(--sheet);border:1px solid var(--line);border-radius:3px;font-size:11.5px;color:var(--ink-2);">
            <strong>Comment:</strong> Withheld in masked view (aiview).
          </div>
        </aside>
      </div>
    </section>

    <!-- ==================== 4. COMPLIANCE ==================== -->
    <section class="screen" id="scrB-compliance">
      <div class="head-band">
        <div>
          <h1 class="head-title">Compliance</h1>
          <span class="head-meta">118 of 122 firewalls evaluated · 2026-12-07 15:28 GMT+3 · 1 h ago</span>
        </div>
        <div class="head-actions">
          <div class="seg" id="compTabsB">
            <button class="active" data-cv="controls">Controls · 64</button>
            <button data-cv="firewalls">Firewalls · 118 (+4 outside)</button>
            <button data-cv="gaps">Evidence gaps · 344</button>
          </div>
          <button class="btn">Re-check stale</button>
          <button class="btn primary">Export CSV</button>
        </div>
      </div>

      <div class="ledger">
        <div class="ledger-cell"><div class="l-lbl">Evidenced passing</div><div class="l-val">40.4%</div><div class="l-sub">882 pass of 2,183 evidenced checks</div></div>
        <div class="ledger-cell"><div class="l-lbl">Evidence coverage</div><div class="l-val">86.4%</div><div class="l-sub">2,183 evidenced of 2,527 total</div></div>
        <div class="ledger-cell"><div class="l-lbl">Critical &amp; high failing</div><div class="l-val">184</div><div class="l-sub">Across 97 evaluated firewalls</div></div>
        <div class="ledger-cell hatch"><div class="l-lbl">Outside totals <span class="tag hatch">UNKNOWN</span></div><div class="l-val">4 units</div><div class="l-sub">1 evaluation failed · 3 no config read</div></div>
      </div>

      <div id="cvB-controls">
        <div class="filter-bar">
          <button class="chip active">All · 64</button>
          <button class="chip">Failing · 42</button>
          <button class="chip">No evidence · 14</button>
          <button class="chip">Passing · 8</button>
          <select class="sel" aria-label="Severity"><option>All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
          <select class="sel" aria-label="Vendor"><option>All vendors (grouped)</option><option>Check Point</option><option>Palo Alto</option><option>Cisco ASA</option><option>Fortinet</option></select>
          <input class="inp" style="margin-left:auto;width:210px;" placeholder="Filter control…" aria-label="Filter controls">
        </div>
        <table class="wb" aria-label="Compliance controls">
          <thead><tr><th style="width:110px;">Clause</th><th>Control title &amp; vendor coverage</th><th style="width:98px;">Severity</th><th style="width:150px;">Failing / Evaluated</th><th style="width:224px;">Distribution</th></tr></thead>
          <tbody>
            <tr><td class="mono sub">CIS 2.5.3</td><td><strong>Enforce SSH Protocol Version 2 Only</strong> · <span class="sub">CP (59), PAN (38)</span></td><td><span class="tag crit">Critical</span></td><td class="mono">59 / 97 fail</td><td><div class="ratio"><div class="r-p" style="width:39%"></div><div class="r-f" style="width:61%"></div></div></td></tr>
            <tr><td class="mono sub">CIS 2.5.1</td><td><strong>Restrict Administrative Access to Bastion Subnets</strong> · <span class="sub">CP (59)</span></td><td><span class="tag crit">Critical</span></td><td class="mono">22 / 57 fail · 2 gap</td><td><div class="ratio"><div class="r-p" style="width:59%"></div><div class="r-f" style="width:37%"></div><div class="bar-hatch" style="width:4%"></div></div></td></tr>
            <tr><td class="mono sub">NIST AU-4</td><td><strong>Enforce Central Remote Syslog / SIEM Forwarding</strong> · <span class="sub">PAN (38), FTNT (9)</span></td><td><span class="tag high">High</span></td><td class="mono">38 / 47 fail</td><td><div class="ratio"><div class="r-p" style="width:19%"></div><div class="r-f" style="width:81%"></div></div></td></tr>
            <tr><td class="mono sub">NIST AU-8</td><td><strong>Configure Signed NTP Synchronization Peers</strong> · <span class="sub">CP (59)</span></td><td><span class="tag warn">Medium</span></td><td class="mono">6 / 55 fail · 4 gap</td><td><div class="ratio"><div class="r-p" style="width:82%"></div><div class="r-f" style="width:11%"></div><div class="bar-hatch" style="width:7%"></div></div></td></tr>
            <tr><td class="mono sub">NIST AC-8</td><td><strong>Configure Administrative Session Banner Notice</strong> · <span class="sub">PAN (38)</span></td><td><span class="tag neutral">Low</span></td><td class="mono">3 / 38 fail</td><td><div class="ratio"><div class="r-p" style="width:92%"></div><div class="r-f" style="width:8%"></div></div></td></tr>
            <tr><td class="mono sub">CIS 2.3.1</td><td><strong>Define Failover Control-Link Encryption</strong> · <span class="sub">ASA (12)</span></td><td><span class="tag high">High</span></td><td class="mono sub">No evidence on 12</td><td><div class="ratio"><div class="bar-hatch" style="width:100%"></div></div></td></tr>
          </tbody>
        </table>
      </div>

      <div id="cvB-firewalls" style="display:none;">
        <table class="wb" aria-label="Compliance by firewall">
          <thead><tr><th>Firewall</th><th>Vendor</th><th class="num">Pass</th><th class="num">Fail</th><th class="num">No evidence</th><th>State</th></tr></thead>
          <tbody>
            <tr><td class="id">FW-TANGO-04</td><td><span class="v-tag"><span class="v-dot" style="background:var(--cp)"></span>CP</span></td><td class="num">26</td><td class="num">0</td><td class="num">0</td><td><span class="tag ok">Compliant (evidenced)</span></td></tr>
            <tr><td class="id">FW-JULIET-06</td><td><span class="v-tag"><span class="v-dot" style="background:var(--pan)"></span>PAN</span></td><td class="num">18</td><td class="num">7</td><td class="num">2</td><td><span class="tag high">7 failing · 2 no evidence</span></td></tr>
            <tr><td class="id">FW-BRAVO-09</td><td><span class="v-tag"><span class="v-dot" style="background:var(--asa)"></span>ASA</span></td><td class="num">UNKNOWN</td><td class="num">UNKNOWN</td><td class="num">14</td><td><span class="tag hatch">UNKNOWN · Outside totals</span></td></tr>
          </tbody>
        </table>
      </div>

      <div id="cvB-gaps" style="display:none;padding:16px 20px;">
        <div class="kv">
          <span class="kv-k">Collector scope</span><span>198 checks — read command not yet enabled for vendor section</span>
          <span class="kv-k">Missing snapshot</span><span>102 checks — 3 enrolled firewalls have no stored configuration read</span>
          <span class="kv-k">Partial read</span><span>44 checks — section truncated during paged read</span>
        </div>
      </div>
    </section>

    <!-- ==================== 5. OPERATIONS > HA AND FAILOVER ==================== -->
    <section class="screen" id="scrB-operations">
      <div class="head-band">
        <div>
          <h1 class="head-title">Operations</h1>
          <span class="head-meta">1,448 finished (24 h) · 24 failed · 36 of 45 clusters ready · Job window open</span>
        </div>
        <div class="head-actions">
          <span class="tag neutral">Read-only (aiview) · Action column omitted</span>
          <button class="btn">Collection schedules</button>
        </div>
      </div>

      <div class="tab-bar">
        <button class="tab-b active">HA and failover</button>
        <button class="tab-b">Jobs</button>
        <button class="tab-b">Device health</button>
        <button class="tab-b">Policy installation</button>
        <button class="tab-b">Static routes</button>
        <button class="tab-b">Script execution</button>
        <button class="tab-b">Event trigger</button>
      </div>

      <div class="ledger">
        <div class="ledger-cell"><div class="l-lbl">Ready clusters (31 + 5)</div><div class="l-val">36 / 45</div><div class="l-sub">31 can fail over · 5 readiness-only</div></div>
        <div class="ledger-cell"><div class="l-lbl">Blocked clusters</div><div class="l-val">7</div><div class="l-sub">Failed blocking readiness check</div></div>
        <div class="ledger-cell hatch"><div class="l-lbl">Readiness unknown <span class="tag hatch">UNKNOWN</span></div><div class="l-val">2</div><div class="l-sub">No independent peer corroboration</div></div>
        <div class="ledger-cell"><div class="l-lbl">Latest pass</div><div class="l-val">3 h ago</div><div class="l-sub">2026-12-07 13:11 GMT+3</div></div>
      </div>

      <div class="filter-bar">
        <button class="chip active">All · 45</button>
        <button class="chip">Can fail over · 31</button>
        <button class="chip">Readiness only · 5</button>
        <button class="chip">Blocked · 7</button>
        <button class="chip">UNKNOWN · 2</button>
        <select class="sel" aria-label="Vendor"><option>All vendors</option><option>Check Point</option><option>Palo Alto</option><option>Cisco ASA</option><option>Fortinet</option></select>
        <input class="inp" style="margin-left:auto;width:200px;" placeholder="Filter cluster or member…" aria-label="Search HA clusters">
        <button class="btn">Export CSV</button>
      </div>

      <table class="wb" aria-label="HA readiness table">
        <thead><tr><th style="width:104px;">Status</th><th style="width:196px;">Cluster</th><th style="width:220px;">Active member</th><th style="width:220px;">Standby / peer member</th><th>Checks &amp; unassessed gates</th><th style="width:96px;">Checked</th></tr></thead>
        <tbody>
          <tr>
            <td><span class="tag ok">Ready</span></td>
            <td><span class="id">CLS-ROMEO-01</span> <span class="v-tag"><span class="v-dot" style="background:var(--cp)"></span>CP</span></td>
            <td><span class="tag role-a">ACTIVE</span> <span class="id">FW-TANGO-04-M1</span></td>
            <td><span class="tag role-s">STANDBY</span> <span class="id">FW-TANGO-04-M2</span></td>
            <td>10/11 passed · <span class="tag hatch">1 not evaluated: ARP gate</span></td>
            <td class="mono sub">3 h ago</td>
          </tr>
          <tr>
            <td><span class="tag ok">Ready</span></td>
            <td><span class="id">CLS-FOXTROT-04</span> <span class="v-tag"><span class="v-dot" style="background:var(--pan)"></span>PAN</span></td>
            <td><span class="tag role-a">ACTIVE</span> <span class="id">FW-FOXTROT-04-M1</span></td>
            <td><span class="tag role-s">PASSIVE</span> <span class="id">FW-FOXTROT-04-M2</span></td>
            <td>7/7 blocking checks passed · Peer corroborated</td>
            <td class="mono sub">3 h ago</td>
          </tr>
          <tr>
            <td><span class="tag ok">Ready</span></td>
            <td><span class="id">CLS-QUEBEC-03</span> <span class="v-tag"><span class="v-dot" style="background:var(--asa)"></span>ASA</span></td>
            <td><span class="tag role-a">PRIMARY</span> <span class="id">FW-QUEBEC-03-M1</span></td>
            <td><span class="tag role-s">STANDBY</span> <span class="id">FW-QUEBEC-03-M2</span></td>
            <td>8/8 passed · Readiness only (execution disabled)</td>
            <td class="mono sub">3 h ago</td>
          </tr>
          <tr>
            <td><span class="tag crit">Not ready</span></td>
            <td><span class="id">CLS-BRAVO-07</span> <span class="v-tag"><span class="v-dot" style="background:var(--pan)"></span>PAN</span></td>
            <td><span class="tag role-a">ACTIVE</span> <span class="id">FW-BRAVO-07-M1</span></td>
            <td><span class="tag role-s">PASSIVE</span> <span class="id">FW-BRAVO-07-M2</span></td>
            <td>5/7 passed · <strong style="color:var(--bad-ink);">Failed: Config sync drift, HA2 link down</strong></td>
            <td class="mono sub">4 h ago</td>
          </tr>
          <tr>
            <td><span class="tag hatch">UNKNOWN</span></td>
            <td><span class="id">CLS-GOLF-05</span> <span class="v-tag"><span class="v-dot" style="background:var(--ftnt)"></span>FTNT</span></td>
            <td><span class="tag role-a">PRIMARY</span> <span class="id">FW-GOLF-05-M1</span></td>
            <td><span class="tag hatch">UNKNOWN</span> <span class="id">FW-GOLF-05-M2</span></td>
            <td>Peer SSH read timed out · One-sided claim fail-closed</td>
            <td class="mono sub">4 h ago</td>
          </tr>
        </tbody>
      </table>
    </section>
  </main>
</div>

<script>
  function switchB(id) {
    document.querySelectorAll('.preview-tab').forEach(b => b.classList.toggle('active', b.dataset.target === id));
    document.querySelectorAll('.rail-nav .nav-btn[data-nav]').forEach(b => b.classList.toggle('active', b.dataset.nav === id));
    document.querySelectorAll('.screen').forEach(s => s.classList.toggle('active', s.id === 'scrB-' + id));
  }
  document.querySelectorAll('.preview-tab').forEach(b => b.addEventListener('click', () => switchB(b.dataset.target)));
  document.querySelectorAll('.rail-nav .nav-btn[data-nav]').forEach(b => b.addEventListener('click', () => switchB(b.dataset.nav)));
  document.getElementById('foldBtnB').addEventListener('click', () => {
    document.getElementById('railB').classList.toggle('expanded');
  });
  document.querySelectorAll('#policyRowsB tr').forEach(row => {
    row.addEventListener('click', () => {
      document.querySelectorAll('#policyRowsB tr').forEach(r => r.classList.remove('sel'));
      row.classList.add('sel');
      document.getElementById('rTitleB').textContent = row.dataset.rname;
      document.getElementById('rUidB').textContent = row.dataset.rname;
      document.getElementById('rNumB').textContent = 'Rule #' + row.dataset.rnum + ' · POL-ECHO-531';
      document.getElementById('rActB').textContent = row.dataset.ract;
      document.getElementById('rSrcB').textContent = row.dataset.rsrc;
      document.getElementById('rDstB').textContent = row.dataset.rdst;
      document.getElementById('rSvcB').textContent = row.dataset.rsvc;
      document.getElementById('rFindB').textContent = row.dataset.rfind;
    });
  });
  document.querySelectorAll('#compTabsB button').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#compTabsB button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      ['controls', 'firewalls', 'gaps'].forEach(k => {
        document.getElementById('cvB-' + k).style.display = (k === btn.dataset.cv) ? 'block' : 'none';
      });
    });
  });
</script>
</body>
</html>
```
