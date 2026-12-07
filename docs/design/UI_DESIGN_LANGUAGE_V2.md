# Overwatch UI design language v2

Status: FROZEN — PO 2026-12-07 (PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md)

Direction authority: `docs/design/PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` (RATIFIED 2026-12-07, "Fable A +
Carbon A parts"), `docs/design/PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED 2026-12-07, M1–M4), and
`docs/design/PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md` (RATIFIED 2026-12-07, Option C `EXPANDED_BY_DEFAULT_PX = 1366`).

Historical design inputs (not authority): `docs/design/UI_DESIGN_LANGUAGE.md` (v1, FROZEN 2026-10-19),
`docs/design/UI_REVISION_PRO_BRIEF_2026_12_07.md`, `docs/design/UI_REVISION_PRO_FABLE_2026_12_07.md` (Alternative A "Calm cards"),
`docs/design/UI_REVISION_PRO_CARBON_2026_12_07.md` (Alternative A "Crisp Daylight"), and
`docs/design/UI_DESIGN_LANGUAGE_V2_PREVIEW_2026_12_03.html`.

This document **supersedes `docs/design/UI_DESIGN_LANGUAGE.md` (v1) for presentation** and governs every UI component and screen
lane. Like v1, it is strictly a presentation specification: it changes nothing a screen fetches, authorizes, or submits
(`job_type` + `entity_id` against closed server registries), and any server-supplied session affordance flag or route gate it
consumes is contracted separately on the backend. It fixes how facts, states, navigation, and controls are presented across
Overwatch.

---

## 1. Continuity with v1 and summary of changes

Every rule of `docs/design/UI_DESIGN_LANGUAGE.md` (v1, including Amendment 2026-11-05) that is not explicitly changed below
remains binding in v2.

### 1.1 Rules carried unchanged from v1

1. **Word + colour**: A state is always a **word with a colour**, never a colour alone. Colour confirms the word; the word
   carries the meaning.
2. **Honest `UNKNOWN` and counted zero**: `UNKNOWN` is written `UNKNOWN`; absence of evidence is never `0` and never `—`. A
   zero that was actually counted is a neutral grey `0`.
3. **No composite scores or ad hoc judgement words**: Screens report only what was observed and when. **Retained from v1
   Amendment 2026-11-05 (PO decision C1)**: the executive Home (`Overview`) verdict banner alone admits the three
   deterministic words `HEALTHY` / `AT RISK` / `UNKNOWN` (precedence `AT RISK` > `UNKNOWN` > `HEALTHY`, derived from four
   observed pillar facts with the rule printed beside the word; stale or missing evidence yields `UNKNOWN`, never `HEALTHY`).
   No other screen, pill, or sentence may use a judgement word.
4. **Identity is never a status colour**: Vendor, HA operational role, device, cluster, policy, and rule identities never
   wear health colours. HA role chips (`ACTIVE` / `STANDBY`, `PRIMARY` / `PASSIVE`) stay neutral dark-fill or neutral-outline
   chips (`RoleChip`).
5. **Fact word order**: Number first, noun second, denominator third, age last
   (`129 of 131 backup targets · stored backup · 02:00 GMT+3 · 14 h ago`).
6. **Sentence-case label map**: Upper-case machine tokens become sentence case through `presenters.ts`
   (`NOT_EVALUATED` → `Not evaluated`, `OUT_OF_DATE` → `Out of date`); `UNKNOWN` and HA operational roles keep uppercase.
   New vendor tokens, job types, and reason codes are added to `presenters.ts`, never spelled inline.
7. **`aiview` masking independence**: Masking is presentation-independent; every preview, fixture, and review renders
   deterministic pseudonyms (`FW-TANGO-04`, `CLS-ROMEO-01`) and synthetic RFC 5737 addresses (`192.0.2.x`, `198.51.100.x`).
8. **Single-attribute theme switching**: Light and dark token sets resolve through `--nx-*` CSS custom properties switched by
   one `data-theme` attribute on `<html>` (`m3Theme.ts`). Every foreground/background pair meets `≥ 4.5:1` contrast in both
   modes.
9. **Configuration alignment tones**: `mem` (`Member-specific`) and `attn` (`Difference observed`) remain distinct from fault
   and warning health roles on the Configuration and Alignment planes.
10. **Density per screen type, never a user toggle**: `ScreenRoot` sets `compact` (`list` screens and every `DataTable`
    wherever placed) or `comfortable` (`summary`, `object`, and `tool` screens) via `SCREEN_DENSITY`; there is no user-facing
    row-density toggle.
11. **Canonical timestamps**: `Timestamp` formats instants in `GMT+3` (`Europe/Istanbul`, e.g.,
    `2026-12-07 16:14 GMT+3 · 4 h ago`) with the exact UTC ISO instant on hover, `compact` mode (age only, full stamp on
    hover) for fixed-width columns, `seconds` mode for audit/session/log rows, and `UNKNOWN` when absent.
12. **Preview and e2e test contract**: `StatePanel` carries `role="status"` (`role="alert"` on `error`), whereas screen-level
    `EmptyPanel` suppresses live-region chatter (`announce="none"`). Notices use `StatePanel`, never raw MUI `Alert`
    (which preview e2e treats as a load failure unless info/success). Existing `data-*` test hooks (`[data-pill="<role>"]` on
    every `StatusPill`, `StatusMark`, `SeverityPill`, `UnknownTag`, and `RoleChip`, plus `[data-fact]`, `[data-kpi]`,
    `[data-kpi-figure]`, `[data-kpi-word]`, `[data-state]`, `[data-state-word]`, `[data-next-step]`, `[data-stamp]`,
    `[data-density]`, `[data-testid="pagination-footer"]`, `object-title-row`, `object-identity-row`, `object-state-row`)
    remain mandatory and stable.

### 1.2 Rules changed from v1 to v2

| Area | v1 (`UI_DESIGN_LANGUAGE.md`, 2026-10-19) | v2 (`UI_DESIGN_LANGUAGE_V2.md`, 2026-12-07) |
|---|---|---|
| **Green semantic scope** | `ok` green allowed on `Live`, `Ready`, `Up`, `Completed`, `Compliant`. | **Green means healthy only**: reserved strictly for healthy / positively verified checks (`Ready`, `Live`, `Identity verified`, `Up`, `Passed`, `Compliant` with evidence). `Completed`, `Enrolled`, `On`, `Off`, `Read`, `Allow`, `Accept`, `Deny`, and `Low` render **neutral**, never green. |
| **Severity scale (D3)** | `CRITICAL` and `HIGH` shared the same pale `bad` fill. | Unified 4-tier scale: `Critical` = solid red fill (`#c93434` / `#ffffff`); `High` = `1 px` `#c93434` outline on `#ffffff` fill (`#8f1f1f` ink); `Medium` = amber tint; `Low` = neutral tint. |
| **Diff colours (D4)** | Not separately fenced in v1 tokens. | Green `+` and red `−` tokens are permitted **exclusively** inside `RuleDiff` (always paired with `+`/`−` glyphs and words). |
| **`UNKNOWN` hatch contrast** | `outlineVar` (`#e3e7ec`) stripes over `scHigh` (`#e3e7ec`) — zero light-mode contrast. | Visible `135°` diagonal hatch: `#cfd5dd` (`scHighest`) stripes and `1 px` border over `#f1f3f6` (`sc`) ground (dark: `#333b47` over `#1c2129`), strictly post-load (never on loading skeletons); `UNKNOWN_WORDS` expands from 5 to 9 strings. |
| **Type scale & `mono` discipline** | 5 steps (`pageTitle` 22/28, `section` 16/22, `body` 14/20, `label` 12/16, `mono` 13/18 used for all compact table cells) + `KPI_FIGURE` 28/32. | Laptop-tuned 6-step Fable A scale (`pageTitle` 20/28, `section` 15/22, `body` 14/20, `table` 13/20 sans, `label` 12/16, `mono` 12/18, `KPI_FIGURE` 24/32). `mono` is restricted strictly to machine values (IPs, serials, hashes, versions, commands, timestamps, raw UIDs), never prose or ages. |
| **Radii & control height** | `RADIUS`: pill 8, card 10, button 20 (`40 px` full-round stadium buttons). | Crisp enterprise geometry (`RADIUS`: card `8 px`, `control` `6 px` with `button: 6` alias kept for compatibility, `pill` `4 px`; visual control height `32 px` with `≥ 44 px` accessible pointer target). |
| **Cards, nesting & KPI row** | Screen-level `1,130 px` / `1,180 px` container caps on several pages; nested summary cards existed. | Flat `1 px` `#ffffff` cards on `#f5f6f8` ground (`16 px` padding); **no cards-inside-cards**; `KpiRow` spans `100%` of content width (max 4 cards) with **explicit Carbon A count breakdowns**; Fable B **Operations stat strip** (`40 px` height) replaces KPI cards on secondary Operations tabs. |
| **Tables & identity fitting** | `32 px` compact rows; fixed widths allowed mid-name wrapping or tail ellipsis on long device names. | `36 px` compact single-line rows (`12 px` horizontal cell padding) on explicit opaque `#ffffff` surface; `fitColumns` priority (`P1`/`P2`/`P3`, max 8 columns at `1366 px`); **identities never truncated or wrapped mid-name**; multi-item cells print one per line or cap with **`+N more`**. |
| **Freshness colours & bounds** | `freshness.ts` coloured `< 24 h` green (`ok`) and `> 72 h` red (`bad`). | Carbon A **newest / oldest read freshness badges** (`Newest read 3 h ago · oldest 5 h ago`); `< 24 h` renders **neutral** (never green), ageing/stale (`≥ 24 h` / `> 72 h`) renders **amber (`warn`)**, `never read` renders **hatched `UNKNOWN`** (never red), and unrecorded evaluation stamps state `"Evaluation time not recorded"`. |
| **Shell, modules & responsive rail** | Nine-entry rail, `248 px` expanded, default collapse `< 1600 px`; engineering tabs shown locked to customers. | Thin shell (`Home`, **module switcher** + flat 1-level active-module rail once Phase B ships for **Inventory / Policy Manager / Operations / Recovery** + reserved **Change**, `Search`, `Reports`, `Administration`); `232 px` labelled rail (default collapse **`< 1366 px`**, `EXPANDED_BY_DEFAULT_PX = 1366` per Option C in §3.2, folding to `56 px` **labelled-on-hover** so every menu label is visible by default at `1366 × 768` and `1440 × 900`); CI / e2e / delivery surfaces **never rendered** for customer roles (server-supplied engineering-visibility flag, `aiview` only). |
| **Vendor swatches (D5)** | Only `cp`, `vsx`, and `pan` carried colour tokens; all other vendors used neutral `outline`. | Adds ratified **Cisco ASA `#0a7f96`** and **Fortinet `#6b7a1f`** (covering FortiGate and FortiManager) swatches alongside `cp` `#c2338a`, `vsx` `#4a3aa7`, `pan` `#d9731a`, and neutral `#7a8494` for other vendors. |

---

## 2. Tokens

All visual primitives consume semantic tokens from `ui2/frontend/src/theme/m3Theme.ts` and `ui2/frontend/src/theme/tokens.ts`.
Screen files never hardcode ad hoc hex literals, font sizes, or border radii.

**Explicit v2 token & test updates (for the v2 token implementation lane):**
- `ui2/frontend/src/theme/m3Theme.ts`: adds `TokenName` entries `rowBorder` (`#eef0f3` light / `#202630` dark), `asa` (`#0a7f96` / `#56c7dc`), and `ftnt` (`#6b7a1f` / `#a3b84c`); updates `LIGHT.warning` from `#fab219` to `#e2a514`, `LIGHT.outline` from `#9aa3b0` to `#76808f` (WCAG 1.4.11 `≥ 3:1` control border), `DARK.outline` from `#5b6473` to `#6e7887`, `LIGHT.e2` / `DARK.e2` overlay shadows, `MONO` (`+ ui-monospace`), and `m3ThemeFor` sans `fontFamily` (`+ "Segoe UI", -apple-system, BlinkMacSystemFont`). (`theme/fonts.css` self-hosts only the `Material Symbols Outlined` `.woff2` icon font — zero webfont files for `Roboto` or `JetBrains Mono` are bundled or fetched over the network.)
- `ui2/frontend/src/theme/tokens.ts` & `ui2/frontend/tests/DesignTokens.test.ts`: expands `TYPE` from 5 to 6 steps (adding `table: 13/20`, updating `pageTitle: 20/28`, `section: 15/22`, `mono: 12/18`, and `KPI_FIGURE: 24/32`), updates `RADIUS` to `{ pill: 4, card: 8, control: 6, button: 6 }` (`button` retained as a compatibility alias for `control`), updates `DENSITY.compact` from `{ gutter: 8, row: 32, cellY: 4 }` to `{ gutter: 8, row: 36, cellY: 6 }`, updates `UNKNOWN_HATCH` (`scHighest` over `sc`), and expands `UNKNOWN_WORDS` (`isUnknownWord()`) from 5 to 9 strings; `DesignTokens.test.ts` updates its step-count, radius, row-height, unknown-word, and contrast assertions in lock-step.

### 2.1 Colour roles and the rule that green means healthy only

#### Surface, ink, border, and brand tokens (Light → Dark)

| Role | Token (`m3.*`) | Light | Dark | Usage |
|---|---|---|---|---|
| App canvas ground | `surface` | `#f5f6f8` | `#0f1216` | Page background behind flat cards |
| Primary surface | `scLowest` | `#ffffff` | `#161a20` | Cards, expanded/folded rail, data table rows, drawers, dialogs |
| Subtle header band | `scLow` | `#fafbfc` | `#181d24` | Table `<thead>`, `FilterToolbar`, `ScopeBar`, disclosure headers |
| Neutral container / hatch base | `sc` | `#f1f3f6` | `#1c2129` | Neutral tags, rail hover fill, `UNKNOWN` hatch ground |
| Muted fill / divider | `scHigh` / `outlineVar` | `#e3e7ec` | `#272e38` | `1 px` card, rail, and header borders; loading skeleton pulse |
| Row divider *(new in v2)* | `rowBorder` | `#eef0f3` | `#202630` | `1 px` internal table row and key-value sheet hairlines |
| Hatch stripe & decorative border | `scHighest` | `#cfd5dd` | `#333b47` | Diagonal `UNKNOWN` hatch stripes and non-interactive container hairlines |
| Interactive control border *(v2 update)* | `outline` | `#76808f` | `#6e7887` | Input, `SelectField`, secondary button, inactive chip, and standby `RoleChip` borders (`≥ 3.70:1` contrast on `#ffffff`, `#fafbfc`, `#f5f6f8`, `#161a20`, and `#181d24`) |
| Primary ink | `onSurface` | `#171b22` | `#eef1f5` | Headings, primary data cells, KPI numerals, unbroken identities |
| Secondary ink | `onSurfaceVar` | `#5f6978` | `#a5adba` | Subtitles, column headers, denominators, timestamps, key-value labels |
| Hint & placeholder ink | `neutralInk` | `#5b6473` | `#a5adba` | Search/input placeholders, hint text, secondary captions (`5.97:1` on `#ffffff`, `5.52:1` on `#f5f6f8`, `7.72:1` on `#161a20`; `#8a93a1` is retired for text/placeholders) |
| Restrained accent | `primary` / `onPrimary` | `#3457d5` / `#ffffff` | `#7b9cff` / `#0f1216` | Links, active tab indicator, focus ring, single primary CTA button |
| Accent tint | `primaryContainer` / `onPrimaryContainer` | `#eaeefb` / `#1e2f7a` | `#1f2a4d` / `#c9d5ff` | Active rail entry, selected table row, active quick-filter chip |
| Brand mark artwork | `brandInk` · `brandTeal` · `brandBlue` | `#0c1a2b` · `#0a7f96` · `#1f5fe0` | `#eaf1f8` · `#56c7dc` · `#6f9bff` | `NexusWordmark` and `NexusMark` vector geometry only |

#### Status, severity, alignment, and diff colour roles

**Law — Green means healthy only:**
Green (`ok` / `success`) is permitted **exclusively** where Overwatch has positively corroborated a healthy operational state
or passing check (`Ready`, `Live`, `Identity verified`, `Up`, `Passed`, `Compliant` with evidence, and the evidenced-pass
segment of a compliance ratio bar). Green MUST NEVER be used on:
- completion, enrollment, or switch words (`Completed`, `Enrolled`, `On`, `Enabled`, `Read`, `Checked`),
- firewall rule actions or low-risk labels (`Allow`, `Accept`, `Deny`, `Drop`, `Low`, `Scoped`),
- counts, zeroes (`0`, `Read · 0`), percentages, or KPI figures,
- evidence ages or freshness badges (`3 h ago`, `Newest read 3 h ago`),
- unassessed, missing, or empty states.

| Role | Light (`bg` / `fg` / `border` or mark) | Dark (`bg` / `fg` / `border` or mark) | Allowed words & contexts |
|---|---|---|---|
| `ok` *(healthy only)* | Dot `#0ca30c` or pill `#e3f5e3` / `#087a08` | Dot `#2fc12f` or pill `#16301a` / `#7ee07e` | `Ready`, `Live`, `Identity verified`, `Up`, `Passed`, `Compliant` (evidenced) |
| `bad` *(verified fault)* | Dot `#d03b3b` or pill `#fbe7e7` / `#8f1f1f` | Dot `#ef6a6a` or pill `#3a1d1f` / `#ffb4b4` | `Not ready`, `Failed`, `Certificate expired`, active runtime check failure |
| `warn` *(attention / drift / stale)* | Dot `#e2a514` *(v2 `LIGHT.warning`)* or pill `#fdf1d6` / `#8a5a00` | Dot `#ffc445` or pill `#3a2f12` / `#ffd98a` | `Stale` (`> 72 h`), `Ageing` (`24–72 h`), `Out of date`, `Partial read`, `Ambiguous`, `Broad scope`, `Major change` |
| `neutral` *(routine & counts)* | Plain text `#171b22` or tag `#eef0f3` / `#4a5361` (`1 px #d5dae1`) | Plain text `#eef1f5` or tag `#272e38` / `#a5adba` (`1 px #333b47`) | `Completed`, `Enrolled`, `On`, `Off`, `Read`, `Allow`, `Accept`, `Deny`, `Not applicable`, `Unsupported`, every count and `0` |
| `unknown` *(unevidenced)* | `#f1f3f6` + `135°` `#cfd5dd` hatch, border `#cfd5dd`, ink `#4a5361` | `#1c2129` + `135°` `#333b47` hatch, border `#333b47`, ink `#a5adba` | Closed 9-word `UNKNOWN_WORDS` set: `UNKNOWN`, `Not assessed`, `Not evidenced`, `Not evaluated`, `Not collected`, `No evidence`, `Not decidable`, `Outcome unknown`, `Never read` *(post-load only)* |
| **Severity: `Critical`** (D3) | Solid `#c93434` / `#ffffff`, border `#c93434` | Solid `#ef6a6a` / `#0f1216`, border `#ef6a6a` | Critical compliance, advisory, or health findings (`Act now` P1) |
| **Severity: `High`** (D3) | `#ffffff` / `#8f1f1f`, `1 px solid #c93434` | `#241416` / `#ffb4b4`, `1 px solid #ef6a6a` | High findings, `Shadowed` rule finding (`Act now` P2; distinct from Critical at a glance) |
| **Severity: `Medium`** (D3) | `#fdf1d6` / `#8a5a00`, `1 px solid #f3c66f` | `#3a2f12` / `#ffd98a`, `1 px solid #8a5a00` | Medium findings (`Review`) |
| **Severity: `Low`** (D3) | `#eef0f3` / `#4a5361`, `1 px solid #d5dae1` | `#272e38` / `#a5adba`, `1 px solid #333b47` | Low findings (`Watch`), low rule permissiveness |
| `role` *(HA identity)* | Active: `#171b22` / `#ffffff`; Standby: transparent / `#171b22`, `1 px #76808f` | Active: `#eef1f5` / `#0f1216`; Standby: transparent / `#eef1f5`, `1 px #6e7887` | `ACTIVE`, `STANDBY`, `PRIMARY`, `PASSIVE` (`RoleChip`) |
| `mem` / `attn` *(alignment)* | `mem`: `#fbf4dc` / `#7a5c12`; `attn`: `#fce8df` / `#b0421a` | `mem`: `#33291a` / `#f0d68e`; `attn`: `#3a2419` / `#ffbfa3` | `Member-specific` vs `Difference observed` in Configuration Alignment |
| `RuleDiff` `+/-` (D4) | `+`: `#e3f5e3` / `#087a08` (`1 px #b8e3b8`); `−`: `#fbe7e7` / `#8f1f1f` (`1 px #f2c0c0`) | `+`: `#16301a` / `#7ee07e` (`1 px #26572e`); `−`: `#3a1d1f` / `#ffb4b4` (`1 px #6e2f33`) | **Scoped strictly inside `RuleDiff`** (`+ Added`, `− Removed`); forbidden everywhere else |

**Chart colour rules (`Charts.tsx`):**
- **Categorical series** (software versions, appliance families, vendor counts) use a cool non-semantic 5-step ramp — light:
  `[#3457d5, #0a7f96, #5b6fd8, #64748b, #94a3b8]`; dark: `[#7b9cff, #56c7dc, #9aa8ff, #94a3b8, #64748b]` — never red, orange,
  or amber.
- **Pass / Fail / No-evidence bars** use `ok` green, `bad` red, and the diagonal `unknown` hatch, always accompanied by
  one-decimal text percentages and denominators.
- **Sparklines** (*Device health*) draw in neutral `onSurfaceVar` slate ink (`#5f6978` light / `#a5adba` dark), never
  inheriting row-level fault red for normal utilisation values.

### 2.2 Type scale and formatting

- **Sans font stack (`m3Theme.ts` `m3ThemeFor`, v2 update)**: `Roboto, "Segoe UI", -apple-system, BlinkMacSystemFont, "Helvetica Neue", Arial, sans-serif` (system-resolved with zero bundled text webfonts and zero external network font fetch).
- **Monospace font stack (`m3Theme.ts` `MONO`, v2 update)**: `"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace`.
- **Icon font (`theme/fonts.css`)**: Self-hosts `Material Symbols Outlined` (`material-symbols-outlined-latin-full-normal.woff2`) only.
- **Tabular numerals**: `font-variant-numeric: tabular-nums` is set globally on `<body>` so counts, ages, percentages, and
  columns align vertically.

| Step | Size / Line | Weight | Usage |
|---|---|---|---|
| `pageTitle` | `20 px / 28 px` | `600` | Screen title (`h1` / `h2` in `ScreenHeader`), `ObjectHeader` entity name |
| `section` | `15 px / 22 px` | `600` | Card header title, drawer title, `StatePanel` heading |
| `body` | `14 px / 20 px` | `400` | Header summary line, `StatePanel` prose, form labels, drawer prose |
| `table` *(new in v2)* | `13 px / 20 px` | `400` (`500` on identity) | Standard table cells, filter inputs, buttons, rail entries (`18 px` line-height when 2-line wrapped), in-page tabs, key-value sheets |
| `label` | `12 px / 16 px` | `500` | Status marks/pills, freshness badges, pagination range, secondary captions; `LABEL_UPPER` (`12 px / 16 px`, `600`, `0.04em`, uppercase) for KPI titles |
| `mono` | `12 px / 18 px` | `400` | **Machine tokens only**: IPv4/IPv6 prefixes, serials, hashes, software versions, CLI literals, timestamps, and opaque UIDs |
| `KPI_FIGURE` | `24 px / 32 px` | `600` | Numeric KPI figure only (`tabular-nums`, neutral `onSurface` ink) |

**Number and unit formatting (`format.ts`, `bytes.ts`, `time.ts`):**
- Integers ≥ 1,000 always include `en-US` thousands separators (`1,448`, `37,333`, `233,714`).
- Percentages print one decimal place (`40.4%`, `14.0%`) with the explicit denominator in the adjacent caption or tooltip.
- Byte sizes scale automatically at `1,024` boundaries (`721.3 MB`, `1.60 GB` — never `1637.9 MB`).
- Date/time inputs use ISO `YYYY-MM-DD HH:mm` in `GMT+3` (never locale-dependent `mm/dd/yyyy`).

### 2.3 Spacing and density

- **4 px spacing scale (`SPACE`)**: `4 · 8 · 12 · 16 · 24 · 32 px`.
- **Page geometry (`ScreenRoot`)**:
  - Horizontal page gutter: **`24 px`** below `1600 px` viewport width; **`32 px`** at `≥ 1600 px`.
  - Top/bottom padding: `16 px` top, `32 px` bottom; vertical section gap: **`16 px`** (replacing `24 px` to keep data high).
  - Content width: fluid `100%` of the main column up to **`1,600 px`** max ceiling on ultra-wide displays, left-aligned (no
    narrow screen-level `1,130 px` or `1,180 px` inner container caps).
- **Data-first vertical budget**: On every list screen, the first data row MUST start at **`≤ 300 px`** from the top of the
  viewport. Multi-sentence methodology explanations and state-derivation formulas live inside a collapsed
  `"How this is decided"` disclosure.
- **Density (`DENSITY`, `SCREEN_DENSITY`)**:
  - `compact`: `36 px` single-line rows (`cellY: 6`), **`12 px`** horizontal cell padding (`gutter: 8` between grid elements)
    — applied to `list` screens and every `DataTable`.
  - `comfortable`: `44 px` rows/controls (`cellY: 8`), **`16 px`** card padding and gutters — applied to `summary`, `object`,
    and `tool` screens.

### 2.4 Radius

| Token | Value | Applied to |
|---|---|---|
| `RADIUS.card` | `8 px` | Cards, `DataTable` outer frame, `ScopeBar`, `StatePanel`, `ObjectHeader`, dialogs |
| `RADIUS.control` *(with `RADIUS.button: 6` alias)* | `6 px` | `M3Button` (`32 px` visual height), search inputs, `SelectField`, segmented controls, interactive `FilterToolbar` chips, rail links |
| `RADIUS.pill` | `4 px` | Non-interactive status pills, severity tags, hatched `UNKNOWN` tags, `VendorBadge`, `RoleChip`, `RuleDiff` tokens |

Full-round `40 px`-tall `20 px`-radius stadium buttons are retired across the entire product (`RADIUS.button` is kept equal to
`RADIUS.control = 6` so existing callers migrate without compile breaks while `DesignTokens.test.ts` updates to the v2 shape).

### 2.5 Elevation

- **Page elevation (`e1`)**: `none`. Cards, KPI tiles, `ScopeBar`, `DataTable`, `StatePanel`, and inline docked detail
  panels sit flat on the `#f5f6f8` canvas using `#ffffff` fill and `1 px solid #e3e7ec` (`outlineVar`) borders.
- **Single surface level**: **Never place a bordered card inside another bordered card.** Groupings inside a `16 px`-padded
  card use `1 px solid #eef0f3` (`rowBorder`) hairlines and **`12 px`** internal vertical spacing.
- **Overlay elevation (`e2`)**: `0 8px 24px rgba(12, 26, 43, 0.14)` in light mode (`0 8px 24px rgba(0, 0, 0, 0.45)` in dark
  mode), restricted strictly to floating menus, popovers, modal dialogs, hover label flyouts, and temporary overlay drawers.

---

## 3. Shell

The application shell follows `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (M1–M3) and Fable Alternative A:
one modular single-page application served through `ui2-service` with a left navigation rail and no separate top app bar.

**Two-phase rollout alignment (`Phase A` → `Phase B`):**
- **Phase A (visual v2 on current navigation before module switcher lands)**: Applies v2 surface tokens, `232 px` expanded rail
  width, `13 px` 2-line non-truncating labels, explicit `aria-label` names, `MSK` folded footer pill, and `PlatformHealthIndicator`
  CI/e2e exclusion to the existing 9-entry `navModel.ts` rail (4 top-level links + 5 single-open-group accordions, where
  `"Compliance and security"` wraps cleanly across two lines without clipping).
- **Phase B (modular shell once `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` Step 6 ships)**: Replaces the 9-entry mixed accordion
  rail with the top-of-rail **`ModuleSwitcher`** and a **flat 1-level active-module rail** (3–6 direct entries for the open
  module, **zero nested accordions** inside business modules) plus the two-section Administration view (*Fleet setup* and
  *Platform and access*).

### 3.1 Shell structure and module switcher

Exhaustive leaf, tab, and route ownership is governed solely by `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` (§1.1 and
§2.1); the shell summary below mirrors that contract:

1. **Brand & global Search (rail header)**:
   - Expanded rail shows `NexusWordmark` (`height: 22 px`) and the `Collapse menu` chevron button, with `GlobalSearch`
     directly beneath.
   - Folded rail (`56 px`) shows `NexusMark` (`size: 28 px`), the `Expand menu` button, and a `Search` icon button that
     opens `GlobalSearch` in a `320 px` right-side popover.
2. **Home (`Overview`)**: Top-level cross-estate assurance summary (`?screen=overview`, `/home`), always first under Search.
3. **Module switcher (`Inventory` · `Policy Manager` · `Operations` · `Recovery`, plus reserved `Change`)**:
   - Presents the four ratified RBAC-governed Overwatch modules:
     - **Inventory** — Devices & configuration/alignment workspace, Lifecycle and security, and **Compliance**.
     - **Policy Manager** — Policy (rules, containers, objects, hygiene, insights), Trace, **Changes and install** (timeline,
       policy rule revisions, and **P1 read-only policy installation status**), Rule object usage, Zone matrix, and Cutover
       impact.
     - **Operations** — HA and failover readiness/execution, Jobs, Device health (including fleet log findings and rare log
       events), Automation and routes (Static routes R0 read-only preview and Script execution), **Diagnostics and support**
       (Diagnostics and Support bundles), and **Forensic tools** (Packet analysis and Data sanitizer). *(Contains zero policy
       install verify/write controls and zero Event trigger configuration.)*
     - **Recovery** — Backup fleet, deviations & anomalies, retention & store quotas, and recovery retrieval & backup-filtered
       jobs.
     - **Change *(reserved)*** — reserved slot for the future isolated `ui2-change` write unit (class 3/4 writes, including
       future P2–P4 policy installation and R1 static route writes); never rendered as an active destination until its own
       decision record, frozen contract, and command gates are ratified.
   - **RBAC and route continuity**: Modules are navigation and server-enforced RBAC groupings only (no licensing or SKUs). A
     role without a module grant neither sees that module nor is permitted to call its server routes. Every one of the 30
     existing destinations in `navModel.ts` is preserved without loss (legacy `?screen=` bookmarks rewrite cleanly via
     `legacyRoutes.ts`).
4. **Reports**: Cross-estate report catalog (`?screen=reports`, `/reports`).
5. **Administration**: Separated above the rail footer by a `1 px` hairline and grouped in Phase B into **Fleet setup**
   (*Device registry*, *Collection and intake*: Scheduled jobs + **Event trigger**) and **Platform and access** (*Access and
   identity*, *Notifications and logging*, *Platform status*, *Audit log*).
   - Customer roles see restricted customer Administration pages with a quiet `LockMark` (`lock` glyph) and calm
     `RestrictedPanel` guidance if opened.
   - **Engineering surface fence (UD-6)**: `Delivery plan` (`?screen=administration&tab=product`), `Security scans` CI cards,
     `ui2-e2e` / test pod listings, build commit stamps (`BuildBadge`), and event-trigger pilot telemetry tables are **never
     rendered** (not even as locked entries) for customer roles. Visibility is driven exclusively by a **server-supplied
     engineering-visibility flag** in `GET /session/status` (contracted separately on the backend for `aiview` /
     `role:replay_viewer` only, with zero frontend `role:*` token checks per `AG-J3`).

### 3.2 Labelled rail, collapse behaviour, and default breakpoint (`EXPANDED_BY_DEFAULT_PX = 1366`)

- **Expanded rail geometry**: **`232 px`** wide (`SIDEBAR_PX = 232`), `#ffffff` (`scLowest`) background with `1 px solid
  #e3e7ec` right border. Labels render in `13 px / 20 px` medium (`500`) sans (`line-height: 18px` when wrapping to a second
  line), never truncating with ellipses. In Phase A, group entries behave as a single-open-group accordion synced to the active
  route; in Phase B, the active module renders as a flat 1-level list of 3–6 items with zero nested accordions.
- **Folded rail geometry (`56 px` wide, `FOLDED_PX = 56`)**: When folded, the rail shows `56 px` icon entries:
  - **Labelled-on-hover and focus**: Hovering or keyboard-focusing any folded rail icon immediately displays its full label
    pill/tooltip to the right of the rail (`placement="right"`, zero truncation; in Phase A, group icons name the group and
    open a labelled right-hand flyout `Menu` of their child leaves on activation).
  - **Remembered viewer choice**: Clicking `Expand menu` / `Collapse menu` persists the user's explicit preference in
    `nx.rail.collapsed`, overriding the viewport default at or above `1100 px`. Below `1100 px` (`DRAWER_BELOW_PX`), `Open
    navigation` opens the `300 px` labelled overlay `Drawer`.

#### Left rail default collapse breakpoint (`EXPANDED_BY_DEFAULT_PX = 1366` — Option C)

> [!NOTE]
> **PO Decision (poll 2026-12-07, `PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md`):** Selected **Option C
> (`EXPANDED_BY_DEFAULT_PX = 1366`)**. The rail renders **expanded (`232 px`) by default at `≥ 1366 px`** — so every menu
> label is visible immediately out of the box on both **`1366 × 768`** (`1,086 px` data canvas) and **`1440 × 900`**
> (`1,160 px` data canvas) corporate laptops — and folds by default to `56 px` (labelled-on-hover) **below `1366 px`**
> (preserving the `1,176 px` desktop canvas floor at `1280 × 800`, and opening the `300 px` drawer below `1100 px`). At
> `1366 × 768`, `fitColumns` shows `6–7` `P1`/`P2` columns and split panels use overlay `DetailDrawer`.

**Historical options evaluated (2026-12-07 poll):**

| Option | `EXPANDED_BY_DEFAULT_PX` | Default at `1366 × 768` (`24 px` gutters) | Default at `1440 × 900` (`24 px` gutters) | Trade-off against PO priority ("every menu label readable on laptops") |
|---|---|---|---|---|
| **Option A** *(Not taken — Fable A / Carbon A baseline)* | **`1600`** *(collapse `< 1600 px`)* | Folded `56 px` (`1,262 px` data canvas); labels on hover/focus or user toggle | Folded `56 px` (`1,336 px` data canvas); labels on hover/focus or user toggle | Preserves maximum table width on all laptops, **but hides menu labels by default on both `1366 px` and `1440 px` laptops** until hover or manual `Expand menu`. |
| **Option B** *(Not taken — v2 draft balance)* | **`1440`** *(collapse `< 1440 px`)* | Folded `56 px` (`1,262 px` data canvas); labels on hover/focus or user toggle | **Expanded `232 px` (`1,160 px` data canvas)**; every menu label visible immediately | Makes every menu label immediately readable at `1440 × 900` (`1,160 px` canvas easily fits `7–8` compact columns) while keeping `1366 × 768` above the `1,176 px` desktop table floor by default (`1,262 px` folded, `1,086 px` when user-expanded). |
| **Option C (Chosen — PO 2026-12-07)** *(Labels always visible on all laptops)* | **`1366`** *(collapse `< 1366 px`)* | **Expanded `232 px` (`1,086 px` data canvas)**; every menu label visible immediately | **Expanded `232 px` (`1,160 px` data canvas)**; every menu label visible immediately | Every menu label is readable out of the box on **both `1366 px` and `1440 px` laptops** (viable especially in Phase B's short 3–6 item flat module rail), at the cost of tightening `1366 px` default table canvas to `1,086 px` (`fitColumns` shows `6–7` `P1`/`P2` columns instead of `7–8`, and split panels use overlay `DetailDrawer`). |

- **Mandatory overflow rule**: §16's Playwright overflow gate requires zero horizontal overflow with the rail **both folded
  (`56 px`) and expanded (`232 px`)** at `1366 × 768` and `1440 × 900`.

### 3.3 Rail footer

Pinned at the bottom of the rail (`RailFooter.tsx`):
- **Masked view tag (`MaskChip`)**: One unclipped tag (`aiview · names masked` when expanded; **`38 px`-wide `MSK` pill**
  fitting cleanly inside `56 px` without left-edge clipping when folded, with `aria-label="aiview · names masked"` and
  `title="aiview · names masked"`).
- **Platform health (`PlatformHealthIndicator`)**: Computed **solely from long-running product service pods** (`ReplicaSet`,
  `StatefulSet`, `DaemonSet`). Failed `ui2-e2e` or CI CronJobs NEVER mark customer-visible health `Overwatch degraded`.
- **Unread notifications**: Shown only when unread count `> 0`.
- **Account menu (`AccountMenu`)**: User initials avatar, display name, primary role label, and popover menu containing role
  list, `Times in GMT+3` note, light/dark mode switch, wall display link, and `Sign out` (plus `BuildBadge` rendered only when
  the server-supplied engineering-visibility flag is true).

---

## 4. Page header

Every route uses one consistent header scaffold (`ScreenHeader`, paired with `ScopeBar` on package/policy-scoped workspaces
or `ObjectHeader` on single-entity pages):

| Slot | Specification |
|---|---|
| **Title** | Exact destination name matching the rail label (`20/28` semibold). **Zero area eyebrows on any page** (including Administration sub-pages — the left rail already names the area, per Fable A) and zero duplicate inner panel titles. |
| **Summary** | One concise line (`14/20`, `onSurfaceVar`, max ~110 characters) stating counted totals, explicit denominators, and sub-breakdowns (`"36 of 45 clusters ready: 31 can fail over now · 5 readiness only"`). Multi-line scoring rules fold into `"How this is decided"`. |
| **Scope selector** | Object/package-scoped screens (*Policy*, *Changes*, *Rule object usage*, *Zone matrix*) place the `ScopeBar` (`48 px` min-height) or inline scope picker in the header band, persisting `?policy_id=` in the URL. |
| **Freshness** | Right-aligned newest/oldest evidence-age badge(s) in `GMT+3` (see §8). |
| **Actions & role notice** | At most **one** filled primary button (`32 px` height, `6 px` radius). Secondary actions use outlined buttons or a `More` menu. **Actions the viewer's session lacks are not rendered as disabled `· Role: not permitted` buttons**; instead, render at most one calm role notice line (`"Your role can view devices. Collecting and adding devices needs the Onboarding Admin role."`). **Zero frontend role-token checks (`AG-J3` / `NoRoleConditionalRenderingInFrontendTest`)**: action hiding and notice copy are driven exclusively by server-computed action/plane/module affordances in `GET /session/status` (or HTTP `403` refusals via `isRestricted`), displaying human role titles mapped to the action contract rather than inspecting `role:*` tokens in frontend code. |

**In-page tabs (`M3Tabs`):** Flat underline tab strip (**`36 px` height, `13 px / 20 px` medium `500` labels, `12 px`
horizontal tab padding**, `2 px` `primary` active underline, zero group eyebrows above tabs). Seven tabs (*Operations*,
*Device/Cluster detail*) MUST fit cleanly at `1366 px` without clipping; strips exceeding 7 tabs collapse overflow items into
`More ▾`.

---

## 5. Cards and KPI tiles with count breakdowns

- **Card geometry**: Flat `#ffffff` (`scLowest`) surface, `1 px solid #e3e7ec` (`outlineVar`) border, `8 px` radius,
  **`16 px`** padding, `box-shadow: none`. Cards never nest inside other bordered cards.
- **KPI grid (`KpiRow` / `KpiCard`)**:
  - Spans `100%` of the content container (`grid-template-columns: repeat(N, minmax(0, 1fr))`, `12 px` gap), **at most 4 KPI
    cards per row**, placed directly above the primary table.
  - A KPI card that merely duplicates a quick-filter count is removed in favour of the quick-filter chip itself.
  - **Neutral figures**: The `KPI_FIGURE` (`24/32` semibold `tabular-nums`) is **always neutral `onSurface` ink** (`#171b22`
    light / `#eef1f5` dark), never coloured red or green. If the metric itself is unassessed or unreadable, the figure slot
    renders a hatched `UNKNOWN` or `Not evaluated` tag — never `0` and never `—`.
- **Explicit count breakdowns (Carbon A rule)**:
  - Every aggregate KPI figure and header summary MUST print an explicit denominator and sub-bucket breakdown on its
    caption line so adjacent screens and filter chips always reconcile to the exact same population:
    - *HA readiness*: **`36` `of 45`** → `"31 can fail over now · 5 readiness only · 7 blocked · 2 UNKNOWN"`
    - *Compliance*: **`118` `of 122`** → `"118 firewalls evaluated · 4 outside totals (1 error · 3 no config read)"`
    - *Inventory freshness*: **`134` `of 136`** → `"134 read < 24 h · 2 over 72 h · 0 never read"`
    - *Backups*: **`129` `of 131`** → `"129 targets with stored backup · 2 never backed up (4 enrolled non-targets)"`

---

## 6. Tables

All tabular data uses `DataTable` and `PaginationFooter` (`ui2/frontend/src/shell/DataTable.tsx`) in compact density.

### 6.1 Column priority (`fitColumns`)

At `1366–1440 px`, a table displays **at most 7–8 columns** (never 11 clipped columns). Every column declares a priority:
- **`P1` (always visible)**: Primary identity (sticky left when horizontal scrolling occurs), primary state/verdict, primary
  question metric, and evidence age.
- **`P2` (standard desktop)**: Vendor swatch badge, secondary scope or target summary.
- **`P3` (detail-first)**: Secondary lifecycle sub-dates (EoSale, EoEngineering), raw technical UIDs, and verbose timestamps
  — hidden below `1440 px` and shown inside the `DetailDrawer` on row click.

Column headers are never truncated with ellipses; shorten the header noun instead (`Memory p95` instead of
`MEMORY USED P95 (7 D)…`). Numbers right-align with `tabular-nums`.

### 6.2 Identities never truncated or wrapped mid-name

Device, cluster, member, virtual system, domain, policy package, rule, and object identifiers (`FW-TANGO-04`,
`FW-ROMEO-01-M1`, `CLS-ROMEO-01`, `DOM-BRAVO-01`, `POL-ECHO-531`, `RULE-ZULU-2213`) obey an absolute presentation invariant:
- Render with `white-space: nowrap` and medium/semibold weight (`500`–`600`).
- **Never** break across lines after a hyphen (`FW-` / `ALPHA-01-M2` is forbidden).
- **Never** truncate with `text-overflow: ellipsis` in a way that hides distinguishing member or ordinal suffixes (`-M1`,
  `-M2`, `-VS0`). `P3` columns yield width or drop to the drawer before an identity column shrinks below its unbroken width.
- Multi-identity cells (*HA Active/Standby members*, *Installation targets*) stack **one unbroken identity per line** up to
  the cap.

### 6.3 Capped lists (`"+N more"`)

When a cell references a list of entities, addresses, or services exceeding the inline cap (1–2 items in compact rows):
- Print the first 1–2 unbroken items followed by a muted neutral **`+N more`** label (`CLS-TITAN-08, CLS-JULIET-09 +5 more`
  or stacked lines ending in `+2 more`).
- Clicking the row (or hovering/activating `+N more`) reveals the complete, uncapped list in the `DetailDrawer` or popover.
- Never silently clip extra items without printing `+N more`.

### 6.4 Row geometry, selection, role columns, and pagination

- **Row geometry**: `36 px` one-line baseline (a second muted `12 px` line is permitted only in the primary identity/finding
  cell when stacked). Every row carries an explicit opaque `#ffffff` (`scLowest`) background (`#fafbfc` hover; `#eaeefb` /
  `primaryContainer` selected with a `2 px` inset `primary` left bar).
- **Role-gated columns**: Bulk-selection checkbox columns and row `Actions` (`⋮` `CapabilityMenu`) columns render **only**
  when the current session holds at least one permitted action on those rows (`aiview` sees neither dead checkboxes nor an
  empty `Action` column).
- **Pagination (`PaginationFooter`)**: Unified footer on every paged table (`1–50 of 884 rules`), `Rows per page` select
  where page sizes are offered, `Go to previous page` / `Go to next page` buttons (plus first/last jump buttons on deep
  server-paged logs such as *Jobs*). Hand-built `+86 more` links and unpaginated 60-row diagnostic tables are prohibited.

### 6.5 Empty, loading, error, `UNKNOWN`, restricted, and off states

| State | Component & visual rule |
|---|---|
| **Loading** | `Loadable` + `Skeleton`: `150 ms` delay before showing, `300 ms` minimum display once visible, calm solid `#e3e7ec` (`scHigh`) pulse, visually hidden `role="status"` announcement. **Never diagonally hatched.** |
| **Empty (no data yet)** | One `StatePanel variant="empty"` per screen: neutral `#fafbfc` surface, info icon, plain title, one reason sentence, one actionable `nextStep`. Unusable creation forms above an empty state are hidden for roles that cannot create. |
| **No filter match** | Inline `StatePanel variant="empty"`: `"No rows match these filters"` with an immediate `"Clear filters"` button. |
| **Error (transient failure)** | `StatePanel variant="error"` (`role="alert"`): calm card with red fault mark, plain human explanation of what could not be read, optional collapsed technical code in `mono`, and a **mandatory `Retry` button**. Filter bars that cannot operate while errored are hidden. |
| **Post-load `UNKNOWN`** | Inline hatched `unknown` tag (`#f1f3f6` + `135°` `#cfd5dd` stripes) paired with a closed-vocabulary reason (`UNKNOWN · peer read timed out`, `Not evaluated`, `No evidence`, `Not decidable`). Never `0`, never `—`, never green. |
| **Restricted (RBAC)** | `RestrictedPanel` (`StatePanel variant="restricted"`): lock icon, calm slate-indigo tint, plain operator copy (`"Viewing or changing <area> requires the <Role> role."`). Never internal QA copy, never fault red, never `Retry`. |
| **Feature off / not configured** | Calm neutral `StatePanel` (`"Event-triggered collection is off — scheduled policy and configuration reads remain active."`). **Never** a red fault banner. |

---

## 7. Quick-filter chips

List workspaces place one integrated **`FilterToolbar`** row at the top of the table card (`#fafbfc` `scLow` background,
`1 px` `#eef0f3` `rowBorder` bottom border, **`8 px 12 px`** padding):

- **Immediate apply**: Filters apply immediately (`250 ms` debounce on text search); manual `Apply` buttons are removed, and
  manual `Refresh` buttons appear only where live polling does not already update the view.
- **Quick-filter chips & segmented filters**:
  - Up to 5 one-click filter chips (**`28 px`** visual height with **`≥ 44 px`** effective vertical hit target via hit-area
    padding, `6 px` radius) displaying the slice label and its neutral scoped count (`All · 1,248`, `Failing · 42`, `No evidence
    · 14`).
  - **Policy rulebase quick-filter chips (Carbon A rule)**: The Policy rule toolbar provides dedicated quick-filter chips for
    **`All`**, **`Shadowed`**, **`Broad scope`**, and **`Unused 90 d`**, each carrying its live rule count within the
    selected policy (`Shadowed · 12`, `Broad scope · 7`, `Unused 90 d · 34`).
    - **Data source (zero new API fetches)**: Counts and rule-ID predicates are derived client-side from the selected policy's
      already-fetched `GET /api/v2/policy/policies/{id}/hygiene` and `GET /api/v2/policy/policies/{id}/rules` payloads.
    - **Fail-closed hit-counter rule**: When a vendor or policy snapshot has no hit-counter evidence (for example Cisco ASA,
      FortiGate, or snapshots where hit counters have not been collected), the `Unused 90 d` chip MUST render
      **`Unused 90 d · UNKNOWN`** (hatched `unknown` count token + explanatory tooltip) — **never `Unused 90 d · 0`**.
  - **Visual states**: Inactive chips render neutral (`#ffffff` fill, `1 px solid #76808f` `outline` border in light mode /
    `#6e7887` in dark mode, `#5f6978` / `#a5adba` ink). Active chips render in restrained accent tint (`#eaeefb`
    `primaryContainer` fill, `1 px solid #3457d5` border, `#1e2f7a` semibold ink; dark: `#1f2a4d` fill, `1 px solid #7b9cff`,
    `#c9d5ff` ink). Zero-count chips (`Draft · 0`, `Read · 0`) render neutral — never green.
  - **Explicit count scope**: When a toolbar's count window differs from a header summary (e.g., all-time job history vs
    last-24-hour jobs), the chip states its window (`Failed · 1,180 all time`).
- **Dropdowns and active filter row**: Up to 4 `SelectField` dropdowns (`size="compact"`, **`32 px`** visual frame height +
  `6 px` top/bottom transparent hit-area extension = **`44 px`** effective vertical pointer target, `≥ 8 px` horizontal gap,
  inline/shrunk label that never overlaps the selected value, `44 px`-tall `MenuItem` options) sit beside search (`More
  filters ▾` holds overflow). Form and dialog `SelectField`s keep `size="comfortable"` (`44 px` visual and pointer height).
  When non-default dropdown filters are active, removable filter tags appear on a slim secondary strip with `Clear filters`.

---

## 8. Freshness badges (age of the evidence)

Every timestamp and relative age in Overwatch reports **when the stored evidence was collected or evaluated**, never live
wire state.

- **Newest / oldest read freshness badges (Carbon A rule)**:
  - Fleet and multi-target headers (`ScreenHeader`, `ScopeBar`) report both the **newest** read and any **oldest / stale**
    bound so a recent read on one device never masks stale devices elsewhere:
    - All targets fresh: `Newest read 3 h ago · oldest 5 h ago` (or `Snapshot read 4 h ago · 2026-12-07 12:03 GMT+3`).
    - Mixed fleet freshness: `Newest read 3 h ago` (neutral badge) paired with `2 devices over 72 h old` (amber `warn` badge
      linking to the filtered stale device list).
    - **Missing oldest or evaluation timestamp (fail-closed rule)**: When an endpoint returns no oldest-read bound or records
      no evaluation timestamp (for example `ComplianceScreen.tsx:17,29`, where `GET /compliance/overview` records no evaluation
      instant), the header MUST state that explicitly — e.g., `"Evaluation time not recorded"` in a neutral muted badge
      (paired with fleet device-read freshness where available), or hatched `"Read age UNKNOWN"` when a timestamp read failed
      or is missing — **never inventing a timestamp, never printing `0 h ago`, and never hiding the unrecorded age**.
- **Freshness colour law (`freshness.ts`)**:
  - **Fresh (`< 24 h`)**: **Neutral** text or neutral badge (`#eef0f3` / `#4a5361`) — **never green** (an age is metadata,
    not a passing health check).
  - **Ageing (`24–72 h`) and Stale (`> 72 h`)**: **Amber (`warn`)** badge (`#fdf1d6` / `#8a5a00`) — **never fault red**
    (stale evidence means Overwatch's stored read is old, not that the firewall has failed).
  - **Never read (`null`)**: **Hatched `UNKNOWN`** (`Never read`) — never `0` and never `fresh`.
- **Fleet stale-evidence banner (`StaleEvidenceBanner`)**: Shown in amber (`warn`) above `Overview` and `Compliance` whenever
  fewer than `80%` of active devices were read in the last `24 h`, linking directly to `?screen=inventory&inventory_age=stale`.

---

## 9. Detail drawer

Row inspection across list and workspace screens uses one shared **`DetailDrawer`** grammar rather than navigating away or
squeezing 11 columns into the table:

- **Three standard overlay width stops**:
  - **`480 px`** — entity summary, policy rule properties, lifecycle sub-dates, backup archive metadata.
  - **`720 px`** — compliance control evidence breakdown, HA cluster check triage, multi-member comparisons.
  - **`960 px`** — full configuration/rule revision diffs (`RuleDiff`) and job CLI transcripts (`JobTranscriptDrawer`).
- **Docked vs overlay presentation**: On split workspaces (`Devices`, `Policy`) at `≥ 1440 px`, the inline docked detail
  panel uses a fixed **`420 px`** width to the right of the table as a flat `1 px`-bordered `#ffffff` card; below `1440 px`
  (and for all `480 px` / `720 px` / `960 px` overlay drawers) it opens as a right-hand overlay drawer with `e2` shadow
  (`Escape` and `✕` close button).
- **Exact identity match**: The drawer header MUST display the **exact displayed entity pseudonym** shown in the selected
  table row (`#1 RULE-ZULU-2213` or `CLS-ROMEO-01`, never `#1 Unnamed rule` or an unmatched raw internal ID), alongside its
  status/severity mark.
- **Key-value sheet**: Drawer properties render as a clean two-column definition grid (**`144 px`** muted `onSurfaceVar`
  label column + left-aligned value column, `1 px solid #eef0f3` `rowBorder` hairlines, `mono` for machine values, hatched
  `UNKNOWN` + reason for uncollected fields, and `"Withheld in masked view"` for `aiview`-redacted free text).

---

## 10. Dialogs

Modal dialogs are reserved strictly for **explicit operator confirmation gates** (`BusinessHoursConfirmProvider`, destructive
delete confirmations, failover release/reconcile confirmations) and **bounded multi-field creation/credential forms**
(`AddDeviceDialog`, `ChangeCredentialsDialog`, `ScriptCreateDialog`, `EventTriggerWriteDialog`) — never for read-only detail
inspection.

- **Visual frame**: `#ffffff` (`scLowest`) surface, `8 px` border radius, `1 px solid #e3e7ec` border, `e2` overlay shadow,
  dimmed backdrop scrim, `15 px / 22 px` semibold `DialogTitle` wired via `aria-labelledby`, focus trap, and `Escape` to
  dismiss.
- **Action placement**: `Cancel` (outlined or text button, `32 px` height) sits to the left of the single primary confirmation
  button (`filled` `primary` `#3457d5`; `filled` `error` `#d03b3b` is used **only** when confirming an irreversible
  destructive action such as deleting a bundle or revoking trust).
- **Operator input and confirmation laws**:
  - **Warn, do not refuse, on policy grounds (PO 2026-11-18)**: Input validation checks syntax and safety bounds; policy
    advisories render as calm inline `warn` notices inside the dialog rather than refusing valid operator input.
  - **Business-hours confirmation (`BusinessHoursConfirmProvider`)**: Manual device-contacting jobs during `08:00–20:00
    Europe/Istanbul` prompt with the server's `409 BUSINESS_HOURS_CONFIRM_REQUIRED` message before resubmitting.
  - **Role gating**: Creation triggers and dialogs are rendered only for sessions permitted to submit the underlying action.

---

## 11. Status pills

Overwatch eliminates "pill clutter" by distinguishing routine facts (plain text) from health checks, faults, severities, and
unevidenced `UNKNOWN`s:

1. **Routine states render as plain neutral text** (no coloured background fill, never green):
   `Completed`, `Enrolled`, `On`, `Off`, `Read`, `Checked`, `Allow`, `Accept`, `Deny`, `Low`.
2. **State marks (`StatusMark` / `StatusPill`)**:
   - In table state columns, prefer a compact **`8 px` semantic dot + sentence-case word** (`Ready` with `#0ca30c` dot, `Not
     ready` / `Failed` with `#d03b3b` dot, `Stale` / `Out of date` with `#e2a514` dot) or a single semantic `StatusPill`
     — at most one status mark per table row in the dedicated state column.
   - **Test-hook continuity**: `StatusMark`, `StatusPill`, `SeverityPill`, `UnknownTag`, and `RoleChip` MUST all emit
     `data-pill="<role>"` (and optional `data-fact`) so `DesignLanguageComponents.test.tsx` and e2e assertions remain valid.
   - `StatusPill` routes routine words (`Completed`, `Enrolled`, `On`) automatically to neutral rendering (`data-pill="neutral"`)
     so legacy callers cannot accidentally paint 50 green `Completed` or 136 green `Enrolled` pills down a table.
3. **Severity tags (`SeverityPill` / `SeverityTag`, D3)**:
   - Fixed min-width (`62 px`), `4 px` radius, sentence-case label:
     `Critical` (solid red `#c93434`, `#ffffff` text), `High` (`1 px solid #c93434` outline on `#ffffff` fill, `#8f1f1f` text;
     dark `#241416` fill, `1 px solid #ef6a6a`, `#ffb4b4` text), `Medium` (`#fdf1d6` amber fill, `#8a5a00` text), `Low`
     (`#eef0f3` neutral fill, `#4a5361` text).
4. **Hatched `UNKNOWN` tag (`UnknownTag` / `StatusPill` `unknown`)**:
   - `4 px` radius, `1 px solid #cfd5dd` border, `135°` `#cfd5dd` over `#f1f3f6` diagonal hatch, `#4a5361` text (dark:
     `#333b47` over `#1c2129`, `#a5adba` text).
   - **Explicit `tokens.ts` expansion**: `UNKNOWN_WORDS` (`isUnknownWord()`, currently 5 words in `tokens.ts:115`) expands in
     v2 to the closed 9-word set: `UNKNOWN`, `Not assessed`, `Not evidenced`, `Not evaluated`, `Not collected`, `No evidence`,
     `Not decidable`, `Outcome unknown`, `Never read` (updating `DesignTokens.test.ts:85-87` in lock-step).
5. **Allowed vs forbidden chips summary**:
   - **Allowed**: Health/fault marks, D3 severity tags, hatched `UNKNOWN` tags, `RoleChip` (`ACTIVE`/`STANDBY`),
     `VendorBadge` (swatch + text), interactive `FilterToolbar` chips, `RuleDiff` `+`/`−` tokens, and the single rail
     `Masked view` tag.
   - **Forbidden**: Coloured pills on counts or zeroes (`Read · 0`, `Enabled 0`, `3 in sync`), ages (`16 h ago`), routine
     words (`Completed`, `Enrolled`, `On`, `Accept`, `Deny`), per-row `Target · locked` pills, and raw upper-snake enums.

---

## 12. Operations stat strip

Adopted from Fable Alternative B (`PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` UD-3):

- **Where used**: Secondary views/tabs of the **Operations** workspace (*Jobs*, *Device health*, *Static routes*, *Script
  execution*, and Phase A *Policy installation* before Phase B moves P1 install monitoring into Policy Manager) where the
  shared `Operations` page header already displays top-level operational figures. (*Overview*, *Compliance*, *Backups*, and
  *Operations › HA and failover* keep the 4-card `KpiRow` with explicit count breakdowns.)
- **Layout & geometry**: A single-line horizontal summary strip (**`40 px`** height) sitting between the tab bar and the
  table card (or integrated as the top band of the table card), divided into 3–5 cells by `1 px solid #eef0f3` (`rowBorder`)
  vertical hairlines.
- **Typography & colour**: Each cell pairs a `12 px / 16 px` muted label (stating its time window, e.g. `Finished (24 h)`,
  `Failed (24 h)`, `In flight`, `Recorded all time`) with an inline **`15 px / 20 px`** semibold (`600`) `tabular-nums` figure
  in **neutral `onSurface` ink** (or hatched `UNKNOWN` when unreadable). Keeps the first table row at `≤ 280 px` from the
  viewport top.

---

## 13. Vendor swatches

Vendor markers identify platform lineage and are **never** health or severity colours (`PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` UD-5):

| Vendor | Token / Key | Light Swatch | Dark Swatch | Short Code & Display Label (`presenters.ts`) |
|---|---|---|---|---|
| Check Point | `cp` (`check_point`) | `#c2338a` | `#e06ab0` | `CP` · Check Point |
| Check Point VSX | `vsx` (`vsx`) | `#4a3aa7` | `#9a8fe0` | `VSX` · Check Point VSX |
| Palo Alto Networks | `pan` (`palo_alto`) | `#d9731a` | `#f0a060` | `PAN` · Palo Alto |
| Cisco ASA | `asa` (`cisco_asa`) *(new in v2)* | **`#0a7f96`** | `#56c7dc` | `ASA` · Cisco ASA |
| Fortinet (FortiGate & FortiManager) | `ftnt` (`fortinet`) *(new in v2)* | **`#6b7a1f`** | `#a3b84c` | `FTNT` · Fortinet *(job/confirm prefixes distinguish `FortiGate` vs `FortiManager`)* |
| Other enrolled / unknown | `other` (`radware`, `infoblox`, `bluecoat`, `pulse_secure`, `unknown`) | `#7a8494` | `#9aa3b0` | `RDW` · `IBX` · `BC` · `PLS` · `?` (`UNKNOWN` when absent) |

**Rendering (`VendorBadge` in `States.tsx`)**: An `8 × 8 px` (`2 px` radius) solid colour square beside the vendor display
name or monogram on a neutral `#ffffff` / `scLowest` background (`1 px solid #e3e7ec` border when rendered as a compact
monogram chip), applied consistently across *Devices*, *Lifecycle*, *Policy*, *Compliance*, *Backups*, *Operations*,
*Diagnostics*, and *Device registry*. `vendorLabel("fortinet")` remains `"Fortinet"` (`presenters.ts:38`) because
`vendor_hint === "fortinet"` covers both FortiGate firewalls and FortiManager management servers
(`PrivacyMaskingResponseBodyAdvice.java:660`). Fortinet uses olive-moss `#6b7a1f` deliberately so a vendor swatch never reads
as a red fault.

---

## 14. Masking (`aiview` fixtures and runtime projection)

Per `AGENTS.md` ("Mandatory AIView inspection & post-parsing masking law") and UD-6:

1. **Deterministic masked pseudonyms & synthetic addresses**: Every UI preview, documentation snippet, unit/e2e fixture,
   visual review, and screenshot uses exclusively `TopologyNamePseudonymizer`-style tokens (`FW-TANGO-04`,
   `FW-ROMEO-01-M1`, `CLS-ROMEO-01`, `DOM-BRAVO-01`, `POL-ECHO-531`, `RULE-ZULU-2213`, `ADDR-HOTEL-12`) and RFC 5737
   synthetic subnets (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`). Unmasked hostnames, serials, management IPs, usernames,
   and customer institution nouns are strictly prohibited.
2. **Withheld free-text fields**: Fields redacted by the `aiview` projection (operator rule comments, free-text change
   tickets, ambiguous candidate principal names, switch reasons) display explicitly as `"Withheld in masked view"` in muted
   secondary ink — never blank, never `—`, and never `UNKNOWN` (the data exists on the server; it is withheld by masking).
3. **Single shell masking indicator**: `MaskChip` renders once in the `RailFooter` (`aiview · names masked` expanded;
   unclipped `38 px`-wide **`MSK`** pill at `56 px` with `aria-label="aiview · names masked"`) whenever the server's
   masked-response header is observed. Individual screens (*Reports*, *Scheduled jobs*, *Trace*) do not repeat duplicate
   `"Masked projection"` header chips; *Trace* keeps at most a one-line form hint explaining masked address/object input.
4. **Customer exclusion of engineering surfaces**: Engineering, CI, e2e, security-scan, pilot-measurement, and delivery-plan
   surfaces render exclusively when the session's server-supplied engineering-visibility flag is true (`aiview` /
   `role:replay_viewer` only, contracted separately on the backend; zero frontend `role:*` token checks) and are never rendered
   for customer roles.

---

## 15. Accessibility

- **Contrast (WCAG 2.1 AA)**:
  - Normal text, table cells, placeholders/hints (`neutralInk` `#5b6473` light / `#a5adba` dark, `≥ 5.52:1`), status pills,
    severity tags, freshness badges, and hatched `UNKNOWN` tags (`#4a5361` over `#f1f3f6` `6.99:1` and `#cfd5dd` `5.26:1`;
    dark `#a5adba` over `#1c2129` `7.15:1` and `#333b47` `5.00:1`) MUST maintain **`≥ 4.5:1`** foreground-to-background
    contrast in both light and dark modes (verified in `DesignTokens.test.ts`).
  - Interactive control boundaries (`outline` `#76808f` light `≥ 3.70:1` / `#6e7887` dark `≥ 3.79:1` on inputs, `SelectField`,
    secondary buttons, inactive filter chips, and standby `RoleChip`), focus outlines (`primary`), active tab underlines, and
    chart bars maintain **`≥ 3:1`** non-text contrast (WCAG 1.4.11). Decorative container/row hairlines (`#e3e7ec`, `#eef0f3`)
    and `UNKNOWN` hatch stripes (`#cfd5dd` / `#333b47`) never act as the sole boundary or carrier of meaning without
    accompanying `≥ 4.5:1` text and geometry.
- **`44 px` pointer and touch targets**:
  - Form inputs and `SelectField` (`size="comfortable"`, default in forms and dialogs) enforce `SELECT_TARGET_PX = 44`
    (`min-height: 44px` on both the field and dropdown `MenuItem` rows).
  - Compact toolbar controls — `32 px`-visual `M3Button`, `32 px`-visual `SelectField` (`size="compact"` in `FilterToolbar`),
    `28 px`-visual quick-filter chips, pagination buttons, icon buttons, and rail controls — MUST maintain an effective
    **`≥ 44 × 44 px`** pointer target via transparent vertical hit-area extension (`6 px` top/bottom on `32 px` controls,
    `8 px` top/bottom on `28 px` chips via wrapper padding or `::before` pseudo-element) plus `≥ 44 px` width and `≥ 8 px`
    non-overlapping horizontal spacing between adjacent controls.
- **Accessible names on rail links and buttons**:
  - Every `<a>` link and `<button>` group toggle in `NavigationRail` MUST carry an explicit `aria-label={entry.label}` in
    **both** expanded (`232 px`) and folded (`56 px`) layouts, `aria-current="page"` on the single active destination leaf,
    and `aria-expanded` + `aria-controls` / `aria-haspopup="menu"` on group controls.
- **Keyboard and assistive-technology semantics**:
  - Visible `2 px solid` `m3.primary` focus ring (`:focus-visible`) on every interactive element.
  - `M3Tabs` implements ARIA `tablist` / `tab` / `tabpanel` with arrow-key navigation; `DetailDrawer` and `Dialog` manage
    focus entry/restoration and `Escape` dismissal; `Loadable` and `StatePanel` announce status/alert transitions cleanly.

---

## 16. Laptop widths `1366` and `1440`

Corporate laptops at **`1366 × 768`** and **`1440 × 900`** are first-class target viewports alongside large desktop monitors.
Default rail state at `1366 px` and `1440 px` follows the ratified PO decision in **§3.2 (`EXPANDED_BY_DEFAULT_PX = 1366`,
Option C)**:

| Viewport | Canvas when Folded (`56 px` rail) | Canvas when Expanded (`232 px` rail) | Default Rail State (Option C: `< 1366 px`) | Layout Rules |
|---|---|---|---|---|
| **`1366 × 768`** (`24 px` gutters) | **`1,262 px`** *(user-toggled only)* (`7–8` columns) | **`1,086 px`** *(default)* (`6–7` columns) | **Expanded `232 px`** *(every menu label visible immediately)* | `P3` and lower-priority `P2` columns move to `DetailDrawer` (`6–7` `P1`/`P2` columns fit at `1,086 px`); `DetailDrawer` opens as overlay sheet; first table row `≤ 300 px` from top (`≥ 11–13` rows above `768 px` fold). |
| **`1440 × 900`** (`24 px` gutters) | **`1,336 px`** *(user-toggled only)* (`8` columns) | **`1,160 px`** *(default)* (`7–8` columns) | **Expanded `232 px`** *(every menu label visible immediately)* | Full rail labels render with 2-line wrap (zero truncation); split workspaces (*Devices*, *Policy*) may dock a **`420 px`** detail card beside a `724 px` `P1`-focused table or use overlay `DetailDrawer`; `≥ 15–17` rows above `900 px` fold. |
| **`1280 × 800`** *(floor, `24 px` gutters)* | **`1,176 px`** *(default)* | `1,000 px` *(user-toggled only)* | **Folded `56 px`** *(labelled-on-hover)* | Preserves the `1,176 px` minimum desktop canvas floor with zero page-level horizontal scroll. |
| **`≥ 1600 px`** *(desktop, `32 px` gutters)* | `≥ 1,480 px` *(user-toggled only)* | **`≥ 1,304 px`** *(default, capped at `1,600 px`)* | **Expanded `232 px`** *(labelled rail)* | `P3` table columns may surface inline where helpful; split workspaces dock **`420 px`** side detail comfortably. |

**Mandatory overflow gate**: Every one of the 30 routes MUST pass automated Playwright viewport checks at **`1366 × 768`**
and **`1440 × 900`** with the rail **both folded (`56 px`) and expanded (`232 px`)** — zero horizontal document overflow
(`documentElement.scrollWidth <= documentElement.clientWidth`), zero clipped/overlapping controls, and zero mid-name wrapped
or tail-truncated identities. (Updating `NavigationRail.tsx` from `SIDEBAR_PX = 248` to `232` and `EXPANDED_BY_DEFAULT_PX` from
`1600` to `1366` amends the shell constants introduced under `NAVIGATION_REDESIGN_2026_11_12.md` and
`FABLE_SHELL_REDESIGN_2026_12_05.md`.)

---

## 17. Component implementation map (`ui2/frontend/src`)

The table below maps every section of UI Design Language v2 to the existing files under `ui2/frontend/src` that implement or
enforce it (plus any bounded new helper inside `ui2/frontend/src/shell/` introduced by the component lanes):

| v2 Section | Existing `ui2/frontend/src` implementation & test files |
|---|---|
| **§1 Continuity & test hooks** | `theme/tokens.ts`, `shell/StatusPill.tsx`, `shell/DataTable.tsx`, `shell/KpiCard.tsx`, `shell/States.tsx`, `shell/ObjectHeader.tsx`, `shell/Timestamp.tsx`, `../tests/DesignTokens.test.ts`, `../tests/DesignLanguageComponents.test.tsx` |
| **§2 Tokens (colour, type, spacing, radius, elevation)** | `theme/m3Theme.ts` *(sans/mono stacks, palette, `rowBorder`, `asa`, `ftnt`)*, `theme/tokens.ts` *(`TYPE`, `RADIUS`, `DENSITY`, `UNKNOWN_WORDS`)*, `theme/fonts.css` *(`Material Symbols Outlined` icon font only)*, `shell/tone.ts`, `shell/Charts.tsx`, `shell/displayMode.tsx`, `shell/format.ts`, `shell/bytes.ts`, `shell/time.ts`, `shell/RuleDiff.tsx` |
| **§3 Shell (Home, Phase A/B module switcher, rail `232 px` + `< 1366 px` default collapse, search, Reports, Admin)** | `App.tsx`, `shell/NavigationRail.tsx`, `shell/navModel.ts`, `shell/legacyRoutes.ts`, `shell/GlobalSearch.tsx`, `shell/RailFooter.tsx`, `shell/PlatformHealthIndicator.tsx`, `brand/product.ts`, `brand/NexusWordmark.tsx`, `brand/NexusMark.tsx`, `screens/OverviewScreen.tsx`, `screens/ReportsScreen.tsx`, `screens/AdministrationScreen.tsx` |
| **§4 Page header & in-page tabs** | `shell/ScreenLayout.tsx` (`ScreenHeader`, `ScreenRoot`, `ListDetail`), `shell/ScopeBar.tsx`, `shell/ObjectHeader.tsx`, `shell/M3Widgets.tsx` (`M3Button`, `M3Tabs`), `shell/actionAccess.ts`, `shell/disabledStyle.ts` |
| **§5 Cards & KPI tiles with count breakdowns** | `shell/KpiCard.tsx` (`KpiCard`, `KpiRow`), `shell/ScreenLayout.tsx` (`MetricCard`, `MetricGrid`), `shell/format.ts` |
| **§6 Tables (`fitColumns`, unbroken identities, pagination, states, `+N more`)** | `shell/DataTable.tsx` (`DataTable`, `PaginationFooter`), `shell/tableSort.tsx`, `shell/Loadable.tsx` (`Loadable`, `Skeleton`), `shell/States.tsx` (`StatePanel`, `RestrictedPanel`, `Unknown`), `shell/presenters.ts`, `shell/PresentedText.tsx` |
| **§7 Quick-filter chips** | `shell/SelectField.tsx`, `shell/listSearch.ts`, `shell/M3Widgets.tsx` *(plus shared `shell/FilterToolbar.tsx` in the FilterToolbar lane)*, `screens/PolicyRuleViewer.tsx`, `screens/PolicyScreen.tsx` |
| **§8 Freshness badges (age of the evidence)** | `shell/freshness.ts`, `shell/Timestamp.tsx`, `shell/StaleEvidenceBanner.tsx`, `shell/time.ts` |
| **§9 Detail drawer & key-value sheet** | `screens/JobTranscriptDrawer.tsx`, `screens/PolicyRuleViewer.tsx`, `screens/InventoryPanels.tsx`, `screens/InventoryClusterPanels.tsx` *(consolidated onto shared `shell/DetailDrawer.tsx` in the DetailDrawer lane)* |
| **§10 Dialogs** | `shell/BusinessHoursConfirm.tsx` (`BusinessHoursConfirmProvider`), `shell/AddDeviceDialog.tsx`, `shell/ChangeCredentialsDialog.tsx`, `screens/JobReconcileDialog.tsx`, `screens/ScriptCreateDialog.tsx`, `screens/LogFindingAcknowledgeDialog.tsx`, `screens/failover/ReleaseIncidentDialog.tsx`, `screens/eventtrigger/EventTriggerWriteDialog.tsx`, `screens/eventtrigger/EventTriggerSourceDialogs.tsx` |
| **§11 Status pills, severity tags & diff marks** | `shell/StatusPill.tsx`, `shell/M3Widgets.tsx` (`StatusChip`), `shell/States.tsx` (`RoleChip`), `shell/RuleDiff.tsx`, `shell/ruleDiffModel.ts`, `shell/tone.ts` |
| **§12 Operations stat strip** | `screens/OperationsScreen.tsx`, `screens/JobLogsPanel.tsx`, `screens/SystemHealthPanel.tsx`, `screens/PolicyInstallMonitoringPanel.tsx`, `screens/StaticRoutePreviewPanel.tsx`, `screens/ScriptExecutionPanel.tsx`, `shell/ScreenLayout.tsx` |
| **§13 Vendor swatches** | `theme/m3Theme.ts` (`cp`, `vsx`, `pan`, `asa`, `ftnt`), `shell/States.tsx` (`VendorBadge`, `vendorDisplayName`), `shell/presenters.ts` (`vendorLabel`) |
| **§14 Masking (`aiview` fixtures & engineering fence)** | `shell/RailFooter.tsx` (`MaskChip`), `shell/PlatformHealthIndicator.tsx`, `shell/navModel.ts`, `screens/AdministrationScreen.tsx`, `screens/SystemStatusPanel.tsx`, `screens/SecurityScanCard.tsx`, `screens/ProjectPlanPanel.tsx`, `preview/*.tsx` |
| **§15 Accessibility** | `shell/NavigationRail.tsx`, `shell/SelectField.tsx`, `shell/M3Widgets.tsx`, `shell/States.tsx`, `shell/Loadable.tsx`, `shell/LazyTooltip.tsx`, `theme/tokens.ts` (`../tests/DesignTokens.test.ts`, `../tests/NavigationRail.test.tsx`) |
| **§16 Laptop widths `1366` and `1440`** | `shell/NavigationRail.tsx`, `shell/ScreenLayout.tsx`, `shell/DataTable.tsx`, `../e2e/screens.spec.ts` |

---

## 18. Governed UI review lanes (`UI_REVIEW` findings `A–N`)

UI Design Language v2 governs all fourteen screen-review remediation lanes (`A` through `N`) derived from the 30-route
`aiview` review of 2026-12-07 (alongside the shared primitive lanes `format.ts` / `SelectField` / `Loadable`, `DataTable
fitColumns`, `FilterToolbar`, `DetailDrawer`, `RuleDiff`, and D7 Compliance 3-view):

- **Lane A — Unified severity scale and colour discipline (`G2008` / `G1998`)**: Enforces D3 (`Critical` filled red, `High`
  outlined red on `#ffffff`, `Medium` amber, `Low` neutral) and D4 (`Completed`, `Enrolled`, `On`, `Allow`, `Accept`, `Deny`,
  counts, zeroes, KPI figures, and within-threshold ages render neutral; green means healthy only; `+/-` colours scoped to
  `RuleDiff`; visible diagonal hatch on `UNKNOWN`). Governed by **§2.1, §5, §8, §11**.
- **Lane B — Label-map and operator copy sweep (`G2002`)**: Routes raw machine enums, failure causes, policy-install states,
  and support-bundle item states through `presenters.ts`; removes roadmap tags, customer-specific nouns, and infrastructure
  jargon; standardizes `Catalog`, `On`/`Off`, thousands commas, scaled byte units, and `GMT+3` timestamps. Governed by
  **§1.1, §2.2, §4, §6.5**.
- **Lane C — Engineering, CI, e2e, and delivery surfaces fenced to `aiview` (`G2000`)**: Restricts *Delivery plan*, *Security
  scans*, CI/e2e/test pods, build commit stamps, and event-trigger pilot tables exclusively to sessions holding the
  server-supplied engineering-visibility flag (`aiview` only, contracted separately on the backend; zero frontend `role:*`
  checks), never rendering them for customer roles and excluding CI/e2e CronJobs from customer platform health. Governed by
  **§3.1, §3.3, §14**.
- **Lane D — Unbroken identity text across tables and lists (`G2003`)**: Prevents mid-name hyphen wrapping (`FW-` /
  `ALPHA-01-M2`) and tail ellipsis over `-M1`/`-M2` suffixes across *Backups*, *Policy*, *HA*, *Diagnostics*, and *Support
  bundles*, stacking multi-entity cells one per line with `+N more` caps. Governed by **§6.1, §6.2, §6.3, §16**.
- **Lane E — Screen scaffold conformance (`G2004`)**: Eliminates narrow screen-level `1,130 px` / `1,180 px` container caps
  (such as on *Scheduled jobs*, raising the content ceiling to `1,600 px`), removes duplicate screen titles/subtitles
  (*Diagnostics*, *Rule object usage*) and all area eyebrows, unwraps nested cards-in-cards (*Overview*, *Registry*), flattens
  *Platform status* shadows, and cards the *Support bundles* form. Governed by **§2.3, §2.4, §2.5, §4, §5**.
- **Lane F — Role-locked presentation calmness (`G2005`)**: Hides unavailable collect/create buttons, read-only selection
  checkbox columns, empty `Action` columns, unusable upload drop zones, and dead creation forms for sessions lacking the
  server-supplied affordance, replacing repeated `· Role: not permitted` and `Target · locked` clutter with one calm role
  notice or `RestrictedPanel`. Governed by **§4, §6.4, §6.5, §10, §11**.
- **Lane G — Lifecycle and security table and KPI compaction**: Consolidates 15 tiles into 4 neutral KPI cards plus
  `FilterToolbar` quick-filter chips; reduces 11 clipped/9-line columns to `≤ 7` compact single-line opaque `#ffffff` rows
  with secondary sub-dates in `DetailDrawer`, `PaginationFooter`, and `GMT+3` stamps. Governed by **§2.3, §5, §6, §7, §9,
  §16**.
- **Lane H — Changes timeline compaction and policy scoping (`G2009`)**: Scopes *Changes* to the selected policy by default
  (D6), collapses top prose and two read cards into one expandable `Read coverage` summary line, folds product collection
  batches, applies human partial-read copy and `RuleDiff`, and eliminates horizontal overflow at `1366` / `1440 px`. Governed
  by **§2.1, §2.3, §4, §6, §7, §11, §16**.
- **Lane I — Operations error panels and select overlap fix (`G2001`)**: Replaces bare red MUI alerts on *Policy
  installation* and *Static routes* with `StatePanel variant="error"` carrying mandatory `Retry`, hides broken filters while
  errored, fixes `SelectField` label overlap, and replaces `"-"` counts with `UNKNOWN`. Governed by **§6.5, §7, §15**.
- **Lane J — Inventory / Devices workspace, charts, and freshness**: Switches categorical software/hardware bars to the cool
  non-semantic palette on a shared label track, pairs newest/oldest read freshness badges (amber `warn` for `> 72 h`, never
  red/green), and docks/draws cluster detail cleanly at `1366` / `1440 px`. Governed by **§2.1, §4, §8, §9, §16**.
- **Lane K — Multi-vendor identity swatches (`G1998`)**: Applies `VendorBadge` with Check Point `#c2338a`, VSX `#4a3aa7`,
  Palo Alto `#d9731a`, Cisco ASA `#0a7f96`, Fortinet `#6b7a1f` (covering FortiGate and FortiManager), and neutral `#7a8494`
  across every vendor column and header. Governed by **§13**.
- **Lane L — Device registry and Device health table polish (`G2007`)**: Un-nests *Device registry* to one compact table with
  neutral `Enrolled` text and admin-only selection/menus; moves *Device health* state rules into a disclosure, makes CPU
  sparklines neutral ink, shortens `Memory p95`, unifies hatched `UNKNOWN` / `No evidence`, and formats times in `GMT+3`.
  Governed by **§2.1, §2.3, §6, §11, §12**.
- **Lane M — Operations stat strip, HA count breakdowns, and Event trigger off-state**: Adopts the Fable B single-line
  Operations stat strip (`40 px` height) on secondary Operations tabs, prints the explicit Carbon A HA breakdown (`"36 of 45
  clusters ready: 31 can fail over now · 5 readiness only"`), stacks HA peer identities one per line with named unassessed
  gates, and replaces *Event trigger*'s red `GLOBAL HALTED` banner with a calm neutral `"Event-triggered collection is off"`
  panel and folded `aiview`-only pilot rows. Governed by **§5, §6.2, §6.5, §12, §14**.
- **Lane N — Live click-through defects (`G2013`, `N1–N8`)**: Ensures the Policy rule detail drawer title matches the
  displayed masked row pseudonym (`N1`), fits Policy rule columns with expanded rail (`N2`), renders Policy `Accept`/`Allow`/
  `Deny` neutral (`N3`), compacts Device/Cluster tabs so all 7 fit without overflow (`N4`), wraps expanded rail labels cleanly
  without truncation and folds below `1366 px` (`EXPANDED_BY_DEFAULT_PX = 1366`, Option C) with labelled-on-hover (`N5`), sets explicit `aria-label`
  accessible names on every rail link and group button in both states (`N6`), renders zero-count chips neutral (`N7`), and
  excludes failed e2e/CI jobs from customer platform health (`N8`). Governed by **§2.1, §3.2, §3.3, §4, §6.1, §7, §9, §11,
  §15, §16**.

---

## 19. Revision log

Frozen on 2026-12-07 (`FROZEN — PO 2026-12-07 (PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md)`) per
`docs/design/PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md`:

- **Status, preamble, §1.2, §3.2, §16, §17, §18 Lane N — Left-rail default collapse breakpoint resolved and contract frozen**:
  Ratified **Option C (`EXPANDED_BY_DEFAULT_PX = 1366`)** so the `232 px` labelled rail is expanded by default at both `1366 × 768`
  (`1,086 px` data canvas) and `1440 × 900` (`1,160 px` data canvas) and folds below `1366 px` (`56 px` labelled-on-hover);
  replaced the §3.2 `PO DECISION NEEDED` block with the decided rule while retaining Options A/B/C in the historical comparison
  table; updated §1.2, §16, §17, §18 Lane N, and separated non-authoritative historical design inputs in the preamble.

Revised on 2026-12-07 (`DRAFT — revised after Neon review, pending PO freeze (2026-12-07)`) against
`docs/design/NEON_REVIEW_UIDL_V2_AND_MODULE_CONTRACT_2026_12_07.md` (§1):

- **§3.1 module summaries aligned with module structure contract (`1(a)#1`, `1(c) Device write`, `1(e)#1`)**: Added Compliance
  to Inventory and removed diagnostics/support from Inventory; placed P1 read-only Policy installation monitoring under Policy
  Manager › Changes and install; removed uncontracted `/verify` and Event trigger from Operations; moved Event trigger to
  Shell › Administration › Fleet setup › Collection and intake; added Diagnostics and support + Forensic tools to Operations;
  cited `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` as single leaf-mapping owner.
- **§3.2 & §16 left rail collapse breakpoint (`1(a)#2`, `1(e)#2`, PO prompt `3(a)`) and Phase A vs Phase B rail separation
  (`1(a)#3`, `1(d)#7`, `1(e)#2`)**: Added an explicit **`PO DECISION NEEDED`** block in §3.2 comparing Option A (`< 1600 px`,
  Fable A / Carbon A baseline), Option B (`< 1440 px`, v2 draft balance, recommended), and Option C (`< 1366 px`, always-open
  labels across all laptops) with canvas widths in §16; separated Phase A (9-entry accordion rail before module switcher) from
  Phase B (module switcher + flat 1-level active-module rail with zero nested accordions).
- **§3.1, §3.3, §14, §18 Lane C engineering surface fence (`1(a)#4`, `1(b)#2`, `1(c) New grant`, `1(e)#3`)**: Removed all
  references to a nonexistent server `"Engineering"` plane; specified consumption of a server-supplied engineering-visibility
  session flag (`aiview` only, contracted separately on the backend, zero frontend `role:*` checks).
- **§4 area eyebrows & role notice accuracy (`1(a)#5`, `1(b)#1`, `1(d)#7`, `1(e)#4`, `1(e)#6`)**: Removed the `ADMINISTRATION`
  eyebrow (zero area eyebrows anywhere per Fable A); corrected device collection/registration role notice from `"Operation
  Admin"` to `"Onboarding Admin"` (`ActionRegistry.java:467,475,529`); specified `AG-J3` (`NoRoleConditionalRenderingInFrontendTest`)
  compliance via server-supplied affordances.
- **§1.2, §2, §10, §11, §13, §17, §18 code-fact & token-contract corrections (`1(b)#3–#8`, `1(d)#4`, `1(e)#4`, `1(e)#6`)**:
  Removed false `KpiRow` `1,180 px` cap claim (`KpiCard.tsx:65-71`); documented explicit v2 token additions/changes and
  `DesignTokens.test.ts` updates (`rowBorder`, `asa`, `ftnt`, `LIGHT.warning` `#e2a514`, `outline` `#76808f` / `#6e7887`,
  6-step `TYPE` with `table`, `RADIUS.control` + `button` alias, `DENSITY.compact` `36 px`, 9-word `UNKNOWN_WORDS` expansion,
  `m3Theme.ts` font stacks while noting `fonts.css` hosts only `Material Symbols Outlined`); preserved `[data-pill="<role>"]`
  on `StatusMark`; renamed `BusinessHoursConfirm` → `BusinessHoursConfirmProvider` (`BusinessHoursConfirm.tsx:17`); preserved
  `vendorLabel("fortinet") === "Fortinet"` (`presenters.ts:38`, `PrivacyMaskingResponseBodyAdvice.java:660`).
- **§2.1 & §15 WCAG contrast self-contradictions fixed (`1(a)#6`, `1(e)#5`)**: Retired `#8a93a1` (`3.10:1`) for hint/placeholder
  text in favour of `#5b6473` (`5.97:1` on `#ffffff`, `5.52:1` on `#f5f6f8`) / `#a5adba` (`7.72:1` dark); separated decorative
  `scHighest` (`#cfd5dd` / `#333b47`) from interactive control `outline` (`#76808f` light `≥ 3.70:1` / `#6e7887` dark `≥ 3.79:1`,
  satisfying WCAG 1.4.11 `≥ 3:1`).
- **§2, §3.3, §4, §5, §7, §8, §9, §11, §12, §15 single exact token values & implementation gap closures (`1(d)#1–#3`,
  `1(d)#5–#6`, `1(e)#6`)**: Locked single values (`mono` `12/18`, `LABEL_UPPER` `12/16`, `High` bg `#ffffff`, `neutral` tag
  `#eef0f3`/`#4a5361`, compact cell `px: 12 px`, card padding `16 px` / internal `12 px`, max content width `1,600 px`, docked
  drawer `420 px` / key-value label `144 px`, `M3Tabs` `36 px` & `13/20`, Operations stat strip `40 px` & `15/20`, folded
  `MaskChip` `MSK`); added dark-mode `RuleDiff` borders (`#26572e` / `#6e2f33`), categorical chart ramp, and sparkline stroke
  (`#a5adba`); reconciled `SelectField` `comfortable` (`44 px`) vs `compact` (`32 px` visual + `6 px` top/bottom hit-area
  extension = `44 px` pointer target); defined Policy quick-filter client-side derivation from `/hygiene` + `/rules` and
  `Unused 90 d · UNKNOWN` fail-closed rule when hit counters are absent; added missing-oldest / unrecorded-evaluation freshness
  fallback (`"Evaluation time not recorded"` / `"Read age UNKNOWN"`).
