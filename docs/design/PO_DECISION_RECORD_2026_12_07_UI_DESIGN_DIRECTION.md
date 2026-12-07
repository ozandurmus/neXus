# PO decision record 2026-12-07 — UI design direction

Status: RATIFIED — PRODUCT OWNER, 2026-12-07 (chosen in chat; direction only)

Inputs: `docs/design/UI_REVISION_PRO_BRIEF_2026_12_07.md`, `docs/design/UI_REVISION_PRO_FABLE_2026_12_07.md`,
`docs/design/UI_REVISION_PRO_CARBON_2026_12_07.md`, `docs/design/UI_DESIGN_LANGUAGE_V2_PREVIEW_2026_12_03.html`,
`docs/design/UI_DESIGN_LANGUAGE.md` (v1), `docs/design/PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md`.

Scope note: this record ratifies the Product Owner's visual and interaction direction ("Fable A + Carbon A parts") so
`docs/design/UI_DESIGN_LANGUAGE_V2.md` can be drafted and frozen for all UI implementation lanes. By itself it is
direction only and authorizes no network-device command, database migration, or server-side authorization expansion.

## 1. Core visual direction ("Fable A + Carbon A parts")

| ID | Decision | Source & specification |
|---|---|---|
| UD-1 | **Base design: Fable Alternative A ("Calm cards")** | Taken from `UI_REVISION_PRO_FABLE_2026_12_07.md` Alternative A: light cool-grey canvas ground (`#f5f6f8`), flat white `1 px`-bordered cards (`#ffffff` surface, `#e3e7ec` hairline, `8 px` card radius, zero page drop shadows, no cards-inside-cards), crisp `32 px`-tall `6 px`-radius rectangular buttons/controls replacing `40 px` stadium pills, single-scaffold page headers, and a light labelled expanded left navigation rail (`232 px`, collapsing to `56 px` when folded). |
| UD-2a | **Explicit count breakdowns** | Taken from `UI_REVISION_PRO_CARBON_2026_12_07.md` Alternative A ("Crisp Daylight"): every aggregate KPI tile and header summary breaks out its operational sub-counts and denominators explicitly so numbers never appear contradictory across widgets (for example, `"36 of 45 clusters ready: 31 can fail over now · 5 readiness only · 7 blocked · 2 UNKNOWN"`). |
| UD-2b | **Quick-filter chips on Policy** | Taken from Carbon Alternative A: the Policy rulebase toolbar exposes immediate one-click quick-filter chips with live scoped counts — `All`, `Shadowed`, `Broad scope`, and `Unused 90 d` — alongside search and dropdown filters, with active state in restrained accent tint and neutral count numerals. |
| UD-2c | **Newest / oldest read freshness badges** | Taken from Carbon Alternative A: page headers and scope bars report explicit newest and oldest evidence-age bounds (for example, `"Newest read 3 h ago · oldest 5 h ago"` or `"Newest read 3 h ago"` paired with `"2 devices over 72 h old"`), rendered neutral within the freshness window, amber (`warn`) when ageing or stale, and hatched `UNKNOWN` when never read — never green and never red. |

## 2. Fable recommendations adopted with the Product Owner's choice

The items below are **Fable's own recommendations** (`UI_REVISION_PRO_FABLE_2026_12_07.md` §2 and "Decisions needed from
the Product Owner" items 1–4), carried forward as part of the Product Owner's choice of Fable Alternative A:

| ID | Adopted Fable recommendation | Rule |
|---|---|---|
| UD-3 | **Operations stat strip from Fable Alternative B** | On secondary Operations tabs (*Jobs*, *Device health*, *Policy installation*, *Static routes*, *Script execution*) where the shared Operations page header already states top-level counters, replace full KPI card grids with Fable B's compact single-line horizontal stat strip so the first data row sits at or above `300 px` from the viewport top. |
| UD-4 | **`Completed`, `Enrolled`, and `On` rendered neutral, never green** | Routine completion, enrollment, toggle, and policy-action words (`Completed`, `Enrolled`, `On`, `Off`, `Read`, `Allow`, `Accept`, `Deny`, `Low`) render as neutral text or neutral marks, never green. Green is reserved strictly for healthy / positively verified checks (`Ready`, `Live`, `Identity verified`, `Up`, `Passed`, `Compliant` with evidence). |
| UD-5 | **Vendor identity swatches: Cisco ASA `#0a7f96` and FortiGate `#6b7a1f`** | Adopts Fable's proposed multi-vendor swatch hexes — Cisco ASA `#0a7f96` (teal) and FortiGate `#6b7a1f` (olive-moss, deliberately avoiding fault-red so vendor identity never misreads as an error) — alongside Check Point `#c2338a`, Check Point VSX `#4a3aa7`, Palo Alto `#d9731a`, and neutral `#7a8494` for other enrolled vendors. |
| UD-6 | **CI, e2e, and delivery surfaces never rendered for customer roles** | Internal engineering and delivery surfaces (*Delivery plan*, *Security scans* CI findings, `ui2-e2e` / test jobs, and pilot measurement tables) are omitted completely — not shown locked — for all customer roles and rendered exclusively for the `aiview` persona (`Engineering` plane). CI and e2e runs never feed customer-visible platform health. |

## 3. Alignment with ratified module structure and earlier PO decisions

- **Shell & Overwatch modules (`PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` M1–M3)**: The shell presents
  **Home** (Overview), the module switcher for the four RBAC-governed modules (**Inventory**, **Policy Manager**,
  **Operations**, **Recovery**) plus reserved **Change** (`ui2-change`), global **Search**, **Reports**, and
  **Administration** inside one modular single-page application.
- **Preserved PO baseline rules (`UI_REVISION_PRO_BRIEF_2026_12_07.md`)**: Unified 4-tier severity scale (D3: `Critical`
  filled red, `High` outlined red, `Medium` amber, `Low` neutral); `+` green / `−` red colours scoped exclusively inside
  `RuleDiff` (D4); Policy/Changes scoped to the selected policy with batch folding (D6); Compliance 3-view workspace
  (`Controls | Firewalls | Evidence gaps`) shipped as an alternative view first (D7); unbroken identities (`FW-TANGO-04`,
  `CLS-ROMEO-01`, `POL-ECHO-531`, `RULE-ZULU-2213`); capped lists printing `+N more`; visible diagonal hatch on post-load
  `UNKNOWN` / `Not evaluated` / `No evidence`; and laptop-first legibility across `1366 px` and `1440 px` viewports.
- **Specification target**: `docs/design/UI_DESIGN_LANGUAGE_V2.md` codifies this direction (`DRAFT — pending PO freeze
  (2026-12-07)`). Once frozen by the Product Owner, `UI_DESIGN_LANGUAGE_V2.md` supersedes `UI_DESIGN_LANGUAGE.md` (v1)
  for presentation and governs all UI review and component lanes.
