# UI design revision brief — clean professional redesign (2026-12-07)

Status: DRAFT (consultation brief; not implementation authority)

## Product Owner request (verbatim intent, translated)

"Tour every menu. Propose a design change. Visuals must be clean; the interface must feel fresh and light,
with no clutter. It must look properly professional and be practical to use. I want a design revision on that
basis."

Clarification from the PO: this is NOT a "notebook" or paper metaphor. The goal is a clean, modern, professional
enterprise product (think of the polish of a best-in-class B2B operations/security console), light and calm,
that reads comfortably on a laptop screen (1366-1536 px wide) as well as on a large monitor.

Second clarification from the PO: "simple" means professional and legible: every menu is understandable at a
glance, and all text, menu labels and table columns are readable and tidy (nothing cut, cramped, overlapping or
ambiguous). The visual elements of the Antigravity UI v2 work are a reference to build on:
`docs/design/UI_DESIGN_LANGUAGE_V2_PREVIEW_2026_12_03.html` (open it and use its look: light surfaces, calm
cards, clear headers, neutral chips, hatched UNKNOWN, clean tables) and
`docs/design/UI_DESIGN_LANGUAGE_V2_SYNTHESIS_2026_12_03.md`. Keep its good parts; fix its weak parts (spec notes
leaking into the UI, internal codes shown to users, emoji-like icons, wrapped identities).

## What you have

- Screenshots of every navigation entry of the deployed product, taken today as `aiview` (masked names, 1440x900,
  full page): `uirev-shots/<route>.jpg` (30 files; file name = route, e.g. `operations_tab_event_trigger.jpg`).
  Open every one of them; do not design from the file names.
- Today's screen-by-screen review with findings, verdicts and lanes already queued:
  `uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md` (including the two addenda at the end).
- Earlier design language work: `docs/design/UI_DESIGN_LANGUAGE.md`,
  `docs/design/UI_DESIGN_LANGUAGE_V2_SYNTHESIS_2026_12_03.md` (and its FABLE/CARBON inputs and the preview HTML).
- The frontend: `ui2/frontend/src` (`shell/navModel.ts`, `shell/NavigationRail.tsx`, `screens/`, shared components,
  tokens/theme). Read what you need to make the proposal implementable in this code base.

## Decisions already made by the PO (do not re-open)

- Navigation: the rail-only shell stays (collapsible, remembered). Every one of the current nav entries stays
  (Overview; Devices; Policy and changes: Policy, Trace, Changes, Rule object usage, Zone matrix, Cutover impact;
  Compliance and security: Compliance, Lifecycle and security; Backups; Operations: HA and failover, Jobs,
  Device health, Policy installation, Static routes, Script execution, Event trigger; Reports; Tools: Packet
  analysis, Data sanitizer, Diagnostics, Support bundles; Administration with its pages). You may regroup or
  rename only with a stated reason; nothing may disappear.
- D3 one unified severity scale. D4 Allow/Accept/Deny and "Low" render neutral; red/green only for verified
  faults/verified checks; +/- colours only inside a rule diff. D5 every vendor has a swatch (incl. ASA, FortiGate).
  D6 Changes scoped to the selected policy with batch folding. D7 the Compliance 3-view workspace ships as an
  alternative view first. Components first, then screens.
- Engineering surfaces (CI, e2e, pipeline, pilot measurements) are visible only to aiview; customers never see
  them, and CI/e2e never changes customer-visible health.

## Laws that bind the design (AGENTS.md)

- UNKNOWN / not evaluated / not collected is never shown as OK, green or zero; every count says what it counts;
  capped lists print "+N more"; every age is the age of the evidence.
- Identity text (device, cluster, policy, rule names) is never cut mid-name.
- Mockups and examples use masked pseudonyms only (FW-TANGO-04, CLS-ROMEO-01, POL-ECHO-531) and 192.0.2.x /
  198.51.100.x addresses. No real names, addresses or serials.
- No browser-to-device path; actions stay typed intents. Presentation changes must not change who may do what.

## What to deliver (your whole reply is the document)

1. Diagnosis: what makes the current product feel heavy or cluttered, with concrete evidence from the
   screenshots (screen + region). Keep it short and specific.
2. The design language: principles in a few lines (hierarchy, calm surfaces, one accent, density that still
   fits a laptop screen), then tokens: type scale and font stack, line height, spacing scale, page width/gutter, surface and border
   colours (light theme first), the restrained accent, status colours under D3/D4, radius, shadow (or none),
   density modes. Say what is removed (cards-in-cards, pill clutter, full-width tables at 11 columns, etc.).
3. Shell: rail, page header pattern (title, one-line summary, evidence age, at most one primary action),
   in-page tabs, filters, drawers, empty/loading/error/UNKNOWN states.
4. Component rules: table (column priority, wrapping identities, row height), key-value sheet, status mark,
   counters, charts, chips (when a chip is allowed and when it is not), banners (when red is allowed).
5. Screen by screen: for every one of the 30 routes, a short before -> after (layout and the 2-4 changes that
   matter most). Group where screens share a template.
6. Implementation plan for this code base: ordered, independently shippable lanes (files/areas each touches,
   what done looks like), consistent with the components already queued in the review doc.
7. Appendix A — a single self-contained HTML mockup (inline CSS, no external fonts/scripts/images, masked
   synthetic data) showing the shell plus Overview, Devices (list + cluster detail), Policy (rule table +
   rule detail), Compliance and Operations > HA and failover in the new language, switchable by a small
   in-page tab strip. Put it in one fenced ```html block. It must look finished and professional at 1440x900.

Alternatives: produce TWO design alternatives (A and B) that differ visibly (for example density, surface
treatment, typography, header/table style), both meeting every rule above. For each give its tokens and a short
rationale, then say which one you recommend and why. Sections 3-6 may be written once with the differences
between A and B called out. Appendix A becomes two fenced ```html blocks, "Alternative A" and "Alternative B",
each a complete self-contained mockup as specified. English only.
