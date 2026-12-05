# Fable consultation brief: application shell redesign (2026-12-05)

**Status: DRAFT -- consultation input only.** The PO wants a clean, modern shell redesign proposed today, approved, and
shipped live today. Frontend presentation only.

## What the Product Owner asked for
- One navigation surface: **the left rail only**. Remove the duplicated top bar (`ui2/frontend/src/shell/TopAppBar.tsx`)
  as a separate horizontal chrome band; whatever it carries today that is still needed (global search, job status
  indicator, platform health indicator, account / sign-out, theme, wall display) must find a better home -- most likely
  the rail header/footer, or a slim in-page header owned by `ScreenLayout` -- without losing any function.
- Keep the Overwatch (OW) logo, per the frozen brand-area decision.
- A design that looks good: calm, dense enough for operators, consistent light and dark, more vertical space for content.
- The alternative Estate view and its `Standard / Estate` switch (`ViewModeControl.tsx`, `ui2/frontend/src/estate/`)
  are being retired in a separate lane (held brief G1693). Your design must assume they are gone; do not design around
  them. Say whether the shell change and the Estate removal should ship in one lane or two and in which order.

## Authorities you must stay inside (read them)
- `docs/design/NAVIGATION_REDESIGN_2026_11_12.md` (FROZEN) -- menu groups, order, names.
- `docs/design/BRAND_AREA_REDESIGN_2026_11_13.md` (FROZEN) -- one logo, wordmark in expanded sidebar, X alone folded.
- `docs/design/PO_DECISION_RECORD_2026_11_12_NAVIGATION_AND_ADMINISTRATION_REDESIGN.md`.
- `AGENTS.md` UI rules: AIView masked data only in mockups (`FW-TANGO-04`, `192.0.2.x`), UNKNOWN never shown as OK.
If something the PO asked for conflicts with a frozen document, say so plainly and propose the smallest amendment.

## Read the code
`ui2/frontend/src/App.tsx`, `ui2/frontend/src/shell/{TopAppBar,NavigationRail,ScreenLayout,GlobalSearch,JobStatusIndicator,PlatformHealthIndicator,navModel,displayMode}.tsx/.ts`,
`ui2/frontend/src/brand/*`, `ui2/frontend/src/theme/*`, and the tests that pin the shell (`grep -rl "TopAppBar\|NavigationRail" ui2/frontend/src ui2/frontend/e2e tests/`).

## What to deliver (your whole reply is the document)
1. **Findings** -- what is wrong with today's shell, each with file:line evidence (≤ 10 rows).
2. **Proposed design** -- layout for: expanded rail (desktop), folded rail, narrow (< 1100 px), wall display; light and
   dark. Exactly where each top-bar function moves. Spacing, sizes, tokens (use the existing theme tokens; name any new one).
3. **Implementation plan** -- file-by-file changes, components removed/added, tests and e2e selectors that change
   (`tests/test_html_render_harness.py`, `tests/fixtures/uitest/`, Playwright specs), so one Sonnet lane can do it in
   ~1 hour. State what must NOT change (routes, menu contents, RBAC visibility, aiview masking).
4. **PO decisions** -- at most 3 questions, multiple choice, recommendation first, with one-line pros/cons each.
5. **Mockup** -- one self-contained HTML file (inline CSS, no external fonts/scripts, synthetic AIView data only)
   in a single ```html fenced block at the end, showing before/after side by side and a light/dark toggle. It will be
   shown to the PO as is.
