<!-- Fable consultation 2026-12-05T07:54:58Z, model claude-fable-5-2; unaltered output -->

# Overwatch application shell redesign — Fable consultation reply (2026-12-05)

**Status: FROZEN -- PRODUCT OWNER APPROVED, 2026-12-05** (Q1=A, Q2=A, Q3=A, relayed by the PO session; the consultation text below is otherwise unaltered Fable output).
Role: REVIEWER (external design consultation, read-only). Input: `docs/design/FABLE_SHELL_REDESIGN_BRIEF_2026_12_05.md`. No file was changed and nothing was run.

**Verdict:** the top bar can go without losing a function. Search moves under the logo in the rail, status and account move to a pinned rail footer, and every screen gains 56 px of height. It needs two one-line amendments to frozen documents (section 4, Q3). Ship it as its own lane today, before the Estate removal.

## 1. Findings

| # | Finding | Evidence |
|---|---|---|
| 1 | Two chrome bands frame every screen: a 64 px bar above the content and a 64 px brand band in the rail that exists only to line up with it. The page title starts 72 px down. | `shell/TopAppBar.tsx:235`, `shell/NavigationRail.tsx:48-49`, `shell/ScreenLayout.tsx:97` |
| 2 | The signed-in identity is drawn three times and Sign out twice: initials button, name and role block, a Sign out button, then name, roles and Sign out again in the menu. | `TopAppBar.tsx:252`, `:253-262`, `:263-265`, `:113-114`, `:121` |
| 3 | The bell is a dead glyph: not a button, no menu, shown even with zero unread. | `TopAppBar.tsx:246-249`, `:32-42` |
| 4 | The bar does not fit at narrow widths and carries special rules to survive: the right block shrinks and the search drops to 180 px. | `TopAppBar.tsx:238-241`, `GlobalSearch.tsx:146-148` |
| 5 | The rail has no footer and scrolls as one piece: below the last entry it is empty, and on a short window the logo scrolls away. | `NavigationRail.tsx:197-198`, `:230-242` |
| 6 | The `Standard / Estate` switch holds a permanent bar slot for a view that is being retired. | `TopAppBar.tsx:173`, `shell/ViewModeControl.tsx:72-119` |
| 7 | The wall display has a permanent bar slot and uses the `external` glyph, the same one search uses for "go to screen". | `TopAppBar.tsx:180-184`, `GlobalSearch.tsx:202` |
| 8 | The `aiview · names masked` chip floats mid-bar between health and the display controls, so it shifts whenever the health badge changes width. | `TopAppBar.tsx:243-245` |
| 9 | Search's screen shortcuts are a hand-kept list of six screens; the menu model has nine entries and many more pages. Follow-up, not this lane. | `GlobalSearch.tsx:20-23`, `shell/navModel.ts:50-95` |

Two corrections to the brief:

- **Job status indicator:** `JobStatusIndicator` is not in the top bar. `TopAppBar.tsx` never imports it; it is a per-device glyph. Nothing to move.
- **Render harness:** `tests/test_html_render_harness.py` and `tests/fixtures/uitest/` do not exist in this worktree, although `AGENTS.md` ("Project-state update rule") requires that harness to be green for a UI build. I report the contradiction and do not reconcile it. The gates that do exist for this lane are vitest, Playwright and the privacy gate.

## 2. Proposed design

**Principle:** the rail is the only chrome. It has three fixed zones: header, scrolling menu, footer. The page owns everything to its right from the top edge.

### Where each top-bar function moves

| Function today | New home | Clicks (before → after) |
|---|---|---|
| Global search (also filters the Devices list) | Rail, directly under the logo, full rail width. Folded and narrow: a `Search` icon that opens the same field as a flyout to the right. | 1 → 1 |
| Platform health indicator | Rail footer, left. Same component, states, 60 s read and link rule. | 0 → 0 |
| `aiview · names masked` chip | Rail footer, its own row, only when masked. Folded: a short `masked` pill with the full text as tooltip and accessible name. | 0 → 0 |
| Notification count | Rail footer, right of health. The bell is drawn only when unread > 0. | 0 → 0 |
| Account (name, role, time zone, build) | Rail footer account row: initials, name, role word. The whole row opens the account menu. | 1 → 1 |
| Sign out | Account menu only. The duplicate bar button goes. | 1 → 2 |
| Light / dark | Account menu item, same labels `Switch to dark mode` / `Switch to light mode` (Q2). | 1 → 2 |
| Wall display | Account menu item `Open the wall display` (Q2). | 1 → 2 |
| `Standard / Estate` switch | Removed from the standard shell (retired view). | n/a |
| Wall bar (wordmark, mask chip, clock, exit) | Stays, as its own slim `WallBar`: the wall has no rail. | 0 → 0 |

### Layouts

| Layout | Rail | Header | Footer |
|---|---|---|---|
| Expanded (≥ 1100 px, not folded) | 248 px, 1 px right hairline `m3.outlineVar` | 56 px: wordmark 22 px + `Collapse menu`. Then the search field: 36 px high, 8 px side margin, 8 px below. | Pinned, top hairline: mask row (28 px, when masked), status row (32 px), account row (48 px). |
| Folded (≥ 1100 px) | 56 px | 56 px: X mark 28 px. Then `Expand menu` and the `Search` icon. | Pinned icon stack, 40 × 32 targets: mask pill, health, bell (when unread), initials. |
| Narrow (< 1100 px) | 56 px strip, same as folded | X mark, `Open navigation`, `Search` icon. The drawer is unchanged: wordmark, close, menu list. | Same icon stack on the strip. The drawer has no footer. |
| Wall (`?wall=1`) | none | `WallBar`, 44 px (was 56): wordmark 20 px, mask chip, as-of clock, `Exit wall display`. | none |

- **Scrolling:** only the menu list scrolls (`overflow-y: auto`). The header and footer never move, and the rail frame itself stops clipping so the search results can open over the content.
- **Search results:** the panel keeps its 560 px width and opens to the right from the field's left edge, over the page.
- **Folded health:** OK is a small dot; degraded is the `warning` glyph on `m3.warningContainer`; down is `x-circle` on `m3.errorContainer`. The accessible name and tooltip keep the word and the reason, so state is never colour alone. A refused read still draws nothing, never a green dot.
- **One footer per layout:** the footer is rendered once, so there is exactly one `[data-platform-health]` in the page and one status poll.
- **Page:** `ScreenRoot` top padding goes from 8 to 16 px. The title's centre lands at 30 px, level with the logo's centre at 28 px. Net gain: 56 px on every screen, 12 px on the wall.
- **Light and dark:** same structure. Rail and page both stay on `m3.surface`; the hairlines carry the separation, so there is no new fill to tune per mode.

### Tokens and sizes

No new colour token. Existing: `m3.surface`, `m3.sc` (hover), `m3.scLowest` (search field, menus), `m3.outlineVar` (hairlines), `m3.secondaryContainer` / `m3.onSecondaryContainer` (current page), `m3.primaryContainer` / `m3.onPrimaryContainer` (initials), `m3.onSurface` / `m3.onSurfaceVar`, the `mem`, warning and error containers, `m3.e2` (menus). Type: `TYPE.body` for the name, `TYPE.label` for the role word and chips. Spacing from `SPACE`; radii from `RADIUS`.

New layout constants in `NavigationRail.tsx` (not theme tokens): `RAIL_HEADER_PX = 56` (replaces `BRAND_BAND_PX = 64`) and `RAIL_FOOTER_ROW_PX = 32`. `WALL_BAR_PX = 44` lives in `WallBar.tsx`.

Vertical budget, expanded, worst case (Operations open with 7 children, masked): 56 + 44 + 342 + 238 + 17 + 108 = 805 px. On a 768 px window the menu list scrolls about 40 px; logo and footer stay.

## 3. Implementation plan (one lane, about 1 hour)

### Source

| File | Change |
|---|---|
| `shell/NavigationRail.tsx` | Wrap in `<Box component="aside" data-shell-rail>`, which takes the sticky frame and width with `overflow: visible`. Children: header (brand slot + fold button, 56 px), search slot, `<nav aria-label="Primary" data-nav-layout=…>` holding only the entries (`flex: 1; min-height: 0; overflow-y: auto`), then `<RailFooter compact={iconsOnly} />`. Icons-only: add a `Search` icon button that opens a MUI `Popover` (anchored right, paper `overflow: visible`, 320 px) holding `<GlobalSearch autoFocus />`, with a dot when the shared term is non-empty. Drawer unchanged. |
| `shell/RailFooter.tsx` (new) | Move verbatim from `TopAppBar.tsx`: `NotificationBadge`, `BuildBadge`, `relativeTimeFromNow`, `AccountMenu`, `MaskChip`, the role ordering. The menu opens upward and gains the theme and wall items (the `DisplayControls` logic minus `ViewModeControl`). Session-only parts render only with a session, as today; without a session it shows the mask chip and a bare theme button. |
| `shell/WallBar.tsx` (new) | The wall branch of `TopAppBar` (`:194-211`) plus `AsOfClock`, at 44 px. |
| `shell/PlatformHealthIndicator.tsx` | `PlatformHealthBadge` gains `compact?: boolean` (glyph only). `aria-label`, `data-platform-health` and all rules untouched. |
| `shell/GlobalSearch.tsx` | Props `autoFocus?` and width `100%` by default (replaces the `{xs:180, md:220, lg:320}` rule at `:148`). Shorter placeholders: `Search…` / `Filter list or search…`. The `aria-label` stays. |
| `App.tsx` | Drop the `TopAppBar` import (`:6`); replace `:289` with `{wall ? <WallBar /> : null}`. Nothing else. |
| `shell/ScreenLayout.tsx:97` | `pt: 1` → `pt: 2`. |
| `shell/TopAppBar.tsx` | Deleted. |
| `shell/ViewModeControl.tsx`, `estate/**`, `displayMode.tsx` | Not touched; they belong to G1693. |

Added: `RailFooter`, `WallBar`. Removed: `TopAppBar`, `DisplayControls`. The M3 use of `ViewModeControl` goes.

### Tests

| File | Change |
|---|---|
| `tests/AccountMenu.test.tsx` | Mount `RailFooter` instead of `TopAppBar`. The "no logo, search and account only" case (`:35-42`) becomes "the footer holds no logo"; move the search-textbox assertion to `NavigationRail.test.tsx`. Add: the menu holds `Switch to dark mode` and `Open the wall display`. |
| `tests/AuthGate.test.tsx:248-267` | Mount `RailFooter`; open `Account menu` before clicking `Sign out` (`:256`). The mask chip assertions are unchanged. |
| `tests/PlatformHealthIndicator.test.tsx:189-244` | "in the top app bar" → "in the rail footer"; mount `RailFooter`. Add one compact case per state. |
| `tests/NavigationRail.test.tsx` | Brand cases (`:422-447`): scope from `nav()` to `[data-shell-rail]`. Link-list cases (`:66`, `:312`) stay green because the footer is outside `<nav>`. This file mounts with a session (`:17`), so the footer now fetches: stub `fetch` as `AccountMenu.test.tsx:11` does. Add: search textbox in expanded, `Search` button when folded and narrow, exactly one `[data-platform-health]` with the drawer open. |
| `tests/App.test.tsx:62-72` | Wall case still true (wordmark once, in `WallBar`). Add: no element at the old bar position in standard mode. |
| `tests/GlobalSearch.test.tsx`, `DesignPassStates.test.tsx:148`, `InventoryScreen.test.tsx:775-781` | Query by `aria-label`, which is kept. Check for placeholder assertions before renaming; I did not read these files in full. |
| `tests/EstateAlternativeView.test.tsx` | Not touched; it tests `EstateShell`. |
| `tools/tests/test_ci_regression_scope.py:58,63` | Uses the `TopAppBar.tsx` path as a sample string. It still passes; change it to `NavigationRail.tsx` so it names a real file. |

### End-to-end

- No Playwright spec selects the bar, search, account or theme controls. The only shell selector is `[data-platform-health]` (`e2e/fixtures.ts:66-94`, `e2e/safety.ts:82,123`); it is kept and stays unique. Only the comments saying "top-bar" change.
- Before ship: an aiview visual check at 1000, 1100, 1280, 1440 and 1920 px, light and dark, plus `?wall=1`, with the search panel open on Devices.

### Must not change

- Routes, redirects, `navModel.ts`, menu contents, order and names.
- Plane and lock visibility; no role token is read for a visibility decision (the role ordering moves verbatim, display only).
- aiview masking and the mask chip's text and trigger.
- Health rules, read interval and link rule.
- Preference keys `nx.rail.collapsed` and `nx.mode`.
- Accessible names: `Primary`, `Primary navigation drawer`, `Open navigation`, `Collapse menu`, `Expand menu`, `Account menu`, `Search devices, settings and evidence`.
- One logo per layout.

### Lanes

Ship two lanes, shell first.

1. **Shell (today).** Small and presentation only. Its single overlap with Estate is dropping one `ViewModeControl` use.
2. **G1693 (Estate removal), rebased on it.** A mass deletion across `estate/**`, `App.tsx:42-43,255-278`, `displayMode.tsx` and a large test file. Mixing it in would break the one-hour budget and make a visual rollback drag a deletion with it.

Between the two ships, a viewer whose stored view is Estate still lands in the Estate shell, which has its own switch back. Standard viewers lose the entry to Estate, which is the intended direction.

## 4. PO decisions

**Q1. Where does search live?**
- **A (recommended): in the rail, under the logo.** Pro: one chrome surface, full 56 px gain. Con: the field is 232 px wide (320 today) and an icon when folded.
- B: a slim row above each page title. Pro: wide field, always visible. Con: gives back about 44 px and is a second band again.

**Q2. Where do light/dark and the wall display go?**
- **A (recommended): inside the account menu.** Pro: a calm footer of health, bell and account. Con: two clicks instead of one.
- B: two icon buttons in the rail footer. Pro: one click. Con: five icons stacked when folded, for functions used rarely.

**Q3. Approve the two amendments and the lane order?**
- **A (recommended): approve both lines; shell lane today, G1693 after.** Pro: live today, clean rollback. Con: Estate is unreachable from Standard for a few hours before it is deleted.
- B: one combined lane. Pro: one ship. Con: larger, slower, and rollback is mixed.
- C: G1693 first, then the shell. Pro: the shell lane touches nothing Estate. Con: the shell does not ship today.

The two conflicts with frozen documents, and the smallest amendment for each:

- `BRAND_AREA_REDESIGN_2026_11_13.md` items 1 and 4 fix a 64 px header aligned to the search field and a top bar of "search and account controls only". Proposed line: "Amendment 2026-12-05: the top app bar is removed. The sidebar header is 56 px; search sits under the logo in the sidebar and account controls in the sidebar footer. One logo per layout is unchanged; the wall display keeps its own 44 px bar with the wordmark."
- `NAVIGATION_REDESIGN_2026_11_12.md`, amendment F1'', places the health indicator "in the top app bar". Proposed line: "Amendment 2026-12-05: the indicator sits in the sidebar footer. Its states, read, refresh and link rule are unchanged."

Menu groups, order and names are untouched.

## 5. Mockup

Synthetic AIView data only. Icons are approximations of the `Icon.tsx` set. The Before and After frames are drawn at 1180 px and scaled to fit.

```html
<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<title>Overwatch shell redesign mockup 2026-12-05</title>
<style>
:root,[data-theme=light]{--surface:#f5f6f8;--lowest:#fff;--sc:#f1f3f6;--high:#e3e7ec;--on:#171b22;--onv:#5f6978;--outline:#9aa3b0;--outv:#e3e7ec;--primary:#3457d5;--pc:#eaeefb;--onpc:#1e2f7a;--ok:#0ca30c;--okc:#e4f5e4;--onokc:#0b5d0b;--warnc:#fdf1d6;--onwarnc:#8a5a00;--memc:#fbf4dc;--onmemc:#7a5c12;--ink:#0c1a2b;--teal:#0a7f96;--blue:#1f5fe0;--e2:0 4px 14px rgba(15,23,42,.08)}
[data-theme=dark],.force-dark{--surface:#0f1216;--lowest:#161a20;--sc:#1c2129;--high:#272e38;--on:#eef1f5;--onv:#a5adba;--outline:#5b6473;--outv:#272e38;--primary:#7b9cff;--pc:#1f2a4d;--onpc:#dfe5f5;--ok:#2fc12f;--okc:#173a17;--onokc:#a6e6a6;--warnc:#3a2f12;--onwarnc:#ffd98a;--memc:#33291a;--onmemc:#e3c46f;--ink:#eaf1f8;--teal:#56c7dc;--blue:#6f9bff;--e2:0 4px 14px rgba(0,0,0,.4)}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--sc);color:var(--on);font-size:14px}
.top{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:14px 20px}
.top h1{font-size:18px;margin:0 auto 0 0;font-weight:600}
.seg{display:inline-flex;border:1px solid var(--outline);border-radius:8px;overflow:hidden}
.seg button,.btn{font:inherit;font-size:13px;padding:6px 12px;border:0;background:var(--lowest);color:var(--on);cursor:pointer}
.seg button+button{border-left:1px solid var(--outline)}
.seg button[aria-pressed=true]{background:var(--pc);color:var(--onpc);font-weight:600}
.btn{border:1px solid var(--outline);border-radius:8px}
label.chk{font-size:13px;display:inline-flex;gap:6px;align-items:center}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:0 20px 8px}
.cols h2{font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--onv);margin:0 0 8px}
.stage{position:relative;overflow:hidden;border:1px solid var(--outline);border-radius:10px;background:var(--surface)}
.app{width:1180px;height:660px;transform-origin:0 0;display:flex;background:var(--surface);color:var(--on);position:relative}
.rail{flex:none;display:flex;flex-direction:column;background:var(--surface);height:100%;position:relative}
.rail.x{width:248px;padding:0 8px}.rail.f{width:56px;align-items:center}
.after .rail{border-right:1px solid var(--outv)}
.brand{flex:none;display:flex;align-items:center;padding-left:12px;padding-right:4px}
.rail.f .brand{padding:0;justify-content:center}
.fold{margin-left:auto;width:32px;height:32px;border:1px solid var(--outv);border-radius:8px;display:grid;place-items:center;color:var(--onv);flex:none}
.rail.f .fold{margin:0 0 6px}
.search{display:flex;align-items:center;gap:8px;height:36px;padding:0 12px;border:1px solid var(--outv);border-radius:8px;background:var(--lowest);color:var(--onv);font-size:13px}
.rail .search{margin:0 0 8px}
.list{flex:1;min-height:0;overflow:hidden;display:flex;flex-direction:column;gap:2px}
.rail.f .list{align-items:center;gap:6px}
.row{display:flex;align-items:center;gap:10px;height:36px;padding:0 10px 0 12px;border-radius:18px;font-weight:500;color:var(--onv);white-space:nowrap}
.row.on{background:var(--pc);color:var(--onpc)}.row .chev{margin-left:auto;display:inline-flex}
.icn{width:40px;height:32px;border-radius:16px;display:grid;place-items:center;color:var(--onv);flex:none;position:relative}
.icn.on{background:var(--pc);color:var(--onpc)}
.hr{height:1px;background:var(--outv);margin:8px 12px;flex:none}.rail.f .hr{width:32px;margin:2px 0}
.foot{flex:none;border-top:1px solid var(--outv);padding:8px 4px 10px;display:flex;flex-direction:column;gap:4px}
.rail.f .foot{align-items:center;padding:8px 0 10px;width:100%}
.frow{display:flex;align-items:center;gap:8px;height:32px;padding:0 8px}
.health{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:500;color:var(--onv)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);opacity:.85}
.chip{display:inline-flex;align-items:center;height:22px;padding:0 8px;border-radius:8px;font-size:12px;font-weight:500;white-space:nowrap}
.mem{background:var(--memc);color:var(--onmemc)}.warn{background:var(--warnc);color:var(--onwarnc)}.okc{background:var(--okc);color:var(--onokc)}.neu{background:var(--high);color:var(--on)}
.unk{background:repeating-linear-gradient(135deg,transparent 0 5px,var(--outline) 5px 6px),var(--high);color:var(--on);border:1px solid var(--outline)}
.bell{display:inline-flex;align-items:center;gap:4px;color:var(--onv)}
.acct{display:flex;align-items:center;gap:10px;height:48px;padding:0 8px;border-radius:10px}
.acct:hover{background:var(--sc)}
.av{width:32px;height:32px;border-radius:50%;background:var(--pc);color:var(--onpc);display:grid;place-items:center;font-weight:600;font-size:13px;flex:none}
.who{line-height:1.25;min-width:0}.who b{display:block;font-weight:500}.who span{font-size:12px;color:var(--onv)}
.menu{position:absolute;bottom:64px;width:264px;background:var(--lowest);border:1px solid var(--outv);border-radius:10px;box-shadow:var(--e2);padding:10px 0;z-index:5;display:none}
.rail.x .menu{left:8px}.rail.f .menu{left:60px;bottom:12px}
.show-menu .menu{display:block}
.menu .hd{padding:2px 16px 8px;display:flex;flex-direction:column;gap:5px}.menu .hd small{color:var(--onv);font-size:12px}
.mi{display:flex;align-items:center;gap:10px;padding:8px 16px;font-size:14px}.mi:hover{background:var(--sc)}
.menu hr{border:0;border-top:1px solid var(--outv);margin:6px 0}
.main{flex:1;min-width:0;display:flex;flex-direction:column;position:relative}
.bar{height:64px;flex:none;display:flex;align-items:center;gap:14px;padding:0 16px 0 24px;color:var(--onv)}
.bar .search{width:320px}.bar .r{margin-left:auto;display:flex;align-items:center;gap:14px;white-space:nowrap}
.view{display:inline-flex;align-items:center;gap:6px;font-size:12px}.view i{font-style:normal;display:inline-flex;border:1px solid var(--outv);border-radius:7px;overflow:hidden;background:var(--lowest)}
.view i span{padding:6px 9px}.view i span:first-child{background:var(--pc);color:var(--onpc);font-weight:600}
.txt{color:var(--primary);font-weight:500}
.page{flex:1;min-height:0;padding:8px 32px 0;display:flex;flex-direction:column;gap:20px;overflow:hidden}
.after .page{padding-top:16px}
.ph{display:flex;justify-content:space-between;align-items:flex-end;gap:24px}
.ph h3{margin:0 0 6px;font-size:22px;line-height:28px;font-weight:600}.ph p{margin:0;color:var(--onv)}
.acts{display:flex;gap:10px}.b{height:36px;padding:0 16px;border-radius:20px;border:1px solid var(--outline);display:inline-flex;align-items:center;font-weight:500;font-size:13px}
.b.p{background:var(--primary);border-color:var(--primary);color:#fff}[data-theme=dark] .b.p,.force-dark .b.p{color:#0f1216}
table{width:100%;border-collapse:collapse;background:var(--lowest);border:1px solid var(--outv);border-radius:10px}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--onv);text-align:left;font-weight:600}
th,td{height:32px;padding:0 14px;border-bottom:1px solid var(--outv);white-space:nowrap}
td.m{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.tag{position:absolute;right:12px;font-size:12px;font-weight:600;padding:3px 8px;border-radius:6px;background:var(--on);color:var(--surface);z-index:4}
.line{position:absolute;left:0;right:0;border-top:1px dashed var(--outline);z-index:3}
.wallbar{height:44px;flex:none;display:flex;align-items:center;gap:16px;padding:0 24px}
.wallbar .r{margin-left:auto;display:flex;gap:16px;align-items:center;font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
.kpi{background:var(--lowest);border:1px solid var(--outv);border-radius:10px;padding:16px}
.kpi small{font-size:12px;text-transform:uppercase;letter-spacing:.04em;font-weight:600;color:var(--onv)}
.kpi div{font-size:28px;line-height:32px;font-weight:600;margin:8px 0 6px}.kpi p{margin:0;color:var(--onv);font-size:13px}
.note{padding:4px 20px 20px;color:var(--onv);font-size:13px;line-height:1.5}
.note table{margin-top:8px;font-size:13px;color:var(--on)}.note td,.note th{height:28px}
svg.i{fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
</style>
</head>
<body>
<svg width="0" height="0" style="position:absolute"><defs>
<symbol id="grid" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></symbol>
<symbol id="devices" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16v4"/></symbol>
<symbol id="policy" viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/></symbol>
<symbol id="compliance" viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/></symbol>
<symbol id="backup" viewBox="0 0 24 24"><ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6"/></symbol>
<symbol id="operations" viewBox="0 0 24 24"><path d="M3 12h4l3-7 4 14 3-7h4"/></symbol>
<symbol id="report" viewBox="0 0 24 24"><path d="M6 3h9l4 4v14H6zM9 12h7M9 16h7"/></symbol>
<symbol id="tools" viewBox="0 0 24 24"><path d="M4 20l9-9M14 4a4 4 0 1 0 6 6l-3 1-3-3z"/></symbol>
<symbol id="admin" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1"/></symbol>
<symbol id="search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/></symbol>
<symbol id="bell" viewBox="0 0 24 24"><path d="M6 16v-5a6 6 0 0 1 12 0v5l2 2H4zM10 21h4"/></symbol>
<symbol id="cl" viewBox="0 0 24 24"><path d="M14 6l-6 6 6 6"/></symbol>
<symbol id="cr" viewBox="0 0 24 24"><path d="M10 6l6 6-6 6"/></symbol>
<symbol id="moon" viewBox="0 0 24 24"><path d="M20 14A8 8 0 1 1 10 4a6 6 0 0 0 10 10z"/></symbol>
<symbol id="menu" viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h16"/></symbol>
<symbol id="ext" viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/></symbol>
<symbol id="more" viewBox="0 0 24 24"><path d="M8 10l4-4 4 4M8 14l4 4 4-4"/></symbol>
</defs></svg>

<div class="top">
  <h1>Overwatch shell redesign: before and after</h1>
  <span class="seg" id="theme"><button aria-pressed="true" data-v="light">Light</button><button aria-pressed="false" data-v="dark">Dark</button></span>
  <span class="seg" id="layout"><button aria-pressed="true" data-v="x">Expanded</button><button aria-pressed="false" data-v="f">Folded</button><button aria-pressed="false" data-v="n">Narrow</button><button aria-pressed="false" data-v="w">Wall</button></span>
  <label class="chk"><input type="checkbox" id="menuOpen"> Account menu open</label>
</div>
<div class="cols">
  <div><h2>Before (today)</h2><div class="stage"><div class="app before" id="before"></div></div></div>
  <div><h2 id="afterTitle">After</h2><div class="stage"><div class="app after" id="after"></div></div></div>
</div>
<div class="note">
  Synthetic AIView data only. Both frames are drawn at 1180 px and scaled to fit; the layout buttons change the After frame only.
  <table>
    <tr><th>Top-bar function</th><th>New home</th></tr>
    <tr><td>Global search</td><td>Rail, under the logo; an icon with a flyout when folded or narrow</td></tr>
    <tr><td>Platform health, mask chip, notification count</td><td>Rail footer</td></tr>
    <tr><td>Account, time zone, build, Sign out</td><td>Rail footer account row and its menu</td></tr>
    <tr><td>Light / dark, wall display</td><td>Account menu</td></tr>
    <tr><td>Standard / Estate switch</td><td>Removed (view retired)</td></tr>
  </table>
</div>

<script>
const NAV=[["grid","Overview"],["devices","Devices",1],["policy","Policy and changes",0,1],["compliance","Compliance and security",0,1],["backup","Backups"],["operations","Operations",0,1],["report","Reports"],["tools","Tools",0,1],["admin","Administration",0,1]];
const ROWS=[["FW-TANGO-04","192.0.2.14","CLS-ROMEO-01","okc","Live"],["FW-JULIET-06","192.0.2.21","CLS-ROMEO-01","okc","Live"],["FW-BRAVO-02","192.0.2.33","Standalone","warn","Last collection failed"],["FW-KILO-09","192.0.2.47","CLS-SIERRA-03","unk","UNKNOWN"],["FW-ECHO-11","192.0.2.52","CLS-SIERRA-03","okc","Live"],["FW-LIMA-05","192.0.2.60","Standalone","okc","Live"],["FW-OSCAR-07","192.0.2.68","CLS-VICTOR-02","neu","Not read yet"],["FW-PAPA-12","192.0.2.71","CLS-VICTOR-02","okc","Live"],["FW-DELTA-01","192.0.2.84","Standalone","okc","Live"],["FW-HOTEL-08","192.0.2.90","CLS-ALPHA-04","warn","Stale"],["FW-INDIA-03","192.0.2.97","CLS-ALPHA-04","okc","Live"],["FW-MIKE-10","192.0.2.103","Standalone","okc","Live"],["FW-NOVEMBER-13","192.0.2.110","Standalone","okc","Live"],["FW-QUEBEC-14","192.0.2.118","Standalone","unk","Not evidenced"],["FW-UNIFORM-15","192.0.2.125","Standalone","okc","Live"]];
const ic=(n,s=20)=>`<svg class="i" width="${s}" height="${s}"><use href="#${n}"/></svg>`;
const x=`<g stroke-width="5.2" stroke-linecap="round" fill="none"><path d="M5 7L27 33" stroke="var(--teal)"/><path d="M27 7L5 33" stroke="var(--blue)"/></g><g fill="var(--ink)"><circle cx="5" cy="7" r="3.6"/><circle cx="27" cy="7" r="3.6"/><circle cx="5" cy="33" r="3.6"/><circle cx="27" cy="33" r="3.6"/></g><circle cx="16" cy="20" r="4.8" fill="var(--surface)" stroke="var(--ink)" stroke-width="2.4"/>`;
const wordmark=h=>`<svg role="img" aria-label="Overwatch" viewBox="-2 -2 200 44" height="${h}" width="${h*200/44}">${x}<text x="38" y="31" font-family="system-ui,sans-serif" font-size="30" font-weight="700" letter-spacing="-.5" fill="var(--ink)">Overwatch</text></svg>`;
const mark=s=>`<svg role="img" aria-label="Overwatch" viewBox="-2 -2 36 44" height="${s}" width="${s*36/44}">${x}</svg>`;
const rows=()=>NAV.map(([i,l,on,g])=>(i==="admin"?'<div class="hr"></div>':"")+`<div class="row${on?" on":""}">${ic(i)}<span>${l}</span>${g?`<span class="chev">${ic("cr",16)}</span>`:""}</div>`).join("");
const icons=()=>NAV.map(([i,l,on])=>(i==="admin"?'<div class="hr"></div>':"")+`<div class="icn${on?" on":""}" title="${l}">${ic(i)}</div>`).join("");
const searchBox=t=>`<div class="search">${ic("search",18)}<span>${t}</span></div>`;
const table=()=>`<table><tr><th>Device</th><th>Management address</th><th>Cluster</th><th>State</th></tr>${ROWS.map(r=>`<tr><td class="m">${r[0]}</td><td class="m">${r[1]}</td><td class="m">${r[2]}</td><td><span class="chip ${r[3]}">${r[4]}</span></td></tr>`).join("")}</table>`;
const page=()=>`<div class="page"><div class="ph"><div><h3>Devices</h3><p>Every device Overwatch reads, with its state at the last collection.</p></div><div class="acts"><span class="b">Export</span><span class="b p">Add device</span></div></div>${table()}</div>`;
const menu=()=>`<div class="menu"><div class="hd"><b>aiview</b><span>aiview · read-only</span><small>Times in GMT+3</small><span><span class="chip neu">Build a9d1ccc · deployed 2h ago</span></span></div><hr><div class="mi">${ic("moon",18)}Switch to dark mode</div><div class="mi">${ic("ext",18)}Open the wall display</div><hr><div class="mi txt">Sign out</div></div>`;

function before(){return `<div class="rail x"><div class="brand" style="height:64px">${wordmark(22)}<span class="fold">${ic("cl",18)}</span></div><div class="list">${rows()}</div></div>
<div class="main"><div class="bar">${searchBox("Search devices, IPs, routes, policy…")}<div class="r"><span class="health"><span class="dot"></span>Overwatch</span><span class="chip mem">aiview · names masked</span><span class="view">View:<i><span>Standard</span><span>Estate</span></i></span>${ic("moon",18)}${ic("ext",18)}<span class="bell">${ic("bell")}<span class="chip warn">2</span></span><span class="av" style="width:34px;height:34px">AI</span><span class="who" style="text-align:right"><b style="color:var(--on)">aiview</b><span>aiview · read-only</span></span><span class="txt">Sign out</span></div></div>
<div class="line" style="top:72px"></div><span class="tag" style="top:76px">title starts at 72 px</span>${page()}</div>`}

function after(l){
  if(l==="w")return `<div class="main"><div class="wallbar">${wordmark(20)}<div class="r"><span class="chip mem">aiview · names masked</span><span style="font-family:ui-monospace,monospace">as of 2026-12-05 14:32 GMT+3</span><span style="color:var(--onv);text-decoration:underline">Exit wall display</span></div></div>
  <div class="page" style="padding-top:8px"><div class="ph"><div><h3>Overview</h3><p>The estate at the last collection. Refreshed every 60 s.</p></div></div><div class="kpis"><div class="kpi"><small>Devices</small><div>42</div><p>in the registry</p></div><div class="kpi"><small>Clusters</small><div>11</div><p>with both members read</p></div><div class="kpi"><small>Backups older than 24 h</small><div>3</div><p>of 42 devices</p></div><div class="kpi"><small>Compliance coverage</small><div><span class="chip unk" style="font-size:14px;height:28px">UNKNOWN</span></div><p>Not evaluated yet</p></div></div>${table()}</div></div>`;
  const foldedFoot=`<div class="foot"><span class="chip mem" style="font-size:10px;padding:0 5px" title="aiview · names masked">masked</span><div class="icn" title="Overwatch status: OK"><span class="dot"></span></div><div class="icn" title="2 unread notifications">${ic("bell")}<span class="chip warn" style="position:absolute;top:-2px;right:0;height:16px;padding:0 4px;font-size:10px">2</span></div><span class="av" title="Account menu">AI</span></div>`;
  const rail=l==="x"
   ?`<div class="rail x"><div class="brand" style="height:56px">${wordmark(22)}<span class="fold">${ic("cl",18)}</span></div>${searchBox("Search…")}<div class="list">${rows()}</div><div class="foot"><div class="frow" style="height:28px"><span class="chip mem">aiview · names masked</span></div><div class="frow"><span class="health"><span class="dot"></span>Overwatch</span><span class="bell" style="margin-left:auto">${ic("bell",18)}<span class="chip warn">2</span></span></div><div class="acct"><span class="av">AI</span><span class="who"><b>aiview</b><span>aiview · read-only</span></span><span style="margin-left:auto;color:var(--onv);display:inline-flex">${ic("more",16)}</span></div></div>${menu()}</div>`
   :`<div class="rail f"><div class="brand" style="height:56px">${mark(28)}</div>${l==="n"?`<span class="fold" style="width:40px;height:40px;border-radius:10px;color:var(--primary)" title="Open navigation">${ic("menu")}</span>`:`<span class="fold" title="Expand menu">${ic("cr",18)}</span>`}<div class="icn" title="Search" style="margin-bottom:6px">${ic("search")}</div><div class="list">${icons()}</div>${foldedFoot}${menu()}</div>`;
  return `${rail}<div class="main"><div class="line" style="top:16px"></div><span class="tag" style="top:20px">title starts at 16 px · 56 px gained</span>${page()}</div>`;
}

let layout="x";
const A=document.getElementById("after"),B=document.getElementById("before");
function draw(){
  B.innerHTML=before();A.innerHTML=after(layout);
  A.classList.toggle("force-dark",layout==="w");
  A.classList.toggle("show-menu",document.getElementById("menuOpen").checked&&layout!=="w");
  document.getElementById("afterTitle").textContent="After: "+({x:"expanded rail, 248 px",f:"folded rail, 56 px",n:"narrow, below 1100 px (drawer closed)",w:"wall display, always dark, no rail"})[layout];
  fit();
}
function fit(){document.querySelectorAll(".stage").forEach(s=>{const k=s.clientWidth/1180;s.firstElementChild.style.transform="scale("+k+")";s.style.height=660*k+"px"})}
function seg(id,fn){document.getElementById(id).addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;[...b.parentNode.children].forEach(c=>c.setAttribute("aria-pressed",c===b));fn(b.dataset.v)})}
seg("theme",v=>{document.documentElement.dataset.theme=v});
seg("layout",v=>{layout=v;draw()});
document.getElementById("menuOpen").addEventListener("change",draw);
addEventListener("resize",fit);draw();
</script>
</body>
</html>
```
