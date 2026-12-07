**Status: DRAFT — council round record, not a decision.**

# Product suite architecture — decision council round (2026-12-07)

Brief under review: `docs/design/PRODUCT_SUITE_ARCHITECTURE_BRIEF_2026_12_07.md` (A: one product, consolidated nav;
B: 3–4 modules; C: 6–7 modules). Trigger: GOV_PO_ROLE_MIGRATION.md §7 (b) — write and entitlement boundaries.

**Disclosure.** Five seats ran as fresh, read-only `nexus-council-seat` contexts of one model family (Claude), launched
in one message, no seat saw another's output or this session's conversation. Security Reviewer on Opus 5.5; UI/UX
Product Designer, Technical Product Owner, DevSecOps/Platform, Network/Security Manager on Sonnet. No cross-model
independence is claimed; the external opinions are the separate Fable and Neon files. Seat transcripts: session task
outputs (hook log).

## Supported consensus (all five seats)

1. **Reject C** (6–7 fine modules): with Overview, Reports, Tools and Administration it yields ~10 top-level entries,
   more than today's 9, and splits the one real cross-persona journey (rule cleanup → change → install → backup check)
   across 3–4 modules.
2. **Reject separate apps, separate origins and runtime micro-frontends / module federation.** One k3s node, one
   `ui2-service` serving the bundle (`ui2/MODULE_MAP.yaml` l.19); separate origins break the single session/CSRF scheme
   (`RouteActionGate.java` l.86-91); remote bundles widen script surface with no CSP set (`NexusSecurityHeadersFilter.java`).
3. **Preferred shape: 3–4 modules as presentation + entitlement groupings inside one SPA, one origin, one login,
   one API facade** (`ui2-service` owns auth, RBAC, masking, audit). Product modules are a many-to-many projection over
   runtime units, never a mirror of the eleven units.
4. **Overview (cross-module attention), Reports, Tools and Administration stay shell-level**, not inside one module.
5. **Cross-module journeys use context-carrying deep links** (Policy → Change → Backups), not merged modules.
   Backup × Policy overlap is real but occasional (pre-install backup freshness, rollback).
6. **Engineering surfaces leave the customer nav** regardless of packaging (Delivery plan, CI scans, e2e-driven
   "degraded").
7. **Sequence: visual design language v2 choice before the IA freeze;** module-independence steps 1–4b proceed unaffected.

## Module sets proposed (seats agree on count 3–4, differ on grouping)

| Seat | Modules |
|---|---|
| UI/UX | Policy (incl. install, routes) · Fleet (devices, lifecycle, compliance, health) · Operations (backups, HA, jobs, scripts, diagnostics) |
| Tech PO | Estate (SEE/VERIFY) · Policy (TRACE) · Resilience (RECOVER) · Operations (OPERATE) |
| Net/Sec Manager | Fleet · Policy · Operate & recover (writes marked) · Assure & administer |
| DevSecOps | Inventory & Compliance · Policy · Operations & Recovery · Tools |
| Security | Any 3–4, provided exactly one module holds every class 3/4 surface, 1:1 with `ui2-change` |

## Material dissent left open (not resolved by majority)

| id | seat | claim | resolves it |
|---|---|---|---|
| S1 | Security | A role × module matrix must not become a third authority beside ActionRegistry and the hard-coded plane list (`SessionStatusController.java` l.201-229) | Derive module entitlement from action → route → `ModuleRoutes.moduleOf`, with a test |
| S3 | Security | Deep links are a confused-deputy path; gate reads `target_ref` from the query string | Frozen deep-link contract: opaque IDs only, target re-authorizes and reloads server-side; 403 test |
| S4 / D5 | Security, Net/Sec Mgr | Writes (Policy installation, Static routes, future rule disable/delete) must sit in one write-labelled area, not in a read-named module | One write module 1:1 with `ui2-change`; others stop at a proposed-change record |
| S5 | Security | Modules are not a security boundary today (17/17 connections on `ui2_app`; DB roles DRAFT; per-pod credential scoping UNKNOWN) | Step 6 done + D4 freeze; until then state it plainly |
| S8 | Security | A module team can add a response type that misses aiview masking | Architecture test over every `replay_viewer`-reachable response type |
| S9 | Security | Per-module audit would break the cross-module chain | One ledger, module tag + correlation ID carried by the hand-off record |
| D-2 | DevSecOps | A nav-only regroup does not deliver "change compliance → only compliance rebuilds" (one Vite build, one tsc, one vitest) | Frontend import fence; split `src/shell` into `ui-kit` + `app-shell`; per-module tsc/vitest/e2e scope |
| D-7 | DevSecOps | No versioned inter-module route / deep-link schema | One frozen route + deep-link schema with per-module contract tests |
| D7 | Tech PO | Nav was redesigned 2026-11-12; reopening needs new evidence (DR-3) | Tie the change to the 2026-12-07 review findings and persona evidence |
| D4 | Tech PO, UI/UX | Persona × module data is UNKNOWN (no persona source in the repo) | PO statement of real roles, or role-usage telemetry per screen |
| D6 | Net/Sec Mgr | No requester / approver / executor split exists in roles | PO decision on four-eyes roles for class 3/4 |
| D8 | Net/Sec Mgr | Administration mixes fleet setup with platform/access | Split into "Fleet setup" and "Platform and access" |
| D5 | UI/UX | A launcher page in front costs a click every session | Land in last-used module; cross-module attention strip in shell |

## Questions for the Product Owner (merged)

1. Is a module a **sales/licence unit**, a **navigation unit**, or a **deploy unit**? Will any customer enable one
   module without the others? (All seats; decides A+ vs a true suite.)
2. Which real roles exist at the customer, and does one person do Policy and Backups?
3. Disabled / unentitled module: **server refuses (403)** or only hidden? Lock vs hide in the nav?
4. Class 3/4 writes: **four-eyes** (author ≠ approver/executor)? Which role approves?
5. Accept in writing that, until DB-role step 6 and credential scoping land, modules separate users and delivery, not
   security?
6. Does aiview see every module (masked) or a subset?
7. Order: design language v2 choice → IA freeze → module shell; and strict same-origin CSP as a prerequisite?
8. Is the Tufin analogy about the entry experience or separately licensed products? Is Tufin the change system of
   record, or does Overwatch own change requests?
