# Overwatch module structure contract

## Status

DRAFT — revised after Neon review, pending PO freeze (2026-12-07). Amends `NAVIGATION_REDESIGN_2026_11_12.md` once frozen; grounded in PO decision records `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED 2026-12-07, decisions M1–M4) and `PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` (RATIFIED 2026-12-07, decisions UD-1–UD-6). Authorizes no device write, database migration, deployment manifest, or role change by itself until frozen by the Product Owner.

## Provenance and inputs (non-authoritative)

This draft synthesizes PO decision records `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (M1–M4 and carried council constraints) and `PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` (UD-1–UD-6) with read-only design inputs (`PRODUCT_SUITE_ARCHITECTURE_FABLE_2026_12_07.md`, `PRODUCT_SUITE_ARCHITECTURE_NEON_2026_12_07.md`, `PRODUCT_SUITE_ARCHITECTURE_COUNCIL_2026_12_07.md`, `UI_DESIGN_LANGUAGE_V2.md` [draft, not implementation authority]), the runtime unit topology in `MODULE_INDEPENDENCE_PHASE2_2026_12_07.md` (PO decisions D1–D7; draft, not implementation authority), and live code verified on 2026-12-07 (`ui2/frontend/src/shell/navModel.ts`, `ui2/frontend/src/shell/tabCoverage.ts`, `ui2/frontend/src/shell/legacyRoutes.ts`, `ui2/frontend/src/App.tsx`, `ui2/MODULE_MAP.yaml`, `ActionRegistry.java`, `RouteActionGate.java`, `RbacEvaluator.java`, `ModuleRoutes.java`, `*Routes.java`, `SessionStatusController.java`, `PrivacyMaskingResponseBodyAdvice.java`, `AuditLogQueryService.java`).

**Why `NAVIGATION_REDESIGN_2026_11_12.md` is amended (Council D7 / DR-3 evidence):** Since the 2026-11-12 navigation freeze (21–23 leaves), `navModel.ts` has grown to **30 leaves** across 9 top-level rail entries (**4 direct links + 5 accordion groups**, plus **21 Administration sections across 7 pages — 17 tabbed + 4 single-section** — and 7 Operations tabs). Only 9 of the 30 leaves carry a UI plane gate, so single-job roles still see 21–27 leaves (`backup_admin` sees 21 leaves, `compliance_admin` sees 22 leaves, `viewer` sees 24 leaves, `operator` sees 26 leaves). Simultaneously, `ui2/frontend/src/screens/` remains a flat directory coupled into one un-scoped build and test run. PO decisions M1–M4 (2026-12-07) establish module grouping for **administrative simplicity** and team/delivery independence inside one Overwatch.

---

## 1. Module structure, shell scope, and packaging law

### 1.1 Closed module and shell set (PO M1)

Overwatch is organized into **four active modules**, **one reserved write module**, and **one thin platform shell**. Across the entire stack — frontend TypeScript (`ProductModuleId` in `contracts/modules.ts`), backend Java (`ProductModuleId` in `platform-core` and `ProductModuleMapping`), cross-module `&from=<id>` query parameters (§6.3), and `audit_log.product_module` / `authz_decisions.product_module` (§7.1) — module ownership uses **one unified 6-value closed enum**:

`ProductModuleId = { inventory, policy, operations, recovery, change, shell }`

(`entitled_modules` in `GET /session/status` carries the session's subset of active business modules `{inventory, policy, operations, recovery}` — plus `change` only once Step 10 freezes — while `shell` surfaces are gated per shell capability flag.)

| `ProductModuleId` | Display name | Product stage | Scope | Backend runtime units (Phase 2 D1–D7, informational) |
|---|---|---|---|---|
| `inventory` | **Overwatch Inventory** | `SEE`, `VERIFY` | Devices & configuration workspace, Lifecycle and security, Compliance | `ui2-inventory`, `ui2-configuration`, `ui2-compliance` |
| `policy` | **Overwatch Policy Manager** | `VERIFY`, `TRACE` | Policy, Trace, Changes & install (P1 read-only status), Rule object usage, Zone matrix, Cutover impact | `ui2-policy` (Class 0 read credentials only) |
| `operations` | **Overwatch Operations** | `OPERATE` (class 0–1) | HA and failover, Jobs, Device health (incl. fleet log findings & rare events), Automation & routes (Static routes R0 read-only preview, Script execution), Diagnostics & support bundles, Forensic tools (Packet analysis, Data sanitizer) | `ui2-failover`, `ui2-diagnostics`, `ui2-script-runner`, `ui2-packet-analysis` (+ service sanitizer lib) |
| `recovery` | **Overwatch Recovery** | `RECOVER` (class 0–1) | Backup fleet, Deviations & anomalies, Retention & store quotas, Recovery retrieval & backup-filtered jobs | `ui2-backup` |
| `change` | **Overwatch Change** *(reserved)* | `OPERATE` (class 3–4) | **Empty and unmounted** until its own PO decision record, FROZEN write contract, command gate, and real-environment validation exist | `ui2-change` (`NEVER_GENERAL`, not yet built) |
| `shell` | **Platform Shell** *(not a module)* | Cross-module | **Home** (cross-module attention), **Global search**, **Reports**, **Administration** (split into *Fleet setup* and *Platform and access*, plus `aiview`-only *Delivery plan*) | `ui2-service`, `ui2-scheduler` |

### 1.2 Packaging law — navigation and RBAC grouping only (PO M3)

- **A module is a navigation and RBAC grouping only.**
- **No licensing, no SKUs, no per-customer enablement flags, no commercial feature-gating, and no separate product packaging.** Overwatch is not split into separately sold products.
- One user signs in once to one Overwatch. Which modules that user sees in the switcher and may call on the server follows strictly from RBAC (Section 4).
- Product modules are a human/navigation projection over backend runtime units (`N:1` where appropriate — e.g., Inventory spans 3 units, Operations spans 4 units). No runtime unit is split across modules, and Phase 2 D1–D7 unit boundaries are not reopened.

### 1.3 Security-boundary honesty clause (Council S5)

> [!IMPORTANT]
> **Modules do not form a runtime or database security boundary today.** Live deployment connections still share one database login role (`ui2_app`, 17 of 17 connections), `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` remains `DRAFT`, and per-pod scoping of credential-store decryption is `UNKNOWN` (Phase 2 §7). Until Phase 2 Step 6 (per-unit DB login roles + D4 freeze) and per-pod credential-store scoping land, **modules separate users (via RBAC and navigation) and engineering delivery (via folders, fences, and test scope), not process-level or database-level security**.

---

## 2. Exhaustive leaf, tab, and route mapping

### 2.1 Complete leaf → module → sub-context table

Covers all **30 leaves** of `ui2/frontend/src/shell/navModel.ts` plus **URL-reachable paths, tabs, views, and sections** from `App.tsx`, `OperationsScreen.tsx`, `AdministrationScreen.tsx`, `InventoryScreen.tsx`, `tabCoverage.ts`, and `legacyRoutes.ts`.

| # | Source (`navModel.ts` leaf ID or URL surface) | Current label / route | Owner (`ProductModuleId`) | Target sub-context (rail entry → in-page tab/view) | Fable vs Neon choice (1-line rationale where they differed) |
|---:|---|---|---|---|---|
| 1 | `overview` | Overview (`?screen=overview`) | `shell` | **Home** (entitlement-filtered cross-module attention + quick jump) | Agreed. |
| 2 | `devices` | Devices (`?screen=inventory`) | `inventory` | **Devices** (`Fleet summary` list; **Device detail tabs**: `Interfaces`, `Routing`, `Grid members`, `Managed estate`, `Configuration` [`Sections`, `Changes`, `Overrides`, `XML Configuration`, `Sanitized text`, `Alignment`], `Backup`, `Logs` [`Lines`, `Collection health`]; **Cluster detail tabs**: `Interfaces`, `Routing`, `Members & Identity`, `Configuration`, `Member differences`, `Logs`, `Failover`) | Agreed. |
| 3 | `lifecycle` | Lifecycle and security (`?screen=inventory&view=lifecycle`) | `inventory` | **Lifecycle and security** (`Fleet` \| `Catalog` \| `Vulnerabilities` \| `Recent upgrades`) | Agreed. |
| 4 | `compliance` | Compliance (`?screen=compliance`, `/compliance`) | `inventory` | **Compliance** (Classic layout: `Controls` \| `Families` \| `Firewalls`; alternative **Compliance workspace** layout via `ComplianceLayout`: `Controls` \| `Firewalls` \| `Evidence gaps`) | Agreed (avoids a 1-screen module; evaluates Inventory/Configuration evidence). |
| 5 | `policy` | Policy (`?screen=policy`) | `policy` | **Policy** (`Rules & Containers` \| `Objects` \| `Hygiene` \| `Insights`; `PolicyScreen`'s current 5th `Changes` tab consolidates into / cross-links to **Changes and install** → *Policy rule revisions* in Step 8b, with `?screen=policy&tab=changes` rewriting permanently) | Agreed. |
| 6 | `trace` | Trace (`?screen=trace`, `mode=path\|lookup`) | `policy` | **Trace** (`Topology path` \| `Policy rule lookup`) | Agreed (DR-1 boundary logged separately in §10). |
| 7 | `changes` | Changes (`?screen=changes`, `view=feed\|policy`) | `policy` | **Changes and install** → *Timeline* \| *Policy rule revisions* tabs | Chose Neon's flat rail union with install status to keep Policy Manager at 6 flat entries with zero accordions. |
| 8 | `operations-policy-install` | Policy installation (`?screen=operations&tab=policy-install`) | `policy` *(read-only P1)*; **`change`** *(future P2–P4 writes)* | **Changes and install** → *Policy installation status* tab (P1 GET-only monitoring today; zero write controls) | Both placed P1 monitoring in Policy Manager (`/api/v2/operations/policy-install` is in `PolicyRoutes`); all future class 3/4 install writes sit exclusively in `change` (§5). |
| 9 | `rule-usage` | Rule object usage (`?screen=rule_usage`, `mode=auto\|rule\|policy`; `auto` default when omitted) | `policy` | **Rule object usage** (`Auto` / `One rule` / `Whole policy` + `Rule usage ledger` & calendar) | Chose Neon's flat entry over Fable's `Analysis` sub-group to maintain zero nested accordions inside modules. |
| 10 | `zone-matrix` | Zone matrix (`?screen=zone_matrix`) | `policy` | **Zone matrix** (`Matrix` \| `Violations` \| `Zones` \| `Versions` \| `Evaluate` \| `Coverage`) | Agreed. |
| 11 | `cutover` | Cutover impact (`?screen=cutover`, `?segment=<id>`, `?assessment=<id>`) | `policy` | **Cutover impact** (3-level drill-down: `Segment list` → `Segment` → `Assessment`, plus retention card) | Chose Neon's flat entry over Fable's `Analysis` sub-group to maintain zero nested accordions inside modules. |
| 12 | `backups` | Backups (`?screen=backups`, `/backups`) | `recovery` | **Backup fleet** · **Deviations and anomalies** · **Retention and quotas** · **Recovery and jobs** | **PO M1 chose Neon's separate Recovery module** over Fable's Operations placement, separating `backup_admin` (02:00 DR workflow) from NOC operations. |
| 13 | `operations-ha` | HA and failover (`?screen=operations`, `tab=ha`) | `operations` | **HA and failover** (`Readiness` \| `Approvals & runs` \| `Incidents`) | Agreed. |
| 14 | `operations-jobs` | Jobs (`?screen=operations&tab=jobs`) | `operations` | **Jobs** (`Active` \| `History` \| `Transcripts`; Recovery & Inventory deep-link pre-filtered by job type; backed by `shell` `/api/v2/jobs*` filtered by `entitled_modules` — §4.5) | Agreed. |
| 15 | `operations-health` | Device health (`?screen=operations&tab=health`) | `operations` | **Device health** (`Health metrics` \| `Fleet log findings` \| `Rare log events`) | Chose Neon's inclusion of operational log findings & rare events here: reads use `SYSTEM_LOG_READ` (`operator`, `operation_admin`, `security_admin`, `replay_viewer`); `LOG_FINDING_ACKNOWLEDGE` stays `operation_admin` + `security_admin` (`operator` lacks it), and `LOG_FINDING_SUPPRESS`/`UNSUPPRESS` stay `security_admin`-only (UI visibility unlock documented in row U4 & Step 8d). |
| 16 | `operations-routes` | Static routes (`?screen=operations&tab=routes`) | `operations` *(read-only R0)*; **`change`** *(future R1 writes)* | **Automation and routes** (`/m/operations/automation?tab=routes`) → *Static routes preview* tab (R0 CLASS_0 read-only preview today; zero write controls) | Both kept R0 read-only preview in Operations (`OperationsRoutes`); all future class 3/4 R1 route writes sit exclusively in `change` (§5). |
| 17 | `operations-script-execution` | Script execution (`?screen=operations&tab=script-execution`) | `operations` | **Automation and routes** (`/m/operations/automation?tab=scripts`) → *Script execution* tab | Agreed. |
| 18 | `operations-event-trigger` | Event trigger (`?screen=operations&tab=event-trigger`) | `shell` (Administration) | **Administration › Fleet setup › Collection and intake** (`/admin/collection?section=event-trigger`) → *Event trigger* tab (+ quiet identity-free status summary embedded in Policy Manager › Changes `GET /api/v2/changes/feed` — §4.5) | Chose Neon over Fable: all 7 event-trigger write actions are `security_admin`-only receiver/source/kill-switch configuration, parallel to Scheduled jobs, not shift NOC operations. |
| 19 | `reports` | Reports (`?screen=reports`) | `shell` | **Reports** (`Catalog` \| `Run & preview` \| `History`; modules deep-link pre-filtered by category/template) | Agreed (PO M1 fixes Reports in the shell). |
| 20 | `packet-analysis` | Packet analysis (`?screen=packet_analysis`) | `operations` | **Forensic tools** (`/m/operations/forensics?tab=packet-analysis`) → *Packet analysis* tab (case list + 7 investigation views: `Overview & Verdict`, `Topology`, `Flows & Ladder`, `Timeseries & Quality`, `DNS`, `UDP / Media`, `Device events`) | Chose Neon's split (`Forensic tools` vs `Diagnostics and support`) over Fable's single `Toolbox` to separate offline capture/file tools from device-contacting diagnostics; PO M1 keeps Tools out of the shell. |
| 21 | `sanitizer` | Data sanitizer (`?screen=sanitizer`; `sanitize\|revert` mode is local React state today) | `operations` | **Forensic tools** (`/m/operations/forensics?tab=sanitizer`) → *Data sanitizer* tab (optional `view=sanitize\|revert` param in Step 8d) | Same rationale as #20; never visible to `replay_viewer`. |
| 22 | `diagnostics` | Diagnostics (`?screen=diagnostics`) | `operations` | **Diagnostics and support** (`/m/operations/diagnostics?tab=diagnostics`) → *Diagnostics* tab | Same rationale as #20 (`ui2-diagnostics` pod). |
| 23 | `support-bundles` | Support bundles (`?screen=support_bundles`) | `operations` | **Diagnostics and support** (`/m/operations/diagnostics?tab=support-bundles`) → *Support bundles* tab | Same rationale as #20 (`ui2-diagnostics` pod). |
| 24 | `admin-registry` | Device registry (`?screen=administration&tab=registry`; sections: `device-management`, `inventory-exclusions`, `credentials`, `snmp-polling`, `ssh-trust`) | `shell` (Administration) | **Administration › Fleet setup › Device registry** (`/admin/registry`, all 5 sections kept together; Inventory links here for enrollment) | Chose Neon over Fable (`Inventory > Onboarding`) to keep enrollment, credentials, SNMP polling, and SSH trust inside one administrative trust boundary (Council D8). |
| 25 | `admin-access` | Access and identity (`?screen=administration&tab=access`; sections: `local-identities`, `sessions`, `roles-permissions`, `ldap-settings`, `saml-settings`, `local-sign-in`) | `shell` (Administration) | **Administration › Platform and access › Access and identity** (`/admin/access`, all 6 sections) | Agreed; grouped under *Platform and access* per Council D8. |
| 26 | `admin-scheduled-jobs` | Scheduled jobs (`?screen=administration&tab=scheduled-jobs`) | `shell` (Administration) | **Administration › Fleet setup › Collection and intake** (`/admin/collection?section=scheduled-jobs`) → *Scheduled jobs* tab | Agreed; paired with Event trigger under *Fleet setup* per Council D8. |
| 27 | `admin-platform` | Notifications and logging (`?screen=administration&tab=platform`; sections: `notifications`, `system-logs`, `log-detection`, `log-detection-pipeline`; see row U4 for `log-fleet-findings` & `log-rare-events`) | `shell` (Administration) | **Administration › Platform and access › Notifications and logging** (`/admin/platform`: `Notifications` \| `Log collection` \| `Template catalog` \| `Log detection pipeline`) | Chose Neon's split: `security_admin` engine/notification config stays in Administration; operational findings triage moves to Operations › Device health (row U4). |
| 28 | `admin-platform-status` | Platform status (`?screen=administration&tab=platform-status`) | `shell` (Administration) | **Administration › Platform and access › Platform status** (`/admin/platform-status`: long-running product service pods & storage; per ratified **UD-6**, `ui2-e2e`/CI CronJobs never feed customer health and CI `Security scans` render for `aiview` only) | Agreed; UD-6 ratified 2026-12-07. |
| 29 | `admin-audit` | Audit log (`?screen=administration&tab=audit`) | `shell` (Administration) | **Administration › Platform and access › Audit log** (`/admin/audit`, filterable by `product_module` and `correlation_id`) | Agreed (§7). |
| 30 | `admin-product` | Delivery plan (`?screen=administration&tab=product`) | `shell` (Administration — `aiview` only) | **Administration › Platform and access › Delivery plan** (`/admin/product`; per ratified **UD-6**, **never rendered — not even locked — for customer roles**; visible and server-permitted exclusively for `aiview` / `role:replay_viewer`) | Agreed (Council consensus #6; UD-6 ratified 2026-12-07). |
| U1 | URL path `/devices/<id>` | `DeviceWorkspaceScreen` (`App.tsx:202`) | `inventory` | **Devices** → Device workspace (`/m/inventory/devices/<device_id>`) | Not a separate leaf; always resolves inside `inventory`. |
| U2 | URL `?screen=configuration` & `?screen=devices` | Legacy configuration & devices screen aliases (`App.tsx:146`, `urlParams.ts:59`) | `inventory` | **Devices** (`?screen=devices` → fleet/workspace; `?screen=configuration` → Configuration tab when `device_id`/`cluster_ref` present; permanent rewrites) | Preserved redirects; owned by `inventory`. |
| U3 | URL `?screen=operations&tab=queue\|history` & `?job=<id>` | Retired job tab slugs / direct job link (`OperationsScreen.tsx:46-55`) | `operations` | **Jobs** (pre-filtered `active` / `finished` pill or opened job drawer) | Preserved URL routes; owned by `operations`. |
| U4 | URL `?screen=administration&tab=platform&section=log-fleet-findings\|log-rare-events` | Operational log triage sections (`AdministrationScreen.tsx:125-126`) | `operations` | **Device health** → *Fleet log findings* \| *Rare log events* tabs (legacy admin URLs redirect here; **UI visibility note**: removes `AdministrationScreen`'s client-side `administratorOnly: true` gate so `operator`, `operation_admin`, and `replay_viewer` can view the `SYSTEM_LOG_READ` data they already hold on the server, while `LOG_FINDING_ACKNOWLEDGE` stays `operation_admin`+`security_admin` and `LOG_FINDING_SUPPRESS`/`UNSUPPRESS` remain `security_admin`-only) | Chose Neon's operational placement over Fable's static Admin placement because these tabs read `SYSTEM_LOG_READ` for NOC roles. |
| U5 | All `legacyRoutes.ts` rewrites | `path_analysis`, `offline_analysis`, `policy&tab=lookup\|offline\|offline-analysis\|installation`, `operations&tab=changes\|diagnostics\|platform-status\|schedules`, `operations&tab=health&focus=platform`, `administration&tab=job-logs\|system`, `administration&job=<id>`, `administration&tab=platform&section=system\|scheduled-jobs`, 12 `LEGACY_ADMIN_TABS` | Target of rewrite | Resolves cleanly to the single owner of the canonical destination above | Zero broken bookmarks or email links. |
| U6 | Wall / preview query flags (`?wall=1`, `?preview=<screen>`) | Display/preview wrappers (`App.tsx:140, 260`) | Same owner as target `<screen>` | Presentation/preview mode of target module or shell screen | Never creates an unowned destination. |

**Administration split (Council D8 + UD-6):** Inside `shell` › Administration, pages are grouped into two sections rather than one flat mixed list:
- **Fleet setup:** *Device registry* (`/admin/registry`), *Collection and intake* (`/admin/collection`, sections `scheduled-jobs`, `event-trigger`).
- **Platform and access:** *Access and identity* (`/admin/access`), *Notifications and logging* (`/admin/platform`), *Platform status* (`/admin/platform-status`), *Audit log* (`/admin/audit`), plus `aiview`-only *Delivery plan* (`/admin/product`, omitted completely for all customer roles per UD-6).

### 2.2 Mandatory exhaustiveness and uniqueness test rule

A frontend architecture/unit test (`navModuleCoverage.test.ts`, running on every frontend and shell change) **MUST fail the build** if any of the following invariants is violated:

1. **Zero unmapped destinations:** Every leaf in `NAV_LEAVES` (`navModel.ts`), every `ScreenId` in `SCREEN_IDS` (`types.ts`), every entry in `TAB_COVERAGE` and `ADMIN_PAGES` (`tabCoverage.ts`), every Operations `TAB_SLUGS` value (`OperationsScreen.tsx`), and every Administration `PAGES`/`sections` slug (`AdministrationScreen.tsx`) resolves to an explicit owner in `{inventory, policy, operations, recovery, change, shell}`.
2. **Zero duplicate ownership:** No leaf, `ScreenId`, or `(screen, tab/view/section)` tuple is assigned to two or more owners.
3. **Legacy rewrite closure:** Every source address in `legacyRoutes.ts` rewrites to a canonical destination that passes rules 1 and 2.
4. **Reserved `change` fence:** Until the Change write contract is frozen and explicitly enabled, the test fails if any active `NAV_LEAVES` entry is assigned to `change`.

---

## 3. Entry, module switcher, and 403 enforcement

### 3.1 Sign-in entry behaviour (Council D5)

- **First sign-in** (no persisted last-used module for this browser/viewer): land on **Home** (`shell`), which displays cross-module attention items filtered server-side to the user's entitled modules.
- **Subsequent sign-ins**: land directly in the **last-used module** (avoiding an extra click on every visit), provided that module is still present in the session's server-computed `entitled_modules` list. If the stored module is no longer entitled (e.g., after a role change), fall back fail-closed to **Home** and clear the stale preference.
- **Explicit URL / bookmark / deep link**: always takes precedence over last-used landing, subject to server authorization on the target module (§3.3 and §6).

### 3.2 Module switcher behaviour

- **Placement:** Top of the existing left navigation rail (preserving the rail-only shell: `56 px` folded, **`232 px`** expanded per ratified `PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` UD-1, zero added horizontal top bar; `nx.rail.collapsed` preference and narrow `< 1100 px` drawer behaviour preserved, with the default collapse breakpoint governed by `UI_DESIGN_LANGUAGE_V2.md` §3.2).
- **Visible items:** Lists **only** the modules returned in the session's server-computed `entitled_modules`, plus shell entries (**Home**, **Reports** when `can_read_reports` is true, and **Administration** when the session holds at least one readable Administration page or customer lock list).
- **Unentitled business modules are hidden, never shown as locked stubs or upsell entries.** `Change` is omitted while reserved/empty.
- **Active rail:** Below the switcher, the rail renders **only the open module's flat 1-level entry list** (3–6 items, zero nested accordions). Switching modules persists the last-used module preference, unmounts the outgoing module's local React state/timers, and preserves session, CSRF token, and masking state.
- **Administration lock convention & UD-6 engineering omission:** Inside the Administration console (not business modules), customer Administration pages (`registry`, `collection`, `access`, `platform`, `platform-status`, `audit`) that the session cannot edit or read remain visible with a lock icon and open to the shared `RestrictedPanel` (per `NAVIGATION_REDESIGN_2026_11_12.md` Amendment 6), while the server still refuses unauthorized API calls with `403`. **Exception (ratified UD-6):** `Delivery plan` (`/admin/product`), CI `Security scans` cards, `BuildBadge`, `ui2-e2e`/CI pod listings, and event-trigger pilot telemetry tables are **omitted completely — never rendered, not even locked — for all customer roles**, appearing exclusively when the server's `can_view_engineering_surfaces` flag is true (`aiview` / `role:replay_viewer` only).
- **Zero frontend role checks:** The switcher, rails, and engineering fence read strictly from server-computed `entitled_modules` and capability flags in `GET /session/status`. Reading `role:*` tokens in frontend code remains forbidden (`NoRoleConditionalRenderingInFrontendTest` / `AG-J3`).

### 3.3 Server-side refusal (HTTP 403)

- Hiding a module in the switcher is presentation convenience only, never a security control (PO M3).
- When an authenticated actor sends a request to any route owned by a module for which the actor holds no entitlement, `RouteActionGate.decide()` **MUST refuse the request with HTTP `403`** (`{"error": "MODULE_ACCESS_DENIED", "module": "<id>"}` or the action's existing E4 `403` refusal) before the controller executes, and write an `authz_decisions` record carrying the target `product_module`.
- Direct browser navigation to an unentitled module URL (bookmark, edited URL, or cross-module link) renders a fail-closed Restricted view in the shell without triggering module data fetches or revealing entity names/counts.

---

## 4. Entitlement derivation, current audit, and proposed Role × Module matrix

### 4.1 Single-authority derivation law (Council S1 — no third list)

Today two separate lists exist and disagree: `ActionRegistry` + `ModuleRoutes` (server enforcement) and `SessionStatusController.collectPlanes()` / `rbac_roles.permissions` (UI plane visibility). **Adding a third manually-maintained `role -> module` matrix is prohibited.**

Module entitlement MUST be derived mechanically from the existing route-and-action authority:

```text
ActionRegistry (action_id -> requiredRoleToken + alternativeRoleTokens)
  <- ModuleRoutes.ACTION_ID_BY_ROUTE (routeKey -> action_id)
  -> ModuleRoutes.moduleOf(routeKey) (code module in ui2/MODULE_MAP.yaml)
  -> ProductModuleMapping (exhaustive routeKey -> { ProductModuleId, RouteKind })
```

Derivation rules:
1. **Closed module & route-kind partition:** Every route key in `ModuleRoutes.ACTION_ID_BY_ROUTE` (408 routes on 2026-12-07) maps deterministically to **exactly one** `(ProductModuleId, RouteKind)` pair via an exhaustive Java mapping verified by `ModuleEntitlementDerivationTest`:
   - `ProductModuleId`: the unified 6-value enum `{inventory, policy, operations, recovery, change, shell}` (§1.1).
   - `RouteKind`: a closed 3-value Java enum `{DOMAIN, CAPABILITY_PROBE, SHELL}`:
     - **`DOMAIN`**: every route whose `ProductModuleId` is in `{inventory, policy, operations, recovery, change}` and is not an allowlisted `CAPABILITY_PROBE`. Admitting a role on at least one `DOMAIN` route of module `M` grants that role `M` in `entitled_modules`; lacking `M` causes `RouteActionGate` to refuse every `DOMAIN` route of `M` with `403 MODULE_ACCESS_DENIED`.
     - **`CAPABILITY_PROBE`**: a closed, test-allowlisted set of zero-entity capability-probe routes (currently **only** `GET /api/v2/sanitize/jobs` → `DATA_SANITIZE_INFO`; adding a second probe requires an explicit `ModuleEntitlementDerivationTest` allowlist entry and a test proving zero entity rows are returned to unentitled roles). A `CAPABILITY_PROBE` route NEVER grants `entitled_modules` membership.
     - **`SHELL`**: every route whose `ProductModuleId` is `shell` (`GET /api/v2/overview`, `GET /api/v2/estate/as-of`, `GET /api/v2/job-window`, `GET /api/v2/targets/summary`, `GET /api/v2/search`, `GET /notifications`, `/api/v2/jobs*`, `/api/v2/reports/*`, `/api/v2/system/*`, `GET /project-plan`, `GET /api/v2/security/scan-summary/latest`, and all Administration identity/config/trust/audit routes). `SHELL` routes are authorized per action at E4, filter cross-module results by the caller's `entitled_modules` (§4.5), and NEVER grant business-module membership in `entitled_modules`.
2. **Role entitlement to a business module:** A role is entitled to business module `M` (`M != shell`) if and only if at least one `RouteKind.DOMAIN` route mapped to `M` has an `ActionDescriptor` that explicitly admits that role (zero `Optional.empty()` actions remain on `DOMAIN` routes after Step 2 — see §4.4).
3. **Server-computed session payload:** `GET /session/status` computes `entitled_modules` (plus shell flags `can_read_reports`, `can_read_administration`, `can_view_engineering_surfaces`) directly from the actor's resolved role tokens evaluated through `ActionRegistry` + `ProductModuleMapping`, deleting the hand-coded suffix-matching `collectPlanes()` fallback in `SessionStatusController.java:201-234`.
4. **Derivation lock-step test:** `ModuleEntitlementDerivationTest` asserts that for every role token in `RoleToken.values()` and every business module `M`, `entitled_modules` contains `M` if and only if at least one `RouteKind.DOMAIN` route of `M` passes E4 for that role; and that every `DOMAIN` route of `M` returns `403` for any role not entitled to `M`.

### 4.2 Role × Module matrix computed from today's code (2026-12-07)

Computed directly from `ActionRegistry.java` (lines 426–654), `RoleToken.java`, and all 8 `*Routes.java` classes merged by `ModuleRoutes.java` (408 mapped routes).

**Code-module grouping used for this baseline measurement:**
- **Inventory** = `devices` (46 routes) + `configuration` (8 routes) + `compliance` (7 routes) = **61 routes**
- **Policy Manager** = `policy` = **90 routes**
- **Recovery** = `backup` = **22 routes**
- **Operations** = `operations` (139 routes) + `tools` `/api/v2/packet-analysis/*` & `/api/v2/sanitize/*` (42 routes) = **181 routes**
- **Change (reserved)** = **0 routes**
- **Shell: Reports** = `tools` `/api/v2/reports/*` = **6 routes**
- **Shell: Platform / Admin** = `platform-shared` = **48 routes**

**Legend:**
- **EXPLICIT (`N` [`+ probe`])** = count of distinct domain/admin actions mapped to routes in that bucket whose `ActionDescriptor` explicitly names the role (`+ probe` separates `DATA_SANITIZE_INFO`, which lists all 8 roles on `GET /api/v2/sanitize/jobs`).
- **`UNKNOWN (unmapped)`** = the role has **0 explicit domain actions** in that bucket today, and reaches routes only because those routes use `Optional.empty()` (`NO_APPLICABLE_AUTHORITY` — open to every authenticated session, not mapped to roles in `ActionRegistry`).
- **`NONE (403)`** = 0 explicit actions and 0 `Optional.empty()` routes in that bucket (server refuses every route today).

| `RoleToken` | Inventory (`devices` + `configuration` + `compliance`) | Policy Manager (`policy`) | Recovery (`backup`) | Operations (`operations` + `tools` forensics) | Change *(reserved)* | Shell: Reports (`tools/reports`) | Shell: Platform / Admin (`platform-shared`) |
|---|---|---|---|---|---|---|---|
| `security_admin` | **EXPLICIT (13)** *(devices only: credentials, SSH/PAN/HTTPS trust, lifecycle catalog, advisory fix rules; 0 explicit in `configuration` & `compliance` — `UNKNOWN`)* | **EXPLICIT (14)** *(policy read/collect/offline, zone matrix except ref-confirm, cutover R/W/settings, topology write/rebuild, path validate)* | **EXPLICIT (1)** *(`backup_size_anomaly_accept` only; reads are `Optional.empty()`)* | **EXPLICIT (47 + probe)** *(all failover, diagnostics, system logs, findings, scripts, support bundles, static route R0, PCAP incl. raw, sanitizer; includes 13 admin actions across 19 `/config/*` & `/event-trigger/*` config/write routes)* | `NONE` *(0 routes)* | **EXPLICIT (2)** *(`report_read`, `report_generate`; + `report_raw_view` in controller)* | **EXPLICIT (26)** *(identities, roles, bindings, sessions, LDAP, SAML, local auth/password, notifications, audit, schedules, job cancel/reconcile/transcript, scans)* |
| `operation_admin` | **`UNKNOWN` (0 explicit)** *(reaches via `Optional.empty()` `device_read`, `discovery_run_read`, `ssh_trust_read`)* | **EXPLICIT (1)** *(`path_analysis_validate` only; no `policy_read`; 3 `Optional.empty()` routes)* | **`UNKNOWN` (0 explicit)** *(reaches via `Optional.empty()` `device_backup_read`)* | **EXPLICIT (19 + probe)** *(failover approve/start/resume/sync/read/readiness, logs collect/read/backtest/ack, static route R0 preview/read, scripts run/output, support bundle read, PCAP read/run, sanitizer run/revert; + `data_sanitize_info`)* | `NONE` *(0 routes)* | **EXPLICIT (2)** *(`report_read`, `report_generate`)* | **EXPLICIT (2)** *(`scheduled_jobs_set`, `security_scan_summary_read`; + 6 `Optional.empty()`)* |
| `operator` | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `topology_read`, `path_analysis_read`, `policy_install_read`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `device_backup_read`)* | **EXPLICIT (11 + probe)** *(failover read/readiness, scripts run/output, static route read, support bundle read, system log read, PCAP read/run, sanitizer run/revert; + `data_sanitize_info`)* | `NONE` *(0 routes)* | **EXPLICIT (2)** *(`report_read`, `report_generate`)* | **`UNKNOWN` (0 explicit)** *(only 6 `Optional.empty()`)* |
| `viewer` | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **EXPLICIT (2)** *(`zone_matrix_read`, `cutover_assessment_read`; no `policy_read`; + 3 `Optional.empty()`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `device_backup_read`)* | **EXPLICIT (3 + probe)** *(`cp_failover_read`, `static_route_read`, `support_bundle_read`; + `data_sanitize_info`)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **`UNKNOWN` (0 explicit)** *(only 6 `Optional.empty()`)* |
| `onboarding_admin` | **EXPLICIT (8)** *(`device_register`, `device_delete`, `device_inventory_collect`, `discovery_run_start/import/acknowledge`, `device_configuration_collect/text_read`; 0 explicit in `compliance` — `UNKNOWN`)* | **EXPLICIT (6)** *(`policy_read`, `policy_collect`, `policy_offline_write`, `cutover_assessment_read/write`, `zone_matrix_read`)* | **ARTIFACT (1)** *(`device_register` on `/devices/*/secrets/*` — enrollment secret refs, not backup ops; reads `Optional.empty()`)* | **ARTIFACT (1 + probe)** *(`policy_read` on `GET /api/v2/diagnostics/system-log-measurements` + `data_sanitize_info`; 0 Ops actions)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **EXPLICIT (1)** *(`global_search_read` — **only** role holding search today!)* |
| `compliance_admin` | **`UNKNOWN` (0 explicit)** *(all 7 `ComplianceRoutes`, incl. `POST /compliance/evaluate`, use `Optional.empty()` `device_read`)* | **EXPLICIT (7)** *(all 6 `zone_matrix_*` incl. exclusive `zone_matrix_reference_confirm`, + `cutover_assessment_read`; no `policy_read`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `device_backup_read`)* | **`UNKNOWN` (0 + probe)** *(only `data_sanitize_info` + 2 `Optional.empty()`)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **`UNKNOWN` (0 explicit)** *(only 6 `Optional.empty()`)* |
| `backup_admin` | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **EXPLICIT (7)** *(`device_backup_collect/target_set/retrieve/policy_set/orphan_delete/baseline_set`, `backup_store_quota_set`; reads `Optional.empty()`)* | **`UNKNOWN` (0 + probe)** *(only `data_sanitize_info` + 2 `Optional.empty()`)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **EXPLICIT (2)** *(`job_reconcile_record`, `job_transcript_read`; + 6 `Optional.empty()`)* |
| `replay_viewer` (`aiview`, always masked) | **EXPLICIT (3)** *(CLASS_0 starts: `device_inventory_collect`, `device_configuration_collect`, `discovery_run_start`; reads `Optional.empty()`)* | **EXPLICIT (5)** *(`policy_read`, `policy_collect`, `zone_matrix_read`, `cutover_assessment_read`, `path_analysis_validate`)* | **`UNKNOWN` (0 explicit)** *(reads via `Optional.empty()` `device_backup_read`)* | **EXPLICIT (11 + probe)** *(`cp_failover_read`, `cp_readiness_start`, `fmg_diagnostic_run`, `packet_analysis_read/run`, `static_route_preview/read`, `support_bundle_read`, `system_log_measure_start`, `system_log_read`, `policy_read`; + `data_sanitize_info`; + 2 optional settings reads if `UI2_AIVIEW_READONLY_ADMIN=true`)* | `NONE` *(strictly prohibited)* | **EXPLICIT (2)** *(`report_read`, `report_generate` — masked only)* | **EXPLICIT (1)** *(`security_scan_summary_read`; + 2 optional settings reads in `PlatformRoutes` if `UI2_AIVIEW_READONLY_ADMIN=true`)* |

*Unmapped `Optional.empty()` (`NO_APPLICABLE_AUTHORITY`) actions today (**14 total**, verified in `ActionRegistry.java:472-643`):* `device_read`, `discovery_run_read`, `ssh_trust_read` (`devices`/`configuration`/`compliance`/`platform-shared`); `topology_read`, `path_analysis_read`, `policy_install_read` (`policy`); `device_backup_read` (`backup`); `fmg_diagnostic_read`, `script_read` (`operations`); `job_log_read`, `notifications_read`, `project_plan_read`, `scheduled_jobs_read`, `system_status_read` (`platform-shared`).

*Live `rbac_roles.permissions` values:* **UNKNOWN** (not in repository; overrides `SessionStatusController.collectPlanes()` fallback at runtime).

### 4.3 Baseline RBAC and route-ownership defects uncovered by §4.2

1. **No policy-engineer role:** `RoleToken.java` has no policy role; `POLICY_READ`, `POLICY_COLLECT`, `POLICY_OFFLINE_WRITE`, and `CUTOVER_ASSESSMENT_WRITE` are overloaded onto `role:onboarding_admin` alongside `security_admin`.
2. **`SessionStatusController.collectPlanes()` drift (`SessionStatusController.java:201-234`):** `operation_admin` has no fallback branch; `token.endsWith("viewer")` falsely matches `role:replay_viewer`; and `compliance_admin` does not receive `"Policy"` despite holding 7 explicit Zone Matrix / Cutover actions.
3. **14 `Optional.empty()` actions block mechanical 403 derivation:** All 7 `ComplianceRoutes` (including `POST /compliance/evaluate`) map to open `DEVICE_READ`, all `ConfigurationRoutes` reads map to open `DEVICE_READ` (leaving `security_admin` with 0 explicit actions in `configuration` and `compliance`), and all `BackupRoutes` reads map to open `DEVICE_BACKUP_READ` (leaving `replay_viewer` with 0 explicit actions in `backup` and `security_admin` with only `backup_size_anomaly_accept`).
4. **`GLOBAL_SEARCH_READ` (`ActionRegistry.java:598`) admits only `role:onboarding_admin`:** Denies global search to `security_admin`, `operation_admin`, `operator`, `compliance_admin`, `backup_admin`, `viewer`, and `replay_viewer`.
5. **Reports exclusion for `compliance_admin`, `backup_admin`, `viewer`, `onboarding_admin`:** `REPORT_READ` and `REPORT_GENERATE` admit only `operator`, `operation_admin`, `security_admin`, and `replay_viewer`, blocking `compliance_admin` from compliance/ZM-01 reports and `backup_admin` from `RPT-03` backup reports.
6. **Cross-module route-ownership artifacts in `ModuleRoutes`:**
   - `ToolsRoutes` mixes Operations forensics (`/api/v2/packet-analysis/*`, `/api/v2/sanitize/*`, 42 routes) with Shell Reports (`/api/v2/reports/*`, 6 routes).
   - `OperationsRoutes` holds **24** Shell Administration routes: **19** config and event-trigger write routes (`OperationsRoutes.java:132-170`: 8 `/api/v2/config/log-detection*` + 2 `/api/v2/config/system-logs` + 2 `/api/v2/config/snmp-polling` + 7 `/api/v2/event-trigger/*` writes) **plus 5** `/api/v2/event-trigger/*` GET routes (`:127,129,131,141,145`), as well as `GET /api/v2/diagnostics/system-log-measurements` (`:96`, currently mapped to `POLICY_READ` instead of an Operations diagnostic read).
   - `DevicesRoutes` holds Administration registry/trust routes (`/credentials*` 4 routes, `/api/v2/ssh-trust*` 4 routes, `/discovery/*-trust/*` 4 routes, `/devices/add-single`, `/devices/*/delete`, `/devices/*/credential`, `/discovery/runs*`).
   - `BackupRoutes` holds 2 enrollment secret-reference routes (`POST /devices/*/secrets/export_passphrase`, `POST /devices/*/secrets/backup_receiver`) mapped to `DEVICE_REGISTER`.
   - `PlatformRoutes` (`platform-shared`) holds all **8 `/api/v2/jobs*` routes** (`PlatformRoutes.java:55-62`: `cancel`, `reconcile`, `GET /api/v2/jobs`, `facets`, `stats`, `export.csv`, `/jobs/*/transcript`, `transcript/health`) plus **`GET /api/v2/job-window`** (`:18`), shared across Operations (*Jobs*), Recovery (*Recovery and jobs*, where `backup_admin` holds `JOB_RECONCILE` and `JOB_TRANSCRIPT_READ`), Policy, and Inventory (§4.5).
   - `DATA_SANITIZE_INFO` (`GET /api/v2/sanitize/jobs`) lists all 8 roles as a capability probe (`RouteKind.CAPABILITY_PROBE`).

### 4.4 PO DECISION NEEDED — Target Role × Module matrix and action-migration proposal

> [!IMPORTANT]
> **PO DECISION NEEDED (required by `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md:35` before freezing this contract and running Step 2):**
> This section proposes the target 9-role × module matrix, names the new policy role, maps all **14** currently unmapped (`Optional.empty()`) actions, widens `GLOBAL_SEARCH_READ` and `REPORT_READ` / `REPORT_GENERATE` with module-scoped filtering, guarantees **`replay_viewer` (`aiview`) masked read-only coverage across every active module** (`AGENTS.md:173-196`), and guarantees **`security_admin` keeps every active module and may act alone** (PO M4). Nothing below takes effect in code until ratified by the Product Owner.

#### Options for Product Owner selection

1. **Policy role naming and `onboarding_admin` decoupling:**
   - **Option P1 (Recommended):** Add **`role:policy_engineer`** (display name: *Policy Engineer*, matching the PO decision record's `"policy-engineer role"` wording) as the dedicated owner of `policy` reads, policy collection, offline rule-usage uploads, cutover segment/assessment writes, zone-matrix edits/evaluation, and path/topology queries; remove `onboarding_admin` from `PolicyRoutes` so `onboarding_admin` focuses cleanly on device onboarding, discovery, and inventory/configuration collection (`inventory` + `Administration › Device registry`).
   - **Option P2 (Alternative name / transitional overlap):** Name the role `role:policy_admin` and/or retain `role:onboarding_admin` on `POLICY_READ` for one transitional release while directory bindings add the new role.
2. **NOC (`operation_admin`, `operator`) visibility of `Inventory`:**
   - **Option N1 (Recommended — strict single-job module focus):** `operation_admin` and `operator` are entitled to **`operations`** (and `shell` Home/Search/Reports/Scheduled-jobs/Platform-status), NOT `inventory`; `OperationsScreen` reads cluster/device target metadata through the narrow `GET /api/v2/targets/summary` projection (§4.5) so NOC screens never hit `403`.
   - **Option N2 (NOC read-only `Inventory` companion):** Also include `operation_admin` and `operator` on `DEVICE_READ` (`inventory` read-only, zero enrollment/collection writes) so shift operators can open full device/cluster interface, routing, and configuration workspaces from incident links.
3. **UD-6 server-side tightening on `SECURITY_SCAN_SUMMARY_READ` (`ActionRegistry.java:589-590`):**
   - **Option E1 (Recommended — strict UD-6):** Narrow `PROJECT_PLAN_READ` and `SECURITY_SCAN_SUMMARY_READ` (`GET /project-plan`, `GET /api/v2/security/scan-summary/latest`) to **`role:replay_viewer` (`aiview`) only**, matching UD-6 ("CI, e2e, and delivery surfaces never rendered for customer roles").
   - **Option E2:** Restrict `PROJECT_PLAN_READ` to `role:replay_viewer` only, while keeping `SECURITY_SCAN_SUMMARY_READ` readable via CLI/API for `security_admin` (still omitted from customer UI).

**Recommendation:** Ratify **Option P1 (`role:policy_engineer` + clean decoupling from `onboarding_admin`)**, **Option N1 (or N2 if NOC shift teams routinely inspect `Devices` tabs)**, and **Option E1 (strict UD-6 `aiview`-only engineering endpoints)**, with the matrix and 14-action table below.

#### Proposed Target Role × Module Matrix (under Recommended Options P1 + N1 + E1)

| `RoleToken` (9 total) | `inventory` *(Devices, Config, Lifecycle, Compliance)* | `policy` *(Policy, Trace, Changes & P1 install, Rule usage, Zone matrix, Cutover)* | `operations` *(HA/failover, Jobs UI, Health & log findings, Routes R0, Scripts, Diagnostics, Support bundles, PCAP, Sanitizer)* | `recovery` *(Backup fleet, Deviations, Retention & quotas, Recovery & backup jobs)* | `change` *(reserved `ui2-change`, class 3/4 writes)* | `shell` *(Home, Global Search, Reports, Administration, Engineering)* |
|---|---|---|---|---|---|---|
| **`security_admin`** | **FULL (read + admin)** *(explicitly added to `device_read`, `compliance_read`, `compliance_evaluate`; keeps lifecycle catalog, advisory fix decisions, trust/certs; `device_register`/`delete` remain `onboarding_admin` per C3 §4.1 unless PO merges)* | **FULL (read + operate/admin)** *(all policy, trace, topology override/rebuild, cutover R/W/settings, zone matrix R/W/publish/eval, P1 install read)* | **FULL (read + operate/admin)** *(all failover incl. incident release & FGT switch, diagnostics, logs incl. unmasked/ack/suppress, static route R0, scripts R/W/run, support bundles R/W/upload, PCAP incl. raw, sanitizer)* | **FULL (read + anomaly accept)** *(explicitly added to `device_backup_read` + `backup_size_anomaly_accept`; backup archive retrieve/policy writes stay `backup_admin` or shared if PO directs)* | **SOLO AUTHORIZED once contracted (PO M4)** *(`security_admin` acts alone without four-eyes; `NONE` while reserved)* | **Home + Search (all modules) + Reports (incl. `report_raw_view`) + Full Customer Administration** *(engineering surfaces `aiview`-only per UD-6)* |
| **`policy_engineer`** *(new)* | `NONE (403)` | **READ + OPERATE** *(`policy_read/collect/offline_write`, `topology_read`, `path_analysis_read/validate`, `policy_install_read`, `cutover_assessment_read/write`, `zone_matrix_read/zones_read/edit/evaluate`)* | `NONE (403)` | `NONE (403)` | *Candidate writer (optional 2-person approval per PO M4, decided in Step 10)* | **Home + Search (`policy`-filtered) + Reports (`policy` templates) + Admin (`Platform status`, `Scheduled jobs` read; customer pages locked)** |
| **`operation_admin`** | `NONE (403)` *(or **READ-ONLY** under Option N2)* | `NONE (403)` *(move `path_analysis_validate` to `policy_engineer`+`security_admin`+`replay_viewer`, or keep via `operations` diagnostic CLI only)* | **READ + OPERATE + APPROVE** *(failover approve/start/resume/sync/read/readiness, logs collect/read/unmasked/ack/backtest, static route R0 preview/read, scripts read/run/output, diagnostics read/run, support bundles read, PCAP read/run, sanitizer run/revert)* | `NONE (403)` | *Decided in Step 10* | **Home + Search (`operations`-filtered) + Reports (`operations` templates) + Admin (`Scheduled jobs` R/W, `Platform status` read)** |
| **`operator`** | `NONE (403)` *(or **READ-ONLY** under Option N2)* | `NONE (403)` | **READ + RUN** *(failover read/readiness, logs read, static route R0 read, scripts read/run/output, diagnostics read, support bundles read, PCAP read/run, sanitizer run/revert)* | `NONE (403)` | `NONE (403)` | **Home + Search (`operations`-filtered) + Reports (`operations` templates) + Admin (`Scheduled jobs` & `Platform status` read)** |
| **`onboarding_admin`** | **READ + ONBOARD + COLLECT** *(`device_read`, `device_register`, `device_delete`, `device_inventory_collect`, `device_configuration_collect/text_read`, `discovery_run_start/read/import/acknowledge`, `compliance_read`)* | `NONE (403)` *(decoupled to `policy_engineer` under Option P1)* | `NONE (403)` *(fix `system-log-measurements` action artifact)* | `NONE (403)` *(move `/devices/*/secrets/*` enrollment routes to `shell` Admin registry)* | `NONE (403)` | **Home + Search (`inventory`-filtered) + Reports (`inventory` templates) + Admin (`Device registry` enrollment/exclusions/SSH trust read)** |
| **`compliance_admin`** | **READ + EVALUATE** *(`device_read`, `compliance_read`, `compliance_evaluate`)* | **READ + ZONE MATRIX** *(`policy_read` read-only, `topology_read`, `path_analysis_read`, `policy_install_read`, `cutover_assessment_read`, all 6 `zone_matrix_*` incl. exclusive `zone_matrix_reference_confirm`)* | `NONE (403)` | `NONE (403)` | `NONE (403)` | **Home + Search (`inventory`+`policy`-filtered) + Reports (compliance & ZM-01 templates) + Admin (`Platform status`, `Scheduled jobs` read)** |
| **`backup_admin`** | `NONE (403)` *(reads target list via `shell` `/api/v2/targets/summary`, §4.5)* | `NONE (403)` | `NONE (403)` *(reads/reconciles backup jobs via `shell` `/api/v2/jobs*` filtered to backup job types, §4.5)* | **FULL (read + operate/retrieve/policy)** *(`device_backup_read` + all 7 backup collect/target/retrieve/policy/quota/orphan-delete/baseline actions)* | `NONE (403)` | **Home + Search (`recovery`-filtered) + Reports (`RPT-03` backup templates) + Admin (`Scheduled jobs` & `Platform status` read)** |
| **`viewer`** | **READ-ONLY** *(`device_read`, `compliance_read`)* | **READ-ONLY** *(`policy_read`, `topology_read`, `path_analysis_read`, `policy_install_read`, `zone_matrix_read`, `cutover_assessment_read`)* | **READ-ONLY** *(`cp_failover_read`, `static_route_read`, `support_bundle_read`, `fmg_diagnostic_read`, `script_read`; no sanitizer, no raw logs/PCAP)* | **READ-ONLY** *(`device_backup_read` — posture/entries/deviations metadata only, zero archive bytes)* | `NONE (403)` | **Home + Search (all 4 modules) + Reports (`report_read` + `report_generate` non-raw) + Admin (`Scheduled jobs` & `Platform status` read)** |
| **`replay_viewer` (`aiview`, always masked)** | **MASKED READ-ONLY (+ PO-ratified CLASS_0 collect/discovery starts)** *(`device_read`, `compliance_read`, `discovery_run_read` counts-only, + `device_inventory_collect`, `device_configuration_collect`, `discovery_run_start`)* | **MASKED READ-ONLY (+ PO-ratified CLASS_0 collect/validate)** *(`policy_read`, `topology_read`, `path_analysis_read`, `policy_install_read`, `zone_matrix_read`, `cutover_assessment_read`, + `policy_collect`, `path_analysis_validate`)* | **MASKED READ-ONLY (+ PO-ratified CLASS_0 readiness/diag/PCAP)** *(`cp_failover_read`, `fmg_diagnostic_read`, `script_read` [no body], `static_route_read/preview`, `support_bundle_read`, `system_log_read`, `packet_analysis_read`, + `cp_readiness_start`, `fmg_diagnostic_run`, `system_log_measure_start`, `packet_analysis_run`; **no Data sanitizer**, no failover writes)* | **MASKED READ-ONLY** *(`device_backup_read` — masked posture/deviations/quotas/entries metadata only; zero archive retrieve, zero collect/policy writes)* | **`NONE` (strictly prohibited)** | **Home + Search (all 4 modules, masked) + Reports (masked only, never `report_raw_view`) + Admin (masked status + optional `UI2_AIVIEW_READONLY_ADMIN` settings reads) + Exclusive Engineering surfaces (`Delivery plan`, `Security scans`, `BuildBadge`, pilot telemetry per UD-6)** |

#### Proposed Mapping of the 14 `Optional.empty()` Actions + Search, Reports, and Route Splits

| # | Current `Optional.empty()` Action (or widened action) | Current Route Class(es) | Target `ProductModuleId` & `RouteKind` (with required split where overloaded) | Proposed Explicit `RoleToken` Set |
|---:|---|---|---|---|
| 1 | `device_read` *(overloaded across 4 route classes today)* | `DevicesRoutes`, `ConfigurationRoutes`, `ComplianceRoutes`, `PlatformRoutes` | **Split into 3 explicit actions:**<br>• `device_read` on `DevicesRoutes` & `ConfigurationRoutes` → **`inventory` (`DOMAIN`)**<br>• `compliance_read` (6 GETs) & `compliance_evaluate` (`POST /compliance/evaluate`) on `ComplianceRoutes` → **`inventory` (`DOMAIN`)**<br>• `estate_shell_read` on `GET /api/v2/job-window` & `GET /api/v2/estate/as-of` (`PlatformRoutes`) → **`shell` (`SHELL`)** | • `device_read`: `security_admin`, `onboarding_admin`, `compliance_admin`, `viewer`, `replay_viewer` *(+ `operation_admin`, `operator` if Option N2)*<br>• `compliance_read`: same as `device_read`<br>• `compliance_evaluate`: `security_admin`, `compliance_admin`, `replay_viewer` *(read-only stored-evidence re-evaluation)*<br>• `estate_shell_read`: all **9** authenticated roles |
| 2 | `discovery_run_read` | `DevicesRoutes` (`GET /discovery/runs/*`) | **`shell` (`SHELL`)** *(or `inventory` `DOMAIN` with `Admin › Device registry` discovery modal)* | `security_admin`, `onboarding_admin`, `viewer`, `replay_viewer` *(status & counts only for `replay_viewer`)* |
| 3 | `ssh_trust_read` | `DevicesRoutes` (`GET /api/v2/ssh-trust`) | **`shell` (`SHELL`)** *(relocated to `PlatformRoutes`; powers `Admin › Device registry › SSH trust` & read-only host-key banner in `shared-domain/SshHostKeyPanel`)* | `security_admin`, `onboarding_admin`, `operation_admin`, `operator`, `viewer`, `replay_viewer` *(masked)* |
| 4 | `topology_read` | `PolicyRoutes` (`GET /api/v2/topology*`) | **`policy` (`DOMAIN`)** | `security_admin`, `policy_engineer`, `compliance_admin`, `viewer`, `replay_viewer` |
| 5 | `path_analysis_read` | `PolicyRoutes` (`POST /api/v2/path-analysis/query`) | **`policy` (`DOMAIN`)** | `security_admin`, `policy_engineer`, `compliance_admin`, `viewer`, `replay_viewer` |
| 6 | `policy_install_read` | `PolicyRoutes` (`GET /api/v2/operations/policy-install/status`) | **`policy` (`DOMAIN`)** | `security_admin`, `policy_engineer`, `compliance_admin`, `viewer`, `replay_viewer` |
| 7 | `device_backup_read` | `BackupRoutes` (7 GET routes) | **`recovery` (`DOMAIN`)** | `security_admin`, `backup_admin`, `viewer`, `replay_viewer` *(masked posture/metadata only)* |
| 8 | `fmg_diagnostic_read` | `OperationsRoutes` (5 `GET /api/v2/diagnostics*` routes; also re-map `GET /api/v2/diagnostics/system-log-measurements` off `policy_read` onto `fmg_diagnostic_read` / `system_log_read`) | **`operations` (`DOMAIN`)** | `security_admin`, `operation_admin`, `operator`, `viewer`, `replay_viewer` *(masked)* |
| 9 | `script_read` | `OperationsRoutes` (4 `GET /api/v2/scripts*` routes) | **`operations` (`DOMAIN`)** | `security_admin`, `operation_admin`, `operator`, `viewer`, `replay_viewer` *(masked metadata, never script body)* |
| 10 | `job_log_read` | `PlatformRoutes` (5 `GET /api/v2/jobs*` routes) | **`shell` (`SHELL`)** *(filtered server-side by caller's `entitled_modules` job families — §4.5)* | All **9** authenticated roles *(each sees only jobs belonging to its entitled modules)* |
| 11 | `notifications_read` | `PlatformRoutes` (`GET /notifications`) | **`shell` (`SHELL`)** | All **9** authenticated roles |
| 12 | `scheduled_jobs_read` | `PlatformRoutes` (`GET /api/v2/config/scheduled-jobs`) | **`shell` (`SHELL`)** | All **9** authenticated roles *(read-only schedule visibility; `scheduled_jobs_set` stays `security_admin` + `operation_admin`)* |
| 13 | `system_status_read` | `PlatformRoutes` (`GET /api/v2/system/pods`, `/storage`, `GET /api/v2/overview`) | **`shell` (`SHELL`)** *(`GET /api/v2/overview` filters attention cards by `entitled_modules`; `/system/pods` filters out `ui2-e2e`/CI pods for non-`replay_viewer` per UD-6)* | All **9** authenticated roles |
| 14 | `project_plan_read` | `PlatformRoutes` (`GET /project-plan`) | **`shell` (`SHELL`)** *(engineering surface — UD-6)* | **`replay_viewer` (`aiview`) only** *(Option E1; `403` and hidden in rail for all customer roles)* |
| — | **`global_search_read`** *(widened from `onboarding_admin`-only)* | `PlatformRoutes` (`GET /api/v2/search`) | **`shell` (`SHELL`)** *(mandatory server-side slice filtering by `entitled_modules` + `aiview` masking)* | All **9** authenticated roles |
| — | **`report_read` & `report_generate`** *(widened from 4 roles)* | `ReportingRoutes` (split from `ToolsRoutes`: `/api/v2/reports/*`) | **`shell` (`SHELL`)** *(catalogue, preview, generate & history filtered server-side to templates whose source module is in the caller's `entitled_modules`; **`report_raw_view` stays `security_admin` only and never `replay_viewer`**)* | All **9** authenticated roles *(or `report_read`-only for `viewer` if PO prefers)* |

### 4.5 Cross-module read boundary under HTTP 403

To ensure single-module roles (`backup_admin`, `policy_engineer`, `operation_admin`, `operator`) never fail with HTTP `403` on legitimate cross-cutting UI widgets while keeping domain endpoints strictly fenced:

1. **Target picker summary (`BackupScreen.tsx:49` and `OperationsScreen.tsx:102` vs `GET /devices`):**
   - `GET /devices` and `GET /devices/*` remain `ProductModuleId.INVENTORY` (`RouteKind.DOMAIN`), returning `403` to roles without `inventory`.
   - Step 2 adds a narrow `RouteKind.SHELL` endpoint **`GET /api/v2/targets/summary`** in `PlatformRoutes` (action `TARGET_SUMMARY_READ`, admitting any role entitled to `inventory`, `operations`, or `recovery`, masked via `PrivacyMaskingResponseBodyAdvice`), returning only `{device_id, display_name, vendor_hint, role, cluster_member_ref, ha_peer_unconfirmed, backup_capable}` — zero hardware/interface/configuration/advisory payloads. `BackupScreen` and `OperationsScreen` switch from `listDevices()` to `listTargetSummaries()`.
2. **Shared job-engine endpoints (`/api/v2/jobs*` and `GET /api/v2/job-window` in `PlatformRoutes.java:18,55-62`):**
   - While the full **Jobs** workspace UI leaf (`operations-jobs`) belongs to `operations`, the 8 `/api/v2/jobs*` endpoints and `GET /api/v2/job-window` remain **`ProductModuleId.SHELL` (`RouteKind.SHELL`)** in `PlatformRoutes` because Recovery (`backup_admin`, holding `JOB_RECONCILE` and `JOB_TRANSCRIPT_READ`), Policy (`PolicyScreen` collection transcript), and Inventory inspect their own module jobs.
   - `JobLogController` filters `/api/v2/jobs`, `/facets`, `/stats`, `/export.csv`, and `/jobs/*/transcript*` server-side to `job_type` families belonging to the caller's `entitled_modules` (`security_admin`, `viewer`, and `replay_viewer` see all families; `backup_admin` sees backup job families only; `operations` roles see operational/collection families).
3. **Event-trigger status badge on Policy Manager › Changes (`OperationsRoutes.java:127`):**
   - All 12 `/api/v2/event-trigger/*` routes (5 GETs + 7 writes) move from `OperationsRoutes` to `PlatformRoutes` (`ProductModuleId.SHELL`, `Administration › Fleet setup › Collection and intake`).
   - Rather than having `product-modules/policy/` call `/api/v2/event-trigger/status` (`SYSTEM_LOG_READ`, which `policy_engineer` lacks), `GET /api/v2/changes/feed` (`PolicyRoutes`) embeds an identity-free 3-field `event_trigger_summary` (`{enabled: boolean, halted: boolean, active_sources_count: int}`) so Policy Manager displays the quiet intake-state badge with zero cross-module API dependency.

---

## 5. Writes and the reserved Change module (`ui2-change`)

### 5.1 Single write boundary (PO M1, M4; Phase 2 D3; Council S4/D5)

- **Every class 3 / class 4 device-writing surface sits exclusively in the `change` module, 1:1 with the `ui2-change` runtime unit (`NEVER_GENERAL`).** This includes:
  - **Policy installation** (future P2 verify / P3–P4 install execution),
  - **Static routes** (future R1 static-route add/delete),
  - **Future rule disable / delete / policy object modification**.
- **Read-only / analysis modules stop at a proposed-change record (Step 10 capability only).** Policy Manager, Operations, Inventory, and Recovery MUST NEVER host class 3/4 execution buttons, forms, or write credentials. Once Step 10 (`change` write contract) is frozen and built — and **never before Step 10** — initiating a change from Policy Manager (e.g., disabling an unused rule) or Operations (e.g., proposing a static route from R0 preview) will create or link an immutable **proposed-change record** (carrying opaque entity IDs, target revision pin, and `correlation_id`) and hand off via a deep link into **Change**. Steps 1–9 build zero proposed-change creation endpoints or UI controls.
- **Current read-only surfaces stay read-only:** Today's P1 Policy installation monitoring (`GET /api/v2/operations/policy-install/status` in Policy Manager) and R0 Static routes preview (`POST/GET /api/v2/operations/static-route/preview` in Operations) issue zero write commands and contain zero write controls.
- **Existing class 1 and scheduled-script boundaries unchanged (Phase 2 D3; `AGENTS.md:451-466`):**
  - Existing PO-authorized class 1 controlled recovery writes (`RB.x` backup collect/retrieve in `ui2-backup` / Recovery) and HA failover execution (`ui2-failover` / Operations, governed by `PO_DECISION_RECORD_2026_10_06_FAILOVER_EXECUTION_ESTATE.md` and per-vendor failover contracts) remain in their owning units.
  - Separately, scheduled script execution (`ui2-script-runner` / Operations) remains governed by PO Amendment 2026-09-22 (`PO_DECISION_RECORD_2026_09_22_SCHEDULED_DEVICE_WRITES_FROM_SCRIPTS.md` — named target, named actor + write-authorized credential ref, pre/post ledgering, gated `RB.x`-kind per-vendor contract, and per-target `writes: allowed` set by `security_admin`; class 2+ excluded).

### 5.2 Approval model (PO M4)

- **`security_admin` may act alone:** A `security_admin` actor may propose, approve, and execute a contracted class 3/4 change without a second approver (PO M4 explicitly overrides the mandatory four-eyes default proposed by the council and Neon).
- **Optional per-role two-person approval:** For any other role or sub-team granted class 3/4 write rights in the future, two-person (four-eyes, `requester != approver`) approval is an **optional, per-role configurable setting** enforced server-side.
- **Open item (Council D6):** The exact non-`security_admin` roles eligible for class 3/4 proposal, approval, and execution (and default two-person setting per role) require a PO decision when the Change write contract is drafted.

### 5.3 Hard prohibition until contracted (AGENTS.md + PO M4)

> [!CAUTION]
> **Class 3 and class 4 writes remain strictly prohibited.** Nothing in this contract authorizes any class 2, 3, or 4 device command, write credential, or `ui2-change` deployment. Before any class 3/4 write surface leaves reserved status, it requires:
> 1. A dedicated **PO decision record** *(note: for R1 single static IPv4 route add/delete, `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`, RATIFIED, `AGENTS.md:468-471`, already records the PO's scope conditions; P2–P4 policy installation, rule disable/delete, and any other class 3/4 write still require their own dedicated PO decision record)*,
> 2. A **FROZEN write contract** under `ui2-change` specifying revision pin, per-target allowlist, env lock + audited DB kill switch, `OUTCOME_UNKNOWN` quarantine, separate ServiceAccount & egress NetworkPolicy, separate write-credential key custody, and an ArchUnit fence restricting `CLASS_3_CONFIGURATION_WRITE` / `CLASS_4_POLICY_DEPLOYMENT` command gates exclusively to `ui2-change`,
> 3. Per-literal **network-device command gate entries** backed by official vendor documentation research, and
> 4. **Real-environment validation**.

---

## 6. Cross-module deep links and canonical route schema (Council S3, D-7)

### 6.1 Opaque identifier law (AGENTS.md + Council S3)

- Cross-module URLs and deep links **MUST carry opaque record IDs only**: `device_id` (and legacy alias `device` on Compliance), `cluster_ref`, `policy_id`, `container_id`, `rule_id` (`rule`), `job_id` (`job`), `artefact_id` (`artefact`), `control_id` (`control`), `segment_id` (`segment`), `assessment_id` (`assessment`), `proposal_id`, `case_id`, `bundle_id`, `run_id` (`run`), `source_id`, `script_id`, `correlation_id`.
- **Prohibited in URLs:** raw hostnames, customer names, management/HA IP addresses, serial numbers, rule names, usernames, or free-text credentials/notes.

### 6.2 Anti-confused-deputy law and mandatory 403 hand-off test (Council S3)

- A cross-module deep link is an **untrusted navigation pointer**, never an authorization token or data transport.
- `RouteActionGate.java:101` currently reads `target_ref` from the request query string for general actions; cross-module hand-offs MUST NOT rely on query-string `target_ref` to bypass or pre-authorize target access.
- On landing in target module `B` from source module `A`:
  1. Target module `B` **re-authorizes the actor server-side** through `RouteActionGate` (module entitlement check + `GateChain` E1–E6 for the target action).
  2. Target module `B` **reloads the referenced entity freshly from the server** using the opaque ID and applies the actor's own masking projection (`PrivacyMaskingResponseBodyAdvice`).
  3. Any `&from=<ProductModuleId>` parameter is **presentation-only** (renders a quiet return link such as `← Back to Recovery`) and is validated against the unified 6-value `ProductModuleId` enum `{inventory, policy, operations, recovery, change, shell}`; it is never read by authorization logic.
- **Mandatory 403 hand-off test:** An automated backend + frontend test MUST prove that when a role entitled to module `A` but lacking the target module/action in module `B` (e.g., `backup_admin` following a link to Policy Manager or `compliance_admin` following a link to Recovery or Operations) requests the target route, the server returns **HTTP `403`** with zero entity payload and logs a refused `authz_decisions` row tagged with module `B`, and the frontend renders the fail-closed Restricted view.

### 6.3 Unified route and deep-link schema v1 (Council D-7)

One versioned schema (`schema_version: 1`) owned in `ui2/frontend/src/contracts/links.ts` (mirrored in backend route-schema contract tests) defines every canonical address and cross-module hand-off, aligned 1:1 with the flat rail entries in §2.1:

| Target owner (`ProductModuleId`) | Canonical path shape | Allowed opaque ID params | Allowed sub-view & filter params | Legacy addresses kept permanently valid |
|---|---|---|---|---|
| `shell` (Home) | `/home` | — | — | `/`, `?screen=overview` |
| `shell` (Reports) | `/reports` | `run`, `assessment_id` | `tab`, `template`, `category` | `?screen=reports` |
| `shell` (Admin) | `/admin/registry`, `/admin/collection`, `/admin/access`, `/admin/platform`, `/admin/platform-status`, `/admin/audit`, `/admin/product` *(`aiview` only)* | — | `section` (`scheduled-jobs\|event-trigger` on `collection`; existing section slugs on `registry`, `access`, `platform`) | `?screen=administration&tab=<page>&section=<slug>`, `?screen=administration&tab=scheduled-jobs`, **`?screen=operations&tab=event-trigger`**, `?screen=operations&tab=platform-status\|schedules`, `?screen=operations&tab=health&focus=platform`, `?screen=administration&tab=system`, `?screen=administration&tab=platform&section=system\|scheduled-jobs`, all 12 `LEGACY_ADMIN_TABS` |
| `inventory` | `/m/inventory/devices`, `/m/inventory/devices/<device_id>`, `/m/inventory/lifecycle`, `/m/inventory/compliance` | `device_id`, `device` *(Compliance device scope)*, `cluster_ref`, `control` | `tab`, `config_tab`, `view`, `section` (`controls\|firewalls\|gaps`), `focus`, `framework`, `vendor`, **`inventory_age`**, `form`, `scope`, `problems`, `hotfix_level`, `sw_version`, `sw_major`, `hw_model`, `change_state`, `cluster_diff`, `log` | `?screen=inventory`, **`?screen=devices`**, `/devices/<id>`, `?screen=configuration`, `?screen=inventory&view=lifecycle`, `?screen=compliance`, `/compliance` |
| `policy` | `/m/policy/rules`, `/m/policy/trace`, `/m/policy/changes`, `/m/policy/rule-usage`, `/m/policy/zone-matrix`, `/m/policy/cutover` | `source_id`, `policy_id`, `container_id`, `rule`, `device_id`, `segment`, `assessment` | `tab`, `mode` (`path\|lookup` on `trace`; `auto\|rule\|policy` on `rule-usage`), `view` (`feed\|policy\|install` on `changes`) | `?screen=policy`, `?screen=policy&tab=changes\|lookup\|offline\|offline-analysis\|installation`, `?screen=trace`, `?screen=path_analysis`, `?screen=changes`, `?screen=operations&tab=policy-install`, `?screen=rule_usage`, `?screen=offline_analysis`, `?screen=zone_matrix`, `?screen=cutover` |
| `recovery` | `/m/recovery/fleet`, `/m/recovery/deviations`, `/m/recovery/retention`, `/m/recovery/jobs` | `artefact`, `device_id`, `job` | `section` | `?screen=backups`, `/backups` |
| `operations` | **6 flat rail paths:** `/m/operations/ha`, `/m/operations/jobs`, `/m/operations/health`, `/m/operations/automation`, `/m/operations/diagnostics`, `/m/operations/forensics` | `cluster_ref`, `device_id`, `job`, `script_id`, `case_id`, `bundle_id` | `tab` (`routes\|scripts` on `automation`; `diagnostics\|support-bundles` on `diagnostics`; `packet-analysis\|sanitizer` on `forensics`; `metrics\|log-fleet-findings\|log-rare-events` on `health`), `view` (7 PCAP investigation tabs; `sanitize\|revert` on sanitizer), `state`, `job_type`, `since_hours`, **`q`** | `?screen=operations` (`tab=ha\|jobs\|queue\|history\|health\|routes\|script-execution`), `?job=<id>`, **`?screen=administration&job=<id>`**, `?screen=administration&tab=job-logs`, `?screen=diagnostics`, `?screen=operations&tab=diagnostics`, `?screen=support_bundles`, `?screen=packet_analysis`, `?screen=sanitizer`, `?screen=administration&tab=platform&section=log-fleet-findings\|log-rare-events` |
| `change` *(reserved)* | `/m/change/proposals`, `/m/change/proposals/<proposal_id>` | `proposal_id` | — | None until Change contract freezes |

Common optional hand-off query params allowed on any canonical route: `from=<ProductModuleId>` (validated against `{inventory, policy, operations, recovery, change, shell}`; breadcrumb only) and `correlation_id=<uuid>` (audit correlation only, UUID-validated).

**Contract-test rule:** Cross-module links MUST be constructed exclusively through typed builders in `contracts/links.ts`; raw cross-module `?screen=` string literals inside `src/product-modules/*` are rejected by static test, and a contract test verifies every builder output matches the target module's registered route schema.

---

## 7. Single audit ledger and masking architecture test (Council S8, S9)

### 7.1 One audit ledger with module tag and correlation ID (Council S9)

- **Single ledger:** Overwatch retains **one** central `audit_log` (write-revoked from runtime DB roles; written only via `ui2_migrate` `SECURITY DEFINER` triggers/RPCs) and one `authz_decisions` log. Per-module audit tables are prohibited.
- **Module tag (`product_module`):** Every new audit event and authorization decision records `product_module` from the unified 6-value `ProductModuleId` enum `{inventory, policy, operations, recovery, change, shell}`, derived server-side from the route's `ModuleRoutes.moduleOf` → `ProductModuleMapping` (never trusted from client input; `shell` audit rows carry their concrete action/route such as `report_*` vs `role_binding_*` for fine-grained filtering).
- **Correlation ID (`correlation_id`):**
  - Every cross-module hand-off (Step 10 proposed-change creation, job submission triggered from another module, report generation, or operator navigation carrying a validated UUID `X-Overwatch-Correlation-Id` header) persists and propagates one opaque UUID `correlation_id`.
  - `AuditLogQueryService` (`GET /audit-logs`) supports filtering by `product_module` and `correlation_id` so one query reconstructs an entire cross-module chain (e.g., Policy Manager → Change proposal → execution → Recovery backup check).
  - For `replay_viewer`, audit projections remain governed by `AuditPresentationAllowlist` and `AuditRedactionPolicy` (no raw identifiers or unmasked actors).

### 7.2 Mandatory masking architecture test (Council S8)

- All browser traffic passes through `ui2-service`'s single masking funnel: `PrivacyMaskingResponseBodyAdvice` + `TopologyNamePseudonymizer` + `SubnetPreservingIpMasker` (for `IS_REPLAY_VIEWER_ATTRIBUTE == true`), emitting `X-Nexus-Masked: true`.
- **Architecture test requirement (`ReplayViewerResponseMaskingArchTest`):** To prevent any module team from adding a new controller response type that silently bypasses masking or double-masks an already-masked projection:
  1. Scan every Spring `@RestController` / `@RequestMapping` handler whose route in `ModuleRoutes.ACTION_ID_BY_ROUTE` resolves to an `ActionRegistry` action admitting `RoleToken.REPLAY_VIEWER` (explicitly, via `AIVIEW_READONLY_ADMIN_READS`, or via any remaining open shell action).
  2. Resolve the handler's concrete response DTO type(s) (unwrapping `ResponseEntity`, collections, `Optional`).
  3. Assert each response type is explicitly covered in one of three verified ways:
     - **(a) Self-masking wrapper**: explicitly checked in `PrivacyMaskingResponseBodyAdvice` with a fail-closed `if (!dto.masked()) throw new IllegalStateException(...)` guard (matching `IpSearchResponse`, `ChangeFeedResponse`, `EstateAsOfResponse`, `EventTriggerStatusResponse`); OR
     - **(b) Generic advice-masked DTO**: accompanied by a registered `aiview` masking test asserting synthetic raw hostnames, IPs, serials, and usernames are pseudonymized/redacted and `X-Nexus-Masked: true` is present; OR
     - **(c) Audited identity-free primitive/count DTO**: explicitly allowlisted in the test with an automated field-type check proving it carries only numeric counts, booleans, enums, or opaque IDs (no free-text strings).
  4. Any new `replay_viewer`-reachable endpoint or response type lacking coverage **fails `:architecture-tests:test`**.

---

## 8. Frontend modular SPA architecture (PO M2, Council D-2)

### 8.1 One modular single-page application

- **One SPA, one Vite build, one static bundle served by `ui2-service`** (`classpath:/static/assets/`).
- **One origin, one session (`ui2_session` HttpOnly cookie), one CSRF scheme (`X-CSRF-Token` + `Origin` in `RouteActionGate`), one masking point.**
- **Explicitly rejected:** separate standalone frontend apps, separate origins, and runtime micro-frontends / Module Federation (breaks MUI/Emotion singletons, widens CSP/script attack surface, duplicates auth/masking, and contradicts single-image deployment).
- **Same-origin CSP prerequisite (Council Q7):** Audit and tighten `NexusSecurityHeadersFilter.java` to enforce a strict same-origin Content-Security-Policy with no remote script origins before shipping the modular shell.

### 8.2 Folder structure: separating runtime API slices (`src/modules/`) from product UI modules (`src/product-modules/`)

`ui2/frontend/tests/moduleMap.test.ts:73-81` asserts that `ui2/frontend/src/modules/*` matches the exact set of backend code/route slices declared in `ui2/MODULE_MAP.yaml` (`policy`, `backup`, `devices`, `configuration`, `compliance`, `operations`, `tools`, `platform-shared` — updated in lock-step in Step 2 when `reporting` and `sanitizer` split out of `tools`). To avoid colliding runtime code-slice directories (`backup/`, `devices/`, `configuration/`, `compliance/`) with product-module UI trees (`recovery/`, `inventory/`) — and to keep `shell` surfaces (`Reports`, `Administration`) out of business-module folders — UI layers split cleanly as follows:

```text
ui2/frontend/src/
├── ui-kit/             # Pure design-system primitives & formatters (M3/v2 tokens, ScreenHeader,
│                       # DataTable, KpiCard, StatusPill, M3Widgets, States, Charts, Icon, Timestamp,
│                       # DetailDrawer, FilterToolbar, RuleDiff, SelectField, PresentedText,
│                       # format/bytes/time/tone/freshness). Zero auth/routing/API/module imports.
├── contracts/          # ProductModuleId enum, ModuleManifest interface, typed cross-module link
│                       # builders (links.ts, schema v1), narrow shared target/job DTO types.
├── modules/            # Backend runtime/route API client slices ONLY (1:1 with ui2/MODULE_MAP.yaml
│   └── <code_module>/  # api.ts, verified by moduleMap.test.ts; re-exported via auth/adminApi.ts
│                       # during migration). Zero React screens or UI state.
├── shared-domain/      # Audited cross-module domain widgets backed by shell_platform APIs:
│                       # JobTranscriptDrawer.tsx (/jobs/*/transcript), SshHostKeyPanel.tsx (read-only
│                       # host-key posture; settings write mode stays in app-shell/admin/),
│                       # AddDeviceDialog.tsx & ChangeCredentialsDialog.tsx (enrollment/credential modals).
│                       # Zero imports from product-modules/*.
├── app-shell/          # AuthGate, SessionContext, apiClient (CSRF/masking), JobWindow,
│   ├── Home/           # BusinessHoursConfirmProvider, ModuleSwitcher, NavigationRail (flat active rail),
│   ├── reports/        # GlobalSearch, RailFooter (MaskChip, PlatformHealthIndicator), navModel.ts,
│   └── admin/          # legacyRoutes.ts, urlParams.ts, Home, Shell Reports, Shell Administration.
└── product-modules/
    ├── inventory/      # Devices & Config workspace, Lifecycle & security, Compliance + manifest.ts + tests/
    ├── policy/         # Policy, Trace, Changes & install (P1), Rule usage, Zone matrix, Cutover + manifest.ts + tests/
    ├── operations/     # HA & failover, Jobs, Device health (+ log findings/rare events), Automation & routes
    │                   # (R0 routes + scripts), Diagnostics & support, Forensic tools (PCAP + sanitizer) + tests/
    ├── recovery/       # Backup fleet, Deviations, Retention & quotas, Recovery & jobs + manifest.ts + tests/
    └── change/         # Reserved empty placeholder (unmounted until Step 10 Change write contract freezes)
```

### 8.3 Import fence (enforced by static test)

An automated test (`moduleBoundary.test.ts`, enforced in Vitest and CI) scans every `.ts`/`.tsx` import under `ui2/frontend/src/`:

| Source layer | Allowed internal imports | Forbidden imports |
|---|---|---|
| `ui-kit/**` | `ui-kit/**`, `theme/**`, `brand/**`, third-party UI libs | `contracts/**`, `modules/**`, `shared-domain/**`, `app-shell/**`, `product-modules/**`, `auth/**` |
| `contracts/**` | `contracts/**` | `ui-kit/**`, `modules/**`, `shared-domain/**`, `app-shell/**`, `product-modules/**`, `auth/**` |
| `modules/<code_module>/api.ts` | `app-shell/apiClient` (or `auth/apiClient` barrel), `contracts/**` | `ui-kit/**`, `shared-domain/**`, `product-modules/**`, other `modules/<other>/**` |
| `shared-domain/**` | `shared-domain/**`, `ui-kit/**`, `contracts/**`, `app-shell/apiClient`, `app-shell` hooks (`SessionContext`, `BusinessHoursConfirmProvider`), `modules/platform-shared/api` (+ `ssh-trust`/enrollment actions) | **Any `product-modules/**`**; `app-shell/{Home,reports,admin}/**` |
| `app-shell/**` | `ui-kit/**`, `contracts/**`, `shared-domain/**`, `app-shell/**`, `modules/*/api`, `auth/**`, lazy `product-modules/*/manifest` registration only | Direct imports of internal `product-modules/<M>/**` screens, components, or state |
| `product-modules/<M>/**` | Own `product-modules/<M>/**`, `ui-kit/**`, `contracts/**`, `shared-domain/**`, **`app-shell/apiClient`**, approved `app-shell` hooks (`SessionContext`, `urlParams`, `JobWindow`, `BusinessHoursConfirmProvider`), and **`<M>`'s mapped `modules/<code_module>/api` slices + `modules/platform-shared/api`** (`targets/summary`, `jobs*`, `job-window`) | **Any `product-modules/<N>/**` where `N != M`**; unmapped `modules/<other_code_module>/api`; `app-shell/{Home,reports,admin}/**`; raw cross-module `?screen=` link strings |

### 8.4 Per-module type-check, unit test, and e2e test scope (Council D-2)

- **Type-check:** TypeScript project references (`tsconfig.json` per layer and per `product-modules/<M>/`, built via `tsc -b`) so editing one product module type-checks only that module plus the composition root unless `ui-kit`, `contracts`, `shared-domain`, or `app-shell` changed.
- **Unit tests:** Vitest workspace configuration scoped by `product-modules/<M>/` (integrated into `tools/delivery/pretest_scope.py` via `product_module` annotations in `ui2/MODULE_MAP.yaml`) so a single-module edit runs that module's Vitest suite + `moduleBoundary.test.ts` + `navModuleCoverage.test.ts`, while shared-layer edits run the full frontend suite.
- **E2E tests:** Playwright specs tagged by module (`@mod-inventory`, `@mod-policy`, `@mod-operations`, `@mod-recovery`, `@shell`); per-ship runs execute touched module tags + a short shell smoke set, while the full suite runs nightly.
- **Chunking & gates:** One Vite build emitting lazy chunk groups per `product-modules/<M>/`; `tests/test_html_render_harness.py`, `NoRoleConditionalRenderingInFrontendTest`, `moduleMap.test.ts`, and `Ui2ArchitectureTest` (DIR-10) remain mandatory gates.

---

## 9. Ordered implementation steps

Each step is designed to **ship alone** on its own lane with zero lost capability and permanent backward compatibility for existing URLs. Phase 2 backend independence Steps 1–4b (`MODULE_INDEPENDENCE_PHASE2_2026_12_07.md`) proceed independently without waiting on this sequence.

| Step | Scope & deliverable | Touched area | Risk | Requires PO decision / gate |
|---:|---|---|---|---|
| **1** | **Design language v2 & module contract freeze:** Resolve `UI_DESIGN_LANGUAGE_V2.md` §3.2 rail collapse breakpoint, ratify §4.4 Role × Module matrix & 14-action mapping, and freeze `UI_DESIGN_LANGUAGE_V2.md` + `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` (amending `NAVIGATION_REDESIGN_2026_11_12.md`). | Docs only | Low | **YES — PO decisions on `UI_DESIGN_LANGUAGE_V2.md` §3.2 & this contract's §4.4 + PO freeze of both documents.** |
| **2** | **RBAC & route-ownership cleanup:** Add `role:policy_engineer` (decouple Policy from `onboarding_admin`); replace all **14** `Optional.empty()` actions with explicit role-mapped actions (splitting `device_read` into `device_read`, `compliance_read`/`compliance_evaluate`, and `estate_shell_read`); widen `GLOBAL_SEARCH_READ` and `REPORT_READ`/`REPORT_GENERATE` with server-side `entitled_modules` filtering; apply UD-6 `aiview`-only gating on `PROJECT_PLAN_READ`/`SECURITY_SCAN_SUMMARY_READ`; add `GET /api/v2/targets/summary`, `/api/v2/jobs*` module filtering, and `event_trigger_summary` on `/api/v2/changes/feed` (§4.5); relocate the **24** Admin config/event-trigger routes from `OperationsRoutes`, registry/trust routes from `DevicesRoutes`, and 2 secret-ref routes from `BackupRoutes` to `PlatformRoutes`, and split `reporting`/`sanitizer` out of `tools` in `ModuleRoutes`, `MODULE_MAP.yaml`, `moduleMap.test.ts`, and route goldens. | Java (`platform-core`, `service`), `MODULE_MAP.yaml`, `moduleMap.test.ts` | Medium | **YES — ratified §4.4 PO decision (Step 1) + FROZEN RBAC/security amendment.** |
| **3** | **Derived server-side module entitlement & 403 gate:** Implement unified `ProductModuleId` + `RouteKind` (`DOMAIN`, `CAPABILITY_PROBE`, `SHELL`) in `ProductModuleMapping` and mechanical derivation; delete `SessionStatusController.collectPlanes()` suffix fallback and emit `entitled_modules` + shell capability flags in `GET /session/status`; enforce `403 MODULE_ACCESS_DENIED` in `RouteActionGate`; add `ModuleEntitlementDerivationTest` and cross-module 403 tests. | Java (`platform-core`, `service`, `architecture-tests`) | Medium | **Covered by FROZEN contract (Steps 1–2).** |
| **4** | **Audit module tag, correlation ID & masking architecture test:** Add unified 6-value `product_module` and UUID `correlation_id` to `audit_log` / `authz_decisions` (Flyway migration reserved via `reserve-migration.sh`) and `GET /audit-logs` filters; add `ReplayViewerResponseMaskingArchTest` covering every `replay_viewer`-reachable response type; verify strict same-origin CSP (`NexusSecurityHeadersFilter`). | Java (`persistence`, `service`, `architecture-tests`) | Medium | **YES — PO approval for DB migration (and `ui2_apply_module_role_grants()` alignment).** |
| **5** | **Frontend modularization (zero visual change):** Split `src/shell/` into `src/ui-kit/`, `src/contracts/` (schema v1), `src/shared-domain/` (`JobTranscriptDrawer`, `SshHostKeyPanel`, `AddDeviceDialog`, `ChangeCredentialsDialog`), and `src/app-shell/` (`Home`, `reports`, `admin`); move module screens from `src/screens/` into `src/product-modules/{inventory,policy,operations,recovery}/` (plus empty `change/`), keeping `src/modules/<code_module>/api.ts` intact for `moduleMap.test.ts`; add `moduleBoundary.test.ts`, `navModuleCoverage.test.ts`, `tsc -b` project references, scoped Vitest, and Playwright `@mod-*` tags. | Frontend + `MODULE_MAP.yaml` | Low–medium (moves only) | **No new PO decision** (code/structure only; aligns with Phase 2 Steps 2–3). |
| **6** | **Module switcher, flat rails, Home & last-used entry:** Enable switcher in `232 px` rail header (entitled modules only), flat 3–6 item module rails, Home cross-module attention, last-used-module landing (Home on first sign-in), Administration split (*Fleet setup* vs *Platform and access*, omitting *Delivery plan* for customer roles per UD-6), and typed cross-module deep links (`&from=`) with permanent `legacyRoutes.ts` compatibility. | Frontend + render harness fixtures | Medium | **YES — `aiview` real-environment visual sign-off across all 30 leaves + URL tabs.** |
| **7** | **Canonical `/m/<module>/<entry>` routes & deep-link hardening:** Activate `/m/<module>/<entry>` and `/admin/<page>` canonical URLs with permanent legacy query-string rewrites; remove reliance on query-string `target_ref` for cross-module hand-offs; run full cross-module 403 hand-off e2e & integration tests. | Frontend + Java (`service`) | Low–medium | **Covered by FROZEN contract (Step 1).** |
| **8** | **Parallel per-module screen consolidation (4 independent lanes):** (8a) `inventory` (Devices/Lifecycle/Compliance), (8b) `policy` (consolidate `PolicyScreen`'s 5th `Changes` tab with Changes & P1 install status), (8c) `recovery` (split 78 KB `BackupScreen` into 4 sub-contexts using `targets/summary`), (8d) `operations` (Device health + fleet log findings & rare events — **unlocking UI visibility of existing `SYSTEM_LOG_READ` data for `operator`, `operation_admin`, and `replay_viewer`, while keeping `LOG_FINDING_ACKNOWLEDGE` `operation_admin`+`security_admin` and `LOG_FINDING_SUPPRESS`/`UNSUPPRESS` `security_admin`-only** — plus Automation & routes, Diagnostics & support, Forensic tools). | Scoped per `src/product-modules/<M>/` | Low–medium | **Covered by FROZEN contract (Step 1); `aiview` visual check per lane.** |
| **9** | **Runtime & DB isolation (Phase 2 Steps 5–10, parallel track):** V253–V330 grant refresh, DB roles freeze (D4), pods off `ui2_app`, Flyway bootstrap Job, ownership transfers, `ui2-scheduler`, `ui2-service` `RollingUpdate` 2 replicas, and per-pod credential-store decryption scoping. Closes Council S5. | Java, manifests, DB roles | High | **YES — per Phase 2 D4/D7: DB roles freeze, contract amendments, PO authorization per transfer.** |
| **10** | **Reserved module: Overwatch Change (`ui2-change`, class 3/4 writes):** Build `product-modules/change/` + `ui2-change` (`NEVER_GENERAL`) + `ui2_change` DB role for Policy installation (P2–P4), Static routes (R1), and future rule disable/delete, with proposed-change record hand-off, `security_admin` solo execution + optional per-role two-person approval (PO M4), kill switch, revision pin, and `OUTCOME_UNKNOWN` quarantine. | New unit + `product-modules/change/` | High | **YES — dedicated PO decision record (already ratified for R1 static routes; required for P2–P4 install & rule edits), FROZEN write contract, per-literal command gate + vendor docs, decision council, and real-environment validation.** |

---

## 10. Open items, contradictions, and UNKNOWNs (reported, not reconciled)

1. **DR-1 vs Path Analysis Phase A contradiction (reported, not reconciled):** `PRODUCT_DIRECTION_RECORD.md` DR-1 states Overwatch consumes Tufin-provided paths rather than building an independent topology/path engine, whereas `PO_DECISION_RECORD_2026_11_03_PATH_ANALYSIS_PHASE_A.md` (RATIFIED) built the in-memory topology graph behind `Trace`. Raised separately for PO adjudication; not reconciled in this contract.
2. **UI Design Language v2 freeze (`PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md`, RATIFIED 2026-12-07):** Visual direction UD-1–UD-6 is ratified (`232 px` rail, UD-6 `aiview`-only engineering fence applied in §2.1 and §3.2); `docs/design/UI_DESIGN_LANGUAGE_V2.md` awaits PO selection of the §3.2 left-rail default collapse breakpoint (`< 1600 px` vs `< 1440 px` vs `< 1366 px`) and PO freeze.
3. **Target Role × Module matrix and 14-action migration (`PO DECISION NEEDED` in §4.4):** Concrete proposal tabled in §4.4 (`role:policy_engineer`, all 14 `Optional.empty()` mappings, `GLOBAL_SEARCH_READ`, `REPORT_READ`/`REPORT_GENERATE`, `replay_viewer` masked read-only across all 4 modules, and `security_admin` full coverage + M4 solo authority); awaits PO selection of Options P1/P2, N1/N2, and E1/E2 before freeze.
4. **Customer persona × module usage (`UNKNOWN`, Council D4):** No persona-to-role or per-screen usage telemetry exists in the repository, and live `rbac_roles.permissions` rows are `UNKNOWN`. Requires PO confirmation of real customer directory roles or per-screen usage telemetry.
5. **Optional two-person approval role definitions for Change (`UNKNOWN`, Council D6 / PO M4):** Which non-`security_admin` roles may propose, approve, or execute future class 3/4 changes, and which require two-person approval by default (deferred to Step 10 Change write contract).
6. **Backend route tightening for ratified UD-6 engineering fence (Council consensus #6 / UD-6):** UI omission of `Delivery plan`, CI `Security scans`, `BuildBadge`, event-trigger pilot telemetry, and `ui2-e2e` health impact for customer roles is ratified by UD-6; backend `ActionRegistry` tightening of `PROJECT_PLAN_READ` and `SECURITY_SCAN_SUMMARY_READ` executes in Step 2 per §4.4 Option E1/E2.
7. **Per-pod credential-store decryption scoping (`UNKNOWN`, Council S5 / Phase 2 §7):** Required before module/unit isolation provides credential-reach separation (and mandatory before `ui2-change`).
8. **Strict same-origin Content-Security-Policy (`NexusSecurityHeadersFilter.java`, Council Q7):** Verify current CSP header posture and harden before shipping the modular shell (Step 4).

---

## 11. Revision log

Revised on 2026-12-07 (`DRAFT — revised after Neon review, pending PO freeze (2026-12-07)`) against `docs/design/NEON_REVIEW_UIDL_V2_AND_MODULE_CONTRACT_2026_12_07.md` (§2):

- **§4.4 `PO DECISION NEEDED` Target Role × Module matrix & 14-action migration proposal added (`2(a)#1`, `2(a)#5`, `2(c) security_admin`, `2(d)#1`, `2(e)#1`, PO prompt `3(b)`)**: Named `role:policy_engineer` with decoupling options (`P1`/`P2`, `N1`/`N2`, `E1`/`E2`); proposed the complete 9-role × module matrix table guaranteeing `replay_viewer` (`aiview`) masked read-only access across all 4 active modules and `security_admin` full read/operate coverage across all 4 active modules plus M4 solo authority in `change`; mapped all **14** `Optional.empty()` actions (splitting overloaded `device_read`), `GLOBAL_SEARCH_READ`, and `REPORT_READ`/`REPORT_GENERATE`.
- **§4.1 & §4.5 cross-module HTTP 403 read boundary & `RouteKind` enum (`2(b)#4`, `2(d)#2`, `2(d)#6`, `2(e)#2`)**: Defined closed Java `RouteKind {DOMAIN, CAPABILITY_PROBE, SHELL}`; designed `GET /api/v2/targets/summary` (`SHELL`) so `BackupScreen` and `OperationsScreen` never hit `403` on `inventory`-owned `GET /devices`; documented all 8 `/api/v2/jobs*` routes + `GET /api/v2/job-window` in `PlatformRoutes` (`SHELL`) with server-side `entitled_modules` job-family filtering; embedded 3-field identity-free `event_trigger_summary` in `GET /api/v2/changes/feed` so Policy › Changes needs no `SYSTEM_LOG_READ` route call.
- **Provenance, §2.1, §3.2, §9, §10 synced with ratified UI Design Language v2 direction (`2(a)#2`, `2(a)#3`, `2(e)#3`)**: Updated expanded rail width `248 px` → `232 px` (UD-1); replaced stale `"Pending PO review"` text with ratified `PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md`; applied ratified UD-6 (`Delivery plan`, CI scans, `BuildBadge`, pilot tables omitted completely for customer roles and fenced to `aiview`; `ui2-e2e`/CI excluded from customer health).
- **§8.2, §8.3, §8.4, Step 5 `src/modules/*` vs `moduleMap.test.ts` collision & import-fence gaps resolved (`2(b)#5`, `2(d)#3`, `2(d)#5`, `2(e)#4`)**: Kept `src/modules/<code_module>/api.ts` strictly 1:1 with `ui2/MODULE_MAP.yaml` and `moduleMap.test.ts` (updating `moduleMap.test.ts` in Step 2 when `tools` splits), placed business-module UI folders in `src/product-modules/{inventory,policy,operations,recovery,change}/`, placed shell `reports/` and `admin/` inside `src/app-shell/`, added `src/shared-domain/` (`JobTranscriptDrawer`, `SshHostKeyPanel`, `AddDeviceDialog`, `ChangeCredentialsDialog`), and added `app-shell/apiClient` and `shared-domain/**` to §8.3's allowed imports.
- **§1.1, §2.2, §4.1, §6.2, §6.3, §7.1 unified closed module enum (`2(d)#3`, `2(e)#5`)**: Unified `ProductModuleId` to the single 6-value enum `{inventory, policy, operations, recovery, change, shell}` across TypeScript, Java `ProductModuleMapping`, `&from=`, and `audit_log.product_module` / `authz_decisions.product_module`.
- **Provenance, §2.1, §4.2, §4.3, §5.1, §5.3, §6.3, Step 8d factual code & write-phrasing fixes (`2(a)#4`, `2(b)#1–#3`, `2(b)#6–#8`, `2(c) Device write & New grant`, `2(d)#4`, `2(e)#6`)**: Fixed `15` → `14` `Optional.empty()` actions; fixed `14` → `19` write+config (`24` total with 5 event-trigger GETs) admin routes in `OperationsRoutes`; fixed `AIVIEW_READONLY_ADMIN_READS` split (`2` in `PlatformRoutes` + `2` in `OperationsRoutes`); normalized `+ probe` counts in §4.2 (`47 + probe`, `19 + probe`, `11 + probe`); added missing `?screen=operations&tab=event-trigger`, `?screen=devices`, and 4 `legacyRoutes.ts` rewrites; aligned §6.3 `/m/operations/*` to 6 flat rail paths and `/admin/collection` slug; added `inventory_age`, `device`, `section`, and `q` query params; fixed §2.1 sub-view descriptions (Device vs Cluster tabs, Compliance workspace `Evidence gaps`, `PolicyScreen` 5th `Changes` tab consolidation, `RuleUsageScreen` `auto` default, `CutoverScreen` drill-down, Packet Analysis 7 tabs, `SanitizerScreen` local mode state); corrected line 11 rail/Admin counts (`4 links + 5 groups`, `21 sections`); corrected `operator` lacking `LOG_FINDING_ACKNOWLEDGE` and documented the `log-rare-events`/`log-fleet-findings` UI visibility unlock; clarified Step 10 proposed-change record scope, separated scheduled-script PO Amendment 2026-09-22 from class 1 recovery writes, and cited ratified `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`.
