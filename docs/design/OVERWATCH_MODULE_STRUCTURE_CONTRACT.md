# Overwatch module structure contract

## Status

DRAFT — pending PO freeze (2026-12-07). Amends `NAVIGATION_REDESIGN_2026_11_12.md` once frozen; grounded in PO decision record `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED 2026-12-07, decisions M1–M4). Authorizes no device write, database migration, deployment manifest, or role change by itself until frozen by the Product Owner.

## Provenance and inputs (non-authoritative)

This draft synthesizes PO decision record `PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (M1–M4 and carried council constraints) with read-only design inputs (`PRODUCT_SUITE_ARCHITECTURE_FABLE_2026_12_07.md`, `PRODUCT_SUITE_ARCHITECTURE_NEON_2026_12_07.md`, `PRODUCT_SUITE_ARCHITECTURE_COUNCIL_2026_12_07.md`), the runtime unit topology in `MODULE_INDEPENDENCE_PHASE2_2026_12_07.md` (PO decisions D1–D7; draft, not implementation authority), and live code verified on 2026-12-07 (`ui2/frontend/src/shell/navModel.ts`, `ui2/frontend/src/shell/tabCoverage.ts`, `ui2/frontend/src/shell/legacyRoutes.ts`, `ui2/frontend/src/App.tsx`, `ui2/MODULE_MAP.yaml`, `ActionRegistry.java`, `RouteActionGate.java`, `RbacEvaluator.java`, `ModuleRoutes.java`, `*Routes.java`, `SessionStatusController.java`, `PrivacyMaskingResponseBodyAdvice.java`, `AuditLogQueryService.java`).

**Why `NAVIGATION_REDESIGN_2026_11_12.md` is amended (Council D7 / DR-3 evidence):** Since the 2026-11-12 navigation freeze (21–23 leaves), `navModel.ts` has grown to **30 leaves** across 9 accordion groups (plus 17 Administration sections and 7 Operations tabs). Only 9 of the 30 leaves carry a UI plane gate, so single-job roles still see 21–27 leaves (`backup_admin` sees 21 leaves, `compliance_admin` sees 22 leaves, `viewer` sees 24 leaves, `operator` sees 26 leaves). Simultaneously, `ui2/frontend/src/screens/` remains a flat directory coupled into one un-scoped build and test run. PO decisions M1–M4 (2026-12-07) establish module grouping for **administrative simplicity** and team/delivery independence inside one Overwatch.

---

## 1. Module structure, shell scope, and packaging law

### 1.1 Closed module and shell set (PO M1)

Overwatch is organized into **four active modules**, **one reserved write module**, and **one thin platform shell**:

| ID | Display name | Product stage | Scope | Backend runtime units (Phase 2 D1–D7, informational) |
|---|---|---|---|---|
| `inventory` | **Overwatch Inventory** | `SEE`, `VERIFY` | Devices & configuration workspace, Lifecycle and security, Compliance | `ui2-inventory`, `ui2-configuration`, `ui2-compliance` |
| `policy` | **Overwatch Policy Manager** | `VERIFY`, `TRACE` | Policy, Trace, Changes & install (P1 read-only status), Rule object usage, Zone matrix, Cutover impact | `ui2-policy` (Class 0 read credentials only) |
| `operations` | **Overwatch Operations** | `OPERATE` (class 0–1) | HA and failover, Jobs, Device health (incl. fleet log findings & rare events), Static routes (R0 read-only preview), Script execution, Diagnostics & support bundles, Forensic tools (Packet analysis, Data sanitizer) | `ui2-failover`, `ui2-diagnostics`, `ui2-script-runner`, `ui2-packet-analysis` (+ service sanitizer lib) |
| `recovery` | **Overwatch Recovery** | `RECOVER` (class 0–1) | Backup fleet, Deviations & anomalies, Retention & store quotas, Recovery retrieval & backup-filtered jobs | `ui2-backup` |
| `change` | **Overwatch Change** *(reserved)* | `OPERATE` (class 3–4) | **Empty and unmounted** until its own PO decision record, FROZEN write contract, command gate, and real-environment validation exist | `ui2-change` (`NEVER_GENERAL`, not yet built) |
| `shell` | **Platform Shell** *(not a module)* | Cross-module | **Home** (cross-module attention), **Global search**, **Reports**, **Administration** (split into *Fleet setup* and *Platform and access*) | `ui2-service`, `ui2-scheduler` |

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

| # | Source (`navModel.ts` leaf ID or URL surface) | Current label / route | Owner (`module` / `shell`) | Target sub-context (rail entry → in-page tab/view) | Fable vs Neon choice (1-line rationale where they differed) |
|---:|---|---|---|---|---|
| 1 | `overview` | Overview (`?screen=overview`) | `shell` | **Home** (entitlement-filtered cross-module attention + quick jump) | Agreed. |
| 2 | `devices` | Devices (`?screen=inventory`) | `inventory` | **Devices** (Fleet list; device/cluster workspace tabs: Interfaces, Routing, Grid members, Managed estate, Configuration [Sections, Changes, Overrides, XML Configuration, Sanitized text, Alignment], Backup badge, Logs [Lines, Collection health]) | Agreed. |
| 3 | `lifecycle` | Lifecycle and security (`?screen=inventory&view=lifecycle`) | `inventory` | **Lifecycle and security** (Fleet \| Catalog \| Vulnerabilities \| Recent upgrades) | Agreed. |
| 4 | `compliance` | Compliance (`?screen=compliance`, `/compliance`) | `inventory` | **Compliance** (Controls \| Families \| Firewalls \| Workspace) | Agreed (avoids a 1-screen module; evaluates Inventory/Configuration evidence). |
| 5 | `policy` | Policy (`?screen=policy`) | `policy` | **Policy** (Rules & Containers \| Objects \| Hygiene \| Insights) | Agreed. |
| 6 | `trace` | Trace (`?screen=trace`, `mode=path\|lookup`) | `policy` | **Trace** (Topology path \| Policy rule lookup) | Agreed (DR-1 boundary logged separately in §10). |
| 7 | `changes` | Changes (`?screen=changes`, `view=feed\|policy`) | `policy` | **Changes and install** → *Timeline* \| *Policy rule revisions* tabs | Chose Neon's flat rail union with install status to keep Policy Manager at 6 flat entries with zero accordions. |
| 8 | `operations-policy-install` | Policy installation (`?screen=operations&tab=policy-install`) | `policy` *(read-only P1)*; **`change`** *(future P2–P4 writes)* | **Changes and install** → *Policy installation status* tab (P1 GET-only monitoring today; zero write controls) | Both placed P1 monitoring in Policy Manager (`/api/v2/operations/policy-install` is in `PolicyRoutes`); all future class 3/4 install writes sit exclusively in `change` (§5). |
| 9 | `rule-usage` | Rule object usage (`?screen=rule_usage`, `mode=rule\|policy`) | `policy` | **Rule object usage** (One rule \| Whole policy \| Ledger) | Chose Neon's flat entry over Fable's `Analysis` sub-group to maintain zero nested accordions inside modules. |
| 10 | `zone-matrix` | Zone matrix (`?screen=zone_matrix`) | `policy` | **Zone matrix** (Matrix \| Violations \| Zones \| Versions \| Evaluate \| Coverage) | Agreed. |
| 11 | `cutover` | Cutover impact (`?screen=cutover`) | `policy` | **Cutover impact** (Segments \| Assessments) | Chose Neon's flat entry over Fable's `Analysis` sub-group to maintain zero nested accordions inside modules. |
| 12 | `backups` | Backups (`?screen=backups`, `/backups`) | `recovery` | **Backup fleet** · **Deviations and anomalies** · **Retention and quotas** · **Recovery and jobs** | **PO M1 chose Neon's separate Recovery module** over Fable's Operations placement, separating `backup_admin` (02:00 DR workflow) from NOC operations. |
| 13 | `operations-ha` | HA and failover (`?screen=operations`, `tab=ha`) | `operations` | **HA and failover** (Readiness \| Approvals & runs \| Incidents) | Agreed. |
| 14 | `operations-jobs` | Jobs (`?screen=operations&tab=jobs`) | `operations` | **Jobs** (Active \| History \| Transcripts; Recovery & Inventory deep-link pre-filtered by job type) | Agreed. |
| 15 | `operations-health` | Device health (`?screen=operations&tab=health`) | `operations` | **Device health** (Health metrics \| Fleet log findings \| Rare log events) | Chose Neon's inclusion of operational log findings & rare events here (uses `SYSTEM_LOG_READ`/`LOG_FINDING_ACKNOWLEDGE` for `operator`/`operation_admin`). |
| 16 | `operations-routes` | Static routes (`?screen=operations&tab=routes`) | `operations` *(read-only R0)*; **`change`** *(future R1 writes)* | **Automation and routes** → *Static routes preview* tab (R0 CLASS_0 read-only preview today; zero write controls) | Both kept R0 read-only preview in Operations (`OperationsRoutes`); all future class 3/4 R1 route writes sit exclusively in `change` (§5). |
| 17 | `operations-script-execution` | Script execution (`?screen=operations&tab=script-execution`) | `operations` | **Automation and routes** → *Script execution* tab | Agreed. |
| 18 | `operations-event-trigger` | Event trigger (`?screen=operations&tab=event-trigger`) | `shell` (Administration) | **Administration › Fleet setup › Collection and intake** → *Event trigger* tab (+ quiet read-only status badge on Policy Manager › Changes) | Chose Neon over Fable: all 7 event-trigger write actions are `security_admin`-only receiver/source/kill-switch configuration, parallel to Scheduled jobs, not shift NOC operations. |
| 19 | `reports` | Reports (`?screen=reports`) | `shell` | **Reports** (Catalog \| Run & preview \| History; modules deep-link pre-filtered by category/template) | Agreed (PO M1 fixes Reports in the shell). |
| 20 | `packet-analysis` | Packet analysis (`?screen=packet_analysis`) | `operations` | **Forensic tools** → *Packet analysis* tab | Chose Neon's split (`Forensic tools` vs `Diagnostics and support`) over Fable's single `Toolbox` to separate offline capture/file tools from device-contacting diagnostics; PO M1 keeps Tools out of the shell. |
| 21 | `sanitizer` | Data sanitizer (`?screen=sanitizer`, `mode=sanitize\|revert`) | `operations` | **Forensic tools** → *Data sanitizer* tab | Same rationale as #20; never visible to `replay_viewer`. |
| 22 | `diagnostics` | Diagnostics (`?screen=diagnostics`) | `operations` | **Diagnostics and support** → *Diagnostics* tab | Same rationale as #20 (`ui2-diagnostics` pod). |
| 23 | `support-bundles` | Support bundles (`?screen=support_bundles`) | `operations` | **Diagnostics and support** → *Support bundles* tab | Same rationale as #20 (`ui2-diagnostics` pod). |
| 24 | `admin-registry` | Device registry (`?screen=administration&tab=registry`; sections: `device-management`, `inventory-exclusions`, `credentials`, `snmp-polling`, `ssh-trust`) | `shell` (Administration) | **Administration › Fleet setup › Device registry** (all 5 sections kept together; Inventory links here for enrollment) | Chose Neon over Fable (`Inventory > Onboarding`) to keep enrollment, credentials, SNMP polling, and SSH trust inside one administrative trust boundary (Council D8). |
| 25 | `admin-access` | Access and identity (`?screen=administration&tab=access`; sections: `local-identities`, `sessions`, `roles-permissions`, `ldap-settings`, `saml-settings`, `local-sign-in`) | `shell` (Administration) | **Administration › Platform and access › Access and identity** (all 6 sections) | Agreed; grouped under *Platform and access* per Council D8. |
| 26 | `admin-scheduled-jobs` | Scheduled jobs (`?screen=administration&tab=scheduled-jobs`) | `shell` (Administration) | **Administration › Fleet setup › Collection and intake** → *Scheduled jobs* tab | Agreed; paired with Event trigger under *Fleet setup* per Council D8. |
| 27 | `admin-platform` | Notifications and logging (`?screen=administration&tab=platform`; sections: `notifications`, `system-logs`, `log-detection`, `log-detection-pipeline`; see row U4 for `log-fleet-findings` & `log-rare-events`) | `shell` (Administration) | **Administration › Platform and access › Notifications and logging** (Notifications \| Log collection \| Template catalog \| Log detection pipeline) | Chose Neon's split: `security_admin` engine/notification config stays in Administration; operational findings triage moves to Operations › Device health (row U4). |
| 28 | `admin-platform-status` | Platform status (`?screen=administration&tab=platform-status`) | `shell` (Administration) | **Administration › Platform and access › Platform status** (pods & storage; sidebar footer health indicator links here) | Agreed; CI scan & `ui2-e2e` filtering tracked as open item (§10). |
| 29 | `admin-audit` | Audit log (`?screen=administration&tab=audit`) | `shell` (Administration) | **Administration › Platform and access › Audit log** (filterable by `product_module` and `correlation_id`) | Agreed (§7). |
| 30 | `admin-product` | Delivery plan (`?screen=administration&tab=product`) | `shell` (Administration) | **Administration › Platform and access › Delivery plan** (engineering visibility gating tracked in §10) | Agreed (engineering surface; Council consensus #6). |
| U1 | URL path `/devices/<id>` | `DeviceWorkspaceScreen` (`App.tsx:202`) | `inventory` | **Devices** → Device workspace | Not a separate leaf; always resolves inside `inventory`. |
| U2 | URL `?screen=configuration` | Legacy configuration screen (`App.tsx:146`, `urlParams.ts:59`) | `inventory` | **Devices** → Configuration tab (permanent rewrite) | Preserved redirect; owned by `inventory`. |
| U3 | URL `?screen=operations&tab=queue\|history` & `?job=<id>` | Retired job tab slugs / direct job link (`OperationsScreen.tsx:46-55`) | `operations` | **Jobs** (pre-filtered `active` / `finished` pill or opened job drawer) | Preserved URL routes; owned by `operations`. |
| U4 | URL `?screen=administration&tab=platform&section=log-fleet-findings\|log-rare-events` | Operational log triage sections (`AdministrationScreen.tsx:125-126`) | `operations` | **Device health** → *Fleet log findings* \| *Rare log events* tabs (legacy admin URLs redirect here) | Chose Neon's operational placement over Fable's static Admin placement because these tabs read `SYSTEM_LOG_READ` / `LOG_FINDING_ACKNOWLEDGE` for NOC roles. |
| U5 | All `legacyRoutes.ts` rewrites | `path_analysis`, `offline_analysis`, `policy&tab=lookup\|offline\|offline-analysis\|installation`, `operations&tab=changes\|diagnostics\|platform-status\|schedules`, `administration&tab=job-logs\|system`, 12 `LEGACY_ADMIN_TABS` | Target of rewrite | Resolves cleanly to the single owner of the canonical destination above | Zero broken bookmarks or email links. |
| U6 | Wall / preview query flags (`?wall=1`, `?preview=<screen>`) | Display/preview wrappers (`App.tsx:140, 260`) | Same owner as target `<screen>` | Presentation/preview mode of target module or shell screen | Never creates an unowned destination. |

**Administration split (Council D8):** Inside `shell` › Administration, pages are grouped into two sections rather than one flat mixed list:
- **Fleet setup:** *Device registry* (`registry`), *Collection and intake* (`scheduled-jobs`, `event-trigger`).
- **Platform and access:** *Access and identity* (`access`), *Notifications and logging* (`platform`), *Platform status* (`platform-status`), *Audit log* (`audit`), *Delivery plan* (`product`).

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

- **Placement:** Top of the existing left navigation rail (preserving the rail-only shell: 56 px folded, 248 px expanded, zero added horizontal top bar; `nx.rail.collapsed` preference and narrow drawer behaviour preserved).
- **Visible items:** Lists **only** the modules returned in the session's server-computed `entitled_modules`, plus shell entries (**Home**, **Reports** when entitled to `report_read`, and **Administration** when the session holds at least one readable Administration page).
- **Unentitled business modules are hidden, never shown as locked stubs or upsell entries.** `Change` is omitted while reserved/empty.
- **Active rail:** Below the switcher, the rail renders **only the open module's flat 1-level entry list** (3–6 items, zero nested accordions). Switching modules persists the last-used module preference, unmounts the outgoing module's local React state/timers, and preserves session, CSRF token, and masking state.
- **Administration lock convention (preserved):** Inside the Administration console (not business modules), pages/tabs that require `canReadAdministration` or the Admin gate remain visible with a lock icon and open to the shared `RestrictedPanel` (per `NAVIGATION_REDESIGN_2026_11_12.md` Amendment 6 and `aiview` inspection continuity), while the server still refuses unauthorized API calls with `403`.
- **Zero frontend role checks:** The switcher and rails read strictly from server-computed `entitled_modules` and action affordances in `GET /session/status`. Reading role tokens in frontend code remains forbidden (`NoRoleConditionalRenderingInFrontendTest` / `AG-J3`).

### 3.3 Server-side refusal (HTTP 403)

- Hiding a module in the switcher is presentation convenience only, never a security control (PO M3).
- When an authenticated actor sends a request to any route owned by a module for which the actor holds no entitlement, `RouteActionGate.decide()` **MUST refuse the request with HTTP `403`** (`{"error": "MODULE_ACCESS_DENIED", "module": "<id>"}` or the action's existing E4 `403` refusal) before the controller executes, and write an `authz_decisions` record carrying the target `product_module`.
- Direct browser navigation to an unentitled module URL (bookmark, edited URL, or cross-module link) renders a fail-closed Restricted view in the shell without triggering module data fetches or revealing entity names/counts.

---

## 4. Entitlement derivation and current computed Role × Module matrix

### 4.1 Single-authority derivation law (Council S1 — no third list)

Today two separate lists exist and disagree: `ActionRegistry` + `ModuleRoutes` (server enforcement) and `SessionStatusController.collectPlanes()` / `rbac_roles.permissions` (UI plane visibility). **Adding a third manually-maintained `role -> module` matrix is prohibited.**

Module entitlement MUST be derived mechanically from the existing route-and-action authority:

```text
ActionRegistry (action_id -> requiredRoleToken + alternativeRoleTokens | Optional.empty())
  <- ModuleRoutes.ACTION_ID_BY_ROUTE (routeKey -> action_id)
  -> ModuleRoutes.moduleOf(routeKey) (code module in ui2/MODULE_MAP.yaml)
  -> ProductModuleMapping (exhaustive route-prefix / code-module -> product module)
```

Derivation rules:
1. **Route-to-product-module partition:** Every route key in `ModuleRoutes.ACTION_ID_BY_ROUTE` (408 routes on 2026-12-07) maps to **exactly one** owner in `{inventory, policy, operations, recovery, change, shell_reports, shell_platform, shell_admin}` via an exhaustive Java mapping verified by an architecture test (`ModuleEntitlementDerivationTest`).
2. **Role entitlement to a module:** A role is entitled to a business module `M` if and only if at least one **domain route** mapped to `M` has an `ActionDescriptor` that explicitly admits that role (excluding capability-probe routes such as `data_sanitize_info` and excluding unmapped `Optional.empty()` actions once migrated — see §4.2).
3. **Server-computed session payload:** `GET /session/status` computes `entitled_modules` directly from the actor's resolved role tokens evaluated through the same `ActionRegistry` + `ModuleRoutes` derivation (replacing the hand-coded suffix-matching `collectPlanes()` fallback in `SessionStatusController.java:201-234`).
4. **Derivation lock-step test:** `ModuleEntitlementDerivationTest` asserts that for every role token in `RoleToken.values()` and every business module `M`, `entitled_modules` contains `M` if and only if at least one domain route of `M` passes E4 for that role; and that every route of `M` returns `403` for any role not entitled to `M`.

### 4.2 Role × Module matrix computed from today's code (2026-12-07)

Computed directly from `ActionRegistry.java` (lines 426–654), `RoleToken.java`, and all 8 `*Routes.java` classes merged by `ModuleRoutes.java` (408 mapped routes).

**Code-module grouping used for this measurement:**
- **Inventory** = `devices` (46 routes) + `configuration` (8 routes) + `compliance` (7 routes) = **61 routes**
- **Policy Manager** = `policy` = **90 routes**
- **Recovery** = `backup` = **22 routes**
- **Operations** = `operations` (139 routes) + `tools` `/api/v2/packet-analysis/*` & `/api/v2/sanitize/*` (42 routes) = **181 routes**
- **Change (reserved)** = **0 routes**
- **Shell: Reports** = `tools` `/api/v2/reports/*` = **6 routes**
- **Shell: Platform / Admin** = `platform-shared` = **48 routes**

**Legend:**
- **Explicit (`N`)** = count of distinct actions mapped to routes in that bucket whose `ActionDescriptor` explicitly names the role.
- **`UNKNOWN (unmapped)`** = the role has **0 explicit domain actions** in that bucket today, and reaches routes only because those routes use `Optional.empty()` (`NO_APPLICABLE_AUTHORITY` — open to every authenticated session, not mapped to roles in `ActionRegistry`).
- **`NONE (403)`** = 0 explicit actions and 0 `Optional.empty()` routes in that bucket (server refuses every route today).

| `RoleToken` | Inventory (`devices` + `configuration` + `compliance`) | Policy Manager (`policy`) | Recovery (`backup`) | Operations (`operations` + `tools` forensics) | Change *(reserved)* | Shell: Reports (`tools/reports`) | Shell: Platform / Admin (`platform-shared`) |
|---|---|---|---|---|---|---|---|
| `security_admin` | **EXPLICIT (13)** *(devices only: credentials, SSH/PAN/HTTPS trust, lifecycle catalog, advisory fix rules; 0 explicit in `configuration` & `compliance` — `UNKNOWN`)* | **EXPLICIT (14)** *(policy read/collect/offline, zone matrix except ref-confirm, cutover R/W/settings, topology write/rebuild, path validate)* | **EXPLICIT (1)** *(`backup_size_anomaly_accept` only; reads are `Optional.empty()`)* | **EXPLICIT (48)** *(all failover, diagnostics, system logs, findings, scripts, support bundles, static route R0, PCAP incl. raw, sanitizer; also 14 `/config/*` & `/event-trigger/*` admin routes)* | `NONE` *(0 routes)* | **EXPLICIT (2)** *(`report_read`, `report_generate`; + `report_raw_view` in controller)* | **EXPLICIT (26)** *(identities, roles, bindings, sessions, LDAP, SAML, local auth/password, notifications, audit, schedules, job cancel/reconcile/transcript, scans)* |
| `operation_admin` | **`UNKNOWN` (0 explicit)** *(reaches via `Optional.empty()` `device_read`, `discovery_run_read`, `ssh_trust_read`)* | **EXPLICIT (1)** *(`path_analysis_validate` only; no `policy_read`; 3 `Optional.empty()` routes)* | **`UNKNOWN` (0 explicit)** *(reaches via `Optional.empty()` `device_backup_read`)* | **EXPLICIT (20)** *(failover approve/start/resume/sync/read/readiness, logs collect/read/backtest/ack, static route R0 preview/read, scripts run/output, support bundle read, PCAP read/run, sanitizer run/revert/info)* | `NONE` *(0 routes)* | **EXPLICIT (2)** *(`report_read`, `report_generate`)* | **EXPLICIT (2)** *(`scheduled_jobs_set`, `security_scan_summary_read`; + 6 `Optional.empty()`)* |
| `operator` | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `topology_read`, `path_analysis_read`, `policy_install_read`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `device_backup_read`)* | **EXPLICIT (12)** *(failover read/readiness, scripts run/output, static route read, support bundle read, system log read, PCAP read/run, sanitizer run/revert/info)* | `NONE` *(0 routes)* | **EXPLICIT (2)** *(`report_read`, `report_generate`)* | **`UNKNOWN` (0 explicit)** *(only 6 `Optional.empty()`)* |
| `viewer` | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **EXPLICIT (2)** *(`zone_matrix_read`, `cutover_assessment_read`; no `policy_read`; + 3 `Optional.empty()`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `device_backup_read`)* | **EXPLICIT (3 + probe)** *(`cp_failover_read`, `static_route_read`, `support_bundle_read`; + `data_sanitize_info`)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **`UNKNOWN` (0 explicit)** *(only 6 `Optional.empty()`)* |
| `onboarding_admin` | **EXPLICIT (8)** *(`device_register`, `device_delete`, `device_inventory_collect`, `discovery_run_start/import/acknowledge`, `device_configuration_collect/text_read`; 0 explicit in `compliance` — `UNKNOWN`)* | **EXPLICIT (6)** *(`policy_read`, `policy_collect`, `policy_offline_write`, `cutover_assessment_read/write`, `zone_matrix_read`)* | **ARTIFACT (1)** *(`device_register` on `/devices/*/secrets/*` — enrollment secret refs, not backup ops; reads `Optional.empty()`)* | **ARTIFACT (1 + probe)** *(`policy_read` on `GET /api/v2/diagnostics/system-log-measurements` + `data_sanitize_info`; 0 Ops actions)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **EXPLICIT (1)** *(`global_search_read` — **only** role holding search today!)* |
| `compliance_admin` | **`UNKNOWN` (0 explicit)** *(all 7 `ComplianceRoutes`, incl. `POST /compliance/evaluate`, use `Optional.empty()` `device_read`)* | **EXPLICIT (7)** *(all 6 `zone_matrix_*` incl. exclusive `zone_matrix_reference_confirm`, + `cutover_assessment_read`; no `policy_read`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()` `device_backup_read`)* | **`UNKNOWN` (0 domain; 1 probe)** *(only `data_sanitize_info` + 2 `Optional.empty()`)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **`UNKNOWN` (0 explicit)** *(only 6 `Optional.empty()`)* |
| `backup_admin` | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **`UNKNOWN` (0 explicit)** *(only `Optional.empty()`)* | **EXPLICIT (7)** *(`device_backup_collect/target_set/retrieve/policy_set/orphan_delete/baseline_set`, `backup_store_quota_set`; reads `Optional.empty()`)* | **`UNKNOWN` (0 domain; 1 probe)** *(only `data_sanitize_info` + 2 `Optional.empty()`)* | `NONE` *(0 routes)* | **`NONE` (403)** *(0 explicit, 0 open)* | **EXPLICIT (2)** *(`job_reconcile_record`, `job_transcript_read`; + 6 `Optional.empty()`)* |
| `replay_viewer` (`aiview`, always masked) | **EXPLICIT (3)** *(CLASS_0 starts: `device_inventory_collect`, `device_configuration_collect`, `discovery_run_start`; reads `Optional.empty()`)* | **EXPLICIT (5)** *(`policy_read`, `policy_collect`, `zone_matrix_read`, `cutover_assessment_read`, `path_analysis_validate`)* | **`UNKNOWN` (0 explicit)** *(reads via `Optional.empty()` `device_backup_read`)* | **EXPLICIT (11 + probe)** *(`cp_failover_read`, `cp_readiness_start`, `fmg_diagnostic_run`, `packet_analysis_read/run`, `static_route_preview/read`, `support_bundle_read`, `system_log_measure_start`, `system_log_read`, `policy_read`; + `data_sanitize_info`)* | `NONE` *(strictly prohibited)* | **EXPLICIT (2)** *(`report_read`, `report_generate` — masked only)* | **EXPLICIT (1)** *(`security_scan_summary_read`; + 4 optional reads if `UI2_AIVIEW_READONLY_ADMIN=true`)* |

*Unmapped `Optional.empty()` (`NO_APPLICABLE_AUTHORITY`) actions today (15 total):* `device_read`, `discovery_run_read`, `ssh_trust_read` (`devices`/`configuration`/`compliance`/`platform-shared`); `topology_read`, `path_analysis_read`, `policy_install_read` (`policy`); `device_backup_read` (`backup`); `fmg_diagnostic_read`, `script_read` (`operations`); `job_log_read`, `notifications_read`, `project_plan_read`, `scheduled_jobs_read`, `system_status_read` (`platform-shared`).

*Live `rbac_roles.permissions` values:* **UNKNOWN** (not in repository; overrides `SessionStatusController.collectPlanes()` fallback at runtime).

### 4.3 Open RBAC and derivation gaps (require PO decision before Step 2)

1. **No policy-engineer / `policy_admin` role:** `RoleToken.java` has no policy role; `POLICY_READ`, `POLICY_COLLECT`, `POLICY_OFFLINE_WRITE`, and `CUTOVER_ASSESSMENT_WRITE` are currently overloaded onto `role:onboarding_admin` alongside `security_admin`.
2. **`operation_admin` has no fallback branch in `SessionStatusController.collectPlanes()`** (`SessionStatusController.java:220-232`); additionally `token.endsWith("viewer")` matches `role:replay_viewer`, and `compliance_admin` does not receive the `"Policy"` plane despite holding 7 explicit Zone Matrix / Cutover actions.
3. **15 `Optional.empty()` actions prevent server-side module denial:** Notably all 7 `ComplianceRoutes` (including `POST /compliance/evaluate`) map to open `DEVICE_READ`, and all `BackupRoutes` reads map to open `DEVICE_BACKUP_READ`. Until replaced by explicit role-mapped read actions (e.g., `COMPLIANCE_READ`, `COMPLIANCE_EVALUATE`, role-mapped `DEVICE_BACKUP_READ`), a server-side 403 gate on Inventory or Recovery cannot distinguish entitled vs unentitled roles from `ActionRegistry` alone.
4. **`GLOBAL_SEARCH_READ` (`ActionRegistry.java:598`) admits only `role:onboarding_admin`:** Denies global search to `security_admin`, `operation_admin`, `operator`, `compliance_admin`, `backup_admin`, `viewer`, and `replay_viewer`. Must be widened to all authenticated roles with server-side filtering by the actor's `entitled_modules` and `aiview` masking.
5. **Reports exclusion for `compliance_admin`, `backup_admin`, `viewer`, `onboarding_admin`:** `REPORT_READ` and `REPORT_GENERATE` currently admit only `operator`, `operation_admin`, `security_admin`, and `replay_viewer`, blocking `compliance_admin` from compliance reports and `backup_admin` from backup reports (`RPT-03`).
6. **Cross-module route-ownership artifacts in `ModuleRoutes`:**
   - `ToolsRoutes` mixes Operations forensics (`/api/v2/packet-analysis/*`, `/api/v2/sanitize/*`) with Shell Reports (`/api/v2/reports/*`). Split `reporting` and `sanitizer` out of `tools` in `MODULE_MAP.yaml` and `ModuleRoutes`.
   - `OperationsRoutes` holds 14 Administration configuration routes (`/api/v2/config/log-detection*`, `/api/v2/config/system-logs`, `/api/v2/config/snmp-polling`, `/api/v2/event-trigger/*` writes) and `GET /api/v2/diagnostics/system-log-measurements` (mapped to `POLICY_READ`).
   - `DevicesRoutes` holds Administration registry routes (`/credentials*`, `/api/v2/ssh-trust*`, `/discovery/*-trust/*`).
   - `BackupRoutes` holds two enrollment secret-reference routes (`POST /devices/*/secrets/export_passphrase`, `POST /devices/*/secrets/backup_receiver`) mapped to `DEVICE_REGISTER`.
   - `DATA_SANITIZE_INFO` (`GET /api/v2/sanitize/jobs`) explicitly lists all 8 roles as a capability probe; it must not grant Operations module membership.

---

## 5. Writes and the reserved Change module (`ui2-change`)

### 5.1 Single write boundary (PO M1, M4; Phase 2 D3; Council S4/D5)

- **Every class 3 / class 4 device-writing surface sits exclusively in the `change` module, 1:1 with the `ui2-change` runtime unit (`NEVER_GENERAL`).** This includes:
  - **Policy installation** (future P2 verify / P3–P4 install execution),
  - **Static routes** (future R1 static-route add/delete),
  - **Future rule disable / delete / policy object modification**.
- **Read-only / analysis modules stop at a proposed-change record.** Policy Manager, Operations, Inventory, and Recovery MUST NEVER host class 3/4 execution buttons, forms, or write credentials. When an operator initiates a change from Policy Manager (e.g., disabling an unused rule from Rule object usage or Policy Insights) or Operations (e.g., adding a static route from Static routes preview), the originating module creates or links an immutable **proposed-change record** (carrying opaque entity IDs, target revision pin, and `correlation_id`) and hands off via a deep link into **Change**.
- **Current read-only surfaces stay read-only:** Today's P1 Policy installation monitoring (`GET /api/v2/operations/policy-install/status` in Policy Manager) and R0 Static routes preview (`POST/GET /api/v2/operations/static-route/preview` in Operations) issue zero write commands and contain zero write controls.
- **Class 1 boundary unchanged (Phase 2 D3):** Existing PO-authorized class 1 controlled recovery writes (`RB.x` backup collect/retrieve in `ui2-backup` / Recovery; HA failover execution in `ui2-failover` / Operations) and scheduled script execution (`ui2-script-runner` / Operations) remain in their owning units.

### 5.2 Approval model (PO M4)

- **`security_admin` may act alone:** A `security_admin` actor may propose, approve, and execute a contracted class 3/4 change without a second approver (PO M4 explicitly overrides the mandatory four-eyes default proposed by the council and Neon).
- **Optional per-role two-person approval:** For any other role or sub-team granted class 3/4 write rights in the future, two-person (four-eyes, `requester != approver`) approval is an **optional, per-role configurable setting** enforced server-side.
- **Open item (Council D6):** The exact non-`security_admin` roles eligible for class 3/4 proposal, approval, and execution (and default two-person setting per role) require a PO decision when the Change write contract is drafted.

### 5.3 Hard prohibition until contracted (AGENTS.md + PO M4)

> [!CAUTION]
> **Class 3 and class 4 writes remain strictly prohibited.** Nothing in this contract authorizes any class 2, 3, or 4 device command, write credential, or `ui2-change` deployment. Before any class 3/4 write surface leaves reserved status, it requires:
> 1. A dedicated **PO decision record**,
> 2. A **FROZEN write contract** specifying revision pin, per-target allowlist, env lock + audited DB kill switch, `OUTCOME_UNKNOWN` quarantine, separate ServiceAccount & egress NetworkPolicy, separate write-credential key custody, and an ArchUnit fence restricting `CLASS_3_CONFIGURATION_WRITE` / `CLASS_4_POLICY_DEPLOYMENT` command gates exclusively to `ui2-change`,
> 3. Per-literal **network-device command gate entries** backed by official vendor documentation research, and
> 4. **Real-environment validation**.

---

## 6. Cross-module deep links and canonical route schema (Council S3, D-7)

### 6.1 Opaque identifier law (AGENTS.md + Council S3)

- Cross-module URLs and deep links **MUST carry opaque record IDs only**: `device_id`, `cluster_ref`, `policy_id`, `container_id`, `rule_id`, `job_id`, `artefact_id`, `control_id`, `segment_id`, `assessment_id`, `proposal_id`, `case_id`, `bundle_id`, `run_id`, `correlation_id`.
- **Prohibited in URLs:** raw hostnames, customer names, management/HA IP addresses, serial numbers, rule names, usernames, or free-text credentials/notes.

### 6.2 Anti-confused-deputy law and mandatory 403 hand-off test (Council S3)

- A cross-module deep link is an **untrusted navigation pointer**, never an authorization token or data transport.
- `RouteActionGate.java:101` currently reads `target_ref` from the request query string for general actions; cross-module hand-offs MUST NOT rely on query-string `target_ref` to bypass or pre-authorize target access.
- On landing in target module `B` from source module `A`:
  1. Target module `B` **re-authorizes the actor server-side** through `RouteActionGate` (module entitlement check + `GateChain` E1–E6 for the target action).
  2. Target module `B` **reloads the referenced entity freshly from the server** using the opaque ID and applies the actor's own masking projection (`PrivacyMaskingResponseBodyAdvice`).
  3. Any `&from=<source_module>` parameter is **presentation-only** (renders a quiet return link such as `← Back to Recovery`) and is validated against the closed module ID enum; it is never read by authorization logic.
- **Mandatory 403 hand-off test:** An automated backend + frontend test MUST prove that when a role entitled to module `A` but lacking the target module/action in module `B` (e.g., `backup_admin` following a link to Policy Manager or `compliance_admin` following a link to Recovery or Operations) requests the target route, the server returns **HTTP `403`** with zero entity payload and logs a refused `authz_decisions` row tagged with module `B`, and the frontend renders the fail-closed Restricted view.

### 6.3 Unified route and deep-link schema v1 (Council D-7)

One versioned schema (`schema_version: 1`) owned in `ui2/frontend/src/contracts/links.ts` (mirrored in backend route-schema contract tests) defines every canonical address and cross-module hand-off:

| Target owner | Canonical path shape | Allowed opaque ID params | Allowed sub-view params | Legacy addresses kept permanently valid |
|---|---|---|---|---|
| `shell` (Home) | `/home` | — | — | `/`, `?screen=overview` |
| `shell` (Reports) | `/reports` | `run`, `assessment_id` | `tab`, `template`, `category` | `?screen=reports` |
| `shell` (Admin) | `/admin/<page>` | — | `section` | `?screen=administration&tab=<page>&section=<slug>`, all 12 `LEGACY_ADMIN_TABS` |
| `inventory` | `/m/inventory/devices`, `/m/inventory/devices/<device_id>`, `/m/inventory/lifecycle`, `/m/inventory/compliance` | `device_id`, `cluster_ref`, `control` | `tab`, `config_tab`, `view`, `focus`, `framework`, `vendor` | `?screen=inventory`, `/devices/<id>`, `?screen=configuration`, `?screen=inventory&view=lifecycle`, `?screen=compliance`, `/compliance` |
| `policy` | `/m/policy/rules`, `/m/policy/trace`, `/m/policy/changes`, `/m/policy/rule-usage`, `/m/policy/zone-matrix`, `/m/policy/cutover` | `source_id`, `policy_id`, `container_id`, `rule`, `device_id`, `segment`, `assessment` | `tab`, `mode`, `view` | `?screen=policy`, `?screen=trace`, `?screen=path_analysis`, `?screen=changes`, `?screen=operations&tab=policy-install`, `?screen=rule_usage`, `?screen=offline_analysis`, `?screen=zone_matrix`, `?screen=cutover` |
| `recovery` | `/m/recovery/fleet`, `/m/recovery/deviations`, `/m/recovery/retention`, `/m/recovery/jobs` | `artefact`, `device_id`, `job` | `section` | `?screen=backups`, `/backups` |
| `operations` | `/m/operations/ha`, `/m/operations/jobs`, `/m/operations/health`, `/m/operations/routes`, `/m/operations/scripts`, `/m/operations/diagnostics`, `/m/operations/support-bundles`, `/m/operations/packet-analysis`, `/m/operations/sanitizer` | `cluster_ref`, `device_id`, `job`, `script_id`, `case_id`, `bundle_id` | `tab`, `mode`, `state`, `job_type`, `since_hours` | `?screen=operations` (`tab=ha\|jobs\|queue\|history\|health\|routes\|script-execution`), `?job=<id>`, `?screen=diagnostics`, `?screen=support_bundles`, `?screen=packet_analysis`, `?screen=sanitizer`, `?screen=administration&tab=platform&section=log-fleet-findings\|log-rare-events` |
| `change` *(reserved)* | `/m/change/proposals`, `/m/change/proposals/<proposal_id>` | `proposal_id` | — | None until Change contract freezes |

Common optional hand-off query params allowed on any canonical route: `from=<closed-module-id>` (breadcrumb only) and `correlation_id=<uuid>` (audit correlation only, UUID-validated).

**Contract-test rule:** Cross-module links MUST be constructed exclusively through typed builders in `contracts/links.ts`; raw cross-module `?screen=` string literals inside `src/modules/*` are rejected by static test, and a contract test verifies every builder output matches the target module's registered route schema.

---

## 7. Single audit ledger and masking architecture test (Council S8, S9)

### 7.1 One audit ledger with module tag and correlation ID (Council S9)

- **Single ledger:** Overwatch retains **one** central `audit_log` (write-revoked from runtime DB roles; written only via `ui2_migrate` `SECURITY DEFINER` triggers/RPCs) and one `authz_decisions` log. Per-module audit tables are prohibited.
- **Module tag (`product_module`):** Every new audit event and authorization decision records `product_module` from the closed enum `{inventory, policy, operations, recovery, change, shell, admin}`, derived server-side from the route's `ModuleRoutes.moduleOf` → `ProductModuleMapping` (never trusted from client input).
- **Correlation ID (`correlation_id`):**
  - Every cross-module hand-off (proposed-change creation, job submission triggered from another module, report generation, or operator navigation carrying a validated UUID `X-Overwatch-Correlation-Id` header) persists and propagates one opaque UUID `correlation_id`.
  - `AuditLogQueryService` (`GET /audit-logs`) supports filtering by `product_module` and `correlation_id` so one query reconstructs an entire cross-module chain (e.g., Policy Manager → Change proposal → execution → Recovery backup check).
  - For `replay_viewer`, audit projections remain governed by `AuditPresentationAllowlist` and `AuditRedactionPolicy` (no raw identifiers or unmasked actors).

### 7.2 Mandatory masking architecture test (Council S8)

- All browser traffic passes through `ui2-service`'s single masking funnel: `PrivacyMaskingResponseBodyAdvice` + `TopologyNamePseudonymizer` + `SubnetPreservingIpMasker` (for `IS_REPLAY_VIEWER_ATTRIBUTE == true`), emitting `X-Nexus-Masked: true`.
- **Architecture test requirement (`ReplayViewerResponseMaskingArchTest`):** To prevent any module team from adding a new controller response type that silently bypasses masking or double-masks an already-masked projection:
  1. Scan every Spring `@RestController` / `@RequestMapping` handler whose route in `ModuleRoutes.ACTION_ID_BY_ROUTE` resolves to an `ActionRegistry` action admitting `RoleToken.REPLAY_VIEWER` (explicitly, via `AIVIEW_READONLY_ADMIN_READS`, or via `Optional.empty()`).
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

### 8.2 Folder structure: `ui-kit`, `contracts`, `app-shell`, and module folders

Split the current `ui2/frontend/src/shell/` (mixed widgets + navigation + auth) and flat `ui2/frontend/src/screens/` into strict layers:

```text
ui2/frontend/src/
├── ui-kit/          # Pure design-system primitives & formatters (M3/v2 tokens, ScreenHeader,
│                    # DataTable, KpiCard, StatusPill, M3Widgets, States, Charts, Icon, Timestamp,
│                    # RuleDiff, PresentedText, format/bytes/time/tone). Zero auth/routing/module imports.
├── contracts/       # ModuleManifest interface, closed module IDs, typed cross-module link builders
│                    # (links.ts, schema v1), narrow read-only cross-module badge DTOs.
├── app-shell/       # AuthGate, SessionContext, apiClient (CSRF/masking), ModuleSwitcher,
│                    # NavigationRail (flat active-module rail), GlobalSearch, RailFooter
│                    # (MaskChip, PlatformHealthIndicator), navModel.ts, legacyRoutes.ts, urlParams.ts,
│                    # Home screen, shell routing & error boundaries.
└── modules/
    ├── inventory/   # Devices & Config workspace, Lifecycle & security, Compliance + api.ts + tests/
    ├── policy/      # Policy, Trace, Changes & install (P1), Rule usage, Zone matrix, Cutover + api.ts + tests/
    ├── operations/  # HA & failover, Jobs, Device health, Static routes (R0), Scripts, Diagnostics,
    │                # Support bundles, Packet analysis, Data sanitizer + api.ts + tests/
    ├── recovery/    # Backup fleet, Deviations, Retention & quotas, Recovery & jobs + api.ts + tests/
    ├── reports/     # Shell Reports catalogue, preview & history + api.ts + tests/
    ├── admin/       # Shell Administration (Fleet setup + Platform and access) + api.ts + tests/
    └── change/      # Reserved empty placeholder (unmounted until Change write contract freezes)
```

*Note on `ui2/frontend/src/auth/adminApi.ts` and `ui2/MODULE_MAP.yaml`:* The existing 8 code-module `src/modules/<code_module>/api.ts` files are preserved or re-exported cleanly so `moduleMap.test.ts` stays green while screens relocate into product-module folders; `ui2/MODULE_MAP.yaml` gains a `product_module` annotation per slice so delivery tooling can scope by both runtime unit and product module.

### 8.3 Import fence (enforced by static test)

An automated test (`moduleBoundary.test.ts`, enforced in Vitest and CI) scans every `.ts`/`.tsx` import under `ui2/frontend/src/`:

| Source layer | Allowed internal imports | Forbidden imports |
|---|---|---|
| `ui-kit/**` | `ui-kit/**`, `theme/**`, third-party UI libs | `contracts/**`, `app-shell/**`, `modules/**`, `auth/**` |
| `contracts/**` | `contracts/**` | `ui-kit/**`, `app-shell/**`, `modules/**`, `auth/**` |
| `app-shell/**` | `ui-kit/**`, `contracts/**`, `app-shell/**`, `auth/**`, lazy `modules/*/manifest` registration only | Direct imports of internal module screens/components/state |
| `modules/<M>/**` | Own `modules/<M>/**`, `ui-kit/**`, `contracts/**`, approved `app-shell` hooks (`SessionContext`, `urlParams`, `JobWindow`, `BusinessHoursConfirm`) | **Any `modules/<N>/**` where `N != M`**; raw cross-module `?screen=` link strings |

### 8.4 Per-module type-check, unit test, and e2e test scope (Council D-2)

- **Type-check:** TypeScript project references (`tsconfig.json` per layer and per `modules/<M>/`, built via `tsc -b`) so editing one module type-checks only that module plus the composition root unless `ui-kit`, `contracts`, or `app-shell` changed.
- **Unit tests:** Vitest project/workspace configuration scoped by `modules/<M>/` (integrated into `tools/delivery/pretest_scope.py` via `ui2/MODULE_MAP.yaml`) so a single-module edit runs that module's Vitest suite + `moduleBoundary.test.ts` + `navModuleCoverage.test.ts`, while shared-layer edits run the full frontend suite.
- **E2E tests:** Playwright specs tagged by module (`@mod-inventory`, `@mod-policy`, `@mod-operations`, `@mod-recovery`, `@shell`); per-ship runs execute touched module tags + a short shell smoke set, while the full suite runs nightly.
- **Chunking & gates:** One Vite build emitting lazy chunk groups per module; `tests/test_html_render_harness.py`, `NoRoleConditionalRenderingInFrontendTest`, and `Ui2ArchitectureTest` (DIR-10) remain mandatory gates.

---

## 9. Ordered implementation steps

Each step is designed to **ship alone** on its own lane with zero lost capability and permanent backward compatibility for existing URLs. Phase 2 backend independence Steps 1–4b (`MODULE_INDEPENDENCE_PHASE2_2026_12_07.md`) proceed independently without waiting on this sequence.

| Step | Scope & deliverable | Touched area | Risk | Requires PO decision / gate |
|---:|---|---|---|---|
| **1** | **Design language v2 & contract freeze:** Choose Visual Design Language v2, resolve open RBAC gaps (§4.3, §10), and freeze `OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` (amending `NAVIGATION_REDESIGN_2026_11_12.md`). | Docs only | Low | **YES — PO decision record (Visual v2 + RBAC gaps) + PO freeze of this contract.** |
| **2** | **RBAC & route-ownership cleanup:** Add `policy_engineer`/`policy_admin` role (decouple Policy from `onboarding_admin`); replace `Optional.empty()` on domain routes (`ComplianceRoutes`, `BackupRoutes`, etc.) with explicit role-mapped actions; fix `operation_admin` & `compliance_admin` gaps; widen `GLOBAL_SEARCH_READ` with server-side module filtering; split `reporting`/`sanitizer` out of `tools` and align admin-config/secret routes in `ModuleRoutes` + `MODULE_MAP.yaml`; update route goldens. | Java (`platform-core`, `service`), `MODULE_MAP.yaml` | Medium | **YES — PO decision record (Step 1) + FROZEN RBAC/security amendment.** |
| **3** | **Derived server-side module entitlement & 403 gate:** Implement `ProductModuleMapping` + mechanical derivation (`ActionRegistry` → `ModuleRoutes.moduleOf` → product module); remove `SessionStatusController.collectPlanes()` suffix fallback and emit `entitled_modules` in `GET /session/status`; enforce `403 MODULE_ACCESS_DENIED` in `RouteActionGate`; add `ModuleEntitlementDerivationTest` and cross-module 403 tests. | Java (`service`, `architecture-tests`) | Medium | **Covered by FROZEN contract (Step 1/2).** |
| **4** | **Audit module tag, correlation ID & masking architecture test:** Add `product_module` and `correlation_id` to `audit_log` / `authz_decisions` (Flyway migration reserved via `reserve-migration.sh`) and `GET /audit-logs` filters; add `ReplayViewerResponseMaskingArchTest` covering every `replay_viewer`-reachable response type; verify strict same-origin CSP (`NexusSecurityHeadersFilter`). | Java (`persistence`, `service`, `architecture-tests`) | Medium | **YES — PO approval for DB migration (and `ui2_apply_module_role_grants()` alignment).** |
| **5** | **Frontend modularization (zero visual change):** Split `src/shell/` into `src/ui-kit/`, `src/contracts/` (route + deep-link schema v1), and `src/app-shell/`; move `src/screens/` into `src/modules/{inventory,policy,operations,recovery,reports,admin}/` (plus empty `change/`); add `moduleBoundary.test.ts`, `navModuleCoverage.test.ts`, `tsc -b` project references, scoped Vitest, and Playwright `@mod-*` tags. | Frontend + `MODULE_MAP.yaml` | Low–medium (moves only) | **No new PO decision** (code/structure only; aligns with Phase 2 Steps 2–3). |
| **6** | **Module switcher, flat rails, Home & last-used entry:** Enable switcher in rail header (entitled modules only), flat 3–6 item module rails, Home cross-module attention, last-used-module landing (Home on first sign-in), Administration split (*Fleet setup* vs *Platform and access*), and typed cross-module deep links (`&from=`) with legacy `?screen=` redirects intact. | Frontend + render harness fixtures | Medium | **YES — `aiview` real-environment visual sign-off across all 30 leaves + URL tabs.** |
| **7** | **Canonical `/m/<module>/<entry>` routes & deep-link hardening:** Activate `/m/<module>/<entry>` canonical URLs with permanent `legacyRoutes.ts` compatibility; remove reliance on query-string `target_ref` for cross-module hand-offs; run full cross-module 403 hand-off e2e & integration tests. | Frontend + Java (`service`) | Low–medium | **Covered by FROZEN contract (Step 1).** |
| **8** | **Parallel per-module screen consolidation (4 independent lanes):** (8a) `inventory` (Devices/Lifecycle/Compliance), (8b) `policy` (Changes & install P1 union), (8c) `recovery` (split 78 KB `BackupScreen` into 4 sub-contexts), (8d) `operations` (Device health + fleet log findings, Diagnostics & support, Forensic tools). Each lane ships independently. | Scoped per `src/modules/<M>/` | Low–medium | **No new PO decision** unless a screen contract changes (`aiview` check per lane). |
| **9** | **Runtime & DB isolation (Phase 2 Steps 5–10, parallel track):** V253–V330 grant refresh, DB roles freeze (D4), pods off `ui2_app`, Flyway bootstrap Job, ownership transfers, `ui2-scheduler`, `ui2-service` `RollingUpdate` 2 replicas, and per-pod credential-store decryption scoping. Closes Council S5. | Java, manifests, DB roles | High | **YES — per Phase 2 D4/D7: DB roles freeze, contract amendments, PO authorization per transfer.** |
| **10** | **Reserved module: Overwatch Change (`ui2-change`, class 3/4 writes):** Build `modules/change/` + `ui2-change` (`NEVER_GENERAL`) + `ui2_change` DB role for Policy installation (P2–P4), Static routes (R1), and future rule disable/delete, with proposed-change hand-off, `security_admin` solo execution + optional per-role two-person approval (PO M4), kill switch, revision pin, and `OUTCOME_UNKNOWN` quarantine. | New unit + `modules/change/` | High | **YES — dedicated PO decision record, FROZEN write contract, per-literal command gate + vendor docs, decision council, and real-environment validation.** |

---

## 10. Open items, contradictions, and UNKNOWNs (reported, not reconciled)

1. **DR-1 vs Path Analysis Phase A contradiction (reported, not reconciled):** `PRODUCT_DIRECTION_RECORD.md` DR-1 states Overwatch consumes Tufin-provided paths rather than building an independent topology/path engine, whereas `PO_DECISION_RECORD_2026_11_03_PATH_ANALYSIS_PHASE_A.md` (RATIFIED) built the in-memory topology graph behind `Trace`. Raised separately for PO adjudication; not reconciled in this contract.
2. **UI Design Language v2 choice:** Pending PO review; must be decided before freezing this contract (PO decision record 2026-12-07 Open items).
3. **RBAC role-set decisions (§4.3):** New `policy_engineer`/`policy_admin` role; mapping of the 15 `Optional.empty()` actions; `operation_admin` and `compliance_admin` entitlements; `GLOBAL_SEARCH_READ` widening; Reports access for `compliance_admin`, `backup_admin`, `viewer`, and `onboarding_admin`; route-ownership cleanups in `ModuleRoutes`.
4. **Customer persona × module usage (`UNKNOWN`, Council D4):** No persona-to-role or per-screen usage telemetry exists in the repository, and live `rbac_roles.permissions` rows are `UNKNOWN`. Requires PO confirmation of real customer directory roles or per-screen usage telemetry.
5. **Optional two-person approval role definitions for Change (`UNKNOWN`, Council D6 / PO M4):** Which non-`security_admin` roles may propose, approve, or execute future class 3/4 changes, and which require two-person approval by default.
6. **Engineering surfaces visibility (Council consensus #6):** Server-side gating of `Delivery plan` (`admin-product`), CI security scan summaries (`SECURITY_SCAN_SUMMARY_READ`), and exclusion of `ui2-e2e` from customer platform health badges.
7. **Per-pod credential-store decryption scoping (`UNKNOWN`, Council S5 / Phase 2 §7):** Required before module/unit isolation provides credential-reach separation (and mandatory before `ui2-change`).
8. **Strict same-origin Content-Security-Policy (`NexusSecurityHeadersFilter.java`, Council Q7):** Verify current CSP header posture and harden before shipping the modular shell.
