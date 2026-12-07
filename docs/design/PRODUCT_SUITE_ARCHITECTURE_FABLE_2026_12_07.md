<!-- Fable consultation 2026-12-07T16:32:38Z, model claude-fable-5-2; unaltered output -->

**Status: DRAFT — consultation output, not implementation authority. Nothing here authorizes a migration, manifest, role change or device write.**

# Overwatch product suite architecture: top-down evaluation (2026-12-07)

Method: read-only review of the files the brief names plus `ui2/MODULE_MAP.yaml`, `SessionStatusController.java`, `ActionRegistry.java`, `ActionClass.java`, `vite.config.ts` and `App.tsx`. I opened 2 of the 30 screenshots (Overview, Policy) and relied on `uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md` for the rest. `navModel.ts` holds 30 leaves, not 28.

## Executive summary

- **Recommendation: Alternative B — one Overwatch entry, three modules now, a fourth reserved.** The modules are **Overwatch Inventory**, **Overwatch Policy Manager** and **Overwatch Operations**, with **Overwatch Change** reserved for the `ui2-change` write unit, plus a thin suite shell (Home, Reports, search, Administration).
- The PO's instinct is right: nobody works in Backup and Policy at once. The two meet only at a few moments, such as before an install or during an incident. A fact card and a deep link serve those moments; a shared menu does not.
- Today the navigation is not shaped by persona. Only 5 planes gate the rail, so a compliance admin sees 8 of 9 top-level entries and about 22 leaves for a one-screen job.
- Under B, a persona sees 1–3 modules and at most 7 entries in the open module. All 30 leaves keep a home (section 3).
- Modules are a product and team grouping. The eleven decided runtime units stay as they are; a module contains 1–5 whole units and no unit is split across modules. D1–D7 need no change.
- Frontend: stay one SPA and make it a modular monolith first (module folders, import fences, scoped tests). Module federation and separate apps are not justified now.
- The module boundary must be enforced server-side at the route prefix. Today the plane list is presentation only and is partly derived by string suffix.
- Two gaps need PO decisions: there is no policy-engineer role, and `operation_admin` has no branch in the plane fallback.
- One authority contradiction is reported, not reconciled: DR-1 (Tufin path authority) versus the ratified path analysis Phase A behind the Trace screen.

## 1. Market and personas

| Persona | Jobs to be done | Frequency | Screens needed | Noise today |
|---|---|---|---|---|
| Firewall / policy engineer | Browse rules, see what changed, clean up unused objects, check zone rules, assess cutover, check install state | Daily | Policy, Changes, Trace, Rule object usage, Zone matrix, Cutover impact, Policy installation | Backups, HA, Scripts, Event trigger, Compliance, most of Administration |
| Network operations (NOC) | HA readiness, failover, device health, failed jobs, diagnostics, support bundles | Daily, incident-driven | Operations tabs, Diagnostics, Support bundles, Packet analysis, Devices | Zone matrix, Cutover, Compliance frameworks, Rule usage |
| Backup / recovery owner | Coverage, failed backups, retention, restore readiness | Daily check, weekly review | Backups, Jobs | All Policy screens, Compliance, Tools |
| Compliance / audit | Posture by framework, failing controls, evidence gaps, zone matrix, reports | Weekly, audit periods | Compliance, Zone matrix, Reports, Lifecycle | Operations (7 tabs), Backups, Tools |
| Security management | Exposure, posture trend, "what to look at today" | Weekly | Overview, Reports, Lifecycle and security | Nearly every working screen |
| Onboarding / estate owner | Enroll devices, discovery, credentials, collection scope, lifecycle | Weekly | Devices, Device registry, Lifecycle | Policy analysis, Operations |
| Read-only auditor (aiview) | Verify any screen, masked | On demand | All, masked | None by definition, but locked controls dominate (review item 9) |
| Platform admin | Identity, roles, schedules, notifications, platform health, audit log | Occasional | Administration | All domain screens |

**Who needs Backup and Policy together?** No persona, as a standing view. The real cross-persona workflows are moments:

| Workflow | Path | What it needs |
|---|---|---|
| Rule cleanup → change → install → backup check | Policy Manager → Change → (Operations fact) | A hand-off carrying rule, container and revision; "last backup of target" shown as a fact inside the change, not a trip to Backups |
| Incident: what changed, can we recover | Operations → Policy Manager Changes → Operations Backups | Device-scoped deep links both ways |
| Audit finding → fix | Compliance → Devices (configuration) → Change | Control and device carried in the link |
| Onboard device → first evidence | Inventory → Operations Jobs | Job link (exists today as `?job=<id>`, `navModel.ts:148`) |
| Failover window | Operations HA → Device health → Backups | All inside one module under B |

Measured current load, computed from `navModel.ts` gates and the fallback in `SessionStatusController.java:201-233`:

| Role | Top-level entries seen | Leaves seen |
|---|---|---|
| `security_admin` | 9 | 30 |
| `operator` | 9 | 26 |
| `viewer` | 9 | 24 |
| `onboarding_admin` | 9 | 27 |
| `compliance_admin` | 8 | 22 |
| `backup_admin` | 7 | 21 |

Caveat: a `rbac_roles.permissions` row overrides the fallback (`SessionStatusController.java:213-218`), and the live rows are UNKNOWN. Backups, Operations, Reports, Trace, Changes, Diagnostics and Support bundles carry no `requiredPlane`, so every session lists them.

## 2. Product packaging and bounded contexts

Bounded contexts follow the decided units and data planes: Estate (inventory, onboarding, lifecycle), Configuration, Compliance, Policy, Backup and recovery, Failover, Diagnostics, Automation (scripts, event trigger), Analysis tools, Change (future) and Platform.

| | A. One product, regrouped nav | B. 3 modules + Change reserved | C. 6–7 fine-grained modules |
|---|---|---|---|
| Top-level entries, any persona | About 6, the same for everyone | 1–3 modules, then 4–7 entries | 7–8 launcher tiles, then 1–3 entries |
| Leaves in view for a compliance admin | About 20 | 5 | 2–3, across 3 modules |
| Module hops for cleanup → change → backup check | 0 | 1 (Policy Manager → Change) | 3–4 |
| Team / test boundary | None; one nav, one bundle | 3 folders, 3 test scopes, 3 owners | 7 scopes; Backup and Compliance modules are 1 leaf each |
| Maps to backend units | No mapping | Each module = 1–5 whole units | About 1:1 with units |
| Sellable / enable-able | No | Yes: 3 modules, capabilities inside | Yes, but too granular to explain |
| Main risk | Does not answer the PO's separation goal | Needs a server-side entitlement and deep-link contract | Recreates today's 9-entry menu as a launcher |

**Recommendation: B.**

| Module | Principle stage | Entries | Leaves | Runtime units |
|---|---|---|---|---|
| Overwatch Inventory | SEE, VERIFY | 4 | 4 | inventory, configuration, compliance |
| Overwatch Policy Manager | VERIFY, TRACE | 6 | 7 | policy |
| Overwatch Operations | RECOVER, OPERATE (class 0–1) | 7 | 11 | failover, backup, diagnostics, script execution, tools |
| Overwatch Change (reserved) | OPERATE (class 3/4) | not built | 0 | change |
| Suite shell + Administration | — | 2 + 6 | 8 | platform, scheduler |

Why 3 and not 4 now: Compliance today is device-hardening checks on configuration (CIS, NIST, PCI controls). It is one leaf with its own unit. A one-leaf module adds a switcher entry without removing clutter. Entitlement is per capability, so Compliance can still be enabled or sold separately inside Inventory. If it grows into several screens, promoting it to a module is a navigation change only.

## 3. Information architecture and navigation

- **Entry.** One login. A user entitled to one module lands on that module's first entry. Others land on Home, which is today's Overview: fleet figures and "What to look at today", filtered to entitled modules, with each row linking into its module.
- **Module switcher.** At the top of the rail; lists entitled modules only. The rail below shows only the open module's entries. Home and Reports sit above the switcher; Administration stays at the foot behind the gear.
- **Depth.** Module → entry → in-page tabs. One level of nesting in the rail, as today.
- **Global search.** Stays in the shell; results are grouped by module and filtered by entitlement on the server. Today `GLOBAL_SEARCH_READ` requires `onboarding_admin` (`ActionRegistry.java:598`), which needs a decision before search can be the cross-module spine.
- **Deep links with context.** A link carries a typed opaque reference (device, cluster, container, rule, job, control) and nothing else. The target module resolves it under its own authorization and masking. Every device, rule and job identity is a link to its home module. "Propose change" in Policy Manager and Operations opens Change with the reference and the revision pin.
- **Reports.** One catalogue in the shell. Each module lists "Reports" pre-filtered to its category; `ReportTemplate.java` already carries a category per template.

Leaf-by-leaf mapping (all 30):

| # | Current leaf | Module | Entry / sub-context |
|---|---|---|---|
| 1 | Overview | Suite shell | Home |
| 2 | Devices | Inventory | Devices (device workspace incl. configuration tabs) |
| 3 | Policy | Policy Manager | Policy |
| 4 | Trace | Policy Manager | Trace |
| 5 | Changes | Policy Manager | Changes |
| 6 | Rule object usage | Policy Manager | Analysis › Rule object usage |
| 7 | Zone matrix | Policy Manager | Zone matrix |
| 8 | Cutover impact | Policy Manager | Analysis › Cutover impact |
| 9 | Compliance | Inventory | Compliance |
| 10 | Lifecycle and security | Inventory | Lifecycle and security |
| 11 | Backups | Operations | Backups |
| 12 | HA and failover | Operations | HA and failover |
| 13 | Jobs | Operations | Jobs (other modules link here pre-filtered) |
| 14 | Device health | Operations | Device health |
| 15 | Policy installation | Policy Manager | Policy installation |
| 16 | Static routes | Operations | Static routes (write hand-off to Change later) |
| 17 | Script execution | Operations | Automation › Script execution |
| 18 | Event trigger | Operations | Automation › Event trigger |
| 19 | Reports | Suite shell | Reports |
| 20 | Packet analysis | Operations | Toolbox › Packet analysis |
| 21 | Data sanitizer | Operations | Toolbox › Data sanitizer |
| 22 | Diagnostics | Operations | Toolbox › Diagnostics |
| 23 | Support bundles | Operations | Toolbox › Support bundles |
| 24 | Device registry | Inventory | Onboarding (registry, discovery) |
| 25 | Access and identity | Administration | unchanged |
| 26 | Scheduled jobs | Administration | unchanged |
| 27 | Notifications and logging | Administration | unchanged |
| 28 | Platform status | Administration | unchanged |
| 29 | Audit log | Administration | unchanged |
| 30 | Delivery plan | Administration | unchanged; engineering-only visibility is the queued review lane C |

Policy installation moves because its route `/api/v2/operations/policy-install` is already owned by the policy module (`MODULE_MAP.yaml:65`).

## 4. Security architecture

Role × module entitlement, derived from current grants in `ActionRegistry.java`. R = read, W = module writes, M = masked read, — = no entry, ? = PO decision.

| Role | Inventory | Policy Manager | Operations | Change (future) | Administration |
|---|---|---|---|---|---|
| `security_admin` | R/W | R/W | R/W | approve | R/W |
| `operation_admin` | R | ? (no `POLICY_READ` today) | R/W | ? | scheduled jobs |
| `operator` | R | — today | R + run | — | — |
| `viewer` | R | Zone matrix, Cutover read only | R | — | — |
| `onboarding_admin` | R/W onboarding | R + collect, cutover write | R | — | registry |
| `compliance_admin` | Compliance R/W | Zone matrix R/W, Cutover R | — | — | — |
| `backup_admin` | R (device context) | — | Backups R/W, job reconcile | — | — |
| `replay_viewer` (aiview) | M | M | M + approved CLASS_0 starts | never | never |

What the module boundary must enforce on the server:

1. **Entitlement at the route prefix.** `MODULE_MAP.yaml` already assigns every route prefix to a module, with a golden decision table per module. Add a deny-by-default module check before the per-action gate.
2. **Server-computed module list in the session.** Replace the suffix-matching fallback (`token.endsWith("viewer")` also matches `replay_viewer`; `operation_admin` has no branch) with an explicit role → module → capability table.
3. **Masking stays central.** aiview masking is applied in the platform service for every module. A module never returns an unmasked projection to choose from, and deep-link references are opaque IDs.
4. **Read and write separation.** Class 3/4 writes exist only in Change, backed by `ui2-change` (D3). Policy Manager and Operations stop at a proposed-change record. Class 1 recovery writes stay in backup and failover, and scheduled script writes stay in the script runner, as D3 states. The browser submits typed intent only.
5. **Audit.** Every hand-off between modules is an audited event with the requesting module, the reference and the actor. Change keeps an insert-only ledger and four-eyes approval, as the phase 2 document describes.
6. **Database.** One login role per unit (D4). The residual risk is the platform service, which reads every table to serve every module (`MODULE_MAP.yaml:21`). The mitigation is the existing `ServiceModuleVerticalFenceTest`, plus narrow read views per module over time.

## 5. Frontend architecture

Current state: one Vite SPA served by `ui2-service`; screens are lazy-loaded from `App.tsx`; `src/modules/<m>/api.ts` exists for 8 code modules, but screens sit in a flat `src/screens/` mapped by file-name prefix; everything under `ui2/frontend/src/` falls back to the `platform-shared` rule and the `shell` CI component.

| Option | Verdict |
|---|---|
| Single SPA, module shells (modular monolith) | **Recommended now.** One auth, one masking surface, one design system; isolation by folders, fences and test scope |
| Module federation / separately built bundles | Not now. One repository and one image are decided; federation adds shared-dependency and singleton problems for no measured gain. Revisit if modules need separate release cadences |
| Separate apps | Rejected. Duplicates session and masking surfaces and breaks the single entry |

Staged path:

1. **Folders and fences.** `src/modules/<module>/` holds screens, API client, tests and fixtures. Shell and design system are the only shared imports; a lint or architecture test forbids module → module imports. `navModel.ts` stays the single list and gains a `module` field per entry.
2. **Scoped tests.** Vitest and e2e are selected by module folder (phase 2 steps 2 and 3 already plan this).
3. **Per-module chunks and addresses.** One build, one chunk group per module, addresses of the form `/<module>/<entry>` with the existing legacy rewrite kept for old `?screen=` links.
4. **Separately shipped bundles** only if stage 3 measurements show the single build is the bottleneck.

Shell contract: session and entitlements, navigation, masking badge, global search, page scaffold (`ScreenHeader`, `FilterToolbar`, `DetailDrawer`, state panels), formatting and the link registry. State is not shared between modules except through the address and the session.

## 6. Backend and data mapping

| Module | Runtime units (decided) | Data planes | DB login roles |
|---|---|---|---|
| Inventory | inventory, configuration, compliance | H, I, J; writes into shared C | `ui2_inventory`, `ui2_configuration`, `ui2_compliance` |
| Policy Manager | policy | E | `ui2_policy` |
| Operations | failover, backup, diagnostics, script execution, tools (packet analysis) | K, G, L, F; sanitizer tables sit in D | `ui2_failover`, `ui2_backup`, `ui2_diagnostics`, `ui2_packet_analysis`; script runner role UNKNOWN |
| Change (future) | change | new plane, not designed | new role, insert-only ledger |
| Shell + Administration | platform (`ui2-service`), scheduler | A, B, D | `ui2_service`, `ui2_scheduler` |

- **Units serving several modules:** platform (API, auth, masking for all), scheduler (producers for all), and the shared planes B (jobs) and C (devices, endpoints, credentials).
- **Modules spanning several units:** Inventory (3) and Operations (5). This is intended: units are the deploy and blast-radius grain, modules are the human grain.
- **No decided unit boundary is wrong for this packaging.** No conflict with D1–D7.
- **Reports** is labelled under `tools` in `MODULE_MAP.yaml` but runs in the service pod and reads every plane. Relabel it to platform so a report change does not count as an Operations change.

## 7. Delivery and development independence

For "change compliance → only compliance rebuilds, restarts and is tested" to hold end to end:

| Layer | Requirement | State |
|---|---|---|
| Code ownership | One folder per unit in worker, service, persistence and frontend | Worker and routes done; persistence split is step 4b; frontend folders not done |
| Test scope | Unit tests + architecture tests + module-scoped vitest and e2e | Phase 2 steps 1–3 |
| Deploy | Only the unit's pod rolls; service rolls only if a screen or controller changed | Largely true since 2026-12-06 |
| Inter-module contracts | Route prefix + golden decision table; link registry; job types; DB read views | First exists; link registry is new |
| Versioning | Additive-only within `/api/v2`; a breaking change needs a new path and a deprecation window; the producer owns the contract test | To be written into the link and API contract |
| Shared code | A change in shell, design system or `platform-core` is a separate lane from a module lane | Phase 2 step 2 (module-affinity batching) |

Add a `product_module` field to `MODULE_MAP.yaml` so tooling can report and batch by product module as well as by unit.

## 8. Migration path

| # | Step | Size | Risk | Needs |
|---|---|---|---|---|
| 1 | Record the packaging: modules, names, the leaf table above | S | Low | **PO decision record** |
| 2 | Add `module` to `navModel.ts`; rail shows switcher plus the open module's entries; addresses unchanged | M | Low | Amendment to the approved navigation redesign (PO); render harness and fixtures |
| 3 | Regroup leaves: Backups and the four Tools under Operations, Policy installation under Policy Manager, Device registry under Inventory, Reports in the shell | S | Low | Covered by step 1 |
| 4 | Home: Overview becomes entitlement-filtered Home with a per-module landing | S–M | Low | — |
| 5 | Frontend folders, import fences, module-scoped vitest | M | Low (moves only) | Aligns with phase 2 step 3 |
| 6 | Server-side module entitlement: explicit role → module table, route-prefix check, session payload | M | Medium | **FROZEN contract** (security boundary) |
| 7 | Link registry and context hand-off between modules | M | Low–medium | Short contract |
| 8 | Address scheme `/<module>/<entry>` with legacy rewrites (mail templates link `/?screen=compliance`) | M | Medium | — |
| 9 | Role model: policy role, `operation_admin` planes, Reports for `compliance_admin`, search gate | M | Medium–high | **PO decision record** + RBAC amendment |
| 10 | Overwatch Change UI on `ui2-change` | L | High | PO decision record, FROZEN write contract, command gate, real-environment validation |

Steps 2–5 give the PO's "simpler UI, no clutter" result without any backend change. Each step ships alone and no leaf disappears at any point.

## 9. Risks and UNKNOWNs

- **Contradiction, reported not reconciled:** `PRODUCT_DIRECTION_RECORD.md` DR-1 says Overwatch does not build its own topology or path engine. `PO_DECISION_RECORD_2026_11_03_PATH_ANALYSIS_PHASE_A.md` (RATIFIED) builds an in-memory topology graph, and the Trace screen sits on it. Whether the later record supersedes DR-1 is UNKNOWN; I read only its first 30 lines.
- **Live `rbac_roles.permissions` values:** UNKNOWN. The per-role counts in section 1 hold only where the fallback applies.
- **Plane inventory is stale:** the A–L table list covers V1–V211; head is V330. The plane of script, event-trigger, static-route and support-bundle tables is not in the document I read (D4 already calls for the grant refresh).
- **Licensing:** whether modules will be sold or only enabled per deployment is UNKNOWN. I found no entitlement or licence mechanism in the files I read.
- **Credential scope per pod:** UNKNOWN (phase 2 section 7). Until solved, module separation does not separate credential reach.
- **Policy-engineer role:** `POLICY_READ` admits only `security_admin`, `onboarding_admin` and `replay_viewer` (`ActionRegistry.java:443-444`). Policy Manager has no natural role today.
- **Visual direction** is pending. The switcher and Home must be designed inside whichever alternative the PO picks.
- **Risk of B:** modules harden into silos. The mitigation is the link registry and fact cards, tested as contracts.

## Architecture diagram

```mermaid
flowchart TB
  subgraph Personas
    PE[Policy engineer]
    NO[Network operations]
    BO[Backup owner]
    CA[Compliance / audit]
    SM[Security management]
    AV[aiview, masked]
    PA[Platform admin]
  end
  subgraph Suite["Overwatch: one entry, one shell"]
    HOME[Home, Reports, Search]
    INV[Overwatch Inventory]
    PM[Overwatch Policy Manager]
    OPS[Overwatch Operations]
    CHG[Overwatch Change, reserved]
    ADM[Administration]
  end
  subgraph Units["Runtime units"]
    U1[inventory]
    U2[configuration]
    U3[compliance]
    U4[policy]
    U5[failover]
    U6[backup]
    U7[diagnostics]
    U8[script execution]
    U9[tools]
    U10[change, future]
    U11[platform service]
    U12[scheduler]
  end
  subgraph Planes["Data planes"]
    PH[H I J]
    PEp[E]
    PK[K G L F]
    PN[new change plane]
    PS[A B C D]
  end
  PE --> PM
  NO --> OPS
  BO --> OPS
  CA --> INV
  CA --> PM
  SM --> HOME
  AV --> HOME
  PA --> ADM
  HOME --> INV & PM & OPS
  PM -. proposed change .-> CHG
  OPS -. proposed change .-> CHG
  INV --> U1 & U2 & U3
  PM --> U4
  OPS --> U5 & U6 & U7 & U8 & U9
  CHG --> U10
  ADM --> U11
  HOME --> U11
  U11 --- U12
  U1 & U2 & U3 --> PH
  U4 --> PEp
  U5 & U6 & U7 & U9 --> PK
  U10 --> PN
  U11 & U12 --> PS
```

Persona × module (P = primary, S = secondary via links, — = not shown):

| Persona | Inventory | Policy Manager | Operations | Change | Administration |
|---|---|---|---|---|---|
| Policy engineer | S | P | — | requester | — |
| Network operations | S | — | P | requester (routes) | — |
| Backup owner | S | — | P (Backups, Jobs) | — | — |
| Compliance / audit | P (Compliance) | S (Zone matrix) | — | — | — |
| Security management | S | S | S | approver | — |
| Onboarding / estate owner | P | S | S (Jobs) | — | registry |
| aiview | masked | masked | masked | — | — |
| Platform admin | — | — | — | — | P |

## Product Owner decisions

| # | Decision | Recommendation |
|---|---|---|
| P1 | Packaging: A, B or C | **B** |
| P2 | Module count and names | Three now (Inventory, Policy Manager, Operations), Change reserved as the fourth |
| P3 | Compliance: inside Inventory or its own "Assurance" module | Inside Inventory now; promote when it has several screens |
| P4 | Backups under Operations | Yes; the code already gives `backup_admin` the Operations plane |
| P5 | Tools dissolved into Operations › Toolbox; Reports and Home in the shell | Yes |
| P6 | Policy installation moves to Policy Manager | Yes; its route is already policy-owned |
| P7 | Server-side module entitlement as a frozen contract | Yes, before any module is described as separately enable-able |
| P8 | Role model: add a policy role; fix `operation_admin`; decide Reports for `compliance_admin` and the global search gate | Yes; one decision record covering all four |
| P9 | Frontend: modular monolith now, federation deferred | Yes |
| P10 | DR-1 versus path analysis Phase A | Record which governs; I do not choose between them |
| P11 | Landing: Home for multi-module users, direct module landing for single-module users | Yes |
