<!-- Argon consultation 2026-12-07T16:38:03Z, model gemini-4-neon-xhigh, effort xhigh; unaltered output -->

**Status: DRAFT — top-down architecture evaluation and recommended design (read-only consultation; not implementation authority).**  
**Role:** Independent Senior Product & Software Architect (`ARCHITECTURE` movement; read-only).  
**Scope:** Top-down product suite architecture for Overwatch grounded in repository source, [navModel.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/navModel.ts), [UI_REVIEW_2026_12_07_SCREENS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md), [MODULE_INDEPENDENCE_PHASE2_2026_12_07.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md) (D1–D7 preserved), [DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md), and [AGENTS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/AGENTS.md). No Class 2+ write is authorized.

---

## Executive Summary

Overwatch currently renders as one monolithic 9-domain, **30-leaf** sidebar ([navModel.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/navModel.ts#L49-L109)) where only 9 leaves carry a UI plane filter and the server leaves most read endpoints open to any authenticated role. Every persona therefore sees Backup quotas next to 233,714 policy rules, HA failovers, CI scan leaks, and 7 Administration pages — confirming the Product Owner's "jack of all trades" diagnosis.

**Recommendation: Adopt Alternative B — a 4-Module Product Suite (+ reserved 5th `Change` slot) over one thin Platform Shell.**
1. **Overwatch Inventory** *(Estate, Configuration, Lifecycle & Compliance — `SEE + VERIFY`)*: 3 flat nav items.
2. **Overwatch Policy** *(Policies, Hygiene, Insights, Trace, Changes & Install, Rule Usage, Zone Matrix, Cutover — `TRACE`)*: 6 flat nav items.
3. **Overwatch Recovery** *(Backup Fleet, Deviations, Retention & Quotas, Recovery/Downloads — `RECOVER`)*: 4 flat nav items.
4. **Overwatch Operations** *(HA & Failover, Device Health, Jobs, Automation & Routes, Diagnostics & Support, Forensic Tools — `OPERATE`)*: 6 flat nav items.
5. **Reserved Future Module — Overwatch Change** *(Class 3/4 policy & static-route writes on `ui2-change`, D3)*: Tufin SecureTrack → SecureChange hand-off target, gated behind its own PO decision record and FROZEN write contract.

One **Platform Shell** provides **Home (Overview)**, a **Module Switcher**, **Global Search**, **Reports**, and a separate **Administration** console. Cognitive load drops from **21–30 visible entries to 3–6 flat items per active module** (zero nested accordions), zero capability is lost (all 30 leaves mapped), D1–D7 backend runtime units require **no reopening**, and a **staged Modular SPA** (npm workspace packages + import fences + scoped tests) enables concurrent team development immediately without micro-frontend runtime fragility.

---

## Architecture Overview Diagram

```mermaid
flowchart LR
  subgraph P["1. Enterprise Personas"]
    P1["Policy Engineer"]
    P2["NetOps / NOC"]
    P3["Backup / DR Owner"]
    P4["Compliance Officer"]
    P5["Management / Viewer"]
    P6["aiview (Masked)"]
    P7["Platform / Onboarding Admin"]
  end

  subgraph S["2. Overwatch Platform Shell (One Entry: Home, Switcher, Global Search, Reports, Admin)"]
    M1["Overwatch Inventory\n(Devices/Config, Lifecycle, Compliance)"]
    M2["Overwatch Policy\n(Policies, Trace, Changes/Install,\nRule Usage, Zone Matrix, Cutover)"]
    M3["Overwatch Recovery\n(Backups, Deviations,\nRetention/Quotas, Recovery)"]
    M4["Overwatch Operations\n(HA/Failover, Health, Jobs,\nScripts/Routes, Diagnostics, Forensics)"]
    M5["Overwatch Change (Future)\n(Proposed Changes, 4-Eyes Approval,\nClass 3/4 Execution)"]
    MA["Platform Admin & Shell\n(Registry, Access, Schedules/Intake,\nNotifications, Status, Audit, Reports)"]
  end

  subgraph R["3. Backend Runtime Units (Phase 2 D1-D7: 11 Units + Future ui2-change)"]
    U_SVC["ui2-service\n(Gateway, Auth/RBAC, Masking,\nReports, Sanitizer, Static UI)"]
    U_SCH["ui2-scheduler\n(Producers, Reconciler, Notify)"]
    U_INV["ui2-inventory"]
    U_CFG["ui2-configuration"]
    U_CMP["ui2-compliance"]
    U_POL["ui2-policy"]
    U_BAK["ui2-backup"]
    U_FO["ui2-failover (Class 1)"]
    U_DIA["ui2-diagnostics (Class 0)"]
    U_SCR["ui2-script-runner"]
    U_PA["ui2-packet-analysis\n(No device/cred access)"]
    U_CHG["ui2-change (Future, NEVER_GENERAL)\n(All Class 3/4 writes)"]
  end

  subgraph D["4. PostgreSQL Data Planes (One DB, One Flyway Sequence, Per-Unit Login Roles + RLS)"]
    D_AB["Planes A-D: Audit, Jobs/RLS,\nDevices/Creds, Auth/RBAC/Reports"]
    D_HIJ["Planes H, I, J:\nInventory/Lifecycle, Config, Compliance"]
    D_E["Plane E (+V216-V313):\nPolicy, Zone Matrix, Cutover, ROU"]
    D_G["Plane G (+V225-V227):\nBackups, Quotas, Deviations"]
    D_KLF["Planes K, L, F (+V251-V330):\nFailover, Logs/Diag/Scripts, PCAP"]
    D_CHG["Future Change Ledger\n(Insert-only + Narrow Views)"]
  end

  P1 --> M2
  P2 --> M4
  P3 --> M3
  P4 --> M1
  P5 --> MA
  P6 --> S
  P7 --> MA

  M1 --> U_SVC
  M2 --> U_SVC
  M3 --> U_SVC
  M4 --> U_SVC
  M5 -. "future" .-> U_SVC
  MA --> U_SVC

  U_SVC --> U_INV & U_CFG & U_CMP & U_POL & U_BAK & U_FO & U_DIA & U_SCR & U_PA
  U_SVC -. "proposed-change ledger" .-> U_CHG
  U_SCH --> D_AB

  U_SVC --> D_AB
  U_INV & U_CFG & U_CMP --> D_HIJ
  U_POL --> D_E
  U_BAK --> D_G
  U_FO & U_DIA & U_SCR & U_PA --> D_KLF
  U_CHG -. "future" .-> D_CHG
```

---

## 1. Market and Personas

### Direct Answer to the Product Owner's Core Question
**Who looks at Backup and Policy at the same time? Almost nobody.** In enterprise firewall estates (e.g., Check Point MDS + Palo Alto Panorama + ASA/FortiGate fleets), policy engineering and backup/DR assurance are distinct jobs with different cadences, different approval chains, and different risk tolerances. Showing Backup store quotas beside 233,714 policy rules creates noise for both groups.

**Where genuine cross-persona workflows DO exist** (evidence already present in the codebase):
1. **Policy Cleanup → Change → Install → Backup Verification**: A Policy Engineer identifies unused rules (`Rule object usage` / `Policy Insights`), drafts a change (future `Overwatch Change`), checks `Policy installation` sync ([PolicyInstallMonitoringPanel.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/PolicyInstallMonitoringPanel.tsx#L118-L120)), and verifies target gateway backup recency; post-change, `BackupDeviationCard` detects `Major change` and links directly to the device's configuration diff ([BackupDeviationCard.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/BackupDeviationCard.tsx#L36)).
2. **Compliance / Zone Violation → Policy Rule or Config Remediation**: A Compliance Officer sees a failing CIS control or Zone Matrix violation on `FW-GOLF-02` / `RULE-ZULU-2213` and clicks directly to the rule in Policy ([ViolationsTab.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/zonematrix/ViolationsTab.tsx#L54)) or configuration tab in Inventory ([HeaderStatePills.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/HeaderStatePills.tsx#L47-L50)).
3. **Outage / Failover Triage (NOC) → Config, Logs, Diagnostics, PCAP, Backup Check**: A NOC engineer sees `CLS-BRAVO-07` `Not ready` or a crash alert in `Device health`, jumps to device logs/config, runs `Diagnostics` / `Support bundles` / `Packet analysis` ([PacketDeviceEventsTab.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/packetanalysis/PacketDeviceEventsTab.tsx#L243)), and checks backup freshness before executing failover.
4. **Executive Oversight → Targeted Drill-Down**: Leadership reads `Overview` or `Reports` and clicks a single "Act now" item (7 unready clusters, 2 missing backups, 62 KEV-affected devices) into its owning module.

These workflows require **typed, context-carrying deep links and summary badges on shared entities** (`device_id`, `cluster_ref`, `policy_id`, `rule_id`), **not** a shared left menu dumping all 30 screens together.

### Persona Analysis and Persona × Module Matrix

| Persona (Typical Code Role) | Primary Jobs-to-be-Done | Cadence | Screens Needed Today | Screens That Are Pure Noise | Inventory | Policy | Recovery | Operations | Change *(Future)* | Shell / Admin |
|---|---|---|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Firewall / Policy Engineer** *(gap: no dedicated `policy_admin` role today; uses `security_admin` / `onboarding_admin`)* | Inspect rules/objects, triage hygiene & Policy Insights, trace paths (Tufin DR-1), verify rule usage, manage zone matrix & cutover, check install sync | Daily / continuous | Policy, Trace, Changes, Rule usage, Zone matrix, Cutover, Policy install, Device read-only, ZM-01/ACI-01 reports | Backups & quotas, HA failover, Scripts, Support bundles, Packet analysis, Sanitizer, LDAP/SAML, Delivery plan | Read | **Primary** | None *(badge only)* | None | **Primary** *(propose)* | Home, Reports |
| **Network Operations / NOC** (`operation_admin`, `operator`) | Monitor HA readiness & execute controlled failovers, triage Device health & failed Jobs, run Diagnostics, collect Support bundles, preview Static routes, run Scripts, inspect PCAPs & sanitize TAC files | Shift / incident-driven | HA & failover, Device health, Jobs, Diagnostics, Support bundles, Static routes, Scripts, Packet analysis, Sanitizer, Device detail, Overview | Zone matrix, Cutover, Rule usage, Compliance frameworks, Lifecycle catalog, Backup quotas, Access/LDAP/SAML | Read | None *(or Read)* | Read *(pre-change check)* | **Primary** | **Secondary** *(static route R1 / approve)* | Home, Reports |
| **Backup & Recovery Owner** (`backup_admin`) | Ensure 100% archive coverage after 02:00 window, resolve failures & size anomalies, manage targets/retention/quotas/baselines, retrieve encrypted DR archives | Daily post-02:00 + weekly DR | Backups, Backup-scoped Jobs & reconciliation, Device Config diff (on major change), RPT-03 report | Policy (all 6 leaves), Compliance, HA failover, Scripts, Diagnostics, Support bundles, Packet analysis, Sanitizer, Access | Read *(config diff)* | None | **Primary** | None *(own jobs in Recovery)* | None | Home, Reports |
| **Compliance & Security Assurance** (`compliance_admin`) | Track CIS/NIST/PCI/Financial posture, close "No evidence" gaps, confirm Zone Matrix references, track KEV/CVE & EoS/licenses, generate audit/lifecycle reports | Weekly + KEV events + audits | Compliance, Lifecycle & security, Zone matrix (reference confirm & evaluate), Reports (RPT-01/02/17, LIC-01, ADM-01, ZM-01), Overview | Backups, HA failover, Jobs, Device health, Static routes, Scripts, Diagnostics, Support bundles, Packet analysis, Sanitizer | **Primary** | **Scoped** *(Zone Matrix)* | None *(RPT-03 via Reports)* | None | **Secondary** *(compliance sign-off)* | Home, Reports |
| **Security / Network Management** (`viewer`) | Morning risk glance, framework trends, KEV & license exposure, HA/backup coverage summaries, weekly executive PDFs | Daily 2 min / weekly | Overview, Reports, read-only posture summaries | All operational, configuration, tooling, and administration consoles (24+ screens) | Read *(summary)* | None *(or Read)* | Read *(summary)* | Read *(summary)* | None | **Primary** *(Home, Reports)* |
| **Read-Only Masked Auditor (`aiview`)** (`replay_viewer`) | Masked estate verification, UI/evidence inspection, read-only collections/readiness, masked Packet Analysis runs, engineering status review | Continuous / PO review | Masked views across all modules (except Sanitizer); engineering surfaces (`Platform status` CI scans, `Delivery plan`) | Role-locked create forms, dead buttons, raw/write flows ([UI_REVIEW_2026_12_07_SCREENS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md#L81-L86)) | Read *(masked)* | Read *(masked)* | Read *(masked)* | Read *(masked)* | None | **Full Masked** *(+ Eng view)* |
| **Platform / Onboarding Admin** (`security_admin`, `onboarding_admin`) | Enroll/retire devices, manage credentials & SSH/TLS trust, configure LDAP/SAML/RBAC/sessions, control scheduled jobs & event intake, inspect Audit log & Platform status, release failover/backup incidents | Ad hoc / change windows | All 7 Administration pages + incident overrides (`BACKUP_SIZE_ANOMALY_ACCEPT`, `CP_FAILOVER_INCIDENT_RELEASE`, `ADVISORY_FIX_RULE_DECIDE`) | Day-to-day rule cleanup or PCAP triage while performing platform administration | Admin *(enroll)* | Admin *(overrides)* | Admin *(overrides)* | Admin *(overrides)* | Admin *(kill switch)* | **Primary** *(Admin)* |

---

## 2. Product Packaging and Bounded Contexts

### Evaluation of Alternatives

| Dimension | **Alternative A: One Product, Consolidated Nav** | **Alternative B (Recommended): 4-Module Suite + Shell (+ Future `Change`)** | **Alternative C: 6–7 Fine-Grained Modules** |
|---|---|---|---|
| **Packaging shape** | 1 app; 9 domains trimmed to ~6 domains (~18 leaves); no switcher | **4 modules** (`Inventory`, `Policy`, `Recovery`, `Operations`) + **Platform Shell** (`Home`, `Reports`, `Administration`) + reserved 5th `Change` slot | 7 modules (`Inventory`, `Compliance`, `Policy`, `Recovery`, `Failover`, `Diagnostics & Forensics`, `Change`) + Shell |
| **Cognitive load (visible nav items per persona)** | Backup owner: **12–16**; Policy eng: **14–18**; NOC: **16–20**; Admin/`aiview`: **18–22** | Backup owner: **4**; Compliance officer: **3**; Policy eng: **6**; NOC: **6**; Admin (in Admin): **6**; zero nested accordions | 1–5 per module, **but** Compliance switches across 3 modules and NOC switches across 3–4 modules per outage |
| **Commercial / enablement fit** | Poor — cannot sell or enable Policy without Operations/Recovery cleanly | **High** — mirrors market NSPM suites (base Inventory/Compliance + Policy + Recovery + Operations + future Change) | High granularity, but thin 1–2 screen modules (`Compliance` = 1 screen; `Forensics` = 2 screens) feel fragmented |
| **Team & code isolation** | Weak — shared flat `screens/` and shared nav tree cause merge contention | **Strong** — 4–5 balanced frontend packages with zero cross-module imports; maps cleanly onto D1–D7 backend units | Strong, but multiplies shell/routing/testing boilerplate across tiny modules |
| **Mapping to decided backend units (D1–D7)** | All 11 units hide behind one UI monolith | **Clean N:1 composition** — finer-grained backend units compose cleanly into 4 cohesive product modules (zero D1–D7 conflict) | Near 1:1 with worker pods, leaking backend decomposition into user navigation |
| **Pros** | Lowest immediate UI effort; no module switcher needed | Directly solves "Backup vs Policy" clutter; aligns with `SEE→VERIFY→TRACE→RECOVER→OPERATE`; Tufin-style `Policy → Change` seam ready; balanced module sizes (3–6 items each) | Maximum isolation per capability; minimal blast radius per tiny UI package |
| **Cons** | Remains a "jack of all trades"; fails PO's modularization & independent-product goal | Requires a Module Switcher, server-side module entitlements, and typed cross-module deep links | Switcher fatigue during incident triage; uneven module density (1 vs 7 screens); higher coordination cost |

### Why Alternative B (4+1 Suite) Wins — With Numbers
- **Navigation clutter drops by 73–87%**: Today a user sees up to **30 leaves** across 9 accordion groups (plus 17 hidden sub-tabs inside Administration and 7 inside Operations). Under Alternative B, a user sees **3–6 flat items** inside their active module and **0 nested accordions**.
- **Balanced bounded contexts**: Merging `Devices/Config` + `Lifecycle` + `Compliance` into **Overwatch Inventory** (3 entries) avoids a 1-screen Compliance orphan (`compliance` has 1 screen and 1 DB table, `compliance_evaluation`, reading directly from Inventory and Configuration evidence). Keeping **Overwatch Recovery** separate from **Overwatch Operations** directly separates `backup_admin` (`ui2-backup`, Plane G, 02:00 daily window) from `operation_admin` (`ui2-failover`/`ui2-diagnostics`, Planes K/L).
- **Tufin-ready write boundary**: Keeping **Overwatch Policy** read/analyze/propose (`ui2-policy`) and reserving **Overwatch Change** (`ui2-change`, D3) gives an exact SecureTrack → SecureChange seam without mixing Class 0 parsers and Class 3/4 write credentials.

---

## 3. Information Architecture and Navigation

### Shell Mechanics (Preserving Laptop Height & Frozen Rail-Only Grammar)
1. **Entry Point (`Overwatch Home`)**:
   - Multi-module users land on **Home** (`/?screen=overview` / `/home`): a compact **Module Launcher Strip** (1 card per entitled module with 1 live KPI) above **Needs Attention** (server-filtered to entitled modules) and **Framework Posture** (only if entitled to Inventory).
   - Single-module users (e.g., `backup_admin` entitled only to Recovery) auto-enter their sole entitled module, with Home still one click away in the switcher. Optional user preference: *Resume last module on sign-in*.
2. **Module Switcher (Zero Top Bar — Preserves Rail-Only Shell)**:
   - Replaces the static brand slot at the top of the existing left rail ([NavigationRail.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/NavigationRail.tsx#L251-L259)), keeping `56 px` folded / `232–244 px` expanded and zero horizontal top bar (preserving vertical space at `1366×768` and `1440×900`).
   - Popover groups: **Home** · **Modules** (`Inventory`, `Policy`, `Recovery`, `Operations`, future `Change`) · **Platform** (`Reports`, `Administration`). Unentitled modules are omitted (never shown as dead links); `Administration` remains visible with a lock/read-only affordance for platform status & scheduled jobs, or gated cleanly by entitlement (PO decision #4).
3. **In-Module Navigation Depth**:
   - **Rail**: Flat 1-level list of **3–6 items** (no accordions).
   - **Page**: At most 1 horizontal tab strip (`M3Tabs`) + `DetailDrawer` (`480 / 720 / 960 px`) for row detail.
4. **Global Search**:
   - Stays in the rail header (`GlobalSearch.tsx`), cross-module by default across **entitled modules only** (fixing the current `onboarding_admin`-only bug in [ActionRegistry.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/ActionRegistry.java#L598)). Each hit carries a target-module tag (`Inventory`, `Policy`, `Operations`) and jumps directly to the owning module and entity. Includes a `This module | All` toggle.
5. **Cross-Module Deep Links (Tufin-Style Hand-Off)**:
   - Canonical target route shape: `/m/<module>/<section>?<opaque-ids>&from=<source-module>`. All existing `?screen=...` and `/devices/<id>` URLs stay permanently valid through [legacyRoutes.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/legacyRoutes.ts#L40-L109).
   - **Identifiers in URLs remain opaque** (`device_id`, `cluster_ref`, `policy_id`, `rule_id`, `job_id`, `proposal_id` — never raw IPs, serials, or unmasked hostnames per [AGENTS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/AGENTS.md)).
   - Arrival with `&from=<source>` renders a quiet header return link (`← Back to Recovery`), preserving operator orientation.
6. **Home for Overview, Reports, Tools, and Administration**:
   - **Overview** → `Platform Shell > Home`.
   - **Reports** → `Platform Shell > Reports` (cross-module hub filtered by module read rights), plus contextual "Module Reports" shortcuts inside each module (e.g., `Recovery` → `RPT-03`, `Inventory > Lifecycle` → `RPT-17` / `LIC-01`, `Policy > Zone Matrix` → `ZM-01`, `Operations > HA` → `RPT-05`).
   - **Tools** → **Dissolved as a top-level bucket**: `Diagnostics` + `Support bundles` move to `Overwatch Operations > Diagnostics & Support`; `Packet analysis` + `Data sanitizer` move to `Overwatch Operations > Forensic Tools`.
   - **Administration** → Dedicated **Administration Console** in the Module Switcher / rail footer gear, keeping operational rails clean. `Event trigger` moves here under `Collection & Schedules` (with a 1-line live status badge on `Policy > Changes & Install`).

### Complete Leaf-by-Leaf Mapping Table (All 30 `navModel.ts` Leaves + `/devices/<id>`)

| # | Current `navModel.ts` Leaf ID & Label | Current Route | Target Module | Target Sub-Context (Rail Item → Tab) | Notes / Rationale |
|---:|---|---|---|---|---|
| 1 | `overview` — Overview | `?screen=overview` | **Platform Shell** | **Home** (Launcher + Needs Attention) | Dynamically scopes cards to entitled modules |
| 2 | `devices` — Devices *(+ `/devices/<id>`, legacy `configuration`)* | `?screen=inventory` | **Overwatch Inventory** | **Devices & Config** (List \| Fleet Summary; Device/Cluster detail incl. Configuration, Alignment, Diff, Admin Accounts, Logs) | Anchors `SEE`; device header carries read-only Backup/HA badges linking to Recovery/Operations |
| 3 | `lifecycle` — Lifecycle and security | `?screen=inventory&view=lifecycle` | **Overwatch Inventory** | **Lifecycle & Advisories** (Fleet \| Advisories \| Catalog) | Reunites with `InventoryScreen` & `Devices` plane; drops 15 KPI tiles to 4 + drawer |
| 4 | `compliance` — Compliance | `?screen=compliance` | **Overwatch Inventory** | **Compliance** (Controls \| Firewalls \| Evidence Gaps) | Sits alongside Inventory/Configuration inputs it evaluates |
| 5 | `policy` — Policy | `?screen=policy` | **Overwatch Policy** | **Policies** (Rules & Containers \| Objects \| Hygiene \| Insights) | Drops colliding `BROWSE/JUDGE/TRACE` eyebrows |
| 6 | `trace` — Trace | `?screen=trace` | **Overwatch Policy** | **Trace** (Path \| Policy Lookup) | Aligns with DR-1 (Tufin path authority) & policy rule lookup |
| 7 | `changes` — Changes | `?screen=changes` | **Overwatch Policy** | **Changes & Install** → *Change Timeline / Policy Revisions* tab | Primary change history; Policy-scoped by default (D6) |
| 8 | `operations-policy-install` — Policy installation | `?screen=operations&tab=policy-install` | **Overwatch Policy** | **Changes & Install** → *Policy Installation* tab | **Fixes UI/backend split**: `/api/v2/operations/policy-install` is already in `policy` ([MODULE_MAP.yaml](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/MODULE_MAP.yaml#L65)) |
| 9 | `rule-usage` — Rule object usage | `?screen=rule_usage` | **Overwatch Policy** | **Rule Usage** (One Rule \| Whole Policy \| Ledger) | Deep-links to `Policies` rule detail & future `Change` proposal |
| 10 | `zone-matrix` — Zone matrix | `?screen=zone_matrix` | **Overwatch Policy** | **Zone Matrix** (Zones \| Matrix \| Evaluate \| Violations) | Accessible via scoped entitlement to `compliance_admin` |
| 11 | `cutover` — Cutover impact | `?screen=cutover` | **Overwatch Policy** | **Cutover Impact** (Segments \| Assessments) | Deep-links to `Reports` (`ACI-01`) |
| 12 | `backups` — Backups | `?screen=backups` | **Overwatch Recovery** | **Backup Fleet** + **Deviations & Anomalies** + **Retention & Quotas** + **Recovery & Jobs** | Splits overloaded 78 KB [BackupScreen.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/screens/BackupScreen.tsx) into 4 clean sub-contexts; deep-links deviations to `Inventory > Config` |
| 13 | `operations-ha` — HA and failover | `?screen=operations` | **Overwatch Operations** | **HA & Failover** (Readiness \| Approvals & Runs \| Incidents) | Backed by `ui2-failover` (D2) |
| 14 | `operations-health` — Device health | `?screen=operations&tab=health` | **Overwatch Operations** | **Device Health** (Health Metrics \| Fleet Log Findings \| Rare Events) | Pulls operational log findings out of Admin settings into Ops triage |
| 15 | `operations-jobs` — Jobs | `?screen=operations&tab=jobs` | **Overwatch Operations** | **Jobs** (Active \| History \| Transcripts) | Fleet job log; Recovery also embeds a backup-filtered view |
| 16 | `operations-routes` — Static routes | `?screen=operations&tab=routes` | **Overwatch Operations** | **Automation & Routes** → *Static Routes* tab | R0 read preview today; future R1 writes hand off to `Overwatch Change` (`ui2-change`, D3) |
| 17 | `operations-script-execution` — Script execution | `?screen=operations&tab=script-execution` | **Overwatch Operations** | **Automation & Routes** → *Script Execution* tab | Backed by `ui2-script-runner` |
| 18 | `diagnostics` — Diagnostics | `?screen=diagnostics` | **Overwatch Operations** | **Diagnostics & Support** → *Diagnostics* tab | Reunites with `ui2-diagnostics` pod (D2) |
| 19 | `support-bundles` — Support bundles | `?screen=support_bundles` | **Overwatch Operations** | **Diagnostics & Support** → *Support Bundles* tab | Reunites with `ui2-diagnostics` pod (D2, post C-3 fix) |
| 20 | `packet-analysis` — Packet analysis | `?screen=packet_analysis` | **Overwatch Operations** | **Forensic Tools** → *Packet Analysis* tab | Serves `operator`/`operation_admin`/`aiview`; stays isolated on `ui2-packet-analysis` |
| 21 | `sanitizer` — Data sanitizer | `?screen=sanitizer` | **Overwatch Operations** | **Forensic Tools** → *Data Sanitizer* tab | Serves `operator`/`operation_admin`/`security_admin`; never `aiview` |
| 22 | `reports` — Reports | `?screen=reports` | **Platform Shell** | **Reports** (Catalog \| History) | Cross-module hub + deep-links from each module |
| 23 | `admin-registry` — Device registry | `?screen=administration&tab=registry` | **Administration** | **Device Registry** (Devices \| Exclusions \| Credentials \| SNMP \| SSH Trust) | Single enrollment/trust authority; linked from `Inventory > Add device` |
| 24 | `admin-access` — Access and identity | `?screen=administration&tab=access` | **Administration** | **Access & Identity** (Local \| Sessions \| Roles \| LDAP \| SAML \| Sign-in Scope) | `security_admin` only |
| 25 | `admin-scheduled-jobs` — Scheduled jobs | `?screen=administration&tab=scheduled-jobs` | **Administration** | **Collection & Intake** → *Scheduled Jobs* tab | Paired with event-triggered intake |
| 26 | `operations-event-trigger` — Event trigger | `?screen=operations&tab=event-trigger` | **Administration** | **Collection & Intake** → *Event Trigger* tab *(+ status badge on Policy > Changes)* | Removes unconfigured red banner from Ops; aligns writes with `security_admin` |
| 27 | `admin-platform` — Notifications and logging | `?screen=administration&tab=platform` | **Administration** | **Notifications & Logging** (Notifications \| Log Collection \| Log Templates \| Log Pipeline) | Moves operational findings view to `Operations > Device Health`; keeps engine config here |
| 28 | `admin-platform-status` — Platform status | `?screen=administration&tab=platform-status` | **Administration** | **Platform Status** (Pods & Storage; CI scans fenced to engineering/`aiview` only) | Excludes `ui2-e2e` from customer health badge ([UI_REVIEW_2026_12_07_SCREENS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md#L417-L418)) |
| 29 | `admin-audit` — Audit log | `?screen=administration&tab=audit` | **Administration** | **Audit Log** (filterable by module) | `security_admin` only |
| 30 | `admin-product` — Delivery plan | `?screen=administration&tab=product` | **Administration** | **Delivery Plan** *(engineering / `aiview` gated only; hidden from customer roles)* | Closes UI review finding #1 ([UI_REVIEW_2026_12_07_SCREENS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md#L426-L430)) |

*All 30 leaves of [navModel.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/navModel.ts#L49-L109) plus `/devices/<id>` are preserved with zero capability loss.*

---

## 4. Security Architecture

### Critical Gaps Found in the Current Codebase (Server Enforcement vs UI Hiding)
1. **Planes are currently UI-only presentation filters, not server-side module boundaries.** [SessionStatusController.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/api/SessionStatusController.java#L201-L234) emits `permissions` ("planes") for `navModel.ts`, while `RouteActionGate` / `ActionRegistry` leaves major read routes open (`Optional.empty()`):
   - All 7 compliance endpoints (including `POST /compliance/evaluate`) map to `DEVICE_READ` ([ComplianceRoutes.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/routes/ComplianceRoutes.java#L17-L24)).
   - All backup read/policy/quota/deviation routes map to `DEVICE_BACKUP_READ` ([BackupRoutes.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/routes/BackupRoutes.java#L27-L51)).
   - `TOPOLOGY_READ`, `PATH_ANALYSIS_READ`, `POLICY_INSTALL_READ`, `JOB_LOG_READ`, `SCRIPT_READ`, `SYSTEM_STATUS_READ`, `PROJECT_PLAN_READ` all use `Optional.empty()` ([ActionRegistry.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/ActionRegistry.java#L472-L643)).
2. **Broken plane/action alignments today:**
   - `operation_admin` has **no fallback branch** in `SessionStatusController.collectPlanes()` ([SessionStatusController.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/api/SessionStatusController.java#L220-L232)).
   - `compliance_admin` holds `ZONE_MATRIX_*` and `CUTOVER_ASSESSMENT_READ` in [ActionRegistry.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/ActionRegistry.java#L430-L446), yet does **not** receive `"Policy"` in `collectPlanes()`.
   - `GLOBAL_SEARCH_READ` ([ActionRegistry.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/ActionRegistry.java#L598)) requires `role:onboarding_admin` exclusively — denying search to `security_admin`, `operator`, `operation_admin`, `compliance_admin`, `backup_admin`, `viewer`, and `replay_viewer`.
   - No dedicated `role:policy_admin` / `policy_engineer` exists; `POLICY_READ` is overloaded onto `onboarding_admin` ([ActionRegistry.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/ActionRegistry.java#L441-L444)).

### What the Module Boundary Must Enforce Server-Side
Never rely on hiding a module in React (`NoRoleConditionalRenderingInFrontendTest` / `AG-J3` forbids frontend role branching anyway — [NoRoleConditionalRenderingInFrontendTest.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/architecture-tests/src/test/java/com/securityexpert/nexus/ui2/architecture/NoRoleConditionalRenderingInFrontendTest.java#L32-L61)). Enforce **two gates in `RouteActionGate`** ([RouteActionGate.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/RouteActionGate.java#L60-L150)):
1. **Module Enablement & Entitlement Gate**: Every route already has exactly one owner in `ModuleRoutes.BY_MODULE` ([ModuleRoutes.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/routes/ModuleRoutes.java#L19-L38)). Map each backend route module to its Product Module (`inventory`, `policy`, `recovery`, `operations`, `change`, `admin`, `platform`).
   - If the product module is **disabled** in deployment configuration → fail closed `404 MODULE_DISABLED`.
   - If the actor lacks **module-level entitlement** (from `RbacEvaluator`) → fail closed `403 MODULE_ACCESS_DENIED`, logged in `authz_decisions`.
   - Cross-module reads (e.g., `GlobalSearch`, `Overview`, `Reports`, and narrow device-lookup dropdowns) filter results server-side by the caller's entitled modules.
2. **Existing Fine-Grained `E1–E6` Action Gate**: Preserves exact action-level RBAC, CSRF, job windows, business-hours confirmation, and `replay_viewer` masking/write refusal.
3. **`GET /session/status` Contract Upgrade**: Emit server-computed `entitled_modules` (list of `{id, access: "READ"|"OPERATE"|"ADMIN", sub_contexts?: [...]}`), `enabled_modules`, `engineering_view` (boolean, true only for authorized `aiview`/engineering posture), and per-action affordances. The frontend renders strictly from this payload — zero role literals (`AG-J3` preserved).

### Role × Module Entitlement Matrix

*Legend: `NONE` = 403 server-enforced; `READ` = read-only; `READ-MASK` = forced pseudonymized projection; `COLLECT` = Class 0 reads / collections; `OPERATE` = Class 1 / operational actions; `WRITE` = app-state / config writes; `ADMIN` = full module governance & incident overrides; `FUTURE-C3/4` = design target only (not authorized).*

| Code Role | Overwatch Inventory | Overwatch Policy | Overwatch Recovery | Overwatch Operations | Overwatch Change *(Future `ui2-change`)* | Reports *(Shell)* | Administration *(Console)* |
|---|---|---|---|---|---|---|---|
| `security_admin` | **ADMIN** *(all + catalog/advisory decisions)* | **ADMIN** *(all + cutover settings, topology, ZM publish)* | **ADMIN** *(read + size-anomaly accept; no `backup_admin` overwrite unless bound)* | **ADMIN** *(failover approve/start/release, scripts, support bundles, raw PCAP, sanitizer)* | **ADMIN** *(kill switch, approve, execute — 4-eyes)* | **RAW + MASKED** | **ADMIN** *(full: access, creds, audit, settings)* |
| `onboarding_admin` | **WRITE** *(devices, register/delete, collect, config text)* | **NONE** *(migrate policy off onboarding once `policy_admin` ships)* | **NONE** *(device secret refs only via Registry)* | **NONE** | **NONE** | **SCOPED** *(inventory/lifecycle only)* | **SCOPED** *(Device Registry enrollment & exclusions only)* |
| `compliance_admin` | **ADMIN** *(compliance, lifecycle, read devices/config)* | **SCOPED** *(Zone Matrix edit/publish/confirm-ref/eval; Cutover read)* | **NONE** *(RPT-03 summary via Reports if approved)* | **NONE** | **SCOPED** *(future compliance sign-off)* | **SCOPED** *(RPT-01/02/17, LIC-01, ADM-01, ZM-01)* | **READ-BASIC** *(platform status, scheduled jobs)* |
| `backup_admin` | **READ-MIN** *(device list + config-diff drilldown)* | **NONE** | **OPERATE/ADMIN** *(Class 1 `RB.x` collect, targets, policies, quotas, baselines, DR download, orphan delete)* | **NONE** *(backup job reconcile inside Recovery)* | **NONE** | **SCOPED** *(RPT-03 Backup coverage)* | **READ-BASIC** *(platform status, scheduled jobs)* |
| `operation_admin` | **READ** *(devices, config summary, lifecycle)* | **READ** *(optional: trace & policy-install status)* | **READ** *(backup freshness check only)* | **OPERATE** *(failover approve/start/sync, log collect/unmasked, scripts, static route R0, PCAP, sanitizer)* | **OPERATE** *(future static route R1 / 2nd approver)* | **SCOPED** *(RPT-01/05)* | **SCOPED** *(scheduled-jobs switch, platform status)* |
| `operator` | **READ** *(devices, lifecycle)* | **NONE** *(or Trace read)* | **READ** *(backup status only)* | **COLLECT/RUN** *(HA readiness, jobs, health, script run, PCAP run, sanitizer run)* | **NONE** | **SCOPED** *(masked/standard operational)* | **READ-BASIC** *(platform status, scheduled jobs)* |
| `viewer` | **READ** *(devices, compliance, lifecycle)* | **READ** *(Zone Matrix / Cutover / Trace read; no raw blocks)* | **READ** *(posture only, no downloads)* | **READ** *(HA readiness, health, jobs, support bundle metadata)* | **NONE** | **READ** *(entitled summaries)* | **READ-BASIC** *(platform status only)* |
| `replay_viewer` (`aiview`) | **COLLECT-MASK** *(masked read + Class 0 inventory/config/discovery start)* | **COLLECT-MASK** *(masked read + Class 0 policy collect; never ZM blocks)* | **READ-MASK** *(posture only; never collect/download)* | **COLLECT-MASK** *(masked HA readiness, diagnostics, static-route R0, own PCAP runs; never Sanitizer or Class 1+ writes)* | **NONE** *(strictly prohibited)* | **MASKED ONLY** | **READ-MASK + ENG** *(platform status, scheduled jobs, `Delivery plan`, CI scans; settings only if `UI2_AIVIEW_READONLY_ADMIN`)* |
| *Proposed:* `policy_admin` *(New Role)* | **READ** *(devices, interfaces, routes)* | **WRITE/COLLECT** *(Policy, Trace, Changes, ROU upload, Zone Matrix draft/eval, Cutover)* | **READ** *(backup freshness badge only)* | **NONE** | **PROPOSE** *(future Class 3/4 draft; never self-approve)* | **SCOPED** *(ZM-01, ACI-01)* | **READ-BASIC** *(platform status, scheduled jobs)* |

### Read vs Write Separation, Masking, Audit, and DB Least Privilege
- **Read vs Write Separation (D3 aligned)**: `Overwatch Policy` (`ui2-policy`) parses large untrusted vendor payloads and MUST hold **Class 0 read credentials only**. All future `CLASS_3_CONFIGURATION_WRITE` (policy rule edits, static route R1) and `CLASS_4_POLICY_DEPLOYMENT` execute exclusively in **`ui2-change`** (`NEVER_GENERAL`), fed through an append-only proposed-change ledger, protected by ArchUnit fence, separate ServiceAccount, egress NetworkPolicy, DB kill switch, target allowlist, revision pin, four-eyes approval, and `OUTCOME_UNKNOWN` quarantine ([MODULE_INDEPENDENCE_PHASE2_2026_12_07.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md#L128-L137)). **No browser → device path ever exists.**
- **AIView Masking Across Modules**: Enforced centrally in `RouteActionGate` (`IS_REPLAY_VIEWER_ATTRIBUTE`), controller masking advice, and `TopologyNamePseudonymizer` (`FW-TANGO-04`, `192.0.2.x`), plus `ui2-packet-analysis` masked projections. Moving between modules never resets masking; `MaskChip` remains pinned in the shared shell footer; sign-out clears all shared API caches ([AuthGate.tsx](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/auth/AuthGate.tsx#L50-L53)).
- **Audit Boundaries**: `audit_log` stays write-revoked from all runtime roles (`ui2_migrate` `SECURITY DEFINER` triggers/RPCs only — [DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md#L57-L65)). Add `product_module` tagging to `authz_decisions` and audit queries so compliance/security admins can slice audit trails per module.
- **DB Least Privilege (and honest `ui2_service` caveat)**: Worker pods isolate cleanly via per-unit login roles (`ui2_inventory`, `ui2_configuration`, `ui2_compliance`, `ui2_policy`, `ui2_backup`, `ui2_failover`, `ui2_diagnostics`, `ui2_packet_analysis`, `ui2_script_runner`, `ui2_scheduler`, future `ui2_change`) + RLS on `jobs`, `job_steps`/`job_step_attempt`, `module_runtime_control`, and `runtime_task_lease`. **Caveat**: Because `ui2-service` remains the single HTTP/UI gateway (D1), `ui2_service` still spans read/admin tables across modules; mitigate first by removing `ui2_migrate` credentials from `ui2-service` (Phase 2 Step 6), and treat per-module BFF HTTP pods only as a future option if compliance demands DB-level HTTP read isolation.

---

## 5. Frontend Architecture

### Architectural Constraints From the Repository
- Frontend is **build-time only** (Node 22 in [Containerfile](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/Containerfile#L21-L46), static hashed assets served from `classpath:/static/assets/` by `ui2-service` via [StaticResourceConfig.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/StaticResourceConfig.java#L17-L24); zero Node runtime in production; air-gapped `package-lock.json` verification).
- Currently **154 screen files sit mostly flat in `ui2/frontend/src/screens/`**, while `src/modules/*/api.ts` already enforces clean per-module API boundaries ([moduleMap.test.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/tests/moduleMap.test.ts#L71-L115)).
- Stack: React 18, MUI 5 + Emotion CSS-in-JS, Vite 5, Vitest 2 ([package.json](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/package.json#L16-L35)).

### Comparison of Frontend Architectures

| Approach | How It Works | Pros | Cons | Verdict |
|---|---|---|---|---|
| **F1. Modular SPA (Workspace Packages + Module Shells)** | Single Vite build over npm workspaces (`packages/design-system`, `packages/shell`, `packages/contracts`, `packages/mod-*`); lazy per-module chunks; import-boundary test fence | Instant module switches; shared React/MUI/Emotion context (no CSS-in-JS breakage); shared Auth/CSRF/Masking context; zero new infra; scoped Vitest + `tsc -b`; two teams edit `mod-policy` & `mod-recovery` with zero overlap | One Vite build (~15 s) and `ui2-service` rolls on UI ships (zero downtime once Phase 2 Step 10 `RollingUpdate` 2 replicas ships) | **Recommended Stage 1** |
| **F2. Runtime Micro-Frontends (Module Federation)** | Shell dynamically fetches remote `remoteEntry.js` bundles per module | Independent UI deploy per module | High fragility with MUI 5 / Emotion singletons; violates single-image simplicity (D1); requires asset-registry hosting & Ingress/OpenShift route sprawl; complex CSP & `aiview` drift risk | **Rejected** |
| **F3. Separate Standalone Apps (MPA per Module)** | Separate `index.html` + bundle per `/m/<mod>/`, sharing `ui2_session` HttpOnly cookie | Total runtime isolation; independently deployable static assets | Full page reload & state/cache reset on every module switch (hurts `Compliance → Policy` & `Recovery → Config` deep links); duplicates shell maintenance unless published as a versioned lib | **Optional Stage 2 fallback** *(only if UI teams later split across repos)* |

### Target Modular SPA Structure & Contracts (Stage 1)
```text
ui2/frontend/
├── packages/
│   ├── design-system/   # Visual v2 tokens (Alt A), ScreenHeader, DataTable fitColumns,
│   │                    # SeverityPill (D3), StatusMark (D4), VendorBadge (D5), IdentityText, format.ts
│   ├── contracts/       # ModuleManifest interface, typed cross-module deep-link builders (opaque IDs),
│   │                    # shared read-only badge DTOs (e.g., BackupStatusBadge, HaStatusBadge)
│   ├── shell/           # AuthGate, SessionContext, apiClient (CSRF/masking), ModuleSwitcher,
│   │                    # FlatModuleRail, GlobalSearch, RailFooter (MaskChip, Health), legacyRoutes.ts
│   ├── mod-inventory/   # Devices & Config, Lifecycle & Advisories, Compliance + own api.ts & tests/
│   ├── mod-policy/      # Policies, Trace, Changes & Install, Rule Usage, Zone Matrix, Cutover + api.ts & tests/
│   ├── mod-recovery/    # Backup Fleet, Deviations, Retention/Quotas, Recovery & Jobs + api.ts & tests/
│   ├── mod-operations/  # HA & Failover, Device Health, Jobs, Automation & Routes, Diagnostics/Support, Forensics
│   ├── mod-reports/     # Cross-module Reports hub + api.ts & tests/
│   ├── mod-admin/       # Registry, Access, Collection & Intake, Notifications/Logging, Status, Audit, Delivery Plan
│   └── mod-change/      # (Future reserved package for ui2-change)
└── app/                 # Thin composition root: mounts Shell + registers lazy ModuleManifests
```

- **Enforced isolation**: Add `moduleBoundary.test.ts` (static import scanner) guaranteeing `mod-A` **never imports from `mod-B`** — only from `design-system`, `contracts`, and `shell`. Cross-module hand-offs use typed builders in `packages/contracts/links.ts`.
- **State & Auth Sharing**: Single `AuthGate` / `SessionContext` in `packages/shell` holds session identity, CSRF secret, `entitled_modules`, and `responsesAreMasked()`. Module-local state lives strictly inside each module's root provider and unmounts cleanly on module switch (preventing memory/polling leaks across modules).
- **Stage 2 (Only if measured need arises)**: Emit separately hashed Vite entry manifests per module (`dist/modules/<mod>/manifest.json`) from the same repo/lockfile, allowing static-asset swaps without restarting the Java JVM — achieving independent UI shipping without Module Federation's dependency-skew hazards.

---

## 6. Backend and Data Mapping

### Module → Runtime Unit → Data Plane → Owning Role Mapping

*Note: [DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md) catalogued 135 tables (`V1`–`V211`), and `V261` updated `ui2_apply_module_role_grants()` through `V252`. The ~35+ tables added in `V253`–`V330` are included below and must be added to `ui2_apply_module_role_grants()` in Phase 2 Step 5 (D4).*

| Product Module | Backend Runtime Unit(s) (D1–D7) | Primary Responsibilities | DB Plane(s) & Key Tables (incl. V212–V330) | PostgreSQL Login Role(s) | `MODULE_MAP.yaml` Slice(s) |
|---|---|---|---|---|---|
| **Platform Shell & Administration** *(Home, Reports, Admin)* | `ui2-service` *(+ `59-advisory-fetch-cronjob`)* | HTTP/UI gateway, auth/SAML/LDAP/RBAC, module entitlement gate, `TopologyNamePseudonymizer`, Reports R1 (`37-report-store-pvc`), Sanitizer library, audit RPCs, device registry admin | **Plane A** (`audit_log` read), **Plane B** (job submit/cancel), **Plane C** (`devices`, `endpoints`, `credentials`, trust), **Plane D** (`sessions`, `rbac_*`, `ldap_settings`, `pseudonym_registry`, `report_run`, `sanitize_*`, `advisory*`, `lifecycle_catalog`, `V223` password policy), **V291/V322–V330** event-intake settings *(until dedicated intake unit exists)* | `ui2_service` *(DDL stays `ui2_migrate` in bootstrap Job only)* | `platform-shared`, **`reporting`** *(split out of `tools`!)* |
| **Platform Background** *(All Modules)* | `ui2-scheduler` *(Step 8)* | All 27 `@Scheduled` producers (inventory, config, policy, backup 02:00, failover, advisories), `JobReconciler`, `NotificationForwarder`/`MailRouter`; **zero device credentials** | **Plane A** (`audit_log` read), **Plane B** (`jobs`, `job_reconciliation`, `runtime_task_lease`), **Plane D** (`notification_*`, `scheduled_job_family`, `advisory_feed_run`), narrow read/update on schedule rows (`backup_policy`, `failover_schedules`) | `ui2_scheduler` | `scheduler` *(new slice in Step 8)* |
| **Overwatch Inventory** *(Devices/Config, Lifecycle, Compliance)* | `ui2-inventory` *(Step 7)* | Enrollment confirm, inventory collect, discovery (15 job types), inline lifecycle/license/Live Patch reads | **Plane H** (16 tables: `device_onboarding`, `device_inventory_*`, `device_interface*`, `device_route`, `ha_pair_identity`, `discovery_*`, `device_lifecycle_*`) + **V219/V243/V281/V287** (vendor lifecycle catalog, software history, admin accounts) | `ui2_inventory` | `devices` |
| **Overwatch Inventory** *(continued)* | `ui2-configuration` *(Step 7)* | Stateless config parser + 5 `*_configuration_collect` jobs + `ClusterDiffTask` | **Plane I** (9 tables: `configuration_artefact`, `device_configuration_*`, `configuration_run_deviation_*`, `panorama_assignment`, `cluster_member_diff`) + narrow `devices` update | `ui2_configuration` | `configuration` |
| **Overwatch Inventory** *(continued)* | `ui2-compliance` *(Step 7)* | Stateless evaluator + `ComplianceWarmup`; **zero credentials / `endpoint_admission`** | **Plane J** (`compliance_evaluation`) + read via `v_compliance_device_evidence` / HTTP bundle from `ui2-service` | `ui2_compliance` | `compliance` |
| **Overwatch Policy** *(Policies, Trace, Changes/Install, ROU, Zone Matrix, Cutover)* | `ui2-policy` *(live)* | Policy collection (`cp_policy_collect`, `pan_policy_collect`), Policy Insights analysis, proposed-change records; **Class 0 read credentials only** | **Plane E** (16 tables: `policy_snapshot`, `policy_collection_*`, `policy_rule_history*`, `cp_policy_*`, `policy_change_*`, `policy_target_binding`) + **V216/V220/V267** (`zone_matrix_*`), **V217/V313** (`cutover_*`), **V286** (`rou_ledger_*`), **V288** (`pan_policy_*`), **Plane D** (`topology_*` read via `ui2-service`) | `ui2_policy` *(+ `ui2_service` for UI/zone/cutover/trace reads)* | `policy` |
| **Overwatch Recovery** *(Backups, Deviations, Quotas, DR Retrieval)* | `ui2-backup` *(live)* | 10 backup/canary types (Class 1 `RB.x`), retention pruning, `OrphanArtefactPurger` (`35-artefact-store-pvc`) | **Plane G** (12 tables: `backup_artefact*`, `backup_baseline`, `backup_deviation_record`, `backup_policy`, `artefact_retention_ledger`, `cp_device_archive`, `credential_failure_alert`) + **V225/V227** (`artefact_store_quota`, `artefact_store_refusal`) | `ui2_backup` | `backup` |
| **Overwatch Operations** *(HA/Failover, Health, Jobs, Automation/Routes, Diagnostics/Support, Forensics)* | `ui2-failover` *(Step 9, D2)* | HA readiness & Class 1 failover execution (CP, PAN, FGT; ASA readiness), PAN config sync, dispatch reconciliation, resume expiry | **Plane K** (10 tables: `failover_approval`, `failover_run`, `failover_check_result`, `failover_dispatch_intent`, `failover_quarantine`, `failover_resume`, `failover_schedules*`, `pan_config_sync`) + **V297** (`failover_vendor_execution_switch`) + `v_latest_effective_running_config` | `ui2_failover` | `failover` *(split from `operations`, Q10)* |
| **Overwatch Operations** *(continued)* | `ui2-diagnostics` *(Step 9, D2)* | Class 0 diagnostics, support bundles (post C-3 fix), system log collect/retention, log detection, SNMP metrics, static-route R0 preview, path validation | **Plane L** (12 tables: `system_log_*`, `device_crash_*`, `path_validation*`) + **V252/V275** (static route R0), **V268** (SNMP metrics), **V272–V283/V300** (`log_finding*`, `log_template*`), **V274** (support bundles) | `ui2_diagnostics` | `diagnostics` *(split from `operations`, Q10)* |
| **Overwatch Operations** *(continued)* | `ui2-script-runner` *(manifest exists)* | Script execution runs, ephemeral `script-exec` pods | **V251/V258/V266** (`script_*` tables) + Plane B (`jobs` RLS) | `ui2_script_runner` *(add to V242/V261 grant list)* | `script-runner` |
| **Overwatch Operations** *(continued)* | `ui2-packet-analysis` *(live, derived image)* | PCAP analysis worker + local DuckDB (`36-packet-analysis-pvc`); **zero DB access to `devices`, `endpoints`, or `credentials`** | **Plane F** (5 tables: `packet_analysis_*`) + `pseudonym_registry` / `v_active_pseudonym_lookup` | `ui2_packet_analysis` | `packet-analysis` *(split from `tools`)* |
| **Overwatch Change** *(Future Design Target)* | `ui2-change` *(Step 11, D3, `NEVER_GENERAL`)* | **All Class 3/4 writes**: policy rule edits/installs, static route R1; separate SA, NetworkPolicy, kill switch, 4-eyes, quarantine | **New Change Plane** (insert-only change ledger, approvals, revision pins) + `SELECT` on narrow policy/route views only | `ui2_change` *(future)* | `change` *(guarded, never auto-batched)* |

### Cross-Unit Span & Boundary Conflict Audit Against D1–D7
- **No D1–D7 decision is wrong or needs reopening.** Having 11+1 finer-grained backend runtime units beneath 4+1 product modules is structurally superior: security/drain isolation stays tight (`ui2-failover` vs `ui2-diagnostics` vs `ui2-packet-analysis`), while users experience 4 cohesive product modules.
- **Three concrete alignment fixes required (evidence-backed, compatible with D1–D7):**
  1. **Split `reports` out of `tools` in [MODULE_MAP.yaml](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/MODULE_MAP.yaml#L159-L171)**: `reports` executes purely in `ui2-service` and reads across `devices`, `configuration`, `operations`, and `policy` ([ServiceModuleVerticalFenceTest.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/architecture-tests/src/test/java/com/securityexpert/nexus/ui2/architecture/ServiceModuleVerticalFenceTest.java#L71-L74)). Keeping it inside `tools` wrongly triggers `:packet-analysis:test` and `ui2-packet-analysis` rollouts. Move `reports` to a `reporting` slice (`deploy_targets: [service]`) and `sanitizer` to `sanitizer` (`deploy_targets: [service]`), leaving `packet-analysis` pure.
  2. **Sever accidental cross-module service edges**: Among the 14 `KNOWN_EDGES` in [ServiceModuleVerticalFenceTest.java](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/architecture-tests/src/test/java/com/securityexpert/nexus/ui2/architecture/ServiceModuleVerticalFenceTest.java#L59-L76), `operations -> backup` (`ScriptScheduler` borrowing backup schedule-due math) and `configuration -> tools` (`ConfigurationController` borrowing `CsvReportRenderer`) are pure shared-utility leaks — extract both helpers to `platform-core`.
  3. **Add `ui2_script_runner` and `V253`–`V330` tables to `ui2_apply_module_role_grants()`** before freezing the DB roles design (Phase 2 Step 5 / D4).

---

## 7. Delivery and Development Independence

Making **"change compliance → only compliance rebuilds, restarts, and is tested"** true end-to-end requires five interlocking controls:

| Layer | Today's Coupling (Measured Baseline) | Target State for True Independence |
|---|---|---|
| **1. Code Ownership** | 154 flat frontend files in `screens/`; `worker` Gradle chain (`backup ← config ← devices ← policy ← ops`); monolithic `ui2/persistence` | **Backend**: Star-shaped Gradle (`worker-<unit> → worker-core`, `persistence-<unit> → persistence-core`, Phase 2 Steps 3 & 4b), per-unit `service/<unit>/` & `*Routes.java`. **Frontend**: `packages/mod-<product>/` with `moduleBoundary.test.ts` banning cross-module imports. One `CODEOWNERS` / lane map generated from `ui2/MODULE_MAP.yaml`. |
| **2. Test Scope** | 29/30 ships run ~10,000 Java + ~4,300 Vitest tests (~500 s) because of bookkeeping files, unmapped `tools/`/`integration-tests/`, and mixed batches ([MODULE_INDEPENDENCE_PHASE2_BASELINE_2026_12_07.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/MODULE_INDEPENDENCE_PHASE2_BASELINE_2026_12_07.md#L26-L32)) | **Backend**: Phase 2 Steps 1–3 (`:worker-compliance:test` + package-filtered `:service:test` + `:architecture-tests:test`). **Frontend**: `tsc -b` project references + `vitest run packages/mod-inventory` + Playwright `@mod-inventory` + 5-spec shell smoke set per ship; full 45-spec e2e nightly. |
| **3. Build & Deploy** | Any UI/controller edit rolls `ui2-service` (`1 replica / Recreate` → brief UI outage + restarts 27 `@Scheduled` timers) | **Compliance worker/evaluator change**: rolls **only `ui2-compliance`** (0 impact on `ui2-service` or any other pod). **Compliance UI/controller change**: rolls **only `ui2-service`** with **zero UI downtime** (Phase 2 Step 10 `RollingUpdate` 2 replicas) and **zero timer disruption** (Phase 2 Step 8 `ui2-scheduler`); 0 worker pods roll. *(Optional Stage 2: static asset manifest decouples UI-only edits from `ui2-service` JVM restarts.)* |
| **4. Inter-Module Contracts** | Ad hoc `?screen=` string literals across screens; 14 Java `KNOWN_EDGES` | **HTTP API**: Prefix-owned `/api/v2/<module>/*` (enforced by `ModuleRoutesTest` + `moduleMap.test.ts`), additive-only within `/v2/`. **Internal HTTP**: `/internal/<unit>/v1/*` contract tests (`ui2-configuration:8084`, `ui2-compliance:8085`). **DB**: Narrow `SECURITY DEFINER` views + expand-and-contract Flyway migrations (`MigrationAdditiveFenceTest`). **Frontend**: Typed `packages/contracts/links.ts` + `ModuleManifest` interface. |
| **5. Batching Discipline** | Mixed 3–8 lane batches collapse into full-suite 8/8 ships | Module-affinity batching (Phase 2 Step 2): shared/shell/migration lanes ship separately from module lanes; `change` (`ui2-change`) is permanently excluded from auto-batching. |

---

## 8. Migration Path

Each step ships independently with zero lost capability and preserves every existing bookmark via [legacyRoutes.ts](file:///Users/OzanDur/Codo/nexus-uirev-1207/ui2/frontend/src/shell/legacyRoutes.ts).

| Step | Scope & Deliverable | Size | Risk | Dependencies | Governance Gate Required |
|---|---|---|---|---|---|
| **M0. Suite & Visual Decisions** | Ratify 4+1 module packaging, names, role × module matrix (incl. `policy_admin` & `GLOBAL_SEARCH_READ` fix), and UI Design Language v2 (Alternative A). Freeze `OVERWATCH_SUITE_ARCHITECTURE_CONTRACT.md` (amending `NAVIGATION_REDESIGN_2026_11_12.md` & `UI_DESIGN_LANGUAGE.md`). | S | Low | None | **PO Decision Record + FROZEN Contract** |
| **M1. Design System & Critical UI Defects** | Ship review lanes C, I, A, B, D, E (gate CI scans/`Delivery plan` to engineering, fix `ui2-e2e` health badge, fix Policy install/Static routes errors, enforce D3/D4/D5 tokens, unbroken `<IdentityText>`, `format.ts`, remove `KpiRow maxWidth: 1180`). | M | Low | M0 (for v2 tokens; lanes C & I can ship immediately) | Existing UI review PO decisions (C needs engineering-role confirm) |
| **M2. Server-Side Module Entitlements & RBAC Cleanup** | Add `overwatch.modules.enabled` + module entitlement check in `RouteActionGate`; tighten `ComplianceRoutes`/`BackupRoutes`/read actions; fix `operation_admin` & `compliance_admin` in `SessionStatusController`; open `GLOBAL_SEARCH_READ` with module-scoped filtering; emit `entitled_modules` in `/session/status`; update route goldens. | M | Medium | M0 | **PO Decision Record + FROZEN Security/RBAC Amendment** |
| **M3. Frontend Package Modularization (Zero UI Change)** | Restructure `ui2/frontend/` into `packages/{design-system,contracts,shell,mod-*}`; relocate 154 `screens/*.tsx` files into owning modules; add `moduleBoundary.test.ts`; split `reporting`/`sanitizer`/`packet-analysis` in `ui2/MODULE_MAP.yaml`; enable scoped Vitest & `tsc -b`. | M | Low-Med | Phase 2 Step 1–3 | Code-only (no contract change) |
| **M4. Suite Shell, Module Switcher & Flat Module Rails** | Ship Module Switcher, Overwatch Home launcher, 4 flat module rails, Administration Console, typed cross-module deep links (`&from=` return link), and `legacyRoutes.ts` rewrites for all 30 old addresses. Verify all 30 screens under `aiview`. | M | Medium | M1, M2, M3 | **FROZEN Navigation Contract Amendment + `aiview` Real-Env Visual Sign-Off** |
| **M5. Parallel Per-Module Screen Consolidation (4 Concurrent Lanes)** | Execute concurrently with zero overlap: **M5a** `mod-inventory` (Devices/Lifecycle rework + Compliance D7 3-view); **M5b** `mod-policy` (Changes compaction + Changes & Install union + Policy drawer fixes); **M5c** `mod-recovery` (split 78 KB `BackupScreen` into 4 sub-contexts); **M5d** `mod-operations` (HA polish + Diagnostics/Support & Forensics tabs). | 4 × M *(parallel)* | Low-Med | M4 | Standard PR / `aiview` validation per module |
| **M6. Backend Runtime & Data Isolation (Phase 2 Steps 5–10)** | Complete Phase 2 Steps 5–10: `V253`–`V330` grant refresh, freeze DB roles (D4), switch pods off `ui2_app`, Flyway bootstrap Job, ownership transfers (`inventory`, `configuration`, `compliance`, `failover`, `diagnostics`), `ui2-scheduler` extraction, `ui2-service` `RollingUpdate` 2 replicas. | L | Med-High | Phase 2 Steps 1–4b | **Per Phase 2 D4/D7: DB Roles Freeze, Contract Amendments (§1, §4, Replicas), PO Authorization per Transfer** |
| **M7. Reserved 5th Module: `Overwatch Change` (`ui2-change`)** | Build `mod-change` + `ui2-change` (`NEVER_GENERAL`) + `ui2_change` DB role for Class 3/4 policy writes/installs & static route R1, fed by proposed-change ledger from `Policy` & `Operations`, with backup-freshness pre-check, 4-eyes approval, and `OUTCOME_UNKNOWN` quarantine. | L | High | M4, M6 | **Dedicated PO Decision Record + FROZEN Write Contract + Command Gate + Vendor Docs + Decision Council + Real-Env Validation** |
| **M8. *(Optional, Metric-Gated)* Decoupled Static UI Bundles** | Only if measured `ui2-service` UI rollouts bottleneck parallel frontend teams post-Step 10: load per-module hashed static manifests independently of `ui2-service` JVM restarts. | M | Medium | M3, M6 | Triggered only by measured ship-contention data |

---

## 9. Risks and UNKNOWNs

1. **DR-1 Tufin Path Authority vs Current `Trace` Engine (`CONFLICT / UNKNOWN`)**: [PRODUCT_DIRECTION_RECORD.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/PRODUCT_DIRECTION_RECORD.md#L13) ratifies DR-1 (*"neXus consumes Tufin-provided paths; it does not build an independent topology/path engine"*), while `ui2` currently ships `topology_snapshot` / `topology_link_override` (`V186`) and `POST /api/v2/path-analysis/query` powering `Trace`. **Flagged without reconciling:** Clarify the exact boundary between Overwatch's stored-route/policy lookup in `Overwatch Policy > Trace` and external Tufin API path consumption before expanding `Trace` or `Overwatch Change`.
2. **Real Enterprise AD Group Granularity (`UNKNOWN`)**: We see 8 roles in code, not how customer directories assign them. If every engineer receives `security_admin`, server-side module entitlements alone will not shrink their switcher — making the **single-module active rail** and **remember last module** UX critical regardless of role breadth.
3. **Commercial Licensing vs Feature-Toggle Model (`UNKNOWN`)**: Whether module enablement is static deployment config (`overwatch.modules.enabled`) or cryptographically signed customer licensing is undecided. The proposed server-side `ModuleEnablementGate` seam cleanly supports either later.
4. **Per-Pod Credential-Store Decryption Scoping (`UNKNOWN`, carried from Phase 2 §7)**: Until `21-secret-credential-store-key.yaml` decryption is scoped per pod or brokered, D2 (`ui2-failover` vs `ui2-diagnostics`) separates processes, drains, and DB roles, not encrypted credential reach. For future `ui2-change`, **separate write-credential key custody is mandatory**.
5. **HOST-A Memory & DB Pool Headroom (`UNKNOWN`, carried from Phase 2 §7)**: Resident RAM across 11 pods (and future `ui2-change`) plus Hikari pool wait metrics are unmeasured; must be measured before Phase 2 Steps 7–9.
6. **Blast Radius of Single `ui2-service` HTTP Gateway**: Keeping one `ui2-service` pod (D1) means `ui2_service` retains cross-module read/admin DB grants even after worker pods isolate. Mitigated by removing `ui2_migrate` credentials (Step 6) and enforcing `ServiceModuleVerticalFenceTest`; splitting into per-module HTTP BFFs is a major later step if ever required by security audit.
7. **Cross-Module Context Loss UX Risk**: Poorly linked modules frustrate operators during incident triage. Mitigated by (a) read-only cross-module status pills on the Device/Cluster header (showing latest Backup and HA readiness without leaving Inventory), (b) typed `&from=` return links, and (c) cross-module Global Search.
8. **Frontend Test Relocation & Measured Scoped Duration (`UNKNOWN`)**: `ui2/frontend/tests/` currently contains 322 flat test files; per-module Vitest runtime after Step M3 is unmeasured until migrated.
9. **Pending Visual Language Choice (`UNKNOWN`)**: [UI_REVISION_PRO_FABLE_2026_12_07.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/UI_REVISION_PRO_FABLE_2026_12_07.md) and [UI_REVISION_PRO_CARBON_2026_12_07.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/docs/design/UI_REVISION_PRO_CARBON_2026_12_07.md) both recommend Alternative A (light cool-grey ground, flat 1 px white cards), but neither is frozen yet.

---

## Product Owner Decisions Needed

| # | Decision | Options | Recommendation |
|---|---|---|---|
| **PO-1** | **Product Suite Packaging & Module Names** | (A) Single app consolidated nav; (B) **4 modules + Shell (+ reserved `Change`)**: `Overwatch Inventory`, `Overwatch Policy`, `Overwatch Recovery`, `Overwatch Operations`; (C) 6–7 fine-grained modules | **Approve (B) — 4+1 Suite.** Directly separates Policy from Backup/Recovery, yields 3–6 flat items per module (zero accordions), aligns with `SEE→VERIFY→TRACE→RECOVER→OPERATE`, and prepares the Tufin-style `Policy → Change` hand-off. |
| **PO-2** | **Compliance Placement** | (a) Inside `Overwatch Inventory` (Devices/Config, Lifecycle, Compliance = 3 items); (b) Separate 5th module (`Compliance` + `Lifecycle` = 2 items) | **Approve (a) inside `Overwatch Inventory`** (optionally branded *Inventory & Compliance*). Avoids a thin 1–2 screen module while giving `compliance_admin` a clean 3-item workspace focused on posture and lifecycle. |
| **PO-3** | **Server-Side Module Entitlement Enforcement & New `policy_admin` Role** | (a) Enforce module enablement + module entitlements in `RouteActionGate` and add `role:policy_admin` (decoupling Policy from `onboarding_admin`); (b) Keep current open reads (`DEVICE_READ`) and UI-only plane hiding | **Approve (a).** Closes the live security gap where `Compliance`, `Backups`, and `Policy Install` reads are open to every signed-in role, fixes `operation_admin`/`compliance_admin`/`GLOBAL_SEARCH_READ` defects, and makes module boundaries real. |
| **PO-4** | **Unentitled Modules & Administration Visibility** | (a) Hide unentitled business modules from the switcher; keep `Administration` visible (read-only platform status/schedules, locked admin sections); (b) Show unentitled modules locked as upsell/discovery stubs | **Approve (a).** Eliminates feature clutter for daily personas (matching PO's core goal) while preserving `aiview` inspection visibility of Administration structure. |
| **PO-5** | **Engineering Surfaces (`Delivery plan`, CI Security Scans, `ui2-e2e` Health)** | (a) Gate behind server-side `engineering_view` (enabled for `aiview`/engineering only) and exclude `ui2-e2e` from customer health badge; (b) Keep visible to `security_admin` | **Approve (a).** Closes the #1 customer-leak finding in [UI_REVIEW_2026_12_07_SCREENS.md](file:///Users/OzanDur/Codo/nexus-uirev-1207/uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md#L33-L41). |
| **PO-6** | **Frontend Architecture Path** | (a) **Staged Modular SPA** (npm workspace packages + import fences + scoped Vitest/e2e now; optional static manifest split later); (b) Micro-frontends / Module Federation now; (c) Separate MPAs now | **Approve (a).** Delivers concurrent multi-team frontend independence immediately with zero MUI/Emotion federation breakage and zero new container/ingress complexity. |
| **PO-7** | **`MODULE_MAP.yaml` Cleanup (`reports` & `sanitizer` out of `tools`)** | (a) Split `tools` into `packet-analysis`, `reporting`, and `sanitizer` slices; (b) Keep `reports` coupled to `packet-analysis` | **Approve (a).** Stops report edits from running `:packet-analysis:test` or rolling `ui2-packet-analysis`. |
| **PO-8** | **Visual Design Language v2 Baseline & DR-1 `Trace` Scope** | Freeze Alternative A ("Calm cards" / "Crisp Daylight") before Step M1, and confirm `Overwatch Policy > Trace` consumption boundary vs Tufin API (DR-1) | **Freeze Alternative A** as `packages/design-system` baseline and clarify DR-1 boundary in a short addendum before expanding `Trace`. |
