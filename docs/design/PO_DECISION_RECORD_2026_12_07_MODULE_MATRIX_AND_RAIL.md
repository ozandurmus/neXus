# PO decision record 2026-12-07 — Module matrix and left-rail breakpoint

Status: RATIFIED — PRODUCT OWNER, 2026-12-07 (poll 2026-12-07, PO session)

Inputs: `docs/design/UI_DESIGN_LANGUAGE_V2.md`, `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md`,
`docs/design/PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md` (RATIFIED 2026-12-07, M1–M4),
`docs/design/PO_DECISION_RECORD_2026_12_07_UI_DESIGN_DIRECTION.md` (RATIFIED 2026-12-07, UD-1–UD-6), and
`docs/design/NEON_REVIEW_UIDL_V2_AND_MODULE_CONTRACT_2026_12_07.md`.

Scope note: this record ratifies the Product Owner's 2026-12-07 poll choices resolving the remaining open decisions in
`docs/design/UI_DESIGN_LANGUAGE_V2.md` (§3.2) and `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` (§4.4), and
freezes both contracts.

---

## 1. Decisions (poll 2026-12-07)

| ID | Topic & contract section | Chosen decision | Options not taken |
|---|---|---|---|
| **MR-1** | **Left-rail default collapse breakpoint** (`UI_DESIGN_LANGUAGE_V2.md` §3.2) | **Option C: `EXPANDED_BY_DEFAULT_PX = 1366`** — rail folds below `1366 px` (`56 px`, labelled-on-hover; `< 1100 px` drawer); expanded `232 px` labelled rail is shown by default at both `1366 × 768` (`1,086 px` data canvas) and `1440 × 900` (`1,160 px` data canvas) so every menu label is visible by default on all corporate laptops (`fitColumns` displays `6–7` `P1`/`P2` columns at `1,086 px` and split panels use overlay `DetailDrawer`). | **Option A** (`1600`, collapse `< 1600 px`, Fable A / Carbon A baseline) and **Option B** (`1440`, collapse `< 1440 px`, pre-freeze draft recommendation). |
| **MR-2** | **Policy role naming & `onboarding_admin` decoupling** (`OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §4.4) | **Option P1: `role:policy_engineer`** (display name **Policy Engineer**) — dedicated owner of `policy` reads, policy collection, offline rule-usage uploads, cutover segment/assessment writes, zone-matrix edits/evaluation, and path/topology queries; `onboarding_admin` is removed from `PolicyRoutes` so it focuses cleanly on device onboarding, discovery, and inventory/configuration collection (`inventory` + `Administration › Device registry`). | **Option P2** (naming the role `role:policy_admin` and/or retaining `onboarding_admin` on `POLICY_READ` for a transitional release). |
| **MR-3** | **NOC (`operation_admin`, `operator`) visibility of `Inventory`** (`OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §4.4) | **Option N2: NOC read-only `Inventory` companion** — `operation_admin` and `operator` also hold `device_read` and `compliance_read` (**READ-ONLY** `inventory` access, zero enrollment, collection, or evaluation writes) so shift operators can open device/cluster interface, routing, configuration, lifecycle, and compliance views directly from incident links. | **Option N1** (strict single-job module focus excluding `operation_admin` and `operator` from `inventory`, relying solely on `GET /api/v2/targets/summary`). |
| **MR-4** | **Engineering surface backend tightening** (`OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §4.4 & UD-6) | **Option E1: strict UD-6** — `PROJECT_PLAN_READ` (`GET /project-plan`) and `SECURITY_SCAN_SUMMARY_READ` (`GET /api/v2/security/scan-summary/latest`) are narrowed to **`role:replay_viewer` (`aiview`) only** (`403` and omitted from UI for all customer roles). | **Option E2** (restricting `PROJECT_PLAN_READ` to `replay_viewer` only while keeping `SECURITY_SCAN_SUMMARY_READ` readable via CLI/API for `security_admin`). |

---

## 2. Ratified Role × Module matrix and 14-action mapping

- The 9-role × module matrix and the 14-`Optional.empty()`-action mapping in `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §4.4 are **ratified with Option N2 applied**:
  - `operation_admin` and `operator` `inventory` entitlement cells are **READ-ONLY** (`device_read`, `compliance_read`; zero enrollment, collection, or evaluation writes).
  - `device_read` (`DevicesRoutes` + `ConfigurationRoutes`, `inventory` `DOMAIN`) and `compliance_read` (`ComplianceRoutes` GETs, `inventory` `DOMAIN`) each admit the **7** explicit roles: `security_admin`, `onboarding_admin`, `compliance_admin`, `operation_admin`, `operator`, `viewer`, `replay_viewer`.
  - `compliance_evaluate` (`POST /compliance/evaluate`, `inventory` `DOMAIN`) remains `security_admin`, `compliance_admin`, `replay_viewer` (read-only stored-evidence re-evaluation).
  - `report_read` and `report_generate` (`ReportingRoutes`, `shell` `SHELL`) are widened to **all 9 authenticated roles** (server-side filtered to templates whose source module is in the caller's `entitled_modules`); **`report_raw_view` stays `security_admin` only** (never `replay_viewer`).
  - `global_search_read` (`PlatformRoutes`, `shell` `SHELL`) is widened to **all 9 authenticated roles** with mandatory server-side slice filtering by `entitled_modules` and `aiview` masking.

---

## 3. What this record freezes, what it authorizes, and what stays gated

### 3.1 Documents frozen

- `docs/design/UI_DESIGN_LANGUAGE_V2.md` → **`FROZEN — PO 2026-12-07 (PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md)`** (supersedes `docs/design/UI_DESIGN_LANGUAGE.md` v1 for presentation).
- `docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` → **`FROZEN — PO 2026-12-07 (PO_DECISION_RECORD_2026_12_07_MODULE_MATRIX_AND_RAIL.md)`** (amends `docs/design/NAVIGATION_REDESIGN_2026_11_12.md`).

### 3.2 Authorized implementation lanes

This record authorizes execution of **`OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §9 Steps 2–8** as separate implementation lanes, plus UI lanes governed by `UI_DESIGN_LANGUAGE_V2.md` (`EXPANDED_BY_DEFAULT_PX = 1366`):

- **Step 2** — RBAC & route-ownership cleanup (`role:policy_engineer`, decoupling `onboarding_admin`, 14 `Optional.empty()` action replacements with N2 `device_read`/`compliance_read`, `GLOBAL_SEARCH_READ`, `REPORT_READ`/`REPORT_GENERATE`, UD-6 E1 tightening, `/api/v2/targets/summary`, `/api/v2/jobs*` module filtering, `event_trigger_summary`, and `ModuleRoutes`/`MODULE_MAP.yaml` splits).
- **Step 3** — Derived server-side module entitlement (`ProductModuleId`, `RouteKind`) & `403 MODULE_ACCESS_DENIED` gate (`ModuleEntitlementDerivationTest`).
- **Step 4** — Unified `product_module` + `correlation_id` on `audit_log` / `authz_decisions`, `ReplayViewerResponseMaskingArchTest`, and strict same-origin CSP verification. **Database migration rule (PO 2026-11-23):** Step 4's Flyway migration version number MUST be obtained from `bash /Users/OzanDur/Codo/ops-scripts/reserve-migration.sh <lane>` at implementation time; never pick a migration number by hand.
- **Step 5** — Frontend modularization (`src/ui-kit/`, `src/contracts/`, `src/shared-domain/`, `src/app-shell/`, `src/product-modules/*`, import fence & coverage tests).
- **Step 6** — Module switcher, flat 1-level active-module rails, Home & last-used-module entry, Administration split (`Delivery plan` omitted for customer roles per UD-6), and `aiview` real-environment visual sign-off.
- **Step 7** — Canonical `/m/<module>/<entry>` routes, permanent legacy rewrites, and cross-module `403` deep-link hardening.
- **Step 8** — Parallel per-module screen consolidation lanes (`8a` `inventory`, `8b` `policy`, `8c` `recovery`, `8d` `operations`, each with `aiview` visual check).

### 3.3 Still gated — separate PO decisions required

- **Step 9 (Runtime & DB isolation, Phase 2 Steps 5–10)** still requires its own PO decisions, least-privilege DB roles freeze (Phase 2 D4), contract amendments, per-transfer PO authorization, and per-pod credential-store decryption scoping.
- **Step 10 (Reserved module: Overwatch Change, `ui2-change`, class 3/4 writes)** still requires its own dedicated PO decision records (R1 static route carve-out is already ratified in `PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`; P2–P4 policy installation, rule disable/delete, and eligible non-`security_admin` two-person approval roles still need their own decisions), a **FROZEN write contract** under `ui2-change`, per-literal network-device command gate entries backed by official vendor documentation, and real-environment validation.
- **No device commands authorized:** By itself this record authorizes no new network-device command, gate registry row, polling frequency, or class 2–4 write.
