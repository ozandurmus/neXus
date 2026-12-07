**Status: RATIFIED — PRODUCT OWNER, 2026-12-07 (decisions given in chat, recorded by the PO assistant).** Direction only:
not a FROZEN contract, and it authorizes no device write, migration or role change by itself.

# PO decision record 2026-12-07 — Overwatch module structure

Inputs: `PRODUCT_SUITE_ARCHITECTURE_BRIEF_2026_12_07.md`, `PRODUCT_SUITE_ARCHITECTURE_FABLE_2026_12_07.md`,
`PRODUCT_SUITE_ARCHITECTURE_NEON_2026_12_07.md`, `PRODUCT_SUITE_ARCHITECTURE_COUNCIL_2026_12_07.md` (five-seat council).

## Purpose, in the PO's words

The goal is **administrative simplicity**, not productization. Overwatch is not being split into separately sold
products and is not imitating Tufin. One user signs in to one Overwatch; the modules a user sees follow from RBAC.

## Decisions

| id | Decision | Notes |
|---|---|---|
| M1 | **Four modules plus one reserved:** Overwatch **Inventory**, Overwatch **Policy Manager**, Overwatch **Operations**, Overwatch **Recovery** (backup, retention, restore); **Change** reserved for the `ui2-change` write unit. A thin shell holds Home (overview), search, Reports and Administration. | Fable proposed 3+1 with backup inside Operations; the PO took Neon's separate Recovery module. Leaf-by-leaf mapping to be fixed in the structure contract (start from the Fable and Neon tables). |
| M2 | **One program in the browser, divided inside** (modular single-page app): module folders, an import fence between modules, a stable shared UI kit split from the app shell, per-module type-check, unit and e2e test scope. No separate apps, separate origins or runtime micro-frontends. | Unanimous across council, Fable and Neon. |
| M3 | **A module is a navigation and RBAC grouping only.** No licensing, no SKUs, no per-customer enablement. A role is granted a module or not; the server refuses a module's routes to a role without it (not only hidden in the menu). Entitlement is derived from the existing action → route ownership, not a third list (council S1). | PO: "one user, different modules, each in or out of a role's permission class." |
| M4 | **Device-changing actions (class 3/4: rule disable/delete, install, static route): `security_admin` acts alone.** A **two-person approval is optional, configurable** for other sub-teams / units that are given write rights. | Overrides the four-eyes default in the council and in Neon. Class 3/4 writes remain prohibited until their own decision record, FROZEN contract, command gate and real-environment validation (AGENTS.md). |

## Carried constraints (from the council, accepted as engineering requirements)

- All browser traffic through `ui2-service`: one origin, one session, one CSRF scheme, one masking point.
- Cross-module links carry opaque record IDs only; the target module re-authorizes and reloads server-side.
- One audit ledger with a module tag and a correlation ID carried across hand-offs.
- Every `replay_viewer`-reachable response type covered by a masking architecture test.
- Until per-unit DB roles (module independence step 6) land, modules separate users and delivery, not security.

## Open items

- UI design language v2 choice (pending PO review) precedes freezing the module structure contract.
- Fable reports a DR-1 (Tufin path authority) vs Trace contradiction; to be raised separately, not reconciled here.
- Role set per module (for example a policy-engineer role) to be proposed in the structure contract.
