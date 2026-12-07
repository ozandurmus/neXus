**Status: DRAFT — consultation brief, not implementation authority.**

# Overwatch product suite architecture: top-down evaluation brief (2026-12-07)

You are an independent senior product and software architect. Read the repository files named below, then
write a top-down architecture evaluation and a recommended design. You are read-only. Write in English.

## 1. The Product Owner's problem, in their words (translated)

"Today Overwatch works like a jack of all trades. In a productized form, who looks at Backup and Policy at the
same time? That mix creates confusion. Tufin works like this: you log in, SecureTrack opens; for detail you click
through to SecureChange. I want something similar: one Overwatch entry, and inside it separate modules such as
Overwatch Policy Manager, Overwatch Inventory, Overwatch Operations. The goals are a simpler UI, no feature clutter,
complete component separation, independent modules, and the ability to develop them concurrently. Is having this
many menus good, or should we build a 3–4 module structure with consolidated sub-contexts? I want this handled in
architectural language, from the very top down to the bottom, and a design to move forward with."

## 2. What already exists (read these; do not restate them at length)

- Navigation today: `ui2/frontend/src/shell/navModel.ts` — one shell, 9 top-level domains (Overview, Devices,
  Policy and changes, Compliance and security, Backups, Operations, Reports, Tools, Administration), about 28
  leaves. Every leaf must have a home in your design; none may be lost.
- Screens as an aiview user sees them: `uirev-shots/*.jpg` (30 screenshots) and
  `uirev-shots/UI_REVIEW_2026_12_07_SCREENS.md` (review findings).
- Backend runtime direction, **already decided by the PO today** (D1–D7, do not reopen; you may flag a real
  conflict): `docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md` — eleven runtime units plus a future write
  unit `ui2-change` that holds every class 3/4 device write; failover and diagnostics are separate pods; the shared
  `persistence` module is being split now. Baseline facts: `docs/design/MODULE_INDEPENDENCE_PHASE2_BASELINE_2026_12_07.md`.
- Data ownership by plane (A–L, 135 tables): `docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md`.
- Product direction (ratified): `docs/design/PRODUCT_DIRECTION_RECORD.md`; control plane:
  `docs/design/PRODUCT_CONTROL_PLANE_ARCHITECTURE.md`. Product principle: SEE → VERIFY → TRACE → RECOVER → OPERATE.
  Tufin is the path authority (DR-1); Overwatch does not build its own topology/path engine.
- RBAC roles in the code: `security_admin`, `backup_admin`, `onboarding_admin`, `compliance_admin`,
  `operation_admin`, `operator`, `viewer`, `replay_viewer` (aiview, masked). Search `ui2/` for how they gate.
- Visual direction work in progress (pending PO choice, not frozen): `docs/design/UI_REVISION_PRO_FABLE_2026_12_07.md`,
  `docs/design/UI_REVISION_PRO_CARBON_2026_12_07.md`, reference `docs/design/UI_DESIGN_LANGUAGE_V2_PREVIEW_2026_12_03.html`.
- Constitution: `AGENTS.md` (evidence laws, AIView masking law, no browser → device path, class taxonomy).

## 3. What to evaluate, top down

Work through each layer; each later layer must follow from the earlier ones.

1. **Market and personas.** Who uses a product like this in an enterprise firewall estate (firewall/policy
   engineer, network operations, backup/recovery owner, compliance/audit, security management, read-only auditor
   such as aiview, platform admin). For each: jobs-to-be-done, how often, which current screens they need, and
   which screens are noise to them. Answer the PO's question directly: who really needs Backup and Policy together,
   and where do real cross-persona workflows exist (for example rule cleanup → change → install → backup check).
2. **Product packaging and bounded contexts.** Domain-driven bounded contexts and how they group into sellable /
   enable-able modules. Evaluate at least these three alternatives, and propose others if better:
   - **A. One product, consolidated navigation** — one app, nav reduced and regrouped, no module switcher.
   - **B. Suite of 3–4 modules** with consolidated sub-contexts (propose the exact 3 or 4 and their names).
   - **C. Suite of 6–7 fine-grained modules** (one per capability area).
   For each: pros, cons, cognitive load (count of top-level entries a given persona sees), and how it maps to the
   decided backend units. Recommend one, with numbers.
3. **Information architecture and navigation.** Entry point (home / launcher / last-used module), module switcher,
   in-module navigation depth, global search, cross-module deep links that carry context (Tufin-style
   SecureTrack → SecureChange hand-off), where Overview, Reports, Tools and Administration live. Give the full
   leaf-by-leaf mapping table: every current `navModel.ts` leaf → module → sub-context.
4. **Security architecture.** Module entitlement per role (role × module matrix), read vs write separation (the
   write module/flow must align with `ui2-change` and the class 3/4 rule), aiview masking across modules, audit
   boundaries, least privilege per module down to the DB login role. Identify what a module boundary must enforce
   server-side (not just hide in the UI).
5. **Frontend architecture.** Single SPA with module shells vs separately built module bundles (micro-frontends /
   module federation) vs separate apps. Shared shell and design system contract, routing, state and auth
   sharing, how a module ships alone, and the test/build isolation that lets two teams change two modules
   concurrently without touching each other. Recommend a staged path.
6. **Backend and data mapping.** Module → runtime units → DB planes → owning roles. Show where one module spans
   several units and where a unit serves several modules (for example the platform service), and whether any
   decided unit boundary is wrong for the product packaging.
7. **Delivery and development independence.** What makes "change compliance → only compliance rebuilds, restarts
   and is tested" true end to end (code ownership, test scope, deploy, contracts between modules, versioning of
   inter-module APIs).
8. **Migration path.** Ordered steps from today's UI to the target with no lost capability, each step shippable
   alone, with rough size and risk. Mark which steps need a PO decision record or a FROZEN contract.
9. **Risks and UNKNOWNs.** Be explicit; prefer UNKNOWN to invention.

## 4. Deliverable format

- Executive summary (≤ 15 lines) with the recommended alternative.
- Sections 1–9 above, in order.
- One architecture diagram (Mermaid or ASCII) from personas → modules → runtime units → data planes.
- Tables: persona × module, role × module entitlement, leaf → module mapping, module → unit → plane.
- A short list of Product Owner decisions, each with your recommendation.
- Keep it readable: tables and short paragraphs. No mockup HTML is needed in this round.

## 5. Constraints

- Do not reopen D1–D7 of the module independence document; flag a conflict only with evidence.
- No class 2+ device write is authorized by this work; any write module is a design target that still needs its
  own decision record, frozen contract, command gate and real-environment validation.
- No browser → device path. Use masked pseudonyms only (e.g. `FW-TANGO-04`); never real hostnames or addresses.
- Cite repository files for factual claims about the current system.
