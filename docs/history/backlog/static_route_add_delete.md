# Operations: static route add and delete on firewalls

status: planned · target: OPERATIONS_STATIC_ROUTE_CHANGE_CONTRACT_DRAFT_2026_11_17 (DRAFT after council); decision record, R0 read list and amendment pending

2026-11-18: contract OPERATIONS_STATIC_ROUTE_CHANGE_CONTRACT_DRAFT_2026_11_17 revised after the decision council (b86b93ae); status DRAFT -- DO NOT IMPLEMENT. A decision record and the R0 read list are being drafted. Palo Alto devices all use the legacy virtual-router model (measured 2026-11-18). Needs: PO resolution of the open section 6.2 decisions, a ratified amendment of the network action taxonomy, and per-stage literal command sign-off (R0, R1, R2).

Write carve-out ratified (PO 2026-11-18); R0 reads, pre-checks and command-plan preview shipped 4ff5206b (V252, zero writes). Writes not built.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): OPERATIONS_STATIC_ROUTE_CHANGE_CONTRACT_DRAFT_2026_11_17 (DRAFT after council); decision record, R0 read list and amendment pending; R0 reads, pre-checks, plan preview shipped, zero writes (V252, 4ff5206b); write carve-out ratified.

2026-12-24 backlog truth: waits for PO decision. Writes need the per-stage literal sign-off; zero writes are built.

2026-12-29 backlog truth audit: PARTLY. Missing: The add and delete writes (contract is DRAFT, waits for PO literal sign-off). On main: commit 4ff5206b; StaticRouteR0FenceTest (reads and preview). See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
