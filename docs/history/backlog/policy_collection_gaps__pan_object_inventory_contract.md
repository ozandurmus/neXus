# PAN object inventory and scope contract drafted - done when the DRAFT exists with its two build children planned

status: done · target: docs/design/PAN_POLICY_OBJECT_INVENTORY_CONTRACT_2026_11_30.md

2026-11-30: DRAFT written for PO freeze (plan step 2c, decided items B20 and B21). It records the repository facts,
the Palo Alto object-scope semantics with official sources or UNKNOWN, the storage contract (three additive tables,
rule-closure snapshots, a separate PAN chunk table and garbage collector, the preview-database dry-run and rollback),
the I11 / I12 evaluation rules (Palo Alto I11 is never PROVEN; I12 is PROVEN within one scope only) and acceptance
criteria PANINV-1 to PANINV-22. Build children planned: `policy_collection_gaps__pan_inventory_storage` (PANINV-1..13)
and `policy_collection_gaps__pan_insights_i11_i12` (PANINV-14..22). Seven open PO questions are in section 6 of the
document. No code, migration, gate row or device command.
