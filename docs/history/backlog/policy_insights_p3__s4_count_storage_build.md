# Policy Insights S4 build: after the contract is FROZEN: migration, writer on a complete collection, read route

status: planned · target: 

Contract draft 2026-12-16 (DRAFT -- DO NOT FREEZE): docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md -- (type, grade, sub-kind) counts per package per rule-complete collection, header + rows, retention as rule history, service-side writer; PO questions Q1-Q14 (Q1 picks it or the 2026-12-10 draft). Build waits for the freeze.

2026-12-17: contract FROZEN (PO poll 'Hepsini kabul et, dondur ve geliştir', Q1-Q14 = recommendations; docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md sections 14-15) and built: V411 policy_insight_count_collection + policy_insight_count, service writer tick (shared background lock, ENGINE_FAILED after 3), GET /api/v2/policy/policies/{id}/insight-counts (POLICY_READ, masked) and CLI policy-insight-counts. Automated tests green on HOST-A (java scoped, integration, governance). Real-environment acceptance (aiview: one CP package and one PAN device group, stored vs tab counts MATCH/MISMATCH) and S4-17 sizing stay PLANNED.
