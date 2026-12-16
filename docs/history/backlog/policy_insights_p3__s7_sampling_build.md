# S7: CP counter-samples storage and sampling (off at deploy)

status: planned · target: 

2026-12-16: FROZEN contract docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md (ratified by docs/design/PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md D3). Scope: Check Point lane first, one reserved Flyway migration (policy_counter_collection, policy_counter_sample, immutability/pruner triggers), repository, snapshot hook, 120-day pruner, POLICY_READ masked Insights detail read model with retention-period total marker wording (FIRST_HIT_FORWARD not a CP reset signal; MAX_GAP 72 h starting setting), CS-1..CS-23 tests; ui2.policy-insights.counter-samples.enabled=false at deploy until PO switch-on.
