# PI cleanup S8: Flow 6 expired timed & Flow 2 shadowed W0 cleanup runs

status: planned · target: 

2026-12-18 (queued from FROZEN docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md §16 and RATIFIED docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md; deliver on Antigravity per Q34): Step 8 (W0 run): Flow 6 expired timed-rule staged disable-then-delete / 1-click delete-now (Q24, Q25; no EXTEND_SCHEDULE, plain future-release notice only per Q26) and Flow 2 shadowed/conflict/partial-shadow W0 cleanup runs with shadowed-but-hit hold (Q20).

Step 8 built on the step 7 run ledger (W0): TIMED and SHADOWED flows. V414 widens the V413 flow check (the design expected no migration).
