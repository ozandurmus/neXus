# PI cleanup S2: S12 merge CREATED_OBSERVED passive observation fix

status: planned · target: 

2026-12-18 (queued from FROZEN docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md §16 and RATIFIED docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md; deliver on Antigravity per Q34): Step 2 (read-only): PolicyProposalObservation CREATED_OBSERVED content matcher for S12 newly created merged rules above disabled members (§6.8).

2026-12-18 (Step 2): Implemented S12 2-rule merge passive observation (CREATED_OBSERVED + member DISABLE_OBSERVED / REMOVAL_OBSERVED, AMBIGUOUS hold, and fail-closed POSITION_DIFFERS / CELL_DIFFERS / SETTING_DIFFERS drift classification) across PolicyProposalObservation, PolicyProposalService, PolicyPrivacy (aiview masked projection), POL-01 report, and Saved Proposals UI with zero migrations.
