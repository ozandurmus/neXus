# Policy hygiene: the unused-for-N-days threshold is one audited operator setting (default 90) used by hygiene, insights, the rule table presets and the fleet summary - done when screen, CLI and tests are on main

status: done · target: 

V364 adds policy_schedule_settings.unused_days (1 to 3650, default 90). Left on purpose: PolicyInsightsUnusedMember.MIN_COVERED_DAYS (D1/ROU-L8), PolicyProposal/PolicyProposalView DAYS (proposal proofs still use 90), the Insights tab Unused queue default 180 (PO Q-R1), policyInsightActions gte_90d.
