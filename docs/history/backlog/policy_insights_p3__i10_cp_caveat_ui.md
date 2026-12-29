# S7: CP Unused (I10) silent-zero and retention caveats UI

status: planned · target: 

2026-12-16: Ratified wording in docs/design/PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md section 1.2 (D1 interim + D2). Scope: non-dismissible Check Point notice (data-cp-unused-caveat) on the Unused queue in Policy > Insights (PolicyInsightsTab.tsx), I10 detail drawer, POL-01 unused export header note, and nexus-cli unused output stating the silent-zero caveat and that management hit-count retention is not known (default 3 months). Palo Alto unaffected.

2026-12-24 backlog truth: waits for nobody (can be developed now). Verified open: data-cp-unused-caveat and the wording of PO record 2026-12-16 section 1.2 are not in ui2. Only the cleanup-run panel and PolicyInsights carry a shorter retention sentence.

2026-12-29: on main: PolicyCpUnusedCaveat (both ratified sentences) in the insight list and detail answers (which the CLI prints as received), the POL-01 unused reports, and CpUnusedCaveatNotice on the Unused queue and the I10 drawer; tests PolicyInsightsCpZeroHitCaveat.test.tsx, PolicyInsightsQueryTest, PolicyProposalReportTest. No real-environment look is recorded.
