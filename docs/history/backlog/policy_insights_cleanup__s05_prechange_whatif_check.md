# PI cleanup S5: Flow 10 read-only pre-change what-if check & POL-01

status: planned · target: 

2026-12-18 (queued from FROZEN docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md §16 and RATIFIED docs/design/PO_DECISION_RECORD_2026_12_18_POLICY_INSIGHTS_CLEANUP_WORKFLOWS.md; deliver on Antigravity per Q34): Step 5 (read-only): Flow 10 in-memory pre-change what-if evaluation of a planned rule at position P against Zone Matrix, covering/conflicting rules, I5 merge alternatives, downstream impact, and I6/Q30 breadth + POL-01 Report.0 (Q32).

Step 5 delivered (automated validated): POST /api/v2/policy/policies/{id}/what-if (policy_read, aiview masked), CLI policy-what-if, Insights tab panel, CSV POL-01 what-if proof with SHA-256 digest. Open: PDF/XLSX through the report pipeline and stored what-if artefact not built (CSV proof only); real-environment validation pending.
