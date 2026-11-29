# ACI step 1: pre-cutover impact analysis, one segment

status: in_progress · target: PO started 2026-11-14

2026-11-14: design DRAFT merged (PR 855, docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md). PO decision 11-14: segment separate, logs first; ASA/FortiGate as targets go to the policy-model lane; APIC/Citrix/F5 are topology sources only. Step 1 = impact analysis on existing data for one Phase 2 segment (~8-10 engineer-days). Bank input pending: old-path log export.

2026-11-14: design DRAFT on main; step 1 (V217) in ship batch 2.

2026-11-15 10:00 backlog refresh: Step 1 backend (V217) is on main/in ship order; In the ship queue (batches b4..b9, not yet on main). 'feat(cutover): Cutover impact screen, step 1' adds the screen. Open: bank old-path log export.

2026-11-23: Q7 flow retention enforced (PO decision record 2026-11-14 item 5): CutoverFlowRetention removes cutover_assessment_flow rows of assessments older than 90 days hourly in bounded passes (50 assessments, 50,000 rows), verdict and counts kept; the flows read answers flowsExpired and the assessment page says why the table is empty. ui2.cutover.flow-retention.enabled (default true). Watch-record retention waits for watch records. Real-PostgreSQL test pending a database-capable runner.

ASA and FortiGate old-path policies and operator-override targets evaluated through PolicyLookup; missing zone or interface gives NOT_DECIDED (3ea02652).

2026-11-25: ACI-2 and ACI-3 (as amended by PO Q8) pinned as labelled tests in CutoverAcceptanceCriteriaTest (five tests, both PROVEN; tests and comments only, the DRAFT design text is untouched and its ACI-3 sentence is read as superseded by Q8 and 3ea02652).

- 2026-11-26: Cutover flow Trace link carries the tuple (fragment, prefill, no auto-run).
2026-11-26: ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md (DRAFT) no longer says retention is not enforced: it states the shipped CutoverFlowRetention behaviour (hourly, flows of assessments older than 90 days removed in bounded passes, verdict and counts kept, flowsExpired on the flows read, property ui2.cutover.flow-retention.enabled; watch-record retention waits for watch records), verified against CutoverFlowRetention.java and CutoverFlowRetentionTest.java.

2026-11-26 open decisions (checked on origin/main e942a3f7; no status change). The 2026-11-23 line that the real-PostgreSQL retention test was pending is overtaken: CutoverRepositoryDatabaseTest#flowsOlderThanNinetyDaysAreRemovedInBoundedPassesAndTheVerdictStays exists in ui2/integration-tests and runs in the integration suite; CutoverAcceptanceCriteriaTest pins ACI-1..8 and (via CutoverCliParityTest) ACI-16, and marks ACI-9..15 out of scope.
Open: ACI-9..15 belong to the APIC/watch-view steps (design section 7, steps 2a-5) and wait for the bank's sanitized old-path log export column header sample and the first Phase 2 segment cutover date (PO decision record 2026-11-14, item 5, Q4).
Open for the PO: may a cutover segment store IPv6 blocks? Today segment input refuses non-IPv4 blocks (SEGMENT_BLOCK_INVALID) and CutoverSegmentCaveat reads IPv4 blocks only, reporting any segment with an unreadable block as CUTOVER_SEGMENTS_UNREADABLE. Engineering recommendation: allow them, match IPv4 query addresses against the IPv4 blocks and add a warning code instead of discarding the segment.

2026-11-26 (verified on branch head 26753874): the 2026-11-23 line "Real-PostgreSQL test pending a database-capable runner" is overtaken. CutoverRepositoryDatabaseTest#flowsOlderThanNinetyDaysAreRemovedInBoundedPassesAndTheVerdictStays (ui2/integration-tests, policy package) exists and runs the retention deletes (bounded oldest-first passes, 89-day assessments untouched, verdict and counts kept, expired read) against a real PostgreSQL through Ui2PostgresFixture. This is automated validation only; no real-environment claim.

2026-11-26: real-environment acceptance checklist (DRAFT, not a contract) written at docs/design/ACI_STEP1_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md with CLI conformance pin at ui2/cli/src/test/java/com/securityexpert/nexus/ui2/cli/CutoverChecklistCliConformanceTest.java; open — the real-environment run on one segment is the PO's and no real-environment claim is made.

2026-11-28: docs reconciliation, automated validation only, no status change. ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md now names main and V217 for step 1 (was branch feat/cutover-assessment-1114 and V212).

2026-11-29 queue truth: no lane-sized code step left; waits for the PO decision on IPv6 segment blocks (today refused as SEGMENT_BLOCK_INVALID in CutoverAssessment) and the bank inputs for ACI-9..15 (APIC reads are a separate lane); source docs/design/ACI_STEP1_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md
2026-11-29: seeded oracle test of the cutover assessment added (ui2/service/src/test/java/com/securityexpert/nexus/ui2/service/policy/CutoverAssessmentOracleTest.java): interval set and scope against a brute-force address model, and 200 generated CSV assessments against a plain per-tuple oracle (direction, counts, already-dropped rule, flow conservation, readiness, coverage counts, missing-rule groups, tuple limit, past deadline). No defect found. Automated validation only; the item stays AUTOMATED_VALIDATED and the real-environment run is the PO's.
2026-11-29: seeded brute-force oracle of the Check Point and Palo Alto policy lookup added (ui2/service/src/test/java/com/securityexpert/nexus/ui2/service/policy/CheckPointPaloAltoLookupOracleTest.java): 300 generated rulebases per vendor, about 950,000 points, an independent plain-Java model of PATH_ANALYSIS_VENDOR_SEMANTICS 2a/2b/2c/3a/4c/4d/6; the engine equals the contract model exactly and is never more decided than the strong model, no soundness gap found, no engine change; automated validation only, no real-environment claim.

2026-11-29 epic split (PO 2026-11-29): 6 P1 children, 3 done, 3 open: aci_segmentation_step1__assessment_screen (done); aci_segmentation_step1__flow_retention (done); aci_segmentation_step1__acceptance_pins (done); aci_segmentation_step1__ipv6_blocks_po (open); aci_segmentation_step1__bank_inputs (open); aci_segmentation_step1__real_env_segment (open). Each child's title carries its done criterion. Every engineering child of step 1 is done; the epic stays in_progress only for the [PO] and [REAL-ENV] children. ACI-9..15 belong to steps 2a-5 (APIC/watch view), not to this epic.
