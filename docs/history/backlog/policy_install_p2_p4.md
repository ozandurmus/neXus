# Policy installation P2-P4: verify-only, manual four-eyes install, scheduled install

status: planned · target: OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17 (DRAFT); blocked on GI-1..GI-10 measurements and a constitutional amendment

2026-11-18: Phase 1 (read-only monitoring) is FROZEN and live (PO_DECISION_RECORD_2026_11_18_POLICY_INSTALL_P1_MONITORING, Operations > Policy installation). P2 (verify only), P3 (manual four-eyes install) and P4 (scheduled install) stay DRAFT -- DO NOT FREEZE: candidate command rows GI-1..GI-10 are UNAPPROVED, measurements are missing, and a constitutional amendment is required before any write path.

2026-11-29: P1 monitoring state-derivation decision-table oracle added (PolicyInstallStateDerivationOracleTest: Check Point, Palo Alto, ASA and FortiGate tables enumerated against the frozen contract sections 3.1 to 3.4, non-vacuity floors, aggregate row/paging/masking checks). It found two derivation gaps, both fixed towards the contract: a Check Point context spelled "vs_0" (not in the contract's VS0 list) could reach INSTALLED, and a Palo Alto reported policy name with an unknown device group name could reach INSTALLED; one masking gap is pinned @Disabled (row_id of an unenrolled target carries the raw management name). Automated validation only; no device command, no real-environment evidence.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17 (DRAFT); blocked on GI-1..GI-10 measurements and a constitutional amendment

2026-12-24 backlog truth: waits for PO decision. Constitutional amendment and GI-1..GI-10 measurements.

2026-12-26 PO: the install module and its automation will be built later (P2), reached from rule change jobs. Design: docs/design/POLICY_INSTALL_MODULE_DESIGN_2026_12_26.md (DRAFT).
