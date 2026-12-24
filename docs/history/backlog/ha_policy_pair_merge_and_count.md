# HA policy pairs: merge and count a pair once (follow-up to HA_POLICY_DIVERGENT)

status: automated_validated · target: After 1588f36f (read route GET /api/v2/policy/ha-pairs)

Nothing is merged or counted once yet; read route GET /api/v2/policy/ha-pairs shipped 1588f36f.

2026-11-26 backlog truth (origin/main, code and tests checked): the hygiene half is DONE in code, automated validation only. 1d6448ef: PolicyHygieneFleetSummary counts a MATCH-corroborated SAME ASA/FortiGate pair once via HaPolicyPairService.evaluatePairs; DIVERGENT and UNKNOWN pairs are annotated and never merged. Pinned by PolicyHygieneFleetSummaryTest (sameAsaAndFortiGateHaPairsCountOnceAndReappearImmediatelyWhenDivergent, sameHaPairCountsContentOnceButHitCounterFindingsPerMemberWhateverMemberIsStandby, unknownHaPairsAndUnavailablePairServiceNeverMerge, viewNeverEvaluatesPairsAndAFailedTickKeepsTheLastGoodIndexAndFingerprint, privacyMaskPreservesHaFieldsAndCountsWithoutLeakingHostnamesOrWithholding) and PolicyHygieneFleet.test.tsx. The earlier line 'Nothing is merged or counted once yet' is stale for hygiene. NOT done: the zone matrix half (PO decision record 2026-11-14 item 6, design Q5): no HaPolicyPairing use in zone matrix code; it waits for the Product Owner answer on ZONE_MATRIX_ASA_FORTIGATE_AMENDMENT_PROPOSAL_2026_11_25 (DRAFT). Status stays planned; live validation open.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): After 1588f36f (read route GET /api/v2/policy/ha-pairs)

2026-12-24 backlog truth: Both halves are on main. Hygiene: PolicyHygieneFleetSummary (1d6448ef), pair list on screen (PolicyHaPairsList.tsx). Zone matrix: ZoneMatrixRunService.setHaPairResults, wired in ZoneMatrixConfiguration, pinned by ZoneMatrixAsaFgtRunsTest af8_* (SAME counts once; DIVERGENT and UNKNOWN count each member). This replaces the 2026-11-26 line that the zone matrix half waits. Missing proof: no real-environment check of the pair counts. The remark-line question stays on asa_fortigate_policy_model__hapol1_comment_po.
