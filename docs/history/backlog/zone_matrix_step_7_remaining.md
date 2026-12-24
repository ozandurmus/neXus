# Zone matrix step 7 remainder: ZM-12, ZM-26, ZM-30, ZM-36, ZM-40 stay PARTIAL (ZM-19, ZM-25, ZM-37 proven)

status: planned · target: 0fd6a834

2026-11-26 traceability reconciliation (automated validation only): of the items listed in this backlog title (ZM-12, ZM-26, ZM-30, ZM-36, ZM-40), ZM-30 (ZoneMatrixEvidenceReportTest, ZoneMatrixBddkWordingPinTest, ZoneMatrixBddkWordingPin.test.tsx) and ZM-40 (ZoneMatrixAcceptanceCriteriaTest, ZoneMatrixRequestSizeFilterTest) are now PROVEN; ZM-19 (step 7a per-family resolution: ZoneMatrixPerFamilyResolutionTest, ZoneMatrixStepFiveTraceabilityPinsTest) and ZM-35 (Overview 'at least N': ZoneMatrixStalenessTest, ZoneMatrixStepFiveTraceabilityPins.test.tsx) are also PROVEN. Still PARTIAL: ZM-12 (real-environment counts-only measurement on the 10 largest stored policies), ZM-26 (Overview row proven, but ViolationsTab and CoverageTab render headline.staleness_headline.text verbatim as bare '0' when all covered policies are CURRENT and COMPLETE with 0 violations and 1 NOT_EVALUABLE rule), and ZM-36 (loosening diff + rationale and Overview 7-day display proven, but ZoneMatrixSummaryView by_version and VersionsTab expose/render per-version counts only rather than per-version lists of resolved findings).

2026-11-26 (33c26833, 26753874, d9e8c0e3): ZM-26 and ZM-36 are PROVEN by automated tests since this item was titled, ZM-30 and ZM-40 earlier; only ZM-12 (real-environment counts-only measurement on the 10 largest stored policies) stays PARTIAL here. The counts-only in-pod scale harness landed in scripts/measurement/zone_matrix_scale/ (d9e8c0e3, not run). Status unchanged; real-environment evidence is the PO session run.

2026-12-24 backlog truth: waits for device access. ZM-12 real-environment counts.
