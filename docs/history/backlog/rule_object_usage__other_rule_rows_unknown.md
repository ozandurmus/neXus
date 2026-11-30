# Rule object usage: objects an other-rule row could have hit read UNKNOWN, never NOT_SEEN

status: done (automated validation only) · target: RULE_OBJECT_USAGE_CONTRACT section 4, ROU-10

2026-11-30 (PO 2026-11-30 15:10, refill recommendation B9, last clause): in One-rule mode a row the log gives to another rule while the lookup engine decides the chosen rule stays set aside (`otherRuleRows`) and in the disagreement counts, never makes an object `USED`, and now makes every object of the chosen rule its tuple falls in `UNKNOWN` with the reason "the log gives N rows to another rule while the lookup engine decides this rule", never `NOT_SEEN`. Rows the engine decides as another rule, or cannot decide, are unchanged; whole-policy mode and uploads without a rule column are unchanged. The rule summary says "of which N the lookup engine would give to this rule" only when N > 0 (`otherRuleRowsEngineThisRule`).

Validation: `OfflineAnalysisOtherRuleRowsTest`, `RuleObjectUsageOracleTest` (model and metamorphic property updated), `RuleUsage.test.tsx`. The real-environment re-upload of a log whose rule column disagrees with the lookup engine is the Product Owner's.
