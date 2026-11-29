# Rule recertification and cleanup campaigns

status: in_progress · target: Contract DRAFT, council next

2026-11-14: contract DRAFT merged (PR 856, docs/design/RULE_RECERTIFICATION_CONTRACT.md). PO answers 11-14: yearly cycle plus 6 months for high risk, 180 days unused, bulk max 50; Q6/Q16 need bank input. Next: decision council, freeze, build.

2026-11-14: contract DRAFT on main; revision 2 in ship batch 3; council before freeze.

2026-11-26 open decision pointer (checked on origin/main e942a3f7; no status change). RULE_RECERTIFICATION_CONTRACT.md is DRAFT (revision 2.1) and docs/design/RULE_RECERTIFICATION_COUNCIL_PACKET_2026_11_25.md (DRAFT, council input only) is on main.
Next step: the PO session convenes the external decision council (PO answer 2026-11-23, record P1_MIDDAY_ANSWERS answer 4); no engineering session convenes it. Then contract revision 3 and the PO's freeze.
Q6 (where the bank records rule owners) and Q16 (decision-evidence retention) are bank inputs; the packet keeps them open as named input fields in the freeze (as in the zone matrix contract).

2026-11-26: contract revision 2.2, factual only, council still the PO session's next step (checked against origin/main e53301d5; RULE_RECERTIFICATION_CONTRACT.md stays DRAFT, packet section 3 items 1, 2, 3, 4, 5, 7, 11 applied; items 6, 8, 9, 10 left open).

2026-11-29 queue truth: waits for the PO session's external council on the DRAFT contract (revision 2.2) and the bank input fields for rule owners (Q6) and decision-evidence retention (Q16); no engineering step; source docs/design/RULE_RECERTIFICATION_CONTRACT.md

2026-11-29 supporting evidence for recertification contract 3.4 (a Rule object usage result attached to MODIFY): RuleObjectUsageOracleTest, a seeded brute-force oracle of One-rule mode (300 generated rulebases and logs, 24 hosts plus 4 /28 subnets, groups to depth 3 with shared members and one overlapping pair, rule identity column on half of them; plus 262 tainted cases for unresolved member, group cycle, depth over 32, incomplete snapshot and work budget; plus 60 negated/any/IPv6/non-TCP-UDP cases; plus 120 identifier cases asserting at least 1000 near-miss refusals), with a ROU-1..ROU-9 traceability table in its javadoc. Floors asserted: at least 30 NOT_SEEN, 30 USED, 20 NOT_AUDITABLE, 20 UNKNOWN per cause. Findings: (1) false NOT_SEEN when the rule's own expansion exhausted the work budget (siblings of the big group were reported NOT_SEEN) - fixed towards UNKNOWN in OfflineAnalysis, reason "rule cannot be evaluated: analysis budget"; (2) false NOT_SEEN when the log's rule column names the chosen rule for flows the lookup engine did not attribute to it - closed towards UNKNOWN (reason "the log names this rule for flows the lookup did not attribute to it"); (3) still open, pinned as two @Disabled DEFECT tests: contract section 4 / ROU-2 says the log decides attribution when a rule identity column resolves to one rule, the code attributes by the lookup engine alone (USED counts differ from the contract in those rows). ROU-6 raw-view half has no test; ROU-9 proven (no vendor preset in the mapping code). Automated validation only; nothing REAL_ENV_VALIDATED; no item marked DONE.
