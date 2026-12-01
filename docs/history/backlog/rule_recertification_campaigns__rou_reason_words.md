# ROU object reasons in words - done when every reason text the lookup engine can give an object reads as a sentence

status: done · target: RULE_OBJECT_USAGE_CONTRACT section 5, ROU-3

2026-12-01: `objectReasonWords` (ui2/frontend/src/screens/ruleUsageWords.ts) now says 21 more reason phrases in words: the
Check Point gateway object phrase `gateway object address list not marked complete` (PO 2026-11-30, backlog child
`policy_collection_gaps__cp_gateway_incomplete_reason`) and 20 texts of PolicyNormalization (`normalize` and its resolver,
listed in PolicyHygiene.REASONS) that reach the object table as an object reason or as `rule cannot be evaluated: <why>`.
Each sentence says what the engine could not do, whether it is an evidence limit (collection) or a shape the engine does
not read, and that the object is not called not seen. An unlisted phrase keeps the sentence-cased server text. No state,
count or ordering changed; no Java, migration, gate row or device command.
