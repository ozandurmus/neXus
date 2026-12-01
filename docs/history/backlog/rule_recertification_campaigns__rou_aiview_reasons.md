# ROU: aiview keeps the engine-own-rows reason - done when the ROU-10 reason reaches the aiview answer with its count

status: done · target: RULE_OBJECT_USAGE_CONTRACT ROU-3, ROU-6, ROU-10

2026-12-01: `PolicyPrivacy.objectUsageReason` kept a reason only from a closed set, so the ROU-10 sentence ("the log gives N rows to another
rule while the lookup engine decides this rule") read as the bare word UNKNOWN in the aiview answer, and the per-reason counts of different
causes collapsed into one line. The method now also keeps an exact match of that sentence with N a decimal of 1 to 18 digits, the
unattributable-flows sentence, and the two port-value texts of a service object (fixed vocabulary, no identity, no free text). Near-misses and
any text with a name or an address still read UNKNOWN; the closed set literal, names, observed values, counts, states and the raw-view role
are unchanged. `PolicyPrivacyObjectUsageReasonTest` holds the audit as a table (kept or intentionally collapsed, with a reason) and fails if
the engine sentence ever differs from the privacy pattern. No migration, gate row or device command.
