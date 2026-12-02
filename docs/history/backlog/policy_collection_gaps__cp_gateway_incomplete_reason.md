# Check Point gateway object without a complete address list gets its own UNKNOWN reason - done when the Rule viewer and the masked projection name it

status: done · target: PO 2026-11-30 22:10, D-1 follow-up

2026-11-30: a Check Point gateway or cluster object with no members whose stored address list lacks the mapper's
`gateway-addresses: complete` marker (or carries a conflicting `gateway-addresses` value) now makes the rule UNKNOWN
with the fixed reason "gateway object address list not marked complete" instead of "dynamic or unsupported object type"
(`PolicyNormalization.Resolver.object` and `gatewayBound`; listed in `PolicyHygiene.REASONS` and the masked object-usage
reasons). A gateway object with members, a complete gateway object and an unparseable address keep their former reasons;
no decided match, pass-over or cover changed. The Rule viewer groups the reason as "Gateway object addresses not
complete". Automated validation only (unit tests, vitest); the zone matrix half waits for the FortiGate engine lane. No
migration, device command or gate row.
