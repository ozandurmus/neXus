# ROU ledger L9: Insights I13 and I14 - done when D1 gating tests pass

status: planned · target: ROU_LEDGER_DRAFT

I13 is wired for Palo Alto from the usage ledger (a package without ledger rows or rule keys reports I13 NOT_EVALUABLE). Open: the I14 evaluator, Check Point I13 (needs a ledger key with the layer uid) and real-environment evidence; the item stays planned.

Key divergence (not fixed): RouRuleKeys (coverage, rule detail) and RouLedgerRuleKeys (day intake) differ for a Palo Alto name-fallback key (section.source() vs section.id()), for FortiGate (ref fgt rule id uuid vs ref fgt policy rule id uuid) and for a blank-only CP uid (RouRuleKeys keys it, RouLedgerRuleKeys does not); CP and PAN with uuid agree (pinned in PolicyInsightsUnusedMemberWiringTest).
