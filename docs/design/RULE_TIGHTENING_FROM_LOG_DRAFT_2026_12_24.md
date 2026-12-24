# Rule tightening from an uploaded log (design)

**Status: DRAFT -- DO NOT FREEZE.** Written by a contributor session on 2026-12-24 for the Product Owner's review. It authorizes
nothing. Section 6 lists the questions that need a decision.

## 1. Problem

The product already proposes narrower cells for a broad rule: I14 (`PolicyInsightsObservedNarrower`) and the `NARROW_RULE` cleanup
flow. Their evidence, the usage ledger, keeps the observed values of source, destination and service **separately**
(`rou_ledger_value_set`, one row per cell). A rule written from three separate lists allows every combination of them. Example: 4
observed relations between 4 sources, 3 destinations and 3 services become one rule with 36 combinations, 32 of them never seen. The
one-rule offline analysis (`narrowing`) has the same property.

The relation is still complete while an uploaded log is read. This design uses it there.

## 2. What it does

`POST /api/v2/policy/policies/{id}/rule-tightening` takes the multipart body of the offline analysis (`mapping`, then `file`), with
`ruleId` and optionally `maxRules` in the mapping. It answers once; nothing is stored, no migration, no device contact.

| Step | Class | Rule |
|---|---|---|
| Eligibility | `RuleTighteningAnalysis` | Check Point or Palo Alto, rule-complete snapshot, enabled allow rule, every cell resolved. Anything else is `NOT_ELIGIBLE` with a reason |
| Attribution | `RuleTighteningAnalysis` | Only the log's own rule identity (id, uuid, or a name one rule has). The lookup engine does not guess |
| Synthesis | `RuleTightening` | Two rules join only when equal in two of three cells. Six join orders, smallest result, fixed tie-break. Not a proven global minimum |
| Validation | `RuleTighteningValidator` | Reads the written entries again and looks for a counterexample: outside the original rule, a combination that was not observed, an observed relation that is lost |
| Later rules | `RuleTighteningDownstream` | Which allow rules below would still pass the traffic once the broad rule is removed |

## 3. Answers

`NOT_ELIGIBLE`, `NO_TRAFFIC_OBSERVED`, `MANUAL_REVIEW_REQUIRED` (a limit; the result is never widened to fit), `VALIDATION_FAILED`
(rules withheld), `INSUFFICIENT_EVIDENCE` (rules shown, gaps named) and `PROVISIONAL_RECOMMENDATION`. There is no "approved" answer:
no source of authorized traffic exists in the product.

Evidence gaps: `INVALID_ROWS`, `ROWS_WITHOUT_RULE_IDENTITY`, `FLOWS_NOT_IPV4_TCP_UDP`, `FLOWS_OUTSIDE_STORED_RULE`,
`OBSERVATION_TOO_SHORT` (default 30 days with traffic), `POLICY_OLDER_THAN_LOG`, `RULE_CHANGE_DATE_UNKNOWN`,
`RULE_CHANGED_DURING_PERIOD`. Palo Alto rules carry no stored change date, so today they always have `RULE_CHANGE_DATE_UNKNOWN`.

## 4. Limits

Defaults: 200,000 distinct relations, 50 proposed rules (`maxRules` 1 to 500), 200 entries per cell, 30 days. Upload limits are those
of the offline analysis.

## 5. Not covered

- IPv6, ICMP and other protocols; user, time, URL category and negated cells; Palo Alto `application-default`; dynamic objects.
- Application and zones are carried over unchanged, so they stay as broad as they were.
- NAT, routing, implicit and default rules, other ordered layers, and the security profile of a later rule.
- A change of a group's members during the log period is not detected, unless a flow then falls outside the stored rule.
- Cisco ASA and FortiGate.

## 6. Questions for the Product Owner

1. Should I14 and `NARROW_RULE` keep proposing from separate cell lists, or show the combination count and prefer this result?
2. Should the ledger store observed relations (sealed, capped)? This needs a migration and an amendment of the frozen ledger contract.
3. May a tightening result become a `NARROW_RULE` run with several narrower rules? The flow writes one today.
4. Where does the screen belong: Rule object usage (one-rule mode) is the natural place.
