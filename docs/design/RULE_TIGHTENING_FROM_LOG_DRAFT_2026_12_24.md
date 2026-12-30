# Rule tightening from an uploaded log (design)

**Status: DRAFT -- DO NOT FREEZE.** Written by a contributor session on 2026-12-24 for the Product Owner's review. It authorizes
nothing. Section 6 records the Product Owner's decisions.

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
| Attribution | `RuleTighteningAnalysis` | Only the log's own rule identity (id, uuid, or a name one rule has; surrounding spaces ignored). The lookup engine does not guess. When the action column is mapped, only accept words count and known drop words are left out; `encrypt` and `decrypt` are not accepted |
| Synthesis | `RuleTightening` | Two rules join only when equal in two of three cells. Six join orders, smallest result, fixed tie-break. Not a proven global minimum. Entries are written as below |
| Validation | `RuleTighteningValidator` | Reads the written entries again and looks for a counterexample: outside the original rule, a combination that was not observed, an observed relation that is lost |
| Later rules | `RuleTighteningDownstream` | Which allow rules below would still pass the traffic once the broad rule is removed |

**Entries** (wish of the person running the contributor seat, 2026-12-26). One run of consecutive observed addresses is one entry,
`192.0.2.10-192.0.2.20`; a single address has no suffix, `192.0.2.10`; a run that happens to be a whole subnet is a range too. A
gap is never bridged. Services are `tcp/80-90` and `udp/53`. This holds for `proposedRules`, `singleRule` and the `narrowing`
options; the usage ledger's stored value sets and I14 keep CIDR blocks, and every reader of entries accepts CIDR as well.

## 3. Answers

`NOT_ELIGIBLE`, `NO_TRAFFIC_OBSERVED`, `MANUAL_REVIEW_REQUIRED` (a limit; the result is never widened to fit), `VALIDATION_FAILED`
(rules withheld), `INSUFFICIENT_EVIDENCE` (rules shown, gaps named) and `PROVISIONAL_RECOMMENDATION`. There is no "approved" answer:
no source of authorized traffic exists in the product. These statuses and `proposedRules` speak of narrowing all three cells
together; `narrowing` (below) is given beside them, also with `MANUAL_REVIEW_REQUIRED` for the rule or entry limit and with
`VALIDATION_FAILED`.

### Narrowing only some cells

Decision of the person running the contributor seat, 2026-12-25; **open for the Product Owner's review against decision 3**: a
cell left open on purpose allows combinations that were never seen. Purpose: an internet-facing rule whose source has too many
values can still have its destination or service narrowed. The operator decides; nothing is applied, and such an option cannot be
sent into a cleanup run.

`narrowing` is present when at least one flow of the rule was accepted and the flow limit was not passed, together with
`combinationsBefore`. It holds:

- `cells`, always `SOURCE`, `DESTINATION`, `SERVICE`: `verdict` `NARROW` or `KEEP`; `reason` (the first that applies)
  `ALREADY_NARROW` (observed values are exactly what the rule allows), `TOO_MANY_VALUES` (more entries than the cell limit),
  `DYNAMIC_PORTS` (`SERVICE` only), `STILL_GROWING`, or empty; `observedValues`, `entries`, `growth`, `lateValues`, and on
  `SERVICE` also `dynamicPorts`.
- Dynamic ports: an observed port is dynamic when it is udp 16384 or above (a usual start of RTP media ranges) or tcp 49152 or
  above (start of the IANA dynamic range). Consecutive ones of one protocol are one run. With 3 or more runs, tcp and udp counted
  together, `dynamicPorts` is the number of distinct observed dynamic ports and the cell is kept with `DYNAMIC_PORTS`, unless an
  earlier reason applies; otherwise `dynamicPorts` is 0. Options stay selectable and exportable; the screen warns when the chosen
  one writes such ports. **This is a hint from port numbers, not proof of the application:** a fixed service on three high ports
  is flagged too, and changing ports below the thresholds or seen as one unbroken range are not.
- Growth: with at least 8 observed UTC days and no accepted row without time, a value is late when first seen in the last quarter
  of those days (rounded up). `GROWING` when at least 3 values and more than one in ten are late, else `STABLE`; otherwise
  `UNKNOWN`, which blocks nothing.
- `options`: every non-empty set of the cells that are not `ALREADY_NARROW`; `exact` marks the set of all of them. The observed
  relations are projected on the set and synthesized as in section 2, so the relation between narrowed cells is kept. A cell that
  is not narrowed is `null` in the rules: exactly as in the rule today. An option over a limit, or refused by its own validation
  (inside the original rule, no unobserved combination of the narrowed cells, no observed relation lost), is not available.
  `combinationsAfter` counts a kept cell in full.
- `recommended`: of the available options whose cells are all `NARROW`, the fewest combinations, then fewest rules, then fewest
  cells; empty when there is none.

`resultSha256` does not cover `narrowing`.

Evidence gaps: `INVALID_ROWS`, `ROWS_WITHOUT_RULE_IDENTITY`,
`ROWS_WITH_UNKNOWN_RULE` (an identity no stored rule has, on a flow that is not clearly outside this rule),
`ACTION_VALUES_NOT_RECOGNISED` (an action of this rule's row that is neither an accept nor a drop word, blank included),
`FLOWS_NOT_IPV4_TCP_UDP`, `FLOWS_OUTSIDE_STORED_RULE`,
`OBSERVATION_TOO_SHORT` (default 30 days with traffic), `POLICY_OLDER_THAN_LOG`, `RULE_CHANGE_DATE_UNKNOWN`,
`RULE_CHANGED_DURING_PERIOD`. Palo Alto rules carry no stored change date, so today they always have `RULE_CHANGE_DATE_UNKNOWN`.

### Destinations that never answered

Asked for by the person running the contributor seat, 2026-12-25; open for the Product Owner's review. An internet-facing rule with
source any also carries scans, and without this the destination proposal lists their targets like any other destination.

Two optional keys in the mapping of both routes, not fields of other uploads: `replies`, the header of a column with the packets the
server sent back (Palo Alto packets received), and `leaveOutUnanswered` (`true` or absent; `true` needs `replies`). A value of up to
18 digits is that many packets; anything else, blank included, is unknown.

An endpoint is a destination and a service, judged over all accepted rows of the rule inside the stored rule: answered (some row is
above 0), unknown (none above 0, some value unknown), unanswered (tcp, every row 0), one way (udp, every row 0; udp may never
answer, so it is always kept). **A reset is a packet too, so it counts as an answer:** an answered destination is not proven to be
a working service.

The answer's `replies` counts the endpoints of each kind and lists at most 200 unanswered ones, over the log before anything is left
out. It is not stored. With `leaveOutUnanswered` the flows of unanswered endpoints are removed before synthesis, and everything
after rests on the rest, the observed days and period included; `evidence.leftOutRows` counts them and the gap
`UNANSWERED_LEFT_OUT` is named, so the status is at best `INSUFFICIENT_EVIDENCE` and a cleanup run needs a reason. If nothing
remains the answer is `NO_TRAFFIC_OBSERVED` with `ONLY_UNANSWERED_FLOWS`. The flow limit is checked on all flows.

## 4. Limits

Defaults: 200,000 distinct relations, 500 proposed rules (`maxRules` 1 to 500), 200 entries (ranges) per cell, 30 days. Upload limits
are those of the offline analysis. The rule and entry limits apply to each option of `narrowing` on its own.

Wish of the person running the contributor seat, 2026-12-26: a result of more than 50 rules is computed, validated, shown, exported
and tickable like any other (the default was 50), and no text tells the person to do a large result by hand; it says to choose a
smaller part where one is available, or to analyse a shorter period or fewer rows. The screen shows the number of rules in a
scrolling table. The plan text of a send to approval has at most 500,000 characters (migration
`V481__policy_change_proposal_item_plan_text.sql`; decision of the person running the contributor seat, 2026-12-27): a longer choice
is refused, and fewer rules are ticked. A typed reason stays at 2000 characters.

## 5. Not covered

- IPv6, ICMP and other protocols; user, time, URL category and negated cells (a negated source or destination is covered since
  2026-12-30, see the addendum below); Palo Alto `application-default`; dynamic objects.
- Application and zones are carried over unchanged, so they stay as broad as they were.
- NAT, routing, implicit and default rules, other ordered layers, and the security profile of a later rule.
- A change of a group's members during the log period is not detected, unless a flow then falls outside the stored rule.
- Cisco ASA and FortiGate.

### Addendum 2026-12-30: an excluded (NOT) source or destination

Product Owner, 2026-12-30: yes to exactly the changes of this addendum. Everything else keeps its name, place and behaviour.

- **Eligibility.** A negated source or destination of a Check Point or Palo Alto rule is read as its complement
  (`PolicyNormalization.Resolver.narrowing`), and nothing else is read more: a negated service or application, and an exclusion that
  cannot be resolved (dynamic object, FQDN, unresolved name, group with exclusion, Any), stay `NOT_ELIGIBLE` with their reason.
- **Rows to or from an excluded address** are rows outside the original rule (`FLOWS_OUTSIDE_STORED_RULE`).
  `evidence.excludedAddressRows` counts those of `outsideRuleRows` with an address the rule excludes, and the screen says so. The key
  is present only for such a rule.
- **Proposed rules name addresses directly**, without NOT, and hold no excluded address. Every level is checked against the original
  rule with the exclusion taken out, so a known network that holds an excluded address is not written. A `narrowing` option that would
  keep the negated cell is not offered.
- **IPv6.** The complement holds every IPv6 address. As for an Any cell, IPv6 rows give `FLOWS_NOT_IPV4_TCP_UDP`, combinations count
  IPv4 only, and the limitations say that nothing is said about IPv6.
- **Button.** Also shown for an unknown level when the source or destination is negated. The permissiveness word and its reasons stay
  UNKNOWN.
- **Writing.** The planners and both writers accept such a rule as the anchor; the containment proof reads a negated old cell as
  "outside what it names". `ANCHOR_NEGATED` stays for a negated service (Check Point) and for a new rule that would keep the negated
  cell. The original rule keeps its NOT. No new command.
- **Splunk question.** 1 and 7 days beside 31, 62 and 93; the default stays 93 and the row limit 500,000. An answer that is too large
  names the next shorter period. The screen says that a short period does not show rare traffic.

## 6. Product Owner decisions (2026-12-24)

Source: Ozan (Product Owner), commit `76221b30e` on branch `seat/ozan`. Decision 1 was changed the same day, from "no proposal" to
"shown with a warning". This draft is not a decision record.

| # | Decision | What was built |
|---|---|---|
| 1 | A narrowing suggestion that may also allow combinations never seen in the logs is shown with a clear warning; it is not hidden. The older "Narrowing suggestion" of Rule object usage follows the same rule | I14 is evaluated as before and carries `mayAllowUnobserved`. It is false only when one rule is proven to allow observed combinations alone: all three cells decided, at most one observed with more than one value, and no reused object or unchanged cell holding an unobserved value. Otherwise the warning is shown on Policy Insights and on the `NARROW_RULE` cleanup candidates, and the approved item records `MAY_ALLOW_UNOBSERVED_COMBINATIONS`. The Rule object usage suggestion has the same flag (false only when at most one list holds more than one value); a stored analysis without it warns |
| 2 | The joint source, destination and service relation is not stored for now | Not built. Only the analysis of an uploaded log uses the relation |
| 3 | One rule and several rules are both shown; a single rule that opens extra access cannot be selected | Both are shown. One rule can be chosen only when it opens nothing unobserved; otherwise it is shown with the number of combinations it would open |
| 4 | The screen is Policy Insights | "Narrow this rule from a log" on the detail of a broad rule (I6) |

Notes for the review:

- The stored I14 counts and `DEFINITION_VERSION` are unchanged; no migration.
- The button is shown on the detail of a broad rule (I6) and on the Overview of the ordinary rule detail of a High, Medium or Low rule (Low: Product Owner, 2026-12-28; an unknown level gets no button, except with a negated source or destination since 2026-12-30) that is an enabled allow rule of a completely collected Check Point or Palo Alto security rulebase.
- A chosen result is exported as CSV. While rules can be ticked, the file holds only the ticked rules, with their screen numbers. Sending it into a cleanup run is section 7.

## 7. Sending a choice into a cleanup run (draft)

**Switch:** `ui2.policy-cleanup.uploaded-log-narrowing`, default on, separate from `usage-ledger-validated`. An installation can
turn it off; while off the route answers 409 `UPLOADED_LOG_NARROWING_OFF` without reading the file.

**Route:** `POST /api/v2/policy/policies/{id}/rule-tightening/cleanup-run`, the body of section 2 plus `choice` (`SEVERAL` or
`SINGLE`), `positions` (only for `SEVERAL`), `reason` (10 to 2000 characters, always required) and optionally
`waitDays`. It needs `policy_offline_write` and `policy_proposal_write`. The server computes the result again from the file; the body
also carries `resultSha256` of the answer the operator chose from (broad rule id and hashes, offered rules, single rule), and another
digest is refused with 409 `RESULT_CHANGED`. A broad rule whose objects cannot be resolved is refused with `OBJECTS_NOT_RESOLVED`,
because a later change of them would not be seen. Gaps do
not block; they are shown and the reason is kept. The dialog and the run's selection view say on how many days the log has
traffic, that a cleanup run normally asks for 90 when it is fewer, and that the number is not known when the rows carry no time.

**Stored:** one `policy_offline_analysis` record, mode `RULE_TIGHTENING_CHOICE`, without a migration: the broad rule's id and hashes,
the choice, the chosen rules, covered and left out relations (`PARTIAL_COVERAGE`), the evidence, its gaps and the reason. It is not
listed or read as an offline analysis. The run's first step holds only `narrowingSource: UPLOADED_LOG`, the record id and its SHA-256.
Unlike section 2, the chosen addresses are therefore stored, and masked for AIView.

**Approval of stage 1:** the permission and body of a ledger run, one selection (the broad rule, `NARROW_RULE` or
`KEEP_WITH_REASON`). The stored choice, its digest and the broad rule are checked again; while the switch is off stage 1 is refused,
an approved run continues. One item: insight type `I14` (observed narrower; `I6` would claim a breadth verdict), grade `SUPPORTED`,
or `INDICATED` with evidence gaps, warnings `NOT_PROOF_OF_UNUSED`, the gaps and `PARTIAL_COVERAGE`, decision reason = the readable
plan. The step detail keeps a digest per planned cell, no address. Nothing later needs the stored choice; only the operator's own
reason is read from it, and the view says when it is gone.

**Observation:** every planned rule exactly once, enabled, among the new rules directly above the broad rule (disabled rules
ignored, any order), with the planned cells and everything else as the broad rule. Some found: not observed yet (n of m). An
unplanned new rule there: `DRIFTED`. A planned rule twice: `AMBIGUOUS`. Each new rule is pinned by its hashes.

**Gates:** as for a ledger run, and every new rule must be present, enabled and unchanged; unlike other holds this one cannot be
overridden. An uploaded log is not the usage ledger: while the ledger holds no log of the broad rule the gate says `LOGS_UNKNOWN`,
and only an override with a reason passes it.

**Decision (Product Owner, 2026-12-25, Q31 answer (a), by poll; `seat/ozan` commit `03bf3d6bc`):** an uploaded traffic log may
start a narrowing run, also when it covers less than 90 days, on two conditions: the gaps of the log are shown on the screen, and
the user writes a reason before the run starts. The switch may be on by default. The frozen cleanup design (12.3, Flow 9b)
and its decision record (Q31) carry this as an amendment dated 2026-12-26.
