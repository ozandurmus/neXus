# Product Owner decision: a practical proposal beside the exact one ("Narrow this rule from a log")

## Status

RATIFIED (Product Owner, 2026-12-26, chat: "Evet önersin hızlı olarak bu opsiyonlamayı da devreye al.").

## Why

The exact proposal writes what the log shows and nothing else. On a real broad rule with 94 days of traffic it gave 32 rules. It
wrote rules for a vulnerability scanner that probed the firewall's own addresses, for personal client addresses seen on one day and
for servers whose traffic had stopped, and it listed 29 single addresses of a platform network whose addresses change by
themselves. A replay (rules from the first 62 days, traffic of the last 32) showed 669,621 connections cut with single addresses
and 44,501 with that network written as a network.

## Decision

1. The exact proposal stays as it is, is still computed first and stays the default of every caller that does not ask otherwise.
2. The same upload also gives a PRACTICAL proposal. It is made of named findings; each can be switched off by the operator, and the
   proposal is computed again. Nothing is applied silently: every finding says what it leaves out or opens.
3. The practical proposal may open combinations that were not observed, never anything the broad rule does not allow today. Each
   rule and the whole proposal state how many unobserved combinations they open.
4. Traffic left out is counted and listed by finding. The broad rule stays enabled and logged below the new rules, as in the exact
   proposal. A finding is a hint from the log and stored facts, not proof; the words say "looks like" and "confirm with the owner".

## Findings

A finding is computed over accepted flows of the rule, in this order; a flow left out by one is not looked at by the next.

| Kind | Rests on | Effect |
|---|---|---|
| `FIREWALL_OWN_ADDRESS` | the destination is an address of a firewall interface in the stored inventory | left out |
| `PORT_SWEEP` | one source reached one destination on at least 10 ports and at least half of the ports the rule allows (ports counted over tcp and udp; not applied when the rule allows more than 1,000 ports) | left out |
| `CLIENT_SOURCE` | the source lies in an IPAM network with role Client, and was seen on at most 3 days | left out |
| `RARE_FLOW` | the relation was seen on one day only and at most 10 times, in a log of at least 30 days | left out |
| `STOPPED_SOURCE` | the source was last seen more than 14 days before the end of a log of at least 45 days, and was seen on at least 5 days | left out |
| `CHANGING_ADDRESSES` | at least 5 destination addresses of one IPAM network with the same service, of which at least 2 were first seen after the first third of the period and at least 2 were last seen before its last week | the network is written instead of the addresses |
| `SIMILAR_RULES` | two rules whose union opens at most 25 percent unobserved combinations, or at most 50 of them while no more than half; a written network counts as one address here | merged, the cheapest pair first |

A log without a time for every row gives no finding that rests on days. A network is written only when it lies inside what the broad
rule allows, is IPv4 and is /16 or smaller in size; the smallest matching IPAM network is taken. Missing IPAM or inventory facts give
no finding, never a guess. The thresholds are constants of one class.

## Request and answer

The existing upload route takes two more optional mapping keys: `practical` (`true`) and `practicalOff` (comma-separated finding ids
the operator switched off). Without `practical` the answer is unchanged. With it the answer carries one more key:

```
"practical": {
  "findings": [{"id": "CLIENT_SOURCE", "kind": "CLIENT_SOURCE", "applied": true, "effect": "LEFT_OUT|NETWORK|MERGED",
                "values": ["192.0.2.10"], "valuesTotal": 1, "network": "198.51.100.0/24", "networkName": "text from IPAM or null",
                "networkAddresses": 256, "distinctFlows": 1, "flowCount": 12, "daysSeen": 1, "firstSeen": "", "lastSeen": ""}],
  "rules": [{"position": 1, "source": [], "destination": [], "service": [], "distinctFlows": 0, "flowCount": 0, "daysSeen": 0,
             "firstSeen": "", "lastSeen": "", "unobservedCombinations": "0"}],
  "rulesExact": 32, "rulesPractical": 13,
  "coveredFlows": 0, "coveredCount": 0, "leftOutFlows": 0, "leftOutCount": 0, "unobservedCombinations": "0",
  "replay": {"learnedDays": 62, "replayedDays": 32, "replayedCount": 0, "exactCut": 0, "practicalCut": 0},
  "reasons": []
}
```

An id is the kind, or `CHANGING_ADDRESSES:<network>` for each network. `values` holds at most 50. A finding that was switched off is
still listed with `applied: false`. `network*` keys exist only for the effect `NETWORK`. `replay` is null for a log shorter than 45
days or without times: the two proposals are computed from the first two thirds of the days and the rest is replayed against them,
without the flows the findings left out. `rules` is empty with a closed word in `reasons` when a limit is passed. The exact
`proposedRules` additionally carry `daysSeen`.

## Not decided here

Sending a practical proposal into a cleanup run: that contract states that both choices are exact, so it needs its own change. Until
then the practical rules are exported as CSV.

## Amendment 2026-12-27: two further levels

RATIFIED (Product Owner, 2026-12-27: "Evet, başla" to the first part of the policy editing engine, and narrowing "in several levels";
`PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE.md` section 2). The exact and the practical proposal keep their name, content
and numbers, and the one shown first stays the same. On the screen the four stand from strict to wide: `Exact`,
`Exact without noise`, `Practical`, `Fewest rules`.

| Level | Id | Content |
|---|---|---|
| Exact without noise | `EXACT_CLEAN` | the exact synthesis of the relations left after the findings that leave traffic out, with the operator's switches; no network, no merging, no unobserved combination |
| Fewest rules | `FEWEST` | the practical rules, widened by (a) and merged further by (b); the widest of the four |

`Fewest rules`, on the relations the practical proposal keeps:

- (a) Where at least 3 addresses of one known IPAM network were observed with the same service and the same opposite address, the
  rules that hold those relations write the network instead of the addresses, on the source and on the destination side. The network
  is never larger than /24 and lies wholly inside what the broad rule allows. A network the practical proposal already writes for
  changing addresses stays written.
- (b) Then the merging of `SIMILAR_RULES` with wider bounds: at most 75 percent unobserved combinations, or at most 500 while no more
  than three quarters.

(a) starts from the practical rules (before their rule and entry limits), so every step only widens a rule and `Fewest rules` allows
everything `Practical` allows. A finding switched off stays off in every level: a switched-off network is not written by (a) either,
and with `SIMILAR_RULES` off nothing is merged.

Each level is checked from its written rules, not from the synthesis: nothing outside the broad rule and no kept relation lost, and
for `Exact without noise` no unobserved combination. A failed check, a passed limit or a passed work budget gives that level no rules
and a closed word; the others are still shown.

The `practical` part of the answer carries one more key:

```
"levels": [{"id": "EXACT_CLEAN|FEWEST", "rules": [], "ruleCount": 0, "unobservedCombinations": "0", "coveredFlows": 0,
            "coveredCount": 0, "leftOutFlows": 0, "leftOutCount": 0,
            "replay": {"learnedDays": 62, "replayedDays": 32, "replayedCount": 0, "cut": 0}, "reasons": []}]
```

A rule has the shape of `practical.rules`. The levels are exported as CSV; only the exact proposal can be sent into a cleanup run.
