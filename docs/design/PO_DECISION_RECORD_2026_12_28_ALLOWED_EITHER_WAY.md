# PO Decision Record — 2026-12-28 — Allowed when every possible rule allows; a work limit by policy size

## Status

**RATIFIED -- PO APPROVED 2026-12-28** (chat, the answer below). It changes how the path analysis and the Policy lookup
say "allowed" for this one condition, and their work limit. It approves no device command and changes no collection.

## Question and answer

Proposed to the Product Owner (translated): (1) when the undecided rules all allow and the rule below that surely
matches allows too, the result is "allowed" in every case, so we say so; when one of the undecided rules blocks, it stays
"unknown"; (2) the work limit grows with the size of the policy. He was told that (1) changes how Overwatch says
"allowed".

Answer (verbatim): "Evet, başlat" ("Yes, start").

## Measured, 2026-12-28 (counts only)

213 compared paths had no verdict. 101 of them stopped at one Check Point virtual system with a large policy: 61 with
`ORDERED_LAYER_UNKNOWN` (a few rules near the top cannot be decided; in every trace looked at they all accept) and 40
with `ANALYSIS_BUDGET`.

## The verdict

A Check Point layer (ordered or inline) or a Palo Alto rule list is **ALLOWED** with the lookup reason `every rule that
could match allows` (path reason `EVERY_POSSIBLE_RULE_ALLOWS`) when:

1. at least one earlier rule is undecided, and **every** undecided earlier rule has an allowing action; and
2. the first certain match allows, or there is no certain match and the layer's read end accepts.

An inline layer counts as the certain match only by its own verdict, and its undecided rules and those of its parent
list must all allow. Each ordered layer is judged on its own; the packet is allowed only when every layer allows, and a
later layer that denies still denies.

It stays **UNKNOWN**, as before, when any undecided rule has another action (drop, reject, an inline layer ("Apply
Layer"), an ask or authentication action, an unknown word), when there is no certain match and no read layer end, when
the certain match denies (that is then no allow), and for Palo Alto when no rule surely matches (the default rules are
not read as a certain end here).

It is a verdict, not a proof of which rule decided: the deciding rule is empty and the undecided rules are listed. No
hit, usage or traffic count is taken from it. Caveats that rest on the surely matching rule stay
(`APP_ID_ASSUMED`; `PAN_LOCAL_RULES_NOT_COLLECTED` when it is a Panorama post-rule: local rules are not in the policy,
today as before).

## Who reads this way

The caller chooses (`PolicyLookup.Reading`). The path analysis (path screen, access path reports and comparison) and the
Policy lookup read `EVERY_POSSIBLE_RULE`. The offline log analysis, the cutover assessment (also where its target comes
from a computed path) read `FIRST_MATCH`, with unchanged results. ASA and FortiGate answer as before either way; NAT
evaluation is unchanged.

## The work limit

Only for the two readers above. The limit of one share is

`32 x rules + 8 x object references in source, destination and service + 16 x object members and values`,

never below 250,000 (the former limit) and never above **8,000,000**. Preparing the policy and each question have a
share of their own; before, they drew on one pool of 250,000, so a large policy could leave nothing for the question.
ASA keeps its own list limit. The offline analysis and the cutover assessment keep one pool of 250,000.

Why 8,000,000: one step keeps at most one list reference, so it also bounds what a prepared policy holds (tens of MB,
and the path analysis keeps at most 16 prepared views), and it is the order of the three ASA lists one question may
already read (2,000,000 each). A policy that needs more still answers `analysis budget` / `ANALYSIS_BUDGET`. The bounds
of 128 parts, 128 undecided rules and depth 32 are unchanged.

Work removed before the number was raised (same verdicts, only for these two readers):

- a cell naming several objects was merged into one range list for every rule; it is now read part by part and merged
  only for a question over an address range;
- a cell naming one object was copied although the object was already merged;
- an object that cannot be resolved was resolved again for every rule naming it;
- a question about one address walked every rule's ranges to cut the address, which cannot be cut;
- coverage walked a range list from its start; it is now searched.

## Measured work (synthetic Check Point policy; steps, not seconds)

One layer, each rule naming two of 100 groups of 500 hosts and one host; one undecided rule first, `any` last.

| Rules | Preparing | One question | Limit of each share | Former reading (one pool of 250,000) |
|---|---|---|---|---|
| 1,000 | 319,985 | 6,988 | 1,672,080 | analysis budget |
| 5,000 | 399,985 | 34,988 | 1,960,080 | analysis budget |
| 17,000 | 639,985 | 118,988 | 2,824,080 | analysis budget |

Whether the real 40 paths of 2026-12-28 now answer is not proven by this: measure them after the deploy.
