# Brief for Fable -- the Rule decisions screen, from the operator's work backwards

## Status

DRAFT. A question to an external reviewer; it authorizes nothing.

## The question

The Product Owner looked at the live Rule decisions screen (Policy > Insights) and said (translated): "The rule decision
screens do not need to be designed like this. Analyse it with Fable and look at the thinking behind it. Show me the
difference."

Tell us how the screen should think, then how it should look. Start from the operator's work, not from our list of codes. You
may drop, merge or rename anything on the screen. You may say that the present structure is wrong.

## Look at

- Pictures of the live screen, masked (not committed): `docs/design/tmp_decisions_disable.jpg`, `docs/design/tmp_decisions_narrow.jpg`
- Code: `ui2/frontend/src/product-modules/policy/PolicyRuleDecisions.tsx`, the cards in `PolicyInsightsTab.tsx`
- The method, decided and not in question: `docs/design/PO_DECISION_RECORD_2026_12_26_RULE_DECISIONS.md`
- Where the work can go next: rule change jobs `docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (disable, enable, delete; a
  list of rules, one approval, 7 days until delete), narrowing from a traffic log (`RuleTighteningAnalysis`)

## Facts of one real policy (1,008 enabled accept rules)

Disable 146, narrow 107, change the service 27, turn on logging 1, wait 150 (142 changed in the last 60 days, 8 behind a rule
that changes first), keep 458, cannot tell 119 (109 of them because the source is a user group; the Product Owner decided today
that these get a decision too, with a remark). Protected site: not chosen yet, so rules of a second data center can still be
listed under Disable. The same page shows eleven more cards with other numbers for similar words: 92 unused, 1,605 disabled,
220 shadowed, 13 broad, 9 broad.

## What the operator really does with it (seen this week)

The Product Owner cleaned this policy with a spreadsheet and a report made by hand, and liked how those worked:

- The report opens with ONE sentence that says the result ("of 236 wide permissions, 87 can be closed or narrowed in one
  maintenance night"), then what happens if it is done and if it is not.
- Then a PLAN in numbered steps in the order of work (reopen 7, disable 25, narrow 62, turn on logging for 1, install and check,
  clean up after 30 days). Each step has its list and a button that copies the rule numbers and UIDs.
- A few risks to look at first, before the list.
- One line per rule that opens in place: old and new source, destination and service side by side, the traffic evidence, who
  owns the addresses, the alternatives.
- In the spreadsheet each rule has a decision column in his own words ("source becomes X", "delete", "to be reviewed by ...", empty
  = not looked at yet), old and new cells next to each other, a marker for rules nobody may touch, and the change ticket number goes into
  the rule comment. New rules are written above the old one; the old one is only marked and closed later.
- He reads UIDs, not numbers, because numbers move.

## Limits

- Read-only: the screen proposes; changes happen in a rule change job or on the manager. No automatic action.
- Every claim carries its evidence and its age. Unknown is never shown as fine. No risk score.
- Do not assume data we do not store. The API gives per rule: number, id, name, section, source, destination, service, reasons,
  cautions, related rules, open space, hits, last hit, logged. Name separately anything new the server would have to give, and mark
  what the first version can do without.
- Up to about 1,500 decided rules per policy, about 110 policies, two vendors. Desktop, 1,300 px and wider, light and dark.
- UI words are English in the product; keep them short and plain.

## Please answer in this order, at most about 1,800 words

1. The thinking: what the present screen assumes about its reader, what is wrong with that, and the one idea that should replace it.
2. The difference: a table, "today" against "proposed", at most ten rows, each with the reason.
3. The screen: a text wireframe with the numbers above, top to bottom, including one opened rule of each kind (disable, narrow, wait) and
   the state after the operator picked rules.
4. What disappears from the page, and where its content goes, the other eleven cards included.
5. First version (what today's API can carry) and what comes later, in order of value.
6. The strongest argument against your own proposal, and what you would measure to know that it is wrong.
