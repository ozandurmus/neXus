# Policy Insights -- next phase design (P3)

- **Status**: `FROZEN` (PO APPROVED 2026-12-09 in chat, "Evet, dondur", after answering D1-D10 in section 6; orchestrator-recorded)
- **Date**: 2026-12-09
- **Backlog**: `policy_insights_p2` (close-out), `policy_insights_p3_counter_samples_contract_review`,
  `policy_insights_onetime_hours_range_schedule`; new children are added only after the freeze.
- **Inputs**: independent review `POLICY_INSIGHTS_REVIEW_FABLE_2026_12_09.md` (Fable, unaltered; brief
  `POLICY_INSIGHTS_REVIEW_BRIEF_2026_12_09.md`); `POLICY_INSIGHTS_DESIGN_2026_11_24.md` (FROZEN);
  `PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md`; `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md`
  (DRAFT -- DO NOT FREEZE); `RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md` (FROZEN).
- **Delivery**: one dedicated lane, hand-fed by the orchestrator one step at a time (PO 2026-12-09).

## 1. Where we are (summary of the review, orchestrator-verified points marked *)

1. Fourteen insight types (I1-I14) exist for Check Point and Palo Alto, with action queues, ledgered proposals with
   approval, the `POL-01` report, passive observation of approved proposals and CLI parity.
2. Nothing is `REAL_ENV_VALIDATED`; every grade rests on synthetic fixtures. The real-environment checklist is `DRAFT`
   and stale (it says I5 and proposals are not on main; both are).
3. *I10 (zero/old hits) can never exceed `INDICATED`: `PolicyQueryService` passes `Map.of()` as the counter window.
   *The counter-samples contract is still `DRAFT -- DO NOT FREEZE`.
4. Log evidence arrived through the usage ledger (I13/I14), not through the stored tuples of design §5.4/§6.4; the two
   FROZEN documents disagree and the older one carries no supersession note (review C1).
5. *The recertification bridge has no implementation in `src/main`; badges never render.
6. The "unused" threshold has three values (180 days in Insights, 90 days installation default from V364, 90 covered
   days for I13) -- the same package can show two unused counts (review C2).
7. Project state does not mention Part R, I13/I14 or `POL-01` (review C6).
8. Operator gaps: no fleet view, no trend, no ranking of broad rules, no "introduced by change X", no ASA/FortiGate.

## 2. Goal of this phase

Turn Policy Insights from "computed for one selected package" into a feature a bank's policy owners can trust and
steer by: **proven on real data first, then a fleet view with trend, then a measured zero-hit window, then ranking
and change attribution.** No device writes (Part W stays behind W-G1..W-G10); no new device command.

## 3. Principles (unchanged law, restated as constraints for every step)

- Grades and counts, never percentages or probabilities; `UNKNOWN` / `NOT_EVALUABLE` never shown as clean or zero.
- Evidence identity is the rule key, never a display name; a name-fallback key is reported as such.
- Masked projection only on every screen, CSV, report and CLI output (aiview verification).
- Insights stay read-only; proposals stay human-readable change lists (Q7), approved by a person.

## 4. Steps (each ships alone with an operator-visible result)

| # | Step | Operator result | Needs before start |
|---|---|---|---|
| S1 | State and document repair: record Part R, I13/I14, `POL-01` in project state; supersession note on design §5.4/§6.4/P4/P5 (if D1=A); refresh the real-env checklist; CLI help vs service limits (review C5); notes for I3 (D7) | Documents and screens agree | D1, D7 |
| S2 | Real-environment run on one Check Point package and one Palo Alto device group, aiview persona, counts only (MATCH / MISMATCH / budget-hit share), including one proposal and `POL-01` | Trust baseline | D4; PO present |
| S3 | One unused threshold across Hygiene, Insights, reports and CLI | One number per package | D3 |
| S4 | Store insight counts per package per complete collection (counts and closed words only) -- new storage contract + migration | Basis for fleet view and trend | D6; contract freeze |
| S5 | Fleet Insights overview: queue counts per package, sorted, deep link into the package tab | "Where do I start" page | S4 |
| S6 | Trend per package over collections | "Are we improving" | S4 |
| S7 | Counter samples, Check Point lane first (answer the 12 open questions, freeze, sampling switched on by the PO) | I10 can reach `SUPPORTED` | D2; official vendor documentation research for Check Point cluster aggregation; no new device command |
| S8 | Broad-rule risk ranking: closed, PO-approved points table joined with zone matrix verdict and a closed service table, shown as reasons | Ranked broad-rule queue | D5; zone matrix contract check |
| S9 | "Introduced by change X" on new findings from the change feed | Traceability | none beyond tests + masking sweep |
| S10 | Object options in proposals (`REMOVE_OBJECT`, `CONSOLIDATE_OBJECT`) | Object cleanup in `POL-01` | Part R amendment |
| S11 | Recertification bridge wired | Badges, campaign link | recertification contract freeze |
| Later | Narrowing from I14 with staged catch-all (D8); replay equivalence (D9); ASA/FortiGate (after `asa_fortigate_policy_model` real-env); what-if check for a planned rule | -- | separate decisions |

S4 storage contract (pointer only, no decision changed): `POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md`
(FROZEN -- PO APPROVED 2026-12-17, answers Q1-Q14 in its section 14; built with migration V411). The earlier draft
`POLICY_INSIGHTS_COUNT_HISTORY_STORAGE_CONTRACT_DRAFT_2026_12_10.md` is SUPERSEDED by it.

Out of scope ("should not do"): probability of "unused", weighted risk percentages, generated vendor command scripts
outside Part W, automatic approval or cleanup, counter resets, reordering for throughput.

## 5. Performance guard (applies to S4-S6, S8)

The hygiene cache holds 4 packages with 2 compute slots and a stacked proposal on a 10,000-rule layer costs 45-49 s
CPU. The fleet view must read stored counts (S4), never recompute packages on request. Real rule counts are
`UNKNOWN` until S2 measures them; S2 records rule count, layer shape and budget-hit share per measured package.

## 6. Decisions for the PO (answers recorded here before freeze)

| # | Question | Recommendation (Fable + orchestrator) | Answer |
|---|---|---|---|
| D1 | 2026-11-24 design §5.4/§6.4/P4/P5 vs the usage ledger | A: mark them superseded by the ledger amendment; rest stays frozen | PO 2026-12-09: A (accepted) |
| D2 | Counter samples | A: answer the 12 questions, freeze, Check Point first, sampling switched on by the PO | PO 2026-12-09: A (accepted) |
| D3 | Unused threshold | A: V364 installation setting is the single default, set to 180 days; view pills override per view | PO 2026-12-09: A, 180 days (accepted) |
| D4 | Real-environment run | A: now, before S4 | PO 2026-12-09: A, now (accepted) |
| D5 | Broad-rule ranking model | A: closed PO-approved points table, shown as reasons, never a percentage | PO 2026-12-09: A (accepted; S8 in scope) |
| D6 | Store insight counts per collection | A: yes, counts and closed words only, retention as rule history | PO 2026-12-09: A (accepted; S4-S6 and S9 in scope) |
| D7 | I3 counted in "decided" | A: keep code behaviour, correct the notes | PO 2026-12-09: A (accepted) |
| D8 | Narrowing in proposals before ledger validation | A: no, wait for ledger L10 real-env | PO 2026-12-09: A, wait (accepted) |
| D9 | Replay equivalence | A: defer until ledger L1 sizing | PO 2026-12-09: A, defer (accepted) |
| D10 | First Part W vendor (Q-R4) | A: leave open | PO 2026-12-09: A, open (accepted) |

## 7. Freeze checklist

1. D1-D10 answered in section 6 -- done 2026-12-09.
2. Step order in section 4 confirmed -- done 2026-12-09 (S2 real-environment run first, per D4).
3. Status line set to `FROZEN` -- done 2026-12-09. New backlog children are added through
   `tools/delivery/project_queue.py` by the lane that starts each step.

## 8. PO amendment 2026-12-09 -- merge proposal shape (step S12)

PO APPROVED 2026-12-09 in chat (rule consolidation: "two rules whose source and destination match and whose ports
differ become one rule; write a new rule, disable the two, carry name, comment and description with a single space
between the values so the audit trail is not lost"; then "Evet, ikisini de yap"). This amendment supersedes, for
proposals, the sentence in `POLICY_INSIGHTS_DESIGN_2026_11_24.md` section 6 "The merged rule keeps the first rule's
identity; names and comments are listed, not concatenated silently". Eligibility (I5) is unchanged.

1. **Eligibility.** Only an I5 candidate: same effect signature (action, logging, inspection/profile settings, install
   targets, schedule), equal cells except one, adjacent or movable to adjacent by a proven I7 move. Any other
   setting that is not identical, or not collected, makes the pair `NOT_EVALUABLE` for merge -- never merged on a
   guess.
2. **Proposal steps (in this order).** (a) Add one new rule at the position of the top-most member; its differing
   cell is the union of the members' cells, every other cell and setting equals the members'. (b) Disable -- never
   delete -- every member rule. Rollback: re-enable the members and disable the new rule.
3. **Carried text.** The new rule's name, comment and description are each the members' values of that field
   concatenated in rule order, separated by a single space; empty values are skipped. The description additionally
   lists the members' rule identifiers verbatim (opaque, no normalization) so their usage history on the disabled
   rules stays traceable.
4. **Vendor limits.** Field length and character limits per vendor are `UNKNOWN` until official vendor documentation
   research establishes them. The preview shows the full concatenated value and flags "vendor limit not established";
   it never truncates silently.
5. **Hit counters.** The new rule starts without usage history; the preview says so and points to the disabled
   members' identifiers.
6. **Read-only now (Part R).** The proposal preview, the `POL-01` change list, the screen and the CLI show these
   steps for a person to apply. Execution through the vendor API is Part W: recorded here as the PO's target behaviour,
   and prohibited until the W-G1..W-G10 gates, the network-device command gate and a PO decision.

## 9. PO amendment 2026-12-09 (afternoon) -- rule labels, counters as the manager reports them, one screen

PO APPROVED 2026-12-09 in chat after reviewing the live Insights and Hygiene screens. Supersedes the conflicting parts
of sections 3 and 4 and of `POLICY_INSIGHTS_DESIGN_2026_11_24.md` for presentation:

1. **Rule label (all vendors, every screen, CSV, report, CLI).** A rule is shown by its rule number, followed by its
   name when the name is not empty, otherwise its comment when not empty, otherwise the number alone. The text
   "Unnamed rule" is never shown.
2. **Hit counters are shown as the management server reports them.** The product reads the counters from the
   manager (Check Point SmartConsole/management API, Panorama); it keeps no traffic log of its own. The value is shown
   with its source and collection time, and a rule with zero hits and no last-hit date as reported is "unused" under
   the installation threshold. The wording "counter window unknown", "not proven", "INDICATED" and similar hedges are
   removed from the unused presentation. A rule whose counter was not returned by the manager is shown as "no counter
   returned" (a collection fact, not a guess). The counter-samples work (D2) continues only as history for the trend.
3. **One screen.** Hygiene is merged into Policy > Insights: one screen, one set of counts, one definition per finding
   type; every count on the screen is the count of the list it opens. The separate Hygiene tab is removed after the
   merge ships.
4. **Rule count completeness first.** The PO reports a rule-count difference against the bank's policy-management
   tool. Before the real-environment run (S2), an investigation establishes which rulebases are collected per vendor
   (Check Point access layers, inline layers, NAT; Palo Alto pre/post/default/shared security and NAT), how they are
   counted on screen, and closes any collection gap. Screens count access/security rules and NAT rules separately.

### 9.2 Implementation record for items 2 and 3 (lane U2, 2026-12-10; no decision changed)

- **One engine per finding, per vendor.** Check Point and Palo Alto are judged by the Insights engine (`PolicyInsights`, which reads
  the `PolicyHygiene` verdicts); its counts are the only counts of shadowed (redundant + conflict + partly shadowed), broad and
  not-evaluated findings. Cisco ASA and FortiGate, which the Insights engine does not cover, keep the stored-policy findings table
  (the old Hygiene body), shown inside Insights under the "not covered" notice. The fleet summary is the opening view of Insights
  while no container is open; for a Check Point or Palo Alto container its shadowed, conflicting, broad and UNKNOWN cells say
  "In Insights" (a link to the package) instead of a second number. `?tab=hygiene` (and `/m/policy/rules?tab=hygiene`) redirect to
  `tab=insights`; a rule's "Open in Insights" link opens the queue of its finding class.
- **Cards equal rows.** A queue card's count is the number of rows its default view lists (default sub-filter = the whole actionable
  set: Expired or expiring, Disabled, Shadowed, Unused, Broad, Reorder & merge). The Objects card (I11, I12) and the Not evaluated
  card (every grade NOT_EVALUABLE row) complete the partition, so "All insights" is the sum of the cards.
- **Counters as the manager reports them.** `PolicyHygiene.unused`: the manager's last-hit date older than the threshold at
  collection time, or zero hits and no last-hit date, is `unused`; no rule-age bound, no reset assumption. A counter not returned, a
  target that did not answer, an unreadable date, or hits without any last-hit date stay UNKNOWN. I10 is SUPPORTED, needs nothing,
  and carries `thresholdDays`; the window fields and the "counter window unknown" / "INDICATED" / "does not prove" wording are gone
  from the unused presentation ("No counter returned" is said plainly for a rule without a counter).
- No device command or API call is added; counts only, no raw evidence stored.
