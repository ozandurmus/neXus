# Policy Insights -- independent review brief for Fable (2026-12-09)

- **Status**: `DRAFT` (consultation brief; authorizes nothing)
- **Requested by**: Product Owner, 2026-12-09 ("where are we, what did the earlier plan ask for, what can be improved,
  what can and should a feature like this do -- analyse it with Fable, then prepare the design document and decide")
- **Output**: `docs/design/POLICY_INSIGHTS_REVIEW_FABLE_2026_12_09.md` (written unaltered by
  `scripts/consult_fable_design.py`)

## What to read (repository at origin/main)

- `AGENTS.md` (constitution: evidence, UNKNOWN/fail-closed, identity, privacy, masking, network action taxonomy).
- Policy Insights documents in `docs/design/`: `POLICY_INSIGHTS_BRIEF_2026_11_24.md`,
  `POLICY_INSIGHTS_DESIGN_2026_11_24.md`, `PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md`,
  `POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md`, `POLICY_INSIGHTS_P1_NOTES.md`,
  `POLICY_INSIGHTS_REAL_ENV_REVIEW_CHECKLIST_2026_11_26.md`, and any other document they cite (status lines matter:
  a `DRAFT` authorizes no implementation of what it leaves open).
- Project state: `project/QUEUE.md` (policy_insights* items), `CURRENT_STATE.md`.
- The implementation on main: search `ui2/` for Policy Insights (service, policy module, frontend, CLI, migrations
  `V*.sql`) and its tests. Also the neighbouring features it should work with: rule usage / ROU ledger, zone matrix,
  rule recertification, policy collection, compliance, reports.
- `git log --oneline -300 origin/main` filtered for Policy Insights to see what actually shipped and when.

## Questions to answer

1. **Where we are.** What Policy Insights does today on main, screen by screen and by API/CLI: which insights exist,
   from which evidence (policy collection, hit counters, uploaded logs, counter samples), at which evidence grade, and
   which are complete, partial, behind a draft contract, or never started. Note what shipped but is not reachable by
   an operator.
2. **What the earlier plan asked for.** Map every requirement and PO decision in the 2026-11-24 brief/design/decision
   record (and later amendments) to its state: DONE / PARTIAL / NOT STARTED / DROPPED / CONTRADICTED. List deviations
   between the plan and what was built, and contradictions between documents.
3. **What can be improved.** Concrete weaknesses: correctness and evidence semantics (UNKNOWN shown as OK or zero,
   one-sided evidence, stale data shown as current), usability for a firewall operations team in a bank, performance
   at real volume (tens of thousands of rules, millions of log rows), consistency with zone matrix / recertification /
   ROU, test and real-environment validation gaps.
4. **What a feature like this can and should do.** From the point of view of a bank's firewall policy owners and
   auditors on Check Point and Palo Alto (other vendors as the repository models them): the capabilities a mature
   policy-analysis feature offers (unused / shadowed / redundant / overly permissive rules, object hygiene, risk
   scoring, cleanup and reorder proposals, change impact, recertification input, trends), which of them fit this
   product's principles (SEE -> VERIFY -> TRACE -> RECOVER -> OPERATE, read-only evidence, no automatic device writes)
   and which do not. Separate "should do next" from "could do later" from "should not do".
5. **Recommended direction.** A prioritised roadmap in small, independently shippable steps (each one an
   operator-visible result), and the list of **decisions the Product Owner must make**, each with options, pros and
   cons, and your recommendation first. Mark any step that needs the network-device command gate, a new or frozen
   contract, or real-environment validation.

## Rules for the answer

- English. Evidence over assumption: cite file paths (and line numbers or commit ids where useful) for every claim
  about the current state; say `UNKNOWN` where the repository does not show it.
- Masked names only. Never reproduce real hostnames, IPs, serials, usernames or bank identifiers; use the pseudonym
  style already in the repository (`FW-TANGO-04`, `192.0.2.x`) if an example is needed.
- Do not propose device write operations or new device commands as settled; if a capability needs one, say it needs
  the command gate and a PO decision.
- Structure: 1 Executive summary (10 lines max), 2 Current state, 3 Plan vs built, 4 Improvements, 5 What the feature
  should do, 6 Roadmap, 7 Decisions for the PO, 8 Risks and open UNKNOWNs.
