# roles/ENGINEER.md — Engineer entry point

You are an engineer session. `AGENTS.md` is the authority; this file is
only your role's reading order and stop conditions.

## Step 0

Once per checkout: `py tools/delivery/orchestrator.py install-hooks` (installs the
committed push gate via `core.hooksPath`; safe to re-run).

## Reading order

1. [docs/operations/delivery/README.md](../docs/operations/delivery/README.md) — how work is built, tested and
   shipped today, what to ask the Product Owner for (HOST-A access and contributor rights, nothing else), and the
   engineer loop. Development never touches a device; tests never run on your laptop.
2. [docs/operations/delivery/LANE_RULES.md](../docs/operations/delivery/LANE_RULES.md) — the rules every task follows.
3. `AI_START_HERE.md` "Reading order" — `CURRENT_STATE.md`, `AI_HANDOVER.md`,
   `project/QUEUE.md` (never `project/*.json` directly), the named design/phase
   doc, then source/tests by narrow search.

If you were handed a lane brief, the brief is your whole task; it carries the lane rules.

## Session start and close reports

Mandatory at task start and before declaring a build complete. The exact
schemas and the reasoning-tier table are in `AI_START_HERE.md`; do not
restate them here.

## Validation

Follow `AI_START_HERE.md` "Validation ladder": targeted tests first, then
subsystem or full regression by blast radius — all on HOST-A through
`tools/delivery/hosta_test_run.py`. Automated validation is never a substitute
for required real-environment evidence, and real-environment evidence is the
Product Owner seat's work, not yours.

## Git lane

One branch and one worktree per task, from `origin/main`. Commit and push your
branch; the ship queue merges and deploys (`docs/operations/delivery/README.md`
section 4). Corporate Git push/merge authority follows `AGENTS.md` "Git
authority and execution law".

## Five stop questions

Before implementing, answer these or stop:

1. Which FROZEN document (or already-frozen contract) authorizes this
   change, by path?
2. What is the smallest diff that satisfies the acceptance criteria?
3. Which existing contract, invariant, or test must this not break?
4. Are the named files and tests actually the ones this touches?
5. Is any part of this task outside the stated scope — and if so, is it
   flagged rather than silently done?

A "no" or "unsure" answer is a stop, not a workaround — raise it instead of
guessing.
