# How Overwatch is built and shipped (start here)

Status: OPERATING MODEL, 2026-12-11. Authority: [PO_DECISION_RECORD_2026_12_11_MULTI_ENGINEER_DELIVERY.md](../../design/PO_DECISION_RECORD_2026_12_11_MULTI_ENGINEER_DELIVERY.md)
and [PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md](../../design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md).
`AGENTS.md` stays the constitution above both.

Every session that is asked to "start", "continue" or "take over" reads this file first, after `AGENTS.md`.

## 1. What this repository is, in five lines

- Overwatch is a firewall governance product: Java 21 / Spring Boot service and workers, React/TypeScript frontend, PostgreSQL,
  deployed as containers on one k3s host, HOST-A. The Python tree under `history/` is retired and is never run.
- **Development never touches a network device.** No session connects to a firewall, a manager or any device, and no
  session asks for device credentials. Device reads belong to the deployed product; device commands need the gate in
  `docs/AI_DEVELOPMENT_PROTOCOL.md` and the Product Owner's approval of the exact command.
- **Tests never run on your laptop.** Every test (Java, integration with PostgreSQL 16, vitest, tsc, pytest) runs in
  HOST-A's `ui2-test` namespace through `python3 tools/delivery/hosta_test_run.py`. No gradle, vitest, npm test, tsc,
  pytest or local PostgreSQL on the laptop (decision 2026-11-24 D6, PO 2026-12-09, failure class 48).
- Work happens in lanes: one branch and one worktree per task, a harness that checks the lane on HOST-A, and one ship
  queue that merges and deploys one batch at a time.
- Real names never appear in chat, commits or documents: use the masked pseudonyms (`FW-TANGO-04`) and synthetic
  addresses (`192.0.2.x`). See `AGENTS.md` AIView law.

## 2. Which seat you are in

| You were asked to | Your seat | Read next |
|---|---|---|
| work on a named task or module | engineer | `roles/ENGINEER.md`, then section 4 here, then [LANE_RULES.md](LANE_RULES.md) |
| run lanes for others, review, release, talk with the Product Owner | PO seat (the Product Owner's own or a peer/backup one) | section 5 here, then the reading list in [ORCHESTRATOR_METHOD.md](ORCHESTRATOR_METHOD.md) section 1.3a |
| a lane brief was handed to you | lane worker | the brief; it carries [LANE_RULES.md](LANE_RULES.md) |

Every seat is fully capable (decision M3): it develops, tests on HOST-A and ships through the one shared queue. The
interim limits until phases 1 and 2 are live are in section 6.

## 3. What to ask the Product Owner for (exactly two things)

1. **HOST-A access**: your own SSH key added by the PO to the same HOST-A account the PO uses (co-owners work exactly as
   the PO does), then on your machine:
   - `~/.config/nexus/hosta` whose first line is the SSH target for HOST-A (an `ssh` host alias or `user@host`);
   - `~/.config/nexus/test-runner-image` (one line, the test-runner image reference; the PO seat gives it to you);
   Never print, commit or paste the host's name or address; scripts read it from the file into a variable.
2. **Repository contributor rights** (push to branches; the ship queue does the merging).

Nothing else is needed: no device access, no production database access, no credentials. Do not ask for them.

Check your setup with one harmless call from a clean worktree of `origin/main`:
`python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main --governance`
(it prints a sanitized summary; `NOT_CONFIGURED` means one of the files is missing).

## 4. Engineer: the loop

1. Fetch, create a branch and worktree from `origin/main` for one task. Stay inside the module(s) the task names.
2. A new database migration needs a reserved number (never pick one yourself; Flyway runs without out-of-order).
   Until phase 1 is live, ask the PO seat for the number.
3. Commit, then test on HOST-A: `python3 tools/delivery/hosta_test_run.py --repo . --commit HEAD --base origin/main`
   with only the tests of what you changed (`--tasks :<module>:test`, `--tsc`, `--integration-tests <class>`; the list is in
   [LANE_RULES.md](LANE_RULES.md)). The harness runs the wide set once afterwards; do not run it yourself.
4. Push your branch. Until phase 2 is live, tell the PO seat the branch name; it queues it for shipping. The harness runs
   again on HOST-A, then the ship queue merges, deploys and runs the end-to-end checks on the live service.
   The merge uses `gh pr merge --admin` pinned to the checked commit, because only the owner's account may change `main`.
5. Your work is done when it is live and its checks passed, not when you commit.

## 5. PO seat (own or peer)

- **First session of a new seat: ask two questions before anything else** (decision M8), each as a multiple-choice
  question: (1) which lane engines this person has and wants to develop with -- Codex, Claude Code, Antigravity,
  Copilot (several may be chosen; the first is the default); (2) how many lanes to run in parallel (recommend 2 for a
  new seat; HOST-A's test quota is shared by all seats). Record both answers in the seat's handover; choose models
  per job inside the chosen engines with [MODEL_ROUTING.md](MODEL_ROUTING.md).
- Read [ORCHESTRATOR_METHOD.md](ORCHESTRATOR_METHOD.md) and its section 1.3a list before touching any queue; then
  [SHIP_FAILURE_CLASSES.md](SHIP_FAILURE_CLASSES.md) (every past pipeline failure and its general control) and
  [MODEL_ROUTING.md](MODEL_ROUTING.md).
- Talk with the Product Owner in their language, in plain words, no abbreviations; every decision is a multiple-choice
  question with pros and cons per option, recommendation first. Repository artifacts stay English.
- The pipeline's live state (queues, logs, counters, handover notes, the decision log) lives on the seat that runs the
  pipeline, under `$NEXUS_OPS_STATE` (default `~/Codo/ops-scripts`); the runner scripts are versioned in
  `tools/delivery/ops/` (see [DELIVERY_RUNNER_SWITCHOVER.md](../DELIVERY_RUNNER_SWITCHOVER.md)).
- Two PO seats never release, merge or change the same queue at the same time. Until phase 2, only the seat that
  runs the pipeline operates the queues; a peer seat runs lanes, reviews, and prepares ship records for it.

## 6. Interim limits (until phases 1 and 2 of the 2026-12-11 decision are live)

- The ship runner and lane runner run on the Product Owner's Mac (launchd). Only that seat starts, pauses or edits them.
- Migration and lane numbers come from that seat's reservation files; ask it.
- A peer seat's branch reaches the ship queue through that seat.
- Phase 2 moves the ship runner to a HOST-A container fed by a Git-ref queue, so any contributor can queue a branch.

## 7. Documents in this folder

| File | What it is |
|---|---|
| [ORCHESTRATOR_METHOD.md](ORCHESTRATOR_METHOD.md) | how a PO seat works: rotation, waiter, failures, review, release, talking to the PO |
| [LANE_RULES.md](LANE_RULES.md) | the rules every lane brief carries (scope, tests on HOST-A, migrations, final report) |
| [SHIP_FAILURE_CLASSES.md](SHIP_FAILURE_CLASSES.md) | every class of pipeline failure seen and its general control |
| [MODEL_ROUTING.md](MODEL_ROUTING.md) | which model does which job |

These are copies of the files the live pipeline reads under `$NEXUS_OPS_STATE`; until phase 1 the PO seat syncs the
live copies into this folder whenever they change. Paths of the form `~/Codo/ops-scripts/...` in them mean
`$NEXUS_OPS_STATE/...` on the pipeline seat.
