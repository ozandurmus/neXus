# Review brief: delivery effectiveness of the Overwatch AI-lane pipeline (write -> test -> ship -> live)

Status: review brief (read-only request), 2026-12-02. Requested by the Product Owner: an assessment through the eyes of a senior software engineer and architect.

You are an independent reviewer. Read only (the repository; the pipeline code is in tools/delivery/**, tools/delivery/ops/** (lane-runner.sh, ship-runner.sh, shipq3.sh, b-review.sh, status.sh), tools/delivery/lane_harness.py + checks.yaml, tools/delivery/standalone_orchestrate.py, tools/delivery/hosta_test_run.py, tools/e2e/hosta_preview_e2e.py, tools/security/*pregate*, deploy/ui2-test/**, ui2/build.gradle.kts, ui2/frontend/vite.config.ts, docs/design/TEST_SPEED_2026_11_05.md, docs/design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md).

## How work flows today (facts)
- An orchestrator session (Claude Opus) writes lane briefs; a launchd lane-runner runs up to 8 lanes in parallel, each a `claude -p` (Sonnet/Opus/Haiku) agent in its own git worktree on a MacBook; a planner lane writes new briefs.
- When a lane commits, the lane harness runs checks (privacy gate, derived files, governance tests, live tooling regression ~7 min, module tests of changed Java modules, frontend tsc/vitest, guarded-path hold for a person). Pass -> ship queue (a directory of .ship files). Guarded paths (security config, migrations, failover, tools/delivery) are held until the orchestrator reviews.
- A B-review (`claude -p` Sonnet) reads the diff before ship.
- The ship-runner builds batches (size 5, now 10) from the queue; at most two batches in flight (pipelined). Per batch: merge to a batch branch, in parallel: pretest (Java unit + vitest in one ui2-test pod on HOST-A, 8 CPU limit, Gradle forks = cpus/2 capped 4), HOST-A security pregate (semgrep/gitleaks/trivy, ~10 min), preview e2e (builds images ~2 min, copies the DB ~3 min, runs ~1 min); then PR + checks, merge to main, image build, security gate, deploy to HOST-A k3s, production e2e (45 tests ~1 min). Ship windows: no merge/deploy 00/06/12/18 h and after :20 of the hour before.
- HOST-A: 16 cores, 60 GB RAM, k3s, PostgreSQL in-cluster. The Mac runs agents and runners only.

## Measured (2026-12-01, 38 items shipped)
| Stage | median | p75 | max |
|---|---|---|---|
| agent writes the lane | 28 min | 45 min | - |
| harness | 17 min | 40 min | 206 min |
| B-review | 1 min | 1 min | 21 min |
| wait in ship queue | 392 min | 1156 min | 1255 min |
| batch (ship) | 49 min | 146 min | 594 min |
| total lane start -> live | 792 min (13 h) | 1248 min | 6231 min |
Throughput ~2 items/hour. Ship queue held 20-33 items. From 16:00 to 24:00 on 12-01, 15 batches failed.
One batch (D20261201-39) timings: pretest 790 s, security pregate 624 s, preview total 359 s (preview_db_copy 180 s, preview_build 132 s), e2e image wait 521 s, prod e2e 81 s.

## Batch failure classes seen (each cost a 25-50 min batch)
date-bound tests expiring the day after they were written; secret-shaped test literals blocked by gitleaks; tests the harness did not run failing in pretest (module tests, tools tests); duplicate/superseded lanes in one batch; conflicts found only at ship time (dozens of lanes touch the same screens/controllers/golden route table); a flaky wall-clock test under load; tooling change breaking the preview (claim SQL placeholders); VPN loss; Claude usage limits stopping lanes and reviews.

## The PO's goals
UI features visible in ~30 minutes ("we used to see a feature live in half an hour"); a fix should not take 3-4 hours; quality without slowness; agile try-and-see; fixes that close a whole failure class, not one lane.

## Questions (answer each, evidence with file:line where you cite code)
1. Effectiveness: where does time go and why; which stages add quality per minute and which add delay without catching defects? Is the harness net positive?
2. Parallelism: where can it be applied and what it buys — writing (parallel agents on one feature? splitting a feature across lanes vs conflicts), tests (sharding across pods, forks, vitest pools, test impact analysis), analyses (security scans incremental/cached, B-review), ships (independent batches per module/area, merge queues, trunk-based small batches, feature flags).
3. Conflicts: the golden route decision table, QUEUE.md/backlog JSON and shared screens cause many conflicts; how to design them out (generated files at merge time, per-feature files, ownership)?
4. Fast feedback: preview environments vs feature flags vs express single-item ships; which gives the PO a 30-minute "see it" loop at lowest risk for a bank firewall-operations product?
5. The queue: WIP limits, batch size, failure blast radius (bisect vs split-on-failure), ship windows — what policy minimizes lead time?
6. A ranked top-10 change list: expected lead-time gain, effort, risk, and what to measure to prove it. Also "what not to change".
7. A target architecture of the delivery pipeline in one diagram (text) and the 3 first steps.
Write measured facts, inferences and recommendations in separate sections. Where a number is not in this brief or the repo, say UNKNOWN and how to measure it.
