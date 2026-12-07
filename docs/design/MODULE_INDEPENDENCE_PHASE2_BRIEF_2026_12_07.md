# Review brief: module independence, phase 2 (capability units)

Status: review brief (read-only request), 2026-12-07. One shared brief for two independent external reviewers
(Fable and Neon). Requested by the Product Owner through an engineering session. Answer from the repository at
`origin/main` (a6818488ae or later); facts with `file:line`, inferences and recommendations labelled, `UNKNOWN` where
the repository or the measurements below do not prove a claim. Do not modify any file.

## The PO's request (2026-12-07, translated)

"Pick up the container structure that Fable and Neon designed and agreed. One development must not step on another:
if I only change compliance code, I must not reset or restart every component. Developments must not affect each
other and tests must not collide. The single product now holds many capabilities; while the container structure is
revised, evaluate splitting them too: inventory in one place, backup in one place, policy manipulation in one place,
operations in another, and all of them separate from each other."

A companion session is designing Policy Insights and may add policy-write capability (rule changes pushed to
firewalls). The PO wants such writes in their own isolated unit.

## Prior positions (read them; they disagree)

- Fable, 2026-12-02: `docs/design/FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md`. Pod split is right; keep one
  image; six steps: (1) `MODULE_MAP.yaml` + diff-driven test and deploy targets, (2) Gradle split of `worker`,
  (3) per-module routes, goldens and frontend API files, (4) migration numbering at merge, (5) finish worker role
  ownership (devices, operations) and take backup off fallback, (6) vertical ArchUnit fences and module packages in
  `service`.
- Neon (Gemini 4 Neon xhigh), 2026-11-23 architecture review (local research record, not in the repository;
  summarised here): "a half-completed 9-module split that delivers the operational tax of microservices without their
  isolation"; consolidate to six workloads: `ui2-service` (stateless API/UI, RollingUpdate, 2 replicas once Flyway
  and `@Scheduled` leave it), `ui2-scheduler` (all `@Scheduled` producers, reconciler, notifications, fenced by
  `runtime_task_lease`), `ui2-worker-fast` (inventory, discovery, configuration collect, diagnostics, failover),
  `ui2-worker-heavy` (policy collect + backup + MDS export), `ui2-packet-analysis`, `ui2-script-runner`; fold the
  stateless configuration and compliance HTTP pods back in unless CPU isolation is proven necessary; optional
  separate `ui2-failover` only for least-privilege credential isolation. The council seats disagreed (keep the module
  split, finish only where it shrinks deploy blast radius); common ground: "stop adding pods; decide the target
  topology before more module-per-pod steps".
- Pending plan: `docs/design/MODULE_STEP5_OWNERSHIP_TRANSFER_PLAN_2026_12_02.md` (DRAFT), its section 11 lists
  ten open PO questions (role split, claim lists, task owners, order and soak, backup window, DB roles, credential
  provisioning, acceptance targets, authorization references, module-map labels).
- Authorities: `docs/design/MODULE_POD_RUNTIME_CONTRACT.md` (FROZEN), `docs/design/MODULE_PER_POD_PLAN.md`
  (APPROVED), `docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` (DRAFT), `ui2/MODULE_MAP.yaml`.

## Measured baseline (2026-12-07, engineering session; ship logs, git, read-only kubectl/psql on HOST-A)

What shipped of the 2026-12-02 plan:
- Step 1 shipped 2026-12-02/03 (`ui2/MODULE_MAP.yaml`, read by `tools/delivery/pretest_scope.py`,
  `ci_regression_scope.py`, `standalone_orchestrate.deploy_plan`). Step 2 shipped 2026-12-04 (commit 2593890608:
  `worker-core`, `worker-backup`, `worker-configuration` (also holds compliance), `worker-devices`, `worker-policy`
  (also holds `worker.diagnostic` readers), `worker-operations`; `app` assembles the boot jar). Step 3 shipped
  2026-12-03 (per-module `service.security.routes.*Routes`, per-module goldens, `frontend/src/modules/<m>/api.ts`;
  `adminApi.ts` is now a 24-line barrel). Step 4 was replaced by a reservation script outside the repository plus
  `renumber_stale_migrations` in `tools/delivery/ops/shipq3.sh`. Steps 5 and 6 are not started.
- The worker Gradle graph is a chain, not a star: `worker-configuration -> worker-backup`, `worker-devices ->
  worker-configuration, worker-backup`, `worker-policy -> worker-devices`, `worker-operations -> worker-policy,
  worker-devices, worker-backup, packet-analysis` (each `build.gradle.kts`). A change in `worker-backup` therefore
  tests five worker modules.

Deploys (last 30 successful ships, D20261204-03 .. D20261207-06; ship logs `DEPLOY_TARGETS` lines):
- Workloads rolled: 8 of 8 in 13 ships, 5 in 1, 2 in 4, 1 in 12. Median 2. All 9 ships before 2026-12-06 rolled 8/8;
  from 2026-12-06, 16 of 21 rolled one or two (service, or service + worker).
- Why 8/8: a path outside the module map (`tools/delivery`, `tools/tests`, `tools/security`, `tools/e2e`,
  `ui2/integration-tests`) in 10, a shared path (`ui2/persistence`, `ui2/platform-core`, `db/migration`,
  `service/src/main/resources`) in 3. Tooling-only paths that are not in the image still roll every workload.
- In the last 30 merged batches: 12 touched `ui2/persistence/src/main` (shared, rolls all), 5 added a migration,
  8 touched another shared prefix, 15 touched `tools/`.
- Rollout seconds: median 252 for 8/8, 131 for 1/8; per-module drain 7-11 s.
- Live (2026-12-07, HOST-A): seven Deployments, all `replicas: 1`, `Recreate`, one image with role args
  (`ui2-service [service]`, `ui2-worker [worker]`, `ui2-policy`, `ui2-backup`, `ui2-configuration`, `ui2-compliance`,
  `ui2-packet-analysis`); no `ui2-script-runner` Deployment exists although `script-runner` is a deploy target and
  `script_runner` owns its row. `module_runtime_control`: own owner for `backup`, `policy`, `packet_analysis`,
  `script_runner`; `general` owns `compliance`, `configuration`, `diagnostics`, `failover`, `inventory`, `scheduler`
  (fallback true). `ui2-configuration` and `ui2-compliance` serve HTTP (parser/evaluator); configuration collection
  jobs run on the general worker.
- Database: one database, Flyway head V330, 113 migrations since 2026-11-07. Login roles present: `postgres`,
  `ui2_app`, `ui2_migrate` only; all 17 application connections use `ui2_app`. The per-module roles of V242 are not
  present on the live server (V242 grants only to roles that exist).
- Scheduler: 27 `@Scheduled` methods in `ui2/service`; 0 in `ui2/scheduler`.

Tests:
- Pre-ship pretest per batch: 29 of the last 30 ran the full Java suite (9,600-10,000 tests) plus vitest
  (4,200-5,100) on the HOST-A `ui2-test` pods, ~500-530 s. Re-running `pretest_scope.py` on each merged batch diff:
  28 of 30 select the full suite; the first reason is almost always bookkeeping (`project/archive/*.json`,
  `docs/repo_inventory.csv`); with bookkeeping removed, 24 of 30 still go full because of `tools/`,
  `ui2/integration-tests/`, `ui2/architecture-tests/` or shared paths.
- A compliance-only lane, alone: `pretest_scope` selects `:worker-configuration`, `:worker-devices`, `:worker-policy`,
  `:worker-operations`, `:app`, `:architecture-tests`; the deploy rolls `compliance` only (plus `service` if a screen
  changed). In practice lanes ship in mixed batches of 3-8 with bookkeeping files, so the compliance change runs the
  full suite and, in 13 of the last 30 ships, rolled all eight workloads.
- Every ship also builds one preview (whole image, ~390 s) and runs the whole preview e2e and post-deploy e2e (45
  specs).
- Lane rework (`port-`, `fix-blocked-`, `cont-` lanes) 2026-12-01..07: 120 of 432 lanes (28 %); peaks 57/114 on
  12-03, 20/53 on 12-06.

## Questions

1. Is the PO's goal met today, and what still couples modules? Rank the couplings by how often they hurt (use the
   measurements). Separate: deploy coupling, test coupling, build/image coupling, runtime coupling (scheduler, general
   worker, claims, fleet cap), data coupling (shared `persistence`, one login role, one Flyway sequence), and
   delivery coupling (batching, bookkeeping files, hot files).
2. Capability units. Should inventory (devices), backup, policy (read and, later, policy writes), configuration,
   compliance and operations each become a fully separate unit: own pod, own DB login role, own deploy, own test
   scope, possibly own image or own Gradle `persistence` slice? Give one target topology for a 1-3 person team plus
   AI lanes on one host (60 GB) in a bank environment. Reconcile Fable 2026-12-02 and Neon 2026-11-23 explicitly:
   where you agree with each, where not, and why. Name the units, what each owns (code, tables, jobs, routes, UI),
   and what stays shared.
3. Policy writes. Where must a future policy-write capability live so that it is isolated (credentials, DB role,
   pod, deploy, review gate), given the action taxonomy in `AGENTS.md` and the existing class-1 `RB.x` and static
   route write paths? Is "policy read" and "policy write" one unit or two?
4. Independent test scope. What makes a compliance-only change run only compliance tests, in a batch with other
   lanes? (per-lane scoping inside a batch, bookkeeping exemption, `tools/` and `integration-tests` mapping, breaking
   the worker Gradle chain, splitting `persistence` per module, contract tests between units.)
5. Ordered steps, each shippable alone: benefit, effort (S/M/L), risk, and what to measure. Mark which steps need a
   PO decision or a contract amendment (FROZEN runtime contract section 1 closed role list, section 4 single
   scheduler) and which are tool-only.
6. Answer, with a recommendation each, the ten section 11 questions of the step 5 plan, or say which become moot
   under your topology.
7. What not to change.

Keep the answer under ~2,500 words. Engineering output in English.
