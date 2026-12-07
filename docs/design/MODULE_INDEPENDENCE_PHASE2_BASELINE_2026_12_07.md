# Module independence phase 2: measured baseline (2026-12-07)

Status: EVIDENCE (measurement record, not a contract). Companion of `MODULE_INDEPENDENCE_PHASE2_2026_12_07.md`.

Sources and method:
- Ship logs `~/Codo/ops-scripts/logs/ship-D*.log` (local, outside the repository): the `DEPLOY_TARGETS` line, the
  `TIMING rollout` line and `"deploy": "ok"`; pretest outputs `pretest-ship-D*.out`: `java tests N`.
- Git: the last 30 `Deploy D2026*` squash commits on `origin/main`; `tools/delivery/pretest_scope.py
  --paths-from-stdin` re-run on each commit's diff against its parent (the merged batch diff; the ship computes the
  scope on the batch branch against main, so this is a close reconstruction, not the logged value).
- HOST-A, read-only: `kubectl -n ui2 get deploy,pods,cronjob,job`; `psql` SELECTs on `module_runtime_control`
  (module, effective owner, fallback flag), `pg_roles`, `pg_stat_activity` (role and count only),
  `flyway_schema_history` (max version). No mutation. No host, device or address values recorded.
- Masking: this record carries module names, workload names, counts and commit ids only.

## Summary

| Measure | Value |
| --- | --- |
| Successful ships measured | 30 (D20261204-03 .. D20261207-06) |
| Rolled 8 of 8 workloads | 13 (all 9 before 2026-12-06; 4 of 21 since) |
| Rolled 1 or 2 workloads | 16 (since 2026-12-06) |
| Median workloads rolled | 2 |
| 8/8 reasons | unmapped `tools/**` or `ui2/integration-tests/**` path: 10; shared path (`persistence`, `platform-core`, migration, service resources): 3 |
| Rollout seconds, median | 252 (8/8), 131 (1/8) |
| Pretest ran full Java suite (9,588-10,022 tests) | 29 of 30 |
| `pretest_scope` on merged diff selects full | 28 of 30 (first reason: bookkeeping file) |
| Same with bookkeeping removed | 24 of 30 still full (`tools/`, `integration-tests`, `architecture-tests`, shared) |
| Batches touching `ui2/persistence/src/main` | 12 of 30 |
| Batches adding a migration | 5 of 30 (113 migrations since 2026-11-07; head V330) |
| Batches touching `tools/` | 15 of 30 |
| Lane rework (port/fix-blocked/cont), 2026-12-01..07 | 120 of 432 lanes (28 %) |

## Live topology (HOST-A, 2026-12-07)

| Workload | Args | Replicas / strategy | Owns jobs (`module_runtime_control`) |
| --- | --- | --- | --- |
| ui2-service | service | 1 / Recreate | API, UI bundle, 27 `@Scheduled` methods (scheduler row: general) |
| ui2-worker | worker (general) | 1 / Recreate | general, inventory, configuration (collect), compliance (rows), diagnostics, failover, scheduler (fallback true) |
| ui2-policy | worker policy | 1 / Recreate | policy (fallback false) |
| ui2-backup | worker backup | 1 / Recreate | backup (fallback false) |
| ui2-configuration | worker configuration | 1 / Recreate | HTTP parser service; owns no job row |
| ui2-compliance | worker compliance | 1 / Recreate | HTTP evaluator service; owns no job row |
| ui2-packet-analysis | worker packet_analysis | 1 / Recreate | packet_analysis (fallback false); own derived image |
| (none) | - | - | script_runner row owned by `script_runner`; no `ui2-script-runner` Deployment exists while `script-runner` is a deploy target: UNKNOWN whether intended |

Database: one database; login roles `postgres`, `ui2_app`, `ui2_migrate`; all 17 application connections are
`ui2_app`; no per-module role exists on the live server.

Gradle worker graph (from each `build.gradle.kts`): `worker-backup -> worker-core`; `worker-configuration ->
worker-backup`; `worker-devices -> worker-configuration, worker-backup`; `worker-policy -> worker-devices`;
`worker-operations -> worker-policy, worker-devices, worker-backup, packet-analysis`. Compliance lives in
`worker-configuration` (`worker.compliance`); `worker.diagnostic` readers live in both `worker-policy` and
`worker-operations`.

## "A compliance-only change today"

| Case | Tests (pretest) | Workloads rolled |
| --- | --- | --- |
| Alone, evaluator class in `worker-configuration/.../worker/compliance/` | `:worker-configuration`, `:worker-devices`, `:worker-policy`, `:worker-operations`, `:app`, `:architecture-tests` (no vitest) | `compliance` |
| Alone, `service/compliance/` controller | `:service`, `:app`, `:architecture-tests` | `service` |
| Alone, compliance screen | `:architecture-tests` + vitest + tsc | `service` |
| As shipped in practice (mixed batch of 3-8 lanes with bookkeeping files) | full suite: ~10,000 Java + ~4,300 vitest, ~500 s on the HOST-A test pods, plus whole-image preview (~390 s) and whole preview and post-deploy e2e | 8 of 8 in 13 of the last 30 ships; otherwise the union of the batch's modules |

## Per ship: workloads rolled

| Ship | Rolled | Workloads | Reason (first) | Pretest Java tests | Rollout s |
| --- | --- | --- | --- | --- | --- |
| D20261204-03 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/security/aiview_leak_audit/routes.json | 9588 | 1987 |
| D20261204-04 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/security/aiview_leak_audit/routes.json | 9610 | 242 |
| D20261204-09 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/e2e/hosta_preview_e2e.py | 9610 | 248 |
| D20261204-10 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/delivery/ops/jt.sh | 9610 | 244 |
| D20261204-11 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/tests/test_ci_regression_scope.py | 9610 | 252 |
| D20261205-05 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/tests/test_cp_failover_bond_members_gate_contract.py | 9620 | 239 |
| D20261205-06 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/delivery/module_deploy.py | 9620 | 246 |
| D20261205-08 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/tests/test_ci_regression_scope.py | 9620 | 388 |
| D20261205-09 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: tools/delivery/module_deploy.py | 9624 | 313 |
| D20261206-07 | 5/8 | svc,wrk,cfg,cmp,pol | modules devices,platform-shared reach service; worker: behind since dedff66a99ea (path outside  | 9677 | 341 |
| D20261206-10 | 1/8 | svc | modules operations,platform-shared reach service | 9677 | 95 |
| D20261206-11 | 1/8 | svc | modules policy reach service | 9677 | 149 |
| D20261206-13 | 1/8 | svc | modules platform-shared reach service | 9677 | 175 |
| D20261206-14 | 1/8 | svc | modules operations reach service | 9677 | 186 |
| D20261206-15 | 1/8 | svc | modules devices,platform-shared reach service | 9677 | 146 |
| D20261206-16 | 1/8 | svc | modules operations,platform-shared reach service | 9677 | 101 |
| D20261206-21 | 1/8 | svc | modules platform-shared,policy reach service | 9681 | 117 |
| D20261206-36 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: shared path (module platform-shared): ui2/platform-core/src/main/java/com/securityexpert/n | 9702 | 428 |
| D20261206-37 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: shared path (module platform-shared): ui2/service/src/main/resources/db/migration/V313__cu | 9723 | 456 |
| D20261206-38 | 1/8 | svc | modules policy reach service | 9724 | 147 |
| D20261206-39 | 2/8 | svc,wrk | modules operations,platform-shared,policy reach service,worker | 9764 | 358 |
| D20261206-40 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: path outside the module map: ui2/integration-tests/build.gradle.kts | 9778 | 308 |
| D20261206-42 | 1/8 | svc | modules platform-shared reach service | 9795 | 182 |
| D20261206-45 | 2/8 | svc,wrk | modules operations,platform-shared reach service,worker | 9806 | 32 |
| D20261206-48 | 2/8 | svc,wrk | modules operations,platform-shared,policy reach service,worker | 9848 | 65 |
| D20261206-49 | 2/8 | svc,wrk | modules operations,platform-shared reach service,worker | 9857 | 41 |
| D20261207-01 | 8/8 | svc,wrk,cfg,cmp,pol,bak,scr,pa | all: shared path (module platform-shared): ui2/persistence/src/main/java/com/securityexpert/nex | 10002 | 101 |
| D20261207-02 | 1/8 | svc | modules platform-shared,policy reach service | 10008 | 15 |
| D20261207-05 | 1/8 | svc | modules platform-shared,policy reach service | 10022 | 9 |
| D20261207-06 | 1/8 | svc | modules platform-shared,policy reach service | 104 | 8 |

## Per batch: test scope reconstructed from the merged diff

| Batch | Files | pretest_scope on merged diff | Same, bookkeeping removed (project/, docs/, root *.md) |
| --- | --- | --- | --- |
| D20261207-01 | 106 | full: path outside the module map : docs/repo_inventory.csv | full: path outside the module map : tools/delivery/guarded_auto_r |
| D20261206-48 | 41 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/security/aiview_leak_au |
| D20261206-40 | 31 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/build.g |
| D20261206-39 | 224 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/testreport/failure_reco |
| D20261206-36 | 27 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/delivery/hosta_deploy.s |
| D20261206-23 | 1 | scoped: :architecture-tests | full: no changed paths |
| D20261206-21 | 17 | full: path outside the module map : project/archive/backlog_termi | scoped: :service :app :architecture-tests |
| D20261205-20 | 23 | full: path outside the module map : project/archive/backlog_termi | scoped: :persistence :job-engine :service :worker-core :worker-backup :worker-configuration :worker-devices :worker-policy :worker-operations :app :scheduler :cli :architecture-tests |
| D20261205-18 | 43 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/src/tes |
| D20261205-17 | 1 | scoped: :architecture-tests | full: no changed paths |
| D20261205-13 | 21 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/src/tes |
| D20261205-11 | 10 | full: path outside the module map : docs/repo_inventory.csv | full: path outside the module map : tools/delivery/hosta_registry |
| D20261205-09 | 202 | full: path outside the module map : docs/repo_inventory.csv | full: path outside the module map : tools/delivery/module_deploy. |
| D20261203-60 | 84 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/security/aiview_leak_au |
| D20261203-59 | 37 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/architecture-tests/src/te |
| D20261203-56 | 74 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/src/tes |
| D20261203-54 | 66 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/security/aiview_leak_au |
| D20261203-53 | 62 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/src/tes |
| D20261203-52 | 38 | full: path outside the module map : project/archive/backlog_termi | full: shared path (ui2/MODULE_MAP.yaml module platform-shared): ui2/worker/src/test/ja |
| D20261203-51 | 49 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/delivery/TestRunSummary |
| D20261203-44 | 15 | full: path outside the module map : project/archive/backlog_termi | scoped: :service :app :cli :architecture-tests |
| D20261203-40 | 48 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/src/tes |
| D20261203-39 | 19 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/delivery/ops/lane-runne |
| D20261203-32 | 73 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : tools/delivery/TestRunSummary |
| D20261203-08 | 10 | full: path outside the module map : docs/repo_inventory.csv | full: path outside the module map : tools/delivery/ops/b-review.s |
| D20261202-25 | 20 | full: path outside the module map : docs/repo_inventory.csv | full: path outside the module map : scripts/argon_task.py |
| D20261202-22 | 10 | full: path outside the module map : docs/repo_inventory.csv | full: path outside the module map : tools/delivery/hosta_test_run |
| D20261202-18 | 52 | full: path outside the module map : deploy/ui2-test/40-test-run-j | full: path outside the module map : deploy/ui2-test/40-test-run-j |
| D20261202-10 | 17 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/integration-tests/src/tes |
| D20261202-06 | 38 | full: path outside the module map : project/archive/backlog_termi | full: path outside the module map : ui2/architecture-tests/src/te |

## Corrections after the reviews (2026-12-07)

- `tools/`, `docs/`, `project/` and test-source paths stopped rolling workloads on 2026-12-05 (`is_no_runtime_path`,
  `tools/delivery/standalone_orchestrate.py:679-689`); the 8/8 rows above that cite `tools/**` are all before that
  date. `ui2/integration-tests/` and `ui2/architecture-tests/` are still missed (D20261206-40).
- Step 6 of the 2026-12-02 plan is partly shipped (`ServiceModuleVerticalFenceTest`, 2026-12-05), not "not started"
  as the shared brief said.
