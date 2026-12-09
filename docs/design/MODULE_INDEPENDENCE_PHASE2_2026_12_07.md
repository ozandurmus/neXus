# Module independence, phase 2: capability units, independent deploys and tests

- **Status**: `DRAFT`. The Product Owner decided D1-D7 on 2026-12-07 (section 5). Those decisions release steps 1,
  2, 3, 4a and 4b as lanes. Every other step still needs its own authorization, as section 5 states.
- **Date**: 2026-12-07
- **Movement**: ARCHITECTURE (engineering session)
- **Inputs**: measured baseline `MODULE_INDEPENDENCE_PHASE2_BASELINE_2026_12_07.md`; shared brief
  `MODULE_INDEPENDENCE_PHASE2_BRIEF_2026_12_07.md`; external reviews (unaltered)
  `FABLE_MODULE_INDEPENDENCE_PHASE2_REVIEW_2026_12_07.md` and `NEON_MODULE_INDEPENDENCE_PHASE2_REVIEW_2026_12_07.md`;
  prior: `FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md` (REVIEW), Neon architecture review 2026-11-23 (local
  research record `~/Codo/ops-scripts/research/architecture-review-1123/`, not in the repository),
  `MODULE_STEP5_OWNERSHIP_TRANSFER_PLAN_2026_12_02.md` (DRAFT).
- **Authorities that bind this document**: `MODULE_POD_RUNTIME_CONTRACT.md` (FROZEN: closed role list §1, one image
  §1, single scheduler owner §4, Recreate and one replica), `MODULE_PER_POD_PLAN.md` (APPROVED),
  `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` (DRAFT), `ui2/MODULE_MAP.yaml` (live tooling input).

## 0. Decision in brief

- The 2026-12-02 plan is mostly shipped: steps 1, 2, 3 and part of 6 are on `main`; step 4 was replaced by a
  reservation script and an automatic renumber at ship. Deploys are now largely module-selective (since 2026-12-06,
  16 of 21 ships rolled one or two workloads). **Tests are not**: 29 of the last 30 ships ran the full Java suite
  (~10,000 tests, ~500 s). That is the main remaining reason "one development steps on another".
- Fable and Neon were **not** in agreement before (2026-11-23 Neon wanted six consolidated workloads; 2026-12-02
  Fable kept the module split). On the shared brief of 2026-12-07 they now **agree** on the direction: one
  repository, one image (plus the two derived images), one database and one Flyway sequence; one unit per capability
  with its own pod, deploy target, test scope and DB login role; keep `ui2-configuration` and `ui2-compliance` (Neon
  withdraws its 2026-11-23 fold-in and the fast/heavy worker merge); extract `ui2-scheduler`; policy writes in their
  own separate unit; and the first step is tool-only test scoping.
- They still **disagree** on three points the PO must decide: whether failover and diagnostics become two pods or stay
  together as one operations pod (D2), whether `ui2/persistence` is split now or only after measurement (D5), and the
  scope of the write unit (policy writes only, or every class 3/4 write including static route R1) (D3).
- The synthesis recommended ten runtime units plus one future write unit. The Product Owner adopted that direction
  (D1) and chose two separate pods for failover and diagnostics (D2), so the target is now **eleven runtime units
  plus the future write unit `ui2-change`** (section 3). Each step in section 4 ships alone.
- The Product Owner also brought the persistence split forward (D5): it is step 4b, right after the persistence
  mapping. Steps 1-4b are tool or code changes only and need no contract change; they deliver most of the PO's "do
  not step on each other" goal. Pod transfers, DB roles, the scheduler and the write unit still need their own
  authorization (section 5).

## 1. Measured baseline (detail: `MODULE_INDEPENDENCE_PHASE2_BASELINE_2026_12_07.md`)

| Plan step (2026-12-02) | State on `origin/main` 2026-12-07 | Evidence |
| --- | --- | --- |
| 1 Module map, diff-driven test and deploy targets | SHIPPED 2026-12-02/03 | `ui2/MODULE_MAP.yaml`; `pretest_scope.py`, `standalone_orchestrate.deploy_plan` |
| 2 Gradle split of `worker` | SHIPPED 2026-12-04 (2593890608) | `worker-core`, `-backup`, `-configuration`, `-devices`, `-policy`, `-operations`, `app` |
| 3 Per-module routes, goldens, frontend APIs | SHIPPED 2026-12-03 (5ddbaca9e3) | `service/security/routes/*Routes.java`; `frontend/src/modules/*/api.ts`; `adminApi.ts` is a 24-line barrel |
| 4 Migration numbering at merge | REPLACED: `~/Codo/ops-scripts/reserve-migration.sh` (outside the repository) plus `renumber_stale_migrations` in `tools/delivery/ops/shipq3.sh`; `MigrationPlaceholderFenceTest` exists | both reviewers; `shipq3.sh:71-120` |
| 5 Worker ownership (devices, operations), backup off fallback | NOT STARTED as transfers; backup is off fallback live (`backup` owns its row, fallback false) | HOST-A `module_runtime_control` |
| 6 Vertical fences in `service` | PARTLY SHIPPED 2026-12-05 (`ServiceModuleVerticalFenceTest`, 14 shrinking known edges) | the brief said "not started": corrected by both reviewers, verified |

"A compliance-only change today":

| Case | Tests | Workloads rolled |
| --- | --- | --- |
| Alone, evaluator code (`worker-configuration/.../worker/compliance/`) | 6 Gradle tasks: `:worker-configuration`, `:worker-devices`, `:worker-policy`, `:worker-operations`, `:app`, `:architecture-tests` | `compliance` only |
| Alone, compliance screen or controller | `:service`, `:app`, `:architecture-tests` (+ vitest, tsc for a screen) | `service` only |
| **As shipped in practice** (batch of 3-8 lanes plus bookkeeping files) | **full suite: ~10,000 Java + ~4,300 vitest (~500 s), whole-image preview (~390 s), whole preview and post-deploy e2e (45 specs)** | the union of the batch: 8 of 8 in 13 of the last 30 ships (9 of 9 before 2026-12-06, 4 of 21 since) |

Why it is still coupled, ranked by measured frequency (both reviewers agree on the ranking's top):

| # | Coupling | Frequency (last 30 ships) | Root cause |
| --- | --- | --- | --- |
| 1 | Batch-level test scope plus bookkeeping files | 28 of 30 full | the ship scopes once on the whole batch diff (`shipq3.sh:196`); `project/archive/*.json` and `docs/repo_inventory.csv`, written by the lane harness, are unmapped and force full |
| 2 | `tools/`, `ui2/integration-tests/`, `ui2/architecture-tests/` unmapped | 24 of 30 still full after removing #1 | same fail-closed rule; `is_no_runtime_path` (`standalone_orchestrate.py:679-689`) misses the two test trees, so `integration-tests/build.gradle.kts` still rolled 8/8 on D20261206-40 |
| 3 | One Gradle `persistence` and other shared prefixes (`platform-core`, migrations) | 12 of 30 batches touch `persistence`; shared paths caused 3 of the 4 8/8 ships since 2026-12-06 | catch-all `ui2/persistence/` is shared; unmapped packages (`device`, `artefact`, `identity`, `eventtrigger`, ...) |
| 4 | Lane rework | 120 of 432 lanes (28 %), 2026-12-01..07 | stale bases and mixed batches; exact cause UNKNOWN |
| 5 | Worker Gradle chain | every worker lane | `backup <- configuration (+compliance) <- devices <- policy <- operations`; 27 cross-module references (Neon count) |
| 6 | General worker owns six modules | every `worker` roll drains inventory, configuration collect, diagnostics, failover | live `module_runtime_control` |
| 7 | 27 `@Scheduled` methods in `ui2-service` | every `service` roll (the most rolled target) restarts every producer and the UI | `Recreate`, one replica; Flyway also runs in the service |
| 8 | Image, preview and e2e are whole | every ship | one image digest per commit; 45-spec e2e |
| 9 | One DB login role (`ui2_app`, 17 of 17 connections) | constant | security gap, not a speed cost; no module role exists live |

Contradictions reported, not reconciled: `CURRENT_STATE.md` still says the backup pod is at 0 replicas (live: backup
owns its row, fallback false); `deploy/ui2/57-policy-deployment.yaml` commits `replicas: 0` while the policy pod runs;
`61-script-runner-deployment.yaml` commits `replicas: 1` while no `ui2-script-runner` Deployment exists live (Neon:
expected until its two Secrets are provisioned); the shared brief's "tooling-only paths still roll every workload" is
true only before 2026-12-05.

## 2. Reviewer positions (unaltered outputs in the two review files)

| Question | Neon 2026-11-23 | Fable 2026-12-02 | Fable 2026-12-07 | Neon 2026-12-07 | This document |
| --- | --- | --- | --- | --- | --- |
| Repository, image, DB, Flyway | one each | one each | one each | one each (+2 derived images) | one each |
| Configuration and compliance pods | fold into service/worker | keep | keep, make whole (collection moves in) | keep, make whole | **keep, make whole** |
| Policy + backup into `worker-heavy` | yes | no | no | no ("violates the PO's goal") | **no** |
| `ui2-scheduler` | yes | later | yes (contract step 8) | yes, plus a §4 amendment for ~11 newer tasks | **yes** |
| Inventory pod | in `worker-fast` | yes | yes | yes | **yes** |
| Failover and diagnostics | in `worker-fast` | one `operations` | stay on the existing worker ("operations by subtraction") | two pods; retire `general` | **two pods, `general` retired (D2, PO override; recommended one pod)** |
| `persistence` split | - | no | only if still >5/30 full after tooling fixes | yes, it is already a star | **map, then split right after (D5, PO override; recommended measuring first)** |
| Policy writes | - | - | separate `change` unit (policy + static route R1 writes) | separate `policy-write` unit | **`ui2-change`, every class 3/4 write (D3)** |
| Service `RollingUpdate`, 2 replicas | yes | do not change | last, contract amendment | after scheduler and Flyway Job | **last, contract amendment** |
| First step | consolidation | module map | tool-only test scope | tool-only test scope + module-affinity batching | **tool-only test scope + batching** |

## 3. Target topology

One repository and `main`; one primary image plus the existing `packet-analysis` and `script-exec` derived images;
one PostgreSQL database and one Flyway sequence (`outOfOrder` off, additive fence kept); one login role per unit; a
star-shaped Gradle graph (`worker-<unit> -> worker-core`, later `persistence-<unit> -> persistence-core`). Each unit
owns its code, tables (write), jobs, routes, UI folder, deploy target and test scope.

| Unit | Pod (contract role) | Owns | Status |
| --- | --- | --- | --- |
| platform | `ui2-service` (service) | API facade, auth, RBAC, audit, masking, shell UI, navigation, CLI | exists; loses timers and Flyway (steps 6, 8) |
| scheduler | `ui2-scheduler` (`scheduler`) | every recurring producer, reconciler, notifications; no device credentials | new (step 8) |
| inventory (code label "devices") | `ui2-inventory` (`inventory`) | enrollment, inventory, discovery (15 job types), lifecycle | new (step 7) |
| backup | `ui2-backup` (`backup`) | 10 backup types, retention, purger, class 1 `RB.x` restore | exists, own owner |
| policy (read and Insights) | `ui2-policy` (`policy`) | policy collect, zone matrix, changes, cutover, trace, Policy Insights analysis, proposed-change records | exists, own owner; read credentials only |
| configuration | `ui2-configuration` (`configuration`) | parser plus the 5 collect types and `ClusterDiffTask` (moved from the general worker) | exists as HTTP helper; made whole (step 7) |
| compliance | `ui2-compliance` (`compliance`) | evaluator, catalog, `ComplianceWarmup`; new Gradle `worker-compliance` | exists as HTTP helper; made whole (steps 3, 7) |
| failover | `ui2-failover` (`failover`) | failover readiness and execution (class 1), dispatch reconciliation, resume-request expiry | new (step 9, D2) |
| diagnostics | `ui2-diagnostics` (`diagnostics`) | diagnostics, support bundles, system logs and their retention, SNMP, static route preview | new (step 9, D2); takes over what is left on `ui2-worker`, and `general` retires |
| script execution | `ui2-script-runner` (`script_runner`) | script runs, ephemeral `script-exec` jobs | manifest exists; live Deployment absent |
| tools | `ui2-packet-analysis` (`packet_analysis`) | packet analysis, sanitizer, reports | exists, own owner |
| change (future writes) | `ui2-change` (new role, `NEVER_GENERAL`) | class 3/4 writes only: policy rule changes and installs, and static route R1 (D3) | not built; needs its own decision record and frozen contract |

Eleven runtime workloads at the end (seven live today), the write unit at zero replicas until contracted. Resident
memory per pod on HOST-A is UNKNOWN: measure before each added pod (Neon's estimate: about 5 GiB of requests and a DB
pool total of 54-58 within the 60 ceiling).

Failover and diagnostics as two pods (D2, PO decision 2026-12-07, Neon's position). The synthesis had recommended
one operations pod for now. The PO chose two pods: class 1 failover writes and their credentials must not share a
process with class 0 readers, and the two drains differ. The contract roles `failover` and `diagnostics` already
exist in §1, so no new role is needed. `general` retires once its last claim moves. The cost the synthesis named still
applies: each pod is one more manifest, drain, DB role and Secret to keep. Per-pod scoping of credential-store
decryption is UNKNOWN (section 7). Until it is solved, the split separates processes and drains but not credential
reach.

Policy writes (both reviewers): never in `ui2-policy` (it parses large untrusted vendor payloads on long runs and must
not hold write credentials) and never in `ui2-service` (the existing `FailoverExecutionService` there is an exception
not to copy). The interface is a proposed-change record plus a ledgered job; the write unit depends on `worker-core`
only; own ServiceAccount and egress NetworkPolicy; own login role (insert-only change ledger, `SELECT` on policy
views); env lock plus audited DB kill switch, per-target allowlist, revision pin, four-eyes approval, `OUTCOME_UNKNOWN`
quarantine; an ArchUnit fence so only this unit can build a gate for `CLASS_3_CONFIGURATION_WRITE` or
`CLASS_4_POLICY_DEPLOYMENT`; a guarded path that is never auto-released or batched. `AGENTS.md` prohibits class 2-4
writes except the static route carve-out, so nothing here authorizes a write: a PO decision record, a FROZEN write
contract, command-gate rows per literal and vendor documentation research come first. The Policy Insights companion
session should place its read and analysis work in the policy unit and stop at the proposed-change record.

## 4. Ordered steps (each ships alone)

| # | Step | Benefit | Effort | Risk | Measure (today -> target) | Needs |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Test scope tooling: bookkeeping files (`project/**`, `docs/repo_inventory.csv`) select only their tool checks and `ProjectPlanReaderTest`; map `tools/**` -> `tools/tests`, `ui2/architecture-tests/**` -> `:architecture-tests`, `ui2/integration-tests/**` -> compile only; add both test trees to `is_no_runtime_path`; scope a batch as the union of per-lane scopes | Most batches stop running the full suite; no false 8/8 | S | Low (fail closed kept) | full-suite ships 29/30 -> <=10/30; pretest seconds; 8/8 ships | tool-only; guarded paths (PO release) |
| 2 | Module-affinity batching (shared/migration/tooling lanes ship apart from module lanes); e2e specs tagged by module, touched modules plus a smoke set per ship, full 45 nightly | A compliance lane is not mixed into a full-suite batch; shorter ships | S-M | Low | mixed batches; e2e seconds | tool-only |
| 3 | Worker Gradle star: move the 27 cross-module protocol/plan/parser references into `worker-core`; extract `worker-compliance`; package-scoped `:service:test` from `ServiceModuleVerticalFenceTest` known edges; vitest scoped to `modules/<m>` | Compliance lane: 3 tasks instead of 6, seconds instead of minutes | M | Low-medium (moves only) | Gradle tasks per unit lane | code-only |
| 4a | Persistence mapping: map every `ui2/persistence` package to a unit in `MODULE_MAP.yaml`; move the 4 root failover classes into their package | Most persistence edits stop counting as shared | S | Low | persistence-caused full runs and 8/8 rolls | code-only |
| 4b | Persistence split (D5: now, not after measuring): Gradle `persistence-core` + `persistence-<unit>` along the 4a map; each worker and service module depends only on the slices it uses | Removes the 12/30 persistence trigger at the build-graph level | M | Medium (moves only; migrations stay in one sequence) | Gradle tasks per persistence change | code-only; follows 4a |
| 5 | Truth sync: policy manifest replicas, script-runner state, C-3 support-bundle claim path, backup B0 check then B3, refresh `ui2_apply_module_role_grants()` for V253-V330, fix `CURRENT_STATE.md` backup line | A true baseline; unblocks roles and transfers | S | Low | git-vs-live drift = 0 | PO approval (migration, `deploy/`) |
| 6 | DB login role per live pod (packet analysis first, then policy, backup, service, general); Flyway moves to the bootstrap Job; the service loses the migrate Secret | Real data isolation; removes the migrate escalation from the service | M | Medium (reversible per pod) | `ui2_app` connections 17 -> 0 | D4: freeze the DRAFT roles design; Q6, Q7 |
| 7 | Ownership transfers, one per release: inventory, then configuration collection, then compliance warmup (backup B3/B4 after the inventory soak) | Worker rolls stop draining inventory and configuration; each unit owns its drain | L | High (contract §6 real-environment acceptance) | `fallback_enabled=true` rows 6 -> 1 (`general`); drain wait on unrelated deploys | PO authorization per transfer; Q1-Q9 |
| 8 | `ui2-scheduler`: move the `@Scheduled` producers, reconciler and notifications | A service roll restarts no producer | L | High (duplicate-admission proofs) | `@Scheduled` in service 27 -> 0 | contract §4 amendment (about 11 tasks newer than §4) |
| 9 | Failover and diagnostics pods (D2): `ui2-failover` and `ui2-diagnostics` own their contract roles; `ui2-worker` becomes `ui2-diagnostics` or is removed; `general` retires | Class 1 failover isolated from class 0 readers; separate drains | M | Medium (ownership transfer per role) | `fallback_enabled=true` rows -> 0 | contract §1 claim-list amendment; PO authorization per transfer |
| 10 | Service `RollingUpdate`, 2 replicas | No UI gap on a ship | M | Medium | UI unavailable seconds per ship | contract amendment (replicas/strategy) |
| 11 | Write unit (`ui2-change`) | Isolated firewall writes | M-L | High | write credentials outside the unit = 0; fence green | D3, PO decision record, FROZEN write contract, command gate, council |

After steps 1-4b the answer to "a compliance-only change" becomes: compliance tests only (`:worker-compliance`,
`:app`, `:architecture-tests`, scoped vitest), the `compliance` pod rolls alone (plus `ui2-service` only if a screen
changed), and other units' pods and collections are untouched. Steps 5-11 add runtime and data isolation.

Step 1 as built (lane `q-20261207-1921-G2022-D38-mi2-step1-test-scope-tooling`): `ui2/MODULE_MAP.yaml` gained a
`test_scopes` section read by `pretest_scope.py` only. `project/**` and `docs/repo_inventory.csv` are bookkeeping (the
governance tests every pretest runs, the discovery test for the inventory, the `ProjectPlanReaderTest`); `tools/**` selects
`tools/tests`; `ui2/architecture-tests/**` selects `:architecture-tests`; `ui2/integration-tests/**` selects a compile of that
module, carried in a new `compile_tasks` key because the pod runner (`hosta_test_run_remote.validate_scope`) accepts only
`:<module>:test` tasks and never `:integration-tests:test`. Every kind still emits `:architecture-tests:test`, because
`jt.sh` and `jt_hosta.py` read an empty task list as the full suite. `is_no_runtime_path` lists both test modules, so they
roll no workload. `shipq3.sh` passes each item's branch as `--lane`; `pretest_scope.py` scopes the union of the lanes' scopes,
adds a `(batch-only)` group for any path no lane diff has, and scopes the whole batch diff when a lane diff cannot be read.
Anything no rule maps still selects the full suite. The remaining full-suite causes are in the lane report: shared paths
(`persistence`, `platform-core`, migrations: steps 3 to 4b), `ui2/MODULE_MAP.yaml` itself and four unmapped tooling paths.

Step 2 as built (lane `q-20261207-1921-G2023-D39-mi2-step2-module-affinity-batching-e2e`): `tools/delivery/module_affinity.py`
classifies a changed path from `ui2/MODULE_MAP.yaml` as `neutral` (documentation, `project/**`, `docs/repo_inventory.csv`),
`shared` (a shared or unmapped path, any `db/migration/`, `tools/`, `deploy/`, `scripts/`, `.github/`, the architecture and
integration test trees, an unusual path, an unreadable diff or map) or `module` (a non-shared module path plus the modules a
contract path names). Batching: `select_batch` in `tools/delivery/ops/ship-runner.sh` asks `affinity_of` (cached per branch tip;
setting `module_affinity_batching=0` switches it off) and a plain batch never holds a `shared` and a `module` lane; the oldest
eligible lane fixes the class, neutral lanes ride with either, the other class waits in queue order, and batch size, express,
group and single handling are unchanged. e2e: every spec test carries `@smoke` and/or `@module-<module>` (`ui2/frontend/e2e/
moduleTags.ts` for screens, literal tags elsewhere). The ship computes `e2e_select` from its diff and hands the production
e2e `NEXUS_E2E_GREP` (a regular expression): smoke tests, the tests of the touched modules and every test with no known tag
run; a shared, unmapped, tooling or `platform-shared` path, no paths, or an unreadable map select nothing and the quick set
runs as before. `playwright.config.ts` reads the grep only outside full mode, so the nightly run stays whole; the grep reaches
only the one-off Job, never the nightly CronJob. The selection only narrows the quick set (`screens` and `key-views`): the
tagged `every-tab` and `night-batch` tests still run in the nightly full run only. Not done here: the isolated preview e2e
still runs the whole quick set (its wrapper takes a fixed argument list and is covered by tests that pin it), and the per-step
module e2e of `module_deploy.py` is unchanged.

Step 3 as built (lane `q-20261207-1921-G2024-D40-mi2-step3-worker-star-worker-compliance`): the worker Gradle graph is a star.
Every `worker-<unit>` (`-backup`, `-compliance`, `-configuration`, `-devices`, `-policy`, `-operations`) depends on `worker-core`
only; `app` still depends on all of them. The cross-module references moved into `worker-core` with their package names
unchanged (44 classes, found by compiling the star; the 27 references of the baseline were the imports, the rest were same-package and fully qualified references): the backup plans and executors the general worker also calls
(`worker.backup`: `BackupResult`, `BackupTranscript`, `BackupReadPlan`, the ASA, FortiGate/FortiManager and HTTPS vendor plans and
executors), the inventory parsers and command lists failover, static route and policy collection read (`worker.inventory`,
`worker.discovery`), the parsed-configuration types and the Check Point Gaia parser the compliance server needs
(`worker.configuration.core`, `.cp`), and three Panorama log classes (`worker.diagnostic`). Two small static helpers were
extracted instead of moving whole executors: `DfFreeSpace` (the `df -P` parser) and `GaiaHostnameLines` (the hostname line tests
and `parseHostname`); the old methods delegate, so behaviour is unchanged. Their tests moved with them; `inventory.Fixtures` and its
resources moved to `worker-core` test fixtures, with a shared `PanLogTestData`. `worker-compliance` is a new module (the
`worker.compliance` package) that depends on `worker-core` only. `ui2/MODULE_MAP.yaml`: the moved packages keep their owner module
and contract inside `worker-core` (longest prefix beats the shared `ui2/worker-core/`), `compliance` maps to `:worker-compliance`,
each module's `gradle_tests` follow the star, and each module's `src/modules/<m>/` API client maps to the module.
`WorkerStarFenceTest` (architecture-tests) fails when a `worker-<unit>` build file references another unit. `pretest_scope.py`
gained two advisory keys no runner reads yet (the runners are guarded paths of a later lane): `service_test_filters` (`--tests`
patterns for a service change that sits only in module-owned packages, widened along `ServiceModuleVerticalFenceTest.KNOWN_EDGES`)
and `frontend_related` (files for `vitest related` when a change sits only in `src/modules/<m>/`). Measure, compliance-only
evaluator change: Gradle tasks 6 (`:worker-configuration`, `:worker-devices`, `:worker-policy`, `:worker-operations`, `:app`,
`:architecture-tests`) -> 3 (`:worker-compliance`, `:app`, `:architecture-tests`). A policy-only worker change: 4 -> 3.

Step 5 as built, first lane (lane `q-20261209-0025-G2136-D01-mi2-step5-truth-sync-grants-c3`; PO approval 2026-12-09 00:20): `V363` replaces
`ui2_apply_module_role_grants()` (V261's body plus 103 table rows for the 65 tables created by V256..V362 and nine function rows; a new function name
was not possible because the in-cluster hook calls the old one) and maps the four `*_support_bundle` types to diagnostics in `ui2_job_module` (C-3: they
returned NULL, and the claim fence trigger refuses a claim without a module, so a support bundle job could not be claimed). Both replacements need the
`barrier-release` first line of `MigrationAdditiveFenceTest` (V297 precedent); they only add rows and one branch. Rule R1: a module role gets a table
when code in its own pod touches it, so a table owned by another unit but used only by service code is granted to `ui2_service` alone; the owning unit of
every table is in the migration header and in `ui2/architecture-tests/src/test/resources/module-role-grants/table-ownership.tsv`, which
`ModuleRoleGrantDecisionFenceTest` requires for every later table. UNKNOWN owners: none; two placements are by package only (`overview_attention_settings`,
`backup_deviation_settings`). `JobModuleMappingIntegrationTest` (real PostgreSQL) and `JobTypeModuleMappingTest` (app, no database) fail when a claimable
job type maps to NULL. Manifests: `57-policy-deployment.yaml` keeps `replicas: 0` (repair lane G2147: a module Deployment is created disabled and only
`module_deploy.py` or the ownership transfer scales it; live the policy pod runs with one replica and `module_deploy.py` keeps the live count on apply, so
the 0 applies only to a first creation after a rebuild; only the comment in the file changed);
`61-script-runner-deployment.yaml` keeps `replicas: 1` with a true-state comment: while the two broker Secrets are missing `ensure_script_runner()` applies
only the non-Deployment objects ("awaiting-broker-secrets") and `settle_targets()` leaves the absent workload out, so provisioning the Secrets is the
go-live act (the first ship that targets script-runner afterwards creates it). `CURRENT_STATE.md` no longer says the backup pod is at 0 replicas. Still open
from step 5: after a rebuild the policy Deployment is first created at `replicas: 0`, so the policy unit must be scaled again by `module_deploy.py` (open item, not
fixed here); backup B0 (read-only, the orchestrator) then B3; the D4 freeze of the roles design; the `ui2_script_runner` grant function lacks
`event_trigger_settings` (V363 grants it once when the role exists).

## 5. Product Owner decisions

The Product Owner answered D1-D7 on 2026-12-07. The engineering session received the answer from the PO assistant
session; it is recorded below. D2 and D5 override the synthesis recommendation. Nothing here authorizes a manifest,
migration, deploy, contract amendment or device write. Steps 1, 2, 3, 4a and 4b are released as sequential lanes, each
queued after the one before it.

| # | Decision | Recommendation (synthesis) | PO decision 2026-12-07 |
| --- | --- | --- | --- |
| D1 | Adopt the target topology of section 3 as the direction (amends the direction of `MODULE_PER_POD_PLAN.md`; supersedes Neon's 2026-11-23 six-workload consolidation) | Yes | **Adopted**: the section 3 topology, including `ui2-scheduler` and the future `ui2-change` |
| D2 | Failover and diagnostics: one operations pod now (Fable) or two pods and retire `general` (Neon, step 5 plan) | One pod now; split failover later when write credentials are scoped per pod or its drain measurably holds deploys | **Two pods** (`ui2-failover`, `ui2-diagnostics`); `general` retires. **PO override** of the recommendation |
| D3 | Write unit scope: policy writes only (Neon) or every class 3/4 write including static route R1 (Fable) | Every class 3/4 write, one guarded unit; class 1 `RB.x` stays in backup and failover, scheduled script writes stay in the script runner | **Every class 3/4 write in `ui2-change`**, including static route R1 (Fable's position) |
| D4 | Freeze `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` after the grant refresh for V253-V330 | Yes, before step 6 | **Yes**: freeze the per-unit DB roles design after the V253-V330 grant refresh |
| D5 | Persistence Gradle split now, or after steps 1-4 are measured | After measuring (threshold: more than 5 of 30 batches still full because of persistence) | **Split now**, as its own lane (step 4b) right after the step 4a mapping, with no measurement gate. **PO override** of the recommendation |
| D6 | Release the tool-only steps 1-2 and code-only steps 3-4 as lanes (guarded paths under `tools/delivery/`) | Yes, in order 1, 2, 3, 4 | **Yes, strictly sequential**: 1 -> 2 -> 3 -> 4a -> 4b, each lane queued after the previous one |
| D7 | Contract amendments to queue (none authorized by this document): §1 claim lists per V297 (failover 8, diagnostics 8 + 4 support bundles after C-3, backup 10), §1 role `operations` or a long-lived `general`, §1 new write role, §4 newer scheduled tasks, service replicas and strategy | Draft each with its step, not now | **Draft each amendment with its step as it arrives**; none is drafted up front |

Step 5 plan section 11 (`MODULE_STEP5_OWNERSHIP_TRANSFER_PLAN_2026_12_02.md`), answered under this topology:

| Q | Recommendation | Reviewers |
| --- | --- | --- |
| Q1 Role split | Three roles transfer separately: inventory, failover, diagnostics (D2 as decided) | Fable: two; Neon: three |
| Q2 Claim lists | Ratify the current mapping (V297, not V258): inventory 15, backup 10 with `credential_canary`, failover 8 (now includes `fgt_cluster_failover`), diagnostics 8; fix C-3 (support bundles return NULL from `ui2_job_module`) as a defect first | both: C-3 is live |
| Q3 Task owners | Policy chunk GC -> policy; `reconcileDispatches`, `expireResumeRequests` -> failover; `SystemLogRetentionPruner` -> diagnostics; catalogue the ~11 newer `@Scheduled` tasks before step 8 | both approve |
| Q4 Order and soak | Inventory, diagnostics, failover, then configuration collection, then compliance; three working days each including one nightly inventory and one nightly backup window | Neon's order, following D2 |
| Q5 Backup window | Backup already owns its row live; run B0 now, B3 after the inventory soak | Fable: B3 now; Neon: after inventory soak |
| Q6 DB roles | New pods start on `ui2_app`, switch in a separate rollout after the grant refresh; pool cuts (service 20 -> 16, general 10 -> 6) only after reading Hikari wait metrics | Fable: cuts moot with one new pod; Neon: approve |
| Q7 Credential provisioning | The agent on HOST-A under the 2026-09-24 decision, PO approval once per role, values never leave the host | both |
| Q8 Acceptance targets | PO names masked targets per transfer; failover execution stays UNVERIFIED without separate approval | both |
| Q9 Authorization references | One opaque reference per transfer and per DB role switch | both |
| Q10 Module map | Confirm `devices` as a code label; split `operations` into `failover` and `diagnostics` when the pods separate (D2); add `change` as a guarded module and `worker-compliance` as compliance's slice | Neon's position, following D2 |

## 6. What does not change

One repository, one image lineage and security gate order, one database, one Flyway sequence with `outOfOrder` off and
`MigrationAdditiveFenceTest`; the FROZEN runtime contract core (claim SQL, `module_runtime_control`, drain barrier,
endpoint admission and the fleet cap of ten, `Recreate` and one replica for device-contacting workers, no HPA);
`module_deploy.py` as the only rollout authority; fail-closed module-map defaults; nightly full suite and post-merge
full regression; `navModel.ts` as the single navigation list; the location of `FailoverExecutionService`; polling,
concurrency and command sets; AIView masking and the evidence laws.

## 7. UNKNOWN

Resident memory per pod and peak co-occurrence on HOST-A (eleven pods now, after D2); per-Gradle-module test
durations; causes of the 28 % lane rework; per-pod scoping of credential-store decryption (limits what the D2 split and
the write unit isolate); Hikari wait
metrics before any pool cut; masked acceptance targets (PO input).
