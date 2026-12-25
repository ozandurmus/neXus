# Test speed 2026-12-02: shard the HOST-A test run, size forks and vitest workers to the pod

## Status

DRAFT (engineering record, not a contract), 2026-12-02, lane `ops-test-speed-parallel-shards`. Built and tested
offline only: nothing was run on HOST-A, so every HOST-A number marked "after" is UNKNOWN until the first sharded run.
No device command, product schema, migration or product behaviour changes.

## 1. Measured before (batch D20261201-39 and the runs around it)

**Where the ship pretest actually runs.** The brief assumed the pretest runs in one ui2-test pod. It does not: in
D20261201-39 (`ship-D20261201-39.out`: "PRETEST ran") the pretest was `tools/delivery/ops/jt.sh` on the Mac. The HOST-A
path (`hosta_test_run.py`) is used only by the lane harness's `--carrier hosta`, and that carrier is switched off
(`GATE_CARRIER_OFF`, 2026-11-25). Moving the ship pretest to HOST-A is lane G1611's task (brief item 2b); this lane
makes the HOST-A path that both callers use faster and leaves `jt.sh` alone so the two lanes do not collide.

Phase wall times of the D20261201-39 pretest on the Mac, from the file times of its logs (`pretest-ship-*.out` created
22:50:47 and last written 23:11:08; `jt-*.log` created 22:52:41; vitest "Start at 23:03:56", "Duration 388.64s"):

| Phase (Mac, jt.sh) | Wall s |
|---|---|
| tools checks + ProjectPlanReaderTest | 114 |
| Java, full scope, 4 forks per module (Gradle start to vitest start, incl. compile and result scan) | ~675 |
| vitest, 367 files, 4477 tests (vitest's own "Duration") | 389 |
| tsc | ~43 |
| **whole pretest** | **1221** (the ship waited 790 s of it at the merge: the rest overlapped the preview) |

The rest of that ship (`ship-D20261201-39.log`): security pre-gate 624 s (parallel), preview 359 s of which
`preview_build_service` 132 s and `preview_db_copy` 180 s (`PREVIEW DB SOURCE: live reason=GOLDEN_MISSING`), deploy
561 s, e2e 83 s.

**Per module.** No run in the last weeks has a clean per-module record: the Mac carries 8 lanes (load average 47 to 78
while this was written) and Gradle reports only for the modules it re-ran. `test_shards.py measure <ui2-dir>` reads the
JUnit XML (first suite start to last suite end, forks overlapping). Values below are test-task wall seconds, without
compile time; "lowest fresh" is what `tools/delivery/test_shard_durations.json` holds as the packing weight.

| Module test task | Tests (2026-12-02) | 2026-11-23 Mac (3 pretests) | 2026-12-02 Mac (D20261202-13/-14, under load) | Lowest fresh (weight) |
|---|---|---|---|---|
| `:service:test` | 4766 | 106 / 148 / 205 | 283 | 283 |
| `:packet-analysis:test` | 440 | 251 | 4221 (load) | 251 |
| `:sanitizer:test` | 81 | 183 | 1265 (load) | 183 |
| `:worker:test` | 2484 | 157 / 206 / 214 | 713 (load) | 157 |
| `:ldap-adapter:test` | 43 | 17 | 85 | 17 |
| `:architecture-tests:test` | 88 | 9 / 19 / 43 | 13 | 13 |
| `:persistence:test` | 374 | 9 / 10 | 36 | 9 |
| `:job-engine:test` | 209 | 7 / 11 | 30 | 7 |
| `:capability-registry:test` | 71 | 3 | 71 | 3 |
| `:cli:test` | 136 | 3 / 4 | 60 | 3 |
| `:platform-core:test` | 439 | 2 | 150 | 2 |
| `:scheduler:test` | 1 | 0 | 0 | 1 |
| `:integration-tests:test` | - | HOST-A 2026-11-25: 321 s with a 4-core database (681 s at 0.5 core; Mac 296 s) | - | 321 |
| vitest | 4477 | - | D20261201-39: 389 s; D20261202-10..12: 174 to 177 s | 389 (not packed) |

Reading: four tasks carry the time (service, packet-analysis, sanitizer, worker) plus integration; everything else is
under 20 s. `:sanitizer:test` is 183 s for 81 tests in 10 suites, so one or two suites dominate it and forks cannot
shorten it; it is the floor of whichever pod gets it. The packing weights are relative, so the lowest fresh value per
module is the best available estimate of an unloaded run. Replace the file with a HOST-A measurement after the first
sharded run (`test_shards.py measure` on a pod's results is not possible from outside the pod; the per-shard
`duration_s` in the run's JSON `shards` list is the number to use).

## 2. Shards

`tools/delivery/test_shards.py` (pure) plans one run; `hosta_test_run.py` runs the plan, one ssh session and one Job
per shard, side by side, and merges the answers into the one JSON line its callers already read.

- **Units of work:** every Java test task of the scope (a full run is expanded to `:<module>:test` for every
  `ui2/<module>/build.gradle.kts` of the candidate except integration-tests: the same set `test -x
  :integration-tests:test` runs), plus `:integration-tests:test` when the run has an integration phase.
- **Packing:** longest first, each unit onto the least loaded Java pod (ties: lowest index; deterministic). Weights from
  `test_shard_durations.json`; an unknown task weighs `NEXUS_TEST_SHARD_DEFAULT_S` (60). Inside a pod the caller's task
  order is kept. The pod that gets the integration unit is the only one with the PostgreSQL sidecar.
- **vitest** gets a pod of its own (`NEXUS_TEST_VITEST_POD=1`); 0 keeps it beside the heaviest Java pod.
- **Merging (same pass/fail semantics):** per phase name the counts (tests, failures, errors, skipped) are summed, the
  duration is the longest (the pods ran side by side), the status is the worst, failed names are concatenated (cap 40,
  as one pod). The run passes only when every shard passes. A shard without a test verdict decides the run:
  NOT_CONFIGURED / IMAGE_STALE (exit 3, the caller runs on the Mac) before ERROR / TIMEOUT (exit 2); such a shard
  cancels the others (the run cannot pass), and a shard cancelled that way never hides the first one's reason. The
  flaky allowlist is unchanged: the HOST-A path has never re-run a failed test, the Mac paths (`jt_java_results.py`,
  the harness's `_flaky_ok`) still do.
- **Output:** the one-Job keys are unchanged (`status`, `reason`, `summary`, `queued_s`, `host_s`, `run` = the first
  shard's Job, `scope` = the caller's scope, so the harness's `scope_tasks_match` still holds); new keys `shards` (per
  pod: run, scope, status, timings, per-phase duration and test count) and `shard_plan`.
- **Fallbacks:** unreadable settings, durations or quota files, or a candidate whose module list cannot be read, give
  the one-Job run; `NEXUS_TEST_SHARDS=1 NEXUS_TEST_VITEST_POD=0` is exactly the former run.

### Quota arithmetic (one run)

Counted conservatively: every container of the pod, init containers included, summed (the admission counts less).
Java pod with database: runner 8 CPU / 12 Gi + sidecar 4 CPU / 2 Gi + password init 0.1 CPU / 64 Mi = 12.1 CPU /
14.06 Gi. Java or vitest pod without database: 8 CPU / 12 Gi. `python3 tools/delivery/test_shards.py quota` prints:

| Quota key | 2 Java pods (one with DB) + vitest pod | hard | 3 Java + vitest (refused) |
|---|---|---|---|
| requests.cpu | 3.55 | 8 | 4.55 |
| limits.cpu | 28.10 | 39 | 36.10 |
| requests.memory | 19.03 Gi | 24 Gi | 25.03 Gi (exceeds) |
| limits.memory | 38.06 Gi | 45 Gi | 50.06 Gi (exceeds) |
| limits.ephemeral-storage | 23.03 Gi | 30 Gi | 30.03 Gi (exceeds) |
| pods | 3 | 3 | 4 (exceeds) |
| count/jobs.batch | 3 | 6 | 4 |
| per pod vs LimitRange pod max (13 CPU / 15 Gi / 10 Gi) | 12.1 / 14.06 / 9.03 | | |

So **the default `NEXUS_TEST_SHARDS=3` runs as 2 Java pods + 1 vitest pod**: `pods: 3` (PO 2026-11-24) is the binding
limit, and memory would refuse a fourth full-size pod too. Without vitest, 3 Java pods fit (28.1 CPU, 38.06 Gi). The
plan is computed from the Mac checkout's `deploy/ui2-test/10-resource-quota.yaml`, `20-limit-range.yaml` and
`40-test-run-job.yaml`, so a quota or pod-size change moves N without a code change. `fit_shards` tries N down to 1 and
finally puts vitest back beside Java; `tools/tests/test_test_shards.py` checks every plan for N = 1..12 against the quota.

**Several runs at once** share the quota. A sharded run takes all three pod slots, so a second run's pods wait (the
namespace already behaved so for a fourth Job). Jobs are counted too (`count/jobs.batch: 6`): three harness slots ×
three Jobs would be nine, so the host side now waits, bounded by the run's deadline, while the API server answers
"exceeded quota" for a Job (`create_job`, TIMEOUT `quota_wait` when the deadline passes first) instead of failing.
With the carrier on, `NEXUS_HARNESS_HOSTA_SLOTS` (harness-gate.sh, default 3) could drop to 1 so runs queue on the Mac
instead of on HOST-A; not changed here (lane G1611 owns harness-gate.sh).

## 3. Gradle forks follow the pod's CPU limit

`ui2/build.gradle.kts`: `-Pui2.test.forks=N` still overrides everything; otherwise `-Pui2.test.cpuLimit=N` gives one
fork per CPU, at most `-Pui2.test.forks.max` (default 8); without a known limit (Mac, CI) the rule stays
`availableProcessors()/2` capped at 4. Heap per fork stays 768m. The Job passes the runner's own limit through the
downward API (`TEST_CPU_LIMIT`, `resourceFieldRef limits.cpu`), and `test_runner_pod.sh` divides it equally between
the phases that run in that pod (a Java shard: 8 forks; the Java + integration shard: 4 + 4, which is the memory shape
that already ran there; never below 1). Memory check for a Java shard: 8 × (768m heap + ~300m non-heap) + Gradle 1.5 GiB
≈ 10 GiB of the runner's 12 Gi limit.

**Image rebuild needed.** `ui2/build.gradle.kts` is part of the test-runner image fingerprint
(`test_runner_pod.sh --fingerprint`), so after this merges every HOST-A run answers IMAGE_STALE (exit 3: the caller
runs on the Mac) until the PO session rebuilds the image (`hosta_test_runner_image.py build --record`).

## 4. Preview database from a PostgreSQL TEMPLATE: not done

The 180 s `preview_db_copy` is not "fresh schema + masked data". `copy_database()` (tools/e2e/hosta_preview_e2e.py)
takes a read-only exported snapshot of the **live** `ui2-db-0` and restores it, with three filtered tables (audit 7
days, latest backup entries, named policy-chunk generations), into the preview's **own PostgreSQL pod** in the
preview's own namespace, which the teardown deletes. `CREATE DATABASE ... TEMPLATE` only copies a database inside the
same PostgreSQL cluster, so it would need either the template inside production's cluster (preview data and load in
production: refused by the isolation the preview exists for) or one long-lived cluster for all previews (a different
isolation model and a new security review). Neither is provably equivalent, so the copy is left as it is.

The per-day equivalent already exists: the **golden preview database** (docs/operations/PREVIEW_GOLDEN_DATABASE.md,
IMPLEMENTED) refreshes a copy once a night (`refresh-golden`) and a preview without new migrations takes it with
`pg_basebackup` instead of the live copy. D20261201-39 printed `reason=GOLDEN_MISSING`: no golden has ever been
promoted, so the nightly refresh is not running. Installing that nightly job on HOST-A (an operations step, not code)
is what removes most of the 180 s; its own doc records the timings to fill in.

## 5. vitest workers follow the pod

`ui2/frontend/vite.config.ts`: `UI2_VITEST_WORKERS` caps the pool (`maxForks`/`maxThreads`, min 1);
`UI2_VITEST_POOL` picks `forks` (vitest's default, kept) or `threads`. Unset, both stay vitest's defaults, so the Mac and
CI are unchanged. `isolate` stays on: each test file keeps its own module graph whichever pool runs it. In a pod,
`test_runner_pod.sh` sets the workers to its CPU share (8 in the vitest pod); vitest 2's own default is the host's
available parallelism minus one, which Node reads from the CPU affinity, not from the pod's CPU quota: on HOST-A up
to 15 workers in an 8-CPU pod (inferred from the code path, not measured). The pool kind stays `forks` (the Job sets no
`TEST_VITEST_POOL`): the threads pool was not compared on a quiet machine, and a forks → threads switch changes process
isolation (process.env, process.chdir, native modules), so it is left for a measured trial on HOST-A.

## 6. Before / after

| | Before (D20261201-39) | After |
|---|---|---|
| Ship pretest | 1221 s on the Mac (jt.sh), 790 s of it waited at the merge | UNKNOWN: the ship pretest still runs on the Mac until lane G1611 moves it to `hosta_test_run.py` |
| HOST-A run, full Java + integration + vitest | one pod, phases side by side; 2026-11-25: java 183 s + integration 321 s measured separately | UNKNOWN until the first sharded run after the image rebuild. Planned pods by weight: 661 s (sanitizer, worker + integration), 589 s (the rest), 389 s (vitest) as Mac-measured sums; inside a pod the Java and integration phases run side by side, so the first pod's wall is nearer max(321, 340) plus compile and the bundle build |
| Preview DB | 180 s live copy (GOLDEN_MISSING) | unchanged by code; the golden refresh removes it once it runs nightly |

Record the first real batch here: the run's `shards[].wall_s`, `shards[].phases[].duration_s`, `queued_s`, and the
ship's pretest wait.

## Settings

| Setting | Default | Where |
|---|---|---|
| `NEXUS_TEST_SHARDS` | 3 (clamped by the quota: 2 with vitest) | test_shards.py |
| `NEXUS_TEST_VITEST_POD` | 1 | test_shards.py |
| `NEXUS_TEST_SHARD_DURATIONS` | tools/delivery/test_shard_durations.json | test_shards.py |
| `NEXUS_TEST_SHARD_DEFAULT_S` | 60 | test_shards.py |
| `-Pui2.test.cpuLimit` | unset (pod: its CPU share) | ui2/build.gradle.kts |
| `-Pui2.test.forks.max` | 8 | ui2/build.gradle.kts |
| `-Pui2.test.forks` | unset (override) | ui2/build.gradle.kts |
| `TEST_CPU_LIMIT` | the runner's `limits.cpu` | deploy/ui2-test/40-test-run-job.yaml |
| `TEST_VITEST_POOL` / `UI2_VITEST_POOL` | unset = forks | test_runner_pod.sh / vite.config.ts |
| `UI2_VITEST_WORKERS` | unset = vitest default (pod: its CPU share) | vite.config.ts |
| quota, LimitRange, pod sizes | the manifests | deploy/ui2-test/ |

## 2026-12-26: the integration phase (migrated template database, parts by class)

### Measured before

The check ran `:integration-tests:test` as one unit, in the Java pod (4 forks beside Java): 1,264 to 2,284 s over the
last two days, median 1,685 s (harness logs); 2026-11-25 it took 321 s. To see where the time goes, the run summary now
carries, for the integration phase only, seconds per test class, the window from the first class start to the last class
end, and the seconds the fixture spent creating and migrating databases (summed over forks). One HOST-A run alone in its
pod (8 forks, database sidecar 4 CPU / 2 Gi), 242 classes, 1,062 tests:

| | Before |
|---|---|
| Phase | 1,236 s |
| Test window (the rest, 93 s: Gradle start and compile) | 1,143 s |
| Class time, summed over forks | 6,875 s |
| of which creating and migrating databases | 6,266 s (91 %) |
| Slowest class | `LogDetectionRepositoryTest` 493 s; median 12 s |

The classes already ran side by side in forks, each with its own database. The cost was that **every fixture migrated an
empty database from V1** (376 migrations, about 550 fixtures a run), all forks on one database server.

### Change 1: a migrated template database (`Ui2PostgresFixture`)

Each test JVM migrates one template from empty through the production runner and closes it to connections. A fixture
whose database no test has touched before its first `runFlyway()` gets `CREATE DATABASE ... TEMPLATE` of it, with the
database-level `CONNECT` grants replayed (a copy does not carry them; roles are cluster-wide and already exist). A test
that asks for the database first (a connection, data source, URL or name), or uses `createForMigration`, still gets an
empty database and a real migration. Every fixture still owns its own database. One difference: rows a migration seeds
carry the template's timestamps and generated ids, the same within one JVM.

### Change 2: parts by class (`test_shards.py`)

A whole-suite integration phase is split when at least two pods with a database fit the quota and the slot rules (two
for a lane or harness run, the whole quota for a pretest; vitest or the other phases may then share a pod with a part).
The Java tasks and other phases are packed first, then the classes longest first on their measured seconds
(`integration_classes` in `test_shard_durations.json`; an unmeasured class weighs the median). A part is applied in the
pod as class-file include or exclude patterns through a Gradle init script; no build file changes, so no image rebuild.
One part runs "everything except what the other parts name", so a class the plan does not know still runs. The merge
refuses a PASS in which a planned class has no report (`ERROR class_missing`). With one pod, a narrowed class list or a
narrow Java run the phase stays one unit. `NEXUS_TEST_INTEGRATION_PARTS=1` turns the split off.

### Measured after

`hosta_test_run.py --java none --integration`, the same day, both changes, two parts:

| | Before | After |
|---|---|---|
| Integration phase | 1,236 s (one pod) | 288 s (longer of two pods; the other 268 s) |
| Creating and migrating databases, summed over forks | 6,266 s | 721 s |
| Class time, summed over forks | 6,875 s | 1,983 s |
| Tests / classes reported | 1,062 / 242 | 1,062 / 242 |

The two changes were not measured apart. In a harness run a part can share its pod with Java or vitest (4 forks
instead of 8), so the phase there will be longer than 288 s; that case is UNKNOWN until the first such run. No quota,
pod size or slot rule changed.

