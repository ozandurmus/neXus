# HOST-A test namespace: heavy lane tests on HOST-A instead of the Mac

## Status

DRAFT, 2026-11-24 (PO request, lane `p1-delivery-hosta-test-namespace`). Built and tested offline only. Nothing has been
applied to HOST-A. The first real run is done by the PO session, which answers the questions in the last section. This
document adds no device command, no product schema and no product write. It is test equipment beside the product.

## Why

PO 2026-11-24: HOST-A has 16 cores, about 30 % in use, and 60 GB of memory, with 48 GB free. The Mac runs up to three
lanes, the ship pretest and `main-green` on 32 GB. The plan the PO approved on 2026-11-24 includes a lane harness whose
report replaces the ship pretest for the same tree, and it moves heavy Java and integration tests to a HOST-A test
namespace. This document covers that second item. The harness is a separate lane and calls this tool.

## What runs where

| Step | Where | Tool |
|---|---|---|
| Diff scope (which `:module:test` tasks) | Mac | `tools/delivery/pretest_scope.py`, unchanged |
| Ship the candidate | Mac → HOST-A over the existing SSH path | `tools/delivery/hosta_test_run.py`: `git bundle` of one temporary ref, as `tools/security/hosta_security_pregate.sh` does |
| Check out and verify `commit` has `tree` | HOST-A, private temp directory | `tools/delivery/hosta_test_run_remote.py`, sent as the ssh command text from the Mac's checkout. It is never installed on the host and never taken from the candidate |
| One Job, namespace `ui2-test` | HOST-A k3s | template `deploy/ui2-test/40-test-run-job.yaml` (from the Mac's checkout) |
| Scoped or full Java, `:integration-tests:test` against a PostgreSQL 16 sidecar, optional vitest | test pod, no network | `tools/delivery/test_runner_pod.sh` and `TestRunSummary.java`, copied into the pod from the Mac's checkout |
| Sanitized JSON summary and exit code | pod → host → Mac | one `TESTRUN_SUMMARY` line, then one `RESULT` line, then one JSON line on the Mac. The pod, the host and the Mac each validate it |
| Test-runner image, built once | HOST-A `ui2-build`, the existing kaniko path | `tools/delivery/hosta_test_runner_image.py build --commit <loaded context> --record`, `ui2/Containerfile.test-runner` |

Only the candidate's committed `ui2/`, `docs/operations/sql/` and `deploy/ui2/` enter the pod (the last because
`DatabaseRoleGrantMatrixIntegrationTest` runs the in-cluster hook SQL it reads from `deploy/ui2/10-configmap.yaml`). No host-local config, cache or
credential does. Raw Gradle and vitest output stays in the pod's emptyDirs and is gone when the pod is deleted.

### Exit codes (Mac)

| Exit | Status | Caller action |
|---|---|---|
| 0 | `PASS` | Accept the result for this tree |
| 1 | `FAIL` | A test or compile failure in the candidate. Return the failed names to the lane |
| 2 | `ERROR` / `TIMEOUT` | Runner, host or transport problem, not the lane's fault. Run it once more; never on the Mac (PO 2026-12-09) |
| 3 | `NOT_CONFIGURED` / `IMAGE_STALE` | The host cannot run this tree yet. The PO session rebuilds the image; never run it on the Mac (PO 2026-12-09) |

The output JSON carries `status`, `reason`, `run`, `commit`, `tree`, `scope`, `wall_s`, plus `queued_s` and `host_s`
when the host answered. When the pod ran, it also carries `summary.phases[]` with `name`, `status`, `reason`,
`exit_code`, `duration_s`, `tests`, `failures`, `errors`, `skipped`, and `failed`: at most 40 entries, each
`Class.method (ExceptionSimpleName)` or `file > title` in a closed character set. Failure messages never leave the pod;
the exception's simple class name does (a code identifier), so a timeout, a bind error or a missing file reads differently
from a failed assertion.

## Capacity

| Limit | Value | Where |
|---|---|---|
| Namespace CPU requests | 10.667 cores (8 before class 52) | `10-resource-quota.yaml` |
| Namespace memory requests | 48 GiB (32 before 2026-12-24); the node can allocate 60 GiB, everything else requests about 13 | same |
| Concurrent test pods | 6 (4 before 2026-12-24, 3 before class 52). A seventh Job's pod waits for quota. Lane and harness runs hold 2 of them, more while the host has room and no pretest runs (see "Room on the host") | same, `pods: "6"` |
| One pod, maximum | 13 CPU burst (runner 8 + database 4), 8 GiB, 10 GiB ephemeral. Six always fit | `20-limit-range.yaml`, `10-resource-quota.yaml` (`limits.cpu` 78) |
| Runner container | request 1 CPU / 6.75 GiB, limit 8 CPU / 6.75 GiB. The java, integration and vitest phases share it (see "Phases run side by side") | `40-test-run-job.yaml` |
| PostgreSQL sidecar (integration only) | request 500m / 1 GiB, limit 4 CPU / 1 GiB. Measured 2026-11-25: 681 s at 0.5 core, 321 s at 4 cores (Mac 296 s) | same |
| Time | `--timeout` 300 to 3600 s, default 2700, counted from the creation of the Job (2026-12-24). The host side stops 60 s earlier and the Job's `activeDeadlineSeconds` 30 s before that | `hosta_test_run.py` |
| Waiting for a pod | 90 minutes per call (`QUEUE_WAIT_MAX_S`), then `TIMEOUT queue_timeout`; not part of the time above | `hosta_test_run_remote.py` |

Production always wins. PriorityClass `ui2-test` is -1000, below `ui2-low` (-100), below the default (0) and below every
production class. Its `preemptionPolicy` is `Never`. Under memory pressure the kubelet evicts a test pod first, and
the run reports `ERROR preempted`.

## Isolation

- **Network.** `default-deny` covers ingress and egress for every pod in the namespace. The only egress allowed is
  in-namespace PostgreSQL pods (TCP 5432; today the database is a loopback sidecar, so this rule only keeps a future
  Service form working) and the cluster registry in `kube-system` (TCP 5000). There is no DNS, no build proxy, no
  namespace `ui2`, no product database, no device and no internet. Image pulls are made by the node and are not affected.
- **No Secrets.** The quota allows zero Secrets, Services, PersistentVolumeClaims, NodePorts and LoadBalancers. The
  throwaway database password is generated by an init container into a memory emptyDir. PostgreSQL listens on
  127.0.0.1 only.
- **Identity.** ServiceAccount `ui2-test-runner` mounts no token, and no Role or RoleBinding names it. kubectl runs
  only on the host side, as the deploy account.
- **Pod hardening.** Pod Security `restricted` is enforced on the namespace. Every container runs non-root (999)
  with a read-only root filesystem, `allowPrivilegeEscalation: false`, all capabilities dropped and seccomp
  `RuntimeDefault`. Nothing uses hostPath or host namespaces.
- **What the candidate controls.** The candidate controls only the test code and source inside the pod. The Job
  template, runner script, summary program and host-side script all come from the Mac's checkout (the ship runs
  main's copy), as the security pre-gate does.
- **Offline dependencies.** The test-runner image carries the Gradle distribution, a read-only Gradle dependency cache
  (`GRADLE_RO_DEP_CACHE`, shared by concurrent pods without lock contention) and `node_modules`. Gradle runs with
  `--offline`. Each pod's writable `GRADLE_USER_HOME` is an emptyDir. The PO asked for a "Gradle cache volume". It is
  in the image, not in a PVC: a PVC would need a seeding pod with proxy egress in this namespace, which default-deny
  forbids.
- **Staleness.** The image records a fingerprint of every dependency-defining file: build scripts, lockfiles, the
  version catalog, verification metadata, the wrapper properties and the frontend `package*.json`. A tree with a
  different fingerprint answers `IMAGE_STALE` and runs nothing.

## Phases run side by side

`test_runner_pod.sh` first builds the frontend bundle once, then starts the java, integration and vitest phases
concurrently and waits for all of them (2026-11-25: java 183 s then integration 321 s in sequence made 551 s; the target
is under 6 minutes).

- **Bundle step.** The pod runs Gradle with `-PfrontendPrebuilt=true`, which skips `frontendCi` and `frontendBuild`; the
  image has `node_modules` but a fresh workspace has no `frontend/dist`, so `:service:processResources` packaged no
  `static/` and `FrontendBundleFreshnessTest` failed on HOST-A while passing on the Mac. Whenever a phase packages
  `:service` (a full run, the integration phase, or `:service:test` in the scoped tasks) the pod runs `npm run build`
  (`tsc --noEmit && vite build`, offline) first. A failed build answers `ERROR frontend_build` with no phase (exit 2: run
  the same scope on the Mac, which shows the compiler output). The product test is unchanged and really runs.
- **Build and time-shift phases (class 53, 2026-12-11).** No check of any kind runs on the Mac any more: `--build`
  (`TEST_BUILD=1`) makes the bundle step the phase `build` (a failed build is that phase's `FAIL`, named `npm run build`,
  and nothing that needs the bundle runs after it), and `--time-shift FILES --time-shift-days N` (`TEST_TIME_SHIFT_*`)
  runs the lane's changed vitest files once more with `NEXUS_TEST_CLOCK_SHIFT_DAYS=N` as the phase `time_shift`.
- **Separate project directories and caches.** The java phase runs in `ui2/`, the integration phase on a copy,
  `ui2-it/` (taken after the bundle exists), each with its own `GRADLE_USER_HOME` (`/gradle-home/java`,
  `/gradle-home/integration`). Two Gradle builds in one project directory would share `build/` outputs and `.gradle`
  locks. The shared read-only dependency cache is unaffected. When only one Gradle phase runs, no copy is made.
- **Reporting.** Every phase writes its own result line (exit code, own duration, reason, report paths); the lines are
  collected in the fixed order java, integration, vitest, so the summary keeps its shape and per-phase `duration_s`.
- **Memory.** The runner limit is 6.75 GiB (was 6): the largest allowed with the 1 GiB database and the one-shot init
  container inside the 8 GiB pod maximum. Two Gradle builds and their test workers are the new peak. Measure it (question 11).

## Failure modes

| Failure | Answer | Cleanup |
|---|---|---|
| No `~/.config/nexus/test-runner-image`, or no namespace | `NOT_CONFIGURED` (3) | No Job was created |
| Dependency files changed since the image | A lane image for the tree's dependency fingerprint is built on HOST-A (or taken from the cache) and the Job runs again from it; only when that is impossible `IMAGE_STALE` (3) with a `lane_image_*` reason (see "Lane test images") | Job deleted |
| Image pull error | `ERROR image_pull` (2) | Job deleted |
| Database sidecar or password init fails | `ERROR database` (2) | Job deleted |
| No pod free (quota or lane maximum) | `WAIT` lines, then `TIMEOUT queue_timeout` (2) after 90 minutes | No Job; a lane or harness run keeps its place for 10 minutes |
| Pod evicted or preempted | `ERROR preempted` (2) | Job deleted |
| Gradle cannot resolve offline | `ERROR offline_miss` (2), so the image needs a rebuild | Job deleted |
| Compile error in the candidate | `FAIL compile` (1) | Job deleted |
| Frontend bundle does not build (`tsc` or `vite`) | `ERROR frontend_build` (2), no phase. Run the scope on the Mac | Job deleted |
| Missing, duplicate or invalid summary line | `ERROR no_summary` (2) | Job deleted |
| Integration test skipped (no database carrier) | that phase `FAIL` | Job deleted |
| Session deadline (counted from the Job's creation) | `TIMEOUT session_deadline` (2) | The session closes, so the host side deletes the Job. A bounded second ssh call deletes it by name |
| SIGHUP/INT/TERM on the Mac | `ERROR interrupted`, exit 128+signal | The same two cleanup paths. The temporary ref is always removed |
| ssh session lost | The host side's next heartbeat write fails | The host side deletes the Job and its temp directory |
| Host side killed outright | — | The Job's `activeDeadlineSeconds` and `ttlSecondsAfterFinished: 600` bound it |

## Applying it (PO session, not this lane)

1. Copy `deploy/ui2-test/00..30-*.yaml` to HOST-A and `kubectl apply` them. They create the namespace, PriorityClass,
   ServiceAccount, quota, LimitRange and NetworkPolicies. `40-test-run-job.yaml` is a template and is never applied.
2. After a deploy, run `python3 /opt/nexus/tools/delivery/hosta_test_runner_image.py build --commit <deployed sha>
   --record` once. This needs a deploy that carries this lane, so the context claim holds `ui2/Containerfile.test-runner`.
3. On the Mac: `python3 tools/delivery/hosta_test_run.py --repo <worktree> --java scoped --integration`.
4. Wiring it into the lane harness and the ship runner (`~/Codo/ops-scripts/`) is the PO session's work. When this
   tool exits 2 or 3, the caller runs the same scope on the Mac.

## Measured questions (first real run, PO session)

1. Bundle size and transfer time. The bundle carries the full history, as the pre-gate's does. If it is slow, a thin
   bundle against the host's deployed commit is the next step.
2. Does the UBI 9 `nodejs:22` module install on the pinned JDK base through the build proxy? Does the image build
   finish within its 3600 s deadline, and how large is the image?
3. Does the seed init script (`tools/delivery/test_runner_seed.init.gradle.kts`) cover every artifact? Run one full
   Java and one integration run, and count `offline_miss` answers. Does the read-only cache serve plugin resolution?
4. Does any test need DNS or another network path that default-deny blocks, for example `InetAddress.getLocalHost`
   or a test binding a non-loopback address?
5. Do the `:service` tests pass with `-PfrontendPrebuilt=true` and no built `frontend/dist`? The CI integration job
   builds the frontend first.
6. Wall time for scoped Java, full Java, integration and vitest at 2 CPU, compared with the Mac pretest (8 to 10
   minutes). Is 2 CPU per runner the right size, or does it need fewer, larger pods?
7. Does vitest run from the symlinked, read-only `node_modules`? Vite's `cacheDir` is `.cache/vite` inside the
   writable workspace.
8. Production impact while three test pods run: service p95 latency and worker job durations in `ui2`, with no
   eviction of production pods.
9. Should the registry egress rule stay? The pods do not use it today. It is in the manifest because the PO's
   specification names it.
10. Does a reference from a previous image survive a registry garbage collection (`~/Codo/ops-scripts/reg-gc.sh`)?
    If not, the recorded reference must be protected.

### Answers from the first HOST-A runs (2026-11-25), and the fixes of the `fix-ui2-test-env-failures` lane

Four tests failed on HOST-A that pass on the Mac. The pod keeps no failure messages, so each cause below is read from
the test and the runner files, not from output; where that is not enough it says so.

- **Question 4, network (answered).** No test needed a path the default-deny policy blocks. `AdfsSamlAuthenticationTest`
   (`initializationError`) booted the whole application, which opens the fixed machine port 8086
   (`MachinePortConfiguration`); `HttpSurfaceCharacterizationTest` owns 8086 and boots in another Gradle fork at the same
   time, so whichever starts second fails to start. It passed in the third run because the forks did not overlap. Not a
   network block: the sweep test already removes that connector for the same reason, and the ADFS test now does too
   (`dropMachineConnector`). The test asserts exactly what it did.
- **Question 5, frontend bundle (answered).** No: with `-PfrontendPrebuilt=true` and no `frontend/dist`,
   `FrontendBundleFreshnessTest.packagedFrontendCarriesAStringFromCurrentSource` fails. Fixed by the bundle step above;
   it is the CI integration job's "build the frontend first", done inside the pod.
- **Hook SQL file.** `DatabaseRoleGrantMatrixIntegrationTest.inClusterHookSqlCreatesNoLoginRolesAndTheGrantStatementRuns`
   reads `deploy/ui2/10-configmap.yaml` from the repository root; the pod copied only `ui2/` and `docs/operations/sql/`.
   Fixed: `deploy/ui2` is in the archive. No database privilege was involved: the sidecar's `postgres` user is the same
   superuser as the CI service container's.
- **Broker role.** `ScriptRunnerDatabaseRoleIntegrationTest.theBrokerRoleRunsItsWholeDatabasePathAndReachesNothingElse`
   creates `ui2_script_runner` itself, after the migrations. V261 grants `EXECUTE` on `ui2_job_owner_valid` (revoked from
   PUBLIC) to that role only `IF EXISTS` at migration time, so on a fresh server the heartbeat is denied. On the Mac the
   persistent PostgreSQL still had the role from an earlier run, so it passed there. The live server has the role from
   the in-cluster hook before any migration. Fixed on the runner side: the sidecar's first start creates the role
   `NOLOGIN` (init SQL written by the `db-password` init container into `/docker-entrypoint-initdb.d`). The test itself
   stays order-dependent on a bare server; a fixture that creates the role before migrating would remove that, and is
   product-test work, not runner work. This cause is deduced from the SQL, not from a failure message: confirm it in the
   next run (the failed name now carries the exception class, expected `PSQLException`).
- **`AiviewRawVersusMaskedSweepTest.noSeededRawValueSurvivesInAnyAiviewGetBody`.** Cause **not established offline**.
   It differs from the Mac in two environment facts: no frontend bundle on the classpath (this test, unlike
   `HttpSurfaceCharacterizationTest`, has no fixture-bundle fallback) and the default-deny network. The first is now
   removed by the bundle step. The second can only matter if a GET route opens a connection to a seeded address
   (`192.0.2.x`, dropped silently, so no fast refusal as on the Mac), which would show as an `HttpTimeoutException`.
   The failed name now carries the exception class: `AssertionFailedError` means the sweep's content checks failed
   (leak, coverage or refusal sets), `HttpTimeoutException` or `ConnectException` means the network.
   Re-run once with the bundle step before opening anything further.
- **Named environment exclusions.** None needed: no test in the four had to be excluded from a no-network pod. If one
   is ever excluded, it must be reported as a named exclusion in the summary, never as a pass.
- **New question 11, memory and wall time of the concurrent phases.** For the next run: peak resident memory of the runner container
  with java and integration side by side, and the wall time of the whole run (target under 6 minutes; the integration
  phase alone was 321 s at a 4-core database, so the floor is that plus the bundle build).

### HOST-A-only failures with three pods at once (2026-11-25, `fix-hosta-vitest-icu-and-aiview-timeout` lane)

- **vitest, 54 failures in the backup screens.** Cause (from the files, not output): the image installs the UBI 9
  `nodejs:22` module with `install_weak_deps=0`. That Node is small-icu (English only); its locale data is the separate
  `nodejs-full-i18n` package. The product formats every stamp with `Intl.DateTimeFormat("sv-SE" / "en-GB" / "en-CA",
  {timeZone: "Europe/Istanbul"})`, which then falls back to en-US shapes (`10/18/2026, 06:49` for `2026-10-18 06:49`).
  Fixed in the image: `nodejs-full-i18n` installed, `NODE_ICU_DATA` set, and the build fails unless Node formats a product
  stamp (IMAGE REBUILD NEEDED). The Job pins what CI has: `TZ=UTC`, `LANG=C.UTF-8`. Fake timers are not the cause: the
  failing assertions are stamp shapes, not timeouts.
- **`AiviewRawVersusMaskedSweepTest`, `HttpTimeoutException`.** The sweep GETs every route in sequence, each with a 30 s
  request timeout (the 10 s connect timeout would show as `HttpConnectTimeoutException`). The runner requests 1 CPU and
  shares it with the java and vitest phases, so with three pods one answer took more than 30 s. Fixed on the runner side:
  the Job sets `UI2_TEST_HTTP_TIMEOUT_S=180` (bounded 30..600 by the test; the Mac and CI keep 30 s). The sweep checks
  the same routes, values and coverage. The CPU request was not raised: that would take CPU share from production
  under contention, which is a PO call.

## Lane test images (ship failure class 41)

Class 28 keeps the image current with main. A lane whose own diff changes a dependency file (`ui2/frontend/package*.json`,
`ui2/**/build.gradle.kts`, lock files, `requirements-dev.txt`; the set `test_runner_pod.sh --fingerprint` hashes) used to
be answered `IMAGE_STALE` every time and ran on the loaded Mac.

- **Decision** (`hosta_test_run_remote.py`, host side): the tree's dependency fingerprint (same files and text as the pod
  script, read from Git objects) is hashed to a key. A cached lane image for the key is used first; otherwise the run
  starts from the recorded image and, when the pod answers `IMAGE_STALE`, one lane image is built for the key and the Job
  runs again from it. The recorded image of main is never changed or replaced.
- **Build** (`hosta_test_runner_image.py lane-build`, the deployed checkout's copy): own claim, loader and kaniko Job per key
  in `ui2-build` (never the deploy's `ui2-build-context` claim), the lane's `ui2/` and `requirements-dev.txt` plus the
  deployed checkout's `ui2/.gradle-home`, `ui2/.ca`, build recipe and runner scripts; pushed to
  `nexus-ui2-test-runner-lane` (so the nightly prune of the main runner repository never counts it). All three objects are
  deleted on every path out.
- **Bounds**: the build is bounded by 1200 s (the deploy hook's rebuild bound) and never takes the last 900 s of the run's
  deadline; below 300 s there is no build. One build per key at a time (a lock beside the cache); the other shards wait for
  it and reuse the result; a failed build is not repeated for 10 minutes. Test timeouts are unchanged.
- **Fallback**: no tool, a failed or timed-out build, no time, a still-stale or unpullable lane image: `IMAGE_STALE` with
  `lane_image_tool_missing | lane_image_build_failed | lane_image_build_timeout | lane_image_no_time |
  lane_image_wait_timeout | lane_image_still_stale | lane_image_unavailable`; the harness runs the phases on the Mac and
  names the reason in the report. Each reason is also a line in `~/.config/nexus/lane-test-images/lane-image.log`.
- **Not done**: a `package.json` change outside the dependency blocks still changes the fingerprint (it hashes the raw
  file). An exact exclusion would change the fingerprint text the existing image was seeded with and make every run stale
  until a rebuild, and lifecycle scripts (`postinstall`) live in the same `scripts` block as the build scripts.

## Amendment 2026-12-10: ship pretest priority and the lane pod reserve (ship failure class 52)

Status: IMPLEMENTED, tests on HOST-A. The namespace objects are applied by the orchestrator after the ship; nothing here is
applied by the lane.

**Problem.** D20261210-05's pretest waited 68 minutes with `pod_not_started` and the ship failed INFRA: lane runs, harness
gates and the pretest competed for three pods, and nothing ranked them.

**Why a PriorityClass alone cannot fix it.** The namespace ResourceQuota is checked when a pod is created. A pod the quota
refuses does not exist, so it is not in the scheduler's queue and no priority or preemption can move it ahead of the pods
that hold the quota. Priority only orders the scheduler's queue and the eviction order of pods that already exist. So the
fix has two parts: the class (below) for what priority can do, and a reserve (next) for what it cannot.

**Origin.** Every Job and its pod carry `nexus-test/origin: lane | harness | pretest` (`40-test-run-job.yaml` ships `lane`;
`hosta_test_run_remote.py render_job` sets the run's value). `hosta_test_run.py --origin` (or `NEXUS_TEST_ORIGIN`; default
`lane`) chooses it and the result line repeats it as `origin`. The callers set it by environment, so a candidate tree that
predates the label ignores it instead of failing on an unknown argument: `jt_hosta.py` (the ship pretest) sets `pretest`,
`harness-gate.sh` sets `harness` for its harness run, everything else is a `lane`. The orchestrator counts pods with
`kubectl -n ui2-test get jobs -l nexus-test/origin=<origin>`; a Job from before the label has none and counts as a lane's.

**Priority.** `01-priority-class.yaml` adds `ui2-test-ship` at -500: above `ui2-test` (-1000) and below `ui2-low` (-100), the
default (0) and every production class. `preemptionPolicy` stays `Never`: a preempted lane run dies mid-way and is only
repeated, so nothing is gained by it. A `pretest` Job names `ui2-test-ship`; `lane` and `harness` Jobs keep `ui2-test`.
The class is cluster-scoped and not applied until the orchestrator does it, so before that the host side checks that the
class exists (`settle_priority`) and a pretest Job falls back to `ui2-test` (its label is kept): the pretest is slower for
that window, never refused.

**Reserve.** `create_job` holds a `lane` or `harness` Job back while two such Jobs are unfinished (`LANE_POD_MAX`,
`NEXUS_TEST_LANE_PODS`, 1..8). The count is the unfinished Jobs by label, taken under a file lock
(`~/.config/nexus/test-origin-gate.lock`) that also covers the create, so two host-side sessions cannot both take the last
slot; without the lock file the check still runs, only unserialized. A count that cannot be read counts as 0 (fail open:
the namespace quota still bounds the run). A `pretest` Job is never held back by this rule. With four pods, a pretest
therefore always finds at least two free and gets the rest as lane runs finish. `hosta_test_run.py` also plans a lane or
harness run for those two pods (`shard_quota`), so it does not ask for shards it would have to wait for: a lane run with
vitest is one Java pod plus the vitest pod, a pretest keeps three Java pods plus the vitest pod.

**Room on the host (PO 2026-12-24: as many pods as Overwatch does not notice).** Measured over 54 lanes since 2026-12-23: a
lane took 68 minutes in the median, about 80 % of all lane time was waiting for a test, and about two thirds of a test
run's time was waiting for one of the two lane pods, on a host about 60 % idle. Without a pretest, lane and harness runs
may now hold up to 4 pods (`LANE_POD_BURST`), a short run (`short_run`: no full Java build, whole integration suite, vitest
or time shift) one more. Every pod above the first two needs room (`host_has_room`): 1-minute load below the core count,
20 GiB memory available, 90 s since the last pod added this way; what cannot be read is no room. While a pretest runs, all
test pods together stay at 4, as before. The quota is 6 pods with limits x 1.5; it bounds the namespace and no longer
decides alone. A test pod now requests 250m CPU per container, so production and preview get the cores first under
contention; its limits are unchanged. Back out: `NEXUS_TEST_LANE_PODS` keeps its meaning, `LANE_POD_BURST = 2` restores the
fixed limit.

**Order of waiting runs (2026-12-24).** A free place went to whichever waiting run looked first, so one check waited about 70
minutes while later runs passed it. A waiting lane or harness Job now holds a ticket file (`test-waiting/`, named by the time
the wait began, renewed on every look) and only the oldest live ticket may take a place. A ticket not renewed for 60 s belongs
to an ended session and holds nobody back. The pretest is outside this order, and so is the extra place of a short run. A run
started from an older checkout has no ticket and does not follow the order.

**A cut run keeps its place (2026-12-24).** Measured: a lane's shell tool killed a waiting call after 20 minutes and the
restart waited 23 minutes more at the end of the line. A lane or harness run that is cut while it waits (or ends as
`queue_timeout`) parks its ticket in `test-parked/` (a run of an older checkout does not see it there). The next call for the same origin, commit tree and scope takes over the place and the
waiting time (`taken_over_s` in the result line); nobody else can, and the rename is atomic, so only one call gets it. A
ticket nobody takes over is removed after 10 minutes and never holds a later run back. A ticket file that cannot be read
is not taken over: the run waits as any new one. While it waits the caller prints on stderr, at once and then at least
every minute, `[hosta-test] <run> waiting for a test pod: place N in line, M min waited`. The time limit of the run starts
with its Job, so waiting does not use it up.

**Passed shards (2026-12-24).** The lane harness gives both of its HOST-A tries one `--passed-shards` file. A shard that
passed is not run again for the same tree and shard scope: its result and run name are taken over, for up to 2 hours.
A failure is never taken over.

**Quota 3 -> 4.** `pods` 4; `requests.cpu` 8 -> 10667m, `limits.cpu` 39 -> 52, `requests.memory` 24 -> 32 Gi, `limits.memory`
45 -> 60 Gi, ephemeral 30 -> 40 Gi (all x 4/3). The LimitRange pod maximum is unchanged (13 CPU, 15 GiB, 10 GiB), so four of
the largest pods still fit. Headroom: HOST-A has 16 cores and about 40 GB of memory free; the requests (10.7 cores, 32 GiB)
stay under that, and the limits are burst ceilings as before (production keeps winning through the priority classes).
`count/jobs.batch` stays 6 (the host side deletes its Job when the run ends), the default-deny NetworkPolicies, the zero
Secret/Service/claim limits and the pod security settings are unchanged.

**Applying it (orchestrator, after the ship).** `kubectl apply -f deploy/ui2-test/01-priority-class.yaml
deploy/ui2-test/10-resource-quota.yaml deploy/ui2-test/20-limit-range.yaml`.

**Not done.** No preemption of a running lane Job by a waiting pretest. The cap is soft in one way: a lane Job already
running when the cap is reached is never stopped.
