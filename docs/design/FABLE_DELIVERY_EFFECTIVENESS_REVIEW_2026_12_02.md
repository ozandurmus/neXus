<!-- Fable consultation 2026-12-01T22:04:40Z, model claude-fable-5-1; unaltered output -->

Kaynak okuması tamam; şimdi tasarım belgesini yazıyorum. Belge, danışma betiği tarafından `docs/design/` altına yazılacağı için depo kuralı gereği İngilizce; sohbet notu sonda Türkçe.

# Delivery effectiveness review: Overwatch AI-lane pipeline (write -> test -> ship -> live)

Status: REVIEW (independent, read-only), 2026-12-02. Reviewer: Fable, acting as neXus product and systems architect. Authority: none; evidence for a PO decision. Inputs: the brief `docs/design/DELIVERY_EFFECTIVENESS_REVIEW_BRIEF_2026_12_02.md`, the pipeline code under `tools/delivery/`, `tools/e2e/`, `tools/security/`, `deploy/ui2-test/`, `.github/workflows/validation.yml`, and the two design records named in the brief.

## Part A. Measured facts (brief + repository)

### A.1 Lead-time decomposition (2026-12-01, 38 shipped items)

| Stage | median | share of median total |
|---|---|---|
| agent writes lane | 28 min | 3.5 % |
| harness | 17 min | 2.1 % |
| B-review | 1 min | 0.1 % |
| ship-queue wait | 392 min | 49.5 % |
| batch (ship) | 49 min | 6.2 % |
| total lane start -> live | 792 min | 100 % |

Medians do not sum. The gap between the stage medians (487 min) and the total median (792 min) is time items spent in states the table does not name: held, returned, re-queued after a failed batch, deferred, or waiting for a port or fix lane. That hidden state is itself a finding.

### A.2 Ship capacity and its consumers

- Two batches may be in flight, but the second starts only after the first has merged (`tools/delivery/ops/ship-runner.sh:282-293`). The merge and deploy are serialized by one deploy lock (`tools/delivery/standalone_orchestrate.py:1428-1433`, `:1688-1690`).
- One batch D20261201-39: pretest 790 s, security pregate 624 s, preview 359 s (all three parallel), then PR checks, merge, image build, security gate, deploy, e2e image wait 521 s, prod e2e 81 s. Critical path before merge is the pretest (790 s). After merge the chain is serial.
- 15 batches failed between 16:00 and 24:00 on 12-01. Each occupies the pre-merge slot for 25-50 min. A failed multi-item batch is retried once if no file blames a lane, otherwise split to single ships (`ship-runner.sh:197-221`), so one failed batch of n items becomes up to n more ships.
- Ship windows: merge and deploy hold in hours 00/02/06/12/18 and from :40 of the hour before (`tools/delivery/ops/shipq3.sh:42-45`). The code's own comment says the collection jobs the hold protects run with p95 of 2 minutes (`shipq3.sh:38-40`). The hold is 60 min + 20 min per window, about 6.7 h/day, 28 % of the day with no merge or deploy.
- A batch gathers for up to 3 minutes while lanes still run (`ship-runner.sh:303-305`); `ONE_BY_ONE` forces batch size 1 (`ship-runner.sh:306-307`).

### A.3 Where the same tests run more than once

- Harness `lane` profile runs `live_tooling_regression`, `java_scoped`, `frontend_build/tsc/vitest`, `integration` (`tools/delivery/checks.yaml:174-221`).
- Pretest reuse requires every item's harness report to be a PASS for the exact shipped tree. A multi-item batch is a new tree, so "in practice it runs the pretest" (`tools/delivery/ops/pretest_reuse.py:13-15`). With batch size 5-10 the reuse path is effectively dead; the Java suite runs a second time in `jt.sh` (`tools/delivery/ops/jt.sh:46`).
- GitHub `validate` runs the full `unitTest architectureTest` a third time on the PR (`.github/workflows/validation.yml:441`), with a 15 min job timeout (`:221`) and the ship waiting up to 45 min for checks (`standalone_orchestrate.py:606`). The `integration` job also runs on every PR (`validation.yml:461-464`).
- `GATE_QUICK` turns the harness into the quick profile, which skips the heavy steps and leaves them to the pretest (`tools/delivery/ops/harness-gate.sh:56-58`; `tools/delivery/lane_harness.py:1432-1443`). `module_tests` was added to the quick profile on 2026-12-01 after six service tests broke 25 minutes into a batch (`checks.yaml:186-195`; `lane_harness.py:1302-1306`). Whether `GATE_QUICK` was on during the measured day is UNKNOWN; the brief's failure class "tests the harness did not run" says it was, at least part of the time.

### A.4 Test execution resources

- HOST-A test namespace: 3 pods, 8 CPU requests, 39 CPU limits (`deploy/ui2-test/10-resource-quota.yaml:12-18`). Each runner pod requests 1 CPU and is limited to 8 (`deploy/ui2-test/40-test-run-job.yaml:192-200`).
- Gradle forks = cpus/2 capped at 4 (`ui2/build.gradle.kts:54-56`); under an 8-CPU cgroup limit the JVM sees 8 and forks 4. In one pod the Java phase, the integration phase and vitest run side by side (`tools/delivery/test_runner_pod.sh:145-163`), all under the same 8-CPU limit. Every run that packages `:service` first builds the frontend bundle inside the pod (`test_runner_pod.sh:121-134`).
- The Java suite is CPU-bound; on an uncontended 4-core box the four unit modules take about 3.5 min, and forks move wall time by about 4 % (`docs/design/TEST_SPEED_2026_11_05.md:9-19`). The 790 s pretest is therefore contention, not suite size.
- On the Mac, harness runs are serialized by one lock; HOST-A-carried runs get 3 slots (`harness-gate.sh:26-46`).

### A.5 Pre-merge security gate

- Every batch streams a Git bundle of the candidate to HOST-A and runs the deploy gate's job on it (`tools/security/hosta_security_pregate.sh:31-37`; `tools/security/security_pregate_remote.sh:79-86`). It needs the preview's image (`standalone_orchestrate.py:1639`), so its 624 s include waiting for the preview build. The deploy then runs the security gate again on the production image (`standalone_orchestrate.py:552-567`).

### A.6 Preview

- Image build and database copy run concurrently (`tools/e2e/hosta_preview_e2e.py:1735-1747`). A golden database is used when the candidate brings no new migration (`:1048-1070`); the measured batch still spent 180 s in `preview_db_copy`, which is the live-copy path. Why the golden path was not taken for that batch is UNKNOWN (the `PREVIEW DB SOURCE:` line in the ship log says).
- Preview namespaces are created and destroyed per run; nothing warm survives between batches.

### A.7 Reviews, guards, conflicts, records

- B-review runs Sonnet, then for Claude-written lanes a second Neon review sequentially (`tools/delivery/ops/b-review.sh:97-123`); a missing verdict waits 20 min and retries, up to three attempts (`:108-111`), which explains the 21 min maximum.
- Guarded paths include all of `tools/delivery/` (`ship-runner.sh:22`), so every pipeline fix waits for a person or, under `AGY_ONLY`, for a Neon review (`:43-63`).
- Conflicts: generated files are taken from HEAD and re-rendered after all lanes apply (`ship-runner.sh:24`, `:344-345`, `:371-380`); project JSON is merged by item id (`:338-343`). Anything else that conflicts with main becomes a port lane (`:353-363`); a clash inside the batch defers the item to the next batch (`:347-352`). The harness checks conflicts against fresh main only at harness time (`checks.yaml:128`), hours before the ship.
- `queue_overlap` (two queued lanes touching the same files) is `severity: warn` (`checks.yaml:148`).
- The route authorization golden table is one file for every route, regenerated by running a test in record mode (`checks.yaml:109-121`; `ui2/service/src/test/java/.../security/RouteAuthorizationDecisionTableTest.java:71-73`).
- Lane cap: the ratified record says 3 parallel lanes (`docs/design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md`, D1); the brief says 8. Which value was live on 12-01 is UNKNOWN; the launchd argument decides (`lane-runner.sh:474`).
- Refill stops when 10 or more items wait to ship (`lane-runner.sh:267-269`), but the planner path is not bound by the same cap in all branches of `maybe_refill` (`:266-268` applies the cap to both; the planner also fires when the queue is empty). No stage timestamps are recorded in the `.ship` entries; `daily-metrics.py` counts batches and failure classes only (`tools/delivery/ops/daily-metrics.py:56-80`). The brief's stage medians come from a source not in the repository (UNKNOWN).

## Part B. Inferences

### B.1 The queue is the symptom; ship capacity consumed by failures is the cause

Little's law on the measured day: 20-33 items waiting at about 2 items/hour gives 10-16 h of wait, which matches the 392 min median and 1156 min p75. The arrival rate (up to 8 lanes, 28 min median each) exceeds a ship capacity that was further halved by 15 failed batches in 8 hours. More writers make this worse, not better.

### B.2 Larger batches raise the failure probability faster than they raise throughput

If each item independently fails a batch check with probability p, a batch of n fails with 1-(1-p)^n. At p = 10 %: n = 2 -> 19 %, n = 5 -> 41 %, n = 10 -> 65 %. The per-item p on 12-01 is UNKNOWN but the listed failure classes (expiring dates, secret-shaped literals, untested modules, duplicates, conflicts) are each item-local, so p is not small. Raising the batch size from 5 to 10 while p was high is the likeliest single cause of the evening collapse. The split-to-singles policy then multiplies ships.

### B.3 Almost every listed failure class is detectable before the batch, per lane, in minutes

| Failure class | Where it could be caught | Cost to catch |
|---|---|---|
| date-bound tests | harness: run changed test classes with the clock shifted +3 days, or a static check for `now()` in new tests | seconds |
| secret-shaped literals | harness: the same gitleaks rules the host uses, on the diff | seconds |
| untested module tests | harness: `module_tests` (now in quick profile) plus `tools/tests` for `tools/` changes | 3-6 min on HOST-A |
| duplicate/superseded lanes | planner + `queue_overlap` as block, not warn | seconds |
| conflicts at ship time | re-run `main_conflict` at dequeue, rebase onto fresh main before batching | seconds |
| flaky wall-clock test | fix the test; the empty `flaky_allowlist` is correct | one lane |
| tooling change breaking preview | harness: run the preview for changes under `tools/e2e/` or `deploy/` | 6 min |
| VPN loss | run the ship-runner on HOST-A (D6, "follows once stable") | infrastructure |
| usage limits | engine rotation exists; a review without a verdict must not block the queue for 60 min | policy |

### B.4 The harness is net positive in its cheap half and net negative in its heavy half, as wired today

The cheap steps (privacy gate, derived files, governance tests, migration rule, conflict pre-check) cost minutes and remove whole classes of batch failures. The heavy steps (full module Java, vitest, integration) cost 10-40 min per lane and are then repeated in the pretest because reuse never applies to a batch, and repeated again in GitHub `validate`. Three executions of the same suite per change, each on contended CPUs, is where the 17 min harness median, the 790 s pretest and the CI wait come from. Quality per minute is high for the cheap half and near zero for the second and third heavy runs.

### B.5 The pre-merge security pregate duplicates the deploy gate and sits on the critical path

Semgrep and gitleaks are source scans; they do not need the preview image and could run per lane on the diff. Trivy needs an image, and the deploy gate already scans the production image before rollout. The 624 s pregate adds about 10 min to every batch for findings that the deploy gate would also block, one stage later. The PO adopted it on 2026-11-23 after a finding reached the host hook; the goal (never merge a secret) is met more cheaply by gitleaks in the harness.

### B.6 The ship windows protect 2-minute jobs with 80-minute holds

The hold exists for collection windows whose jobs run with p95 2 min (`shipq3.sh:38-40`). A 60 + 20 min hold five times a day removes 28 % of merge/deploy capacity and bunches batches after each window, which is exactly when failed batches pile up.

### B.7 The "see it in 30 minutes" loop cannot be reached through the ship path at all

Even with zero queue wait, lane write (28 min) + harness + batch (49 min) exceeds 30 minutes. The only 30-minute loop is a preview of the lane's own tree right after the harness PASS, shown to the PO before the ship.

## Part C. Recommendations per question

### Q1. Effectiveness

Time goes, in order: queue wait (capacity starved by failed batches and ship windows), batch critical path (pretest on contended CPUs, pregate waiting for the preview image, serial post-merge chain), harness heavy steps (repeated later anyway). Stages adding quality per minute: privacy gate, gitleaks/secret scan, derived-file rendering, governance tests, module tests of the changed module, preview e2e, deploy security gate, prod e2e, rollback. Stages adding delay without new defects caught: the second and third Java runs, the pre-merge trivy, the ship windows, the sequential second B-review, the 20-min retry sleep on a missing review verdict.

The harness is net positive if and only if its heavy run becomes the one run that counts (see Q5: ship the tree the harness tested, or make the pretest a smoke). Until then keep the quick profile plus `module_tests` and add the cheap classifiers in B.3.

### Q2. Parallelism

Writing. Do not add writers while the ship queue exceeds about two hours of ship capacity (a Kanban WIP limit, enforced in `maybe_refill` and in the planner). One lane per vertical feature slice; split a feature across lanes only along module boundaries, with `after=` dependencies (`lane-runner.sh:19-25`) for the UI lane that depends on the API lane. Parallel agents on one feature in one worktree is not supported by the runner and would collide on files; do not.

Tests. (a) Shard the Java phase across pods by module group: `service` in one pod, `worker` in another, the rest plus `architecture-tests` in a third; today's 3-pod, 8-CPU-request quota allows it if the Java, integration and vitest phases stop sharing one pod. Expected pretest wall time: from 790 s toward 300-400 s; UNKNOWN until measured from `TESTRUN_SUMMARY` phase durations. (b) Keep `pretest_scope.py` module-plus-dependents impact analysis; do not go finer than module. (c) Set vitest `pool: threads` with an explicit `maxWorkers` so it stops competing with Gradle for the same cgroup; measure its phase duration first (UNKNOWN today). (d) Cache the frontend bundle in the pod by tree hash of `ui2/frontend/` so `:service:test` does not rebuild it on every run (`test_runner_pod.sh:128-134`).

Analyses. Run semgrep and gitleaks per lane on the diff in the harness, on HOST-A, from a persistent mirror instead of a fresh bundle each time. Keep trivy at deploy only. Run the Sonnet and Neon reviews concurrently; on a missing verdict, hold the item with an ALERT at once instead of sleeping 20 min three times.

Ships. True speculative pipelining: build batch B on top of batch A's commit while A is still pre-merge; if A passes, B fast-forwards; if A fails, B is rebuilt on main. Today B waits for A's merge (`ship-runner.sh:287-291`). Independent batches per area cannot deploy concurrently on one cluster with one main; the win is in the pre-merge phase, not in the deploy. Feature flags: see Q4.

### Q3. Conflicts

- Route authorization golden table: shard the golden by route prefix (one file per controller area) so disjoint lanes touch disjoint files; keep the whole-table assertion by concatenating shards in the test. Alternatively stop committing the snapshot and assert the policy (deny-by-default, every route in the registry decided) in code; the snapshot then becomes a build artifact. The first is smaller and keeps the review value of a diffable table.
- `project/backlog.json` and `QUEUE.md`: finish D5 as decided: per-item fragment files (`project/backlog/<id>.json`) and a deterministic fold at render time; `QUEUE.md` is already re-rendered at ship (`ship-runner.sh:375`). A lane then never edits the shared JSON.
- Shared screens and controllers: per-feature files with a generated registry (navigation, routes, tabs) built from a directory listing or annotations, not a hand-edited central list. Ownership by area in the planner's brief (`area=` and `declared paths` exist in D2); make `queue_overlap` block when two queued ship entries touch the same non-generated file.
- Re-check conflicts at dequeue: before a lane enters a batch, rebase it onto fresh main in the runner; a clean rebase enters, a dirty one gets a port lane immediately instead of after a 6-hour wait.

### Q4. Fast feedback

For a bank firewall-operations product the lowest-risk 30-minute loop is a per-lane preview from the harness PASS, not a faster ship and not feature flags:

- Preview-on-PASS: when a UI lane's harness passes, the harness (not the ship) builds the preview from that tree with the golden database and posts the masked aiview URL for the PO. The preview already exists as code (`hosta_preview_e2e.py:1706-1780`); it needs a "keep alive N minutes" mode instead of immediate teardown. Loop: 28 min write + 5 min harness quick + 6 min preview, about 40 min, within reach of 30 once the golden path is used (`preview_db_golden`) and the bundle is cached.
- Feature flags: only for multi-lane features that must land dark over days. Every flag is a runtime configuration surface in a security product and would need its own authorization and audit story; do not use them as the see-it mechanism.
- Express single-item ships: keep `prio=1` + `single=1` as the path for a fix the PO has already seen in preview; the express item still waits for the in-flight deploy (about 12 min) and then takes about 25 min. That is the "fix should not take 3-4 hours" answer, not the "see a feature" answer.

### Q5. Queue policy

- WIP limit: stop starting lanes when the ship queue holds more than 2 h of capacity (today: 4 items). Measure capacity daily and adjust the limit, not the batch size.
- Batch size: 3 until the measured per-item batch-failure probability is below 5 %, then 5. Never 10 while p is unknown.
- Failure handling: keep blame-by-file first; then bisect by halves, not split to singles. A batch of 6 that fails resolves in 2-3 ships instead of 6.
- Reuse: ship a lane's exact tree when it is alone or first in the queue, so the harness report is reusable and the pretest becomes a smoke (compile + changed-module tests + preview). For multi-item batches run only the union of the items' module scopes, not the full suite.
- Ship windows: shrink the hold to the measured job duration plus margin (10 min around each window start) and decouple merge from deploy so merges never hold; only the rollout waits. D4 asked for this to be evaluated; the evaluation outcome from this review is "adopt the merge/deploy decoupling, keep one deploy at a time".

### Q6. Ranked top-10

| # | Change | Expected lead-time gain | Effort | Risk | Measure |
|---|---|---|---|---|---|
| 1 | Batch size 3 + bisect-by-halves + WIP limit on lane starts | queue wait from 6.5 h median toward 1-2 h | small (runner policy) | low | ship-queue wait p50/p75, batches failed per day |
| 2 | Per-lane cheap classifiers in the harness: gitleaks with the host rules, clock-shift run of new tests, `tools/tests` for `tools/` changes, conflict re-check at dequeue, `queue_overlap` as block | removes 5 of 9 listed batch-failure classes | small | low | batch failure rate by class (`daily-metrics.py` already classifies) |
| 3 | Preview-on-PASS for UI lanes with a live URL to the PO | PO sees a UI change in about 40 min instead of 13 h | medium | low (masked aiview, golden DB) | lane PASS -> preview URL minutes |
| 4 | Shard the HOST-A test pod by module group; cache the frontend bundle; vitest worker cap | pretest 790 s -> ~350 s (UNKNOWN until measured) | medium | low | `TESTRUN_SUMMARY` phase durations |
| 5 | Pre-merge pregate = semgrep/gitleaks on the diff per lane; trivy at deploy only | about 10 min off every batch | small | medium: needs a PO decision superseding 2026-11-23 | security_pregate TIMING, findings blocked at deploy gate |
| 6 | Shrink ship-window holds to measured job duration; merge never holds, only rollout | +28 % merge/deploy capacity | small | low-medium: verify the 2-min p95 claim on a week of job logs | merges per hour by hour of day |
| 7 | Single-tree reuse: ship a lone lane on its own tree so the harness PASS replaces the pretest | 10-13 min off single ships | small | low | `PRETEST reused` share in ship logs |
| 8 | Speculative pipelining: batch B built on A's commit before A merges | pre-merge overlap, ~20 min per pair | medium | medium: rebuild logic when A fails | batch start-to-merge, items/hour |
| 9 | Design out shared-file conflicts: golden table shards, backlog fragments (D5), generated UI registries | port lanes toward zero | medium-large | low | CONFLICT and port-lane counts per day |
| 10 | Move the ship-runner to HOST-A (D6 follow-up); concurrent dual review; no 20-min sleep on missing verdict | removes VPN-class infra failures and the 21-min review tail | medium | medium: host owns Git credentials, needs the HOST-A decision record | infra failures per day, review p95 |

What not to change: the repository privacy gate; the guarded-path hold for migrations, `deploy/`, `.github/`, security and failover code; the deploy-time security gate on the production image; the production e2e and automatic rollback with queued revert; one commit per batch on main; the ui2-test namespace isolation (no secrets, no network, priority below production); aiview-only masked previews; the empty `flaky_allowlist`; "a lane is done only when the harness says so" (D3).

### Q7. Target architecture and first steps

```
planner (twice daily, area + declared paths, WIP-limited)
   |
   v
lane (worktree, 1 vertical slice) --commit--> HARNESS (per lane, on HOST-A pods)
   cheap: privacy, gitleaks(host rules), derived, governance, conflict, clock-shift, overlap=block
   heavy: module tests of changed modules (sharded pods), tsc/vitest, integration when selected
   UI lane PASS ----------------------------> PREVIEW-ON-PASS (golden DB, masked URL, 30 min TTL) -> PO "see it"
   |
   v  (ship entry bound to tree; B-review Sonnet || Neon concurrently)
MERGE QUEUE (size <=3, oldest first, rebase at dequeue, bisect on failure)
   lone item: reuse harness report, smoke only (compile + union module tests + preview e2e)
   batch:     union of module scopes + preview e2e; speculative next batch on top
   semgrep/gitleaks already done per lane; no pre-merge image scan
   |
   v
MERGE to main (any hour)  --->  main-green (tools, tsc, vitest, Java on HOST-A)  --->  nightly full regression (D7)
   |
   v
RELEASE (one at a time): image build -> security gate (trivy on the image) -> rollout outside the 10-min job slots
   -> prod e2e -> auto rollback + queued revert
```

First three steps, in order:

1. Set the batch size to 3, bisect by halves instead of split-to-singles, and enforce a lane-start WIP limit tied to ship-queue depth. Add `queued_at`, `harness_done_at`, `review_done_at`, `batch_start_at`, `live_at` lines to the `.ship` entries so `daily-metrics.py` can report stage lead times from the repository's own data. This is runner policy only, guarded path, one PO review.
2. Add the per-lane classifiers from row 2 to `checks.yaml` and make the quick profile with `module_tests` the standing lane profile until single-tree reuse (row 7) makes the heavy lane run count. Measure the batch failure rate by class for three days.
3. Build preview-on-PASS for UI lanes: a `--keep-alive` mode on the preview, started by `harness-gate.sh` on PASS for lanes whose declared paths are frontend, with the masked URL written to the lane's ship entry and the status output. The PO's 30-minute loop starts here; the ship path is then only about safety, no longer about seeing.

UNKNOWNs to measure before steps 4-10: per-item batch failure probability; `TESTRUN_SUMMARY` phase durations for Java, integration, vitest on HOST-A; golden-database hit rate (`PREVIEW DB SOURCE:` lines); actual collection-job duration distribution in the five windows; the lane cap that was live on 12-01 (3 or 8); how often `PRETEST reused` appears in ship logs.

---

Not (sohbet): Belgeyi, danışma betiği depoya yazacağı için İngilizce bıraktım; depo kuralı bunu zorunlu kılıyor. Özet: Bekleme süresinin yarısı ship kuyruğunda; kök neden hatalı batch'lerin ship kapasitesini yemesi, batch boyutunun 10'a çıkması ve ship pencerelerinin günün yüzde 28'ini kapatması. Önerilen ilk üç adım: batch 3 + ikiye bölme + WIP sınırı, harness'a ucuz sınıflandırıcılar, UI lane'leri için PASS sonrası önizleme.
