<!-- Fable consultation 2026-12-01T22:20:28Z, model claude-fable-5-1; unaltered output -->

Belge hazır. Depo artefaktı olacağı için gövde İngilizce (AGENTS.md dil yasası); Türkçe özet en sonda.

---

# Module Independence Review: parallel development and independent delivery

Status: REVIEW (read-only architecture assessment, not a contract). Date: 2026-12-02. Author role: product and systems architect (Fable). Scope: answers the six questions of `docs/design/MODULE_INDEPENDENCE_REVIEW_BRIEF_2026_12_02.md`. Facts carry `file:line`; inferences and recommendations are labelled; `UNKNOWN` where the repository does not prove a claim.

## 0. Verdict in five lines

- The pod split is not wrong. The runtime contract (per-module ownership rows, drain barrier, "deploy waits only for its module") is the correct foundation and is already implemented for policy, packet-analysis and script-runner.
- The coupling that the PO feels is elsewhere: one image for every role, a deploy default that targets every workload, three monolithic Gradle modules (`service`, `worker`, `persistence`) that make test scope "everything", five hot shared registry files, and a hand-numbered single Flyway sequence.
- None of these needs a new repository, a new service boundary or a new image per module to fix. They need a path-to-module map, a Gradle split of `worker`, generated or per-module registries, and migration numbering at merge time.
- A monorepo with declared module ownership is enough for a 1 to 3 developer team plus AI lanes. Separate repositories would cost the single audited pipeline and the shared job-engine contract for no gain.
- The first shippable step (diff-driven deploy targets plus a module ownership map) is tool-only, about two days of work, and is what makes "you own Policy, develop it" true in practice.

## 1. Diagnosis: what couples the modules today

### 1.1 Build and image level (fact)

- One Containerfile builds one image for every role: `ui2/Containerfile:1-60`, built by Kaniko with `--dockerfile=/workspace/ui2/Containerfile` (`deploy/ui2-image-build/30-build-job.yaml:41-43`). The boot jar's start class is the launcher, and `args[0]` picks the role (`ui2/service/build.gradle.kts:109-114`).
- Every module workload runs that same image with a role argument: policy is `nexus-ui2-service@sha256:...` with `args: [worker, policy]` (`deploy/ui2/57-policy-deployment.yaml:56-59`); the worker likewise (`deploy/ui2/52-worker-deployment.yaml:67-70`). Packet-analysis and script-exec are side images derived from the main image (`deploy/ui2-image-build/run_build.sh:202-218`).
- Consequence (inference): any commit produces a new digest, so every pod template differs from the cluster after every build. Whether a workload is rolled is therefore decided only by the target list, never by "did this module's code change".

### 1.2 Deploy level: why every deploy rolls all seven workloads (fact)

- The default target list is every workload: `tools/delivery/hosta_deploy.sh:36` and `deploy/ui2-image-build/run_build.sh:47` both default to `service worker configuration compliance policy backup script-runner packet-analysis`.
- `module_deploy.py` is already module-selective and sound: it drains one module, waits only for that module's barrier, replaces, and lets untargeted modules keep their digest (`tools/delivery/module_deploy.py:18-39`, `150-198`, `769-906`). The runtime contract states this explicitly (`docs/design/MODULE_POD_RUNTIME_CONTRACT.md:189-190`).
- Only one caller narrows the list: the frontend fast path, hard-coded to `("service",)` (`tools/delivery/standalone_orchestrate.py:677`, `1714`). No code derives targets from the diff.
- The ship pipeline runs one preview, one build, one security gate, one deploy per batch (`run_build.sh:57-99`); configuration and compliance roll concurrently because they have no drain barrier (`module_deploy.py:39`, `956-965`).
- Stale comment, minor: `hosta_deploy.sh:7` and `:16` still describe a global "refuses if any job is CLAIMED/EXECUTING" check; the body now relies on per-module `Module waiting` lines (`hosta_deploy.sh:122-123`). Not a coupling, but it misleads a reader into thinking the global hold still exists.

### 1.3 Code level (fact, then inference)

Gradle: thirteen subprojects (`ui2/settings.gradle.kts:19-34`). The layering fences hold (`Ui2ArchitectureTest` DIR-1..DIR-10, `ui2/architecture-tests/.../Ui2ArchitectureTest.java:95-150`), but the fences are horizontal (web vs worker vs job-engine), not vertical (policy vs backup).

- `service` is one Gradle module. Over ninety controllers sit in one package, `com.securityexpert.nexus.ui2.service.api` (grep of `*Controller.java` package lines; only support-bundle lives elsewhere). The route-to-action gate is one `Map.ofEntries` with 367 entries in `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/SecurityWebMvcConfig.java:22` onward. Its golden table is one file covering 700 routes times 18 session kinds, 12,600 rows (`ui2/service/src/test/resources/authorization/route-authorization-decision-table.golden.txt:1`).
- `worker` is one Gradle module but already partitioned by domain packages: `worker.policy`, `worker.backup.*`, `worker.inventory`, `worker.discovery`, `worker.confirm`, `worker.configuration`, `worker.failover`, `worker.diagnostic`, `worker.packetanalysis`, `worker.scriptrunner`, `worker.staticroute`, `worker.supportbundle`, `worker.pathvalidation` (grep of `*Executor.java`). The composition root `Ui2WorkerMain` wires all of them and selects a role at start (`ui2/worker/.../Ui2WorkerMain.java:99-141`, `766-777`).
- `persistence` is one Gradle module, also already partitioned by domain packages (`persistence.artefact`, `.device`, `.discovery`, `.identity`, `.diagnostic`, `.zonematrix`, `.script`, `.snmp`, ...; grep of `Jooq*Repository.java`). Some vertical fences already exist in `ModuleDatabaseOwnershipArchTest` (`ui2/architecture-tests/.../ModuleDatabaseOwnershipArchTest.java:22-40`).
- `service` depends on `worker` and `cli` as `runtimeOnly` so that one boot jar carries every role (`ui2/service/build.gradle.kts:80-89`).

Frontend: one Vite app. Screens are flat under `ui2/frontend/src/screens/` (193 files matched across `src/*/*.tsx`), a second UI family under `src/estate/`, one API client with 260 exports in `ui2/frontend/src/auth/adminApi.ts`, and one navigation list in `ui2/frontend/src/shell/navModel.ts:49` onward (by design, "nothing else lists a destination", `navModel.ts:6-7`).

Inference: the Java code is already vertically partitioned at package level in `worker` and `persistence`. What is missing is the Gradle and file boundary that would let the tools (test scope, deploy targets, ownership) see those partitions. In `service` the partition does not exist at all: controllers, the route gate, the golden table and the API client are each one shared artifact.

### 1.4 Test level (fact)

- `pretest_scope.py` scopes tests by Gradle module and includes every dependent "in any configuration, runtimeOnly included" (`tools/delivery/pretest_scope.py:5-9`, `44-53`). Because `service` depends on `worker` runtimeOnly, a one-line change in `worker.policy` selects `:worker:test`, `:service:test` and `:architecture-tests:test`. A change in `persistence` selects nearly everything.
- Any path outside `ui2/<module>/` or the frontend scoped dirs forces the full suite (`pretest_scope.py:97-100`): build files, `deploy/`, `tools/`, `project/`.
- `ci_regression_scope.py` already contains a hand-written path-to-component map (`tools/delivery/ci_regression_scope.py:9-40`): evidence that a module map is wanted, written twice, and not shared with the deploy.

### 1.5 Database level (fact)

- One database, one schema, one Flyway location, sequential versions in `ui2/service/src/main/resources/db/migration/` (highest in this worktree `V288`; the brief reports `V291` on main). Flyway runs with defaults, so `outOfOrder` is off (`ui2/persistence/.../FlywayMigrationRunner.java:46-49`).
- Gaps `V264` and `V280` exist in the sequence: evidence that lanes collide on numbers and renumber by hand (inference from the gaps; the collisions themselves are UNKNOWN from the repository).
- `MigrationAdditiveFenceTest` enforces expand-only above baseline 261 with an explicit barrier-release escape (`ui2/architecture-tests/.../MigrationAdditiveFenceTest.java:25-42`). This is the property that makes "old pod keeps running beside a new pod" safe, and it already exists.
- Table ownership per module is mapped, 135 tables, but the per-module database roles are implemented only to Step 0/1 (`V242`, `V261`); every runtime pod still logs in as `ui2_app` (`docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md:3-5`, `17-19`). That document is `DRAFT`.

### 1.6 Runtime level (fact)

- The job engine is already a per-module ownership system: `module_runtime_control` rows, `ui2_job_module(capability)` mapping (`V154__packet_analysis_shell.sql:114-125`), drain generation and barrier, per-module heartbeat.
- Implemented roles: `general, policy, backup, configuration, compliance, packet_analysis, script_runner` (`Ui2WorkerMain.java:772-775`). Roles named by the contract but not implemented: `inventory, failover, diagnostics, scheduler, event_intake` (`MODULE_POD_RUNTIME_CONTRACT.md:14-15`). Those capabilities run on the general worker; backup can still be on fallback (`module_deploy.py:1013-1029`).
- The general worker therefore carries inventory, discovery, enrollment, failover, diagnostics, configuration collection, support bundles, static routes and the global reconciler. Replacing it drains all of that at once (`module_deploy.py:55-63` lists the yieldable types; everything else holds the long limit).
- Ship windows: per the brief, the PO decided on 2026-12-02 that merge never holds and only the rollout waits a 10-minute slot. That removes the merge coupling; the rollout coupling remains until targets are diff-driven.

### 1.7 Answer to "is the container structure wrong?"

Recommendation-level judgement: No. The decision to run one image with role arguments was correct for a 1 to 3 person team and a bank security gate (one scan, one SBOM, one digest lineage). The pod split follows a frozen contract that already handles the hardest problem (drain and ownership). The PO's pain comes from four defaults that were never changed after the split: the deploy target default, the test scope granularity, the shared registries, and the migration numbering. The council's "half-finished module split" finding is correct about the remaining worker roles, but that is the fifth problem, not the first.

## 2. Target architecture: one owner per module

### 2.1 Module list

Keep the runtime module ids that the database already knows (`ui2_job_module`) and add the UI-only modules. Twelve modules is too many for three people; group them into **seven owned modules** and **one shared platform**.

| Module | Owns (Java) | Owns (UI) | Owns (DB tables, by the DRAFT ownership doc's planes) | Jobs / workload |
| --- | --- | --- | --- | --- |
| **policy** | `service.policy*`, `service.zonematrix`, `worker.policy`, `persistence.policy`, `persistence.zonematrix`, `cli.PolicyCli` | Policy, Changes, Rule usage, Zone matrix, Cutover screens | policy_*, zone_matrix_*, cutover_* | `cp_policy_collect`, `pan_policy_collect`; `ui2-policy` |
| **backup** | `worker.backup.*`, `persistence.artefact`, backup controllers | Backups screen | backup_*, artefact_* | 9 backup types, purger, retention; `ui2-backup` |
| **devices** (inventory, discovery, enrollment, lifecycle) | `worker.inventory/discovery/confirm`, `persistence.device/discovery/lifecycle`, `service.device/discovery` | Devices, Lifecycle | devices, endpoints, discovery_*, lifecycle_* | 15 types; today `ui2-worker` general |
| **configuration** | `worker.configuration`, parser, ClusterDiffTask | Configuration screens | configuration snapshots, diffs | 5 collect types; `ui2-configuration` |
| **compliance** | `service.compliance`, evaluator | Compliance | compliance_evaluation | `ui2-compliance` |
| **operations** (failover, diagnostics, script execution, static routes, support bundles, SNMP) | `worker.failover/diagnostic/scriptrunner/staticroute/supportbundle`, `service.failover` | Operations group | failover_*, diagnostic_*, script_*, rou_ledger | failover/diagnostic types; `ui2-worker` general + `ui2-script-runner` |
| **tools** (packet analysis, sanitizer, reports) | `packet-analysis`, `sanitizer`, `service.report` | Tools group, Reports | packet_analysis_*, sanitize_*, report_* | `ui2-packet-analysis` |
| **platform** (shared) | `platform-core`, `job-engine`, `capability-registry`, `ldap-adapter`, `service.security`, `service.auth`, `persistence.identity`, audit, masking, `service.boot` | shell, auth, navModel, Administration | sessions, local_credentials, rbac_*, audit_log, jobs, module_runtime_control, endpoint_admission | `ui2-service` composition root, scheduler |

Open: whether `operations` should split failover from diagnostics is a team-size question; with three people it should not.

### 2.2 Contract between modules

- **In-process, read-only.** A module may call another module's `persistence.<x>` read repositories and `platform` types. It may not call another module's write repositories or worker executors. Enforce with one ArchUnit rule per module pair, in the style already used by `ModuleDatabaseOwnershipArchTest`.
- **Jobs are the event channel.** Cross-module work is enqueued as a ledgered job through `job-engine` admission (as discovery already does for policy, `MODULE_PER_POD_PLAN.md:83-87`). No new broker, no HTTP between modules beyond what exists (parser, evaluator, event intake).
- **DB views for cross-module reads.** Where a module today reads another's tables directly, move to a read-only view owned by the source module, then the DB role work (Steps 2 to 6 of the DRAFT) can grant `SELECT` on views only.
- **UI.** Each module owns a folder `ui2/frontend/src/modules/<module>/` with its screens, its API slice and its tests. The shell owns `navModel.ts` and the screen registry type; a module adds a screen by registering in its own `index.ts`, the shell imports the seven indexes. `navModel.ts` keeps the PO-approved order and stays small.

### 2.3 What stays shared and how it is governed

Shared: `platform-core`, `job-engine` claim SQL and `module_runtime_control` (FROZEN contract), `capability-registry` and gate registry, auth/session/RBAC, audit, masking and pseudonymization, `service.boot` composition, the Containerfile and the security gate, `MigrationAdditiveFenceTest`, the navigation model.

Governance: a shared-code change is its own lane with the full suite and a full deploy (today's behaviour becomes the exception rather than the rule). A `MODULE_MAP.yaml` (see 3.1) marks shared paths; `pretest_scope.py` and the deploy both read it. One owner for platform (the PO today), review required from the affected module owner when a shared change touches a module's registry entry.

## 3. Independent delivery

### 3.1 Per-module lanes

Introduce one machine-readable file, `ui2/MODULE_MAP.yaml`: path prefix → module → `{gradle_tests, deploy_targets, ui_bundle: bool, shared: bool}`. It replaces the two hand-written maps in `ci_regression_scope.py` and the frontend fast-path constant.

- **Test lane.** `pretest_scope.py` reads the map first; a path under a module runs that module's Gradle test tasks plus architecture tests plus vitest for that module's UI folder. Paths marked shared or unmapped fall back to the full suite, as today (fail closed).
- **Deploy lane.** `standalone_orchestrate._deploy` passes `--targets` computed from the union of the changed modules' `deploy_targets`, adding `service` whenever any UI folder or `service` package changed. A Policy change thus rolls `policy` (plus `service` if it touched the UI). This is permitted by the frozen contract because untargeted pods keep their digest and the schema is additive.
- **Image.** Keep one image. A per-module image gains nothing for rollout selectivity and would multiply security scans. Revisit only if JVM footprint or classpath isolation becomes a measured problem (UNKNOWN today).

### 3.2 Main branch and Flyway

- Keep one `main` and one Flyway sequence; the additive fence already makes any ordering of forward rollouts safe.
- Numbering at merge time: lanes commit `V_NEXT__<module>_<name>.sql`; the ship's merge step renames it to the next free number (the ship already rebases and re-records). Keep `outOfOrder` off. This removes the renumbering collisions without weakening Flyway's ordering guarantee.
- Per-module schema ownership: finish the DRAFT roles document's Steps 2 to 6 so that `ui2-policy` cannot write `backup_*`. Module ownership of a table is declared once, in that document's matrix, and tested by `ModuleDatabaseOwnershipArchTest` (code) and the grant-matrix integration test (DB).
- Expand/contract: already the law (`MigrationAdditiveFenceTest`). Contract steps stay barrier releases with a drain deploy.

### 3.3 Designing out the hot files

| Hot file | Today | Target |
| --- | --- | --- |
| `SecurityWebMvcConfig.ACTION_ID_BY_ROUTE` (367 entries) | one map | one `Map` per module in `service.security.routes.<Module>Routes`, merged at startup; a test asserts no duplicate keys |
| route golden table (12,600 rows, one file) | one file | one golden file per module, same generator, same 18 kinds; the generator writes `route-authorization-<module>.golden.txt` by looking up the route's owning module in the per-module route maps |
| `adminApi.ts` (260 exports) | one client | `modules/<module>/api.ts`; `adminApi.ts` becomes a re-export barrel until callers migrate |
| `navModel.ts` | one list | stays one list (PO decision), but entries only; screens register themselves |
| `PolicyCli.java` + parity tests | owned by policy already | moves under policy's ownership in the map; no change |
| `project/backlog.json`, `QUEUE.md` | merge conflicts | already through `project_queue.py` (GOV.ORCH.5); add a per-module section to `QUEUE.md` rendering so two lanes rarely edit adjacent lines; `ops/project_json_merge.py` exists for the rest |

## 4. Monorepo or separate repositories

Recommendation: monorepo with declared module ownership. Reasons, in order of weight:

- The job-engine contract, the additive-schema fence, the architecture tests and the security gate all work because they see the whole tree in one commit. Splitting repositories makes every cross-module invariant a versioned API problem.
- A bank environment favours one audited build, one image lineage, one SBOM. Seven repositories mean seven pipelines on HOST-A.
- For 1 to 3 developers plus AI lanes, the conflict unit is a file, not a repository. The fixes in §3.3 remove the file conflicts.

Smallest structure that meets the goal: one repository, one `main`, `MODULE_MAP.yaml`, Gradle subprojects per worker module, per-module route and API files, diff-driven test and deploy targets, migration numbering at merge. No new service, no new broker, no new image.

## 5. Step plan (each step shippable alone)

| # | Step | Benefit | Effort | Risk | Measure |
| --- | --- | --- | --- | --- | --- |
| 1 | `MODULE_MAP.yaml`; `standalone_orchestrate` computes `--targets` from the diff; `pretest_scope` and `ci_regression_scope` read the same map; fix the stale header in `hosta_deploy.sh` | A Policy change rolls `policy` (and `service` only if UI touched); backup and configuration collections never wait for a policy deploy | S (tools only, Python tests) | Low: `module_deploy.py` already supports partial targets; the contract permits digest skew | workloads rolled per deploy (target: median 1 to 2 of 7); rollout seconds |
| 2 | Split Gradle `worker` into `worker-core` plus `worker-policy`, `worker-backup`, `worker-devices`, `worker-operations`, `worker-configuration`; add an `app` subproject that assembles the boot jar (`runtimeOnly` on service, worker-*, cli); `service` drops its `runtimeOnly(worker)` | `pretest_scope` runs only the touched module's tests; a worker change stops triggering the 5,600-test service suite | M (moves, no logic change; `Ui2WorkerMain` stays in core, executors move) | Medium: `Ui2Launcher` resolves classes by name, so the `app` jar must carry all; verify with the existing architecture tests | pretest minutes per lane; tests run per Policy change |
| 3 | Per-module route maps and golden tables; `adminApi.ts` split into module API files with a barrel; module folders in the frontend | Removes the three most frequent conflict files | M | Low; generator unchanged, same rows | rebases per lane per week (UNKNOWN baseline; measure first) |
| 4 | `V_NEXT__` placeholder renumbered at ship merge; filename carries module tag | No more hand renumbering, no gaps, no "merge order" rule for humans | S | Low; `outOfOrder` stays off | collisions per month (target 0) |
| 5 | Finish worker ownership: `devices` (inventory, discovery, enrollment) and `operations` (failover, diagnostics) roles and pods per `MODULE_PER_POD_PLAN.md` steps 3 to 5; take backup off fallback; later scheduler step 8 | The general worker stops being the thing every deploy drains; each owner's collection survives others' deploys | L (two roles, manifests, DB role steps 2 to 6) | High: ownership transfer is audited and needs real-environment acceptance per contract §6 | `fallback_enabled` rows = 0; drain wait seconds per module |
| 6 | Vertical ArchUnit fences per module pair in `service`; `service.api` controllers moved into module packages | Shared `service` stops being a single owner's module; new work lands in its module by default | L | Medium: package moves touch many imports; no behaviour change | fence violations = 0; share of new files landing in module packages |

First step that makes "a colleague owns Policy" possible: Step 1. After it, the colleague's lane runs policy tests (worker and service today, policy only after Step 2), rolls `ui2-policy` only, and the PO's backup and configuration work is untouched. Step 3 then removes the files where the colleague and the PO would still collide.

## 6. What not to change

- The frozen runtime contract: claim SQL equality, `module_runtime_control`, drain barrier, generation fencing, Recreate strategy, one replica, no HPA (`MODULE_POD_RUNTIME_CONTRACT.md` §1 to §3, §5).
- One image lineage and the security gate order in `run_build.sh`.
- `MigrationAdditiveFenceTest` and `outOfOrder=false`.
- One database. Per-module roles, yes; per-module databases, no.
- `navModel.ts` as the single navigation list (PO-approved order).
- The authority of `module_deploy.py` over what is rolled; the frontend fast path becomes one case of the general rule, not a parallel path.
- No browser-to-device path, aiview masking, evidence and identity laws: untouched by any step above.
- Collection speed and concurrency budgets: none of the steps increases polling or parallelism.

## 7. UNKNOWN and not measured here

- Real per-lane conflict counts and rebase frequency (the brief names the hot files; the repository holds no counter).
- Test duration per Gradle module and the share of the 5,600 tests that Step 2 removes from a Policy lane.
- Whether `cli` depends on `worker` (its build file was not read; affects the Step 2 graph).
- Live Flyway head on `main` (`V291` per the brief, `V288` in this worktree).
- Council review items on RollingUpdate, PDB and a dedicated scheduler: outside this brief and unchanged by it.

---

**Türkçe özet.** Konteyner/pod ayrımı yanlış değil; donmuş modül çalışma zamanı sözleşmesi doğru temel. Sizi durduran bağlanma şu dört varsayılanda: her rol için tek imaj ve "hepsini yuvarla" hedef listesi (`hosta_deploy.sh:36`), tek Gradle `worker`/`service`/`persistence` modülü yüzünden "her şeyi test et" kapsamı (`pretest_scope.py:44-53`, `service/build.gradle.kts:87`), beş sıcak paylaşılan dosya (rota haritası, altın tablo, `adminApi.ts`, nav, backlog) ve elle numaralanan tek Flyway dizisi. Çözüm ayrı repo veya ayrı imaj değil: diff'ten hedef türeten bir `MODULE_MAP.yaml` (1. adım, yaklaşık iki gün, araç değişikliği), `worker`'ın Gradle alt modüllerine bölünmesi (2. adım), modül başına rota/altın tablo/API dosyaları (3. adım), merge anında migration numaralama (4. adım), kalan worker rollerinin sahipliğinin tamamlanması (5. adım) ve `service` için dikey ArchUnit çitleri (6. adım). "Policy'yi bir arkadaşa ver" cümlesini 1. adım mümkün kılar; 2. ve 3. adımlar çakışmayı kaldırır. Dosya oluşturmadım; bu metin `docs/design/` altına konulacak taslaktır.
