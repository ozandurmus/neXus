<!-- Fable consultation 2026-12-07T14:01:43Z, model claude-fable-5-2; unaltered output -->

Reading is done; the review follows.

# Module independence, phase 2: capability units (Fable review)

Status: REVIEW (read-only, not a contract). 2026-12-07. Role: external reviewer and architect seat. Answers `docs/design/MODULE_INDEPENDENCE_PHASE2_BRIEF_2026_12_07.md` from the tree at a6818488ae. Facts carry `file:line`; live and ship-log numbers are the brief's and were not re-measured. No file was modified and no host was contacted.

## 0. Verdict

- The PO's goal is met for deploys in the simple case and not met for tests. Since 2026-12-06 most ships roll one or two workloads, but 29 of 30 still run the full suite.
- Most of the remaining coupling is in delivery tooling and the Gradle graph, not in pod count. The exception is the general worker and the service-hosted schedulers, which are runtime coupling. Add pods only where the drain class or write privilege differs.
- A capability unit should mean: own code packages, own Gradle slice, own test scope, own deploy target, own DB login role. It should not mean own image, repository, database or Flyway sequence.
- Policy read and policy write are two units. Writes go in a separate `change` unit that can also take the static route R1 writes.

## 1. Is the goal met, and what still couples (ranked by measured frequency)

| # | Coupling | Kind | Frequency | Cause (fact) |
| --- | --- | --- | --- | --- |
| 1 | Batch-level test scope plus bookkeeping files | test, delivery | 28 of 30 full | The ship scopes once on the whole batch diff (`tools/delivery/ops/shipq3.sh:196`). Any unmapped path returns full (`tools/delivery/pretest_scope.py:425-427`), and `project/archive/*.json` and `docs/repo_inventory.csv` are unmapped because prefixes must start with `ui2/` (`pretest_scope.py:307`). |
| 2 | `tools/`, `ui2/integration-tests/`, `ui2/architecture-tests/` unmapped | test | 24 of 30 after removing #1 | Same rule. `integration-tests` is excluded from the pre-ship run (`pretest_scope.py:43`), yet touching it forces the full suite. |
| 3 | One Gradle `persistence` | test, deploy, data | 12 of 30 batches | The catch-all rule `ui2/persistence/` is shared (`ui2/MODULE_MAP.yaml:192`). The packages `artefact`, `device`, `credential`, `identity`, `eventtrigger`, `advisory` and `https` have no module rule, so they roll 8 of 8. Even mapped packages select nearly every test task, because six modules depend on `:persistence`. |
| 4 | Lane rework | delivery | 120 of 432 lanes | Brief measurement. The cause is UNKNOWN from the repository; #1 to #3 are plausible contributors (inference). |
| 5 | Migrations and service resources | deploy | 5 and 3 of 30 | `db/migration/` and `service/src/main/resources/` are shared (`MODULE_MAP.yaml:193-196`). |
| 6 | Worker Gradle chain | test | every worker lane | `worker-configuration` depends on `worker-backup`; `worker-devices` on both; `worker-policy` on `worker-devices`; `worker-operations` on three (`ui2/worker-*/build.gradle.kts:3-10`). Compliance code sits inside `worker-configuration` (`MODULE_MAP.yaml:269`). |
| 7 | General worker owns six modules | runtime | every `worker` roll | Devices, operations, configuration and backup all list `worker` as a target (`MODULE_MAP.yaml:70,87,105,133`). |
| 8 | 27 `@Scheduled` methods in `service` | runtime | every `service` roll | `service` is the most-rolled target, and with `Recreate` at one replica each roll restarts every producer and the UI (`deploy/ui2/50-service-deployment.yaml:29`). |
| 9 | One image, whole preview, whole e2e | build | every ship | About 390 s plus 45 specs per ship (brief). |
| 10 | One login role | data | constant | A security gap, not a frequency cost. |

Three contradictions, reported and not reconciled:

- **Step 6.** The brief says step 6 is not started. The repository has `ServiceModuleVerticalFenceTest.java:27-40`, which cites step 6, and `MODULE_MAP.yaml:307-309` ("Step 6 (2026-12-05)").
- **Tooling paths.** The brief says tooling-only paths roll every workload. At this commit `tools/`, `docs/`, `project/` and test sources are no-runtime for deploy (`standalone_orchestrate.py:650,991`). That matches the improvement after 2026-12-06; the coupling survives only for tests.
- **Manifests versus live.** `57-policy-deployment.yaml:31` commits `replicas: 0` while live policy owns itself. `61-script-runner-deployment.yaml:138` commits `replicas: 1` while no live Deployment exists.

## 2. Target topology

### 2.1 Units

| Unit | Code | Tables (planes) | Jobs and tasks | Pod | DB role |
| --- | --- | --- | --- | --- | --- |
| devices | `worker-devices`, `service.device`, `service.discovery`, `service.lifecycle*`, `persistence.device`, `.discovery`, `.lifecycle`, `.credential` | devices, endpoints, discovery, lifecycle | 15 inventory types | `ui2-inventory` (new; contract role `inventory`) | `ui2_inventory` |
| backup | `worker-backup`, `service.device.backup`, `persistence.artefact` | backup, artefact | 10 types, purger, retention | `ui2-backup` | `ui2_backup` |
| policy (read and Insights) | `worker-policy`, `service.policy`, `.zonematrix`, `.changes`, `.pathanalysis` | policy, zone matrix, cutover, proposed-change records | 2 collect types, chunk GC | `ui2-policy` | `ui2_policy` |
| configuration | `worker-configuration`, `service.device.configuration` | snapshots, diffs | 5 collect types (moved off general), `ClusterDiffTask` | `ui2-configuration` | own |
| compliance | new `worker-compliance`, `service.compliance` | compliance evaluation | `ComplianceWarmup` | `ui2-compliance` | own |
| operations | `worker-operations`, `service.failover`, `.device.diagnostic`, `.staticroute` (preview), `.supportbundle`, `.snmp`, `.logdetect` | failover, diagnostic, system log | failover 7, diagnostics 8, support bundles | `ui2-worker` (what remains of general) | `ui2_worker_general` |
| script execution | `worker.scriptrunner`, `service.script` | script | script runs | `ui2-script-runner` | already `ui2-db-script-runner` (`61-...yaml:273`) |
| change (writes; section 3) | new `worker-change`, `service.change` | change ledger, approvals | class 3 and 4 writes | `ui2-change` (new, 0 replicas until contracted) | `ui2_change` |
| tools | `packet-analysis`, `sanitizer`, `service.report` | packet analysis, sanitize, report | — | `ui2-packet-analysis` | `ui2_packet_analysis` |
| platform | `platform-core`, `job-engine`, `capability-registry`, `worker-core`, `app`, `service.security`, `.auth`, `.boot`, shell UI | sessions, RBAC, audit, jobs, runtime control | all `@Scheduled` producers, reconciler, notifications | `ui2-service`, `ui2-scheduler` (new; contract role `scheduler`) | `ui2_service` |

That is eleven workloads at the end state, against seven live today plus the missing script-runner. Memory fit on 60 GB is UNKNOWN; measure resident memory per pod before each addition.

What stays shared: one image, one repository, one database, one Flyway sequence, job-engine claim SQL, endpoint admission, the fleet cap, auth, audit, masking and `navModel.ts`.

### 2.2 Reconciliation

| Point | Fable 2026-12-02 | Neon 2026-11-23 | This review |
| --- | --- | --- | --- |
| One image, monorepo | yes | yes | Agree with both. |
| Diagnosis | tooling defaults, not pods | "microservice tax without isolation" | Both were right in sequence. Fable's steps 1 to 3 fixed deploy targeting; Neon's description still fits tests and the general worker. |
| `ui2-scheduler` | deferred | yes | Agree with Neon and promote it. The FROZEN contract §4 already names `scheduler` as final owner, and it is the precondition for rolling the service without restarting producers. |
| Fold configuration and compliance HTTP pods into the service | keep | fold | Disagree with Neon. A compliance-only ship rolling only `compliance` is exactly the PO's request; folded in, it would restart the UI. Make them whole units instead by moving configuration collection in (contract step 6). |
| `worker-fast` and `worker-heavy` | n/a | merge policy and backup | Disagree. Both already own their rows and have different drain classes. Merging would re-couple a shipped isolation. |
| Devices and operations pods | two new roles | "stop adding pods" | Middle position. Add `ui2-inventory`, which has the highest job volume and a yieldable drain. Do not add `ui2-diagnostics` or `ui2-failover`; they stay on the existing worker, which becomes the operations pod by subtraction. I agree with Neon that a failover pod is optional and justified only by credential isolation. |
| Service `RollingUpdate`, 2 replicas | do not change | yes | Direction agreed, but last. It needs the scheduler pod and a Flyway Job first, and it is a contract amendment. |
| Per-module DB roles | yes | not central | Keep. It is the only data isolation worth having in a bank environment. |

## 3. Policy writes

Two units. Policy read stays in `ui2-policy`, including Policy Insights analysis and the proposed-change records it produces. Writes live in `change`.

- **Why not in `ui2-policy`.** That pod holds read credentials and runs six-hour collections (contract §6 row 1). A write deploy must not drain them, and a parser bug must not sit in a process that can decrypt write credentials.
- **Why not in the service.** `FailoverExecutionService` executes from the service today (`ui2/service/.../failover/FailoverExecutionService.java:31`). That is an existing exception and should not be copied. The service should only record the request and the approval.
- **Interface.** A proposed-change row plus a ledgered job. `worker-change` depends on `worker-core` only and never calls policy code.
- **Pod.** `ui2-change` with its own ServiceAccount and a NetworkPolicy limited to allowlisted units. It refuses drain while a change is in flight and has no schedule or automatic trigger.
- **Credentials.** Write-capable credential references should be resolvable only in this pod. Whether the credential store can scope decryption per pod is UNKNOWN and is a design item.
- **DB role.** `ui2_change`: insert-only on the change ledger, `SELECT` on policy views, nothing else.
- **Fence.** An ArchUnit test in the style of `StaticRouteR0FenceTest`: only `worker-change` may build a gate for `CLASS_3_CONFIGURATION_WRITE` or `CLASS_4_POLICY_DEPLOYMENT` (`ActionClass.java:21-22`). `PanConfigSyncJobExecutor.java:107` is the one grandfathered exception.
- **Review gate.** `change` is a guarded module in the map: never auto-released, always its own ship, never batched.
- **Authority.** `AGENTS.md` prohibits every class 2 to 4 write except the static route carve-out. Policy writes therefore need a new PO decision record, a FROZEN contract, command-gate entries per literal, and vendor documentation research before any code. This review authorizes nothing.
- **Existing paths.** Static route R1 writes are not implemented (only `StaticRoutePreview*` exists), so they should be born in `change`. Class 1 `RB.x` restore stays in backup and scheduled script writes stay in the script runner; both already have contracts and isolation.

## 4. Independent test scope

For a compliance-only lane inside a mixed batch to run only compliance tests:

1. **Per-lane scope, batch union.** The lane harness already runs `gate_list` per lane (`pretest_scope.py:18-22`). The ship should take the union of per-lane verdicts and go full only when some lane is shared.
2. **Bookkeeping exemption.** `project/**` and `docs/repo_inventory.csv` should select the tool checks and `ProjectPlanReaderTest`, which is already signalled (`pretest_scope.py:471`), not the Java suite.
3. **Map the three unmapped trees.** `tools/` runs `tools/tests` only. `ui2/integration-tests/` runs nothing pre-ship, because the ship's integration step covers it. `ui2/architecture-tests/` runs `:architecture-tests:test`.
4. **Worker star.** Move the cross-used types the map already lists as `contract:` rules (`MODULE_MAP.yaml:241,262,279-285`) into `worker-core` or small API modules. Split `worker-compliance` out. Target for a compliance lane: `:worker-compliance`, `:app`, `:architecture-tests`.
5. **Persistence.** Map the unmapped packages first (deploy benefit only). Split Gradle into `persistence-core` plus per-unit slices only if persistence still forces more than about 5 of 30 full runs after items 1 to 4.
6. **Contracts between units.** Keep the `contract:` rules; a contract path runs producer and consumer tests. No new contract-test framework is needed.
7. **E2E.** Tag specs by module and run the touched modules' specs plus a smoke set. Keep the full 45 nightly.

The safety net is unchanged: fail closed on unmapped or shared paths, the nightly full suite, and the post-merge full regression (`standalone_orchestrate.py:657`).

## 5. Ordered steps

| # | Step | Benefit | Effort | Risk | Measure | Needs |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Section 4 items 1 to 3 | Full-suite ships drop sharply | S | Low | Full-suite share (29 of 30 today, target 10 or fewer); pretest seconds | Tool-only (guarded paths, PO review) |
| 2 | Map remaining persistence packages; a module-tagged additive migration rolls `service` plus its owner | Fewer 8 of 8 rolls | S–M | Medium: confirm which workload runs Flyway (UNKNOWN here) | 8 of 8 share (13 of 30 today, target 3 or fewer) | Tool-only |
| 3 | Worker star and `worker-compliance` | Compliance lane tests 3 tasks, not 6 | M | Medium (moves only) | Tasks per unit lane | Tool and code, no decision |
| 4 | E2E scoping by module | Shorter ships | S–M | Low | E2E seconds per ship | Tool-only |
| 5 | Reconcile manifests with live; backup B0, then B3 | Truthful baseline | S | Low | `fallback_enabled` for backup false; zero general backup claims | PO authorization reference |
| 6 | `ui2-inventory` (contract step 3) | Worker rolls stop draining inventory | M–L | High | Drain wait on unrelated deploys | PO per-transfer authorization, real-environment acceptance |
| 7 | Configuration collection into `ui2-configuration` (contract step 6) | Configuration unit is whole | M | Medium | `worker` no longer a configuration target | PO per transfer |
| 8 | DB login roles per pod | Data isolation | M | Medium | `ui2_app` connections reach 0 | Roles design is DRAFT and must be frozen; PO |
| 9 | `ui2-scheduler` (contract step 8) | Service rolls restart no producer | L | High | `@Scheduled` count in `service` reaches 0 | PO per transfer; no amendment |
| 10 | Persistence Gradle split | Only if step 1 and 3 measurements justify it | L | Medium | Persistence-caused full runs | None |
| 11 | Service `RollingUpdate` with 2 replicas, Flyway Job | No UI gap on ship | M | Medium | UI unavailable seconds | Contract amendment |
| 12 | `change` unit | Isolated writes | L | High | Fence violations 0 | Contract §1 amendment (new role), PO decision record, write contract, command gate |

One further amendment: contract §1 calls `general` temporary. Keeping it as the long-lived operations owner needs a one-line amendment, or a later rename to an `operations` role with a CHECK migration.

## 6. The ten step 5 questions

| Q | Recommendation |
| --- | --- |
| Q1 Role split | Largely moot. Transfer `inventory` only; failover and diagnostics stay on the existing worker under the §1 amendment above. Revisit a failover pod only for credential isolation. |
| Q2 Claim lists | Ratify the V258 mapping for inventory (15) and backup (10). The failover and diagnostics lists become the worker's remaining set. C-3 (support-bundle claim path) is not moot: investigate it as a possible defect now. |
| Q3 Task owners | Policy chunk GC to policy: approve. The failover recovery tasks and `SystemLogRetentionPruner` stay with the operations worker; record that in §4. |
| Q4 Order and soak | Inventory, then configuration collection. Three working days of soak including one nightly run. |
| Q5 Backup window | Decouple it from failover. Fourteen days after the 2026-11-23 cutover have already passed, so run B3 as soon as B0 is clean. |
| Q6 DB roles | Start on `ui2_app` and switch in a separate rollout. The roles are absent on the live server (brief), so provisioning comes first. With one new pod instead of three the budget is about 50 of 60, so the service pool reduction is moot. |
| Q7 Provisioning | The agent on HOST-A under the 2026-09-24 decision, with PO approval once per role. Values never leave the host. |
| Q8 Acceptance targets | Only inventory targets are needed now, as masked names chosen by the PO. The failover execution question is moot. |
| Q9 Authorization references | One per transfer and one per DB role switch. |
| Q10 Module map labels | Confirm. Add `change` as a guarded module and `worker-compliance` as compliance's Gradle slice. |

## 7. What not to change

- One image, one repository, one database, one Flyway sequence with `outOfOrder` off, and `MigrationAdditiveFenceTest`.
- Claim SQL equality, `module_runtime_control`, the drain barrier, endpoint admission across pods, the fleet cap of ten, and one replica with `Recreate` for every device-contacting worker.
- Fail-closed defaults in the map: unmapped or shared paths run the full suite and roll every target.
- The nightly full suite, the post-merge full regression, and the preview build of the exact candidate.
- `policy` and `backup` as separate owners; the `configuration` and `compliance` pods.
- The location of `FailoverExecutionService`: do not move it as a side effect of this work.
- Polling, concurrency and command sets: no step here adds a device command or raises a budget.
- `navModel.ts` as the single navigation list.

## 8. UNKNOWN

- Resident memory per pod on HOST-A, and so the 60 GB fit of eleven workloads.
- Which workload runs Flyway at start (assumed to be the service).
- Causes of the 28 % lane rework.
- Per-pod scoping of credential-store decryption.
- Test duration per Gradle module.
- Neon's 2026-11-23 text itself, which is not in the repository; only the brief's summary was used.

Instructions received: the brief named above, in full, plus the invocation line "You are Fable, acting as the neXus product and systems architect. The repository is your working directory; read what you need. Write the whole design document as your reply text; do not create or edit files."

---

**Türkçe özet.** Hedef dağıtımda büyük ölçüde tutuyor (2026-12-06'dan beri çoğu ship 1-2 iş yükü döndürüyor), testte tutmuyor (30 ship'in 29'u tam paket). İlk iş pod eklemek değil, araç düzeltmesi: lane başına test kapsamı, defter dosyalarının muafiyeti ve `tools/` ile test ağaçlarının haritaya alınması. Ardından worker Gradle zincirinin yıldıza çevrilmesi ve `persistence` paketlerinin haritalanması geliyor. Yeni pod yalnızca üç yerde öneriliyor: `ui2-inventory`, `ui2-scheduler` ve yazma işlemleri için ayrı `ui2-change`. Policy okuma ile policy yazma iki ayrı birim olmalı; yazma için yeni bir PO karar kaydı, dondurulmuş sözleşme ve komut kapısı şart. Failover ve diagnostics için ayrı pod önermiyorum; mevcut worker'da kalsınlar. Tek imaj, tek repo, tek veritabanı korunmalı.
