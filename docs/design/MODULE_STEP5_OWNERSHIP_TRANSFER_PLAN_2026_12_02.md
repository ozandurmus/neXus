# Module step 5: ownership transfer plan (devices and operations roles, backup off fallback)

## Status

DRAFT — plan only, 2026-12-02. Not implementation authority; no code, migration, manifest or deployment
comes from this document. It waits on the Product Owner answers in §11.

- Plans under: `MODULE_POD_RUNTIME_CONTRACT.md` (FROZEN, PO 2026-10-05) §§1–6 and
  `MODULE_PER_POD_PLAN.md` (APPROVED) §7 PRs 2–5.
- Step source: `FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md` §5 step 5 (a REVIEW, not a contract).
  PO approval of 2026-12-02 01:35 covers rolling out the module steps as the ship queue drains. It does
  not cover any single ownership transfer, device contact or production acceptance named below.
- Database role steps come from `DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md` §4.2. That document
  is DRAFT, so it guides this plan but does not authorize anything.

## 0. Summary

- Step 5 moves the remaining device-job owners out of the general worker (`ui2-worker`). The new pods are
  **inventory** (the review's "devices": enrollment, inventory and discovery, 15 job types), **diagnostics**
  and **failover** (together the review's "operations"). Backup also comes off the fallback path completely.
- The plan keeps the FROZEN contract's closed role names (`inventory`, `diagnostics`, `failover`).
  "Devices" and "operations" stay as names for who owns the code (module map), not as runtime role names
  (§3 C-1, Q1).
- Each transfer copies the backup cutover that shipped on 2026-11-23 (`docs/operations/BACKUP_MODULE_CUTOVER.md`):
  the new Deployment is committed at 0 replicas; the general worker drains that module; ownership moves in an
  audited compare-and-set; and the module can be returned to the general worker, also audited.
- Order: inventory, then diagnostics, then failover. Each transfer is its own release with its own PO
  authorization reference, preview proof and production acceptance (contract §6 rows 3, 4 and 5).
- Database roles: each pod first runs as the shared `ui2_app` role. Its own role (`ui2_inventory`,
  `ui2_diagnostics`, `ui2_failover`) is switched in a separate rollout after acceptance. Shared-table RLS
  (`M3`) comes after all three pods. Revoking `ui2_app` (`M4`) needs the general worker on
  `ui2_worker_general` first. Retiring the general worker belongs to contract steps 6 and 8, outside this plan.

## 1. Scope

In scope:

| Item | Contract step | Plan PR |
| --- | --- | --- |
| Inventory pod (`ui2-inventory`): enrollment confirms, inventory, discovery | 3 | PR 3 |
| Diagnostics pod (`ui2-diagnostics`) | 4 | PR 4 |
| Failover pod (`ui2-failover`): queued types only; the service keeps its execution path | 5 | PR 5 |
| Backup off fallback: confirm the live row, then remove the general worker's backup capability once the compatibility window ends | 2 (completion) | PR 2 |
| Database role steps 2–6, ordered against the pod steps | — | roles design §4.2 |

Out of scope: configuration collection (contract step 6), compliance warmup (step 7), the scheduler and
notifications pod (step 8), `event_intake`, the Gradle split of `worker` (review step 2), and retiring the
general worker. No new device command, gate row, frequency, command context or concurrency increase.

## 2. Source facts (this worktree, 2026-12-02)

| Fact | Evidence |
| --- | --- |
| Roles that start today: `general, policy, backup, configuration, compliance, packet_analysis, script_runner`. Any other role fails with `UNKNOWN_WORKER_ROLE` | `ui2/worker/.../Ui2WorkerMain.java:766-777` |
| Only `policy`, `backup` and `general` can choose a claim set. Every other role throws | `ui2/worker/.../confirm/WorkerClaimLoop.java:86-107` |
| The general worker composes every executor (failover, diagnostics, support bundles, path validation, static-route preview, policy, credential canary) and picks a claim set with `withRole(role, policyFallback, backupFallback)` | `Ui2WorkerMain.java:540-570` |
| Backup fallback defaults to `true` for every role except backup. The worker manifest sets only `-Dui2.worker.claim-policy-fallback=true` | `Ui2WorkerMain.java:102-104`; `deploy/ui2/52-worker-deployment.yaml:129-130` |
| `module_runtime_control` rows for `inventory`, `failover` and `diagnostics` were seeded with `fallback_enabled=true`, owner `general`. The CHECK constraint already allows these module names | `V128__module_endpoint_runtime.sql:29-32`; `V258__script_execution_slice2.sql:95-98` |
| The current `ui2_job_module` maps inventory to 15 types, failover to 7, diagnostics to 8 and backup to 10 (with `credential_canary`) | `V258__script_execution_slice2.sql:81-93` |
| `endpoint_admission.owner_role` only allows `policy, backup, general, service`. A new owner's permit would fail this CHECK | `V226__backup_module_runtime.sql:6-8` |
| The claim needs `effective_owner = split_part(worker_id,'-',1)`, no drain on the module or the owner, and a live owner heartbeat. A new role needs no change to the claim SQL | `ui2/persistence/.../jobrecords/JooqJobLeaseDao.java:81-85` |
| The fleet ceiling of 10 counts claimed or executing jobs plus the service-held `fleet.failover.execution` lease | `JooqJobLeaseDao.java:79-80` |
| Task routing sends only the two backup tasks to another module. Every other task runs under the caller's role | `ui2/persistence/.../runtime/ModuleRuntimeRepository.java:43-48` |
| `JobReconciler.reconcileOnce` also runs `failoverRecovery.reconcileDispatches()` and `expireResumeRequests()`. `SystemLogRetentionPruner.runIfDue` runs on the general worker | `Ui2WorkerMain.java:635-645`, `703-711` |
| Deploy tooling knows dedicated owners `policy, backup, script-runner, packet-analysis` only. Ownership transfer, handover and return-to-general exist for policy and backup only | `tools/delivery/module_deploy.py:18-39`, `685-730`, `979-1029` |
| Inventory, discovery and configuration reads already count as yieldable in a worker drain. Failover and diagnostics keep the long limit | `module_deploy.py:51-64` |
| Backup cutover was done on 2026-11-23 (`replicas: 1` committed) | `deploy/ui2/53-backup-deployment.yaml:1-3`; `docs/operations/BACKUP_MODULE_CUTOVER.md:112` |
| The database login roles `ui2_inventory`, `ui2_diagnostics`, `ui2_failover`, `ui2_backup` and `ui2_worker_general` exist with grants. No workload uses them | `V242__module_database_roles_grants.sql:35-36`; roles design Status |
| Source pool maxima: service 20, general 10, policy 6, backup 4, packet analysis 4. The script runner's maximum is not read here (UNKNOWN) | `DatabaseConfiguration.java:73`; `WorkerDatabasePool.java:37`; `Ui2WorkerMain.java:160-164`, `1050` |

## 3. Contradictions and open facts (reported, not reconciled)

- **C-1 Role names.** The review names the target modules `devices` and `operations`. The FROZEN contract
  (§1) has a closed role list (`inventory`, `failover`, `diagnostics`, ...) and fails startup on any other
  role. `module_runtime_control` has a CHECK on the same names. This plan uses the contract names. Using the
  review's names as runtime roles would need a contract amendment and a CHECK migration (Q1).
- **C-2 Capability sets.** Contract §1 freezes 37 types: failover 4, diagnostics 2, backup 9. Later
  migrations added more types, and the current `ui2_job_module` (V258) maps failover 7, diagnostics 8 and
  backup 10. The additions come from V151, V160, V166, V178, V188, V207, V212, V247 and V252. This lane does
  not establish whether each addition was recorded as a contract amendment. The per-role claim lists in §4
  follow V258 and need PO ratification (Q2).
- **C-3 Support bundles.** The four `*_support_bundle` types are in the general claim list
  (`WorkerClaimLoop.java:55-58`). `ui2_job_module` returns NULL for them, while
  `ui2_capability_owner_module` assigns them to `diagnostics` (`V261...sql:190-206`). The claim SQL joins on
  `ui2_job_module(capability_id)` (`JooqJobLeaseDao.java:81-82`). How support-bundle jobs get claimed today
  is UNKNOWN in this lane. This must be settled before the diagnostics transfer. If they cannot be claimed,
  that is an existing defect with its own fix, and it is not hidden inside step 4. The same NULL makes the
  roles design's Step 5 dry-run check (`ui2_job_module(...) = 'none'`) unusable as written: the function
  returns NULL, not `'none'`.
- **C-4 Backup state.** `CURRENT_STATE.md:81` says "backup pod at 0 replicas, cutover not done". The
  backup manifest and the runbook say the cutover was done on 2026-11-23. The review (§1.6) says backup
  "can still be on fallback". The live row is not readable from the repository, so it is UNKNOWN. The
  counts-only check in §5 B0 settles it. The stale `CURRENT_STATE.md` line is a state-update item and is
  not changed by this lane.
- **C-5 Background tasks missing from contract §4.** The §4 table does not list `reconcileDispatches`,
  `expireResumeRequests`, `SystemLogRetentionPruner.runIfDue` or the policy chunk garbage collectors. §4
  requires exactly one fenced owner per task. Proposed owners are in §4 (Q3).
- **C-6 Admission owner CHECK.** `endpoint_admission.owner_role` (V226, §2) must allow the three
  new roles before any of them opens a device transport. This needs an additive migration. Its number
  comes from `reserve-migration.sh` when the migration lane runs.
- **C-7 Grant coverage.** The V242 grants, refreshed by V261, cover tables up to V252. Tables added since
  then (V253 onward, for example V286 and V288) need a check against
  `ui2_apply_module_role_grants()` before any module role is switched.

## 4. Target roles

| | inventory ("devices") | diagnostics ("operations") | failover ("operations") |
| --- | --- | --- | --- |
| Workload | `ui2-inventory` | `ui2-diagnostics` | `ui2-failover` |
| Proposed manifest | `deploy/ui2/62-inventory-deployment.yaml` | `deploy/ui2/63-diagnostics-deployment.yaml` | `deploy/ui2/64-failover-deployment.yaml` |
| Claim list (exact; V258 mapping, Q2) | `device_confirm_check_point`, `device_confirm_palo_alto`, `device_confirm_https`, `device_confirm_cisco_asa`, `device_confirm_fortigate`, `cp_inventory_collect`, `pan_inventory_collect`, `https_inventory_collect`, `asa_inventory_collect`, `fgt_inventory_collect`, `cp_discovery_enumerate`, `pan_discovery_enumerate`, `rdw_discovery_enumerate`, `fmg_discovery_enumerate`, `bcmc_discovery_enumerate` | `diagnostic_read`, `fmg_interface_detail`, `pan_syslog_measure`, `cp_system_log_collect`, `pan_system_log_collect`, `cp_spike_layout_review`, `path_validation`, `static_route_preview`; plus the four `*_support_bundle` types only after C-3 | `cp_failover_readiness`, `pan_failover_readiness`, `cp_cluster_failover`, `pan_cluster_failover`, `pan_failover_config_sync`, `asa_cluster_failover`, `fgt_failover_readiness` |
| Fenced tasks moved in | none recurring. The discovery-to-policy enqueue callback stays with inventory, as enqueue-only | `SystemLogRetentionPruner.runIfDue` | `FailoverRecovery.reconcileDispatches`, `FailoverRecovery.expireResumeRequests` (split out of the reconciler task into their own task keys) |
| Stays elsewhere | `NightlyInventoryScheduler`, `DiscoveryRefreshScheduler`, `OnboardingFlowScheduler` stay in the service until step 8 | — | Service-side `FailoverExecutionService` (durable fleet permit), `CpReadinessScheduler`, `CpFailoverService.startDue` and `FailoverScheduleService` startup recovery stay in the service until step 8 |
| Claim loops / DB pool max, min idle | 2 / 6, 1 | 1 / 3, 1 | 1 / 4, 1 |
| Memory request / limit, CPU request (no CPU limit) | 256Mi / 2Gi, 250m | 256Mi / 1Gi, 100m | 256Mi / 1Gi, 100m |
| Secrets (projected file references) | DB, credential-store key, hostname fingerprint key, trust material | DB, credential-store key, hostname fingerprint key, artefact-store key, trust material | DB, credential-store key, strict trust material, any failover authorization material the queued executors verify |
| Volumes | No artefact write mount, unless the composition audit proves a writer | Artefact store, writable (encrypted diagnostic output, support bundles) | None, unless the audit proves a writer |
| Database role (later rollout, §7) | `ui2_inventory` / `ui2-db-inventory` | `ui2_diagnostics` / `ui2-db-diagnostics` | `ui2_failover` / `ui2-db-failover` |
| Drain class in `module_deploy.py` | Yieldable (all 15 types are reads at unit boundaries; confirms need a check) | Long limit | Long limit; a transfer is refused while any failover execution, quarantine or planned window is open |

Every manifest follows the `53-backup-deployment.yaml` pattern:
- arguments `[worker, <role>]` and `NEXUS_WORKLOAD_ROLE`;
- `replicas: 0` committed until its cutover, then `replicas: 1`;
- `strategy: Recreate`, one replica, no HPA, PriorityClass `ui2-worker`, `terminationGracePeriodSeconds: 900`;
- its own ServiceAccount with `automountServiceAccountToken: false`;
- non-root, read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault`;
- explicit `items:` on the DB secret, with no migrate credentials;
- a module NetworkPolicy: DNS, application DB, and only the configured destination classes. Exact
  destinations are local configuration, never repository literals.

Probes follow plan §8: liveness measures loop progress, not device health. Each composition audit lists
what the role actually constructs. A secret or mount that is not proven necessary is left out (fail
closed).

DB connection budget, source maxima:
- Today: service 20 + general 10 + policy 6 + backup 4 + packet analysis 4 = 44, plus the script runner
  (UNKNOWN).
- The three new pods add 13.
- Plan §5 sets a ceiling of 60 out of `max_connections=100`. To stay under it, the service drops from 20 to
  16 before the third pod. The general pool drops to 6 after the failover transfer, because only
  configuration collection, the reconciler and leftovers remain on it.
- The pool wait and timeout telemetry must be checked before each reduction (Q6).

## 5. Backup off fallback

| Step | Action | Gate |
| --- | --- | --- |
| B0 | Counts-only check through the existing runbook queries (`BACKUP_MODULE_CUTOVER.md` §verify). Expected: row `backup` = owner `backup` and `fallback_enabled=false`; a live heartbeat; zero general claims of backup types since the cutover. Report the relationships only | Settles C-4 |
| B1 | Only if B0 shows the fallback is still on: the existing audited transfer (`module_deploy.py --targets backup --ownership-transfer --authorization-ref <ref>`) per the runbook. No new code | PO authorization reference |
| B2 | Compatibility window. The general worker keeps its backup fallback capability, because it is the rollback path (contract §5: "keep it available through the compatibility window") | Window length: Q5 |
| B3 | Set `-Dui2.worker.claim-backup-fallback=false` on `52-worker-deployment.yaml`. After this, `--return-backup-to-general` refuses (`module_deploy.py:1000-1003`), so a rollback must first revert this flag | Manifest lane (deploy/, held by the ship runner) |
| B4 | Remove the backup executors, the backup credential reference and the artefact delete duties from the general composition, once the claim list and the scheduled duties are empty (contract §5, last sentence) | Code lane after B3 has run clean for one window |

Measure: zero rows with `fallback_enabled=true` for `backup`. Zero general-owned claims of backup types.

## 6. Transfer procedure (per role; one transfer per run)

### 6.1 Code and migration lanes (before any production step)

1. **Role mapping.** Add `inventory`, `diagnostics` and `failover` to `resolveRole`. Give each role its own
   claim list from §4 in `WorkerClaimLoop.claimCapabilities`. For each role, add a general-side fallback
   flag (`ui2.worker.claim-<module>-fallback`, default true until the module's B3 equivalent).
   `ClaimStatementText.SQL` stays equal to `JooqJobLeaseDao.CLAIM_SQL`; no change is expected.
2. **Selective composition.** Each role builds only its own executors, transports and secrets, never the
   full general composition with a filter on top (plan §4). Executors stay where they are; no package
   moves.
3. **Task routing.** `ModuleRuntimeRepository.taskModule` sends `SystemLogRetentionPruner.runIfDue` to
   `diagnostics`, and the two failover recovery task keys to `failover`. `JobReconciler.reconcileOnce`
   stays on the general worker until step 8.
4. **Admission.** Additive migration (number from `reserve-migration.sh`): widen
   `endpoint_admission.owner_role` to include the three roles (C-6). Grant refresh if C-7 finds gaps.
   Expand-only, under `MigrationAdditiveFenceTest`.
5. **Deploy tooling** (`tools/delivery/module_deploy.py`, a held path): `TARGETS`, `ROLES` and
   `DEDICATED` entries; the generalised `ownership_preflight` and `handover_<module>`; and
   `return_<module>_to_general`, modelled on the backup functions. `reset_to_general` permit scopes
   (purpose `INVENTORY`, `DISCOVERY`, `ENROLLMENT`; `DIAGNOSTIC`; `FAILOVER_READINESS`,
   `FAILOVER_EXECUTION`).
6. **Manifests** (`deploy/`, a held path): the three Deployments at `replicas: 0`, plus ServiceAccounts and
   NetworkPolicies. `tools/tests/test_ui2_deployment_manifests.py` gets a case per file.
7. **Tests.** Contract §6 common proofs per role, using two simulated processes:
   - positive and negative ownership;
   - malformed pairs;
   - concurrent claims;
   - FIFO and timeout without a health failure;
   - shared caps;
   - crash, DB loss and stale epochs;
   - cancellation;
   - drain race;
   - a long unrelated job that keeps running;
   - checkpoint resume;
   - rollback from a snapshot.

### 6.2 Production cutover (repeat per role, in the order inventory, diagnostics, failover)

1. Take a fresh release snapshot (contract §5). Record the snapshot id, old and new digests, schema
   version, ownership generations, fallback flags and task owners in the private release record.
2. Preflight:
   - the general worker is live, with that module's fallback capability;
   - the module row is `general|t`;
   - no other transfer or drain is open;
   - for failover only: zero claimed or executing failover jobs, zero quarantined failover permits, and no
     planned failover window inside the bounded drain limit.
3. Create the Deployment at 0 replicas and diff the manifest. Request the drain on the module
   (`request_drain`): the general worker stops claiming that module's types while every other type keeps
   flowing. Wait for the barrier (ack, and zero jobs, permits and task leases for the module). If the
   bounded wait times out: BLOCKED, the old digest stays, and the drain is cleared by audited control.
4. Scale to 1. The pod passes `WorkerOwnershipWait` and `compatibleGeneralLive`, and its heartbeat is
   live.
5. `handover_<module>`: one audited transaction under advisory lock 294611. It is fenced on the drain
   generation and the live heartbeat, and records `generation+1`, `fallback_enabled=false`, the
   authorization reference, the reason and the snapshot id. No raw account names.
6. Commit `replicas: 1` in a follow-up lane, as the backup cutover did.
7. Acceptance per §8. On any stop condition, roll back per §9.

## 7. Database role steps 2–6 (roles design §4.2), ordered against the pods

| DB step | Action | Precondition | Order relative to the pod steps | Rollback |
| --- | --- | --- | --- | --- |
| 2 | `ui2-packet-analysis` switches to `ui2_packet_analysis` | Out-of-band password and Secret `ui2-db-packet-analysis` on HOST-A (Q7); V261 live; C-7 checked for packet tables | Independent; can run first | `secretName` back to `ui2-db`, roll |
| 3 | `ui2-policy` switches to `ui2_policy` | Same as above for policy; zero `42501` in a preview policy run | Independent | Same as above |
| 4 | `ui2-service` switches to `ui2_service`. Migrate credentials leave the service. The general worker switches to `ui2_worker_general` | `ui2_schema_version_check` used at service startup; the Flyway bootstrap Job keeps `ui2-db-migrate` | Before the RLS step. The general-worker switch is needed before `ui2_app` can be revoked | Mounts back to `ui2-db` |
| 5a | `ui2-backup`, then each new pod, switches to its module role in its own rollout, after that pod's §8 acceptance (Q6) | That role's grant matrix proven by `DatabaseRoleGrantMatrixIntegrationTest` for every repository call the composition makes | After each pod's transfer; never in the same rollout as the transfer | `secretName` back, roll that pod only |
| 5b | `M3` enables RLS on `jobs`, `job_steps`, `job_step_attempt`, `module_runtime_control`, `runtime_task_lease` | All pods on module roles. Fixed dry-run: zero jobs whose `ui2_job_module(capability_id)` IS NULL (C-3 must be fixed first) | After the failover pod's 5a | `ALTER TABLE ... DISABLE ROW LEVEL SECURITY` |
| 6 | `M4` revokes `ui2_app` and sets it `NOLOGIN` | Zero `ui2_app` connections for 7 days | After DB steps 4 and 5b. `ui2_worker_general NOLOGIN` waits for the general worker to retire (contract steps 6 and 8), outside this plan | Rerun the `M2` grants to `ui2_app`, then `LOGIN` |

Each switch sets `CONNECTION LIMIT` to the pool maximum plus a small margin for that role. Password
material is generated on HOST-A and never enters git, chat or this document.

## 8. Acceptance (contract §6)

**Every row** must pass:
- targeted Java tests and the affected regression;
- claim-SQL equality;
- the deployment-manifest and repository privacy gates;
- a preview of the exact candidate commit with the common proofs from §6.1 item 7.

Production needs:
- separate deployment authority and a fresh snapshot;
- masked aiview e2e after every deploy (any page or API 4xx fails);
- owner, budget, pool and lease telemetry.

Unavailable evidence stays UNVERIFIED. Real-environment checks use existing approved commands only. The PO
names the masked targets for each step (Q8).

| Step | Additional preview proof | Production acceptance (separate contact approval) |
| --- | --- | --- |
| Backup off fallback | B0 relations. After B3: the general worker refuses backup claims; `--return-backup-to-general` refuses until the flag is reverted | Zero general claims of backup types over one nightly backup window; long-export continuity is unchanged |
| Inventory | All 15 types; the DRAFT-device confirm exception; inventory priority and CP/PAN cap of 10; discovery only enqueues the separate ledgered policy job; manager endpoint permits serialized across the `ui2-backup` and `ui2-inventory` processes | Masked inventory and discovery relationships match the pre-transfer counts; manager sessions are never concurrent across backup and inventory; one nightly inventory run completes on the new owner |
| Diagnostics | All claimed types (C-2, C-3); gate, masking and download RBAC; the one-minute persisted admission survives a pod restart; system-log retention runs under a single owner | One separately approved exact read on a masked target (for example FW-TANGO-04); duplicate or denied requests make no device contact |
| Failover | Seven types plus the service execution path; fleet execution fence across service and pod; crash, quarantine, token replay and deadline matrix; dispatch reconciliation and resume expiry under a single owner | Approved CP/PAN readiness on masked pairs. Failover execution stays UNVERIFIED without its own exact PO approval and maintenance evidence |

Review measures after each step:
- `fallback_enabled=true` rows for the moved module = 0;
- drain wait seconds per module on the next unrelated deploy;
- a general-worker replacement no longer waits on that module's jobs.

**Stop progression** on any of:
- owner overlap, budget breach or stale-owner contact;
- DB pool exhaustion;
- a privacy or egress violation;
- an e2e failure;
- a drain or rollback failure.

## 9. Rollback

- **Module ownership.** `module_deploy.py --targets <module> --return-<module>-to-general
  --authorization-ref <ref>` does the following:
  - requires a live general worker that still has the module's fallback capability;
  - drains and fences the new owner, scales it to 0 and waits for the pod to be deleted;
  - runs `reset_to_general`: audited, `generation+1`, and refused while any job, permit or task lease of
    the module is active or uncertain.

  Job ids, epochs, idempotency keys, quarantine records, persisted rate limits and output history are kept.
  OUTCOME_UNKNOWN is never replayed. No DB data restore, and no additive schema is dropped.
- **Digest.** `rollback_image` from the recorded snapshot. Never a moving `latest`.
- **Moved background tasks.** Returned to the general worker under §4 fencing: the new owner's task leases
  are released before the general worker takes them again.
- **DB role.** Revert the pod's `secretName` and roll that pod only. RLS: disable per table.
- **Failover specific.** Never hand failover back while an execution, a quarantine or a signed schedule
  window is open. A pre-limiter binary cannot run beside split owners (contract §5).

## 10. Lanes and effort

| Lane | Paths | Held by the ship runner | Size |
| --- | --- | --- | --- |
| Inventory role, composition and tests | `ui2/worker`, `ui2/persistence` (task routing), architecture tests | No | M |
| Diagnostics role, composition and tests, after C-3 is settled | same | No | S–M |
| Failover role, composition, task split and tests | same | No | L |
| Admission CHECK (and grant refresh) migration | `ui2/service/.../db/migration` | No (number reserved) | S |
| Deploy tooling generalisation | `tools/delivery/module_deploy.py` + tests | **Yes** | M |
| Manifests, ServiceAccounts, NetworkPolicies, manifest tests | `deploy/ui2/`, `tools/tests/` | **Yes** | M |
| Backup B3 flag and later B4 removal | `deploy/ui2/52-worker-deployment.yaml`, `ui2/worker` | B3 yes | S |
| Production transfers, acceptance, DB role switches | HOST-A, run by the PO or an authorized operator | n/a | per step |

## 11. Product Owner questions

- **Q1 Role split.**
  - Recommended: three contract roles and pods (inventory, diagnostics, failover). No contract amendment
    needed. Failover's long, high-risk drain stays separate from short diagnostic reads.
  - Alternative: one `operations` pod hosting both failover and diagnostics. This needs a §1 amendment and
    a CHECK migration, and couples the two drains.
- **Q2 Claim lists.** Ratify the V258 `ui2_job_module` mapping (§4) as the contract §1 allow-list for
  inventory (15), diagnostics (8) and failover (7). Also ratify backup at 10 with `credential_canary`. Decide
  whether the four support-bundle types join diagnostics (C-3).
- **Q3 Task owners missing from contract §4.** Approve:
  - `reconcileDispatches` and `expireResumeRequests` → failover;
  - `SystemLogRetentionPruner.runIfDue` → diagnostics;
  - the policy chunk garbage collectors → policy.
- **Q4 Order and soak.**
  - Recommended order: inventory, then diagnostics, then failover.
  - Recommended soak between steps: three working days that include one nightly inventory run and one
    nightly backup window.
- **Q5 Backup compatibility window.** How long the general worker keeps its backup fallback before B3.
  Recommended: until the failover transfer is accepted, or 14 days, whichever comes later.
- **Q6 Database roles.**
  - Recommended: new pods start on `ui2_app` and switch to their module role in a separate rollout.
    Alternative: start directly on the module role.
  - Also approve the service pool reduction from 20 to 16 and the general pool reduction from 10 to 6.
- **Q7 Credential provisioning.** Who sets each module role's login password and creates its Secret on
  HOST-A (agent under the 2026-09-24 decision, or the PO), and when.
- **Q8 Production acceptance targets.** Name the masked targets and the existing approved commands for each
  step. Confirm that failover execution stays UNVERIFIED unless approved separately.
- **Q9 Authorization references.** One opaque reference per transfer and per DB role switch (recommended),
  or one per step.
- **Q10 Module map.** Confirm that "devices" and "operations" are ownership labels in the review's
  `MODULE_MAP.yaml`, with operations = failover + diagnostics + script runner, and not runtime roles.
