# Review brief: module independence for parallel development and independent delivery

Status: review brief (read-only request), 2026-12-02. Requested by the Product Owner, through the eyes of a senior software architect.

## The PO's goal (verbatim intent)
"From the start my aim was to treat the system as separate modules that do not step on each other and allow parallel development. Today I cannot tell a colleague 'you own the Policy part, develop it' without stopping my own work. Every development steps on the others; every change waits for all background work (configuration collection, backup) to finish." The PO believes the container structure was not set up correctly.

## Measured facts (2026-12-01/02)
- One Git repository, one main branch, one ship pipeline; every batch runs the whole Java + vitest pretest, one preview, one deploy.
- Every one of the last 15 deploys replaced and rolled ALL seven module workloads (service, worker, policy, backup, configuration, compliance, packet_analysis), whatever the change touched. Per-module drain is now seconds (avg 6-10 s, max 62 s), rollout ~250 s for the whole set.
- Ship windows held merge+deploy around job windows (00/02/06/12/18) to protect collection jobs; the PO decided on 2026-12-02 that merge never holds and only the rollout waits a 10-min slot.
- Hot shared files cause most lane conflicts: the single route-authorization golden table, ui2/frontend/src/auth/adminApi.ts, SecurityWebMvcConfig.java, PolicyCli.java + parity tests, project/backlog.json / QUEUE.md, navigation/tab registries.
- One PostgreSQL database and one Flyway migration sequence (V1..V291) for all modules; migrations must merge in ascending order (outOfOrder off).
- The 2026-11-23 council review (local research file, not in the repo) found "a half-finished module split", "decide the target topology before more module-per-pod steps", and listed per-module fleet budgets, RollingUpdate/PDB and a dedicated scheduler as open.

## Read (repository)
deploy/ui2/** (workloads, module manifests), docs/design/*MODULE*, *RUNTIME*, *OWNERSHIP* records (git grep -il "module_runtime_control\|module ownership\|capability owner" docs/design), ui2/job-engine/** (claims, owner control, module routing), ui2/service/** module boundaries (packages per module), settings.gradle.kts (Gradle modules), tools/delivery/standalone_orchestrate.py and tools/delivery/ops/* (how a deploy decides what to roll), tools/delivery/module_deploy.py if present, the Flyway layout.

## Questions (evidence with file:line; facts / inferences / recommendations separated; UNKNOWN where not provable)
1. Diagnosis: what exactly couples the modules today at code level (shared packages, shared controllers/registries, shared DB tables, shared Gradle modules), at test level, at deploy level (why every deploy rolls all workloads) and at runtime (job engine, claims, windows)? Is the container/pod split itself wrong, or is the coupling elsewhere?
2. Target architecture for "one owner per module, develop and ship independently": module boundaries (which modules), what each owns (code paths, routes, UI area, DB schema/tables, jobs), the contract between modules (API, events, read-only views), what must stay shared (auth, audit, masking, platform-core) and how shared code changes are governed.
3. Independent delivery: per-module build/test/ship lanes (a Policy change runs Policy tests and rolls only the Policy workload and the UI bundle if touched); how the single main + Flyway sequence works with that (per-module schema ownership, migration numbering per module or reservation, expand/contract); the route table / adminApi / navigation conflicts designed out (per-module files, generated registries).
4. Is a monorepo with module ownership enough, or are separate repositories/services needed? Recommend the smallest structure that meets the goal for a 1-3 developer team plus AI lanes in a bank environment.
5. A step plan (at most 6 steps), each step shippable on its own, with expected benefit, effort, risk, and what to measure; the first step that makes "a colleague owns Policy" possible.
6. What not to change.
